// The real runner: drives Claude Code via the Claude Agent SDK, keeping ONE
// live conversation per agent ACROSS tasks (Conductor-style). The first task
// pays the ~5s process spawn; every task after lands in ~1s because the
// conversation (and its context) is already warm. An idle conversation is
// released after `idleMinutes` and silently resumes from the session file on
// the next task — same context, cold-start price again.
//
// Wire-level truths this file encodes (proven by probe runs on a real Mac,
// .context/sdk-probe): assistant messages arrive PER CONTENT BLOCK; a steered
// (mid-turn) user message MERGES into the running turn and yields NO extra
// `result` — so a turn resolves on the next result, never by counting; and
// interrupt() ends the turn with an error-flavored result but the stream
// SURVIVES for the next task.
//
// The SDK is a devDependency; the import stays dynamic so a stripped-down
// checkout still boots (main.ts turns the missing module into a loud hint).

import { readFileSync, realpathSync, statSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { basename, isAbsolute, resolve } from 'node:path'
import type { EffortLevel, Options, PermissionMode, PermissionResult, Query, SDKMessage, SDKUserMessage } from '@anthropic-ai/claude-agent-sdk'
import { z } from 'zod'
import { MAX_SEND_FILE_SIZE } from '../src/protocol'
import { fmtBytes, guessMime } from './filewire'
import { keepHtmlBeside, pdfFileName, renderPdf, uniquePath } from './pdf'
import type { AskQuestion, ClaudeRunner, RunContext, RunHandle, RunResult } from './runner'
import type { Task } from './state'
import { todoSnapshot, toolLine } from './toolline'

// Computed so a checkout without the (dev)dependency still parses this file.
const SDK_SPECIFIER = ['@anthropic-ai', 'claude-agent-sdk'].join('/')

const LIVE_THROTTLE_MS = 250
const LIVE_TOOLS_KEPT = 12
const LIVE_TEXT_TAIL = 1500
// The reasoning tail streamed to the Activity view — ephemeral (never a durable
// chat message), so it only ever holds the most recent stretch of thinking.
const LIVE_THINK_TAIL = 1500
const IDLE_DEFAULT_MIN = 15
// The Bash tool's stock guillotine (2 min default, 10 min ceiling) beheads a
// test suite or CI watch mid-run — this repo's gate alone runs 22-60 min — and
// the turn reports a "failure" that is really a timeout. Raise both for the
// spawned CLI; an operator's own env still wins (checked before these).
const BASH_DEFAULT_TIMEOUT_MS = 10 * 60_000
const BASH_MAX_TIMEOUT_MS = 2 * 60 * 60_000

const SYSTEM_APPEND = [
  'You are running headless, driven from a phone chat over Carrier.',
  'Be brief. The owner reads your replies as phone messages, so answer in a few sentences — the outcome or answer first, then stop.',
  'Cut preamble, restating the task, play-by-play narration, and closing summaries or offers. Do not explain your reasoning or list every step unless it IS the answer or the owner asks.',
  'Expand only when the owner asks for more, or the task genuinely needs it — a real decision, a risk, or a surprising result.',
  'When you genuinely need the owner to decide, use AskUserQuestion with clear options.',
  'Long commands (test suites, builds, CI watches) are normal here: pass them an explicitly generous timeout instead of the default, and if one is cut off anyway, check its real status before reporting — a timeout is not a failure.',
  // The file lane. Without this the model answers "make me a PDF" with a wall
  // of text, or writes a file into the worktree the owner can never open from
  // the phone — the tools exist precisely so the document ARRIVES.
  'You can hand the owner real files: make_pdf renders HTML you write into a PDF that lands in this chat on their phone (they open it right there), and send_file delivers any existing file (a PNG, a CSV, a log).',
  'When the owner asks for a PDF, a one-pager, an explainer, a cheat sheet, an infographic or "a document", make_pdf IS the deliverable: write one complete, self-contained HTML page (inline CSS, inline SVG for charts and diagrams, system fonts, print-minded layout with `@page { size: A4; margin: 16mm }` and sensible page breaks), render it, then reply in a sentence or two about what the PDF covers. Never paste the document into the chat instead, and never leave it as a file the phone cannot reach.',
  'Scratch HTML belongs in the OS temp directory or the files folder make_pdf reports, never inside the repo.',
].join(' ')

// ---- the bridge's own tools (an in-process MCP server named `carrier`) ----

/** The tool names as the CLI sees them — `mcp__<server>__<tool>`; policy.ts
 *  auto-approves the shared prefix. Exported so the tests pin the derivation. */
export const SEND_FILE_TOOL = 'mcp__carrier__send_file'
export const MAKE_PDF_TOOL = 'mcp__carrier__make_pdf'

const CARRIER_TOOLS_INSTRUCTIONS =
  'Tools for reaching the owner\'s phone over Carrier. make_pdf turns HTML into a PDF and delivers it to the chat; send_file delivers an existing file. Both are local and instant to approve — they only ever send to the paired phone.'

const MAKE_PDF_DESCRIPTION =
  'Render HTML into a PDF on this Mac and hand it to the owner\'s phone (it appears in this chat as a file they open natively). ' +
  'Pass the complete HTML page in `html` (inline CSS, inline SVG for charts/diagrams, system fonts; set `@page { size: A4; margin: 16mm }` and page-break rules yourself) or a path in `html_path`. ' +
  'Offline by default: http(s) resources are blocked unless `allow_network` is true, so keep everything inline. Returns where the PDF was saved, its size and page count.'

const SEND_FILE_DESCRIPTION =
  'Deliver an existing file from this Mac to the owner\'s phone, into this chat (PDF, PNG, CSV, log, anything up to 20 MB). A relative path resolves against the working directory.'

/** What a tool call resolves to on the MCP wire. */
export interface ToolResult {
  [x: string]: unknown // the MCP result type is open (structuredContent, _meta, …)
  content: { type: 'text'; text: string }[]
  isError?: boolean
}
const say = (text: string, isError = false): ToolResult => ({ content: [{ type: 'text', text }], ...(isError ? { isError: true } : {}) })

export interface MakePdfArgs {
  name: string
  html?: string
  html_path?: string
  format?: 'A4' | 'Letter'
  landscape?: boolean
  margin?: string
  allow_network?: boolean
  /** false = only render and report the path (default: render AND deliver) */
  send?: boolean
}

/** make_pdf: render (bridge/pdf.ts) into the agent's files folder, then hand
 *  the bytes to the engine's file lane. Exported for tests — pure apart from
 *  the render and the ctx callback. */
export async function makePdfTool(args: MakePdfArgs, ctx: Pick<RunContext, 'cwd' | 'filesDir' | 'onFile'>): Promise<ToolResult> {
  if (!args.html?.trim() && !args.html_path?.trim()) return say('make_pdf needs `html` (the complete page) or `html_path`.', true)
  const name = pdfFileName(args.name || 'document')
  const out = uniquePath(ctx.filesDir ?? tmpdir(), name)
  let pdf: Awaited<ReturnType<typeof renderPdf>>
  try {
    pdf = await renderPdf({
      ...(args.html?.trim() ? { html: args.html } : { htmlPath: args.html_path!.trim() }),
      cwd: ctx.cwd,
      out,
      ...(args.format ? { format: args.format } : {}),
      ...(args.landscape ? { landscape: true } : {}),
      ...(args.margin ? { margin: args.margin } : {}),
      ...(args.allow_network ? { allowNetwork: true } : {}),
    })
  } catch (e) {
    return say(`Could not render the PDF: ${(e as Error).message}`, true)
  }
  if (args.html?.trim()) keepHtmlBeside(pdf.path, args.html)
  const pages = pdf.pages !== undefined ? ` · ${pdf.pages} page${pdf.pages === 1 ? '' : 's'}` : ''
  const head = `PDF ready: ${pdf.path} (${fmtBytes(pdf.bytes.length)}${pages}, rendered in ${(pdf.ms / 1000).toFixed(1)}s).`
  if (args.send === false || !ctx.onFile) return say(`${head} Not sent (send=false).`)
  const d = await ctx.onFile({ name, mime: 'application/pdf', bytes: pdf.bytes, path: pdf.path })
  return say(`${head} ${d.note}`, !d.ok)
}

/** send_file: an existing file on the Mac → the owner's phone. */
export async function sendFileTool(args: { path: string }, ctx: Pick<RunContext, 'cwd' | 'onFile'>): Promise<ToolResult> {
  const raw = (args.path ?? '').trim()
  if (!raw) return say('send_file needs a `path`.', true)
  const abs = isAbsolute(raw) ? raw : resolve(ctx.cwd, raw)
  let size: number
  try {
    const st = statSync(abs)
    if (!st.isFile()) return say(`${abs} is not a file.`, true)
    size = st.size
  } catch {
    return say(`No such file: ${abs}`, true)
  }
  if (size === 0) return say(`${abs} is empty.`, true)
  if (size > MAX_SEND_FILE_SIZE) return say(`Files are limited to ${Math.floor(MAX_SEND_FILE_SIZE / (1024 * 1024))} MB; ${basename(abs)} is ${fmtBytes(size)}.`, true)
  if (!ctx.onFile) return say('This agent has no file lane to the phone.', true)
  const bytes = new Uint8Array(readFileSync(abs))
  const d = await ctx.onFile({ name: basename(abs), mime: guessMime(basename(abs)), bytes, path: abs })
  return say(d.note, !d.ok)
}

/** The slice of a raw Anthropic stream event the live card needs. */
interface StreamEventish {
  type?: string
  delta?: { type?: string; text?: string; thinking?: string }
}

interface Turn {
  task: Task
  t0: number
  resolve: (r: RunResult) => void
}

type Sdk = typeof import('@anthropic-ai/claude-agent-sdk')

let sdkPromise: Promise<Sdk> | null = null
function loadSdk(): Promise<Sdk> {
  sdkPromise ??= import(/* @vite-ignore */ SDK_SPECIFIER) as Promise<Sdk>
  return sdkPromise
}

export class SdkRunner implements ClaudeRunner {
  private convos = new Map<string, LiveConvo>()

  run(task: Task, ctx: RunContext): { handle: RunHandle; done: Promise<RunResult> } {
    let convo: LiveConvo | null = null
    const handle: RunHandle = {
      interrupt: () => convo?.interrupt(),
      steer: (text: string) => convo?.steer(text),
      setMode: (mode: string) => convo?.setMode(mode),
    }
    const done = this.exec(task, ctx, (c) => (convo = c)).catch(
      (e): RunResult => ({ ok: false, result: `Runner error: ${(e as Error).message}`, durationMs: 0 }),
    )
    return { handle, done }
  }

  dispose(key: string): void {
    this.convos.get(key)?.kill()
    this.convos.delete(key)
  }

  private async exec(task: Task, ctx: RunContext, bind: (c: LiveConvo) => void): Promise<RunResult> {
    let sdk: Sdk
    try {
      sdk = await loadSdk()
    } catch {
      return { ok: false, result: `Claude Agent SDK not installed. On the Mac run:  npm i ${SDK_SPECIFIER}`, durationMs: 0 }
    }
    let convo = this.convos.get(ctx.key)
    if (convo?.dead) {
      this.convos.delete(ctx.key)
      convo = undefined
    }
    if (!convo) {
      convo = new LiveConvo(sdk, ctx, task, () => this.dispose(ctx.key))
      this.convos.set(ctx.key, convo)
      bind(convo)
    } else {
      bind(convo) // before align: an early Stop must reach the live process
      await convo.align(task, ctx)
      if (convo.dead) {
        // died between tasks (or during align) — one respawn, resuming context
        this.convos.delete(ctx.key)
        convo = new LiveConvo(sdk, ctx, task, () => this.dispose(ctx.key))
        this.convos.set(ctx.key, convo)
        bind(convo)
      }
    }
    return convo.runTask(task, ctx)
  }
}

/** One live Claude conversation (process + open input stream + accumulated
 *  context), shared by every task an agent runs until idle-released. */
class LiveConvo {
  dead = false
  private query: Query
  private ctx: RunContext
  private turn: Turn | null = null
  private pending: SDKUserMessage[] = []
  private wakeInput: (() => void) | null = null
  private abort = new AbortController()
  private idleTimer: ReturnType<typeof setTimeout> | null = null
  private killed = false

  // what the live process currently runs with (aligned between tasks)
  private model: string
  private mode: string
  private effort: string | undefined
  /** canonical cwd for path display — the CLI reports /private/var/… where the
   *  config said /var/… (macOS symlinks), and tool lines should relativize */
  private realCwd: string

  // the live card's accumulating state
  private text = ''
  // the reasoning tail (thinking_delta), reset when a visible response lands
  private thinking = ''
  /** the turn's last COMPLETED assistant text block — the would-be answer,
   *  kept because the CLI's result string arrives EMPTY whenever the turn's
   *  final message ended in a tool call (a trailing todo tick is enough) */
  private lastText = ''
  private tools: { id: string; name: string; line: string; state: 'run' | 'ok' | 'err'; at: number }[] = []
  private todos: { text: string; state: string }[] = []
  private liveTimer: ReturnType<typeof setTimeout> | null = null
  private liveDirty = false
  /** background work the CLI reports live (a `run_in_background` Bash, a
   *  backgrounded agent) — a level signal with replace semantics, per process */
  private bgTasks = 0

  constructor(
    sdk: Sdk,
    ctx: RunContext,
    task: Task,
    private release: () => void,
  ) {
    this.ctx = ctx
    this.model = task.model
    this.mode = ctx.permissionMode
    this.effort = ctx.effort
    try {
      this.realCwd = realpathSync(ctx.cwd)
    } catch {
      this.realCwd = ctx.cwd
    }
    const options: Options = {
      cwd: ctx.cwd,
      model: task.model,
      permissionMode: ctx.permissionMode as PermissionMode,
      env: spawnEnv(process.env),
      ...(ctx.effort ? { effort: ctx.effort as EffortLevel } : {}),
      ...(ctx.resumeSessionId ? { resume: ctx.resumeSessionId } : {}),
      includePartialMessages: true,
      abortController: this.abort,
      systemPrompt: { type: 'preset', preset: 'claude_code', append: SYSTEM_APPEND },
      stderr: () => {}, // CLI debug noise; real failures surface as results/errors
      canUseTool: (toolName, input, opts) => this.onCanUse(toolName, input, opts?.title),
      // The bridge's own tools ride an in-process MCP server: make_pdf /
      // send_file hand the owner a file through the engine's lane (ctx.onFile —
      // read at CALL time, so a warm conversation's later tasks use their own
      // ctx). They only ever reach the paired phone, so policy.ts auto-approves
      // the `mcp__carrier__` prefix through canUseTool like any other tool
      // (NOT via allowedTools: a bare allow-list entry shadows the callback
      // entirely and the SDK warns on every spawn); alwaysLoad keeps them out
      // of deferred tool search, where a "make me a PDF" turn would never find
      // them.
      mcpServers: { carrier: this.carrierTools(sdk) },
    }
    this.query = sdk.query({ prompt: this.input(), options })
    void this.pump()
  }

  private carrierTools(sdk: Sdk): ReturnType<Sdk['createSdkMcpServer']> {
    const ctx = (): RunContext => this.ctx
    return sdk.createSdkMcpServer({
      name: 'carrier',
      version: '1.0.0',
      instructions: CARRIER_TOOLS_INSTRUCTIONS,
      alwaysLoad: true,
      tools: [
        sdk.tool(
          'make_pdf',
          MAKE_PDF_DESCRIPTION,
          {
            name: z.string().min(1).max(200).describe('File name for the PDF, e.g. "cor-mesh-explainer" (.pdf is added)'),
            html: z.string().max(4_000_000).optional().describe('The complete HTML document to render (preferred)'),
            html_path: z.string().optional().describe('Path to an HTML file instead of `html`'),
            format: z.enum(['A4', 'Letter']).optional().describe('Paper size, default A4 (a CSS @page size wins)'),
            landscape: z.boolean().optional(),
            margin: z.string().optional().describe('One CSS length for all margins, e.g. "16mm" (a CSS @page margin wins)'),
            allow_network: z.boolean().optional().describe('Let the page load http(s) resources; default false (offline render)'),
            send: z.boolean().optional().describe('Default true: deliver the PDF to the owner\'s phone after rendering'),
          },
          async (args) => makePdfTool(args, ctx()),
        ),
        sdk.tool(
          'send_file',
          SEND_FILE_DESCRIPTION,
          { path: z.string().min(1).describe('Path of the file on this Mac (relative to the working directory, or absolute)') },
          async (args) => sendFileTool(args, ctx()),
        ),
      ],
    })
  }

  // ---- task lifecycle ----

  /** Bring a WARM conversation onto this task's model/mode/effort (all three
   *  switch live; probe-proven). Best-effort: a failed switch falls back to
   *  whatever the process already runs with rather than blocking the task. */
  async align(task: Task, ctx: RunContext): Promise<void> {
    this.ctx = ctx
    if (task.model !== this.model) {
      await this.query.setModel(task.model).then(() => (this.model = task.model)).catch(() => {})
    }
    if (ctx.permissionMode !== this.mode) {
      await this.query.setPermissionMode(ctx.permissionMode as PermissionMode).then(() => (this.mode = ctx.permissionMode)).catch(() => {})
    }
    if (ctx.effort !== this.effort) {
      await this.query.applyFlagSettings({ effortLevel: (ctx.effort ?? null) as EffortLevel | null }).then(() => (this.effort = ctx.effort)).catch(() => {})
    }
  }

  runTask(task: Task, ctx: RunContext): Promise<RunResult> {
    this.ctx = ctx
    if (this.dead) {
      // the pump has already exited — a pushed message would never be read,
      // and the turn would hang the whole queue behind it
      return Promise.resolve({ ok: false, result: 'Claude Code stopped — sending again starts it fresh.', durationMs: 0 })
    }
    if (this.idleTimer) {
      clearTimeout(this.idleTimer)
      this.idleTimer = null
    }
    this.text = ''
    this.thinking = ''
    this.tools = []
    this.lastText = ''
    return new Promise<RunResult>((resolve) => {
      this.turn = { task, t0: Date.now(), resolve }
      this.push(task.text, task.images)
    })
  }

  steer(text: string): void {
    this.push(text)
  }

  interrupt(): void {
    void this.query.interrupt().catch(() => {})
  }

  setMode(mode: string): void {
    void this.query.setPermissionMode(mode as PermissionMode).then(() => (this.mode = mode)).catch(() => {})
  }

  /** Hard-release the process (agent closed / idle timeout / shutdown). */
  kill(): void {
    this.killed = true
    this.dead = true
    this.setBackground(0) // the background work goes with the process; say so
    if (this.idleTimer) clearTimeout(this.idleTimer)
    if (this.liveTimer) clearTimeout(this.liveTimer)
    try {
      this.abort.abort()
    } catch {
      /* already gone */
    }
  }

  // ---- input stream ----

  private push(text: string, images?: string[]): void {
    // Attached images ride the SAME user message as real vision blocks — the
    // model SEES the screenshot, no file paths, no tool round-trip. A missing
    // or over-size file degrades to text-only rather than failing the task.
    let content: string | Array<Record<string, unknown>> = text
    const blocks: Array<Record<string, unknown>> = []
    for (const p of images ?? []) {
      try {
        const bytes = readFileSync(p)
        if (bytes.length === 0 || bytes.length > 450_000) continue
        const ext = p.slice(p.lastIndexOf('.') + 1).toLowerCase()
        const mediaType = ext === 'png' ? 'image/png' : ext === 'webp' ? 'image/webp' : ext === 'gif' ? 'image/gif' : 'image/jpeg'
        blocks.push({ type: 'image', source: { type: 'base64', media_type: mediaType, data: bytes.toString('base64') } })
      } catch {
        /* file gone (restart cleanup) — text still runs */
      }
    }
    if (blocks.length) content = [...blocks, { type: 'text', text }]
    this.pending.push({ type: 'user', message: { role: 'user', content } as SDKUserMessage['message'], parent_tool_use_id: null })
    this.wakeInput?.()
    this.wakeInput = null
  }

  private async *input(): AsyncGenerator<SDKUserMessage> {
    for (;;) {
      while (this.pending.length) yield this.pending.shift()!
      await new Promise<void>((r) => (this.wakeInput = r))
    }
  }

  // ---- output pump ----

  private async pump(): Promise<void> {
    try {
      for await (const msg of this.query as AsyncIterable<SDKMessage>) {
        this.onMessage(msg)
      }
    } catch (e) {
      if (!this.killed && this.turn) {
        const t = this.turn
        this.turn = null
        t.resolve({ ok: false, result: (e as Error).message || 'Claude Code stopped unexpectedly.', durationMs: Date.now() - t.t0 })
      }
    }
    this.dead = true
    this.setBackground(0) // …same when the process exits on its own
    // stream closed under a live task (process exited without a result)
    if (this.turn) {
      const t = this.turn
      this.turn = null
      t.resolve({ ok: false, result: 'Claude Code exited before finishing.', durationMs: Date.now() - t.t0 })
    }
  }

  private onMessage(msg: SDKMessage): void {
    switch (msg.type) {
      case 'system':
        if (msg.subtype === 'init' && msg.session_id) this.ctx.onSessionId(String(msg.session_id))
        else if (msg.subtype === 'background_tasks_changed') this.setBackground(msg.tasks.length)
        return
      case 'stream_event': {
        if (msg.parent_tool_use_id) return // subagent chatter
        const ev = msg.event as StreamEventish
        if (ev?.type === 'content_block_delta' && ev.delta?.type === 'text_delta' && ev.delta.text) {
          this.text = (this.text + ev.delta.text).slice(-LIVE_TEXT_TAIL)
          this.markLive()
        } else if (ev?.type === 'content_block_delta' && ev.delta?.type === 'thinking_delta' && ev.delta.thinking) {
          // The reasoning as it streams — Activity-view only, opt-in to read.
          this.thinking = (this.thinking + ev.delta.thinking).slice(-LIVE_THINK_TAIL)
          this.markLive()
        }
        return
      }
      case 'assistant': {
        if (msg.parent_tool_use_id) return
        const content = (msg.message?.content ?? []) as Array<{ type?: string; text?: string; id?: string; name?: string; input?: Record<string, unknown> }>
        for (const block of content) {
          if (block.type === 'text' && block.text) {
            // a COMPLETED paragraph: it becomes a durable chat message, so the
            // live tail resets rather than repeating what the chat now shows
            if (this.ctx.progress === 'all' && block.text.trim()) this.ctx.onProgress(block.text)
            if (block.text.trim()) this.lastText = block.text
            this.text = ''
            this.thinking = '' // a visible answer landed — the reasoning behind it is spent
            this.markLive(true)
          } else if (block.type === 'tool_use' && block.name) {
            const input = block.input ?? {}
            if (block.name === 'TodoWrite') {
              this.todos = todoSnapshot(input)
            } else {
              this.tools.push({ id: String(block.id ?? ''), name: block.name, line: toolLine(block.name, input, this.realCwd), state: 'run', at: Date.now() })
              if (this.tools.length > LIVE_TOOLS_KEPT * 2) this.tools.splice(0, this.tools.length - LIVE_TOOLS_KEPT)
            }
            this.markLive(true)
          }
        }
        return
      }
      case 'user': {
        // tool results ride user messages; flip the matching line's state
        const content = msg.message?.content
        if (!Array.isArray(content)) return
        let touched = false
        for (const block of content as Array<{ type?: string; tool_use_id?: string; is_error?: boolean }>) {
          if (block.type !== 'tool_result' || !block.tool_use_id) continue
          const tool = this.tools.find((t) => t.id === block.tool_use_id && t.state === 'run')
          if (tool) {
            tool.state = block.is_error ? 'err' : 'ok'
            touched = true
          }
        }
        if (touched) this.markLive(true)
        return
      }
      case 'result': {
        // A turn the model never ran cannot be the answer to anything the owner
        // asked (see isPhantomResult): keep waiting for the one that is.
        if (isPhantomResult(msg)) return
        const t = this.turn
        this.turn = null
        this.text = ''
        this.thinking = ''
        this.flushLive() // last tool states, before the engine clears the card
        if (t) {
          const { ok, text } = turnResultText(msg, this.lastText, this.ctx.progress)
          const costUsd = typeof msg.total_cost_usd === 'number' ? msg.total_cost_usd : undefined
          t.resolve({ ok, result: text, ...(costUsd !== undefined ? { costUsd } : {}), durationMs: Date.now() - t.t0 })
        }
        this.armIdle()
        return
      }
      default:
        return // status/thinking/rate-limit/... — nothing the phone needs
    }
  }

  // ---- permissions ----

  private async onCanUse(toolName: string, input: Record<string, unknown>, title?: string): Promise<PermissionResult> {
    const ctx = this.ctx
    if (toolName === 'AskUserQuestion') {
      const rawQs = (input['questions'] as Array<Record<string, unknown>> | undefined) ?? []
      const qs: AskQuestion[] = rawQs.map((q) => ({
        q: String(q['question'] ?? 'Which?'),
        ...(q['header'] ? { header: String(q['header']) } : {}),
        ...(q['multiSelect'] ? { multi: true as const } : {}),
        options: ((q['options'] as Array<Record<string, unknown>> | undefined) ?? []).map((o) => ({
          label: String(o['label'] ?? ''),
          ...(o['description'] ? { desc: String(o['description']) } : {}),
        })),
      }))
      const answer = await ctx.onAsk(qs)
      const first = rawQs[0]
      const answers = first ? { [String(first['question'])]: answer } : {}
      return { behavior: 'allow', updatedInput: { ...input, answers } }
    }
    if (toolName === 'ExitPlanMode') {
      // THE PLAN REACHES THE PHONE FIRST. In quiet ('final') progress mode
      // nothing streamed precedes this call, so the owner used to get
      // "Approve the plan and start building?" with no plan in sight —
      // approving was a leap of faith, which is the whole complaint. The tool's
      // own input carries the finished markdown; hand it over as the plan
      // artifact, then ask.
      const plan = typeof input['plan'] === 'string' ? input['plan'].trim() : ''
      if (plan) ctx.onPlan?.(plan)
      // plan-mode exit reads as a decision, not a tool: approve = build it now
      const answer = await ctx.onAsk([{ q: 'Approve the plan and start building?', options: [{ label: 'Approve' }, { label: 'Keep planning' }] }])
      return /^(approve|yes|y|ok|okay|build|1)$/i.test(answer.trim())
        ? { behavior: 'allow', updatedInput: input }
        : { behavior: 'deny', message: answer.trim() || 'Keep planning' }
    }
    if (ctx.classify(toolName, input) === 'auto') return { behavior: 'allow', updatedInput: input }
    // the CLI hands us its own prompt sentence ("Claude wants to …") — use it
    const q = title && title.length <= 500 ? title : describeTool(toolName, input)
    const answer = await ctx.onAsk([{ q, options: [{ label: 'Allow' }, { label: 'Deny' }] }])
    const yes = /^(allow|yes|y|ok|okay|approve|1)$/i.test(answer.trim())
    return yes ? { behavior: 'allow', updatedInput: input } : { behavior: 'deny', message: answer.trim() || 'Denied from phone' }
  }

  // ---- live card ----

  /** Tool events flush immediately (sparse, state changes matter); text deltas
   *  coalesce on a short trailing timer so a fast stream stays ≤4 frames/s. */
  private markLive(immediate = false): void {
    this.liveDirty = true
    if (immediate) {
      this.flushLive()
      return
    }
    if (this.liveTimer) return
    this.liveTimer = setTimeout(() => this.flushLive(), LIVE_THROTTLE_MS)
  }

  private flushLive(): void {
    if (this.liveTimer) {
      clearTimeout(this.liveTimer)
      this.liveTimer = null
    }
    if (!this.liveDirty || !this.turn) return
    this.liveDirty = false
    this.ctx.onLive?.({
      ...(this.text.trim() ? { text: this.text.slice(-LIVE_TEXT_TAIL) } : {}),
      ...(this.thinking.trim() ? { thinking: this.thinking.slice(-LIVE_THINK_TAIL) } : {}),
      // `since` only on the OPEN calls: a finished line's start time says
      // nothing, and the phone reads its presence as "this is still running".
      tools: this.tools.slice(-LIVE_TOOLS_KEPT).map(({ name, line, state, at }) => ({ name, line, state, ...(state === 'run' ? { since: at } : {}) })),
      ...(this.todos.length ? { todos: this.todos } : {}),
    })
  }

  /** The live count of background tasks, announced onward whenever it moves.
   *  This is the ONE signal that keeps meaning something after the turn ends —
   *  a gate watch or a long build the agent started and promised to report on
   *  outlives its turn, and until it lands the agent is neither working nor
   *  done. Told once per change, so an idle process that never starts any is
   *  silent. */
  private setBackground(n: number): void {
    if (n === this.bgTasks) return
    this.bgTasks = n
    this.ctx.onBackground?.(n)
  }

  // ---- idle release ----

  private armIdle(): void {
    if (this.idleTimer) clearTimeout(this.idleTimer)
    const min = this.ctx.idleMinutes ?? IDLE_DEFAULT_MIN
    this.idleTimer = setTimeout(() => {
      if (this.turn) return
      // Background work dies with the process: a gate watch the agent started
      // and promised to report on was being killed here at the 15-minute mark,
      // and the next task then woke a CLI that greeted it with the orphan (the
      // phantom result above). Stay warm while any of it runs — the check comes
      // round again in another idle window; an agent close still kills outright.
      if (this.bgTasks > 0) return this.armIdle()
      this.release() // release() kill()s us; resume revives context
    }, Math.max(1, min) * 60_000)
  }
}

/** The spawned CLI's environment: everything the bridge runs with (PATH to
 *  find node/rg, HOME for ~/.claude, Keychain context), plus the raised Bash
 *  timeouts — `options.env` REPLACES the child's environment wholesale, so the
 *  spread is load-bearing. Explicit operator values win over our defaults.
 *  Pure and exported for tests. */
export function spawnEnv(base: NodeJS.ProcessEnv): Record<string, string | undefined> {
  return {
    ...base,
    BASH_DEFAULT_TIMEOUT_MS: base['BASH_DEFAULT_TIMEOUT_MS'] ?? String(BASH_DEFAULT_TIMEOUT_MS),
    BASH_MAX_TIMEOUT_MS: base['BASH_MAX_TIMEOUT_MS'] ?? String(BASH_MAX_TIMEOUT_MS),
  }
}

/** The chat line a finished turn resolves to (the phone's "✅ …" message).
 *  On success the CLI's own `result` string is preferred — but it is EMPTY
 *  whenever the turn's LAST assistant message ended in a tool call (a trailing
 *  TodoWrite tick is enough), and in quiet ('final') progress mode none of the
 *  streamed text ever reached the chat, so an empty result used to collapse a
 *  real answer into a bare "✅ Done.". Fall back to the last completed text
 *  block the turn produced: the actual answer. In 'all' mode that text already
 *  reached the chat as its own message, so the bare marker stays honest there.
 *  Pure and exported for tests. */
export function turnResultText(
  msg: { subtype: string; is_error?: boolean; result?: unknown; errors?: unknown[] },
  lastText: string,
  progress: 'all' | 'final',
): { ok: boolean; text: string } {
  const ok = !msg.is_error && msg.subtype === 'success'
  if (msg.subtype !== 'success') {
    const errs = (msg.errors ?? []).filter(Boolean).join('; ')
    return { ok, text: errs || msg.subtype.replace(/^error_/, '').replace(/_/g, ' ') }
  }
  if (typeof msg.result === 'string' && msg.result.trim()) return { ok, text: msg.result }
  // only a CLEAN finish may wear the streamed answer — an error-flavored
  // success (interrupt) stays an honest "Stopped."
  const answer = ok && progress === 'final' ? lastText.trim() : ''
  return { ok, text: answer || (ok ? 'Done.' : 'Stopped.') }
}

/** A `result` that answers NOTHING the owner asked. The CLI files exactly one
 *  result per turn — except on RESUME: a process that died with a background
 *  task still running (a CI watch, a long build) finds the orphan on its way
 *  up, files a synthetic "stopped" notification as a turn of its own, and ends
 *  that turn at once — no model call (`num_turns` 0), empty text — BEFORE the
 *  prompt that woke it is answered. Taken at face value it resolved the
 *  owner's task as a bare "✅ Done." and the real answer, arriving next, landed
 *  on whatever task came after (or on nobody), so "send it again" worked and
 *  the first ask evaporated. Proven by probe (.context/probe, 2026-08-23).
 *  Pure and exported for tests. */
export function isPhantomResult(msg: { subtype: string; is_error?: boolean; num_turns?: number; result?: unknown }): boolean {
  return msg.subtype === 'success' && !msg.is_error && msg.num_turns === 0 && !(typeof msg.result === 'string' && msg.result.trim())
}

function describeTool(toolName: string, input: Record<string, unknown>): string {
  if (toolName === 'Bash' && typeof input['command'] === 'string') return `Run \`${(input['command'] as string).slice(0, 300)}\` ?`
  const fp = input['file_path'] ?? input['path']
  if (typeof fp === 'string') return `Allow ${toolName} on ${fp} ?`
  return `Allow ${toolName} ?`
}
