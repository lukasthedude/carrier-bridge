// The orchestration core: a FIFO task queue, the task state machine, the
// ask-back round-trip, model/cancel control, and live status emission. Wires the
// Carrier peer (chat I/O) to a ClaudeRunner (execution). Runner-agnostic.

import { mkdirSync, rmSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { fmtBytes } from './filewire'
import { fromB64u, randomBytes, toB64u } from '../src/crypto'
import { runHint, shortModel } from '../src/agentfmt'
import { projectCwd, type BridgeConfig } from './config'
import { HELP_TEXT, isCheckIn, parseCommand } from './commands'
import { estimateQueue, estimateRemaining, fmtDur } from './estimate'
import { buildDiff } from './gitdiff'
import { classifyTool } from './policy'
import type { AgentQuestion, CarrierPeer, PeerHandlers } from './peer'
import type { ClaudeRunner, LiveUpdate, RunContext, RunHandle } from './runner'
import { MAX_AGENT_QUEUE } from '../src/protocol'
import { taskTitle, type EngineState, type Task } from './state'

const TYPING_PULSE_MS = 4000
// The phone drops an agent snapshot it hasn't heard refreshed for 75s (net.ts
// AGENT_STATUS_TIMEOUT_MS) — so while a task runs, status + the live card are
// re-emitted on this beat even when nothing changed. Well under a third of the
// window: one lost frame must not blank the phone mid-task.
const HEARTBEAT_MS = 20_000
// The phone drops an agent's whole snapshot after AGENT_STATUS_TIMEOUT_MS (75s)
// of silence, and until now only a RUNNING agent beat — so an idle agent went
// quiet and the phone forgot its queue, its shipped log, even its model. Every
// surface built on that snapshot (the Summary sheet, the Activity page, the
// agent bar) then had nothing to draw. An idle beat is one small volatile frame
// well inside the window: it is dropped rather than queued while the phone is
// away, so it costs nothing when nobody is listening.
const IDLE_BEAT_MS = 30_000
// a-ctl is mailboxed (survives a brief drop), so a cancel older than this is
// treated as stale and ignored — it must not kill a task queued after it.
const CTL_STALE_MS = 90_000
// The in-chat progress bubble appears only once a task proves NON-TRIVIAL —
// a quick answer must not leave a "Working" bubble as litter. Env-tunable
// so the integration test doesn't wait out the real threshold.
const BUBBLE_AFTER_MS = Number(process.env['CARRIER_BRIDGE_BUBBLE_AFTER_MS']) || 20_000
// Where attached images land while they wait for their task (and while it
// runs). The decoded-size cap matches the wire's slice budget with margin.
const ATTACH_DIR = join(process.env['CARRIER_BRIDGE_DIR'] || join(homedir(), '.carrier-bridge'), 'attach')
// Where the documents an agent renders for the owner (make_pdf) are kept on the
// Mac — one folder per day, so "where is yesterday's PDF" has an answer. The
// phone gets its own copy over the file lane; this is the Mac's.
const FILES_DIR = process.env['CARRIER_BRIDGE_FILES_DIR'] || join(process.env['CARRIER_BRIDGE_DIR'] || join(homedir(), '.carrier-bridge'), 'files')
const MAX_IMG_BYTES = 400_000
// Most images allowed to wait for one task — the newest win; a phone spamming
// photos must not turn the next prompt into a 40-block vision request.
const MAX_PENDING_IMAGES = 4

interface PendingAsk {
  taskId: string
  resolve: (answer: string) => void
  reject: (err: Error) => void
}

interface Running {
  task: Task
  handle: RunHandle | null
}

export class Engine implements PeerHandlers {
  private currentModel: string
  private currentProject: string
  private currentMode: string
  private currentEffort: string | undefined
  private currentProgress: string | undefined
  private running: Running | null = null
  private pendingAsk: PendingAsk | null = null
  private typingTimer: ReturnType<typeof setInterval> | null = null
  private heartbeatTimer: ReturnType<typeof setInterval> | null = null
  private idleBeatTimer: ReturnType<typeof setInterval> | null = null
  private lastLive: { task: string; update: LiveUpdate } | null = null
  // The one self-editing progress message per long task: milestones (todos),
  // elapsed, and the honest "~left" — never a second bubble, never a push.
  private bubble: { id: string; lastText: string } | null = null
  private bubbleTimer: ReturnType<typeof setTimeout> | null = null
  private runStartedAt = 0
  private lastTodos: { text: string; state: string }[] = []
  private bootNote = ''
  /** the runtime around us wants to know when a run starts/ends (session tail)
   *  and when a task lands (first-task auto-naming) */
  events: { onRunStart?(): void; onRunEnd?(): void; onTaskAdded?(title: string): void } = {}
  /** the DESKTOP is driving this agent's session (tail activity) — the status
   *  shows busy even though our own queue is idle */
  externalBusy: (() => boolean) | null = null
  /** what CONDUCTOR has queued for this session. Ours and the desktop's are two
   *  separate queues that never merged, so a stack waiting on the Mac showed the
   *  phone nothing at all. Read-only: they are announced so they can be SEEN,
   *  never reordered or cancelled from here — the desktop owns them. */
  externalQueue: (() => { text: string; order: number }[]) | null = null

  /** Re-emit status on demand (the runtime pokes this while the desktop works,
   *  which also keeps the phone's 75s staleness clock fed). */
  poke(): void {
    this.emitStatus()
  }

  constructor(
    private peer: CarrierPeer,
    private runner: ClaudeRunner,
    private config: BridgeConfig,
    private state: EngineState,
  ) {
    this.currentModel = config.model
    this.currentProject = config.defaultProject
    this.currentMode = state.mode ?? config.permissionMode
    this.currentEffort = state.effort
    this.currentProgress = state.progress
    this.recoverOnBoot()
  }

  /** Drop tasks that were mid-run when we crashed (never auto-rerun side
   *  effects); remaining 'queued' tasks will run once we're connected. */
  private recoverOnBoot(): void {
    const interrupted = this.state.queue.filter((t) => t.state === 'running' || t.state === 'waiting')
    if (interrupted.length) {
      this.state.queue = this.state.queue.filter((t) => t.state !== 'running' && t.state !== 'waiting')
      this.bootNote = `⚠️ I restarted while working on ${interrupted.length} task${interrupted.length > 1 ? 's' : ''}. Send ${interrupted.length > 1 ? 'them' : 'it'} again if still needed.`
      this.state.saveQueue()
    }
  }

  start(): void {
    this.kick()
    // Keeps the phone's copy of this agent alive while it sits idle. The run
    // heartbeat is faster and carries the live card; this one only has to beat
    // often enough that the phone's staleness clock never fires on a Mac that
    // is plainly still here.
    this.idleBeatTimer = setInterval(() => this.emitStatus(), IDLE_BEAT_MS)
  }

  /** Stop the idle beat (bridge shutdown / agent close). */
  stop(): void {
    if (this.idleBeatTimer) clearInterval(this.idleBeatTimer)
    this.idleBeatTimer = null
    this.stopHeartbeat()
    this.stopTyping()
  }

  // ---- PeerHandlers ----

  onOwnerConnected(): void {
    if (this.bootNote) {
      this.peer.sendText(this.bootNote)
      this.bootNote = ''
    }
    this.emitStatus()
    this.kick()
  }

  onOwnerMessage(text: string, msgId: string): void {
    const cmd = parseCommand(text)
    // While waiting on a question, a non-command line IS the answer.
    if (this.pendingAsk && cmd.kind === 'task') {
      const p = this.pendingAsk
      this.pendingAsk = null
      p.resolve(text)
      return
    }
    // A status glance while a task runs ("any progress?", "you there?") is
    // answered from our own live state — NOT queued behind the run, and NOT
    // steered into it. The phone's ↪ button enqueues this message first, so
    // catching it here disarms that path too: the reply beats the steer, and
    // the never-queued task leaves nothing for the steer ctl to inject.
    if (this.running?.task.state === 'running' && cmd.kind === 'task' && isCheckIn(text)) {
      this.replyProgress()
      return
    }
    switch (cmd.kind) {
      case 'task':
        this.enqueue(msgId, text)
        return
      case 'queue':
        this.enqueue(msgId, cmd.text)
        return
      case 'status':
        this.emitStatus() // refresh the roster pill…
        this.replyProgress() // …and answer in the chat, where /status was typed
        return
      case 'model':
        this.handleModel(cmd.model)
        return
      case 'cancel':
        this.cancel(cmd.target)
        return
      case 'new': {
        this.state.clearSession(this.currentProject)
        this.peer.sendText(`🧠 Fresh session${this.currentProject ? ` for “${this.currentProject}”` : ''} — I’ve forgotten the earlier context.`)
        return
      }
      case 'project':
        this.handleProject(cmd.name)
        return
      case 'help':
        this.peer.sendText(HELP_TEXT)
        return
      case 'unknown':
        this.peer.sendText(`Unknown command /${cmd.name}.\n\n${HELP_TEXT}`)
        return
    }
  }

  /** In-flight image slices, keyed by image id. Volatile: a bridge restart
   *  drops a half-received image, and the phone's frames are mailboxed so the
   *  remaining slices re-deliver and simply start a fresh assembly. */
  private imgParts = new Map<string, { mime: string; name?: string; total: number; parts: (string | undefined)[]; got: number }>()

  onImage(img: { id: string; seq: number; total: number; mime: string; data: string; name?: string }): void {
    let asm = this.imgParts.get(img.id)
    if (!asm) {
      asm = { mime: img.mime, ...(img.name ? { name: img.name } : {}), total: img.total, parts: new Array<string | undefined>(img.total), got: 0 }
      this.imgParts.set(img.id, asm)
    }
    if (img.total !== asm.total || img.seq >= asm.total || asm.parts[img.seq] !== undefined) return // drift or redelivery — drop
    asm.parts[img.seq] = img.data
    asm.got++
    if (asm.got < asm.total) return
    this.imgParts.delete(img.id)
    try {
      const bytes = fromB64u(asm.parts.join(''))
      if (bytes.length === 0 || bytes.length > MAX_IMG_BYTES) return
      mkdirSync(ATTACH_DIR, { recursive: true })
      const ext = asm.mime === 'image/png' ? 'png' : asm.mime === 'image/webp' ? 'webp' : asm.mime === 'image/gif' ? 'gif' : 'jpg'
      // The task key joins the filename so parallel agents can't collide.
      const path = join(ATTACH_DIR, `${this.state.key}-${img.id.replace(/[^a-zA-Z0-9_-]/g, '')}.${ext}`)
      writeFileSync(path, bytes)
      const pending = [...this.state.pendingImages, path].slice(-MAX_PENDING_IMAGES)
      this.state.setPendingImages(pending)
      // Quiet ack (no push): the image is in hand and rides the next prompt.
      // One line either way now that the phone stages images INTO the send:
      // usually the prompt claims them milliseconds later, so "your next
      // message" would already be wrong by the time anyone reads it.
      this.peer.sendQuietText(pending.length === 1 ? '🖼 Image attached.' : `🖼 ${pending.length} images attached.`)
    } catch {
      /* a corrupt slice set is dropped; the phone still shows its local copy */
    }
  }

  onCtl(ctl: { model?: string; cancel?: string; sync?: true; mode?: string; effort?: string; progress?: string; move?: { id: string; to: number }; steer?: string; retext?: { id: string; text: string }; ts: number }): void {
    if (ctl.model) this.handleModel(ctl.model, true) // last-writer-wins; safe to apply anytime
    if (ctl.mode) this.handleMode(ctl.mode)
    if (ctl.effort) this.handleEffort(ctl.effort)
    if (ctl.progress) this.handleProgress(ctl.progress)
    if (ctl.move) this.moveTask(ctl.move)
    if (ctl.retext) this.retextTask(ctl.retext)
    // Stale-guard the destructive/one-shot verbs the same way as cancel: a
    // mailbox-delayed steer must not hijack a task queued long after it.
    if (ctl.steer && Date.now() - ctl.ts <= CTL_STALE_MS) this.steer(ctl.steer)
    if (ctl.cancel && Date.now() - ctl.ts <= CTL_STALE_MS) this.cancel(ctl.cancel)
    if (ctl.sync) this.emitStatus()
  }

  // ---- queue / lifecycle ----

  /** Queue a task from the RUNTIME itself (the gate babysitter): never routed
   *  through onOwnerMessage, so it can't be swallowed as the answer to a
   *  pending ask, and never mistaken for a check-in. */
  enqueueSystemTask(text: string): void {
    this.enqueue(`sit.${toB64u(randomBytes(6))}`, text)
  }

  private enqueue(id: string, text: string): void {
    const body = text.trim()
    if (!body) return
    if (this.state.queue.some((t) => t.id === id)) return // mailbox redelivery — no-op
    const active = this.state.queue.filter((t) => t.state === 'queued' || t.state === 'running' || t.state === 'waiting')
    if (active.length >= this.config.maxQueue) {
      this.peer.sendText(`📥 Queue is full (${this.config.maxQueue}). I’ll take more once I catch up.`)
      return
    }
    // Waiting images join THIS task's prompt as vision blocks and stop waiting.
    const images = this.state.pendingImages
    if (images.length) this.state.setPendingImages([])
    const task: Task = {
      id,
      text: body,
      project: this.currentProject,
      model: this.currentModel,
      state: 'queued',
      createdTs: Date.now(),
      title: taskTitle(body),
      ...(images.length ? { images } : {}),
    }
    this.state.queue.push(task)
    this.state.saveQueue() // persist BEFORE the relay is told we took custody
    // A "📥 Queued behind N tasks." receipt used to land here. It was the only
    // thing saying a task had been taken — but the phone now holds a queued
    // task OUT of the transcript until it starts (db.ts `held`) and shows it in
    // the queue panel instead, so the receipt was a bubble arriving for a task
    // whose own bubble was deliberately not there: exactly backwards. The
    // status this emits IS the receipt now.
    this.events.onTaskAdded?.(task.title)
    this.emitStatus()
    this.kick()
  }

  private kick(): void {
    if (this.running) return
    const next = this.state.queue.find((t) => t.state === 'queued')
    if (!next) return
    void this.run(next)
  }

  private async run(task: Task): Promise<void> {
    task.state = 'running'
    this.running = { task, handle: null }
    this.state.saveQueue()
    this.emitStatus()
    this.startTyping()
    this.startHeartbeat()
    this.events.onRunStart?.()
    this.runStartedAt = Date.now()
    this.lastTodos = []
    this.bubble = null
    if (this.bubbleTimer) clearTimeout(this.bubbleTimer)
    this.bubbleTimer = setTimeout(() => {
      this.bubbleTimer = null
      if (this.running?.task === task && (task.state as string) !== 'cancelled') {
        const text = this.renderProgress()
        const id = this.peer.sendQuietText(text)
        if (id) this.bubble = { id, lastText: text }
      }
    }, BUBBLE_AFTER_MS)

    const cwd = projectCwd(this.config, task.project)
    // 'auto' = the desktop's full-access feel: every tool call is allowed
    // without phoning home; only real questions (AskUserQuestion, the plan
    // approval) still come through — the runner routes those before classify.
    // The SDK itself runs in 'default' and our canUseTool answers instantly.
    const auto = this.currentMode === 'auto'
    const ctx: RunContext = {
      key: this.state.key,
      cwd,
      model: task.model,
      permissionMode: auto ? 'default' : this.currentMode,
      ...(this.currentEffort ? { effort: this.currentEffort } : {}),
      progress: this.currentProgress === 'final' || this.currentProgress === 'all' ? (this.currentProgress as 'final' | 'all') : this.config.progress,
      ...(this.state.session(task.project) ? { resumeSessionId: this.state.session(task.project) } : {}),
      ...(this.config.idleMinutes ? { idleMinutes: this.config.idleMinutes } : {}),
      onSessionId: (id) => this.state.setSession(task.project, id),
      onProgress: (t) => { if (t.trim()) this.peer.sendText(t) },
      onLive: (update) => {
        this.lastLive = { task: task.id, update }
        if (update.todos) {
          const before = todoSig(this.lastTodos)
          this.lastTodos = update.todos
          if (todoSig(update.todos) !== before) this.refreshBubble() // a milestone moved
        }
        this.peer.sendLive(task.id, update, this.liveTiming())
      },
      // Background work outlives the turn, so this arrives after the run is over
      // too — that is the state it exists to name. Re-announce on every move:
      // the phone only hears status on transitions, and one that never came
      // back would leave a row claiming to watch something that finished.
      onBackground: (n) => {
        if (n === this.bgTasks) return
        this.bgTasks = n
        this.emitStatus()
      },
      onAsk: (questions) => this.ask(task, questions),
      // The plan artifact rides QUIET (the ask right behind it carries the
      // wake) and tagged, so the phone draws the plan card.
      onPlan: (md) => void this.peer.sendPlan(md),
      classify: (tool, input) => (this.currentMode === 'auto' ? 'auto' : classifyTool(tool, input, cwd)),
      // The agent hands the owner a file (a PDF it rendered, a chart, a log):
      // it rides the ordinary file lane to the phone as a bubble in this chat.
      onFile: async (f) => {
        const r = this.peer.sendFile(f.bytes, f.name, f.mime)
        if ('error' in r) return { ok: false, note: `Could not send ${f.name}: ${r.error}` }
        return { ok: true, note: `Sent ${f.name} (${fmtBytes(f.bytes.length)}) to the owner's phone — it shows in this chat as a file.` }
      },
      filesDir: join(FILES_DIR, dayStamp()),
    }

    let ok = false
    let result = 'cancelled'
    try {
      const { handle, done } = this.runner.run(task, ctx)
      this.running.handle = handle
      const res = await done
      ok = res.ok
      result = res.result
    } catch (e) {
      ok = false
      result = (e as Error).message || 'failed'
    }

    this.stopTyping()
    this.stopHeartbeat()
    this.lastLive = null
    this.peer.sendLive(null) // fold the phone's live card
    // task.state may have been flipped to 'cancelled' by cancel() while we
    // awaited; read it widened so TS doesn't assume it's still 'running'.
    const wasCancelled = (task.state as string) === 'cancelled'
    // the progress bubble finalizes into a compact recap: duration + the
    // milestones as they ended — the durable "key points it worked through"
    if (this.bubbleTimer) {
      clearTimeout(this.bubbleTimer)
      this.bubbleTimer = null
    }
    // assert the field's declared type: TS can't see the assignment inside the
    // bubble-threshold closure and narrows the run()-start null right through
    const bubble = this.bubble as { id: string; lastText: string } | null
    if (bubble) {
      const dur = fmtDur(Date.now() - this.runStartedAt)
      const lines = this.lastTodos.map((td) => `${todoMark(td.state)} ${td.text}`)
      this.peer.sendEdit(bubble.id, [wasCancelled ? `⏹ Stopped after ${dur}` : `⏱ ${dur}`, ...lines].join('\n'))
      this.bubble = null
    }
    if (!wasCancelled && this.runStartedAt) this.state.noteDuration(Date.now() - this.runStartedAt)
    // The row's "✓ shipped" line + the Mac panel's Recent log: every finished
    // task (cancelled included — ⏹ is honest history) joins the short record.
    this.state.noteRecent({ title: task.title.slice(0, 80), ok: !wasCancelled && ok, at: Date.now() })
    // Attached images are spent: the prompt carried them; the files can go.
    for (const p of task.images ?? []) {
      try {
        rmSync(p, { force: true })
      } catch {
        /* already gone */
      }
    }
    this.removeTask(task.id)
    this.running = null
    this.pendingAsk = null
    this.events.onRunEnd?.()

    if (wasCancelled) {
      // the cancel path already sent a "cancelled" note
    } else if (ok) {
      // Just the result — no model/duration/cost footer (that's plumbing, not
      // conversation; the model already shows in the pill). The 'done' tag puts
      // the wake on this agent's own notification row (relay tag).
      this.peer.sendText(`✅ ${result}`, 'done')
    } else {
      this.peer.sendText(`❌ ${result}`, 'done')
    }
    this.emitStatus()
    this.kick()
  }

  /** Owner asked for the worktree diff. Best-effort and re-entrant safe — the
   *  builder is read-only, so racing a running task is fine (that's the point:
   *  reviewing changes WHILE Claude works). */
  onDiffReq(): void {
    const cwd = projectCwd(this.config, this.currentProject)
    const base = this.config.projects[this.currentProject]?.base
    void buildDiff(cwd, base)
      .then((d) => this.peer.sendDiff(d))
      .catch(() => this.peer.sendDiff({ files: [], clean: true }))
  }

  /** Ask the owner a question and resolve with their answer text (mapped from a
   *  number/label to the option label when possible). */
  private ask(task: Task, questions: AgentQuestion[]): Promise<string> {
    task.state = 'waiting'
    this.state.saveQueue()
    this.stopTyping()
    const askId = toB64u(randomBytes(6))
    const msgId = this.peer.sendText(renderQuestions(questions), 'ask') // wakes on this agent's own tag
    this.peer.sendAsk(askId, msgId || askId, questions)
    this.emitStatus()
    return new Promise<string>((resolve, reject) => {
      this.pendingAsk = { taskId: task.id, resolve, reject }
    }).then((answer) => {
      task.state = 'running'
      this.startTyping()
      this.emitStatus()
      return mapAnswer(answer, questions)
    })
  }

  private cancel(target?: string): void {
    const all = !target || target === 'all'
    // Drop queued tasks (all, or the one addressed).
    const before = this.state.queue.length
    this.state.queue = this.state.queue.filter((t) => {
      if (t.state !== 'queued') return true
      return all ? false : t.id !== target
    })
    let touched = this.state.queue.length !== before
    // Interrupt the running task if it's the target (or 'all'/unspecified).
    if (this.running && (all || target === undefined || this.running.task.id === target)) {
      this.running.task.state = 'cancelled'
      this.running.handle?.interrupt()
      if (this.pendingAsk) {
        const p = this.pendingAsk
        this.pendingAsk = null
        p.reject(new Error('cancelled'))
      }
      touched = true
    }
    this.state.saveQueue()
    this.peer.sendText(touched ? '🛑 Cancelled.' : 'Nothing to cancel.')
    this.emitStatus()
  }

  private handleModel(model: string | undefined, fromCtl = false): void {
    if (!model) {
      this.peer.sendText(`Models: ${this.config.models.join(', ')}\nCurrent: ${shortModel(this.currentModel)}`)
      return
    }
    if (model.length > 48) {
      this.peer.sendText('That model name looks too long.')
      return
    }
    this.currentModel = model
    if (!fromCtl) this.peer.sendText(`🔀 Model → ${shortModel(model)} (applies to your next task).`)
    this.emitStatus()
  }

  /** Reflect the model a DESKTOP-driven session is actually running under, read
   *  from its transcript (bridge/tail.ts). Our config default never knows what
   *  the Mac picked, so without this the phone header shows the default (Fable)
   *  for any Conductor/terminal session. Silent — no chat note, unlike the
   *  phone's /model switch — and it re-announces so the header updates at once. */
  setDesktopModel(model: string): void {
    if (!model || model === this.currentModel) return
    this.currentModel = model
    this.emitStatus()
  }

  /** Switch the permission mode ('auto' ↔ 'default' ↔ 'plan') — applies to the
   *  running task live (SDK setPermissionMode) AND to everything after;
   *  persisted. 'auto' is OUR mode (full access via classify); the live SDK
   *  process runs 'default' under it, so that's what a live switch sends. */
  private handleMode(mode: string): void {
    if (mode !== 'default' && mode !== 'plan' && mode !== 'acceptEdits' && mode !== 'auto') return // loose but bounded
    if (mode === this.currentMode) return
    this.currentMode = mode
    this.state.setPrefs({ mode })
    this.running?.handle?.setMode?.(mode === 'auto' ? 'default' : mode)
    this.emitStatus()
  }

  /** Set the reasoning effort — applies from the next task (a query option). */
  private handleEffort(effort: string): void {
    if (!['low', 'medium', 'high', 'xhigh', 'max'].includes(effort)) return
    if (effort === this.currentEffort) return
    this.currentEffort = effort
    this.state.setPrefs({ effort })
    this.emitStatus()
  }

  /** How chatty the chat is: 'all' forwards every intermediate note, 'final'
   *  keeps quiet until the result (the live card streams either way). */
  private handleProgress(progress: string): void {
    if (progress !== 'all' && progress !== 'final') return
    if (progress === this.currentProgress) return
    this.currentProgress = progress
    this.state.setPrefs({ progress })
    this.emitStatus()
  }

  /** Reorder a QUEUED task to index `to` among the queued (running/waiting
   *  tasks keep their place at the front). */
  private moveTask(move: { id: string; to: number }): void {
    const queued = this.state.queue.filter((t) => t.state === 'queued')
    const others = this.state.queue.filter((t) => t.state !== 'queued')
    const from = queued.findIndex((t) => t.id === move.id)
    if (from < 0) return
    const [task] = queued.splice(from, 1)
    queued.splice(Math.max(0, Math.min(move.to, queued.length)), 0, task!)
    this.state.queue = [...others, ...queued]
    this.state.saveQueue()
    this.emitStatus()
  }

  /** Rewrite a QUEUED task's prompt. Only queued: a running task's text has
   *  already been handed to the model, and a finished one is history — editing
   *  either would be a lie about what was asked. The title is re-derived, so
   *  the phone's row says the new thing the moment the status lands. */
  private retextTask(edit: { id: string; text: string }): void {
    const body = edit.text.trim()
    if (!body) return
    const task = this.state.queue.find((t) => t.id === edit.id && t.state === 'queued')
    if (!task) return
    task.text = body
    task.title = taskTitle(body)
    this.state.saveQueue()
    this.emitStatus()
  }

  /** Promote a queued task into the LIVE run: its text is injected into the
   *  running conversation as the next turn (Conductor-style steering). With
   *  nothing running (or a runner that can't steer) it degrades to run-next. */
  private steer(id: string): void {
    const task = this.state.queue.find((t) => t.id === id && t.state === 'queued')
    if (!task) return
    if (this.running && this.running.handle?.steer && (this.running.task.state as string) !== 'cancelled') {
      this.state.queue = this.state.queue.filter((t) => t.id !== id)
      this.state.saveQueue()
      this.running.handle.steer(task.text)
      this.peer.sendText(`↪️ Steering the current task: “${task.title}”`)
      this.emitStatus()
      return
    }
    this.moveTask({ id, to: 0 }) // nothing live to steer — make it next instead
  }

  private handleProject(name: string | undefined): void {
    const names = Object.keys(this.config.projects)
    if (!name) {
      this.peer.sendText(`Projects: ${names.join(', ') || '(none — set them in config.json)'}\nCurrent: ${this.currentProject || '(cwd)'}`)
      return
    }
    if (!this.config.projects[name]) {
      this.peer.sendText(`No project “${name}”. I have: ${names.join(', ') || '(none)'}`)
      return
    }
    this.currentProject = name
    this.peer.sendText(`📂 Project → ${name} (applies to your next task).`)
  }

  /** background tasks the live process is carrying (a gate watch, a long build);
   *  survives the turn that started them — see the onBackground hook above. */
  private bgTasks = 0

  private removeTask(id: string): void {
    this.state.queue = this.state.queue.filter((t) => t.id !== id)
    this.state.saveQueue()
  }

  private emitStatus(): void {
    const mine = this.state.queue
      .filter((t) => t.state === 'queued' || t.state === 'running' || t.state === 'waiting')
      .map((t) => ({ id: t.id, title: t.title, state: t.state }))
    // Conductor's own waiting rows ride along behind ours, marked `desktop` so
    // the phone can render them without offering controls that would do nothing.
    // `state` is a loose string on the wire, so this needs no protocol change.
    const desktop = (this.externalQueue?.() ?? []).map((q) => ({ id: `cond.${q.order}`, title: taskTitle(q.text), state: 'desktop' }))
    const queue = [...mine, ...desktop].slice(0, MAX_AGENT_QUEUE)
    const state = this.running ? (this.running.task.state === 'waiting' ? 'waiting' : 'busy') : this.externalBusy?.() ? 'busy' : 'idle'
    this.peer.sendStatus({
      state,
      model: this.currentModel,
      // A desktop session may run a model the config list never mentions; keep
      // the picker honest so the model actually in use is always selectable.
      models: this.config.models.includes(this.currentModel) ? this.config.models : [this.currentModel, ...this.config.models],
      queue,
      ...(this.state.recent.length ? { recent: this.state.recent } : {}),
      // `bypassPermissions` is 17 chars and the wire's loose-enum cap is 16 — sent
      // raw, the phone's decoder DROPS the field and the owner is shown "Ask before
      // risky" for an agent that will never ask anything. The short alias crosses.
      mode: this.currentMode === 'bypassPermissions' ? 'bypass' : this.currentMode,
      ...(this.currentEffort ? { effort: this.currentEffort } : {}),
      progress: this.currentProgress === 'final' || this.currentProgress === 'all' ? this.currentProgress : this.config.progress,
      // Sent whatever the state is — the phone decides what to draw with it, and
      // a busy agent that also has a gate watch running is still the truth.
      ...(this.bgTasks > 0 ? { bg: this.bgTasks } : {}),
    })
  }

  /** Answer a status glance ("any progress?", "/status") in words, PUSHED — the
   *  on-demand twin of the quiet progress bubble. Reads the same live state the
   *  bubble does, but leads with its own "still on it" header so it never reads
   *  as the ambient bubble, and it wakes the phone (the owner just asked). */
  private replyProgress(): void {
    const run = this.running
    if (run?.task.state === 'waiting') {
      this.peer.sendText(`⏸ Still waiting on your answer for “${run.task.title}”.`)
      return
    }
    if (run) {
      const elapsed = Date.now() - this.runStartedAt
      const done = this.lastTodos.filter((td) => isTodoDone(td.state)).length
      const eta = estimateRemaining(this.state.durations, elapsed, done, this.lastTodos.length)
      const queued = this.state.queue.filter((t) => t.state === 'queued').length
      const head = [
        `👀 Still on “${run.task.title}” — ${fmtDur(elapsed)} in`,
        ...(eta !== null ? [`~${fmtDur(eta)} left`] : []),
        ...(queued ? [`${queued} queued`] : []),
      ].join(' · ')
      const body = [...runLine(this.lastLive?.update.tools, Date.now()), ...this.lastTodos.map((td) => `${todoMark(td.state)} ${td.text}`)]
      this.peer.sendText([head, ...body].join('\n'))
      return
    }
    if (this.externalBusy?.()) {
      this.peer.sendText('💻 The desktop is driving this agent right now.')
      return
    }
    const queued = this.state.queue.filter((t) => t.state === 'queued').length
    const last = this.state.recent[0]
    const bits = [queued ? `📋 Idle · ${queued} queued` : '✅ Idle — nothing running']
    if (last) bits.push(`last: ${last.ok ? '✓' : '⚠️'} ${last.title}`)
    this.peer.sendText(bits.join(' · '))
  }

  private startTyping(): void {
    this.stopTyping()
    this.peer.sendTyping(true)
    this.typingTimer = setInterval(() => this.peer.sendTyping(true), TYPING_PULSE_MS)
  }
  private stopTyping(): void {
    if (this.typingTimer) {
      clearInterval(this.typingTimer)
      this.typingTimer = null
      this.peer.sendTyping(false)
    }
  }

  /** Re-emit status + the last live snapshot on a slow beat for the whole run
   *  (including 'waiting') so the phone's staleness clock never fires mid-task.
   *  The progress bubble refreshes here too — its elapsed line is rendered at
   *  minute granularity, so this edits the chat at most once a minute. */
  private startHeartbeat(): void {
    this.stopHeartbeat()
    this.heartbeatTimer = setInterval(() => {
      this.emitStatus()
      if (this.lastLive) this.peer.sendLive(this.lastLive.task, this.lastLive.update, this.liveTiming())
      this.refreshBubble()
    }, HEARTBEAT_MS)
  }

  /** The live card's clock: when the run started, and the honest remaining
   *  estimate as of NOW (absent when nothing credible can be said). */
  private liveTiming(): { started?: number; eta?: number } {
    if (!this.runStartedAt) return {}
    const done = this.lastTodos.filter((td) => isTodoDone(td.state)).length
    const eta = estimateRemaining(this.state.durations, Date.now() - this.runStartedAt, done, this.lastTodos.length)
    return { started: this.runStartedAt, ...(eta !== null ? { eta } : {}) }
  }

  /** Rewrite the bubble in place when its rendered text actually changed. */
  private refreshBubble(): void {
    if (!this.bubble) return
    const text = this.renderProgress()
    if (text === this.bubble.lastText) return
    this.bubble.lastText = text
    this.peer.sendEdit(this.bubble.id, text)
  }

  /** The bubble's body: one header line (state · elapsed · ~left · queue), the
   *  long command still running if there is one, then the milestones. Elapsed
   *  renders at minute granularity so the text — and therefore the edit stream —
   *  only moves when something meaningful did. */
  private renderProgress(): string {
    const elapsed = Date.now() - this.runStartedAt
    const done = this.lastTodos.filter((td) => isTodoDone(td.state)).length
    const eta = estimateRemaining(this.state.durations, elapsed, done, this.lastTodos.length)
    const queued = this.state.queue.filter((t) => t.state === 'queued').length
    const qEta = estimateQueue(this.state.durations, queued)
    const waiting = this.running?.task.state === 'waiting'
    const head = [
      waiting ? '⏸ Waiting for you' : `⚙️ Working — ${elapsed < 60_000 ? '<1m' : fmtDur(Math.floor(elapsed / 60_000) * 60_000)}`,
      ...(eta !== null && !waiting ? [`~${fmtDur(eta)} left`] : []),
      ...(qEta !== null ? [`+~${fmtDur(qEta)} queued`] : []),
    ].join(' · ')
    return [head, ...runLine(this.lastLive?.update.tools, Date.now()), ...this.lastTodos.map((td) => `${todoMark(td.state)} ${td.text}`)].join('\n')
  }
  private stopHeartbeat(): void {
    if (this.heartbeatTimer) {
      clearInterval(this.heartbeatTimer)
      this.heartbeatTimer = null
    }
  }
}

/** A minute or more into ONE tool call, the progress bubble names it: a test
 *  suite or a build puts nothing else in the chat while it runs, which is what
 *  made a working agent read as a finished one. Zero or one line, at minute
 *  granularity like the header — the bubble edits itself in place, and a
 *  second-by-second clock here would rewrite the chat on every heartbeat.
 *  Pure and exported for tests. */
export function runLine(tools: { name?: string; line: string; state: string; since?: number }[] | undefined, now: number): string[] {
  let oldest: { line: string; since: number } | null = null
  for (const tool of tools ?? []) {
    if (tool.state !== 'run' || !tool.since) continue
    if (!oldest || tool.since < oldest.since) oldest = { line: tool.line, since: tool.since }
  }
  if (!oldest || now - oldest.since < 60_000) return []
  const { kind, text } = runHint(oldest.line)
  const what = kind === 'tests' ? 'Running tests' : kind === 'checks' ? 'Running checks' : kind === 'install' ? 'Installing' : kind === 'build' ? 'Building' : 'Running'
  return [`⏳ ${what} — ${text} · ${fmtDur(Math.floor((now - oldest.since) / 60_000) * 60_000)}`]
}

/** YYYY-MM-DD in local time — the files folder's daily shelf. */
function dayStamp(): string {
  const d = new Date()
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`
}

const isTodoDone = (state: string): boolean => state === 'completed' || state === 'done'
const todoMark = (state: string): string => (isTodoDone(state) ? '✓' : state === 'in_progress' || state === 'active' ? '▸' : '·')
const todoSig = (todos: { text: string; state: string }[]): string => todos.map((td) => `${td.state}:${td.text}`).join('|')

/** A number, an exact/prefix label match, or free text → the chosen option label
 *  (or the raw text if it matches nothing). */
export function mapAnswer(answer: string, questions: AgentQuestion[]): string {
  const a = answer.trim()
  const opts = questions[0]?.options ?? []
  const n = Number.parseInt(a, 10)
  if (!Number.isNaN(n) && n >= 1 && n <= opts.length) return opts[n - 1]!.label
  const lower = a.toLowerCase()
  const exact = opts.find((o) => o.label.toLowerCase() === lower)
  if (exact) return exact.label
  const prefix = opts.find((o) => o.label.toLowerCase().startsWith(lower))
  if (prefix && lower.length >= 2) return prefix.label
  return answer
}

function renderQuestions(questions: AgentQuestion[]): string {
  if (questions.length === 1) {
    const q = questions[0]!
    const lines = [q.q, '', ...q.options.map((o, i) => `${i + 1}. ${o.label}${o.desc ? ` — ${o.desc}` : ''}`)]
    lines.push('', 'Reply with a number, or just type your answer.')
    return lines.join('\n')
  }
  const blocks = questions.map((q, qi) => {
    const opts = q.options.map((o, i) => `  ${i + 1}. ${o.label}${o.desc ? ` — ${o.desc}` : ''}`)
    return [`${qi + 1}) ${q.q}`, ...opts].join('\n')
  })
  return ['I have a few questions:', '', ...blocks, '', 'Answer in order, or type freely.'].join('\n')
}

