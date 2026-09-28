// The seam between the engine and "how a task actually runs". SdkRunner drives
// Claude Code; FakeRunner (runner-fake.ts) is a deterministic stub the tests use
// so CI never needs a Claude login. Everything the engine needs from a run is
// expressed here so the two implementations are interchangeable.

import type { Task } from './state'

export interface AskQuestion {
  q: string
  header?: string
  multi?: boolean
  options: { label: string; desc?: string }[]
}

/** A snapshot of the RUNNING turn for the phone's live card: the streaming tail
 *  of the assistant's current text, recent tool calls, and the todo list. The
 *  runner owns accumulation and sends whole snapshots (drop-tolerant). */
export interface LiveUpdate {
  text?: string
  /** the reasoning tail as it streams (thinking_delta) — Activity-view only. */
  thinking?: string
  /** `since` (ts) rides only the tools still in 'run': it is when that call
   *  started, so the phone can tick "Running tests · 6m" locally through the
   *  long silences a test suite or a build creates. */
  tools?: { name: string; line: string; state: 'run' | 'ok' | 'err'; since?: number }[]
  todos?: { text: string; state: string }[]
}

export interface RunContext {
  /** stable key for the agent this run belongs to — the SdkRunner keeps ONE
   *  live Claude conversation per key across tasks (Conductor-style). */
  key: string
  cwd: string
  model: string
  permissionMode: string
  /** reasoning effort ('low'…'max'); omitted = the SDK's model default */
  effort?: string
  progress: 'all' | 'final'
  resumeSessionId?: string
  /** minutes an idle live conversation is kept warm before its process is
   *  released (it resumes from the session file on the next task) */
  idleMinutes?: number
  /** the Claude session id, once known — persisted for conversational resume */
  onSessionId(id: string): void
  /** an intermediate note from Claude, forwarded to the chat when progress='all' */
  onProgress(text: string): void
  /** live-turn snapshot for the phone's activity card (volatile; may be dropped) */
  onLive?(update: LiveUpdate): void
  /** how many background tasks the live process is carrying, whenever it
   *  changes — a `run_in_background` Bash (a gate watch, a long build) or a
   *  backgrounded agent. Unlike everything else here this fires AFTER the turn
   *  ends too: that is the whole point of it, the state where the agent has
   *  stopped talking but is still watching something. Fires 0 when the process
   *  dies, so nothing can be left claiming work that went with it. */
  onBackground?(n: number): void
  /** ask the owner and resolve with their answer text; rejects if cancelled */
  onAsk(questions: AskQuestion[]): Promise<string>
  /** the agent finished a PLAN (plan mode's whole product): hand the markdown
   *  to the owner BEFORE the approval ask, so "Approve the plan?" never arrives
   *  with no plan in sight (quiet progress mode streamed nothing ahead of it) */
  onPlan?(md: string): void
  /** ask-on-risky verdict for a tool call */
  classify(toolName: string, input: Record<string, unknown>): 'auto' | 'ask'
  /** hand the owner a file — it lands in this chat on the phone as a normal
   *  file bubble (a PDF opens natively there). Resolves with what happened, in
   *  words the agent can repeat; never throws. */
  onFile?(file: OutboundFile): Promise<FileDelivery>
  /** where the agent's rendered documents (make_pdf) are written on the Mac */
  filesDir?: string
}

export interface OutboundFile {
  name: string
  mime: string
  bytes: Uint8Array
  /** the path on disk, when there is one (for the result line) */
  path?: string
}

export interface FileDelivery {
  ok: boolean
  /** one line for the tool result / the fake runner's reply */
  note: string
}

export interface RunResult {
  ok: boolean
  result: string
  costUsd?: number
  durationMs: number
}

export interface RunHandle {
  interrupt(): void
  /** inject another owner message into the LIVE run (steering); optional —
   *  the engine falls back to run-next when a runner can't steer */
  steer?(text: string): void
  /** switch the permission mode of the LIVE run (e.g. plan → default) */
  setMode?(mode: string): void
}

export interface ClaudeRunner {
  run(task: Task, ctx: RunContext): { handle: RunHandle; done: Promise<RunResult> }
  /** release any live conversation held for this key (agent closed / shutdown) */
  dispose?(key: string): void
}
