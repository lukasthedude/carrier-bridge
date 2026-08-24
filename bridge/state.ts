// Durable host state: the host identity keypair (identity.json, 0600 — it IS the
// account), the pinned owner, and the AGENT REGISTRY (host.json) — each agent is
// its own keypair + worktree + Claude session + task queue. One host, many
// agents (Conductor-style).

import { existsSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { fromB64u, generateIdentity, identityFromPrivateKey, toB64u, type Identity } from '../src/crypto'
import { JsonStore } from './persist'

export type TaskState = 'queued' | 'running' | 'waiting' | 'done' | 'failed' | 'cancelled'

export interface Task {
  /** the owner's original msg id — lets the phone tie status to its bubble */
  id: string
  text: string
  project: string
  model: string
  state: TaskState
  createdTs: number
  /** short label for the phone's queue/status (first line, trimmed) */
  title: string
  /** attached images (absolute paths under the bridge's attach dir) — they
   *  join the prompt as vision blocks and are deleted when the task ends */
  images?: string[]
}

/** The persistence surface the Engine needs — AgentState satisfies it. */
export interface EngineState {
  /** stable identity for this agent's live Claude conversation (runner key) */
  readonly key: string
  queue: Task[]
  session(project: string): string | undefined
  setSession(project: string, id: string): void
  clearSession(project: string): void
  saveQueue(): void
  /** persisted per-agent preferences; undefined = the config/SDK default */
  readonly mode: string | undefined
  readonly effort: string | undefined
  readonly progress: string | undefined
  setPrefs(p: { mode?: string; effort?: string; progress?: string }): void
  /** duration history for the estimator */
  readonly durations: number[]
  noteDuration(ms: number): void
  /** the last few finished tasks (title/ok/at, newest first, ≤5) — rides
   *  a-status so the phone's CC tab can show "✓ shipped" lines */
  readonly recent: { title: string; ok: boolean; at: number }[]
  noteRecent(r: { title: string; ok: boolean; at: number }): void
  /** images received but not yet claimed by a task (paths, oldest first) */
  readonly pendingImages: string[]
  setPendingImages(paths: string[]): void
}

/** One agent in the fleet: its own identity, worktree, Claude session, queue. */
export interface AgentRecord {
  id: string
  /** agent public / private key (b64u) — its own Carrier identity */
  pk: string
  sk: string
  name: string
  project: string
  /** absolute working directory (a git worktree, or the project dir for attach) */
  cwd: string
  branch?: string
  /** true if we created a git worktree for it that should be removed on close */
  worktree?: boolean
  model: string
  /** Claude Code session id — from an attach, or captured on first run */
  sessionId?: string
  /** transcript backfill already sent to the phone (never resend on restart) */
  histSent?: boolean
  /** still wearing its placeholder name — the FIRST task's keywords become the
   *  real name (Conductor derives workspace titles the same way) */
  autoNamed?: true
  /** next a-hist offset — the backfill used 0..N-1; the live desktop tail
   *  continues from here so every forwarded turn gets a unique, replayable id */
  histOff?: number
  /** archived (Conductor-style): stopped, worktree removed, record kept */
  archived?: boolean
  /** when it was archived (ms) — the recency the roster budget prunes by once
   *  the fleet outgrows MAX_HOST_AGENTS (least recently archived goes first) */
  archivedAt?: number
  /** the owner has a stake in this agent from the PHONE — spawned it, opened it
   *  from the workspace browser, restored it, or sent it a task. A pinned agent
   *  is never swapped out by the live mirror window; a mirror-born agent nobody
   *  touched from the phone is (the desktop keeps it; the browser finds it). */
  pinned?: true
  /** last moment this agent was worked in (ms): a task from the phone, or the
   *  desktop writing its transcript. The live mirror window ranks by it. */
  activeAt?: number
  /** Conductor workspace id this agent MIRRORS (created by the desktop app);
   *  the workspace is the source of truth — close degrades to archive. */
  conductorWs?: string
  /** phone-born + Conductor-registered, and the running desktop hasn't been
   *  bounced for it yet — cleared when the catch-up relaunch is requested
   *  (once its session exists, so the bounced app opens ON the conversation) */
  needsBounce?: true
  /** permission mode override ('auto'|'default'|'plan'|…); unset = config default */
  mode?: string
  /** reasoning effort ('low'…'max'); unset = the SDK's model default */
  effort?: string
  /** chat verbosity ('all'|'final'); unset = config default */
  progress?: string
  /** recent completed task durations (ms, newest last, ≤8) — the "~4m left"
   *  estimate learns from these */
  durations?: number[]
  /** the last few finished tasks, newest first (≤5) — the status-board line */
  recent?: { title: string; ok: boolean; at: number }[]
  /** images received but not yet claimed by a task (attach-dir paths) */
  pendingImages?: string[]
  queue: Task[]
}

/** Ship-board preferences. `watch` is armed the first time the phone opens the
 *  board and never disarms: it is what lets the Mac keep an eye on a running
 *  gate (and ping when it lands) across restarts. `notify` is the ping itself,
 *  on unless the owner turns it off. ORDER AND REMOVAL are deliberately absent —
 *  they live on the phone, because they are how one phone likes to read the
 *  board, not a fact about this Mac. */
export interface CiPrefs {
  watch?: boolean
  notify?: boolean
  /** the gate babysitter — keep a red/stuck gate retrying (and hand a real red
   *  to the branch's agent) until it lands or a budget says stop. Default ON:
   *  the whole point is the 3am gate nobody is watching. */
  auto?: boolean
}

/** The owner's wake preferences (a-prefs). `wake` false = the phone's Agent-
 *  notifications switch is off: agents still send everything, mailboxed, but
 *  never ask the relay for a push. Host-level on purpose — it covers every
 *  agent, including ones minted long after the switch was flipped. */
export interface OwnerPrefs {
  wake?: boolean
}

/** The owner's linked-device roster (their dev-list, adopted from the PINNED
 *  identity only). This is what makes CC Remote multi-device: every agent and
 *  host frame fans to these pks alongside the owner, and frames FROM them are
 *  honored as the owner's — type on the phone, watch on the iPad, answer from
 *  either. Epoch-guarded like the PWA's own adoption; capped, and never allowed
 *  to contain the owner (the fan adds them separately). */
export interface OwnerDevices {
  epoch: number
  pks: string[]
}
export const MAX_OWNER_DEVICES = 8

interface HostPersisted {
  ownerPk: string | null
  agents: AgentRecord[]
  ci?: CiPrefs
  prefs?: OwnerPrefs
  ownerDevices?: OwnerDevices
  /** gate-babysitter fix rounds, per branch (see fixRounds) */
  ciFix?: Record<string, { n: number; at: number }>
}

export function taskTitle(text: string): string {
  const firstLine = text.split('\n')[0]?.trim() ?? ''
  return firstLine.length > 80 ? firstLine.slice(0, 79) + '…' : firstLine || '(task)'
}

export class HostState {
  readonly identity: Identity
  private s: HostPersisted
  private store: JsonStore<HostPersisted>

  constructor(dir: string) {
    this.identity = loadOrCreateIdentity(dir)
    this.store = new JsonStore<HostPersisted>(dir, 'host.json')
    this.s = this.store.load({ ownerPk: null, agents: [] })
    for (const a of this.s.agents) if (!a.queue) a.queue = []
    this.store.bind(() => this.s)
  }

  get ownerPk(): string | null {
    return this.s.ownerPk
  }
  setOwner(pk: string): void {
    this.s.ownerPk = pk
    this.store.flushSync()
  }
  clearOwner(): void {
    this.s.ownerPk = null
    this.s.agents = [] // a newly paired owner starts with an empty fleet
    this.s.ownerDevices = undefined // …and their own device roster
    this.store.flushSync()
  }

  /** Adopt the owner's dev-list. Same epoch discipline as the PWA: an older
   *  epoch is a stale mailbox copy and never rolls the roster back; equal is
   *  the repair re-offer of what we hold. Returns whether anything changed
   *  (the caller re-announces so a fresh device gets the fleet promptly). */
  adoptOwnerDevices(epoch: number, pks: string[]): boolean {
    if (!Number.isFinite(epoch) || epoch < 0) return false
    const cur = this.s.ownerDevices
    if (cur && epoch < cur.epoch) return false
    const clean = [...new Set(pks)].filter((pk) => pk && pk !== this.s.ownerPk).slice(0, MAX_OWNER_DEVICES)
    if (cur && epoch === cur.epoch && cur.pks.length === clean.length && cur.pks.every((pk, i) => pk === clean[i])) return false
    this.s.ownerDevices = { epoch, pks: clean }
    this.store.flushSync()
    return true
  }

  /** The extra devices every owner-directed frame fans to (never the owner). */
  ownerDevicePks(): string[] {
    return this.s.ownerDevices?.pks ?? []
  }

  get ci(): CiPrefs {
    return this.s.ci ?? {}
  }
  setCi(p: CiPrefs): void {
    const next = { ...this.ci, ...p }
    if (next.watch === this.ci.watch && next.notify === this.ci.notify && next.auto === this.ci.auto) return
    this.s.ci = next
    this.store.flushSync()
  }

  /** Per-branch fix-round counter for the gate babysitter — persisted so a
   *  bridge restart can't reset the budget and loop the same red for ever.
   *  Pruned by age on write; cleared when the branch's gate lands green. */
  fixRounds(key: string): number {
    return this.s.ciFix?.[key]?.n ?? 0
  }
  noteFixRound(key: string): void {
    const now = Date.now()
    const cur: Record<string, { n: number; at: number }> = {}
    for (const [k, v] of Object.entries(this.s.ciFix ?? {})) if (now - v.at < 3 * 24 * 60 * 60_000) cur[k] = v
    cur[key] = { n: (cur[key]?.n ?? 0) + 1, at: now }
    this.s.ciFix = cur
    this.store.flushSync()
  }
  clearFixRounds(key: string): void {
    if (!this.s.ciFix?.[key]) return
    delete this.s.ciFix[key]
    this.store.flushSync()
  }

  get prefs(): OwnerPrefs {
    return this.s.prefs ?? {}
  }
  setPrefs(p: OwnerPrefs): void {
    const next = { ...this.prefs, ...p }
    if (next.wake === this.prefs.wake) return
    this.s.prefs = next
    this.store.flushSync()
  }
  /** May an agent's message ask for a push? On unless the owner said otherwise. */
  wakeOn(): boolean {
    return this.prefs.wake !== false
  }

  get agents(): AgentRecord[] {
    return this.s.agents
  }
  addAgent(a: AgentRecord): void {
    this.s.agents.push(a)
    this.store.flushSync()
  }
  removeAgent(pk: string): void {
    this.s.agents = this.s.agents.filter((a) => a.pk !== pk)
    this.store.flushSync()
  }
  /** Keep the record (branch, session id, history of what it was) — just mark
   *  it archived so it never gets a runtime or a roster slot again. */
  archiveAgent(pk: string): void {
    const a = this.s.agents.find((x) => x.pk === pk)
    if (a) {
      a.archived = true
      a.archivedAt = Date.now()
      this.store.flushSync()
    }
  }

  save(): void {
    this.store.flushSync()
  }
  markDirty(): void {
    this.store.markDirty()
  }
}

/** EngineState over one AgentRecord, persisting through the host store. */
export class AgentState implements EngineState {
  constructor(
    private rec: AgentRecord,
    private host: HostState,
  ) {
    if (!rec.queue) rec.queue = []
  }
  get key(): string {
    return this.rec.id
  }
  get queue(): Task[] {
    return this.rec.queue
  }
  set queue(q: Task[]) {
    this.rec.queue = q
  }
  session(_project: string): string | undefined {
    return this.rec.sessionId
  }
  setSession(_project: string, id: string): void {
    this.rec.sessionId = id
    this.host.markDirty()
  }
  clearSession(_project: string): void {
    this.rec.sessionId = undefined
    this.host.markDirty()
  }
  get mode(): string | undefined {
    return this.rec.mode
  }
  get effort(): string | undefined {
    return this.rec.effort
  }
  get progress(): string | undefined {
    return this.rec.progress
  }
  setPrefs(p: { mode?: string; effort?: string; progress?: string }): void {
    if (p.mode !== undefined) this.rec.mode = p.mode
    if (p.effort !== undefined) this.rec.effort = p.effort
    if (p.progress !== undefined) this.rec.progress = p.progress
    this.host.save()
  }
  get durations(): number[] {
    return this.rec.durations ?? []
  }
  noteDuration(ms: number): void {
    this.rec.durations = [...(this.rec.durations ?? []), ms].slice(-8)
    this.host.markDirty()
  }
  get recent(): { title: string; ok: boolean; at: number }[] {
    return this.rec.recent ?? []
  }
  noteRecent(r: { title: string; ok: boolean; at: number }): void {
    this.rec.recent = [r, ...(this.rec.recent ?? [])].slice(0, 5)
    this.host.markDirty()
  }
  get pendingImages(): string[] {
    return this.rec.pendingImages ?? []
  }
  setPendingImages(paths: string[]): void {
    this.rec.pendingImages = paths.length ? paths : undefined
    this.host.markDirty()
  }
  saveQueue(): void {
    this.host.save()
  }
}

/** Derive the coarse agent state (idle|busy|waiting) for the roster from a queue. */
export function agentState(queue: Task[]): string {
  if (queue.some((t) => t.state === 'waiting')) return 'waiting'
  if (queue.some((t) => t.state === 'running' || t.state === 'queued')) return 'busy'
  return 'idle'
}

function loadOrCreateIdentity(dir: string): Identity {
  const path = join(dir, 'identity.json')
  if (existsSync(path)) {
    const j = JSON.parse(readFileSync(path, 'utf8')) as { privateKey: string }
    return identityFromPrivateKey(fromB64u(j.privateKey))
  }
  const id = generateIdentity()
  writeFileSync(
    path,
    JSON.stringify({ publicKey: toB64u(id.publicKey), privateKey: toB64u(id.privateKey) }, null, 2),
    { mode: 0o600 },
  )
  return id
}
