// The Carrier-protocol layer: one Carrier identity + relay socket. Decodes
// owner frames → handler callbacks, encodes replies. Generic enough to power
// BOTH a task agent (caps:['cc'], owner preset by the host) and the host control
// channel (caps:['cc','host'], pins its own owner, speaks a-host/a-spawn/…).

import { formatSafetyNumber, fromB64u, randomBytes, safetyNumber, toB64u, utf8Encode, type Identity } from '../src/crypto'
import { chunkCount, custodyPerCopyMax, decodeFrame, encodeFrame, MAX_AUTH_PROFILES, MAX_CI_JOBS, MAX_CI_RUNNERS, MAX_CI_RUNS, MAX_DIFF_FILES, MAX_HIST_ENTRIES, MAX_HOST_WS, MAX_LIVE_TEXT, MAX_LIVE_THINK, MAX_LIVE_TODOS, MAX_LIVE_TOOLS, MAX_SEND_FILE_SIZE, type CiRun, type CiRunner, type CiStats, type Inner } from '../src/protocol'
import { chunkText } from './chunk'
import { buildFileFrames, OutFileLedger, safeFileName, type OutFile } from './filewire'
import { BridgeRelay } from './relay'
import type { AskQuestion, LiveUpdate } from './runner'

// Presence-grade kinds: never mailboxed, and the relay layer coalesces/drops
// them while the socket is down (a reconnect must not replay stale snapshots).
// a-host is deliberately NOT here: the roster is what CLASSIFIES agents, and a
// phone that was closed when an agent first helloed must find the roster in
// its mailbox or the hello lands as a stranger's message request. It rides a
// STABLE custody id below, so the relay collapses offline copies to the newest
// — one roster waits, always the latest, never a stale stack.
const VOLATILE = new Set<string>(['typing', 'a-status', 'a-live', 'a-diff', 'a-usage', 'a-auth', 'a-ci', 'a-ws'])

// One canonical question shape, shared with the runner (which produces it).
export type AgentQuestion = AskQuestion

export interface PeerOpts {
  identity: Identity
  name: string
  relay: string
  signupCode: string
  private: boolean
  /** hello caps: ['cc'] for an agent, ['cc','host'] for the host. */
  caps?: string[]
  /** preset for agents (the host's owner); null ⇒ this peer pins its own owner. */
  ownerPk?: string | null
  /** shown in the agent's a-status (which worktree it runs in). */
  project?: string
  branch?: string
  /** the host persists the owner it pins here. */
  onOwnerPin?: (pk: string) => void
  onSignupGate: (code: string, msg: string) => void
  /** agents run silent; only the host narrates to the console. */
  quiet?: boolean
  /** read at SEND time: may this peer's messages ask the relay for a push?
   *  The owner's Agent-notifications switch (a-prefs, persisted on the host)
   *  rides in here for every agent peer; absent = always wake (the host). */
  wake?: () => boolean
  /** the owner's LINKED DEVICES (their dev-list, persisted on the host), read
   *  at send time: every owner-directed frame is sealed and sent once per
   *  device, and frames FROM any of them are honored as the owner's. This is
   *  the whole of CC Remote's multidevice story — the phone types, the iPad
   *  watches the same chat move, either answers. */
  ownerDevices?: () => string[]
  /** the owner's dev-list arrived (accepted from the PINNED identity only —
   *  a device must never rewrite the roster that authorizes it). */
  onDevList?: (epoch: number, pks: string[]) => void
}

export interface PeerHandlers {
  // agent role
  onOwnerMessage?(text: string, msgId: string): void
  onCtl?(ctl: { model?: string; cancel?: string; sync?: true; mode?: string; effort?: string; progress?: string; move?: { id: string; to: number }; steer?: string; retext?: { id: string; text: string }; ts: number }): void
  onOwnerConnected?(): void
  /** the owner asked for this agent's worktree diff (reply with sendDiff) */
  onDiffReq?(): void
  /** one slice of an attached image (reassembled by the engine; joins the next task) */
  onImage?(img: { id: string; seq: number; total: number; mime: string; data: string; name?: string }): void
  // host role
  onSpawn?(spawn: { project: string; branch?: string; attach?: string; ws?: string; mode?: string; progress?: string }): void
  onClose?(pk: string, archive?: boolean): void
  onRevive?(pk: string): void
  onList?(project: string): void
  /** the owner opened the workspace browser for a project (reply with sendWs) */
  onWsReq?(project: string): void
  /** the owner asked for the Claude plan's usage meters (reply with sendUsage) */
  onUsageReq?(): void
  /** the owner asked which Claude account the Mac is on (reply with sendAuth) */
  onAuthReq?(): void
  /** the owner drove the account flow: switch/add/code/cancel/remove */
  onAuthCtl?(ctl: { ts: number; op: 'switch' | 'add' | 'code' | 'cancel' | 'remove'; email?: string; code?: string }): void
  /** the owner opened the ship board (reply with sendCi) */
  onCiReq?(): void
  /** the owner acted on a board row: cancel / re-run / ping-me-when-it-lands */
  onCiCtl?(ctl: { ts: number; op: 'cancel' | 'rerun' | 'notify' | 'auto'; key?: string; on?: boolean }): void
  /** the owner's wake preferences (the Agent-notifications switch) */
  onPrefs?(p: { ts: number; wake: boolean }): void
}

/** May a frame of this kind ask the relay for a push? Only what the owner
 *  reads as a message (text, a file's bubble) — and only while the owner's
 *  Agent-notifications switch says wake. Pure and exported for tests. */
export function wantsWake(kind: string, wake: boolean): boolean {
  return (kind === 'msg' || kind === 'file-meta') && wake
}

/** What sendDiff puts on the wire (already clamped by the builder). */
export interface DiffPayload {
  base?: string
  files: { path: string; plus: number; minus: number; patch?: string; binary?: true }[]
  more?: number
  clean?: true
}

export class CarrierPeer {
  handlers: PeerHandlers | null = null
  readonly myPk: string
  private relay: BridgeRelay
  private identity: Identity
  private ownerPk: string | null
  /** files put on the wire, kept to answer the phone's `file-req` repairs */
  private outFiles = new OutFileLedger()

  constructor(private opts: PeerOpts) {
    this.identity = opts.identity
    this.myPk = toB64u(this.identity.publicKey)
    this.ownerPk = opts.ownerPk ?? null
    this.relay = new BridgeRelay(opts.relay, this.identity, opts.signupCode, opts.private, {
      onReady: () => this.onReady(),
      onFrame: (from, data) => this.onFrame(from, data),
      onSent: () => {},
      onSignupGate: (code, msg) => opts.onSignupGate(code, msg),
      onConnectionChange: (c) => { if (!opts.quiet) console.log(c ? '[relay] connected' : '[relay] disconnected — reconnecting…') },
    })
  }

  start(): void {
    this.relay.start()
  }
  stop(): void {
    this.relay.stop()
  }
  get owner(): string | null {
    return this.ownerPk
  }

  /** The HOST pinned an owner while this peer was already running (an agent
   *  spawned/adopted before the phone paired). Adopt it: without this, every
   *  send silently no-ops until the phone happens to hello this identity —
   *  which is exactly how the mirror's transcript backfills got burned. */
  adoptOwner(pk: string): void {
    if (this.ownerPk === pk) return
    this.ownerPk = pk
    this.sendInner(pk, this.hello()) // introduce ourselves so the phone classifies our caps
    this.handlers?.onOwnerConnected?.()
  }

  /** `${pk}.${b64u(name)}` — paste this into Carrier's "Add a friend". */
  chatCode(): string {
    return `${this.myPk}.${toB64u(utf8Encode(this.opts.name))}`
  }

  private hello(): Inner {
    return { kind: 'hello', name: this.opts.name, pk: this.myPk, caps: this.opts.caps ?? ['cc'] }
  }

  /** Everywhere the owner reads: the pinned identity plus their linked
   *  devices. Read per send, so a device linked mid-session starts receiving
   *  on the very next frame. */
  private ownerTargets(): string[] {
    if (!this.ownerPk) return []
    const extra = (this.opts.ownerDevices?.() ?? []).filter((pk) => pk !== this.ownerPk && pk !== this.myPk)
    return [this.ownerPk, ...extra]
  }

  /** Is this sender the owner — on any of their devices? */
  private isOwnerSender(from: string): boolean {
    return from === this.ownerPk || (this.opts.ownerDevices?.() ?? []).includes(from)
  }

  /** Seal + send one inner to every owner device. THE mirror: same custody id
   *  per target (mailboxes are per recipient), same wake flavor. */
  private fanOwner(inner: Inner, ccPush?: 'done' | 'ask'): void {
    for (const pk of this.ownerTargets()) this.sendInner(pk, inner, ccPush)
  }

  private onReady(): void {
    if (this.ownerPk) {
      this.fanOwner(this.hello()) // remind every device who we are + our caps
      this.handlers?.onOwnerConnected?.()
    }
  }

  /** Re-introduce this peer to every owner device NOW (the roster just grew:
   *  a fresh device classifies the chat the moment the hello lands, instead of
   *  waiting for the next reconnect). */
  refan(): void {
    if (this.ownerPk) this.fanOwner(this.hello())
  }

  private async onFrame(from: string, data: string): Promise<void> {
    let inner: Inner | null
    try {
      inner = decodeFrame(data, fromB64u(from), this.identity.privateKey)
    } catch {
      return // not for us / forged / noise
    }
    if (!inner) return

    if (!this.ownerPk) {
      // Unpaired (host only): the first genuine 1:1 hello becomes the owner.
      if (inner.kind === 'hello' && !inner.gid) {
        this.ownerPk = from
        this.opts.onOwnerPin?.(from)
        this.sendInner(from, this.hello())
        if (!this.opts.quiet) this.printSafety(from)
        this.handlers?.onOwnerConnected?.()
      }
      return
    }
    // Pinned to the OWNER — but the owner is a person with devices, not one
    // key: any pk in their adopted dev-list speaks with their voice (type on
    // the phone, answer from the iPad). Everyone else stays ignored.
    if (!this.isOwnerSender(from)) return

    switch (inner.kind) {
      case 'dev-list':
        // Only the pinned identity may (re)write the roster that authorizes
        // its devices — a device rewriting it could re-author itself in.
        if (from === this.ownerPk) this.opts.onDevList?.(inner.epoch, inner.devices.map((d) => d.pk))
        return
      case 'hello':
        this.sendInner(from, this.hello())
        this.handlers?.onOwnerConnected?.()
        return
      case 'msg':
        this.sendAck([inner.id], from)
        this.handlers?.onOwnerMessage?.(inner.text, inner.id)
        return
      case 'a-ctl':
        this.handlers?.onCtl?.({
          ts: inner.ts,
          ...(inner.model ? { model: inner.model } : {}),
          ...(inner.cancel ? { cancel: inner.cancel } : {}),
          ...(inner.sync ? { sync: true } : {}),
          ...(inner.mode ? { mode: inner.mode } : {}),
          ...(inner.effort ? { effort: inner.effort } : {}),
          ...(inner.progress ? { progress: inner.progress } : {}),
          ...(inner.move ? { move: inner.move } : {}),
          ...(inner.steer ? { steer: inner.steer } : {}),
          ...(inner.retext ? { retext: inner.retext } : {}),
        })
        return
      case 'a-spawn':
        this.handlers?.onSpawn?.({ project: inner.project, ...(inner.branch ? { branch: inner.branch } : {}), ...(inner.attach ? { attach: inner.attach } : {}), ...(inner.ws ? { ws: inner.ws } : {}), ...(inner.mode ? { mode: inner.mode } : {}), ...(inner.progress ? { progress: inner.progress } : {}) })
        return
      case 'a-ws-req':
        this.handlers?.onWsReq?.(inner.project)
        return
      case 'a-close':
        this.handlers?.onClose?.(inner.pk, inner.archive === true)
        return
      case 'a-revive':
        this.handlers?.onRevive?.(inner.pk)
        return
      case 'a-list':
        this.handlers?.onList?.(inner.project)
        return
      case 'a-diff-req':
        this.handlers?.onDiffReq?.()
        return
      case 'file-req':
        this.serveFileReq(from, inner.fid, inner.need)
        return
      case 'a-img':
        this.handlers?.onImage?.({ id: inner.id, seq: inner.seq, total: inner.total, mime: inner.mime, data: inner.data, ...(inner.name ? { name: inner.name } : {}) })
        return
      case 'a-usage-req':
        this.handlers?.onUsageReq?.()
        return
      case 'a-auth-req':
        this.handlers?.onAuthReq?.()
        return
      case 'a-auth-ctl':
        this.handlers?.onAuthCtl?.({ ts: inner.ts, op: inner.op, ...(inner.email ? { email: inner.email } : {}), ...(inner.code ? { code: inner.code } : {}) })
        return
      case 'a-ci-req':
        this.handlers?.onCiReq?.()
        return
      case 'a-prefs':
        this.handlers?.onPrefs?.({ ts: inner.ts, wake: inner.wake })
        return
      case 'a-ci-ctl':
        this.handlers?.onCiCtl?.({ ts: inner.ts, op: inner.op, ...(inner.key ? { key: inner.key } : {}), ...(inner.on !== undefined ? { on: inner.on } : {}) })
        return
      default:
        return
    }
  }

  // ---- send verbs (owner resolved internally) ----

  /** Send text to the owner, chunked to fit MAX_TEXT. Returns the first msg id.
   *  `ccPush` shapes the WAKE, not the message: it rides as a relay-visible tag
   *  like the zen-back one (no content, no name leaves the E2E envelope) and puts
   *  the banner on this agent's OWN notification tag, so two agents never collapse
   *  into one row. The words are "New message" either way — every banner but a
   *  call says that. Old relays ignore it and fall back to the generic wake. */
  sendText(text: string, ccPush?: 'done' | 'ask'): string {
    if (!this.ownerPk || !text.trim()) return ''
    let firstId = ''
    let ts = Date.now()
    for (const chunk of chunkText(text)) {
      if (!chunk) continue
      const id = toB64u(randomBytes(8))
      if (!firstId) firstId = id
      this.fanOwner({ kind: 'msg', id, ts, text: chunk }, firstId === id ? ccPush : undefined)
      ts += 1
    }
    return firstId
  }

  /** The agent's PLAN, as its own artifact: chunked like text but tagged so the
   *  phone renders the plan card instead of a prose bubble, and QUIET — the
   *  approval ask that follows right behind it carries the wake. */
  sendPlan(md: string): string {
    if (!this.ownerPk || !md.trim()) return ''
    let firstId = ''
    let ts = Date.now()
    for (const chunk of chunkText(md)) {
      if (!chunk) continue
      const id = toB64u(randomBytes(8))
      if (!firstId) firstId = id
      for (const pk of this.ownerTargets()) {
        try {
          this.relay.send(pk, encodeFrame({ kind: 'msg', id, ts, text: chunk, tag: 'plan' }, fromB64u(pk), this.identity.privateKey), { push: false, store: true, id })
        } catch {
          /* one bad target must not cost the others their copy */
        }
      }
      ts += 1
    }
    return firstId
  }

  /** A message that must NOT wake the phone — the progress bubble: it narrates
   *  a run the owner may well be asleep for. One un-chunked message (the
   *  bubble stays small by design); returns its id for later edits. */
  sendQuietText(text: string): string {
    if (!this.ownerPk || !text.trim()) return ''
    const id = toB64u(randomBytes(8))
    const ts = Date.now()
    for (const pk of this.ownerTargets()) {
      try {
        this.relay.send(pk, encodeFrame({ kind: 'msg', id, ts, text: text.slice(0, 4000) }, fromB64u(pk), this.identity.privateKey), { push: false, store: true, id })
      } catch {
        /* one bad target must not cost the others their copy */
      }
    }
    return id
  }

  /** Rewrite a prior message in place (the progress bubble's updates). The
   *  custody id is STABLE per target, so an offline phone's mailbox holds one
   *  edit — the newest — instead of a stack of ticks. */
  sendEdit(targetId: string, text: string): void {
    if (!this.ownerPk || !text.trim()) return
    const ts = Date.now()
    for (const pk of this.ownerTargets()) {
      try {
        this.relay.send(pk, encodeFrame({ kind: 'edit', id: targetId, ts, text: text.slice(0, 4000) }, fromB64u(pk), this.identity.privateKey), { push: false, store: true, id: `ed.${targetId.slice(0, 20)}` })
      } catch {
        /* one bad target must not cost the others their copy */
      }
    }
  }

  /** Hand the owner a FILE — a PDF the agent rendered, a chart, a log. It rides
   *  the ordinary file lane (filewire.ts): the meta is custody + pushed exactly
   *  like a message, the sealed chunks follow under deterministic custody ids,
   *  then `file-done`. The bytes stay in the ledger so a gap the phone reports
   *  (`file-req`) is re-served. Returns the message id the phone files the
   *  bubble under, or null with a reason the caller can repeat.
   *
   *  Custody sizing mirrors the PWA: a file the relay's per-recipient mailbox
   *  can hold whole streams NOW (it completes on the phone's next open with no
   *  rendezvous at all); a bigger one sends only the meta and lets the phone
   *  pull the bytes on `file-req` — streaming it blind would only evict its own
   *  meta out of the mailbox, and the bridge is always here to answer. */
  sendFile(bytes: Uint8Array, name: string, mime: string): { id: string; fid: string } | { error: string } {
    if (!this.ownerPk) return { error: 'No phone is paired with this agent yet.' }
    if (bytes.length === 0) return { error: 'The file is empty.' }
    if (bytes.length > MAX_SEND_FILE_SIZE) return { error: `Files are limited to ${Math.floor(MAX_SEND_FILE_SIZE / (1024 * 1024))} MB (this one is ${(bytes.length / (1024 * 1024)).toFixed(1)} MB).` }
    const file: OutFile = { fid: toB64u(randomBytes(16)), id: toB64u(randomBytes(8)), name: safeFileName(name), mime: mime || 'application/octet-stream', bytes, chunks: chunkCount(bytes.length), at: Date.now() }
    this.outFiles.add(file)
    // One transfer per device, same fid: each target's mailbox holds its own
    // sealed copy, and each device's repair asks come back here by fid.
    let delivered = 0
    for (const pk of this.ownerTargets()) {
      let frames: ReturnType<typeof buildFileFrames>
      try {
        frames = buildFileFrames(file, pk, this.identity.privateKey)
      } catch (e) {
        if (pk === this.ownerPk) return { error: (e as Error).message }
        continue // a device copy failing must not cost the owner theirs
      }
      this.sendInner(pk, frames.meta)
      if (bytes.length <= custodyPerCopyMax(this.relay.mailboxBytes ?? undefined)) {
        for (const c of frames.chunks) this.sendBinary(pk, c.frame, c.custodyId)
        this.sendInner(pk, frames.done)
      }
      delivered++
    }
    if (!delivered) return { error: 'Could not seal the file for any of your devices.' }
    return { id: file.id, fid: file.fid }
  }

  /** The phone's repair ask: re-serve the ranges from the ledger and close with
   *  `file-done`; a fid we no longer hold gets `file-gone` so its bubble can
   *  say so instead of spinning for ever. */
  private serveFileReq(from: string, fid: string, need: [number, number][]): void {
    if (!this.ownerPk) return
    const indexes = this.outFiles.ranges(fid, need)
    const file = this.outFiles.get(fid)
    if (!indexes || !file) {
      this.sendInner(from, { kind: 'file-gone', fid })
      return
    }
    let frames: ReturnType<typeof buildFileFrames>
    try {
      // sealed for the ASKER — with the fan, either of the owner's devices may
      // be the one with the gap
      frames = buildFileFrames(file, from, this.identity.privateKey, indexes)
    } catch {
      return
    }
    for (const c of frames.chunks) this.sendBinary(from, c.frame, c.custodyId)
    this.sendInner(from, frames.done)
  }

  /** One sealed chunk frame: binary on the relay, mailboxed (never pushed)
   *  under its deterministic custody id — a re-served chunk replaces the held
   *  copy instead of stacking. */
  private sendBinary(to: string, frame: Uint8Array, custodyId: string): void {
    this.relay.send(to, toB64u(frame), { push: false, store: true, id: custodyId, bin: true })
  }

  sendStatus(status: { state: string; model: string; models: string[]; queue: { id: string; title: string; state: string }[]; recent?: { title: string; ok: boolean; at: number }[]; mode?: string; effort?: string; progress?: string; bg?: number }): void {
    if (!this.ownerPk) return
    this.fanOwner({
      kind: 'a-status',
      ts: Date.now(),
      ...status,
      ...(this.opts.project ? { project: this.opts.project } : {}),
      ...(this.opts.branch ? { branch: this.opts.branch } : {}),
    })
  }

  sendAsk(ask: string, msgId: string, questions: AgentQuestion[]): void {
    if (!this.ownerPk) return
    const clamped: AgentQuestion[] = questions.slice(0, 4).map((q) => ({
      q: q.q.slice(0, 500),
      ...(q.header ? { header: q.header.slice(0, 16) } : {}),
      ...(q.multi ? { multi: true as const } : {}),
      options: q.options.slice(0, 8).map((o) => ({ label: o.label.slice(0, 120), ...(o.desc ? { desc: o.desc.slice(0, 250) } : {}) })),
    }))
    if (clamped.some((q) => q.options.length < 2)) return
    this.fanOwner({ kind: 'a-ask', ask, msgId, questions: clamped })
  }

  sendTyping(on: boolean): void {
    if (!this.ownerPk) return
    this.fanOwner({ kind: 'typing', on })
  }

  /** The live-turn snapshot for the phone's activity card; null clears it.
   *  Clamped to the wire caps here so the runner never has to care. */
  sendLive(task: string | null, update?: LiveUpdate, timing?: { started?: number; eta?: number }): void {
    if (!this.ownerPk) return
    if (!task) {
      this.fanOwner({ kind: 'a-live', ts: Date.now() })
      return
    }
    const text = update?.text?.slice(-MAX_LIVE_TEXT)
    const thinking = update?.thinking?.slice(-MAX_LIVE_THINK)
    const tools = update?.tools?.slice(-MAX_LIVE_TOOLS).map((t) => ({ name: t.name.slice(0, 48), line: t.line.slice(0, 200), state: t.state.slice(0, 16), ...(t.since ? { since: t.since } : {}) }))
    const todos = update?.todos?.slice(0, MAX_LIVE_TODOS).map((t) => ({ text: t.text.slice(0, 200), state: t.state.slice(0, 16) }))
    this.fanOwner({
      kind: 'a-live',
      ts: Date.now(),
      task,
      ...(text ? { text } : {}),
      ...(thinking ? { thinking } : {}),
      ...(tools?.length ? { tools } : {}),
      ...(todos?.length ? { todos } : {}),
      ...(timing?.started ? { started: timing.started } : {}),
      ...(timing?.eta !== undefined && timing.eta !== null ? { eta: timing.eta } : {}),
    })
  }

  /** The worktree diff, answering an a-diff-req. Volatile like a-status. */
  sendDiff(diff: DiffPayload): void {
    if (!this.ownerPk) return
    this.fanOwner({
      kind: 'a-diff',
      ts: Date.now(),
      files: diff.files.slice(0, MAX_DIFF_FILES),
      ...(diff.base ? { base: diff.base.slice(0, 120) } : {}),
      ...(diff.more ? { more: diff.more } : {}),
      ...(diff.clean ? { clean: true as const } : {}),
    })
  }

  /** The Claude plan's usage meters, answering an a-usage-req. Volatile. */
  sendUsage(report: { windows: { key: string; label: string; pct: number; resetsAt?: number }[]; error?: string }): void {
    if (!this.ownerPk) return
    this.fanOwner({
      kind: 'a-usage',
      ts: Date.now(),
      windows: report.windows.slice(0, 12),
      ...(report.error ? { error: report.error.slice(0, 200) } : {}),
    })
  }

  /** The Mac's Claude-account picture, answering a-auth-req / an a-auth-ctl op.
   *  Volatile like a-usage — the phone re-asks when its sheet opens. Emails and
   *  plan names only; credentials never leave the Mac. */
  sendAuth(view: { profiles: { email: string; sub?: string }[]; active?: string; org?: string; busy?: number; pending?: 'add'; url?: string; err?: string; note?: string }): void {
    if (!this.ownerPk) return
    this.fanOwner({
      kind: 'a-auth',
      ts: Date.now(),
      profiles: view.profiles.slice(0, MAX_AUTH_PROFILES).map((p) => ({ email: p.email.slice(0, 120), ...(p.sub ? { sub: p.sub.slice(0, 24) } : {}) })),
      ...(view.active ? { active: view.active.slice(0, 120) } : {}),
      ...(view.org ? { org: view.org.slice(0, 120) } : {}),
      ...(view.busy ? { busy: view.busy } : {}),
      ...(view.pending ? { pending: view.pending } : {}),
      ...(view.url ? { url: view.url.slice(0, 900) } : {}),
      ...(view.err ? { err: view.err.slice(0, 300) } : {}),
      ...(view.note ? { note: view.note.slice(0, 300) } : {}),
    })
  }

  /** The ship board, answering an a-ci-req (or pushed when a row moves while the
   *  phone is watching). Volatile like a-usage: the newest board is the only one
   *  worth having, and a reconnect must not replay a gate that finished hours
   *  ago. Clamped here so the source never has to think about the wire. */
  sendCi(report: { runs: CiRun[]; stats?: CiStats; runners?: CiRunner[]; error?: string }, notify?: boolean, auto?: boolean): void {
    if (!this.ownerPk) return
    this.fanOwner({
      kind: 'a-ci',
      ts: Date.now(),
      runs: report.runs.slice(0, MAX_CI_RUNS).map((r) => ({ ...r, ...(r.jobs ? { jobs: r.jobs.slice(0, MAX_CI_JOBS) } : {}) })),
      ...(report.stats ? { stats: report.stats } : {}),
      ...(report.runners?.length ? { runners: report.runners.slice(0, MAX_CI_RUNNERS) } : {}),
      ...(notify !== undefined ? { notify } : {}),
      ...(auto !== undefined ? { auto } : {}),
      ...(report.error ? { error: report.error.slice(0, 200) } : {}),
    })
  }

  sendAck(ids: string[], to?: string): void {
    if (!this.ownerPk) return
    this.sendInner(to ?? this.ownerPk, { kind: 'ack', ids })
  }

  // ---- host-only send verbs ----

  sendHostRoster(agents: { pk: string; name: string; state: string; project?: string; branch?: string }[], projects: { name: string; ws?: number }[]): void {
    if (!this.ownerPk) return
    // Clamped to the field lengths the validator accepts (as sendWs does): a
    // project name comes from a config KEY, and one long enough to eat the
    // frame budget would cost rows off the end of the roster — which the phone
    // reads as agents the host forgot.
    const rows = agents.map((a) => ({
      pk: a.pk,
      name: a.name.slice(0, 64),
      state: a.state.slice(0, 16),
      ...(a.project ? { project: a.project.slice(0, 120) } : {}),
      ...(a.branch ? { branch: a.branch.slice(0, 120) } : {}),
    }))
    this.fanOwner({ kind: 'a-host', ts: Date.now(), agents: rows, projects })
  }
  /** The workspace browser's page for one project (already ordered + capped by
   *  the host; clamped here so a long registry can never overflow the frame). */
  sendWs(project: string, total: number, ws: { id: string; name: string; state: string; branch?: string; updatedAt?: number; agent?: string }[], error?: string): void {
    if (!this.ownerPk) return
    const rows = ws.slice(0, MAX_HOST_WS).map((w) => ({
      id: w.id.slice(0, 64),
      name: (w.name || w.id).slice(0, 64),
      state: w.state.slice(0, 16),
      ...(w.branch ? { branch: w.branch.slice(0, 120) } : {}),
      ...(w.updatedAt ? { updatedAt: w.updatedAt } : {}),
      ...(w.agent ? { agent: w.agent } : {}),
    }))
    this.sendInner(this.ownerPk, { kind: 'a-ws', ts: Date.now(), project, total, ws: rows, ...(error ? { error } : {}) })
  }

  sendSessions(project: string, sessions: { id: string; title: string; branch?: string; updatedAt: number }[]): void {
    if (!this.ownerPk) return
    this.fanOwner({ kind: 'a-sessions', project, sessions })
  }

  /** Backfill an attached session's transcript to the phone, chunked.
   *  Mailboxed (store:true) but never pushed — history shouldn't buzz anyone.
   *  `baseOff` continues the offset line for LIVE tail forwards, so every
   *  entry ever sent for a sid has a unique, replay-safe id on the phone.
   *  Returns whether anything was actually handed to the relay: with no owner
   *  pinned yet this is a NO-OP, and the caller must not mark the backfill
   *  done (the burned-backfill bug: histSent flipped true on a silent drop). */
  sendHist(sid: string, entries: { role: string; text: string; ts: number }[], baseOff = 0): boolean {
    if (!this.ownerPk || entries.length === 0) return false
    for (let off = 0; off < entries.length; off += MAX_HIST_ENTRIES)
      this.fanOwner({ kind: 'a-hist', sid, off: baseOff + off, total: baseOff + entries.length, entries: entries.slice(off, off + MAX_HIST_ENTRIES) })
    return true
  }

  private sendInner(to: string, inner: Inner, ccPush?: 'done' | 'ask'): void {
    let frame: string
    try {
      frame = encodeFrame(inner, fromB64u(to), this.identity.privateKey)
    } catch {
      return
    }
    // a file's meta wakes the phone exactly like a message does (it IS the
    // bubble); its chunks and the done/gone control frames ride silent custody.
    // `wake` (the owner's Agent-notifications switch, a-prefs) turns even those
    // into silent custody: everything still lands in the mailbox and the chat —
    // the phone just is not buzzed for it. The SW's mute can only soften a wake
    // to a silent banner (Apple revokes a push that shows nothing); not asking
    // for the wake is the only true off.
    const push = wantsWake(inner.kind, this.opts.wake?.() ?? true)
    // volatile presence (a-status/a-live/a-diff/a-usage) isn't mailboxed —
    // and the relay layer coalesces it per kind; everything else is custody.
    const store = !VOLATILE.has(inner.kind)
    // the roster's stable custody id: offline copies collapse to the newest
    const id = inner.kind === 'msg' || inner.kind === 'file-meta' ? inner.id : inner.kind === 'a-host' ? `ahost.${this.myPk.slice(0, 18)}` : undefined
    this.relay.send(to, frame, { push, store, ...(id ? { id } : {}), ...(store ? {} : { volatile: inner.kind }), ...(push && ccPush ? { cc: ccPush } : {}) })
  }

  private printSafety(ownerPk: string): void {
    const [a, b] = formatSafetyNumber(safetyNumber(this.identity.publicKey, fromB64u(ownerPk)))
    console.log(
      `\n  ✓ Paired with your phone.\n` +
        `  Verify these digits match the ones under the host on your phone\n` +
        `  (open it → ⋯ → Verify safety number):\n\n` +
        `    ${a}\n    ${b}\n`,
    )
  }
}
