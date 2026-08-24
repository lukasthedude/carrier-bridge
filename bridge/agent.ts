// One agent in the fleet: its own Carrier identity + relay socket + Engine,
// running in its own worktree/session. This is exactly the v1 single-agent stack
// (CarrierPeer + Engine), constructed per agent with the host's owner preset —
// plus the session TAIL, which forwards work done on the desktop (Conductor, a
// terminal) into the phone chat, so both screens show one conversation.

import { fromB64u, identityFromPrivateKey } from '../src/crypto'
import type { BridgeConfig } from './config'
import { Engine } from './engine'
import { CarrierPeer } from './peer'
import type { ClaudeRunner } from './runner'
import { AgentState, agentState, type AgentRecord, type HostState } from './state'
import { SessionTail, transcriptPathFor } from './tail'
import { ConductorSync } from './conductor-sync'
import { homedir } from 'node:os'
import { join } from 'node:path'

// How long after the last transcript growth the DESKTOP still counts as busy;
// env-tunable so the integration test doesn't sit out the real decay.
const DESKTOP_BUSY_MS = Number(process.env['CARRIER_BRIDGE_DESKTOP_BUSY_MS']) || 45_000

// Conductor's chat database. Overridable so the integration test writes to a
// scratch DB instead of the real app's.
const CONDUCTOR_DB = process.env['CARRIER_BRIDGE_CONDUCTOR_DB'] || join(homedir(), 'Library', 'Application Support', 'com.conductor.app', 'conductor.db')
// How often to reconcile Conductor's chat with the transcript (its own mirror
// stalls on long sessions; this is the safety net). Env-tunable for tests.
const CONDUCTOR_SYNC_MS = Number(process.env['CARRIER_BRIDGE_CONDUCTOR_SYNC_MS']) || 30_000

export class AgentRuntime {
  readonly peer: CarrierPeer
  private engine: Engine
  private tail: SessionTail
  private runner: ClaudeRunner
  private desktopBusyUntil = 0
  private busyTimer: ReturnType<typeof setInterval> | null = null
  // Mirror our phone/desktop turns into Conductor's chat (its own mirror stalls);
  // only for Conductor-backed agents. null = a standalone (non-Conductor) agent.
  private readonly conductorSync: ConductorSync | null
  private syncTimer: ReturnType<typeof setInterval> | null = null
  /** the host re-announces (and renames the Conductor row) when the first task
   *  replaces the placeholder name */
  onRenamed?: () => void

  private readonly hostState: HostState

  /** Re-emit status now (the host pokes every agent when the owner's device
   *  roster grows, so the fresh device's rows go live at once). */
  poke(): void {
    this.engine.poke()
  }

  /** The gate babysitter hands this agent its own red gate to fix. */
  fixTask(text: string): void {
    this.engine.enqueueSystemTask(text)
  }

  constructor(
    readonly rec: AgentRecord,
    host: HostState,
    config: BridgeConfig,
    runner: ClaudeRunner,
    onSignupGate: (code: string, msg: string) => void,
  ) {
    const identity = identityFromPrivateKey(fromB64u(rec.sk))
    this.runner = runner
    this.hostState = host
    const agentConfig: BridgeConfig = {
      ...config,
      // the agent works in its own cwd; the parent project's `base` rides along
      // so the diff view compares against the same ref the desktop would
      projects: { [rec.project]: { repo: rec.cwd, ...(config.projects[rec.project]?.base ? { base: config.projects[rec.project]!.base } : {}) } },
      defaultProject: rec.project,
      model: rec.model,
    }
    this.peer = new CarrierPeer({
      identity,
      name: rec.name,
      relay: config.relay,
      signupCode: config.signupCode,
      private: config.private,
      caps: ['cc'],
      ownerPk: host.ownerPk, // the host's owner — agents never pin their own
      ownerDevices: () => host.ownerDevicePks(), // fan every frame to the owner's devices too
      ...(rec.project ? { project: rec.project } : {}),
      ...(rec.branch ? { branch: rec.branch } : {}),
      onSignupGate,
      quiet: true,
      // The owner's Agent-notifications switch, read at SEND time: results,
      // questions and files still land (mailboxed), but never ask for a push.
      wake: () => host.wakeOn(),
    })
    this.engine = new Engine(this.peer, runner, agentConfig, new AgentState(rec, host))
    this.peer.handlers = this.engine
    this.tail = new SessionTail({
      cwd: rec.cwd,
      sid: () => rec.sessionId,
      // tests point the tail at a scratch projects dir instead of ~/.claude
      ...(process.env['CARRIER_BRIDGE_PROJECTS_DIR'] ? { projectsDir: process.env['CARRIER_BRIDGE_PROJECTS_DIR'] } : {}),
      // transcript growth = the DESKTOP is driving this agent: show busy on the
      // phone (with a decay), and keep the status heartbeat fed while it lasts
      onActivity: () => this.noteDesktopActivity(),
      // the desktop transcript names the model it runs under — reflect it so the
      // phone header stops showing the config default for a Mac-started session.
      // The engine dedupes and re-announces; persist on the record too (the
      // roster and Conductor mirror read rec.model, and it must survive restart).
      onModel: (model) => {
        this.engine.setDesktopModel(model)
        if (model !== rec.model) {
          rec.model = model
          host.markDirty()
        }
      },
      send: (rows) => {
        const sid = rec.sessionId
        if (!sid || rows.length === 0) return
        const base = rec.histOff ?? 0
        if (!this.peer.sendHist(sid, rows, base)) return // unpaired — never burn the offset
        rec.histOff = base + rows.length
        host.markDirty()
        // desktop activity should FEEL live on the phone — the typing dot is
        // exactly that signal, and it clears itself over there
        this.peer.sendTyping(true)
      },
    })
    this.engine.externalBusy = () => this.desktopBusy()
    // The desktop's own queue, read straight from Conductor's registry each beat.
    // Cheap (one indexed read on a session id) and best-effort — a locked DB
    // returns [] rather than disturbing the status.
    this.engine.externalQueue = () => {
      const sid = this.rec.sessionId
      return sid && this.conductorSync ? this.conductorSync.queued(sid) : []
    }
    // A workspace mirrored from Conductor gets its chat kept in sync there.
    this.conductorSync = rec.conductorWs ? new ConductorSync(CONDUCTOR_DB) : null
    // our own runs write the same transcript — the tail must not echo them back
    this.engine.events = {
      onRunStart: () => this.tail.suspend(),
      onRunEnd: () => {
        this.tail.resumeAtEnd()
        // let the CLI flush the turn's tail rows, then push them to Conductor
        setTimeout(() => this.syncConductor(), 2_000)
      },
      // a fresh agent wears a placeholder ("carrier · oslo") until its FIRST
      // task names it by what it's actually for — Conductor's own move
      onTaskAdded: (title) => {
        // a task from the phone is a stake in this agent: it stops being a
        // swappable mirror of the desktop and becomes one the owner is using
        rec.activeAt = Date.now()
        if (!rec.pinned) rec.pinned = true
        host.markDirty()
        if (!rec.autoNamed) return
        delete rec.autoNamed
        rec.name = title.slice(0, 60)
        host.markDirty()
        this.onRenamed?.()
      },
    }
  }

  get pk(): string {
    return this.rec.pk
  }
  get state(): string {
    const own = agentState(this.rec.queue)
    return own === 'idle' && this.desktopBusy() ? 'busy' : own
  }

  private desktopBusy(): boolean {
    return Date.now() < this.desktopBusyUntil
  }

  private noteDesktopActivity(): void {
    const flip = !this.desktopBusy()
    this.desktopBusyUntil = Date.now() + DESKTOP_BUSY_MS
    // the desktop is working in this workspace — that keeps it in the live
    // mirror window ahead of ones nobody has touched in days
    this.rec.activeAt = Date.now()
    this.hostState.markDirty()
    if (flip) this.engine.poke() // announce busy the moment work shows
    if (this.busyTimer) return
    // keep the phone's 75s staleness clock fed while the desktop works, and
    // announce the decay back to idle exactly once
    const beat = Math.min(20_000, Math.max(500, DESKTOP_BUSY_MS / 2))
    this.busyTimer = setInterval(() => {
      this.engine.poke()
      if (!this.desktopBusy() && this.busyTimer) {
        clearInterval(this.busyTimer)
        this.busyTimer = null
      }
    }, beat)
  }
  /** The mirror saw the desktop switch this workspace to another session. */
  retargetSession(): void {
    this.tail.retarget()
  }
  /** Drop the warm Claude process (kept for fast resume) without touching the
   *  record — after an account switch the NEXT task must boot fresh and read
   *  the new keychain login instead of continuing on the old one. */
  releaseProcess(): void {
    this.runner.dispose?.(this.rec.id)
  }
  /** Reconcile Conductor's chat with the transcript — appends the turns its own
   *  mirror missed. Best-effort and cheap (a no-op when already in sync), so it
   *  can run on a timer and after every run without guarding the engine. */
  private syncConductor(): void {
    const sid = this.rec.sessionId
    if (!this.conductorSync || !sid) return
    try {
      const n = this.conductorSync.sync(sid, transcriptPathFor(this.rec.cwd, sid, process.env['CARRIER_BRIDGE_PROJECTS_DIR']), {
        // lets a phone-born session materialize its `sessions` row (Conductor
        // only creates those itself; without one the chat renders broken)
        ...(this.rec.conductorWs ? { workspaceId: this.rec.conductorWs } : {}),
        model: this.rec.model,
        title: this.rec.name,
      })
      if (n > 0) console.log(`[conductor] synced ${n} row(s) into ${this.rec.name}`)
    } catch {
      /* Conductor's DB is best-effort — never let it disturb the agent */
    }
  }
  start(): void {
    this.peer.start()
    this.engine.start()
    this.tail.start()
    if (this.conductorSync) {
      this.syncConductor() // catch up whatever the mirror already missed
      this.syncTimer = setInterval(() => this.syncConductor(), CONDUCTOR_SYNC_MS)
    }
  }
  stop(): void {
    if (this.busyTimer) {
      clearInterval(this.busyTimer)
      this.busyTimer = null
    }
    if (this.syncTimer) {
      clearInterval(this.syncTimer)
      this.syncTimer = null
    }
    this.tail.stop()
    this.engine.stop() // the idle status beat dies with the agent, not with the process
    this.peer.stop()
    this.runner.dispose?.(this.rec.id) // release the live Claude process
  }
}
