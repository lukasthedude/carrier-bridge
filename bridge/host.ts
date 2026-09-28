// The host controller: owns the host Carrier identity (the control channel the
// phone pairs with) and the fleet of agents. Handles spawn/close/list from the
// owner, creates worktrees + agent identities, and announces the roster so the
// phone auto-adds each agent as its own chat.

import { statSync } from 'node:fs'
import { basename } from 'node:path'
import { fitHostRoster, MAX_HOST_AGENTS, MAX_HOST_WS } from '../src/protocol'
import { generateIdentity, randomBytes, toB64u } from '../src/crypto'
import { AgentRuntime } from './agent'
import type { AuthApi, AuthView } from './auth'
import type { ConductorBounce } from './bounce'
import { GH_FAILS_OFF, runnerAlert, type CiSource, babysitVerdict, SITTER_MAX_ATTEMPTS, SITTER_MAX_FIXES, type SitterMarks } from './ci'
import { mirrorWindows, type BridgeConfig, type ProjectSpec } from './config'
import { CarrierPeer, type PeerHandlers } from './peer'
import type { ClaudeRunner } from './runner'
import { genBranch, type ConductorWorkspace, type SessionManager } from './sessions'
import { agentState, type AgentRecord, type HostState } from './state'
import { transcriptPathFor } from './tail'
import type { UsageSource } from './usage'

/** The mirror's safety net: how often we reconcile with the desktop registry
 *  even when the registry WATCH tells us nothing. The watch is the fast path and
 *  covers the normal case, but it is the one thing that can silently not fire (a
 *  coalesced fs event, a filesystem where watching is a no-op), and then this is
 *  the only thing that notices. Env-tunable because a test that writes a
 *  registry and waits for convergence otherwise races a 45s fallback it cannot
 *  outlast — a missed watch event becomes an automatic failure rather than a
 *  slower pass. */
const MIRROR_POLL_MS = Number(process.env['CARRIER_BRIDGE_MIRROR_POLL_MS']) || 45_000
/** Floor between reconciles triggered by the owner turning up. `onOwnerConnected`
 *  is NOT "the app opened" — it fires on every hello the pinned owner sends and
 *  on every socket re-ready, and the phone re-hellos its contacts on each relay
 *  connect. Without a floor, one reconnect burst stacks a full registry
 *  reconcile per hello, which is both wasteful and enough to hold the mirror
 *  busy while a caller waits on it to converge. */
const MIRROR_ON_CONNECT_MIN_MS = 10_000
// The mirror WINDOWS — how much of the desktop mirrors itself onto the phone
// without being asked. A registry accumulates hundreds of workspaces (one
// operator measured 164 live across 32 repos; another archives ten a day); the
// phone wants the ones someone is working in, not an excavation — and every
// mirrored agent is a relay identity, a socket and a transcript watch on this
// Mac, so "all of them" is neither useful nor free. Config-tunable
// (mirrorLive / mirrorArchived); the env knobs exist for the integration suite,
// which grows a registry and watches the windows slide.
const MIRROR_LIVE_MAX = Number(process.env['CARRIER_BRIDGE_MIRROR_LIVE_MAX']) || 0 // 0 = config/default
const ARCHIVED_ADOPT_MAX = Number(process.env['CARRIER_BRIDGE_ARCHIVED_MAX']) || 0 // 0 = config/default
/** New live mirrors this Mac may mint per minute. Adopting a workspace REGISTERS
 *  a fresh identity with the relay, and thecarrier.org's brake allows 200 new
 *  accounts an hour for EVERYONE (REG_GLOBAL_MAX). Raising mirrorLive from 24 to
 *  128 on a big registry would otherwise mint a hundred in a single pass — half
 *  the world's signups for the rest of the hour, and reg-limit backoffs here.
 *  Paced, the fleet fills over a few minutes instead. Archived parking is free
 *  (a record, no socket), so only this loop counts. Env-tunable for the suite. */
const ADOPT_PER_MIN = Number(process.env['CARRIER_BRIDGE_ADOPT_PER_MIN']) || 12
// A mailbox-delayed account op must not fire hours later (same guard as the
// engine's cancel/steer). Pasting the sign-in code is exempt — the browser leg
// legitimately takes minutes, and it's gated on a sign-in actually pending.
const AUTH_CTL_STALE_MS = 90_000
// The ship board's background watch: how often it looks while something is in
// flight, and how long it keeps looking after the phone stopped asking. The
// point of the watch is the PING — you stop babysitting a 60-minute gate — so
// it outlives the open panel, but only while there is something to watch.
const CI_WATCH_MS = 60_000
// A cancel/re-run that sat in a mailbox must not fire on a run that isn't the
// one the owner was looking at. Same guard as the account ops.
const CI_CTL_STALE_MS = 90_000

export class HostController implements PeerHandlers {
  private host: CarrierPeer
  private agents = new Map<string, AgentRuntime>() // agent pk → runtime
  private mirrorTimer: ReturnType<typeof setInterval> | null = null
  private mirrorWatchStop: (() => void) | null = null
  private mirroring = false
  private mirrorAgain = false
  /** When the last reconcile STARTED — the floor an owner-connect reconcile
   *  measures against, so a burst of hellos spends one pass, not one each. */
  private lastMirrorAt = 0
  private ciTimer: ReturnType<typeof setInterval> | null = null
  /** row key → the state we last told the owner about, so a ping fires on the
   *  TRANSITION and a restart doesn't re-announce a gate that landed yesterday.
   *  Runner keys live here too, prefixed, for the same reason. */
  private ciSeen = new Map<string, string>()
  /** boxes we told the owner had gone down, so "it's back" is only ever a reply
   *  to a warning they actually got */
  private ciWarned = new Set<string>()
  /** project → how many Conductor workspaces its registry holds (live +
   *  archived), from the last reconcile — rides the roster so the phone knows
   *  there is something to browse. Absent = not a Conductor repo (or no
   *  Conductor): the phone then offers no workspace door for it. */
  private wsCounts = new Map<string, number>()
  /** the live/archived mirror windows (config, env-overridable for tests) */
  private readonly windows: { live: number; archived: number }
  /** the adoption pace: when the current minute started, and how many new live
   *  mirrors it has minted. Kept by TIME rather than per pass — the registry
   *  watch can fire a pass a second, so a per-pass cap paces nothing. */
  private adoptWindow = { at: 0, n: 0 }

  constructor(
    private state: HostState,
    private config: BridgeConfig,
    private runner: ClaudeRunner,
    private sessions: SessionManager,
    private usage: UsageSource,
    private auth: AuthApi,
    private ci: CiSource,
    private onSignupGate: (code: string, msg: string) => void,
    // the running Conductor app can't see registry rows the bridge writes —
    // this asks for a safe catch-up relaunch (null = feature off / not macOS)
    private bounce: Pick<ConductorBounce, 'request' | 'stop'> | null = null,
  ) {
    this.host = new CarrierPeer({
      identity: state.identity,
      name: config.name,
      relay: config.relay,
      signupCode: config.signupCode,
      private: config.private,
      caps: ['cc', 'host'],
      ownerPk: state.ownerPk,
      // CC multidevice: the owner's dev-list, adopted here (host peer) and read
      // at send time by EVERY peer — agents included, via the shared HostState.
      ownerDevices: () => state.ownerDevicePks(),
      onDevList: (epoch, pks) => {
        if (!this.state.adoptOwnerDevices(epoch, pks)) return
        // A device just joined (or left): hand the newcomers the world the
        // primary already has — roster, and each agent re-hellos + re-announces
        // status on its own next beat.
        //
        // OUR hello goes FIRST and is what makes the rest land: the phone drops
        // an `a-host` from a pk it doesn't yet know is a Mac (caps 'host' — the
        // anti-injection gate), and a freshly linked device has never heard from
        // us. Without it the roster is discarded and every agent hello that
        // follows classifies as a stranger's message request instead.
        this.host.refan()
        this.announceRoster()
        for (const rt of this.agents.values()) {
          rt.peer.refan()
          rt.poke() // fanned a-status: the new device's rows go live at once
        }
      },
      onOwnerPin: (pk) => {
        state.setOwner(pk)
        // agents born before the pairing (the mirror adopts at boot) have no
        // owner — hand them the fresh one NOW, then deliver the transcript
        // backfills that had nowhere to go
        for (const rt of this.agents.values()) rt.peer.adoptOwner(pk)
        void this.sendPendingBackfills()
      },
      onSignupGate,
    })
    this.host.handlers = this
    const w = mirrorWindows(config)
    this.windows = { live: MIRROR_LIVE_MAX || w.live, archived: ARCHIVED_ADOPT_MAX || w.archived }
    // async account-flow events (sign-in child died / timed out) reach the phone
    this.auth.onChange = (v) => this.sendAuthView(v)
    this.auth.onSwitched = (email) => {
      // idle agents drop their warm process so their NEXT task reads the new
      // login; mid-task ones finish on the old account (the phone warned)
      for (const rt of this.agents.values()) if (rt.state === 'idle') rt.releaseProcess()
      this.host.sendQuietText(`🔑 Claude account → ${email}`)
    }
    for (const rec of state.agents) if (!rec.archived) this.attachRuntime(rec) // restore the (live) fleet
  }

  start(): void {
    this.host.start()
    for (const a of this.agents.values()) a.start()
    // The phone's list MIRRORS the Conductor sidebar: pick up workspaces made
    // on the desktop (and archive ones retired there) without any phone action.
    // The registry WATCH makes that near-instant; the slow poll stays as the
    // safety net for anything the watcher misses.
    void this.syncMirror()
    this.mirrorTimer = setInterval(() => void this.syncMirror(), MIRROR_POLL_MS)
    this.mirrorWatchStop = this.sessions.watchWorkspaces(() => void this.syncMirror())
    // a restart with the owner already pinned: deliver any backfill a previous
    // run couldn't (it only counts as sent once it actually left)
    void this.sendPendingBackfills()
    // The board watch survives restarts once armed — that is what keeps the
    // "gate landed" ping honest across a bridge that gets updated mid-gate.
    if (this.state.ci.watch === true) void this.refreshCi(true)
  }
  stop(): void {
    if (this.mirrorTimer) clearInterval(this.mirrorTimer)
    if (this.ciTimer) clearInterval(this.ciTimer)
    this.mirrorWatchStop?.()
    this.bounce?.stop()
    this.auth.dispose() // a pending sign-in child must not outlive the bridge
    for (const a of this.agents.values()) a.stop()
    this.host.stop()
    this.state.save()
  }
  chatCode(): string {
    return this.host.chatCode()
  }
  get ownerPk(): string | null {
    return this.host.owner
  }
  /** Every agent's OWN queue is empty — the self-updater's safe moment. A
   *  desktop-driven busy doesn't count: that work is Conductor's own process,
   *  not a child of ours, and a restart never touches it. */
  quiet(): boolean {
    return [...this.agents.values()].every((rt) => agentState(rt.rec.queue) === 'idle')
  }
  /** One quiet line to the owner's phone (the self-updater's goodbye). */
  note(text: string): void {
    this.host.sendQuietText(text)
  }

  private attachRuntime(rec: AgentRecord): AgentRuntime {
    const rt = new AgentRuntime(rec, this.state, this.config, this.runner, this.onSignupGate)
    // first-task auto-naming: announce the fresh name, and write it into the
    // Conductor sidebar too so both screens call it the same thing
    rt.onRenamed = () => {
      this.announceRoster()
      const spec = this.config.projects[rec.project]
      if (spec) void this.sessions.renameWorkspace(rec.cwd, rec.name)
    }
    this.agents.set(rec.pk, rt)
    return rt
  }

  // ---- PeerHandlers (host role) ----

  onOwnerConnected(): void {
    // What we already know goes out immediately — the phone is waiting on it.
    this.announceRoster()
    // …then reconcile with the desktop and re-announce if that moved anything.
    // The registry watch keeps us current while the phone is away, but it is the
    // one thing that can silently not fire (no Conductor, a watch that threw, a
    // filesystem where fs.watch is a no-op), and until now the only recovery was
    // the 45s poll. The phone turning up is the moment worth spending one on.
    // Rate-limited because this fires per hello, not per app-open (see the
    // constant): the first arrival reconciles, a burst behind it does not.
    if (Date.now() - this.lastMirrorAt >= MIRROR_ON_CONNECT_MIN_MS) void this.syncMirror()
  }
  onOwnerMessage(): void {
    // the host chat isn't for tasks — nudge toward creating an agent
    this.host.sendText('This is your Mac. Tap ＋ New agent to start one, then send it tasks.')
  }
  onSpawn(spawn: { project: string; branch?: string; attach?: string; ws?: string; mode?: string; progress?: string }): void {
    if (spawn.ws) void this.openWorkspace(spawn.project, spawn.ws)
    else void this.spawn(spawn)
  }
  onWsReq(project: string): void {
    void this.sendWorkspacesFor(project)
  }
  onClose(pk: string, archive?: boolean): void {
    void this.closeAgent(pk, archive)
  }
  onRevive(pk: string): void {
    void this.reviveAgent(pk)
  }
  onList(project: string): void {
    void this.sendSessionsFor(project)
  }
  onUsageReq(): void {
    void this.usage.fetch().then((r) => this.host.sendUsage(r))
  }
  onAuthReq(): void {
    void this.auth.list().then((v) => this.sendAuthView(v))
  }
  onAuthCtl(ctl: { ts: number; op: 'switch' | 'add' | 'code' | 'cancel' | 'remove'; email?: string; code?: string }): void {
    if ((ctl.op === 'switch' || ctl.op === 'add' || ctl.op === 'remove') && Date.now() - ctl.ts > AUTH_CTL_STALE_MS) return
    void this.auth.ctl(ctl).then((v) => this.sendAuthView(v))
  }
  onCiReq(): void {
    // Opening the board ARMS the watch, and that arming persists: a Mac whose
    // owner never looks at CI must not spawn a `gh` every minute forever.
    this.state.setCi({ watch: true })
    void this.refreshCi()
    this.armCiWatch()
  }
  /** The owner's wake preferences (the phone's Agent-notifications switch).
   *  Idempotent and re-asserted (the phone repeats it on each roster it sees),
   *  so a Mac paired after the switch was flipped still converges. */
  onPrefs(p: { ts: number; wake: boolean }): void {
    this.state.setPrefs({ wake: p.wake })
  }

  onCiCtl(ctl: { ts: number; op: 'cancel' | 'rerun' | 'notify' | 'auto'; key?: string; on?: boolean }): void {
    if (ctl.op === 'notify') {
      this.state.setCi({ notify: ctl.on === true })
      void this.refreshCi(false)
      return
    }
    if (ctl.op === 'auto') {
      this.state.setCi({ auto: ctl.on === true })
      void this.refreshCi(false)
      return
    }
    if (Date.now() - ctl.ts > CI_CTL_STALE_MS || !ctl.key) return
    // The owner's own stop button is a VALID reason to stay stopped: make sure
    // the sitter can't mistake this cancel for one of its stuck-restarts.
    if (ctl.op === 'cancel') {
      const marks = this.sitter.get(ctl.key)
      if (marks) delete marks.restartRun
    }
    void this.ci.ctl(ctl.op, ctl.key).then((note) => {
      if (note) this.host.sendQuietText(`⚙️ ${note}`)
      return this.refreshCi(true)
    })
  }

  private sendAuthView(v: AuthView): void {
    const busy = [...this.agents.values()].filter((rt) => rt.state !== 'idle').length
    this.host.sendAuth({ ...v, ...(busy ? { busy } : {}) })
  }

  // ---- ship board ----

  /** Fetch the board, hand it to the phone, and ping when a row LANDED. */
  private async refreshCi(force = false): Promise<void> {
    const report = await this.ci.fetch(force)
    this.host.sendCi(report, this.state.ci.notify !== false, this.state.ci.auto !== false)
    this.announceCiLandings(report.runs)
    this.announceCiRunners(report.runners ?? [])
    await this.babysitCi()
    this.armCiWatch()
  }

  /** The gate babysitter: keep tonight's gates moving with nobody watching.
   *  Policy is pure (babysitVerdict); this is only the wiring — re-run, cancel
   *  a wedged run, hand a real red to the branch's agent, and say out loud the
   *  one time it stops. Budgets are restart-proof: re-runs count via GitHub's
   *  own run_attempt, fix rounds persist in host.json. */
  private sitter = new Map<string, SitterMarks>()
  private async babysitCi(): Promise<void> {
    if (this.state.ci.auto === false || this.state.ci.watch !== true) return
    const now = Date.now()
    for (const run of this.ci.boardRows()) {
      // a landed gate settles every debt: fresh budgets if the branch reddens again
      if (run.state === 'passed' || run.state === 'merged' || run.state === 'live') {
        this.state.clearFixRounds(run.key)
        this.sitter.delete(run.key)
        continue
      }
      const marks = this.sitter.get(run.key) ?? {}
      const owner = [...this.agents.values()].find((rt) => rt.rec.branch === run.key && !rt.rec.archived)
      const v = babysitVerdict(run, marks, this.state.fixRounds(run.key), !!owner, now)
      if (v.act === 'none') continue
      this.sitter.set(run.key, marks)
      if (v.act === 'rerun') {
        marks.actedRun = run.runId
        marks.actedAttempt = run.attempt ?? 1
        await this.ci.ctl('rerun', run.key)
        this.host.sendQuietText(`🔁 Gate red on ${run.branch} (${v.note}). Re-running the failed jobs.`)
      } else if (v.act === 'cancel') {
        marks.actedRun = run.runId
        marks.actedAttempt = run.attempt ?? 1
        marks.restartRun = run.runId
        await this.ci.ctl('cancel', run.key)
        this.host.sendQuietText(`⏱ Gate on ${run.branch} looks stuck (${v.note}). Restarting it.`)
      } else if (v.act === 'rerun-after-cancel') {
        delete marks.restartRun
        await this.ci.ctl('rerun', run.key)
        this.host.sendQuietText(`🔁 Restarted the wedged gate on ${run.branch}.`)
      } else if (v.act === 'fix' && owner) {
        marks.fixedRun = run.runId
        marks.fixedAttempt = run.attempt ?? 1
        this.state.noteFixRound(run.key)
        const broke = run.jobs?.find((j) => j.state === 'failure')
        const what = broke ? `${broke.name}${broke.step ? ` — ${broke.step}` : ''}` : 'see the run log'
        owner.fixTask(
          `The CI gate on this branch (${run.branch}) is red after ${run.attempt ?? SITTER_MAX_ATTEMPTS} runs, so it is not a flake. Failing: ${what}. ` +
            `Get the real error with \`gh run view ${run.runId ?? ''} --log-failed\`, fix it in this worktree, commit and push (never to main) — the push starts a fresh gate; watch it with \`npm run gate:cloud -- --watch\` until it is green. ` +
            `If the log shows an infra death instead (runner shut down mid-suite), \`gh run rerun ${run.runId ?? ''} --failed\` is the right move.`,
        )
        this.host.sendText(`🔧 Gate on ${run.branch} stayed red (${v.note}). Handed it to “${owner.rec.name}” to diagnose and fix.`)
      } else if (v.act === 'stop') {
        marks.stoppedRun = run.runId
        this.host.sendText(`🛑 Gate on ${run.branch}: stopped retrying — ${v.reason}. It needs you.`, 'done')
      }
    }
  }

  /** The other thing worth a buzz: a BOX going down with work queued for it.
   *  Jobs are pinned to one machine each, so a dead box is a stall that looks
   *  exactly like a slow gate from the board — the run just sits there. Only on
   *  the transition, and only when something is actually waiting: a box that is
   *  off at 3am with an empty queue is not news. */
  private announceCiRunners(runners: { name: string; state: string; queued?: number }[]): void {
    for (const m of runners) {
      const key = `runner:${m.name}`
      const prev = this.ciSeen.get(key)
      this.ciSeen.set(key, m.state)
      if (this.state.ci.notify === false) continue
      const alert = runnerAlert(prev, m, this.ciWarned.has(m.name))
      if (alert === 'down') {
        this.ciWarned.add(m.name)
        this.host.sendText(`🔌 ${m.name} is offline — ${m.queued} job${m.queued === 1 ? '' : 's'} waiting on it.\nJobs are pinned per box, so they queue rather than move.`, 'done')
      } else if (alert === 'back') {
        this.ciWarned.delete(m.name)
        this.host.sendText(`🔌 ${m.name} is back.`, 'done')
      }
    }
  }

  /** The reason the watch exists: a gate that finishes while the phone is in a
   *  pocket says so. One line per transition, and only for the transitions worth
   *  a buzz — a run going from queued to running is not news. */
  private announceCiLandings(runs: { key: string; branch: string; state: string; startedAt: number; endedAt?: number; liveAt?: number; jobs?: { name: string; state: string; step?: string }[] }[]): void {
    const first = this.ciSeen.size === 0
    for (const r of runs) {
      const prev = this.ciSeen.get(r.key)
      this.ciSeen.set(r.key, r.state)
      // First look after a restart: adopt the board as the baseline. Announcing
      // it would re-buzz every branch that finished while the bridge was down.
      if (first || prev === undefined || prev === r.state) continue
      if (this.state.ci.notify === false) continue
      const mins = (a: number, b?: number) => (b && b > a ? ` · ${Math.max(1, Math.round((b - a) / 60_000))}m` : '')
      if (r.state === 'passed') this.host.sendText(`✅ Gate green — ${r.branch}${mins(r.startedAt, r.endedAt)}\nReady to ship.`, 'done')
      else if (r.state === 'failed') {
        const broke = r.jobs?.find((j) => j.state === 'failure')
        this.host.sendText(`❌ Gate failed — ${r.branch}${mins(r.startedAt, r.endedAt)}${broke ? `\n${broke.name}${broke.step ? `: ${broke.step}` : ''}` : ''}`, 'done')
      } else if (r.state === 'live') this.host.sendText(`🚀 Live — ${r.branch}${mins(r.startedAt, r.liveAt)} from push to production.`, 'done')
      else if (r.state === 'deploy-failed') this.host.sendText(`⚠️ The deploy failed — ${r.branch}. Roll back at Render → carrier → Deploys.`, 'done')
    }
  }

  /** Keep looking while something is in flight; stop when the board is quiet
   *  (or when `gh` has failed enough times that it clearly isn't going to work).
   *  The phone re-arms it by opening the board again. */
  private armCiWatch(): void {
    const wanted = this.state.ci.watch === true && this.ci.active && this.ci.fails < GH_FAILS_OFF
    if (wanted && !this.ciTimer) {
      this.ciTimer = setInterval(() => void this.tickCi(), CI_WATCH_MS)
    } else if (!wanted && this.ciTimer) {
      clearInterval(this.ciTimer)
      this.ciTimer = null
    }
  }

  private async tickCi(): Promise<void> {
    const report = await this.ci.fetch(true)
    this.announceCiLandings(report.runs)
    this.announceCiRunners(report.runners ?? [])
    // Volatile: a phone that isn't watching drops this, and one that is gets a
    // live board without polling. Either way nothing is stored for it.
    this.host.sendCi(report, this.state.ci.notify !== false, this.state.ci.auto !== false)
    this.armCiWatch()
  }

  // ---- fleet ops ----

  private async spawn(spawn: { project: string; branch?: string; attach?: string; mode?: string; progress?: string }): Promise<void> {
    const spec = this.config.projects[spawn.project]
    if (!spec) {
      this.host.sendText(`No project “${spawn.project}”. Configured: ${Object.keys(this.config.projects).join(', ') || '(none)'}`)
      return
    }
    let cwd: string
    let branch: string | undefined
    let worktree = false
    let sessionId: string | undefined
    let conductorWs: string | undefined
    let name: string
    try {
      if (spawn.attach) {
        if (this.sessionInUse(spawn.attach)) {
          this.host.sendText('That session is already running here — open its agent instead.')
          return
        }
        const info = await this.sessions.getSession(spawn.attach, spec)
        cwd = info?.cwd ?? spec.repo
        sessionId = spawn.attach
        branch = info?.branch
        name = info?.title ?? spawn.project
      } else {
        branch = spawn.branch || genBranch()
        const wt = await this.sessions.createWorktree(spec, branch)
        cwd = wt.path
        worktree = true
        conductorWs = wt.conductorWs
        // a placeholder, not a name: the workspace folder ("carrier · oslo"),
        // replaced by the first task's keywords the moment one arrives
        name = `${spawn.project} · ${basename(cwd)}`
      }
    } catch (e) {
      this.host.sendText(`Couldn't create the agent: ${(e as Error).message}`)
      return
    }
    const kp = generateIdentity()
    const rec: AgentRecord = {
      id: toB64u(randomBytes(6)),
      pk: toB64u(kp.publicKey),
      sk: toB64u(kp.privateKey),
      name: name.slice(0, 64),
      project: spawn.project,
      cwd,
      ...(branch ? { branch } : {}),
      worktree,
      model: this.config.model,
      ...(sessionId ? { sessionId } : {}),
      ...(conductorWs ? { conductorWs } : {}),
      // registered in Conductor's registry, invisible to the RUNNING app —
      // a catch-up bounce is owed once the first task gives it a session
      ...(conductorWs && this.bounce ? { needsBounce: true as const } : {}),
      ...(spawn.attach ? {} : { autoNamed: true as const }),
      // the owner made this one from the phone — never a mirror-window candidate
      pinned: true,
      activeAt: Date.now(),
      // The phone's setup sheet picked how this agent works — seed the record
      // so the engine is BORN with it (no a-ctl racing the first task).
      ...(spawn.mode ? { mode: spawn.mode } : {}),
      ...(spawn.progress ? { progress: spawn.progress } : {}),
      queue: [],
    }
    this.state.addAgent(rec)
    const rt = this.attachRuntime(rec)
    rt.start()
    this.announceRoster()
    // Attached to an existing conversation → backfill its recent transcript so
    // the phone chat opens right where the desktop left off. Once per agent
    // (histSent survives restarts); best-effort — the relay queues the frames
    // until the agent's socket is ready, and mailboxes them for an offline phone.
    void this.backfill(rec, rt)
  }

  /** Send an agent's transcript backfill ONCE — and only count it once it was
   *  actually handed over. An agent minted before the phone pairs has no owner
   *  yet; marking it sent on that silent no-op burned the history forever
   *  (sendPendingBackfills retries these when the owner arrives). */
  private async backfill(rec: AgentRecord, rt: AgentRuntime): Promise<void> {
    const sessionId = rec.sessionId
    if (!sessionId || rec.histSent) return
    const spec = this.config.projects[rec.project]
    if (!spec) return
    const hist = await this.sessions.getSessionHistory(sessionId, spec).catch(() => [])
    if (!hist.length) return
    // EVERY hist send continues from the current offset — never rewind it: the
    // tail may have advanced it first (its ids are consumed on the phone, and a
    // reused id is silently dropped there). The phone orders by timestamp, so
    // offsets are identity only.
    const base = rec.histOff ?? 0
    if (!rt.peer.sendHist(sessionId, hist, base)) return // no owner yet — retry on pin
    rec.histSent = true
    rec.histOff = base + hist.length
    this.state.save()
  }

  /** Deliver every backfill that couldn't go out yet (adopted/spawned while
   *  unpaired, or a crash between adopt and send). Serial — one list walk. */
  private async sendPendingBackfills(): Promise<void> {
    for (const rt of this.agents.values()) {
      if (rt.rec.sessionId && !rt.rec.histSent) await this.backfill(rt.rec, rt)
    }
  }

  /** Bring an archived agent back: revive the workspace on the desktop side
   *  (Conductor row → live, worktree re-attached from its branch if it was
   *  removed), unpark the record, and re-announce so the phone unparks too. */
  private async reviveAgent(pk: string): Promise<void> {
    const rec = this.state.agents.find((a) => a.pk === pk && a.archived)
    if (!rec || this.agents.has(pk)) return
    const spec = this.config.projects[rec.project]
    if (spec && (rec.worktree || rec.conductorWs)) {
      try {
        await this.sessions.reviveWorktree(rec.cwd, rec.branch, spec)
      } catch (e) {
        this.host.sendText(`Couldn't restore “${rec.name}”: ${(e as Error).message}`)
        return
      }
    }
    rec.archived = false
    delete rec.archivedAt
    rec.pinned = true // restored by hand — the owner wants this one around
    rec.activeAt = Date.now()
    this.state.save()
    // the running app still shows it parked in Archived
    if (rec.conductorWs) this.bounce?.request(`restored “${rec.name}”`)
    const rt = this.attachRuntime(rec)
    rt.start()
    this.announceRoster()
    void this.backfill(rec, rt) // deliver a backfill the archive interrupted (histSent-guarded)
  }

  private async closeAgent(pk: string, archive = false): Promise<void> {
    const rt = this.agents.get(pk)
    if (!rt) {
      // an ARCHIVED record has no runtime — closing it means "forget it for
      // good": the worktree already went at archive time, so just drop the
      // record and stop carrying it in the roster (the phone deletes its chat).
      const rec = this.state.agents.find((a) => a.pk === pk && a.archived)
      if (rec) {
        this.state.removeAgent(pk)
        this.announceRoster()
      }
      return
    }
    // A MIRRORED agent is a view of a desktop workspace — the workspace is the
    // source of truth, so a plain close degrades to archive (deleting desktop
    // work from the phone is not a thing; the mirror would resurrect it anyway).
    if (rt.rec.conductorWs) archive = true
    rt.stop()
    this.agents.delete(pk)
    // Archive = Conductor archive: the worktree goes either way (the branch and
    // session survive), but the record is kept and the Conductor workspace row
    // flips to 'archived' instead of vanishing.
    if (archive) this.state.archiveAgent(pk)
    else this.state.removeAgent(pk)
    if (rt.rec.worktree || rt.rec.conductorWs) {
      const spec = this.config.projects[rt.rec.project]
      if (rt.rec.conductorWs && this.bounce) {
        // A workspace the DESKTOP also owns, and Conductor reads its registry
        // only at launch (bounce.ts) — so until it is bounced it still lists
        // this workspace and still offers Archive on it. Its archive needs the
        // worktree to still be THERE; pulling the directory out from under it
        // is what turned that click into "Archiving failed. This workspace
        // might be corrupted." Split the two halves by their safe moment:
        //   · the registry row flips NOW. It has to: if Conductor relaunches on
        //     its own with the row still live, the mirror reconcile reads a live
        //     workspace against an archived record and UN-archives the agent.
        //   · the directory goes when the app is actually down, handed to the
        //     bounce. Whoever gets there first wins and the other is a no-op —
        //     the desktop's own archive removes it, and pruneWorktree treats an
        //     already-gone worktree as success.
        // The window costs at most one orphaned directory (a bridge restart
        // drops the pending action); an archived row nothing lists is inert,
        // and reviveWorktree already handles the worktree being present.
        const cwd = rt.rec.cwd
        await this.sessions.setWorkspaceState(cwd, archive)
        this.bounce.request(
          `${archive ? 'archived' : 'closed'} “${rt.rec.name}”`,
          spec
            ? async () => {
                // Deferred work has to re-read the world, not trust the intent
                // it was queued with: a Restore (from the phone, or on the
                // desktop) between the archive and the bounce puts this
                // workspace back, worktree and all, and a stale prune would
                // then delete live work. A row that is live again keeps its
                // directory; a row that is gone (a close) never had one to keep.
                const ws = (await this.sessions.listWorkspaces(spec)).find((w) => w.path === cwd)
                if (ws && !ws.archived) return
                await this.sessions.pruneWorktree(cwd, spec)
              }
            : undefined,
        )
      } else if (spec) {
        // No desktop to race: a plain worktree, or no bounce to defer to.
        await this.sessions.removeWorktree(rt.rec.cwd, spec, archive)
      }
    }
    this.announceRoster()
  }

  private async sendSessionsFor(project: string): Promise<void> {
    const spec = this.config.projects[project]
    if (!spec) return
    const list = await this.sessions.listSessions(spec)
    this.host.sendSessions(
      project,
      list.map((s) => ({ id: s.id, title: s.title, ...(s.branch ? { branch: s.branch } : {}), updatedAt: s.updatedAt })),
    )
  }

  private sessionInUse(sessionId: string): boolean {
    for (const rt of this.agents.values()) if (rt.rec.sessionId === sessionId) return true
    return false
  }

  private announceRoster(): void {
    // LIVE agents first, most recently worked-in first. The order only matters
    // at the cap: a roster the phone accepts carries at most MAX_HOST_AGENTS
    // entries, and anything past that is not merely hidden — the phone reads
    // absence as "the host forgot this agent" and DELETES the chat. So the cut,
    // if there must be one, takes archived records before live agents and the
    // least recent before the rest; the mirror keeps the fleet inside the cap
    // (see syncMirror) precisely so this slice is a no-op in practice.
    const live = [...this.agents.values()]
      .sort((a, b) => (b.rec.activeAt ?? 0) - (a.rec.activeAt ?? 0))
      .map((rt) => ({
        pk: rt.pk,
        name: rt.rec.name,
        state: rt.state, // includes desktop-driven busy, not just our own queue
        // sliced to what the wire accepts BEFORE the fit below measures it —
        // a project name is a config key, with no length of its own
        ...(rt.rec.project ? { project: rt.rec.project.slice(0, 120) } : {}),
        ...(rt.rec.branch ? { branch: rt.rec.branch.slice(0, 120) } : {}),
      }))
    // Archived agents ride along with state:'archived' (a loose enum value) so
    // the phone can park a workspace archived ON THE DESKTOP without ever
    // having seen a swipe — old phones just render an odd state chip.
    const archived = this.state.agents
      .filter((a) => a.archived)
      .sort((a, b) => (b.archivedAt ?? b.activeAt ?? 0) - (a.archivedAt ?? a.activeAt ?? 0))
      .map((a) => ({
        pk: a.pk,
        name: a.name,
        state: 'archived',
        ...(a.project ? { project: a.project.slice(0, 120) } : {}),
        ...(a.branch ? { branch: a.branch.slice(0, 120) } : {}),
      }))
    const all = [...live, ...archived]
    // The cut is by COUNT and by BYTES: the roster travels as one v1 frame, and
    // one over the frame cap is dropped unread — the whole fleet, not the tail.
    const agents = fitHostRoster(all)
    if (all.length > agents.length) console.error(`[host] roster over the cap: ${all.length} agents, announcing ${agents.length} (the rest drop from the phone until the fleet shrinks)`)
    const projects = Object.keys(this.config.projects).map((name) => {
      const ws = this.wsCounts.get(name)
      return { name, ...(ws !== undefined ? { ws } : {}) }
    })
    this.host.sendHostRoster(agents, projects)
  }

  // ---- Conductor mirror ----

  /** Collapse a registry listing to one row per workspace_path, live winning.
   *  Conductor may hold SEVERAL rows for one path — an archived predecessor
   *  that once used the directory plus the live workspace that reuses it — and
   *  judging by any single row archived a LIVE workspace here (the phone showed
   *  a running session parked in Archived). */
  private static byPath(wss: ConductorWorkspace[]): Map<string, ConductorWorkspace> {
    const out = new Map<string, ConductorWorkspace>()
    for (const ws of wss) {
      const prev = out.get(ws.path)
      if (!prev || (prev.archived && !ws.archived)) out.set(ws.path, ws)
    }
    return out
  }

  /** When a workspace was last WORKED IN, as best the Mac can tell without
   *  mirroring it: the registry's own touch (rename/state/session changes),
   *  the transcript file's mtime (every desktop turn writes it — the signal
   *  the registry does not carry), and, once mirrored, the agent's own record
   *  (a phone task, a tail tick). This is what the live window ranks by, so a
   *  workspace someone typed in this morning outranks one renamed last week. */
  private recency(ws: ConductorWorkspace, rec?: AgentRecord): number {
    let at = Math.max(ws.updatedAt ?? 0, rec?.activeAt ?? 0)
    if (ws.sessionId) {
      try {
        at = Math.max(at, statSync(transcriptPathFor(ws.path, ws.sessionId, process.env['CARRIER_BRIDGE_PROJECTS_DIR'])).mtimeMs)
      } catch {
        /* no transcript yet — the registry touch is all there is */
      }
    }
    return at
  }

  /** The sidebar name for a workspace: Conductor's own, else the session's
   *  title, else the branch tip, else the folder. `sessions` is the project's
   *  lazily-listed session list (one SDK read per project per pass at most). */
  private async wsName(ws: ConductorWorkspace, project: string, spec: ProjectSpec, cache: { sessions: { id: string; title: string }[] | null }): Promise<string> {
    let name = ws.name
    if (!name && ws.sessionId) {
      cache.sessions ??= await this.sessions.listSessions(spec)
      name = cache.sessions.find((s) => s.id === ws.sessionId)?.title ?? null
    }
    return name || ws.branch?.split('/').pop() || ws.path.split('/').pop() || project
  }

  /** One reconcile pass, in five moves:
   *   1. every mirrored record follows its desktop workspace — archived there →
   *      parked here (and back), renamed → renamed, session moved → retargeted;
   *   2. LIVE workspaces with no record become agents, most recently worked-in
   *      first, until the live window (mirrorLive) is full — the phone's
   *      working set, not the whole registry;
   *   3. mirror-born live agents nobody touched from the phone and that slid
   *      out of that window are let go again (the desktop keeps the workspace;
   *      the browser re-opens it in one tap) — which is what keeps a new
   *      desktop workspace able to appear at all once the window is full;
   *   4. the registry's most recently ARCHIVED workspaces park on the phone as
   *      record-only mirrors (the Archived list), a sliding window per project
   *      over the TOTAL, never a per-pass allowance;
   *   5. whatever still overshoots MAX_HOST_AGENTS is cut from the archived
   *      side, least recently archived first — the roster cannot carry it, and
   *      a record the roster cannot carry is a chat the phone has already lost.
   *  A pass requested while one runs is coalesced into ONE follow-up pass (the
   *  watch fires in bursts; skipping outright could drop the last burst's
   *  state). */
  private async syncMirror(): Promise<void> {
    if (this.mirroring) {
      this.mirrorAgain = true
      return
    }
    this.mirroring = true
    this.lastMirrorAt = Date.now() // stamped at the START: what the connect-floor measures is "a pass has been spent recently", running or done
    try {
      let changed = false
      const counts = new Map<string, number>()
      const seen: { project: string; spec: ProjectSpec; ws: ConductorWorkspace; cache: { sessions: { id: string; title: string }[] | null } }[] = []
      for (const [project, spec] of Object.entries(this.config.projects)) {
        const wss = await this.sessions.listWorkspaces(spec)
        if (!wss.length) continue
        const rows = HostController.byPath(wss)
        counts.set(project, rows.size)
        const cache = { sessions: null }
        for (const ws of rows.values()) seen.push({ project, spec, ws, cache })
      }
      // the workspace counts ride the roster (the phone's "Open a workspace"
      // door) — a change there is worth an announce on its own
      if (counts.size !== this.wsCounts.size || [...counts].some(([k, v]) => this.wsCounts.get(k) !== v)) {
        this.wsCounts = counts
        changed = true
      }
      const byCwd = new Map(this.state.agents.map((a) => [a.cwd, a]))

      // 1. records follow the desktop
      for (const { ws } of seen) {
        const rec = byCwd.get(ws.path)
        if (!rec) continue
        if (ws.archived && !rec.archived) {
          // archived on the desktop → archive the mirror (stop + park)
          this.agents.get(rec.pk)?.stop()
          this.agents.delete(rec.pk)
          this.state.archiveAgent(rec.pk)
          changed = true
          continue
        }
        if (ws.archived) continue
        if (rec.archived) {
          // restored on the desktop (or mis-parked by the duplicate-row bug
          // byPath guards against) → un-park the mirror and bring its runtime back
          rec.archived = false
          delete rec.archivedAt
          this.state.save()
          if (!this.agents.has(rec.pk)) {
            const rt = this.attachRuntime(rec)
            rt.start()
            void this.backfill(rec, rt) // histSent-guarded no-op when already delivered
          }
          changed = true
        }
        if (ws.name && rec.name !== ws.name) {
          rec.name = ws.name.slice(0, 64) // renamed in Conductor → phone follows
          this.state.save()
          changed = true
        }
        if (ws.branch && rec.branch !== ws.branch) {
          rec.branch = ws.branch.slice(0, 120)
          this.state.save()
          changed = true
        }
        if (ws.sessionId && rec.sessionId !== ws.sessionId) {
          // the desktop moved this workspace onto another session — the
          // phone chat follows it (tail included) instead of forking
          rec.sessionId = ws.sessionId
          this.state.save()
          this.agents.get(rec.pk)?.retargetSession()
        } else if (!ws.sessionId && rec.sessionId) {
          // phone-born session, hole in the registry — fill it so a
          // Conductor relaunch opens the workspace ON its conversation
          void this.sessions.setActiveSession(ws.path, rec.sessionId)
        }
        if (rec.needsBounce && rec.sessionId) {
          // its first task is running: name + session are in the
          // registry, so the relaunched app opens straight into the
          // conversation and its own mirror takes the live view over
          delete rec.needsBounce
          this.state.save()
          this.bounce?.request(`new agent “${rec.name}”`)
        }
      }

      // 2+3. THE LIVE WINDOW. Every live desktop workspace that is not the
      //    owner's own (pinned: spawned / opened / tasked from the phone) is a
      //    candidate, ranked by when it was last worked in; the top `live` of
      //    them are the window — the phone's working set. Members without a
      //    record are adopted; mirror-born records that fell outside it are let
      //    go again (the desktop keeps the workspace; the browser re-opens it
      //    in one tap). Computed as ONE target set, so a pass never mints an
      //    identity it prunes a moment later, and so the window CONVERGES on
      //    the most recent rather than filling once and freezing (which is how
      //    a Mac with 164 workspaces showed the oldest 24, forever). Pinned
      //    agents ride on top of the window — the owner chose those.
      const liveCount = () => this.state.agents.filter((a) => !a.archived).length
      const candidates = seen
        .filter(({ ws }) => {
          if (ws.archived) return false
          const rec = byCwd.get(ws.path)
          // mirror-born only: a worktree WE made is phone-born even on a record
          // from before `pinned` existed, and never the window's to take
          return !rec || (!!rec.conductorWs && !rec.worktree && !rec.pinned)
        })
        .map((x) => ({ ...x, rec: byCwd.get(x.ws.path), at: this.recency(x.ws, byCwd.get(x.ws.path)) }))
        .sort((a, b) => b.at - a.at)
      const window = candidates.slice(0, this.windows.live)
      const inWindow = new Set(window.map((c) => c.ws.path))
      let paced = false
      for (const { project, spec, ws, cache, rec, at } of window) {
        if (rec) continue // already mirrored — it stays
        if (liveCount() >= MAX_HOST_AGENTS) break
        if (!this.mayAdopt()) {
          paced = true
          break
        }
        this.adoptWorkspace(project, ws, await this.wsName(ws, project, spec, cache), { activeAt: at })
        changed = true
      }
      if (paced) console.error(`[host] mirroring a workspace at a time (${ADOPT_PER_MIN}/min): each one registers a new identity with the relay — the rest arrive over the next few minutes`)
      for (const { rec } of candidates.slice(this.windows.live)) {
        if (!rec || rec.archived || inWindow.has(rec.cwd)) continue
        this.agents.get(rec.pk)?.stop()
        this.agents.delete(rec.pk)
        this.state.removeAgent(rec.pk)
        changed = true
      }

      // 4. Desktop workspaces ARCHIVED before we ever saw them park on the phone
      //    too — part of the handover. The mirror CONVERGES on the registry's
      //    `archived`-window most recently touched archived workspaces PER
      //    PROJECT: it is a sliding window over the TOTAL, not a per-pass
      //    allowance (a per-pass bound adopted 15 MORE every tick until the
      //    roster cap — the 61-ghost folder). Window members arrive as records
      //    only (no runtime, no backfill; a Restore brings all three);
      //    record-only mirrors that slid out of the window are dropped again.
      //    An archived agent with real history (histOff set — it lived here
      //    once) is kept past the window; only the cap below ever prunes it.
      const parkable: { project: string; spec: ProjectSpec; ws: ConductorWorkspace; cache: { sessions: { id: string; title: string }[] | null } }[] = []
      for (const project of new Set(seen.map((x) => x.project))) {
        const keep = seen
          .filter((x) => x.project === project && x.ws.archived)
          .sort((a, b) => (b.ws.updatedAt ?? 0) - (a.ws.updatedAt ?? 0))
          .slice(0, this.windows.archived)
        const keepIds = new Set(keep.map((x) => x.ws.id))
        for (const a of [...this.state.agents]) {
          if (!a.archived || !a.conductorWs || a.project !== project || a.histOff != null) continue
          if (keepIds.has(a.conductorWs)) continue
          this.state.removeAgent(a.pk)
          changed = true
        }
        parkable.push(...keep.filter((x) => !byCwd.has(x.ws.path)))
      }
      // 5. THE ROSTER BUDGET, archived side. Live agents always ride; archived
      //    fill what is left — `room` slots — most recently archived first, and
      //    the candidates are BOTH the archived records already here (ranked by
      //    when they were archived) AND the window members not yet parked
      //    (ranked by the desktop's touch). One ranking, one line: rows above
      //    it get parked, records below it are dropped. Computed together so a
      //    fleet AT the cap still slides — park-until-full alone froze the
      //    Archived list on whatever reached the cap first, and a record past
      //    the line would be cut from the roster anyway (the phone reads a
      //    roster that omits an agent as "forgotten" and removes the chat), so
      //    keeping it only let the fleet silently outgrow its own announcement.
      const room = Math.max(0, MAX_HOST_AGENTS - this.state.agents.filter((a) => !a.archived).length)
      const ranked: { at: number; rec?: AgentRecord; row?: (typeof parkable)[number] }[] = [
        ...this.state.agents.filter((a) => a.archived).map((a) => ({ at: a.archivedAt ?? a.activeAt ?? 0, rec: a })),
        ...parkable.map((row) => ({ at: row.ws.updatedAt ?? 0, row })),
      ].sort((a, b) => b.at - a.at)
      for (const [i, c] of ranked.entries()) {
        if (i < room) {
          if (c.row) {
            const { project, spec, ws, cache } = c.row
            this.adoptWorkspace(project, ws, await this.wsName(ws, project, spec, cache), { parked: true, activeAt: ws.updatedAt ?? 0 })
            changed = true
          }
        } else if (c.rec) {
          this.state.removeAgent(c.rec.pk)
          changed = true
        }
      }

      if (changed) this.announceRoster()
    } catch {
      /* polling is best-effort; the next tick retries */
    } finally {
      this.mirroring = false
      if (this.mirrorAgain) {
        this.mirrorAgain = false
        void this.syncMirror()
      }
    }
  }

  /** Mint an agent for an existing Conductor workspace (no new worktree).
   *  `parked` = the workspace is archived on the desktop: record only — the
   *  runtime, worktree and transcript all arrive with a Restore. `pinned` =
   *  the owner asked for this one by name (the workspace browser): it is theirs
   *  to close, never the live window's to swap out. Returns the record. */
  /** May the mirror mint one more live agent this minute? (see ADOPT_PER_MIN).
   *  Consumes the slot when it says yes. Only the MIRROR asks: a workspace the
   *  owner spawned or opened from the phone is one identity they waited for. */
  private mayAdopt(): boolean {
    const now = Date.now()
    if (now - this.adoptWindow.at >= 60_000) this.adoptWindow = { at: now, n: 0 }
    if (this.adoptWindow.n >= ADOPT_PER_MIN) return false
    this.adoptWindow.n++
    return true
  }

  private adoptWorkspace(project: string, ws: ConductorWorkspace, name: string, opts: { parked?: boolean; pinned?: boolean; activeAt?: number } = {}): AgentRecord {
    const kp = generateIdentity()
    const rec: AgentRecord = {
      id: toB64u(randomBytes(6)),
      pk: toB64u(kp.publicKey),
      sk: toB64u(kp.privateKey),
      name: name.slice(0, 64),
      project,
      cwd: ws.path,
      ...(ws.branch ? { branch: ws.branch } : {}),
      worktree: false,
      model: this.config.model,
      ...(ws.sessionId ? { sessionId: ws.sessionId } : {}),
      conductorWs: ws.id,
      ...(opts.parked ? { archived: true as const, ...(ws.updatedAt ? { archivedAt: ws.updatedAt } : {}) } : {}),
      ...(opts.pinned ? { pinned: true as const } : {}),
      ...(opts.activeAt ? { activeAt: opts.activeAt } : {}),
      queue: [],
    }
    this.state.addAgent(rec)
    if (opts.parked) return rec
    const rt = this.attachRuntime(rec)
    rt.start()
    void this.backfill(rec, rt)
    return rec
  }

  // ---- the workspace browser (a-ws-req → a-ws, a-spawn{ws}) ----

  /** The project's Conductor workspaces, for the phone's browser: live first
   *  and most recently worked-in first, then archived the same way, capped at
   *  MAX_HOST_WS with the true total alongside. Each row names the agent
   *  already mirroring it (if any), so the phone opens that chat instead of
   *  minting a twin. An honest line when there is nothing to list. */
  private async sendWorkspacesFor(project: string): Promise<void> {
    const spec = this.config.projects[project]
    if (!spec) return
    const wss = await this.sessions.listWorkspaces(spec).catch(() => [] as ConductorWorkspace[])
    const rows = [...HostController.byPath(wss).values()]
    if (!rows.length) {
      this.host.sendWs(project, 0, [], 'No Conductor workspaces for this project — it is not a Conductor repo on this Mac, or Conductor is not installed.')
      return
    }
    const byCwd = new Map(this.state.agents.map((a) => [a.cwd, a]))
    const cache = { sessions: null as { id: string; title: string }[] | null }
    const ranked = rows
      .map((ws) => ({ ws, rec: byCwd.get(ws.path), at: this.recency(ws, byCwd.get(ws.path)) }))
      .sort((a, b) => Number(a.ws.archived) - Number(b.ws.archived) || b.at - a.at)
      .slice(0, MAX_HOST_WS)
    const out: { id: string; name: string; state: string; branch?: string; updatedAt?: number; agent?: string }[] = []
    for (const { ws, rec, at } of ranked) {
      out.push({
        id: ws.id,
        name: rec?.name ?? (await this.wsName(ws, project, spec, cache)),
        state: ws.archived ? 'archived' : 'live',
        ...(ws.branch ? { branch: ws.branch } : {}),
        ...(at ? { updatedAt: at } : {}),
        ...(rec ? { agent: rec.pk } : {}),
      })
    }
    this.host.sendWs(project, rows.length, out)
  }

  /** Open a Conductor workspace as an agent, by registry id — the browser's
   *  tap. Four cases, all ending in a live agent the phone can open: already
   *  mirrored live → just pin it (the phone has the chat); mirrored but parked
   *  → restore it; live on the desktop with no record → adopt it (runtime +
   *  backfill, pinned); archived on the desktop with no record → park a record
   *  and restore it (worktree re-added from its branch). */
  private async openWorkspace(project: string, wsId: string): Promise<void> {
    const spec = this.config.projects[project]
    if (!spec) {
      this.host.sendText(`No project “${project}”. Configured: ${Object.keys(this.config.projects).join(', ') || '(none)'}`)
      return
    }
    const wss = await this.sessions.listWorkspaces(spec).catch(() => [] as ConductorWorkspace[])
    const hit = wss.find((w) => w.id === wsId)
    // the canonical row for its directory (live wins over an archived twin)
    const ws = hit ? (HostController.byPath(wss).get(hit.path) ?? hit) : undefined
    if (!ws) {
      this.host.sendText('That workspace is no longer in Conductor’s registry — open the list again.')
      return
    }
    const rec = this.state.agents.find((a) => a.cwd === ws.path)
    if (rec && !rec.archived) {
      if (!rec.pinned) {
        rec.pinned = true
        this.state.save()
      }
      this.announceRoster() // nothing new — the phone opens the chat it has
      return
    }
    if (rec) {
      await this.reviveAgent(rec.pk) // pins + announces
      return
    }
    const cache = { sessions: null as { id: string; title: string }[] | null }
    const name = await this.wsName(ws, project, spec, cache)
    if (!ws.archived) {
      this.adoptWorkspace(project, ws, name, { pinned: true, activeAt: Date.now() })
      this.announceRoster()
      return
    }
    const parked = this.adoptWorkspace(project, ws, name, { parked: true, pinned: true })
    await this.reviveAgent(parked.pk)
  }
}
