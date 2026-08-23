// Conductor catch-up bounce: the desktop app reads its workspace registry ONLY
// at launch (verified empirically — external row inserts, an app reopen and
// deep links all leave the running app blind), so a workspace the bridge
// creates for a phone-born agent stays invisible until Conductor is next
// relaunched. This module closes that gap by relaunching it: quit + background
// reopen, executed only at a moment it can't cost anything — no desktop-driven
// agent mid-turn, no terminal running a command, the user not actively in the
// app. Sessions themselves survive a relaunch (Conductor resumes them from the
// transcript, proven on this very feature's own build session), and bridge-run
// agents live under the bridge process, untouched.
//
// The manager holds a PENDING set of reasons (spawn/revive/close), coalesces
// them into one bounce, and retries deferred verdicts until the desktop goes
// quiet. Pending clears when the app isn't running at all — a cold launch
// reads the registry anyway, which is the one behavior we can rely on.

import { execFile } from 'node:child_process'
import { appendFileSync, readdirSync, statSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { promisify } from 'node:util'

const exec = promisify(execFile)

export interface DesktopSnapshot {
  /** Conductor's app process, null = not running */
  appPid: number | null
  /** desktop-driven agent processes that look mid-turn */
  busyAgents: number
  /** Conductor terminal shells currently running a command */
  activeTerminals: number
  /** ms since the user last touched keyboard/mouse */
  idleMs: number
  /** Conductor is the frontmost app */
  conductorFrontmost: boolean
}

export interface DesktopDriver {
  snapshot(): Promise<DesktopSnapshot>
  /** Graceful SIGTERM + wait. true = the process is gone. */
  terminate(pid: number): Promise<boolean>
  launch(): Promise<void>
}

export interface BounceOpts {
  /** settle time between a request and the first attempt */
  debounceMs: number
  /** re-check cadence while a deferred bounce stays pending */
  retryMs: number
  /** floor between two bounces (also applied after a failed terminate) */
  cooldownMs: number
  /** input this recent + Conductor frontmost = the user is IN the app */
  activeMs: number
  /** how long terminate() waits for the app to exit */
  termWaitMs: number
  /** a transcript written this recently marks its agent process mid-turn */
  transcriptFreshMs: number
}

export function envBounceOpts(): BounceOpts {
  const n = (k: string, d: number) => Number(process.env[k]) || d
  return {
    debounceMs: n('CARRIER_BRIDGE_BOUNCE_DEBOUNCE_MS', 3_000),
    retryMs: n('CARRIER_BRIDGE_BOUNCE_RETRY_MS', 30_000),
    cooldownMs: n('CARRIER_BRIDGE_BOUNCE_COOLDOWN_MS', 300_000),
    activeMs: n('CARRIER_BRIDGE_BOUNCE_ACTIVE_MS', 45_000),
    termWaitMs: n('CARRIER_BRIDGE_BOUNCE_TERM_WAIT_MS', 8_000),
    transcriptFreshMs: n('CARRIER_BRIDGE_BOUNCE_TRANSCRIPT_FRESH_MS', 90_000),
  }
}

export type BounceVerdict = 'go' | 'no-app' | 'agents-busy' | 'terminal-busy' | 'user-active' | 'cooldown'

/** PURE: is this a moment a relaunch costs nothing? Ordered so the reasons
 *  that end the attempt outrank the ones that merely postpone it. */
export function bounceVerdict(snap: DesktopSnapshot, sinceLastBounceMs: number, o: BounceOpts): BounceVerdict {
  if (snap.appPid == null) return 'no-app'
  if (sinceLastBounceMs < o.cooldownMs) return 'cooldown'
  if (snap.busyAgents > 0) return 'agents-busy'
  if (snap.activeTerminals > 0) return 'terminal-busy'
  if (snap.conductorFrontmost && snap.idleMs < o.activeMs) return 'user-active'
  return 'go'
}

export class ConductorBounce {
  private pending = new Set<string>()
  private deferred: (() => Promise<void>)[] = []
  private lastBounceAt = 0
  private timer: ReturnType<typeof setTimeout> | null = null
  private ticking = false
  private lastVerdict: BounceVerdict | null = null

  constructor(
    private readonly driver: DesktopDriver,
    private readonly o: BounceOpts = envBounceOpts(),
  ) {}

  /**
   * Note a registry change the running desktop can't see. Coalesced — any
   * number of requests resolve in the single next bounce.
   *
   * `after` is work that must not happen while Conductor is UP: it runs at the
   * moment the app is confirmed down (just terminated, or not running at all),
   * before the relaunch. Deleting a worktree directory is the case this exists
   * for — a running Conductor still lists that workspace and still offers
   * Archive on it, and its archive needs the directory to still be there.
   */
  request(reason: string, after?: () => Promise<void>): void {
    this.pending.add(reason)
    if (after) this.deferred.push(after)
    this.schedule(this.o.debounceMs)
  }

  /** Run what was waiting for the app to be down. NEVER throws: by the time
   *  this is called we may already have quit Conductor, and we owe it a
   *  relaunch whatever a single action does. */
  private async runDeferred(): Promise<void> {
    const jobs = this.deferred
    this.deferred = []
    for (const job of jobs) {
      try {
        await job()
      } catch (e) {
        console.error(`[bounce] deferred action failed: ${(e as Error).message}`)
      }
    }
  }

  stop(): void {
    if (this.timer) clearTimeout(this.timer)
    this.timer = null
  }

  private schedule(ms: number): void {
    if (this.timer) return
    this.timer = setTimeout(() => {
      this.timer = null
      void this.tick()
    }, ms)
  }

  private async tick(): Promise<void> {
    if (this.ticking || this.pending.size === 0) return
    this.ticking = true
    try {
      const snap = await this.driver.snapshot()
      const verdict = bounceVerdict(snap, Date.now() - this.lastBounceAt, this.o)
      if (verdict !== this.lastVerdict) {
        this.lastVerdict = verdict
        if (verdict !== 'go') console.log(`[bounce] holding (${verdict}) — ${this.pending.size} change(s) pending`)
      }
      if (verdict === 'no-app') {
        // not running: its next launch reads the registry — nothing owed. The
        // deferred work was only ever waiting for the app to be down, and it is.
        await this.runDeferred()
        this.pending.clear()
        return
      }
      if (verdict !== 'go') {
        this.schedule(this.o.retryMs)
        return
      }
      const reasons = [...this.pending].join(', ')
      if (!(await this.driver.terminate(snap.appPid as number))) {
        // wouldn't exit (dialog up, hung) — leave it alone, try again later.
        // The deferred work stays deferred: the app is still up, which is the
        // one condition it is waiting out.
        console.error('[bounce] Conductor did not exit — leaving it running')
        this.lastBounceAt = Date.now()
        this.schedule(this.o.retryMs)
        return
      }
      await this.runDeferred() // the app is down — this is the safe window
      await this.driver.launch()
      this.lastBounceAt = Date.now()
      this.pending.clear()
      console.log(`[bounce] relaunched Conductor to pick up: ${reasons}`)
    } catch (e) {
      console.error(`[bounce] ${(e as Error).message}`)
      this.schedule(this.o.retryMs)
    } finally {
      this.ticking = false
    }
  }
}

// ---- real desktop (macOS) ----

interface Proc {
  pid: number
  ppid: number
  cpu: number
  cmd: string
}

const APP_CMD = /Conductor\.app\/Contents\/MacOS\/conductor(\s|$)/
// Conductor's own plumbing — never evidence of user work. Its session-mirror
// claude processes tail transcripts for the UI; killing one mid-import is fine
// (the relaunch re-imports), so they must not read as busy agents.
const INFRA = /\/bin\/\.internal\/conductor-runtime|--session-mirror/
const SHELL = /^-?(?:.*\/)?(?:zsh|bash|fish|sh)(?:\s|$)/

export class DarwinDesktop implements DesktopDriver {
  constructor(
    private readonly o: BounceOpts = envBounceOpts(),
    private readonly projectsDir = join(homedir(), '.claude', 'projects'),
  ) {}

  async snapshot(): Promise<DesktopSnapshot> {
    const table = await this.psTable()
    const app = table.find((p) => APP_CMD.test(p.cmd))
    if (!app) return { appPid: null, busyAgents: 0, activeTerminals: 0, idleMs: 0, conductorFrontmost: false }
    const kids = new Map<number, Proc[]>()
    for (const p of table) {
      const list = kids.get(p.ppid)
      if (list) list.push(p)
      else kids.set(p.ppid, [p])
    }
    const desc: Proc[] = []
    const walk = (pid: number) => {
      for (const c of kids.get(pid) ?? []) {
        desc.push(c)
        walk(c.pid)
      }
    }
    walk(app.pid)
    let busyAgents = 0
    let activeTerminals = 0
    for (const p of desc) {
      if (INFRA.test(p.cmd)) continue
      const children = (kids.get(p.pid) ?? []).length
      if (SHELL.test(p.cmd)) {
        // a Conductor terminal (a direct child of the app) running a command;
        // deeper shells are agent tool activity and count via their parent
        if (p.ppid === app.pid && children > 0) activeTerminals++
        continue
      }
      // Mid-turn evidence, cheapest first: spawned tools, CPU, and finally a
      // fresh transcript write — the one that catches an agent quietly waiting
      // on the API with zero CPU and no children.
      if (children > 0 || p.cpu >= 1.5 || (await this.transcriptFresh(p.pid))) busyAgents++
    }
    return {
      appPid: app.pid,
      busyAgents,
      activeTerminals,
      idleMs: await this.idleMs(),
      conductorFrontmost: await this.frontmost(),
    }
  }

  async terminate(pid: number): Promise<boolean> {
    try {
      process.kill(pid, 'SIGTERM')
    } catch {
      return true // already gone
    }
    const until = Date.now() + this.o.termWaitMs
    while (Date.now() < until) {
      await new Promise((r) => setTimeout(r, 250))
      try {
        process.kill(pid, 0)
      } catch {
        return true
      }
    }
    return false
  }

  async launch(): Promise<void> {
    await exec('open', ['-g', '-b', 'com.conductor.app'], { timeout: 15_000 })
  }

  private async psTable(): Promise<Proc[]> {
    const { stdout } = await exec('ps', ['-axo', 'pid=,ppid=,pcpu=,command='], { timeout: 10_000, maxBuffer: 8 * 1024 * 1024 })
    const rows: Proc[] = []
    for (const line of stdout.split('\n')) {
      const m = /^\s*(\d+)\s+(\d+)\s+([\d.]+)\s+(.+)$/.exec(line)
      if (m) rows.push({ pid: Number(m[1]), ppid: Number(m[2]), cpu: Number(m[3]), cmd: m[4] as string })
    }
    return rows
  }

  /** Was this process's session transcript written moments ago? Its cwd names
   *  the ~/.claude/projects dir (both historical munge shapes). Best-effort —
   *  any failure reads as "not fresh" so it can only under-defer, never wedge. */
  private async transcriptFresh(pid: number): Promise<boolean> {
    try {
      const { stdout } = await exec('lsof', ['-a', '-p', String(pid), '-d', 'cwd', '-Fn'], { timeout: 5_000 })
      const cwd = stdout.split('\n').find((l) => l.startsWith('n'))?.slice(1)
      if (!cwd) return false
      const now = Date.now()
      for (const munged of [cwd.replace(/\//g, '-'), cwd.replace(/[/.]/g, '-')]) {
        const dir = join(this.projectsDir, munged)
        let names: string[]
        try {
          names = readdirSync(dir)
        } catch {
          continue
        }
        for (const n of names) {
          if (!n.endsWith('.jsonl')) continue
          try {
            if (now - statSync(join(dir, n)).mtimeMs < this.o.transcriptFreshMs) return true
          } catch {
            /* raced a delete */
          }
        }
      }
    } catch {
      /* lsof unavailable/denied — fall through */
    }
    return false
  }

  private async idleMs(): Promise<number> {
    try {
      const { stdout } = await exec('ioreg', ['-c', 'IOHIDSystem', '-d', '4'], { timeout: 5_000, maxBuffer: 4 * 1024 * 1024 })
      const m = /"HIDIdleTime"\s*=\s*(\d+)/.exec(stdout)
      if (m) return Number(m[1]) / 1e6 // ns → ms
    } catch {
      /* fall through */
    }
    return 0 // unknown reads as "active" — the cautious side
  }

  private async frontmost(): Promise<boolean> {
    try {
      const { stdout: asn } = await exec('lsappinfo', ['front'], { timeout: 5_000 })
      if (!asn.trim()) return false
      const { stdout } = await exec('lsappinfo', ['info', '-only', 'bundleid', asn.trim()], { timeout: 5_000 })
      return stdout.includes('com.conductor.app')
    } catch {
      return false
    }
  }
}

/** Test-seam driver: an always-quiet desktop that records terminate/launch as
 *  JSON lines in CARRIER_BRIDGE_BOUNCE_LOG — how the integration suite proves
 *  the spawn→bounce plumbing end to end without a real Conductor. */
export class LogDesktop implements DesktopDriver {
  constructor(private readonly path: string) {}
  async snapshot(): Promise<DesktopSnapshot> {
    return { appPid: 4242, busyAgents: 0, activeTerminals: 0, idleMs: 3_600_000, conductorFrontmost: false }
  }
  async terminate(pid: number): Promise<boolean> {
    appendFileSync(this.path, JSON.stringify({ ev: 'terminate', pid }) + '\n')
    return true
  }
  async launch(): Promise<void> {
    appendFileSync(this.path, JSON.stringify({ ev: 'launch' }) + '\n')
  }
}
