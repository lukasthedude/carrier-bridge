// Self-update: the bridge keeps ITSELF current, so "pull and restart the
// bridge" stops being a chore its operator has to remember (and its author has
// to explain). The shipped reality was that nobody did it: the public mirror's
// one real user ran a five-week-old bridge and debugged limits that had been
// lifted a fortnight earlier, and even the author's own launchd bridge trailed
// main by days.
//
// The rules, in the order they protect things:
//   · fast-forward ONLY, on the branch the checkout is already on. A dirty
//     tree or a diverged branch means a human is working here — say so once
//     and stand down. This must never eat anyone's work.
//   · the working tree is not touched until every agent is QUIET (no running
//     task, no pending question) — an `npm ci` under a live task is how a run
//     dies half-way for no reason the operator can see. While something runs,
//     hold and retry on a short leash.
//   · only a change that REACHES THE BRIDGE restarts it: bridge/**, the src/
//     modules the bridge actually imports (the closure is walked at check
//     time, not hard-coded — a hard-coded list is how the mirror's SYNC.md
//     went stale), and the dependency manifests. In the app repo most merges
//     touch neither, and a pull-without-restart keeps the checkout fresh at
//     zero cost. In the mirror, everything is bridge-relevant anyway.
//   · after pulling, a SMOKE CHECK boots the new code in a child
//     (`--selfcheck`: config + module graph + SDK presence, then exit). If it
//     fails, the update is rolled back to the exact previous commit and the
//     running — provably working — bridge stays up. An update must never turn
//     a working bridge into a crash loop.
//   · the restart itself: under launchd (XPC_SERVICE_NAME=com.carrier.*,
//     KeepAlive=true) a clean exit IS the restart; from a terminal the bridge
//     re-execs itself so `npm start` keeps running the new code.
//
// Off with `"autoUpdate": false` (or no git checkout — a tarball install just
// logs once and never checks again).

import { execFile } from 'node:child_process'
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { dirname, join, relative, resolve } from 'node:path'
import { promisify } from 'node:util'

const exec = promisify(execFile)

/** How often to look for an update, and how long to wait before retrying when
 *  agents are busy. Env-tunable for the tests. */
const CHECK_MS = Number(process.env['CARRIER_BRIDGE_UPDATE_MS']) || 6 * 60 * 60_000
const BUSY_RETRY_MS = Number(process.env['CARRIER_BRIDGE_UPDATE_RETRY_MS']) || 10 * 60_000
/** The smoke child gets a real but bounded window — a cold tsx parse of the
 *  bridge takes a few seconds, a hang must not wedge the updater forever. */
const SELFCHECK_TIMEOUT_MS = 120_000

export type UpdateOutcome =
  | 'disabled' // not a git checkout — said so once, never asked again
  | 'current' // nothing new
  | 'dirty' // local edits — hands off
  | 'diverged' // local commits the remote doesn't have — hands off
  | 'pulled' // moved forward, but nothing that reaches the bridge — no restart
  | 'busy' // bridge-relevant update waiting for the fleet to go quiet
  | 'updated' // pulled + verified; restart handed to the caller
  | 'rolled-back' // the new code failed its smoke check; back on the old commit
  | 'error' // fetch/network/git trouble — try again next tick

export interface SelfUpdaterOpts {
  /** the checkout the bridge runs from (bridge/..) */
  repo: string
  /** every agent quiet — the safe moment to touch the tree */
  idle(): boolean
  /** one line to the operator's phone right before the restart */
  notify(text: string): void
  /** actually restart (supervised exit / re-exec) — only ever called after a
   *  verified update */
  restart(): void
  /** the smoke command, cwd=repo (test seam; default boots `--selfcheck`) */
  selfcheck?: string[]
  log?: (line: string) => void
}

/** The files whose change REACHES the running bridge: everything under
 *  bridge/, the src/ modules reachable from it by import, and the dependency
 *  manifests. Pure; the closure is supplied so tests can pin it. */
export function touchesBridge(changed: string[], srcClosure: Set<string>): boolean {
  return changed.some((f) => f.startsWith('bridge/') || srcClosure.has(f) || f === 'package.json' || f === 'package-lock.json')
}

/** Walk the import graph from bridge/*.ts and return every repo-relative .ts
 *  file it reaches (the same closure scripts/sync-claude-remote.mjs copies).
 *  Comment lines are skipped — prose containing "from" is not an import. */
export function bridgeClosure(repo: string): Set<string> {
  const files = new Set<string>()
  const queue: string[] = []
  let entries: string[] = []
  try {
    entries = readdirSync(join(repo, 'bridge')).filter((f) => f.endsWith('.ts'))
  } catch {
    return files // no bridge/ dir — nothing is ever "bridge-relevant" beyond it
  }
  for (const f of entries) {
    files.add(`bridge/${f}`)
    queue.push(`bridge/${f}`)
  }
  while (queue.length) {
    const rel = queue.pop()!
    let text = ''
    try {
      text = readFileSync(join(repo, rel), 'utf8')
    } catch {
      continue
    }
    for (const raw of text.split('\n')) {
      const line = raw.trim()
      if (line.startsWith('//') || line.startsWith('*') || line.startsWith('/*')) continue
      const specs: string[] = []
      if (/^(import|export)\b/.test(line)) {
        const m = line.match(/from\s+['"]([^'"]+)['"]/)
        if (m) specs.push(m[1]!)
      }
      for (const m of line.matchAll(/import\(\s*['"]([^'"]+)['"]\s*\)/g)) specs.push(m[1]!)
      for (const spec of specs) {
        if (!spec.startsWith('.')) continue
        let dep = relative(repo, resolve(repo, dirname(rel), spec))
        if (!dep.endsWith('.ts')) dep = dep.replace(/\.js$/, '') + '.ts'
        if (!existsSync(join(repo, dep)) || files.has(dep)) continue
        files.add(dep)
        queue.push(dep)
      }
    }
  }
  return files
}

export class SelfUpdater {
  private timer: ReturnType<typeof setTimeout> | null = null
  private disabled = false
  private saidDirty = false
  private saidError = false
  private readonly log: (line: string) => void

  constructor(private opts: SelfUpdaterOpts) {
    this.log = opts.log ?? ((l) => console.log(l))
  }

  start(): void {
    // first look shortly after boot (a bridge that only restarts on update
    // would otherwise never notice one waiting), then on the slow cadence
    this.arm(60_000)
  }
  stop(): void {
    if (this.timer) clearTimeout(this.timer)
    this.timer = null
  }
  private arm(ms: number): void {
    if (this.disabled) return
    if (this.timer) clearTimeout(this.timer)
    this.timer = setTimeout(() => void this.tick(), ms)
    this.timer.unref?.()
  }
  private async tick(): Promise<void> {
    const out = await this.checkOnce()
    this.arm(out === 'busy' ? BUSY_RETRY_MS : CHECK_MS)
  }

  private async git(args: string[]): Promise<string> {
    const { stdout } = await exec('git', ['-C', this.opts.repo, ...args], { timeout: 120_000 })
    return stdout.trim()
  }

  /** One full look. Every outcome is safe to take repeatedly. */
  async checkOnce(): Promise<UpdateOutcome> {
    const { repo } = this.opts
    let head = ''
    try {
      head = await this.git(['rev-parse', 'HEAD'])
    } catch {
      if (!this.disabled) this.log('[update] not a git checkout — auto-update off (updates arrive however this folder does)')
      this.disabled = true
      this.stop()
      return 'disabled'
    }
    try {
      // a human mid-something always wins; check BEFORE spending a fetch
      if ((await this.git(['status', '--porcelain'])) !== '') {
        if (!this.saidDirty) this.log('[update] the checkout has local changes — auto-update stands down until it is clean')
        this.saidDirty = true
        return 'dirty'
      }
      this.saidDirty = false
      await this.git(['fetch', '--quiet', 'origin'])
      const branch = await this.git(['rev-parse', '--abbrev-ref', 'HEAD'])
      const remoteRef = `origin/${branch}`
      let remote = ''
      try {
        remote = await this.git(['rev-parse', remoteRef])
      } catch {
        return 'current' // a local-only branch has nothing to follow
      }
      if (remote === head) {
        this.saidError = false
        return 'current'
      }
      // only ever fast-forward: HEAD must be an ancestor of the remote
      try {
        await this.git(['merge-base', '--is-ancestor', 'HEAD', remoteRef])
      } catch {
        this.log(`[update] ${branch} has local commits origin doesn't — auto-update stands down`)
        return 'diverged'
      }
      const changed = (await this.git(['diff', '--name-only', `HEAD..${remoteRef}`])).split('\n').filter(Boolean)
      if (!touchesBridge(changed, bridgeClosure(repo))) {
        // keep the checkout fresh; the running code is unaffected
        await this.git(['merge', '--ff-only', remoteRef])
        this.log(`[update] pulled ${remote.slice(0, 8)} (nothing for the bridge — no restart)`)
        return 'pulled'
      }
      if (!this.opts.idle()) return 'busy' // retried on the short leash
      await this.git(['merge', '--ff-only', remoteRef])
      const depsChanged = changed.some((f) => f === 'package.json' || f === 'package-lock.json')
      if (depsChanged) {
        this.log('[update] dependencies changed — npm ci …')
        try {
          await exec('npm', ['ci', '--no-audit', '--no-fund'], { cwd: repo, timeout: 10 * 60_000 })
        } catch (e) {
          this.log(`[update] npm ci failed (${(e as Error).message.split('\n')[0]}) — rolling back to ${head.slice(0, 8)}`)
          await this.rollback(head, true)
          return 'rolled-back'
        }
      }
      // boot the NEW code once in a child before betting the process on it
      const cmd = this.opts.selfcheck ?? [process.execPath, '--import', 'tsx', join('bridge', 'main.ts'), '--selfcheck']
      try {
        await exec(cmd[0]!, cmd.slice(1), { cwd: repo, timeout: SELFCHECK_TIMEOUT_MS })
      } catch (e) {
        this.log(`[update] the new version failed its self-check (${(e as Error).message.split('\n')[0]}) — rolling back to ${head.slice(0, 8)}`)
        await this.rollback(head, depsChanged)
        return 'rolled-back'
      }
      this.log(`[update] ${head.slice(0, 8)} → ${remote.slice(0, 8)} — restarting`)
      this.opts.notify(`⬆️ Updated to ${remote.slice(0, 8)} — restarting, back in a few seconds.`)
      this.stop()
      this.opts.restart()
      return 'updated'
    } catch (e) {
      if (!this.saidError) this.log(`[update] check failed (${(e as Error).message.split('\n')[0]}) — will try again later`)
      this.saidError = true
      return 'error'
    }
  }

  /** Put the tree (and, if needed, node_modules) back exactly where the
   *  running process still is. The checkout was clean when we started, so a
   *  hard reset to the old HEAD loses nothing. */
  private async rollback(head: string, depsChanged: boolean): Promise<void> {
    try {
      await this.git(['reset', '--hard', head])
      if (depsChanged) await exec('npm', ['ci', '--no-audit', '--no-fund'], { cwd: this.opts.repo, timeout: 10 * 60_000 })
    } catch (e) {
      // the running bridge is unaffected either way; the next tick retries
      this.log(`[update] rollback hit trouble (${(e as Error).message.split('\n')[0]}) — the running bridge is unaffected; fix the checkout by hand`)
    }
  }
}
