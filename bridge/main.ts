// Carrier · Claude Remote — a headless HOST on your Mac. Pair it once from the
// phone, then spawn many agents (each its own chat, its own worktree/session).
//
//   npm start                  # run the host (edit ~/.carrier-bridge/config.json first)
//   npm start -- --code        # print the pairing code and exit
//   npm start -- --reset-owner # forget the paired phone + fleet, re-pair
//   npm start -- --import-conductor  # (re)add every Conductor repo as a project
//
// Projects: on a Mac with Conductor, an EMPTY `projects` imports every repo
// Conductor manages on first run (and --import-conductor re-runs it later),
// so a user with thirty repos never hand-types thirty paths. Anyone else (or
// anyone who wants a subset) edits config.json → projects.

import { spawn as spawnChild } from 'node:child_process'
import { existsSync } from 'node:fs'
import { join } from 'node:path'
import { initCrypto } from '../src/crypto'
import { AuthManager, FakeAuthManager, type AuthApi } from './auth'
import { ConductorBounce, DarwinDesktop, LogDesktop } from './bounce'
import { CiSource, FakeCiSource } from './ci'
import { addProjects, bridgeDir, loadConfig, type ProjectSpec } from './config'
import { HostController } from './host'
import type { ClaudeRunner } from './runner'
import { FakeRunner } from './runner-fake'
import { SdkRunner } from './runner-sdk'
import { FakeSessions, SdkSessions, type SessionManager } from './sessions'
import { HostState } from './state'
import { FakeUsageSource, UsageSource } from './usage'

async function main(): Promise<void> {
  const args = new Set(process.argv.slice(2))
  await initCrypto()

  const dir = bridgeDir()
  const firstRun = !existsSync(join(dir, 'identity.json'))
  const config = loadConfig(dir)
  const state = new HostState(dir)

  if (args.has('--reset-owner')) {
    state.clearOwner()
    console.log('Owner unpaired (and the fleet cleared). Pair again from your phone to re-own this host.')
  }

  const runnerKind = process.env['CARRIER_BRIDGE_RUNNER'] || config.runner
  if (runnerKind !== 'fake') {
    // Fail LOUD at boot, not per-task: a host without the SDK would otherwise
    // pair fine and then answer every task with an install hint.
    try {
      await import(/* @vite-ignore */ ['@anthropic-ai', 'claude-agent-sdk'].join('/'))
    } catch {
      console.error('\n  ✗ The Claude Agent SDK is not installed (it drives Claude Code).')
      console.error('    In this folder run:  npm ci   (or: npm i @anthropic-ai/claude-agent-sdk)\n')
      process.exit(1)
    }
  }
  const runner: ClaudeRunner = runnerKind === 'fake' ? new FakeRunner() : new SdkRunner()
  const sessions: SessionManager = runnerKind === 'fake' ? new FakeSessions() : new SdkSessions({ conductor: config.conductor })

  // Conductor users get their repos as projects for free: every repo the app
  // manages, named like its sidebar, base = origin/<its default branch>. Only
  // when nothing is configured yet (or asked for) — an explicit list is a
  // choice, and an import never overwrites one.
  if (sessions instanceof SdkSessions && (args.has('--import-conductor') || Object.keys(config.projects).length === 0)) {
    const repos = await sessions.listConductorRepos()
    if (repos.length) {
      const add: Record<string, ProjectSpec> = {}
      for (const r of repos) add[r.name.slice(0, 64)] = { repo: r.root, base: `origin/${r.defaultBranch}` }
      const added = addProjects(dir, config, add)
      if (added.length) console.log(`\n  Conductor: added ${added.length} repo${added.length === 1 ? '' : 's'} as projects (${added.slice(0, 6).join(', ')}${added.length > 6 ? ', …' : ''}).`)
      else if (args.has('--import-conductor')) console.log('\n  Conductor: every repo it manages is already a project.')
    } else if (args.has('--import-conductor')) {
      console.log('\n  Conductor: no repos found (is Conductor installed, with at least one repo added?).')
    }
  }
  const usage: UsageSource = runnerKind === 'fake' ? new FakeUsageSource() : new UsageSource()
  const auth: AuthApi = runnerKind === 'fake' ? new FakeAuthManager() : new AuthManager()
  const ci: CiSource = runnerKind === 'fake' ? new FakeCiSource(config.projects, dir, config.name) : new CiSource(config.projects, dir, config.name)

  // Catch-up bounce: the running Conductor app never re-reads its registry, so
  // phone-born workspaces stay invisible until it relaunches — the bridge does
  // that relaunch itself when the desktop is provably idle. Off with
  // CARRIER_BRIDGE_BOUNCE=0 (or conductor:false); the log driver is the test seam.
  const bounceLog = process.env['CARRIER_BRIDGE_BOUNCE_LOG']
  const bounce =
    process.env['CARRIER_BRIDGE_BOUNCE'] === '0' || config.conductor === false
      ? null
      : bounceLog
        ? new ConductorBounce(new LogDesktop(bounceLog))
        : runnerKind !== 'fake' && process.platform === 'darwin'
          ? new ConductorBounce(new DarwinDesktop())
          : null

  const host = new HostController(
    state,
    config,
    runner,
    sessions,
    usage,
    auth,
    ci,
    (code, msg) => {
      console.error(`\n  ✗ The relay turned this host away (${code}): ${msg}`)
      console.error(`  Set "signupCode" in ${join(dir, 'config.json')} to the relay's access code and start again.\n`)
      process.exit(1)
    },
    bounce,
  )

  console.log(`\n  Carrier · Claude Remote — host “${config.name}”`)
  console.log(`  State: ${dir}`)
  console.log(`  Relay: ${config.relay}   Runner: ${runnerKind}`)
  const projects = Object.keys(config.projects)
  console.log(`  Projects: ${projects.length ? (projects.length > 8 ? `${projects.slice(0, 8).join(', ')}, … (${projects.length})` : projects.join(', ')) : '(none set — edit config.json → projects, or add a repo to Conductor and run with --import-conductor)'}`)

  if (args.has('--code')) {
    await printPairing(host.chatCode(), config.relay)
    process.exit(0)
  }

  if (firstRun && !config.signupCode) {
    console.log('\n  First run. If thecarrier.org asks for an access code, put it in')
    console.log(`  ${join(dir, 'config.json')} → "signupCode", then start again.`)
  }

  if (!state.ownerPk) {
    await printPairing(host.chatCode(), config.relay)
    console.log('  Waiting for your phone to pair…\n')
  } else {
    console.log(`  Paired (owner ${state.ownerPk.slice(0, 8)}…) · ${state.agents.length} agent(s). Ready.`)
    console.log('  Re-pair with a different phone:  npm start -- --reset-owner\n')
  }

  host.start()
  keepAwake(config.keepAwake)

  const shutdown = () => {
    console.log('\n  Shutting down — flushing state…')
    host.stop()
    process.exit(0)
  }
  process.on('SIGINT', shutdown)
  process.on('SIGTERM', shutdown)
}

/** Keep the Mac from idle-sleeping while the bridge runs — a sleeping Mac
 *  takes every agent offline, and the most common "it stopped working" report
 *  is a laptop that closed its lid. macOS `caffeinate` holds the assertion for
 *  exactly as long as this process lives (`-w`): 'ac' (default) = only while
 *  plugged in (`-s`: on battery the Mac still sleeps, nobody's battery is
 *  drained by a bridge), 'always' = on battery too (`-i`), 'off' = hands off.
 *  Best-effort: a missing binary (not macOS) or a failed spawn is a note, not an
 *  error — System Settings → Energy still works the old way. */
function keepAwake(mode: 'ac' | 'always' | 'off' | undefined): void {
  const m = mode ?? 'ac'
  if (m === 'off' || process.platform !== 'darwin' || process.env['CARRIER_BRIDGE_RUNNER'] === 'fake') return
  try {
    const child = spawnChild('caffeinate', [m === 'always' ? '-i' : '-s', '-w', String(process.pid)], { stdio: 'ignore', detached: false })
    child.on('error', () => console.error('  (caffeinate not available — keep the Mac awake in System Settings → Energy)'))
    child.unref()
    console.log(`  Staying awake ${m === 'always' ? 'always' : 'while plugged in'} (caffeinate; config "keepAwake": "off" to stop).`)
  } catch {
    console.error('  (caffeinate not available — keep the Mac awake in System Settings → Energy)')
  }
}

async function printPairing(code: string, relayUrl: string): Promise<void> {
  const link = `${webOrigin(relayUrl)}/#i=${code}`
  console.log('\n  ── Pair this Mac ───────────────────────────────────────')
  console.log('  In Carrier: Settings → Claude Remote (on), open the CC tab →')
  console.log('  “Set up an agent”, and paste this code (or scan the QR):\n')
  console.log(`  ${code}\n`)
  console.log(`  or open on your phone:  ${link}`)
  await printQr(link)
  console.log('  ────────────────────────────────────────────────────────')
}

/** Best-effort terminal QR of the invite link (optional dependency). Called
 *  bound to the module (`qr.generate`) — the lib reads `this` for its config. */
async function printQr(text: string): Promise<void> {
  try {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const mod = (await import('qrcode-terminal')) as any
    const qr = mod.default ?? mod
    qr.generate(text, { small: true }, (out: string) => console.log('\n' + out))
  } catch {
    /* qrcode-terminal absent or failed — the link above is enough */
  }
}

/** wss://host/ws → https://host (where the PWA lives). */
function webOrigin(relayUrl: string): string {
  try {
    const u = new URL(relayUrl)
    const proto = u.protocol === 'wss:' ? 'https:' : 'http:'
    return `${proto}//${u.host}`
  } catch {
    return 'https://thecarrier.org'
  }
}

main().catch((e) => {
  console.error(e)
  process.exit(1)
})
