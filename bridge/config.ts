// Bridge configuration: a single JSON file in the bridge dir (default
// ~/.carrier-bridge, override with $CARRIER_BRIDGE_DIR). Written with sensible
// defaults on first run so a new user just fills in projects + a signup code.

import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { MAX_HOST_AGENTS } from '../src/protocol'

/** A project the host can spawn agents on. */
export interface ProjectSpec {
  /** the project's git checkout — where `git worktree` runs and the default cwd */
  repo: string
  /** where new agent worktrees are created (default: a sibling dir of `repo`) */
  worktreesDir?: string
  /** base ref for new branches (default 'origin/main') */
  base?: string
}

export interface BridgeConfig {
  /** relay WebSocket URL (production by default) */
  relay: string
  /** the relay's invite/access code — needed only on the very first connect */
  signupCode: string
  /** the name the HOST shows as, as a contact on your phone */
  name: string
  /** project name → spec; the host spawns agents (worktrees) on these */
  projects: Record<string, ProjectSpec>
  /** which project a bare task uses (mostly legacy; the host spawns explicitly) */
  defaultProject: string
  /** default model (alias or full id) */
  model: string
  /** models offered in the phone's picker */
  models: string[]
  /** 'default' = ask-on-risky via canUseTool; 'acceptEdits' = also auto-accept
   *  edits; 'bypassPermissions' = never ask (documented risk) */
  permissionMode: 'default' | 'acceptEdits' | 'bypassPermissions'
  /** 'all' = forward Claude's intermediate notes; 'final' = only the result */
  progress: 'all' | 'final'
  /** most tasks to hold queued per agent */
  maxQueue: number
  /** minutes an idle agent's live Claude process is kept warm before being
   *  released (it resumes the same session on the next task). 0/absent = 15. */
  idleMinutes?: number
  /** hide presence from relay watchers (hello priv) */
  private: boolean
  /** 'sdk' = drive Claude Code; 'fake' = deterministic stub (tests) */
  runner: 'sdk' | 'fake'
  /** Conductor integration (macOS): when a project's repo is a Conductor repo,
   *  create agent worktrees in Conductor's own layout and register them so they
   *  show up in the Conductor desktop app. undefined/true = auto (on when a
   *  Conductor install is detected); false = always use a plain sibling worktree.
   *  Best-effort: any failure falls back to a sibling worktree, never blocks. */
  conductor?: boolean
  /** How many of the desktop's LIVE Conductor workspaces the phone mirrors as
   *  agents without being asked — the most recently worked-in ones, across all
   *  projects. A Mac with fewer live workspaces than this mirrors every one; a
   *  Mac with hundreds mirrors the working set and offers the rest in the
   *  phone's workspace browser (Open a workspace). Agents you spawned, opened
   *  or tasked from the phone never count against it. Default 24, ceiling
   *  MAX_HOST_AGENTS — raise it if you live in more workspaces than that, but
   *  every one is a relay identity, a socket and a transcript watch on this Mac,
   *  and live agents take the roster's room BEFORE archived ones park in it. */
  mirrorLive?: number
  /** How many recently ARCHIVED desktop workspaces (per project) park on the
   *  phone's Archived list without being asked. Default 15, same ceiling. */
  mirrorArchived?: number
  /** Keep the Mac awake while the bridge runs (macOS `caffeinate`): 'ac' =
   *  only while plugged in (default — a laptop on battery still sleeps), 'always'
   *  = on battery too, 'off' = leave power settings alone. A Mac that sleeps
   *  takes every agent offline with it, and the phone can only say so. */
  keepAwake?: 'ac' | 'always' | 'off'
  /** Keep the bridge ITSELF current (default true): fast-forward this checkout
   *  from origin every few hours and restart — only when the change reaches
   *  the bridge, only while every agent is idle, and only after the new code
   *  passes a smoke boot (a failure rolls back). false = update by hand
   *  (git pull + restart), the way it always worked. */
  autoUpdate?: boolean
}

const DEFAULTS: BridgeConfig = {
  relay: 'wss://thecarrier.org/ws',
  signupCode: '',
  name: 'My Mac',
  projects: {},
  defaultProject: '',
  // Opus 5.5 leads: the current Opus for coding and agentic work, and it
  // superseded Opus 5 at a LOWER price. Opus 5 stays offered for now — a new
  // Opus behaves differently for a while, and which one to run is the user's
  // call, not a prune's. Fable 5 stays for the hardest long-horizon work (it
  // costs more), Sonnet 5 for the cheap fast lane.
  model: 'claude-opus-5-5',
  models: ['claude-opus-5-5', 'claude-opus-5', 'claude-fable-5', 'claude-sonnet-5'],
  // (a STORED config is reconciled on load — retired ids pruned, a new Opus put
  // in ahead of the one it succeeds; see RETIRED_MODEL / SUCCESSOR_MODEL.)
  permissionMode: 'default',
  progress: 'all',
  maxQueue: 20,
  private: false,
  runner: 'sdk',
  mirrorLive: 24,
  mirrorArchived: 15,
  keepAwake: 'ac',
  autoUpdate: true,
}

/** The live/archived mirror windows, as positive integers: the stored config's
 *  value, else the default. A zero or junk value falls back rather than turning
 *  the mirror off by accident ("mirrorLive": 0 reads as a typo, not a wish —
 *  `conductor: false` is the switch for that).
 *
 *  Both are CLAMPED to MAX_HOST_AGENTS, the roster's own ceiling: a window past
 *  it isn't a bigger fleet, it's a roster that gets cut on the way out — and the
 *  phone reads a missing row as "the host forgot this one" and deletes the chat.
 *  Better to honour the ceiling quietly than to churn chats at it. */
export function mirrorWindows(cfg: Pick<BridgeConfig, 'mirrorLive' | 'mirrorArchived'>): { live: number; archived: number } {
  const pos = (v: unknown, dflt: number): number =>
    Math.min(typeof v === 'number' && Number.isInteger(v) && v > 0 ? v : dflt, MAX_HOST_AGENTS)
  return { live: pos(cfg.mirrorLive, DEFAULTS.mirrorLive!), archived: pos(cfg.mirrorArchived, DEFAULTS.mirrorArchived!) }
}

/** Models the picker must no longer offer.
 *
 *  Dropping one from DEFAULTS alone reaches NOBODY who has already run the
 *  bridge: a stored config's `models` REPLACES the default list wholesale
 *  (`{ ...DEFAULTS, ...raw }`), so every existing install would keep offering it
 *  forever. Pruning on load is what actually removes it. Matched by PREFIX so a
 *  dated id (`claude-opus-4-8-20260101`) goes with the alias — that is how the
 *  ids arrive from the CLI, and `shortModel` already treats them as one model.
 *
 *  Opus 4.8: superseded by Opus 5 at the same price. */
const RETIRED_MODEL = (id: string): boolean => id.startsWith('claude-opus-4-8')

/** Models a STORED config gets put in ahead of the model they succeed.
 *
 *  The mirror image of RETIRED_MODEL, for the same reason: a stored `models`
 *  replaces the default list wholesale, so adding a new Opus to DEFAULTS reaches
 *  nobody who has already run the bridge — every existing picker would keep
 *  offering the old flagship and never the new one. Keyed on the PREDECESSOR so
 *  a picker curated without the Opus line stays curated: only a list that offers
 *  Opus 5 (exact or dated) gains Opus 5.5, placed just ahead of it. A list that
 *  already names the successor is left alone, and the current `model` is never
 *  moved — that is the user's choice, and engine.ts keeps it selectable even
 *  when unlisted.
 *
 *  Opus 5.5: succeeds Opus 5 at a lower price ($4/$20 vs $5/$25 per MTok). */
const SUCCESSOR_MODEL: ReadonlyArray<{ of: string; id: string }> = [{ of: 'claude-opus-5', id: 'claude-opus-5-5' }]

/** `id` names `base`: exactly, or as a dated snapshot of it
 *  (`claude-opus-5-20260401`). NOT a prefix test — `claude-opus-5-5` starts
 *  with `claude-opus-5` and is the model that succeeds it, not a snapshot. */
const namesModel = (id: string, base: string): boolean => id === base || (id.startsWith(base + '-') && /^\d{8}$/.test(id.slice(base.length + 1)))

/** The bridge state dir (created 0700). Holds identity, config, host.json. */
export function bridgeDir(): string {
  const dir = process.env['CARRIER_BRIDGE_DIR'] || join(homedir(), '.carrier-bridge')
  mkdirSync(dir, { recursive: true, mode: 0o700 })
  return dir
}

/** Load config.json, writing defaults on first run. Normalizes each project to a
 *  ProjectSpec (a bare string path is accepted for back-compat) and pins a real
 *  default project. */
export function loadConfig(dir: string): BridgeConfig {
  const path = join(dir, 'config.json')
  if (!existsSync(path)) {
    writeFileSync(path, JSON.stringify(DEFAULTS, null, 2), { mode: 0o600 })
    return { ...DEFAULTS }
  }
  let raw: Partial<BridgeConfig> = {}
  try {
    raw = JSON.parse(readFileSync(path, 'utf8')) as Partial<BridgeConfig>
  } catch (e) {
    console.error(`[config] ${path} is not valid JSON (${(e as Error).message}); using defaults`)
  }
  const cfg: BridgeConfig = { ...DEFAULTS, ...raw }
  const projects: Record<string, ProjectSpec> = {}
  for (const [name, v] of Object.entries(cfg.projects ?? {})) {
    projects[name] = typeof v === 'string' ? { repo: v } : (v as ProjectSpec)
  }
  cfg.projects = projects
  const names = Object.keys(cfg.projects)
  if (!cfg.defaultProject || !cfg.projects[cfg.defaultProject]) cfg.defaultProject = names[0] ?? ''
  if (!Array.isArray(cfg.models) || cfg.models.length === 0) cfg.models = DEFAULTS.models
  // Prune retired ids from whatever the stored config named. Falling back to the
  // defaults if that empties the list, so a config listing ONLY a retired model
  // still leaves the picker something to show rather than nothing.
  const live = cfg.models.filter((m) => !RETIRED_MODEL(m))
  cfg.models = live.length ? live : [...DEFAULTS.models]
  // …then put each successor in ahead of the model it succeeds, where the
  // stored list offers the predecessor but predates the successor.
  for (const { of, id } of SUCCESSOR_MODEL) {
    if (cfg.models.some((m) => namesModel(m, id))) continue
    const at = cfg.models.findIndex((m) => namesModel(m, of))
    if (at >= 0) cfg.models.splice(at, 0, id)
  }
  // …and never leave the CURRENT model retired: engine.ts re-adds an unlisted
  // current model to the status frame, which would put it straight back in the
  // picker the prune just took it out of.
  if (RETIRED_MODEL(cfg.model)) cfg.model = cfg.models[0] ?? DEFAULTS.model
  return cfg
}

/** Add projects to config.json IN PLACE (other keys untouched, existing
 *  projects never overwritten). Returns the names actually added. The
 *  first-run Conductor import goes through here; `cfg` is updated too so the
 *  running process sees them without a reload. */
export function addProjects(dir: string, cfg: BridgeConfig, add: Record<string, ProjectSpec>): string[] {
  const path = join(dir, 'config.json')
  let raw: Record<string, unknown> = {}
  try {
    raw = JSON.parse(readFileSync(path, 'utf8')) as Record<string, unknown>
  } catch {
    /* missing/invalid: the write below recreates it around the defaults */
  }
  const stored = (typeof raw['projects'] === 'object' && raw['projects'] !== null ? (raw['projects'] as Record<string, unknown>) : {}) as Record<string, unknown>
  const added: string[] = []
  for (const [name, spec] of Object.entries(add)) {
    if (cfg.projects[name] || stored[name]) continue
    cfg.projects[name] = spec
    stored[name] = spec
    added.push(name)
  }
  if (!added.length) return added
  if (!cfg.defaultProject) cfg.defaultProject = added[0]!
  const next = { ...DEFAULTS, ...raw, projects: stored, ...(raw['defaultProject'] ? {} : { defaultProject: cfg.defaultProject }) }
  writeFileSync(path, JSON.stringify(next, null, 2), { mode: 0o600 })
  return added
}

/** Resolve a project name to a working directory (its repo), else process cwd. */
export function projectCwd(cfg: BridgeConfig, project?: string): string {
  const name = project && cfg.projects[project] ? project : cfg.defaultProject
  return (name && cfg.projects[name]?.repo) || process.cwd()
}
