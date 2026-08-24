// The ship board: what the gate is doing branch by branch, and how long the trip
// from a push to production actually takes.
//
// WHY THIS EXISTS. The gate is 10-60 minutes depending on tier and the two CI
// boxes serialize, so "is it green yet" is the question that eats the day. It was
// only answerable from a laptop terminal (`npm run gate:cloud -- --watch`) or a
// browser tab. This puts it on the phone, next to the agents that write the code.
//
// WHERE THE DATA COMES FROM. The `gh` CLI, already installed and already logged
// in on this Mac — the same choice scripts/ci-status.mjs makes, for the same
// reason: a PAT in a dotfile is one more secret to lose. Everything here is a
// READ except the two explicit buttons (cancel a run, re-run its failed jobs),
// and nothing about the board ever reaches the relay in plaintext: it rides the
// same E2E envelope as every other frame.
//
// WHERE THE GATE RUNS is the other half of the board, and it used to be missing:
// a row could sit on "waiting for a runner" for half an hour with no way to tell
// a busy box from a dead one. `runners` reports each machine the workflow targets
// — up or down, busy with what, how big it is, and how long jobs have been
// waiting in front of it — plus this Mac, which is where the gate runs only when
// a box is down (`npm run gate`, the escape hatch). The sizes come from the fleet
// table in SHIPPING.md and the job split from ci.yml, so nothing here is a second
// copy of a fact: if the repo doesn't document a box, the card shows what was
// MEASURED and no more.
//
// COST DISCIPLINE, because a panel left open is a poll left running and the API
// budget is shared with `gate:cloud` and `ship`. A refresh is at most ~10 calls
// and usually 4: the report caches for CACHE_MS; job detail is re-read only for
// runs IN FLIGHT (a finished run's jobs can never change, so they are read once
// and kept); deploy status is asked once per merge and cached the moment it
// settles; the runner list is one call, and the box sizes are read off disk once
// per repo. The background watch — which is what makes the "gate landed" ping
// possible without anyone watching — runs only while something is in flight, and
// switches itself off after GH_FAILS_OFF consecutive failures: a Mac without
// `gh` must not spawn a process every minute for ever.

import { execFile } from 'node:child_process'
import { appendFileSync, existsSync, readFileSync } from 'node:fs'
import { cpus, homedir, loadavg, totalmem } from 'node:os'
import { join } from 'node:path'
import { promisify } from 'node:util'
import { MAX_CI_JOBS, MAX_CI_RUNNERS, MAX_CI_RUNS, type CiJob, type CiRun, type CiRunner, type CiStats } from '../src/protocol'
import type { ProjectSpec } from './config'
import { JsonStore } from './persist'

const execP = promisify(execFile)

/** The workflow that IS the gate. A Dependabot run going green says nothing. */
const WORKFLOW = 'ci.yml'
const CACHE_MS = 30_000
const GH_TIMEOUT_MS = 20_000
/** Runs we pull the job breakdown for per refresh. They go out together, so this
 *  is one round trip wide, not six deep — but every one is an API call, and a
 *  panel someone leaves open all afternoon multiplies it by three a minute. */
const JOBS_PER_TICK = 4
/** Finished runs whose jobs we have never read, per refresh. A finished run's
 *  jobs are immutable, so this is once each, for ever — spread out so a cold
 *  board doesn't open with ten calls at once. */
const COLD_JOBS_PER_TICK = 2
/** Job breakdowns kept in memory (finished runs only — see runsNeedingJobs). */
const JOBS_CACHE_MAX = 40
/** Merged rows we ask the deploy endpoints about per refresh (2 calls each). */
const DEPLOYS_PER_TICK = 2
/** How long a PENDING deploy is still worth re-asking about. Render answers in
 *  about 90 seconds; a deployment still pending three hours later is not coming,
 *  and a settled one is cached and never asked about again. */
const DEPLOY_WATCH_MS = 3 * 3600_000
/** Settled deploy answers kept in memory. */
const DEPLOY_CACHE_MAX = 40
/** How many finished runs the medians are allowed to rest on. */
const HISTORY_MAX = 80
/** Projects the board covers — more than this and no phone could read it. */
const PROJECTS_MAX = 3
/** How long a FINISHED row stays on the board (a green one never expires). */
const BOARD_MAX_AGE_MS = 24 * 3600_000
/** How long the boxes a repo documents are cached before being re-read. The
 *  files change with a branch, not with a refresh. */
const BOXES_TTL_MS = 10 * 60_000
/** Consecutive `gh` failures that switch the background watch off. */
export const GH_FAILS_OFF = 3

// ---------------------------------------------------------------- raw shapes
// Exactly the fields we read off the GitHub API, so the pure builders below can
// be driven from fixtures in a unit test with no `gh` anywhere near them.

export interface RawRun {
  id: number
  head_branch: string | null
  head_sha?: string
  status: string | null
  conclusion: string | null
  run_started_at?: string
  updated_at?: string
  display_title?: string
  html_url?: string
  /** GitHub's own re-run counter (1 = first try) — the babysitter's rerun
   *  budget, chosen BECAUSE it survives bridge restarts and rewrites. */
  run_attempt?: number
}
export interface RawJob {
  name: string
  status: string | null
  conclusion: string | null
  started_at?: string | null
  completed_at?: string | null
  steps?: { name?: string; conclusion?: string | null }[]
  /** the `runs-on:` labels this job asked for — present from the moment it is
   *  QUEUED, which is exactly when knowing the box matters most */
  labels?: string[]
  /** which registered runner actually took it — the ONLY way to tell a job the
   *  Mac rescued from one the box it was queued for ran itself */
  runner_name?: string | null
}
export interface RawRunner {
  id: number
  name: string
  os?: string
  status?: string
  busy?: boolean
  version?: string
  labels?: { name?: string }[]
}
export interface RawPr {
  number: number
  title?: string
  headRefName?: string
  state?: string
  mergedAt?: string | null
  mergeCommit?: { oid?: string } | null
  url?: string
}
export interface RawDeploy {
  id: number
  sha?: string
  environment?: string
  created_at?: string
}
export interface RawStatus {
  state?: string
  created_at?: string
}

/** What production did with one merge: the latest deployment status, when it
 *  said so, and when the deployment was created. */
export interface DeployState {
  state?: string
  at?: number
  createdAt?: number
}

/** One finished trip, remembered so the medians mean something. Keyed by run id
 *  (a re-run of the same commit is its own answer). */
export interface CiHistoryEntry {
  id: number
  branch: string
  tier?: string
  /** gate wall-clock, queueing included — it is time the human waited */
  ms: number
  ok: boolean
  at: number
  /** merge → production serving it, when we saw both ends */
  deployMs?: number
}
interface CiHistory {
  runs: CiHistoryEntry[]
}

export interface CiReport {
  runs: CiRun[]
  stats?: CiStats
  runners?: CiRunner[]
  error?: string
}

/** What a box IS, as the repo already documents it: the fleet table in
 *  SHIPPING.md for the hardware, ci.yml for which jobs are pinned to it. Every
 *  field is optional — a repo that documents neither still gets a card, built
 *  from what the runs measured. */
export interface BoxSpec {
  cores?: number
  ram?: number
  workers?: number
  takes?: string[]
}

/** A board row plus the two facts the phone must never need: which GitHub run it
 *  is and which repo it came from. Cancel/re-run resolve them here, from a key
 *  the phone chose (its branch) — so the wire carries a board, not a handle. */
export interface BoardRow extends CiRun {
  runId?: number
  slug?: string
  /** the run's attempt number (GitHub `run_attempt`; 1 = first try) */
  attempt?: number
}

const ms = (iso?: string | null): number => {
  const t = iso ? Date.parse(iso) : NaN
  return Number.isFinite(t) ? t : 0
}

export function median(xs: number[]): number | undefined {
  const s = xs.filter((x) => Number.isFinite(x) && x > 0).sort((a, b) => a - b)
  if (!s.length) return undefined
  const mid = s.length >> 1
  return s.length % 2 ? s[mid]! : Math.round((s[mid - 1]! + s[mid]!) / 2)
}

/**
 * Which tier of gate a run actually bought, read off what its jobs DID rather
 * than off the diff. `triage` computes the tier and the other jobs skip
 * accordingly (.github/workflows/ci.yml), so the shape of the run is the
 * answer — and it stays right even if the tier rules change under us.
 */
export function tierOfJobs(jobs: RawJob[]): string | undefined {
  // A job that is QUEUED still counts as bought: triage decides the tier when the
  // run is created, so a skip is already `completed/skipped` by the time we look
  // and everything else WILL run. Reading queued as "didn't run" called a full
  // gate `docs` for its first few minutes — and an estimate built on that told
  // the phone a 60-minute run had 4 seconds left.
  const ran = (name: string) => jobs.some((j) => j.name === name && j.conclusion !== 'skipped')
  const present = (name: string) => jobs.some((j) => j.name === name)
  if (ran('stampcheck')) return 'stamp'
  if (!present('checks')) return undefined // nothing settled yet — don't guess
  if (ran('legs')) return 'full'
  if (ran('e2e')) return 'ui'
  if (ran('checks')) return 'docs'
  return undefined
}

/** The labels GitHub puts on every job and every runner regardless of fleet:
 *  they say nothing about WHICH machine, so the box is whatever is left. */
const GENERIC_LABELS = new Set(['self-hosted', 'linux', 'windows', 'macos', 'x64', 'arm64', 'ubuntu-latest'])

/** The registration name AND identity label of the Mac's ephemeral overflow
 *  runner (scripts/ci-overflow.mjs). It carries the sized box labels too — that
 *  is how it takes their jobs — so anything keyed by label must check for THIS
 *  first or the Mac reads as a second copy of a box. */
export const OVERFLOW_RUNNER = 'carrier-ci-mac'

/** Which box a set of `runs-on:` labels names. The generic ones are dropped and
 *  the most specific of what remains wins — this fleet's small box answers to
 *  BOTH `carrier-ci` (a compatibility alias for branches cut before the split)
 *  and `carrier-ci-small`, and the alias is the one that identifies nothing. */
export function boxLabel(labels: (string | { name?: string })[]): string | undefined {
  const names = labels.map((l) => (typeof l === 'string' ? l : (l.name ?? ''))).filter(Boolean)
  const own = names.filter((n) => !GENERIC_LABELS.has(n.toLowerCase()))
  if (!own.length) return names[0]?.slice(0, 40)
  // Longest wins: `carrier-ci-small` over `carrier-ci`, deterministically.
  return own.sort((a, b) => b.length - a.length)[0]!.slice(0, 40)
}

/**
 * What each box is, read off the two files that already say so — never a table
 * kept here, which would be a third copy free to drift from both.
 *
 *   SHIPPING.md  "The two boxes" — size and the Playwright budget
 *   ci.yml       `runs-on:` per job — which jobs are pinned where
 *
 * Both are parsed with regexes pinned tightly enough that a reformat yields
 * NOTHING rather than something wrong (test/workflow.test.ts fails the build in
 * that case). A repo with neither file simply has no declared spec, and the card
 * falls back to what the runs measured.
 */
export function parseBoxes(shipping: string, workflow: string): Record<string, BoxSpec> {
  const out: Record<string, BoxSpec> = {}
  // | `carrier-ci-1` | cx43, 8 vCPU / 16 GB | `carrier-ci-big` | … | 1 |
  for (const m of shipping.matchAll(/^\|[^|]*\|([^|]*)\|\s*`([\w-]+)`\s*\|[^|]*\|([^|]*)\|/gm)) {
    const size = m[1] ?? ''
    const label = m[2]!
    const cores = Number(/(\d+)\s*vCPU/i.exec(size)?.[1] ?? 0)
    const ram = Number(/(\d+)\s*GB/i.exec(size)?.[1] ?? 0)
    const workers = Number(/(\d+)/.exec(m[3] ?? '')?.[1] ?? 0)
    if (!cores && !ram && !workers) continue // a table row that isn't a box
    out[label] = { ...(cores ? { cores } : {}), ...(ram ? { ram } : {}), ...(workers ? { workers } : {}) }
  }
  // Job ids sit at exactly two spaces under `jobs:`; `runs-on:` at four inside.
  const jobsBlock = workflow.slice(workflow.indexOf('\njobs:'))
  const ids = [...jobsBlock.matchAll(/^ {2}([a-z][\w-]*):$/gm)]
  for (let i = 0; i < ids.length; i++) {
    const body = jobsBlock.slice(ids[i]!.index!, ids[i + 1]?.index ?? jobsBlock.length)
    const runsOn = /^ {4}runs-on: (.+)$/m.exec(body)?.[1]
    if (!runsOn) continue
    const label = boxLabel(runsOn.replace(/[[\]]/g, '').split(',').map((x) => x.trim()))
    if (!label) continue
    const spec = (out[label] ??= {})
    spec.takes = [...(spec.takes ?? []), ids[i]![1]!].slice(0, MAX_CI_JOBS)
  }
  return out
}

/** The job breakdown for one row: what each job is doing, how long it has taken,
 *  how long it WAITED for a runner, and the step that broke it. */
export function jobsView(run: RawRun, jobs: RawJob[], now: number): CiJob[] {
  const runStart = ms(run.run_started_at) || ms(run.updated_at) || now
  return jobs.slice(0, MAX_CI_JOBS).map((j) => {
    const started = ms(j.started_at)
    const done = ms(j.completed_at)
    const state = j.status === 'completed' ? (j.conclusion ?? 'completed') : (j.status ?? 'queued')
    // A skipped job reports a started_at == completed_at pair that means nothing,
    // and a QUEUED one reports the moment it was created as `started_at` — which
    // is not a start. Only time something really spent counts.
    const secs =
      state === 'skipped' || state === 'queued' ? undefined
      : done && started ? Math.max(0, Math.round((done - started) / 1000))
      : started ? Math.max(0, Math.round((now - started) / 1000))
      : undefined
    // The wait is the honest half of "why is this slow": on two boxes with e2e
    // pinned to one of them, a job can sit for half an hour before it runs. A job
    // still queued is still waiting, so its wait runs to NOW.
    const waitedFrom = state === 'queued' ? now : started
    const wait = waitedFrom && waitedFrom - runStart > 60_000 ? Math.round((waitedFrom - runStart) / 1000) : undefined
    const step = j.conclusion === 'failure' ? j.steps?.find((s) => s.conclusion === 'failure')?.name : undefined
    // The runner that TOOK the job outranks the labels it asked for: the Mac
    // overflow runner (scripts/ci-overflow.mjs) carries both sized labels, so a
    // job it rescued would otherwise be filed under the box it was queued FOR
    // — a box that never ran it. Queued jobs have no runner yet and correctly
    // fall through to the label, which is the box they are waiting on.
    const on = j.runner_name?.startsWith(OVERFLOW_RUNNER) ? OVERFLOW_RUNNER : boxLabel(j.labels ?? [])
    return {
      name: j.name.slice(0, 48),
      state: state.slice(0, 16),
      ...(secs !== undefined ? { secs } : {}),
      ...(wait !== undefined && state !== 'skipped' ? { wait } : {}),
      ...(step ? { step: step.slice(0, 120) } : {}),
      ...(on ? { on } : {}),
    }
  })
}

/**
 * Which runs are worth an API call for their job breakdown this refresh — the
 * board's whole per-tick cost, in one pure function.
 *
 * Everything IN FLIGHT, every time: those rows are what someone is watching, and
 * their jobs ARE the state (a run reports `queued` while its jobs work). A
 * finished run's jobs, by contrast, can never change again — so it is read ONCE
 * and then served from the cache for ever, and only a couple of unseen ones are
 * picked up per refresh so a cold board doesn't open with a burst of calls.
 *
 * The alternative — re-reading every row every twenty seconds — is how a quiet
 * feature eats an API budget that `gate:cloud` and `ship` also spend from.
 */
export function runsNeedingJobs(runs: RawRun[], cached: Set<number>): RawRun[] {
  const out = runs.filter((r) => r.status !== 'completed').slice(0, JOBS_PER_TICK)
  // The cold budget is its OWN count, not the remainder of the live one: two
  // branches in flight must not make a busy afternoon read six runs a tick.
  let cold = 0
  for (const r of runs) {
    if (cold >= COLD_JOBS_PER_TICK) break
    if (r.status === 'completed' && !cached.has(r.id)) {
      out.push(r)
      cold++
    }
  }
  return out
}

/** When a completed run really ended. `updated_at` moves for reasons that have
 *  nothing to do with the gate (a re-run of a sibling, an artifact expiring), so
 *  the last job to finish wins whenever we have the jobs. */
function endedAt(run: RawRun, jobs: RawJob[] | undefined): number | undefined {
  if (run.status !== 'completed') return undefined
  const last = Math.max(0, ...(jobs ?? []).map((j) => ms(j.completed_at)))
  return last || ms(run.updated_at) || undefined
}

/** The deployment that speaks for production. Render posts one per service and
 *  the retired staging service still gets its own (VERSIONS.md v1.528 territory)
 *  — an environment with "staging" in it is not what users are served. */
export function prodDeploy(deploys: RawDeploy[]): RawDeploy | undefined {
  return deploys.find((d) => !/staging|preview/i.test(d.environment ?? '')) ?? deploys[0]
}

export interface BoardInput {
  /** newest first, as the API returns them */
  runs: RawRun[]
  prs: RawPr[]
  /** run id → its jobs, for the runs we fetched detail on */
  jobs: Record<number, RawJob[]>
  /** merge sha → the production deployment's latest state */
  deploys: Record<string, DeployState>
  history: CiHistoryEntry[]
  now: number
  /** shown in front of the branch when the Mac gates more than one repo */
  project?: string
}

/**
 * The board, from raw API shapes. One row per BRANCH (the workflow's concurrency
 * group is per ref, so a branch has exactly one run whose answer anyone wants),
 * newest first, `main` excluded — a run that starts after the merge is telling
 * you about a release the users already have.
 */
export function buildBoard(input: BoardInput): BoardRow[] {
  const { runs, prs, jobs, deploys, history, now } = input
  const byBranch = new Map<string, RawRun>()
  for (const r of runs) {
    const branch = r.head_branch ?? ''
    if (!branch || branch === 'main') continue
    const prev = byBranch.get(branch)
    // "Newest" by run id, not by list order: a re-run should win over the
    // attempt it replaced whatever order the API hands them back in.
    if (!prev || r.id > prev.id) byBranch.set(branch, r)
  }

  const out: BoardRow[] = []
  for (const [branch, run] of byBranch) {
    const js = jobs[run.id]
    const pr = prs.find((p) => p.headRefName === branch)
    const tier = js ? tierOfJobs(js) : undefined
    const started = ms(run.run_started_at) || ms(run.updated_at) || now
    const ended = endedAt(run, js)
    const merged = pr?.mergedAt ? ms(pr.mergedAt) : 0
    const mergeSha = pr?.mergeCommit?.oid ?? ''
    const deploy = merged && mergeSha ? deploys[mergeSha] : undefined

    let state: string
    if (run.status !== 'completed') {
      // The RUN says `queued` while any of its jobs is queued, even once others
      // are working — so a gate 20 minutes into e2e read as "waiting for a
      // runner". The jobs are the truth when we have them.
      const moving = js?.some((j) => j.status === 'in_progress' || (j.status === 'completed' && j.conclusion !== 'skipped'))
      state = run.status === 'in_progress' || moving ? 'running' : 'queued'
    } else if (run.conclusion === 'success') state = 'passed'
    else if (run.conclusion === 'cancelled') state = 'cancelled'
    else state = 'failed'
    // Past the gate, the branch's story continues without it — but only if the
    // merge came AFTER this run ended. A red run that landed after the merge (a
    // push to a branch already shipped) is news the row must not hide behind a
    // "live" it earned earlier.
    if (merged && merged >= (ended ?? 0) && state !== 'running' && state !== 'queued') {
      state =
        !deploy ? 'merged'
        : deploy.state === 'success' ? 'live'
        : deploy.state === 'failure' || deploy.state === 'error' ? 'deploy-failed'
        : 'deploying'
    }

    const eta = state === 'running' ? etaFor(now - started, tier, history) : undefined
    const row: BoardRow = {
      key: branch,
      branch,
      state,
      startedAt: started,
      runId: run.id,
      ...(typeof run.run_attempt === 'number' ? { attempt: run.run_attempt } : {}),
      ...(pr?.title || run.display_title ? { title: (pr?.title || run.display_title)!.slice(0, 200) } : {}),
      ...(run.head_sha ? { sha: run.head_sha.slice(0, 8) } : {}),
      ...(tier ? { tier } : {}),
      ...(ended ? { endedAt: ended } : {}),
      ...(eta !== undefined ? { eta } : {}),
      ...(js ? { jobs: jobsView(run, js, now) } : {}),
      ...(pr?.number ? { pr: pr.number } : {}),
      ...(run.html_url?.startsWith('https://') ? { url: run.html_url.slice(0, 300) } : {}),
      ...(merged ? { mergedAt: merged } : {}),
      ...(deploy?.state === 'success' && deploy.at ? { liveAt: deploy.at } : {}),
    }
    out.push(row)
  }

  // Newest activity first. What the phone then does with the order is the
  // phone's business (a board arranged there is a view, not a fact).
  const at = (r: BoardRow) => r.liveAt ?? r.mergedAt ?? r.endedAt ?? r.startedAt
  out.sort((a, b) => at(b) - at(a))
  // Yesterday's shipped branch is not a board, it is a scrollback. Anything
  // FINISHED and older than a day drops off by itself — except a green gate
  // nobody shipped, which is the one stale row that is still a thing to do.
  const fresh = out.filter((r) => r.state === 'passed' || now - at(r) < BOARD_MAX_AGE_MS)
  return fresh.slice(0, MAX_CI_RUNS)
}

/** Remaining ms for a running gate: the median for ITS OWN TIER, minus what it
 *  has already spent. Two samples minimum, and no cross-tier borrowing — the
 *  tiers here run 40 seconds (a stamp) to an hour (full), so a pooled median is
 *  not a worse estimate, it is a different question. Without the samples there is
 *  no estimate, and the phone shows a clock with no bar, which is honest. A run
 *  past its median gets 0 rather than a negative: it is late, and the row says
 *  "running long" instead of counting backwards. */
export function etaFor(elapsed: number, tier: string | undefined, history: CiHistoryEntry[]): number | undefined {
  if (!tier) return undefined
  const pick = history.filter((h) => h.tier === tier)
  if (pick.length < 2) return undefined
  const med = median(pick.map((h) => h.ms))
  if (!med) return undefined
  return Math.max(0, med - elapsed)
}

/** The medians the board's footer answers "how long until it's live?" with. */
export function statsFrom(history: CiHistoryEntry[]): CiStats | undefined {
  if (!history.length) return undefined
  const byTier = new Map<string, number[]>()
  for (const h of history) {
    if (!h.tier) continue
    const list = byTier.get(h.tier) ?? []
    list.push(h.ms)
    byTier.set(h.tier, list)
  }
  const order = ['docs', 'ui', 'full', 'stamp']
  const tiers = [...byTier.entries()]
    .map(([tier, xs]) => ({ tier, ms: median(xs) ?? 0, n: xs.length }))
    .filter((t) => t.ms > 0)
    .sort((a, b) => order.indexOf(a.tier) - order.indexOf(b.tier))
  const deployMs = median(history.flatMap((h) => (h.deployMs ? [h.deployMs] : [])))
  return {
    ...(tiers.length ? { tiers } : {}),
    ...(deployMs ? { deployMs } : {}),
    n: history.length,
    green: history.filter((h) => h.ok).length,
  }
}

/**
 * The machines behind the board: each self-hosted runner the workflow targets,
 * what it is doing, what it IS, and what jobs on it have actually cost.
 *
 * Keyed by the runner's LABEL rather than its registration name, because on this
 * fleet the two disagree in the worst possible way — the 8-core box is registered
 * as plain `carrier-ci` and the 4-core one as `carrier-ci-carrier-ci-2`, so a
 * card built from names would put "carrier-ci" next to "carrier-ci-2" and read
 * as one box twice. The label is also what `runs-on:` names, so it is the only
 * thing that joins a queued job to the machine it is queued FOR.
 */
export function runnersView(raw: RawRunner[], rows: BoardRow[], boxes: Record<string, BoxSpec>): CiRunner[] {
  const out = raw.slice(0, MAX_CI_RUNNERS).map((m) => {
    const names = (m.labels ?? []).map((l) => l.name ?? '').filter(Boolean)
    // A label the workflow actually targets beats any other: the small box also
    // carries the bare `carrier-ci` compatibility alias, which names nothing.
    const label = names.find((n) => boxes[n]) ?? boxLabel(m.labels ?? []) ?? m.name
    const mine = rows.flatMap((r) => (r.jobs ?? []).filter((j) => j.on === label).map((j) => ({ j, r })))
    const live = mine.find(({ j }) => j.state === 'in_progress' || j.state === 'running')
    // Only jobs that RAN: a queued job's `secs` is absent and a skipped job's is
    // meaningless, and either one dragged into the median makes the box look
    // faster than it is.
    const done = mine.filter(({ j }) => j.secs !== undefined && j.state !== 'queued' && j.state !== 'skipped' && j.state !== 'in_progress')
    // Waits from jobs that have STARTED. A job still queued has a wait that runs
    // to now, which belongs on its board row, not in a median of typical waits.
    const waits = mine.flatMap(({ j }) => (j.wait && j.state !== 'queued' ? [j.wait] : []))
    // Work is a SUM, not a median: the jobs a box takes are different sizes
    // (`triage` is 8 seconds, `legs` is 13 minutes), so one number pooled across
    // them means nothing, while "what these jobs cost it" needs no window to be
    // true. The wait IS pooled — a queue does not care which job it is holding —
    // and takes two samples minimum, the same rule etaFor follows.
    const workSecs = done.reduce((n, x) => n + (x.j.secs ?? 0), 0)
    const waitSecs = waits.length >= 2 ? median(waits) : undefined
    const spec = boxes[label] ?? {}
    const offline = (m.status ?? 'offline') !== 'online'
    const queued = mine.filter(({ j }) => j.state === 'queued').length
    return {
      name: label.slice(0, 40),
      // A box that is off is off, whatever it last said it was doing.
      state: offline ? 'offline' : m.busy ? 'busy' : 'idle',
      ...(!offline && live ? { job: live.j.name, branch: live.r.branch.slice(0, 200) } : {}),
      ...(spec.cores ? { cores: spec.cores } : {}),
      ...(spec.ram ? { ram: spec.ram } : {}),
      ...(spec.workers ? { workers: spec.workers } : {}),
      ...(spec.takes?.length ? { takes: spec.takes } : {}),
      ...(queued ? { queued } : {}),
      ...(done.length ? { ran: done.length } : {}),
      ...(workSecs ? { workSecs } : {}),
      ...(waitSecs ? { waitSecs } : {}),
    } satisfies CiRunner
  })
  // Biggest box first: `e2e` is the floor of the whole gate, so the machine that
  // carries it is the one the answer usually depends on.
  out.sort((a, b) => (b.cores ?? 0) - (a.cores ?? 0) || a.name.localeCompare(b.name))
  return out
}

/** Shell wrappers repeat the command they are about to run, so a line like
 *  `zsh -c "grep vitest src"` would read as a test suite. The real worker shows
 *  up as its own process a moment later; only that one counts. */
const SHELL_WRAPPER = /^(\/\w+)*\/?(ba|z|d|k)?sh\s+-\w*c\b/
/** What counts as "this Mac is running tests right now", most specific first. */
const LOCAL_TESTS: [string, RegExp][] = [
  ['the gate', /npm run gate(?!:cloud)|scripts\/gate-legs\.mjs/],
  ['Playwright', /playwright(-core)?\/cli\.js\s+test\b|playwright\s+test\b/],
  ['vitest', /\bvitest\b/],
]

/** Which test runners are alive on this Mac, from a `ps -Ao command=` dump. Pure,
 *  so the matching is testable without a process table. */
export function localTests(psOutput: string): string[] {
  const found = new Set<string>()
  for (const line of psOutput.split('\n')) {
    if (!line || SHELL_WRAPPER.test(line.trim())) continue
    for (const [label, re] of LOCAL_TESTS) if (re.test(line)) found.add(label)
  }
  return LOCAL_TESTS.map(([l]) => l).filter((l) => found.has(l))
}

/** This Mac as one more machine on the board. It is on the card even when it is
 *  doing nothing, because "not here" is the answer to where the gate runs — the
 *  boxes are the normal path, and the card only earns its place if it says so
 *  at a glance. `overflow` is a gate job the ephemeral overflow runner
 *  (scripts/ci-overflow.mjs) is carrying HERE right now: it outranks the ps
 *  scan, which would call the same work "Playwright" and drop the branch. */
export function localRunner(name: string, running: string[], facts: { cores: number; ram: number; load: number }, overflow?: { job: string; branch: string }): CiRunner {
  return {
    name: name.slice(0, 40),
    state: overflow || running.length ? 'busy' : 'idle',
    ...(overflow
      ? { job: overflow.job.slice(0, 48), branch: overflow.branch.slice(0, 200) }
      : running.length ? { job: running.join(' · ').slice(0, 48) } : {}),
    ...(facts.cores ? { cores: facts.cores } : {}),
    ...(facts.ram ? { ram: facts.ram } : {}),
    self: true,
    // The one capacity number a laptop can honestly report: a box's load we
    // cannot see, but this Mac's says whether it has anything left to give.
    ...(Number.isFinite(facts.load) ? { load: Math.round(facts.load * 10) / 10 } : {}),
  }
}

/**
 * Whether one machine's change is worth waking a phone for.
 *
 * `down` only when something is actually QUEUED on it: a box that is off at 3am
 * with an empty queue is not news, and a ping that cries wolf gets the whole
 * switch turned off. `back` only as a reply to a warning that was actually sent,
 * which is what `warned` carries — otherwise a bridge restart, or a box that
 * flaps while idle, announces a recovery from an outage nobody heard about.
 *
 * A first look (`prev === undefined`) adopts the state silently, the same rule
 * the board's landing pings follow after a restart.
 */
export function runnerAlert(prev: string | undefined, m: { state: string; queued?: number }, warned: boolean): 'down' | 'back' | null {
  if (prev === undefined || prev === m.state) return null
  if (m.state === 'offline') return m.queued ? 'down' : null
  return prev === 'offline' && warned ? 'back' : null
}

/** Fold a refresh's finished runs into the history the medians read. Keyed by run
 *  id so a row that stays finished for hours is recorded once; a row that later
 *  goes live back-fills its deploy time in place. */
export function learn(history: CiHistoryEntry[], rows: BoardRow[]): CiHistoryEntry[] {
  const byId = new Map<number, CiHistoryEntry>(history.map((h) => [h.id, h]))
  for (const r of rows) {
    const id = r.runId
    if (!id || !r.endedAt) continue
    const ms_ = r.endedAt - r.startedAt
    if (ms_ <= 0) continue
    const deployMs = r.liveAt && r.mergedAt && r.liveAt > r.mergedAt ? r.liveAt - r.mergedAt : undefined
    const prev = byId.get(id)
    const ok = r.state !== 'failed' && r.state !== 'cancelled' && r.state !== 'deploy-failed'
    byId.set(id, {
      id,
      branch: r.branch,
      ms: ms_,
      ok,
      at: r.endedAt,
      ...(r.tier ? { tier: r.tier } : prev?.tier ? { tier: prev.tier } : {}),
      ...(deployMs ? { deployMs } : prev?.deployMs ? { deployMs: prev.deployMs } : {}),
    })
  }
  return [...byId.values()].sort((a, b) => b.at - a.at).slice(0, HISTORY_MAX)
}

// ---------- the gate babysitter (policy is PURE; the host wires it) ----------
//
// The 3am contract: a red or wedged gate must keep working itself out — re-run
// the failed jobs (this repo's reds are usually flakes/contention: see
// carrier-known-ci-flakes), restart a run that is visibly stuck, and when the
// red is REAL, hand the branch back to the agent that built it with the
// failing job in hand. It only ever stops for a reason it can say out loud:
// the budget is spent, the owner cancelled, or nobody owns the branch.
/** attempts = GitHub's run_attempt: the original run + two automatic re-runs. */
export const SITTER_MAX_ATTEMPTS = 3
/** fix-it-yourself rounds per branch (persisted on the host, restart-proof). */
export const SITTER_MAX_FIXES = 2
/** a running gate is STUCK past max(this, 2.5x its expected duration) */
export const SITTER_STUCK_FLOOR_MS = 90 * 60_000
/** leave ancient board rows alone — the sitter is for tonight's work, not for
 *  re-litigating last week's reds the moment the bridge restarts */
export const SITTER_HORIZON_MS = 24 * 60 * 60_000

export interface SitterMarks {
  /** run+attempt already acted on (rerun/cancel dedupe across ticks) */
  actedRun?: number
  actedAttempt?: number
  /** a stuck run we cancelled ourselves — rerun it when 'cancelled' shows */
  restartRun?: number
  /** fix task already dispatched for this run+attempt */
  fixedRun?: number
  fixedAttempt?: number
  /** the stop was announced — say it once, not every tick */
  stoppedRun?: number
}

export type SitterVerdict =
  | { act: 'none' }
  | { act: 'rerun'; note: string }
  | { act: 'cancel'; note: string }
  | { act: 'rerun-after-cancel' }
  | { act: 'fix'; note: string }
  | { act: 'stop'; reason: string }

/** PURE: one board row → what the sitter should do this tick. `fixes` is the
 *  persisted per-branch fix count; `agentOwns` = a live agent's worktree is on
 *  this branch. Deduped via `marks` so a verdict fires once per (run, attempt). */
export function babysitVerdict(
  run: { key: string; state: string; startedAt: number; eta?: number; runId?: number; attempt?: number },
  marks: SitterMarks,
  fixes: number,
  agentOwns: boolean,
  now: number,
): SitterVerdict {
  if (!run.runId || now - run.startedAt > SITTER_HORIZON_MS) return { act: 'none' }
  const attempt = run.attempt ?? 1

  // A cancelled run is someone's DECISION — the owner's stop button is a valid
  // reason and stays stopped. The one exception is a cancel the sitter itself
  // issued to un-wedge a stuck run: that one restarts.
  if (run.state === 'cancelled') {
    if (marks.restartRun === run.runId) return { act: 'rerun-after-cancel' }
    return { act: 'none' }
  }

  if (run.state === 'running') {
    const ceiling = Math.max(SITTER_STUCK_FLOOR_MS, run.eta ? run.eta * 2.5 : 0)
    if (now - run.startedAt <= ceiling) return { act: 'none' }
    if (marks.actedRun === run.runId && marks.actedAttempt === attempt) return { act: 'none' }
    if (attempt >= SITTER_MAX_ATTEMPTS) return marks.stoppedRun === run.runId ? { act: 'none' } : { act: 'stop', reason: `still wedged after ${attempt} attempts` }
    return { act: 'cancel', note: `${Math.round((now - run.startedAt) / 60_000)}m in, ~${Math.round((run.eta ?? 0) / 60_000) || '?'}m expected` }
  }

  if (run.state !== 'failed') return { act: 'none' }

  // Red. Re-run while the budget lasts — the cheap, usually-right move…
  if (attempt < SITTER_MAX_ATTEMPTS) {
    if (marks.actedRun === run.runId && marks.actedAttempt === attempt) return { act: 'none' }
    return { act: 'rerun', note: `attempt ${attempt} of ${SITTER_MAX_ATTEMPTS}` }
  }
  // …then it is a REAL red: hand it to whoever built the branch.
  if (agentOwns && fixes < SITTER_MAX_FIXES) {
    if (marks.fixedRun === run.runId && marks.fixedAttempt === attempt) return { act: 'none' }
    return { act: 'fix', note: `red ${attempt} times` }
  }
  if (marks.stoppedRun === run.runId) return { act: 'none' }
  return {
    act: 'stop',
    reason: !agentOwns
      ? `red ${attempt} times and no agent owns this branch any more`
      : `still red after ${attempt} runs and ${fixes} fix ${fixes === 1 ? 'round' : 'rounds'}`,
  }
}

// ------------------------------------------------------------------ the source

/** `gh` under launchd has whatever PATH the plist gave it, and this Mac keeps
 *  its tools in ~/.local/bin — so look there too rather than failing with a
 *  cryptic ENOENT the phone would render as "no board". */
function ghPath(): string {
  const candidates = [join(homedir(), '.local/bin/gh'), '/opt/homebrew/bin/gh', '/usr/local/bin/gh']
  for (const c of candidates) if (existsSync(c)) return c
  return 'gh'
}

export class CiSource {
  private cached: CiReport | null = null
  private cachedAt = 0
  private inflight: Promise<CiReport> | null = null
  private rows: BoardRow[] = []
  /** run id → its jobs, for FINISHED runs only (theirs can't change again) */
  private jobsCache = new Map<number, RawJob[]>()
  /** merge sha → what production did with it; settled answers stay for ever */
  private deployCache = new Map<string, DeployState>()
  private slugs = new Map<string, string | null>() // repo path → owner/repo (null = not GitHub)
  /** repo path → the boxes it documents, re-read on a slow TTL so a branch that
   *  edits the fleet table doesn't need a bridge restart to show up */
  private boxes = new Map<string, { at: number; spec: Record<string, BoxSpec> }>()
  /** raw runners + box specs collected during one refresh, one entry per repo.
   *  Held rather than returned because `runnersView` needs the FINISHED board:
   *  which job a box is running is read off the rows, not off the runner. */
  private pending: { raw: RawRunner[]; boxes: Record<string, BoxSpec> }[] = []
  private store: JsonStore<CiHistory>
  private history: CiHistoryEntry[]
  private gh = ghPath()
  /** consecutive `gh` failures — the background watch reads this and gives up */
  fails = 0

  constructor(
    private projects: Record<string, ProjectSpec>,
    dir: string,
    /** what this Mac is called on the phone, for its row on the runners card */
    private macName = 'This Mac',
  ) {
    this.store = new JsonStore<CiHistory>(dir, 'ci.json')
    this.history = this.store.load({ runs: [] }).runs ?? []
    this.store.bind(() => ({ runs: this.history }))
  }

  /** True when at least one row is mid-flight — what the background watch and
   *  the "ping me when it lands" pass both key off. A row stuck at `merged`
   *  (Render never posted a deployment) counts only while a deploy could still
   *  plausibly land: otherwise one such row keeps the watch awake all day. */
  get active(): boolean {
    const now = Date.now()
    return this.rows.some((r) =>
      r.state === 'running' || r.state === 'queued' || r.state === 'deploying' ||
      (r.state === 'merged' && !!r.mergedAt && now - r.mergedAt < DEPLOY_WATCH_MS))
  }

  /** The un-stripped board (run ids, attempts) — the babysitter's view. */
  boardRows(): BoardRow[] {
    return this.rows
  }

  /** For the fake source: hand the sitter a scripted board. */
  protected adoptRows(rows: BoardRow[]): void {
    this.rows = rows
  }

  async fetch(force = false): Promise<CiReport> {
    if (!force && this.cached && Date.now() - this.cachedAt < CACHE_MS) return this.cached
    if (this.inflight) return this.inflight
    this.inflight = this.load().finally(() => {
      this.inflight = null
    })
    return this.inflight
  }

  /** Act on one row: stop a run, re-run the jobs that failed (the flake path).
   *  Returns a short line for the phone — done, or why not. */
  async ctl(op: 'cancel' | 'rerun', key: string): Promise<string> {
    const row = this.rows.find((r) => r.key === key)
    if (!row?.runId || !row.slug) return 'That run is no longer on the board.'
    const path = op === 'cancel' ? 'cancel' : 'rerun-failed-jobs'
    try {
      await this.ghJson(['api', '-X', 'POST', `repos/${row.slug}/actions/runs/${row.runId}/${path}`], undefined)
      this.cachedAt = 0 // the next look must not answer from the pre-op cache
      return op === 'cancel' ? `Stopping the gate on ${row.branch}.` : `Re-running the failed jobs on ${row.branch}.`
    } catch (e) {
      return (e as Error).message.slice(0, 160)
    }
  }

  private async load(): Promise<CiReport> {
    const names = Object.keys(this.projects).slice(0, PROJECTS_MAX)
    if (!names.length) return this.settle([], [], { error: 'No projects are configured on this Mac.' })
    let error: string | undefined
    const rows: BoardRow[] = []
    this.pending = []
    for (const name of names) {
      const repo = this.projects[name]?.repo
      if (!repo) continue
      try {
        const slug = await this.slugFor(repo)
        if (!slug) continue // not a GitHub remote — nothing to report, not an error
        rows.push(...(await this.loadRepo(repo, slug, names.length > 1 ? name : undefined)))
        this.fails = 0
      } catch (e) {
        // A repo with no `ci.yml` workflow (or none at all) is the normal case
        // for any project but this one: GitHub answers the runs call 404. That
        // is "nothing to report" for that repo, not a board-wide error line —
        // a Mac whose other repos do gate must still show their rows, and a Mac
        // with none must not read as broken.
        if (/HTTP 404/i.test((e as Error).message)) continue
        this.fails++
        error ??= friendlyGhError((e as Error).message)
      }
    }
    if (!rows.length && error) return this.settle([], await this.machines([]), { error })
    // A job the overflow runner took files under this Mac's OWN row — the name
    // is what splitBoard on the phone keys by, so the rename here is what moves
    // the job from under a box it never ran on to under the machine it did.
    for (const r of rows) for (const j of r.jobs ?? []) if (j.on === OVERFLOW_RUNNER) j.on = this.macName.slice(0, 40)
    rows.sort((a, b) => (b.liveAt ?? b.mergedAt ?? b.endedAt ?? b.startedAt) - (a.liveAt ?? a.mergedAt ?? a.endedAt ?? a.startedAt))
    const capped = rows.slice(0, MAX_CI_RUNS)
    this.history = learn(this.history, capped)
    this.store.markDirty()
    return this.settle(capped, await this.machines(capped), { ...(error ? { error } : {}) })
  }

  /** Keep the rows (run ids and all) for cancel/re-run and the watch; hand back
   *  the wire copy, which has neither. */
  private settle(rows: BoardRow[], runners: CiRunner[], extra: { error?: string }): CiReport {
    this.rows = rows
    const clean = rows.map(({ runId: _id, slug: _slug, attempt: _attempt, ...rest }) => rest)
    const stats = statsFrom(this.history)
    this.cached = { runs: clean, ...(stats ? { stats } : {}), ...(runners.length ? { runners } : {}), ...extra }
    this.cachedAt = Date.now()
    return this.cached
  }

  /** The runners card: every self-hosted box this refresh saw, then this Mac.
   *  The Mac is last and always present — it is the contrast that makes the card
   *  answer "where do the tests run", not a machine anyone is waiting on. */
  private async machines(rows: BoardRow[]): Promise<CiRunner[]> {
    const seen = new Set<string>()
    const boxes: CiRunner[] = []
    for (const { raw, boxes: spec } of this.pending) {
      // The overflow registration is THIS Mac wearing the boxes' labels — kept
      // off the box list (it would masquerade as whichever sized label it
      // matched first) and folded into the self row below instead.
      const fleet = raw.filter((m) => m.name !== OVERFLOW_RUNNER && !(m.labels ?? []).some((l) => l.name === OVERFLOW_RUNNER))
      for (const m of runnersView(fleet, rows, spec)) {
        if (seen.has(m.name) || boxes.length >= MAX_CI_RUNNERS - 1) continue
        seen.add(m.name)
        boxes.push(m)
      }
    }
    // No self-hosted fleet at all (a repo on GitHub's runners, or a `gh` without
    // admin scope): a lone "this Mac" row explains nothing, so show no card.
    if (!boxes.length) return []
    // The gate job the overflow runner is carrying here right now, off the
    // board rows (load() already renamed its `on` to this Mac's name).
    const live = rows.flatMap((r) => (r.jobs ?? []).filter((j) => j.on === this.macName.slice(0, 40) && (j.state === 'in_progress' || j.state === 'running')).map((j) => ({ j, r })))[0]
    return [...boxes, localRunner(this.macName, await this.localWork(), { cores: cpus().length, ram: Math.round(totalmem() / 1024 ** 3), load: loadavg()[0] ?? 0 }, live ? { job: live.j.name, branch: live.r.branch } : undefined)]
  }

  /** Test runners alive on this Mac right now. Read-only and local; a `ps` that
   *  hangs or is missing just means the row says idle. */
  private async localWork(): Promise<string[]> {
    try {
      const { stdout } = await execP('ps', ['-Ao', 'command='], { timeout: 4_000, maxBuffer: 4 << 20 })
      return localTests(stdout)
    } catch {
      return []
    }
  }

  /** The boxes a repo documents, re-read on a slow TTL. Missing files are the
   *  normal case for any repo but this one — no spec, no lie. */
  private boxSpecs(repo: string): Record<string, BoxSpec> {
    const hit = this.boxes.get(repo)
    if (hit && Date.now() - hit.at < BOXES_TTL_MS) return hit.spec
    const read = (rel: string): string => {
      try {
        return readFileSync(join(repo, rel), 'utf8')
      } catch {
        return ''
      }
    }
    const spec = parseBoxes(read('SHIPPING.md'), read(join('.github', 'workflows', WORKFLOW)))
    this.boxes.set(repo, { at: Date.now(), spec })
    return spec
  }

  private async loadRepo(repo: string, slug: string, project?: string): Promise<BoardRow[]> {
    const now = Date.now()
    const [runsRes, prs, runners] = await Promise.all([
      this.ghJson<{ workflow_runs?: RawRun[] }>(['api', `repos/${slug}/actions/workflows/${WORKFLOW}/runs?per_page=20`], repo),
      this.ghJson<RawPr[]>(['pr', 'list', '--state', 'all', '--limit', '20', '--json', 'number,title,headRefName,state,mergedAt,mergeCommit,url'], repo).catch(() => [] as RawPr[]),
      // Admin scope — a token without it 403s, and a missing card is a far
      // better answer than an error across a board that is otherwise fine.
      this.ghJson<{ runners?: RawRunner[] }>(['api', `repos/${slug}/actions/runners?per_page=20`], repo).catch(() => null),
    ])
    this.pending.push({ raw: runners?.runners ?? [], boxes: this.boxSpecs(repo) })
    const runs = (runsRes?.workflow_runs ?? []).filter((r) => (r.head_branch ?? '') !== 'main')

    const wanted = runsNeedingJobs(runs, new Set(this.jobsCache.keys()))
    const jobs: Record<number, RawJob[]> = {}
    await Promise.all(
      wanted.map(async (r) => {
        const res = await this.ghJson<{ jobs?: RawJob[] }>(['api', `repos/${slug}/actions/runs/${r.id}/jobs?per_page=20`], repo).catch(() => null)
        if (!res?.jobs) return
        jobs[r.id] = res.jobs
        // A finished run's breakdown never changes again — keep it, so the row
        // still knows which job broke without paying for it twice.
        if (r.status === 'completed') this.jobsCache.set(r.id, res.jobs)
      }),
    )
    for (const r of runs) if (!jobs[r.id]) { const c = this.jobsCache.get(r.id); if (c) jobs[r.id] = c }
    // Oldest out first (Map keeps insertion order) — this only ever holds
    // finished runs, so eviction costs at most one re-read.
    while (this.jobsCache.size > JOBS_CACHE_MAX) this.jobsCache.delete(this.jobsCache.keys().next().value!)

    // Deploy state — two calls per merged branch, so ask once and remember the
    // answer. A deployment that reached success or failure is finished for good;
    // only a pending one is worth asking about again, and only for as long as
    // Render could still be working on it.
    const deploys: Record<string, DeployState> = {}
    const asking: string[] = []
    for (const p of prs ?? []) {
      const sha = p.mergeCommit?.oid
      if (!p.mergedAt || !sha || !runs.some((r) => r.head_branch === p.headRefName)) continue
      const known = this.deployCache.get(sha)
      if (known) deploys[sha] = known
      const settled = known && (known.state === 'success' || known.state === 'failure' || known.state === 'error')
      const stale = now - ms(p.mergedAt) > DEPLOY_WATCH_MS && !!known
      if (!settled && !stale && asking.length < DEPLOYS_PER_TICK) asking.push(sha)
    }
    await Promise.all(
      asking.map(async (sha) => {
        const list = await this.ghJson<RawDeploy[]>(['api', `repos/${slug}/deployments?sha=${sha}&per_page=5`], repo).catch(() => [])
        const dep = prodDeploy(list ?? [])
        if (!dep) return
        const statuses = await this.ghJson<RawStatus[]>(['api', `repos/${slug}/deployments/${dep.id}/statuses?per_page=1`], repo).catch(() => [])
        const latest = (statuses ?? [])[0]
        const state: DeployState = { ...(latest?.state ? { state: latest.state } : {}), ...(latest?.created_at ? { at: ms(latest.created_at) } : {}), ...(dep.created_at ? { createdAt: ms(dep.created_at) } : {}) }
        deploys[sha] = state
        this.deployCache.set(sha, state)
      }),
    )
    while (this.deployCache.size > DEPLOY_CACHE_MAX) this.deployCache.delete(this.deployCache.keys().next().value!)

    const board = buildBoard({ runs, prs: prs ?? [], jobs, deploys, history: this.history, now })
    // With more than one repo on the board, the row key has to say which — two
    // repos can (and here do) carry the same branch name.
    return board.map((row) => ({
      ...row,
      ...(project ? { key: `${project}/${row.branch}`, ...(row.title ? { title: `${project} · ${row.title}` } : {}) } : {}),
      slug,
    }))
  }

  private async slugFor(repo: string): Promise<string | null> {
    const hit = this.slugs.get(repo)
    if (hit !== undefined) return hit
    try {
      const r = await this.ghJson<{ nameWithOwner?: string }>(['repo', 'view', '--json', 'nameWithOwner'], repo)
      const slug = r?.nameWithOwner ?? null
      this.slugs.set(repo, slug)
      return slug
    } catch (e) {
      // A repo with no GitHub remote is a permanent no; anything else (gh not
      // installed, not logged in) has to stay retryable, so it isn't cached.
      const msg = (e as Error).message
      if (/no git remote|not a git repository|could not determine/i.test(msg)) {
        this.slugs.set(repo, null)
        return null
      }
      throw e
    }
  }

  protected async ghJson<T>(args: string[], cwd: string | undefined): Promise<T> {
    try {
      const { stdout } = await execP(this.gh, args, { timeout: GH_TIMEOUT_MS, maxBuffer: 8 << 20, ...(cwd ? { cwd } : {}) })
      return (stdout.trim() ? JSON.parse(stdout) : null) as T
    } catch (e) {
      const err = e as { code?: string; stderr?: string; message?: string }
      if (err.code === 'ENOENT') throw new Error('gh-missing')
      throw new Error((err.stderr || err.message || 'gh failed').toString().trim().split('\n')[0]!)
    }
  }
}

/** `gh`'s own first line is usually the actionable sentence; these two are worth
 *  translating because they are the ones a phone can act on. */
export function friendlyGhError(raw: string): string {
  if (raw === 'gh-missing') return "The GitHub CLI isn't on this Mac — install `gh` and sign in to see the board."
  if (/auth login|not logged into|authentication token/i.test(raw)) return 'The GitHub CLI is signed out on this Mac — run `gh auth login`.'
  if (/HTTP 404/i.test(raw)) return 'No `ci.yml` workflow on GitHub for this repo — the board reads Actions runs of `.github/workflows/ci.yml`.'
  return raw.slice(0, 200)
}

/** Deterministic source for tests and the fake runner: one of every state. */
export class FakeCiSource extends CiSource {
  /** Tests steer the fake board through a FILE beside the bridge state
   *  (`fake-ci.json`: `{ runs: BoardRow[] }`): those rows replace the canned
   *  ones AND feed boardRows(), so the gate babysitter runs against them; every
   *  ctl lands in `fake-ci-ctl.log`, one `<op> <key>` line per call. */
  constructor(
    projects: Record<string, ProjectSpec>,
    private readonly fakeDir: string,
    macName?: string,
  ) {
    super(projects, fakeDir, macName)
  }

  private fakeRows(): BoardRow[] | null {
    try {
      const raw = JSON.parse(readFileSync(join(this.fakeDir, 'fake-ci.json'), 'utf8')) as { runs?: BoardRow[] }
      return raw.runs ?? null
    } catch {
      return null
    }
  }

  override async fetch(): Promise<CiReport> {
    const scripted = this.fakeRows()
    if (scripted) {
      this.adoptRows(scripted)
      const clean = scripted.map(({ runId: _id, slug: _slug, attempt: _attempt, ...rest }) => rest)
      return { runs: clean }
    }
    this.adoptRows([])
    const now = Date.now()
    return {
      runs: [
        { key: 'cc/board', branch: 'cc/board', title: 'Ship board', state: 'running', tier: 'full', startedAt: now - 12 * 60_000, eta: 10 * 60_000, jobs: [{ name: 'triage', state: 'success', secs: 8 }, { name: 'e2e', state: 'running', secs: 300, wait: 120 }] },
        { key: 'cc/oslo', branch: 'cc/oslo', title: 'Notes lanes', state: 'passed', tier: 'ui', startedAt: now - 60 * 60_000, endedAt: now - 41 * 60_000 },
      ],
      stats: { tiers: [{ tier: 'full', ms: 58 * 60_000, n: 9 }], deployMs: 2 * 60_000, n: 12, green: 10 },
      runners: [
        { name: 'carrier-ci-big', state: 'busy', job: 'e2e', branch: 'cc/board', cores: 8, ram: 16, workers: 1, takes: ['e2e'], ran: 4, workSecs: 5_000, waitSecs: 180 },
        { name: 'carrier-ci-small', state: 'idle', cores: 4, ram: 8, workers: 1, takes: ['triage', 'checks', 'legs', 'stampcheck', 'verify'], ran: 9, workSecs: 3_100 },
        { name: 'This Mac', state: 'idle', cores: 8, ram: 16, self: true, load: 1.4 },
      ],
    }
  }
  override async ctl(op: 'cancel' | 'rerun', key: string): Promise<string> {
    try {
      appendFileSync(join(this.fakeDir, 'fake-ci-ctl.log'), `${op} ${key}\n`)
    } catch {
      /* the log is a test aid, never load-bearing */
    }
    return 'ok'
  }
}
