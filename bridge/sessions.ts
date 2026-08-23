// Session + worktree manager: lists resumable Claude Code sessions (so the phone
// can "continue this exact conversation") and creates/removes git worktrees (so
// each new agent is isolated, Conductor-style). Real impl drives the SDK + git;
// FakeSessions backs the tests (no Claude login, no real git).

import { execFile } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, watch, type FSWatcher } from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { basename, dirname, join } from 'node:path'
import { promisify } from 'node:util'
import { randomBytes, toB64u } from '../src/crypto'
import { MAX_HIST_TEXT } from '../src/protocol'
import type { ProjectSpec } from './config'

const exec = promisify(execFile)

// Conductor (conductor.build) integration on macOS: it keeps a SQLite registry
// of workspaces and shows one in its sidebar ONLY if there's a row for it — so a
// phone-spawned worktree, placed in Conductor's own layout AND registered here,
// appears as a native workspace on the desktop. All best-effort via the system
// `sqlite3` CLI (no npm dep, no Node-version issues); any failure falls back to
// a plain sibling worktree and never blocks spawning. NOTE: the running app
// reads this registry ONLY at launch — bridge/bounce.ts owns getting a running
// Conductor to notice (a safe quit + background reopen).
/** How long the registry watch waits for SQLite to stop writing before it
 *  reconciles, and the ceiling on that wait. Short enough that a workspace made
 *  on the desktop reaches the phone as fast as it reaches Conductor's own
 *  sidebar; capped so a stream of WAL writes can't defer the reconcile forever
 *  (the reconcile is idempotent and self-coalescing, so firing early is cheap). */
const WATCH_SETTLE_MS = 180
const WATCH_MAX_WAIT_MS = 900
const CONDUCTOR_DB = join(homedir(), 'Library', 'Application Support', 'com.conductor.app', 'conductor.db')
const CONDUCTOR_WORKSPACES = join(homedir(), 'conductor', 'workspaces')
// Folder names for new workspaces (Conductor uses city names).
const CITY_POOL =
  'osaka lima cairo oslo porto kyoto nairobi bogota tbilisi dakar hanoi quito riga malmo cusco leeds ghent turin bergen galway naples pune mendoza antwerp utrecht salzburg cork aarhus tallinn vilnius bilbao nantes rennes leipzig bologna verona padua modena zadar split'.split(
    ' ',
  )
/** Escape a value for inlining into a `sqlite3` statement (paths/ids only). */
const sqlStr = (s: string): string => `'${String(s).replace(/'/g, "''")}'`
/** ISO-8601 UTC with millis, the shape Conductor's own writer uses —
 *  `datetime('now')`'s space-separated form is a foreign dialect in its table. */
const SQL_NOW_ISO = "strftime('%Y-%m-%dT%H:%M:%fZ','now')"

/** The human-readable text of one transcript message: a plain-string content,
 *  or its text blocks joined. Tool chatter and command/system noise → ''.
 *  Shared with the live tail (bridge/tail.ts) so both filters agree. */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export function histText(message: any): string {
  const content = message?.content
  let text = ''
  if (typeof content === 'string') text = content
  else if (Array.isArray(content))
    text = content
      .filter((b: { type?: string }) => b?.type === 'text')
      .map((b: { text?: string }) => b.text ?? '')
      .join('\n\n')
  text = text.trim()
  if (/^<(command-name|command-message|local-command|system-reminder|task-notification)/.test(text)) return ''
  return text
}

export interface SessionInfo {
  id: string
  title: string
  branch?: string
  updatedAt: number
  cwd: string
}

/** One backfilled transcript turn (a-hist entry). */
export interface HistEntry {
  role: 'user' | 'assistant'
  text: string
  ts: number
}

/** One Conductor workspace (the desktop app's sidebar unit). */
export interface ConductorWorkspace {
  id: string
  /** the sidebar name (user-set), or null when Conductor derives one */
  name: string | null
  path: string
  branch?: string
  sessionId?: string
  archived: boolean
  /** last registry touch (ms) — bounds which ARCHIVED workspaces get mirrored */
  updatedAt?: number
}

/** One repository Conductor manages (its sidebar's top level). */
export interface ConductorRepo {
  name: string
  root: string
  defaultBranch: string
}

export interface SessionManager {
  listSessions(spec: ProjectSpec): Promise<SessionInfo[]>
  /** The project's Conductor workspaces (all states) — [] off-Conductor. */
  listWorkspaces(spec: ProjectSpec): Promise<ConductorWorkspace[]>
  getSession(id: string, spec: ProjectSpec): Promise<SessionInfo | undefined>
  /** The recent human-readable transcript of a session (for the phone backfill). */
  getSessionHistory(id: string, spec: ProjectSpec): Promise<HistEntry[]>
  /** `conductorWs` = the registry row id when the worktree landed in Conductor's
   *  layout (so the desktop lists it and the record can be tied back). */
  createWorktree(spec: ProjectSpec, branch: string): Promise<{ path: string; conductorWs?: string }>
  /** Record the Claude session a workspace is running (Conductor's
   *  active_session_id) so the desktop opens straight into the conversation.
   *  Only fills a hole — the desktop's own value is never overwritten. */
  setActiveSession(cwd: string, sessionId: string): Promise<void>
  /** Name the Conductor workspace row (first-task auto-naming) — fills a hole
   *  only, so a name set on the desktop always wins. */
  renameWorkspace(cwd: string, name: string): Promise<void>
  /** `archive` = keep the trail: the Conductor workspace row flips to
   *  'archived' (like Conductor's own archive) instead of being deleted.
   *  Both halves; the two below are the halves, for the caller that needs
   *  them at DIFFERENT moments (see host.closeAgent). */
  removeWorktree(cwd: string, spec: ProjectSpec, archive?: boolean): Promise<void>
  /** The REGISTRY half: flip the Conductor row to 'archived', or drop it.
   *  Safe to run while the desktop is up — it reads the registry only at
   *  launch, so this changes nothing under its feet. */
  setWorkspaceState(cwd: string, archive?: boolean): Promise<void>
  /** The FILESYSTEM half: detach the git worktree. Idempotent — a directory
   *  the desktop already removed itself is not an error. */
  pruneWorktree(cwd: string, spec: ProjectSpec): Promise<void>
  /** Undo an archive: flip the Conductor workspace row back to live, and if
   *  the worktree itself was removed at archive time, re-attach it from its
   *  surviving branch. Best-effort — throws only when nothing can be revived. */
  reviveWorktree(cwd: string, branch: string | undefined, spec: ProjectSpec): Promise<void>
  /** Fire `onChange` when the desktop's workspace registry changes (debounced),
   *  so the mirror reconciles in ~a second instead of on the next poll. Returns
   *  a stop function; a manager with no registry returns a no-op. */
  watchWorkspaces(onChange: () => void): () => void
}

/** Most transcript turns backfilled into the phone chat on attach. */
const MAX_HIST_BACKFILL = 24

const slug = (s: string) => s.replace(/[^a-zA-Z0-9._-]/g, '-').slice(0, 40) || 'agent'
export const genBranch = () => `cc/${toB64u(randomBytes(4)).toLowerCase().replace(/[^a-z0-9]/g, '')}`

/** How long a repo-root → Conductor-repo lookup is trusted. Every registry
 *  read starts with one, and a Mac with thirty configured projects reconciles
 *  thirty times per pass — the repo rows themselves change about never. */
const REPO_CACHE_MS = 10 * 60_000

/** Real manager — Claude Agent SDK for sessions, `git worktree` for isolation. */
export class SdkSessions implements SessionManager {
  private readonly conductor: boolean
  private readonly dbPath: string
  private readonly wsRoot: string
  private readonly repoCache = new Map<string, { at: number; repo: { id: string; defaultBranch: string; dir: string } | null }>()
  constructor(opts: { conductor?: boolean; dbPath?: string; wsRoot?: string } = {}) {
    this.conductor = opts.conductor !== false // undefined/true = auto-on
    this.dbPath = opts.dbPath ?? CONDUCTOR_DB
    this.wsRoot = opts.wsRoot ?? CONDUCTOR_WORKSPACES
  }

  /** Every repository Conductor manages on this Mac — what the first-run
   *  import turns into `projects`, so a Conductor user never hand-types thirty
   *  repo paths into config.json. [] off-Conductor. */
  async listConductorRepos(): Promise<ConductorRepo[]> {
    if (!this.conductor || !existsSync(this.dbPath)) return []
    try {
      const { stdout } = await exec('sqlite3', ['-json', this.dbPath, 'SELECT name, root_path, default_branch FROM repos WHERE root_path IS NOT NULL ORDER BY name;'], { timeout: 8_000 })
      const rows = JSON.parse(stdout || '[]') as Array<{ name?: string; root_path?: string; default_branch?: string }>
      return rows
        .filter((r) => typeof r.root_path === 'string' && r.root_path && existsSync(r.root_path))
        .map((r) => ({ name: String(r.name || basename(String(r.root_path))), root: String(r.root_path), defaultBranch: String(r.default_branch || 'main') }))
    } catch {
      return []
    }
  }

  // computed so TS/CI don't need the optional SDK installed
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  private async sdk(): Promise<any> {
    return import(/* @vite-ignore */ ['@anthropic-ai', 'claude-agent-sdk'].join('/'))
  }

  async listSessions(spec: ProjectSpec): Promise<SessionInfo[]> {
    try {
      const sdk = await this.sdk()
      // includeProgrammatic:true is ESSENTIAL — Conductor sessions are sdk-ts and
      // would otherwise be hidden; includeWorktrees:true covers sibling worktrees.
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const rows: any[] = await sdk.listSessions({ dir: spec.repo, includeProgrammatic: true, includeWorktrees: true })
      return rows
        .map((r) => ({
          id: String(r.sessionId),
          title: String(r.customTitle || r.summary || r.firstPrompt || 'session').slice(0, 120),
          ...(r.gitBranch ? { branch: String(r.gitBranch).slice(0, 120) } : {}),
          updatedAt: Number(r.lastModified) || Date.now(),
          cwd: String(r.cwd || spec.repo),
        }))
        .sort((a, b) => b.updatedAt - a.updatedAt)
    } catch (e) {
      console.error(`[sessions] list failed: ${(e as Error).message}`)
      return []
    }
  }

  async getSession(id: string, spec: ProjectSpec): Promise<SessionInfo | undefined> {
    return (await this.listSessions(spec)).find((s) => s.id === id)
  }

  async getSessionHistory(id: string, spec: ProjectSpec): Promise<HistEntry[]> {
    try {
      const sdk = await this.sdk()
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const rows: any[] = await sdk.getSessionMessages(id, { dir: spec.repo })
      const turns: HistEntry[] = []
      for (const r of rows) {
        if ((r.type !== 'user' && r.type !== 'assistant') || r.parent_tool_use_id) continue
        const text = histText(r.message)
        if (!text) continue
        turns.push({ role: r.type, text: text.slice(0, MAX_HIST_TEXT), ts: 0 })
      }
      // The SDK exposes no per-message timestamps — anchor the tail to the
      // session's last activity, one second apart, so ordering (and the day
      // divider) land right without inventing precise clock times.
      const tail = turns.slice(-MAX_HIST_BACKFILL)
      const anchor = (await this.getSession(id, spec))?.updatedAt ?? Date.now()
      tail.forEach((e, i) => (e.ts = anchor - (tail.length - i) * 1000))
      return tail
    } catch (e) {
      console.error(`[sessions] history failed: ${(e as Error).message}`)
      return []
    }
  }

  async listWorkspaces(spec: ProjectSpec): Promise<ConductorWorkspace[]> {
    const cond = await this.conductorRepo(spec.repo)
    if (!cond) return []
    try {
      const { stdout } = await exec(
        'sqlite3',
        ['-json', this.dbPath, `SELECT id, workspace_name, workspace_path, branch, state, active_session_id, updated_at FROM workspaces WHERE repository_id=${sqlStr(cond.id)};`],
        { timeout: 8_000 },
      )
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const rows: any[] = JSON.parse(stdout || '[]')
      return rows
        .filter((r) => typeof r.workspace_path === 'string' && r.workspace_path)
        .map((r) => {
          // two date dialects live in this column (ISO with Z, and sqlite's
          // space form in UTC) — parse both, treat the space form as UTC
          const rawTs = typeof r.updated_at === 'string' ? Date.parse(r.updated_at.includes('T') ? r.updated_at : r.updated_at.replace(' ', 'T') + 'Z') : NaN
          return {
            id: String(r.id),
            name: r.workspace_name ? String(r.workspace_name) : null,
            path: String(r.workspace_path),
            ...(r.branch ? { branch: String(r.branch) } : {}),
            ...(r.active_session_id ? { sessionId: String(r.active_session_id) } : {}),
            archived: r.state === 'archived',
            ...(Number.isFinite(rawTs) ? { updatedAt: rawTs } : {}),
          }
        })
    } catch {
      return []
    }
  }

  async createWorktree(spec: ProjectSpec, branch: string): Promise<{ path: string; conductorWs?: string }> {
    // Conductor repo → put the worktree in Conductor's layout and register it.
    const cond = await this.conductorRepo(spec.repo)
    if (cond) {
      const city = await this.freeCity(cond.id, cond.dir)
      const path = join(cond.dir, city)
      await exec('git', ['-C', spec.repo, 'fetch', 'origin'], { timeout: 60_000 }).catch(() => {})
      await exec('git', ['-C', spec.repo, 'worktree', 'add', '-b', branch, path, spec.base || `origin/${cond.defaultBranch}`], { timeout: 60_000 })
      const wsId = await this.registerConductor(cond, city, branch, path)
      if (!wsId) console.error('[sessions] worktree created but Conductor registration failed — it works; it may only show after you reopen Conductor')
      return { path, ...(wsId ? { conductorWs: wsId } : {}) }
    }
    // plain sibling worktree (no Conductor, or disabled)
    const base = spec.base || 'origin/main'
    const wtDir = spec.worktreesDir || dirname(spec.repo)
    const path = join(wtDir, `${basename(spec.repo)}-${slug(branch)}-${toB64u(randomBytes(3)).toLowerCase().replace(/[^a-z0-9]/g, '')}`)
    await exec('git', ['-C', spec.repo, 'fetch', 'origin'], { timeout: 60_000 }).catch(() => {})
    await exec('git', ['-C', spec.repo, 'worktree', 'add', '-b', branch, path, base], { timeout: 60_000 })
    return { path }
  }

  async removeWorktree(cwd: string, spec: ProjectSpec, archive = false): Promise<void> {
    await this.pruneWorktree(cwd, spec)
    await this.setWorkspaceState(cwd, archive)
  }

  async pruneWorktree(cwd: string, spec: ProjectSpec): Promise<void> {
    // Already-gone is a SUCCESS, not a failure: the desktop may have archived
    // this workspace itself while our removal was waiting for it to quit.
    await exec('git', ['-C', spec.repo, 'worktree', 'remove', '--force', '--force', cwd], { timeout: 30_000 }).catch((e) =>
      console.error(`[sessions] worktree remove failed: ${(e as Error).message}`),
    )
  }

  async setWorkspaceState(cwd: string, archive = false): Promise<void> {
    if (!(this.conductor && existsSync(this.dbPath) && cwd.startsWith(this.wsRoot + '/'))) return
    // Conductor-managed worktree: archive keeps the row (state → 'archived',
    // exactly what Conductor's own Archive does); close deletes it.
    const sql = archive
      ? `PRAGMA busy_timeout=5000; UPDATE workspaces SET state='archived', updated_at=${SQL_NOW_ISO} WHERE workspace_path=${sqlStr(cwd)};`
      : `PRAGMA busy_timeout=5000; DELETE FROM workspaces WHERE workspace_path=${sqlStr(cwd)};`
    await exec('sqlite3', [this.dbPath, sql], { timeout: 8_000 }).catch(() => {})
  }

  async reviveWorktree(cwd: string, branch: string | undefined, spec: ProjectSpec): Promise<void> {
    // the worktree itself may have been removed at archive time — re-attach it
    // from the branch, which an archive never deletes
    if (!existsSync(cwd)) {
      if (!branch) throw new Error('the worktree is gone and no branch is recorded')
      await exec('git', ['-C', spec.repo, 'worktree', 'add', cwd, branch], { timeout: 60_000 })
    }
    if (this.conductor && existsSync(this.dbPath) && cwd.startsWith(this.wsRoot + '/')) {
      // live rows use 'ready' (what registerConductor writes and what the
      // desktop shows as a workable workspace)
      const sql = `PRAGMA busy_timeout=5000; UPDATE workspaces SET state='ready', updated_at=${SQL_NOW_ISO} WHERE workspace_path=${sqlStr(cwd)} AND state='archived';`
      await exec('sqlite3', [this.dbPath, sql], { timeout: 8_000 }).catch(() => {})
    }
  }

  /** Watch Conductor's SQLite registry for changes. SQLite in WAL mode lands
   *  writes in the -wal file, so watch the DB's directory and react to any
   *  event on the db/-wal/-shm trio, debounced — cheap, and the reconcile
   *  itself is idempotent. Degrades to nothing when Conductor isn't there. */
  watchWorkspaces(onChange: () => void): () => void {
    if (!this.conductor || !existsSync(this.dbPath)) return () => {}
    const names = new Set([basename(this.dbPath), `${basename(this.dbPath)}-wal`, `${basename(this.dbPath)}-shm`])
    let debounce: ReturnType<typeof setTimeout> | null = null
    let firstAt = 0
    let watcher: FSWatcher | null = null
    const fire = (): void => {
      if (debounce) clearTimeout(debounce)
      debounce = null
      firstAt = 0
      onChange()
    }
    try {
      watcher = watch(dirname(this.dbPath), (_event, file) => {
        if (file && !names.has(String(file))) return
        const now = Date.now()
        if (!firstAt) firstAt = now
        // Settle quickly, but never let a chatty writer starve the reconcile:
        // each event restarts the wait, so a steady stream of WAL writes (which
        // is exactly what creating a workspace looks like) could otherwise push
        // it out indefinitely. Past MAX_WAIT the first event wins outright.
        if (now - firstAt >= WATCH_MAX_WAIT_MS) return fire()
        if (debounce) clearTimeout(debounce)
        debounce = setTimeout(fire, WATCH_SETTLE_MS)
      })
    } catch {
      return () => {} // watch unavailable — the slow poll still covers it
    }
    return () => {
      if (debounce) clearTimeout(debounce)
      watcher?.close()
    }
  }

  /** If this repo is registered in Conductor, return its id + default branch +
   *  the workspaces dir it uses. Best-effort; null → use a sibling worktree. */
  private async conductorRepo(repoRoot: string): Promise<{ id: string; defaultBranch: string; dir: string } | null> {
    if (!this.conductor || !existsSync(this.dbPath)) return null
    const hit = this.repoCache.get(repoRoot)
    if (hit && Date.now() - hit.at < REPO_CACHE_MS) return hit.repo
    try {
      const { stdout } = await exec('sqlite3', ['-json', this.dbPath, `SELECT id, name, default_branch FROM repos WHERE root_path=${sqlStr(repoRoot)} LIMIT 1;`], { timeout: 8_000 })
      const row = (JSON.parse(stdout || '[]') as Array<{ id: string; name: string; default_branch: string }>)[0]
      const repo = row?.id ? { id: String(row.id), defaultBranch: String(row.default_branch || 'main'), dir: join(this.wsRoot, String(row.name || basename(repoRoot))) } : null
      // a miss is cached too (a non-Conductor project is asked about every pass)
      this.repoCache.set(repoRoot, { at: Date.now(), repo })
      return repo
    } catch {
      return null // a locked/busy DB is not a verdict — don't cache it
    }
  }

  /** An unused workspace folder name for this repo (avoids existing rows + dirs). */
  private async freeCity(repoId: string, dir: string): Promise<string> {
    const used = new Set<string>()
    try {
      const { stdout } = await exec('sqlite3', ['-json', this.dbPath, `SELECT directory_name FROM workspaces WHERE repository_id=${sqlStr(repoId)};`], { timeout: 8_000 })
      for (const r of JSON.parse(stdout || '[]') as Array<{ directory_name: string }>) used.add(String(r.directory_name))
    } catch {
      /* best-effort — a collision just means a suffixed name below */
    }
    for (const c of CITY_POOL) if (!used.has(c) && !existsSync(join(dir, c))) return c
    return `${CITY_POOL[0] ?? 'agent'}-${toB64u(randomBytes(2)).toLowerCase().replace(/[^a-z0-9]/g, '')}`
  }

  /** Insert the `workspaces` row so Conductor lists it (only id + repository_id +
   *  path are load-bearing; the rest just makes it render like a live workspace).
   *  Returns the row id, which the agent record keeps as its conductorWs tie. */
  private async registerConductor(repo: { id: string; defaultBranch: string }, city: string, branch: string, path: string): Promise<string | null> {
    try {
      const id = randomUUID()
      // Wear the same creator the app's own rows wear (it's the one desktop
      // user) — a future Conductor that filters by creator must not hide us.
      const extra: Array<[col: string, sqlValue: string]> = []
      try {
        const { stdout } = await exec(
          'sqlite3',
          ['-json', this.dbPath, 'SELECT creator_user_id u, creator_client_id c FROM workspaces WHERE creator_user_id IS NOT NULL ORDER BY created_at DESC LIMIT 1;'],
          { timeout: 8_000 },
        )
        const row = (JSON.parse(stdout || '[]') as Array<{ u?: string; c?: string }>)[0]
        if (row?.u) extra.push(['creator_user_id', sqlStr(row.u)])
        if (row?.u && row.c) extra.push(['creator_client_id', sqlStr(row.c)])
      } catch {
        /* older schema — fine without */
      }
      const cols = ['id', 'repository_id', 'directory_name', 'branch', 'workspace_path', 'state', 'derived_status', 'intended_target_branch', 'initialization_parent_branch', 'permission_level', 'created_at', 'updated_at', ...extra.map(([c]) => c)]
      const vals = [...[id, repo.id, city, branch, path].map(sqlStr), "'ready'", "'in-progress'", sqlStr(repo.defaultBranch), sqlStr(repo.defaultBranch), "'write'", SQL_NOW_ISO, SQL_NOW_ISO, ...extra.map(([, v]) => v)]
      const sql = `PRAGMA busy_timeout=5000; INSERT INTO workspaces (${cols.join(', ')}) VALUES (${vals.join(', ')});`
      await exec('sqlite3', [this.dbPath, sql], { timeout: 8_000 })
      return id
    } catch (e) {
      console.error(`[sessions] Conductor register: ${(e as Error).message}`)
      return null
    }
  }

  /** Fill the Conductor row's active_session_id when the desktop hasn't set
   *  one — so relaunching Conductor opens the workspace ON its conversation. */
  async setActiveSession(cwd: string, sessionId: string): Promise<void> {
    if (!(this.conductor && existsSync(this.dbPath) && cwd.startsWith(this.wsRoot + '/'))) return
    const sql = `PRAGMA busy_timeout=5000; UPDATE workspaces SET active_session_id=${sqlStr(sessionId)}, updated_at=${SQL_NOW_ISO} WHERE workspace_path=${sqlStr(cwd)} AND (active_session_id IS NULL OR active_session_id='');`
    await exec('sqlite3', [this.dbPath, sql], { timeout: 8_000 }).catch(() => {})
  }

  async renameWorkspace(cwd: string, name: string): Promise<void> {
    if (!(this.conductor && existsSync(this.dbPath) && cwd.startsWith(this.wsRoot + '/'))) return
    const sql = `PRAGMA busy_timeout=5000; UPDATE workspaces SET workspace_name=${sqlStr(name.slice(0, 80))}, updated_at=${SQL_NOW_ISO} WHERE workspace_path=${sqlStr(cwd)} AND (workspace_name IS NULL OR workspace_name='');`
    await exec('sqlite3', [this.dbPath, sql], { timeout: 8_000 }).catch(() => {})
  }
}

/** Deterministic manager for tests: canned sessions + throwaway temp dirs. */
export class FakeSessions implements SessionManager {
  private created: string[] = []

  async listSessions(spec: ProjectSpec): Promise<SessionInfo[]> {
    return [
      { id: 'sess-live', title: 'Build remote Claude Code agent', branch: 'lukasthedude/x', updatedAt: 1783619200000, cwd: spec.repo },
      { id: 'sess-old', title: 'earlier work', updatedAt: 1783610000000, cwd: spec.repo },
    ]
  }
  async getSession(id: string, spec: ProjectSpec): Promise<SessionInfo | undefined> {
    return (await this.listSessions(spec)).find((s) => s.id === id)
  }
  /** Mutable for tests: a mirrored workspace named 'Fake WS' by default. It
   *  carries its own sessionId (NOT sess-live — sessionInUse would refuse the
   *  attach tests) so the ADOPT path exercises the transcript backfill — which
   *  is how the burned-backfill test proves adoption-before-pairing. 'Old WS'
   *  is ARCHIVED from the start: the parked-adoption path (record only, no
   *  runtime) that a Restore later brings to life. */
  workspaces: ConductorWorkspace[] = [
    { id: 'ws-1', name: 'Fake WS', path: mkdtempSync(join(tmpdir(), 'cc-ws-')), branch: 'feat/fake', sessionId: 'sess-ws', archived: false },
    { id: 'ws-2', name: 'Old WS', path: mkdtempSync(join(tmpdir(), 'cc-old-')), branch: 'feat/old', archived: true, updatedAt: 1783600000000 },
  ]
  async listWorkspaces(_spec: ProjectSpec): Promise<ConductorWorkspace[]> {
    return [...this.workspaces, ...this.extraFromDisk()]
  }
  /** The subprocess seam: integration tests can't reach this instance, so extra
   *  registry rows ride a JSON file named by CARRIER_BRIDGE_FAKE_WS (merged into
   *  every listing, watched below) — how the archived-window test grows the
   *  registry mid-run. */
  private extraFromDisk(): ConductorWorkspace[] {
    const f = process.env['CARRIER_BRIDGE_FAKE_WS']
    if (!f || !existsSync(f)) return []
    try {
      return JSON.parse(readFileSync(f, 'utf8')) as ConductorWorkspace[]
    } catch {
      return [] // half-written file mid-watch; the next change re-reads
    }
  }
  /** Tests poke `workspaces` and call the captured callback themselves. */
  onWorkspacesChange: (() => void) | null = null
  watchWorkspaces(onChange: () => void): () => void {
    this.onWorkspacesChange = onChange
    let w: FSWatcher | null = null
    const extra = process.env['CARRIER_BRIDGE_FAKE_WS']
    if (extra) {
      try {
        w = watch(dirname(extra), (_e, name) => {
          if (name === basename(extra)) onChange()
        })
      } catch {
        /* dir missing — the poll path still covers it */
      }
    }
    return () => {
      w?.close()
      this.onWorkspacesChange = null
    }
  }
  async getSessionHistory(id: string, _spec: ProjectSpec): Promise<HistEntry[]> {
    if (id === 'sess-ws')
      return [
        { role: 'user', text: 'desktop work from before pairing', ts: 1783619195000 },
        { role: 'assistant', text: 'Adopted-workspace history made it over.', ts: 1783619196000 },
      ]
    if (id !== 'sess-live') return []
    return [
      { role: 'user', text: 'build the remote agent feature', ts: 1783619197000 },
      { role: 'assistant', text: 'Shipped it — the CC tab now pairs with your Mac.', ts: 1783619198000 },
      { role: 'user', text: 'now make attach load history', ts: 1783619199000 },
    ]
  }
  /** With CARRIER_BRIDGE_FAKE_CONDUCTOR_WS set, spawned worktrees register in
   *  the fake registry too (id + row), faithful to the real Conductor path —
   *  the seam the bounce integration test rides. Off by default: a conductorWs
   *  changes close semantics (degrades to archive), which the older suites
   *  don't expect. */
  async createWorktree(spec: ProjectSpec, branch: string): Promise<{ path: string; conductorWs?: string }> {
    const path = mkdtempSync(join(spec.worktreesDir || tmpdir(), 'cc-wt-'))
    this.created.push(path)
    if (!process.env['CARRIER_BRIDGE_FAKE_CONDUCTOR_WS']) return { path }
    const id = `ws-cc-${this.created.length}`
    this.workspaces.push({ id, name: null, path, branch, archived: false })
    return { path, conductorWs: id }
  }
  /** cwd → session writes, inspectable by tests; fills the fake row's hole too. */
  activeSessions: Record<string, string> = {}
  async setActiveSession(cwd: string, sessionId: string): Promise<void> {
    this.activeSessions[cwd] = sessionId
    const ws = this.workspaces.find((w) => w.path === cwd)
    if (ws && !ws.sessionId) ws.sessionId = sessionId
  }
  /** cwd → name writes, inspectable by tests; fills the fake row's hole too. */
  renamed: Record<string, string> = {}
  async renameWorkspace(cwd: string, name: string): Promise<void> {
    this.renamed[cwd] = name
    const ws = this.workspaces.find((w) => w.path === cwd)
    if (ws && !ws.name) ws.name = name
  }
  async removeWorktree(cwd: string, spec: ProjectSpec, archive?: boolean): Promise<void> {
    await this.pruneWorktree(cwd, spec)
    await this.setWorkspaceState(cwd, archive)
  }
  async pruneWorktree(cwd: string, _spec: ProjectSpec): Promise<void> {
    rmSync(cwd, { recursive: true, force: true })
  }
  async setWorkspaceState(cwd: string, archive?: boolean): Promise<void> {
    // faithful to the real manager: archive flips the registry row, close drops it
    const ws = this.workspaces.find((w) => w.path === cwd)
    if (ws && archive) ws.archived = true
    else if (ws) this.workspaces = this.workspaces.filter((w) => w !== ws)
  }
  async reviveWorktree(cwd: string, _branch: string | undefined, _spec: ProjectSpec): Promise<void> {
    mkdirSync(cwd, { recursive: true }) // the fake archive rm'd it — bring the dir back
    const ws = this.workspaces.find((w) => w.path === cwd)
    if (ws) ws.archived = false
  }
}
