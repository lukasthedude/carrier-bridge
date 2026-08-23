// Claude account profiles: which subscription this Mac's Claude Code runs on,
// switchable from the phone. Claude Code holds ONE login — the macOS Keychain
// item "Claude Code-credentials" plus the oauthAccount block in ~/.claude.json.
// Every other account lives as a snapshot inside OUR OWN Keychain item, and a
// switch swaps the live one — the terminal's `claude auth logout` + `login`
// dance without losing either session. Sign-in is never re-implemented: adding
// an account drives the real `claude auth login` headlessly (non-TTY it prints
// the OAuth URL and reads the pasted code on stdin), so the CLI keeps doing its
// own bookkeeping. Secrets stay in the Keychain; the wire only ever sees emails.
//
// Poison guard: a Claude process that outlives a switch can refresh-rewrite the
// live item with the OLD account's rotated tokens. Snapshots are therefore
// filed under the account a token PROVABLY belongs to (the oauth profile
// endpoint), never under "whoever we think is active" — a clobbered live item
// can overwrite its own slot, but never another account's saved login.

import { spawn as nodeSpawn, execFile } from 'node:child_process'
import { readFileSync, renameSync, statSync, writeFileSync } from 'node:fs'
import { homedir, userInfo } from 'node:os'
import { join } from 'node:path'
import { promisify } from 'node:util'
import { MAX_AUTH_PROFILES } from '../src/protocol'

const LIVE_SERVICE = 'Claude Code-credentials' // Claude Code's own item — the login in use
const STORE_SERVICE = 'Carrier-CC-profiles' // ours — every saved account's snapshot
const PROFILE_URL = 'https://api.anthropic.com/api/oauth/profile'
const OAUTH_BETA = 'oauth-2025-04-20'
const URL_WAIT_MS = 25_000 // `claude auth login` prints its URL within a second or two
const ADD_MAX_MS = 10 * 60_000 // the whole phone-side browser dance, generously
const CODE_EXIT_MS = 90_000 // after the code is pasted the CLI finishes fast

export interface AuthProfileRow {
  email: string
  sub?: string
}

/** What rides the a-auth frame (the host adds `busy` itself). */
export interface AuthView {
  profiles: AuthProfileRow[]
  active?: string
  org?: string
  pending?: 'add'
  url?: string
  err?: string
  note?: string
}

export interface AuthCtl {
  op: 'switch' | 'add' | 'code' | 'cancel' | 'remove'
  email?: string
  code?: string
}

export interface AuthApi {
  list(): Promise<AuthView>
  ctl(ctl: AuthCtl): Promise<AuthView>
  /** async flow events (the sign-in child died, timed out) push a fresh view */
  onChange: ((v: AuthView) => void) | null
  /** a different account just became live — the host drops idle warm processes
   *  so the NEXT task boots fresh and reads the new login */
  onSwitched: ((email: string) => void) | null
  dispose(): void
}

/** A spawned `claude auth login`, reduced to what the flow needs. */
export interface LoginChild {
  write(s: string): void
  kill(): void
  onOut(cb: (chunk: string) => void): void
  /** resolves with the exit code once the process closes */
  exited: Promise<number | null>
}

/** Injectable edges — the real ones shell out / hit the network; tests fake them. */
export interface AuthDeps {
  exec(cmd: string, args: string[]): Promise<{ out: string; code: number }>
  spawnLogin(): LoginChild
  /** null = network failure (vs an HTTP status) */
  fetchJson(url: string, headers: Record<string, string>): Promise<{ status: number; json: unknown } | null>
  readText(path: string): string | null
  writeText(path: string, text: string): void
  home: string
  username: string
}

interface StoredProfile {
  /** the live keychain item's exact bytes at snapshot time */
  creds: string
  sub?: string
  org?: string
  /** ~/.claude.json's oauthAccount block at snapshot time (restored on switch) */
  oauthAccount?: unknown
  savedAt: number
}

interface ProfileStore {
  v: 1
  active: string | null
  profiles: Record<string, StoredProfile>
}

interface StatusJson {
  loggedIn?: boolean
  email?: string
  orgName?: string
  subscriptionType?: string
}

const realDeps = (): AuthDeps => {
  const execP = promisify(execFile)
  return {
    async exec(cmd, args) {
      try {
        const { stdout, stderr } = await execP(cmd, args, { timeout: 20_000, maxBuffer: 4 * 1024 * 1024 })
        return { out: `${stdout}${stderr}`, code: 0 }
      } catch (e) {
        const err = e as { stdout?: string; stderr?: string; code?: number }
        return { out: `${err.stdout ?? ''}${err.stderr ?? ''}`, code: typeof err.code === 'number' ? err.code : 1 }
      }
    },
    spawnLogin() {
      // BROWSER=true keeps the Mac's browser closed if the CLI honors $BROWSER —
      // the sign-in happens on the PHONE. TERM=dumb keeps the output plain.
      const child = nodeSpawn('claude', ['auth', 'login'], {
        env: { ...process.env, BROWSER: '/usr/bin/true', TERM: 'dumb' },
        stdio: ['pipe', 'pipe', 'pipe'],
      })
      const outs: ((chunk: string) => void)[] = []
      const emit = (b: Buffer) => {
        const s = b.toString('utf8')
        for (const cb of outs) cb(s)
      }
      child.stdout.on('data', emit)
      child.stderr.on('data', emit)
      const exited = new Promise<number | null>((resolve) => {
        child.on('close', (code) => resolve(code))
        child.on('error', () => resolve(null)) // spawn failed (claude not on PATH)
      })
      return {
        write: (s) => { try { child.stdin.write(s) } catch { /* already gone */ } },
        kill: () => { try { child.kill() } catch { /* already gone */ } },
        onOut: (cb) => outs.push(cb),
        exited,
      }
    },
    async fetchJson(url, headers) {
      try {
        const res = await fetch(url, { headers, signal: AbortSignal.timeout(10_000) })
        const json = (await res.json().catch(() => null)) as unknown
        return { status: res.status, json }
      } catch {
        return null
      }
    },
    readText(path) {
      try {
        return readFileSync(path, 'utf8')
      } catch {
        return null
      }
    },
    writeText(path, text) {
      // atomic (tmp + rename), keeping the file's mode — ~/.claude.json is
      // live-written by every claude process; a torn write must be impossible
      let mode = 0o600
      try { mode = statSync(path).mode & 0o777 } catch { /* new file */ }
      const tmp = `${path}.carrier-tmp`
      writeFileSync(tmp, text, { mode })
      renameSync(tmp, path)
    },
    home: homedir(),
    username: userInfo().username,
  }
}

/** Strip ANSI, take the last non-empty line — the honest one-liner of a failure. */
const lastLine = (buf: string): string => {
  const clean = buf.replace(/\x1b\[[0-9;?]*[a-zA-Z]/g, '')
  const lines = clean.split('\n').map((l) => l.trim()).filter(Boolean)
  return (lines[lines.length - 1] ?? '').slice(0, 160)
}

export class AuthManager implements AuthApi {
  onChange: ((v: AuthView) => void) | null = null
  onSwitched: ((email: string) => void) | null = null
  private deps: AuthDeps
  private chain: Promise<unknown> = Promise.resolve()
  private pending: { child: LoginChild; url: string | null; buf: string; killTimer: ReturnType<typeof setTimeout>; codeSent: boolean } | null = null

  constructor(deps?: AuthDeps) {
    this.deps = deps ?? realDeps()
  }

  list(): Promise<AuthView> {
    return this.serialize(() => this.doList())
  }

  ctl(ctl: AuthCtl): Promise<AuthView> {
    return this.serialize(async () => {
      switch (ctl.op) {
        case 'switch':
          return ctl.email ? this.doSwitch(ctl.email) : this.doList()
        case 'add':
          return this.doStartAdd()
        case 'code':
          return ctl.code ? this.doSubmitCode(ctl.code) : this.doList()
        case 'cancel':
          return this.doCancelAdd()
        case 'remove':
          return ctl.email ? this.doRemove(ctl.email) : this.doList()
      }
    })
  }

  dispose(): void {
    if (this.pending) {
      clearTimeout(this.pending.killTimer)
      this.pending.codeSent = true // silence the exit pusher
      this.pending.child.kill()
      this.pending = null
    }
  }

  /** Every op runs alone — two keychain dances interleaved would be chaos. */
  private serialize<T>(fn: () => Promise<T>): Promise<T> {
    const next = this.chain.then(fn, fn)
    this.chain = next.catch(() => {})
    return next
  }

  // ---- keychain + store ----

  private async readItem(service: string): Promise<string | null> {
    const r = await this.deps.exec('security', ['find-generic-password', '-s', service, '-a', this.deps.username, '-w'])
    return r.code === 0 ? r.out.trim() : null
  }

  private async writeItem(service: string, data: string): Promise<boolean> {
    const r = await this.deps.exec('security', ['add-generic-password', '-U', '-s', service, '-a', this.deps.username, '-w', data])
    return r.code === 0
  }

  private async loadStore(): Promise<ProfileStore> {
    const raw = await this.readItem(STORE_SERVICE)
    if (raw) {
      try {
        const s = JSON.parse(raw) as ProfileStore
        if (s && typeof s === 'object' && s.profiles && typeof s.profiles === 'object') return { v: 1, active: typeof s.active === 'string' ? s.active : null, profiles: s.profiles }
      } catch {
        /* unreadable → start fresh; saved logins re-adopt as they're used */
      }
    }
    return { v: 1, active: null, profiles: {} }
  }

  private async saveStore(store: ProfileStore): Promise<void> {
    // cap: drop the oldest snapshots past the wire's profile limit (never the active one)
    const emails = Object.keys(store.profiles)
    if (emails.length > MAX_AUTH_PROFILES) {
      const byAge = emails.filter((e) => e !== store.active).sort((a, b) => (store.profiles[a]?.savedAt ?? 0) - (store.profiles[b]?.savedAt ?? 0))
      for (const e of byAge.slice(0, emails.length - MAX_AUTH_PROFILES)) delete store.profiles[e]
    }
    await this.writeItem(STORE_SERVICE, JSON.stringify(store))
  }

  private async status(): Promise<StatusJson | null> {
    const r = await this.deps.exec('claude', ['auth', 'status', '--json'])
    if (r.code !== 0) return null
    try {
      const start = r.out.indexOf('{')
      return start >= 0 ? (JSON.parse(r.out.slice(start)) as StatusJson) : null
    } catch {
      return null
    }
  }

  /** Whose token is this, really? 'net' = couldn't reach the endpoint. */
  private async verifyToken(creds: string): Promise<{ ok: 'ok'; email: string; org?: string } | { ok: 'auth' } | { ok: 'net' }> {
    let token: string | undefined
    try {
      token = (JSON.parse(creds) as { claudeAiOauth?: { accessToken?: string } }).claudeAiOauth?.accessToken
    } catch {
      /* not credential JSON */
    }
    if (!token) return { ok: 'auth' }
    const res = await this.deps.fetchJson(PROFILE_URL, { Authorization: `Bearer ${token}`, 'anthropic-beta': OAUTH_BETA })
    if (!res) return { ok: 'net' }
    if (res.status !== 200) return { ok: 'auth' }
    const j = res.json as { account?: { email?: string }; organization?: { name?: string } } | null
    const email = j?.account?.email
    if (!email) return { ok: 'auth' }
    const org = j?.organization?.name
    return { ok: 'ok', email: email.toLowerCase(), ...(org ? { org } : {}) }
  }

  private credsSub(creds: string): string | undefined {
    try {
      return (JSON.parse(creds) as { claudeAiOauth?: { subscriptionType?: string } }).claudeAiOauth?.subscriptionType
    } catch {
      return undefined
    }
  }

  /** File the LIVE login under the account its token verifiably belongs to.
   *  Never guesses: no verification, no overwrite (a stale slot beats a
   *  poisoned one). Mutates `store` (active + slot); caller saves. */
  private async snapshotLive(store: ProfileStore): Promise<{ email?: string; note?: string }> {
    const creds = await this.readItem(LIVE_SERVICE)
    if (!creds) return { note: 'No Claude Code sign-in on the Mac yet.' }
    const v = await this.verifyToken(creds)
    if (v.ok === 'net') return { note: "Couldn't back up the current sign-in (the Mac can't reach Anthropic right now)." }
    if (v.ok === 'auth') return { note: "The current sign-in has expired — run a task once on the Mac, or add the account again." }
    const oauthAccount = this.readOauthAccount()
    store.profiles[v.email] = {
      creds,
      savedAt: Date.now(),
      ...(this.credsSub(creds) ? { sub: this.credsSub(creds) } : {}),
      ...(v.org ? { org: v.org } : {}),
      ...(oauthAccount !== undefined ? { oauthAccount } : {}),
    }
    store.active = v.email
    return { email: v.email }
  }

  // ---- ~/.claude.json (display state the CLI reads its "signed in as" from) ----

  private claudeJsonPath(): string {
    return join(this.deps.home, '.claude.json')
  }

  private readOauthAccount(): unknown {
    const txt = this.deps.readText(this.claudeJsonPath())
    if (!txt) return undefined
    try {
      return (JSON.parse(txt) as Record<string, unknown>)['oauthAccount']
    } catch {
      return undefined
    }
  }

  private patchOauthAccount(oauthAccount: unknown): void {
    if (oauthAccount === undefined) return
    const path = this.claudeJsonPath()
    const txt = this.deps.readText(path)
    if (!txt) return
    try {
      const obj = JSON.parse(txt) as Record<string, unknown>
      if (!obj || typeof obj !== 'object') return
      obj['oauthAccount'] = oauthAccount
      this.deps.writeText(path, JSON.stringify(obj))
    } catch {
      /* never rewrite a file we couldn't parse */
    }
  }

  // ---- views ----

  private buildView(store: ProfileStore, extra: Partial<AuthView> = {}, syntheticSub?: string): AuthView {
    const profiles: AuthProfileRow[] = Object.entries(store.profiles).map(([email, p]) => ({ email, ...(p.sub ? { sub: p.sub } : {}) }))
    // the live login always shows, even before it could be verified into a slot
    if (store.active && !store.profiles[store.active]) profiles.push({ email: store.active, ...(syntheticSub ? { sub: syntheticSub } : {}) })
    profiles.sort((a, b) => (a.email === store.active ? -1 : b.email === store.active ? 1 : a.email.localeCompare(b.email)))
    const org = store.active ? store.profiles[store.active]?.org : undefined
    return {
      profiles: profiles.slice(0, MAX_AUTH_PROFILES),
      ...(store.active ? { active: store.active } : {}),
      ...(org ? { org } : {}),
      ...(this.pending ? { pending: 'add' as const, ...(this.pending.url ? { url: this.pending.url } : {}) } : {}),
      ...extra,
    }
  }

  // ---- ops (all under serialize()) ----

  private async doList(): Promise<AuthView> {
    const store = await this.loadStore()
    const st = await this.status()
    let note: string | undefined
    let syntheticSub: string | undefined
    if (st === null) {
      note = "Couldn't read the Mac's Claude Code sign-in (is the claude CLI installed?)"
    } else if (!st.loggedIn || !st.email) {
      store.active = null
      note = 'The Mac is signed out of Claude Code.'
    } else {
      const em = st.email.toLowerCase()
      // signed in out-of-band (the terminal) or first sight → adopt the live login
      if (em !== store.active || !store.profiles[em]) {
        const snap = await this.snapshotLive(store)
        if (snap.email) await this.saveStore(store)
        else {
          store.active = em // show the truth even when it couldn't be backed up
          if (snap.note) note = snap.note
          syntheticSub = st.subscriptionType
        }
      }
    }
    return this.buildView(store, note ? { note } : {}, syntheticSub)
  }

  private async doSwitch(email: string): Promise<AuthView> {
    const em = email.toLowerCase().trim()
    if (this.pending) return this.buildView(await this.loadStore(), { err: 'Finish or cancel the sign-in first.' })
    const store = await this.loadStore()
    // No "already active" shortcut: `active` is our belief, not the keychain's
    // truth. A re-switch to the same account is a HEAL — snapshot re-files
    // whatever the live item really holds, then the slot's creds go (back) in.
    const target = store.profiles[em]
    if (!target?.creds) return this.buildView(store, { err: `No saved sign-in for ${em}.` })
    const prevLive = await this.readItem(LIVE_SERVICE)
    // back up the login being switched AWAY from — filed under its true owner,
    // so its freshest (rotated) tokens are what a switch-back gets
    const snap = await this.snapshotLive(store)
    if (!(await this.writeItem(LIVE_SERVICE, target.creds))) {
      await this.saveStore(store)
      return this.buildView(store, { err: "Couldn't write the Keychain — switch aborted." })
    }
    const v = await this.verifyToken(target.creds)
    if (v.ok !== 'ok') {
      // dead saved login (or no network) — put everything back, fail honestly
      if (prevLive) await this.writeItem(LIVE_SERVICE, prevLive)
      await this.saveStore(store)
      return this.buildView(store, {
        err: v.ok === 'net' ? "The Mac can't reach Anthropic right now — try again in a bit." : `The saved sign-in for ${em} has expired. Remove it, then add the account again.`,
      })
    }
    if (v.email !== em) {
      // a mis-filed slot (shouldn't happen — snapshots are verified) — heal it
      store.profiles[v.email] = { ...target, savedAt: Date.now() }
      delete store.profiles[em]
    }
    this.patchOauthAccount(target.oauthAccount)
    store.active = v.email
    const slot = store.profiles[v.email]
    if (slot && v.org) slot.org = v.org
    await this.saveStore(store)
    this.onSwitched?.(v.email)
    const note = snap.note ? `Now using ${v.email}. (${snap.note})` : `Now using ${v.email}.`
    return this.buildView(store, { note })
  }

  private async doStartAdd(): Promise<AuthView> {
    if (this.pending) return this.buildView(await this.loadStore()) // re-tap → same URL
    const store = await this.loadStore()
    await this.snapshotLive(store) // the login about to be replaced must be safe first
    await this.saveStore(store)
    const child = this.deps.spawnLogin()
    const pending = {
      child,
      url: null as string | null,
      buf: '',
      codeSent: false,
      killTimer: setTimeout(() => {
        if (this.pending?.child !== child) return
        this.pending = null
        child.kill()
        void this.loadStore().then((s) => this.onChange?.(this.buildView(s, { note: 'Sign-in timed out.' })))
      }, ADD_MAX_MS),
    }
    this.pending = pending
    child.onOut((chunk) => {
      pending.buf = (pending.buf + chunk).slice(-4000)
      if (!pending.url) {
        const m = pending.buf.match(/https:\/\/\S+/)
        if (m) pending.url = m[0]
      }
    })
    void child.exited.then(() => {
      // died without a code (claude missing, user cancelled server-side, crash)
      if (this.pending?.child !== child || pending.codeSent) return
      clearTimeout(pending.killTimer)
      this.pending = null
      void this.loadStore().then((s) => this.onChange?.(this.buildView(s, { note: `Sign-in ended: ${lastLine(pending.buf) || 'the claude CLI closed'}.` })))
    })
    // the URL prints within a couple of seconds; poll it out
    const deadline = Date.now() + URL_WAIT_MS
    while (!pending.url && this.pending?.child === child && Date.now() < deadline) await new Promise((r) => setTimeout(r, 150))
    if (this.pending?.child !== child) return this.buildView(await this.loadStore(), { err: 'Sign-in ended before it produced a link.' })
    if (!pending.url) {
      clearTimeout(pending.killTimer)
      this.pending = null
      pending.codeSent = true // silence the exit pusher
      child.kill()
      return this.buildView(await this.loadStore(), { err: `Couldn't start sign-in: ${lastLine(pending.buf) || 'no link from the claude CLI'}.` })
    }
    return this.buildView(store)
  }

  private async doSubmitCode(code: string): Promise<AuthView> {
    const p = this.pending
    if (!p) return this.buildView(await this.loadStore(), { err: 'No sign-in in progress — start again.' })
    p.codeSent = true
    clearTimeout(p.killTimer)
    p.child.write(`${code.trim()}\n`)
    const exit = await Promise.race([p.child.exited, new Promise<'timeout'>((r) => setTimeout(() => r('timeout'), CODE_EXIT_MS))])
    this.pending = null
    if (exit === 'timeout') {
      p.child.kill()
      return this.buildView(await this.loadStore(), { err: "Sign-in didn't finish — start again." })
    }
    if (exit !== 0) return this.buildView(await this.loadStore(), { err: `Sign-in failed: ${lastLine(p.buf) || 'the code was not accepted'}.` })
    const store = await this.loadStore()
    const snap = await this.snapshotLive(store)
    if (!snap.email) return this.buildView(store, { err: "Signed in, but couldn't read the new login back." })
    await this.saveStore(store)
    this.onSwitched?.(snap.email)
    return this.buildView(store, { note: `Added ${snap.email} — it's now in use.` })
  }

  private async doCancelAdd(): Promise<AuthView> {
    const p = this.pending
    if (p) {
      clearTimeout(p.killTimer)
      p.codeSent = true // silence the exit pusher
      this.pending = null
      p.child.kill()
    }
    return this.buildView(await this.loadStore(), p ? { note: 'Sign-in cancelled.' } : {})
  }

  private async doRemove(email: string): Promise<AuthView> {
    const em = email.toLowerCase().trim()
    const store = await this.loadStore()
    if (em === store.active) return this.buildView(store, { err: "That's the account in use — switch to another first." })
    if (!store.profiles[em]) return this.buildView(store, { err: `No saved sign-in for ${em}.` })
    delete store.profiles[em]
    await this.saveStore(store)
    return this.buildView(store, { note: `Removed ${em} from this Mac.` })
  }
}

/** Deterministic AuthApi for the fake runner (dev/e2e boxes without a real login). */
export class FakeAuthManager implements AuthApi {
  onChange: ((v: AuthView) => void) | null = null
  onSwitched: ((email: string) => void) | null = null
  private active = 'work@example.com'
  private profiles: AuthProfileRow[] = [
    { email: 'work@example.com', sub: 'max' },
    { email: 'client@example.com', sub: 'pro' },
  ]
  private pending: string | null = null

  async list(): Promise<AuthView> {
    return this.view()
  }

  async ctl(ctl: AuthCtl): Promise<AuthView> {
    switch (ctl.op) {
      case 'switch': {
        const p = this.profiles.find((x) => x.email === ctl.email)
        if (!p) return this.view({ err: `No saved sign-in for ${ctl.email ?? '?'}.` })
        this.active = p.email
        this.onSwitched?.(p.email)
        return this.view({ note: `Now using ${p.email}.` })
      }
      case 'add':
        this.pending = 'https://claude.com/oauth/authorize?fake=1'
        return this.view()
      case 'code': {
        if (!this.pending) return this.view({ err: 'No sign-in in progress — start again.' })
        this.pending = null
        if (ctl.code === 'fail') return this.view({ err: 'Sign-in failed: Invalid code.' })
        const email = `added@example.com`
        if (!this.profiles.some((p) => p.email === email)) this.profiles.push({ email, sub: 'pro' })
        this.active = email
        this.onSwitched?.(email)
        return this.view({ note: `Added ${email} — it's now in use.` })
      }
      case 'cancel':
        this.pending = null
        return this.view({ note: 'Sign-in cancelled.' })
      case 'remove': {
        if (ctl.email === this.active) return this.view({ err: "That's the account in use — switch to another first." })
        this.profiles = this.profiles.filter((p) => p.email !== ctl.email)
        return this.view({ note: `Removed ${ctl.email ?? '?'} from this Mac.` })
      }
    }
  }

  dispose(): void {}

  private view(extra: Partial<AuthView> = {}): AuthView {
    const profiles = [...this.profiles].sort((a, b) => (a.email === this.active ? -1 : b.email === this.active ? 1 : a.email.localeCompare(b.email)))
    return { profiles, active: this.active, org: 'Example Org', ...(this.pending ? { pending: 'add' as const, url: this.pending } : {}), ...extra }
  }
}
