// Claude plan usage, the way claude.ai's dashboard shows it: one meter per
// rolling window (the 5-hour window, the 7-day window, per-model buckets when
// the plan has them). Claude Code keeps its OAuth token in the macOS Keychain
// ("Claude Code-credentials"); we read it with `security` and call the same
// endpoint the CLI's /usage screen uses. Read-only, cached briefly, and every
// failure degrades to an honest error string instead of stale bars.

import { execFile } from 'node:child_process'
import { promisify } from 'node:util'

const execP = promisify(execFile)

const USAGE_URL = 'https://api.anthropic.com/api/oauth/usage'
const KEYCHAIN_SERVICE = 'Claude Code-credentials'
const CACHE_MS = 60_000

export interface UsageWindow {
  key: string
  label: string
  pct: number
  resetsAt?: number
}

export interface UsageReport {
  windows: UsageWindow[]
  error?: string
}

/** The subset of the endpoint's shape we render. Buckets we don't know stay
 *  untouched — only non-null utilization windows become meters. */
interface RawWindow {
  utilization?: number | null
  resets_at?: string | null
}

// (key, label) for the buckets worth naming; anything else non-null shows
// under its raw key so a new bucket is visible rather than silently dropped.
const KNOWN: Record<string, string> = {
  five_hour: 'Session',
  seven_day: 'Week (all models)',
  seven_day_opus: 'Week (Opus)',
  seven_day_sonnet: 'Week (Sonnet)',
}
// Plumbing/meta keys that are not usage windows at all.
const SKIP = new Set(['extra_usage', 'seven_day_oauth_apps'])

/** One entry of the endpoint's modern `limits` array — the shape the claude.ai
 *  dashboard actually renders (the flat buckets are legacy and sit null while
 *  a scoped limit like the weekly Fable meter lives ONLY here). */
interface RawLimit {
  kind?: string
  percent?: number | null
  resets_at?: string | null
  scope?: { model?: { display_name?: string | null } | null; surface?: { display_name?: string | null } | null } | null
}

export function parseUsage(json: Record<string, unknown>): UsageWindow[] {
  const limits = json['limits']
  if (Array.isArray(limits) && limits.length) return parseLimits(limits as RawLimit[])
  return parseLegacyBuckets(json)
}

/** The modern shape: session / weekly_all / weekly_scoped(model or surface).
 *  Array order IS the dashboard's order — keep it. */
function parseLimits(limits: RawLimit[]): UsageWindow[] {
  const out: UsageWindow[] = []
  for (const l of limits) {
    if (typeof l?.percent !== 'number' || !Number.isFinite(l.percent)) continue
    const scopeName = l.scope?.model?.display_name || l.scope?.surface?.display_name || ''
    const kind = String(l.kind ?? '')
    const key = (scopeName ? `week_${scopeName.toLowerCase().replace(/[^a-z0-9]+/g, '_')}` : kind).slice(0, 24)
    const label = kind === 'session' ? 'Session' : kind === 'weekly_all' ? 'Week (all models)' : scopeName ? `Week (${scopeName})` : kind.replace(/_/g, ' ')
    const resetsAt = l.resets_at ? Date.parse(l.resets_at) : NaN
    out.push({
      key,
      label: label.slice(0, 40),
      pct: Math.max(0, Math.min(100, l.percent)),
      ...(Number.isFinite(resetsAt) ? { resetsAt } : {}),
    })
  }
  return out.slice(0, 12)
}

/** The legacy flat buckets — accounts whose endpoint predates `limits`. */
function parseLegacyBuckets(json: Record<string, unknown>): UsageWindow[] {
  const out: UsageWindow[] = []
  for (const [key, value] of Object.entries(json)) {
    if (SKIP.has(key) || !value || typeof value !== 'object') continue
    const w = value as RawWindow
    if (typeof w.utilization !== 'number' || !Number.isFinite(w.utilization)) continue
    const resetsAt = w.resets_at ? Date.parse(w.resets_at) : NaN
    // a bucket with no reset clock and 0% is plan noise, not a meter
    if (!Number.isFinite(resetsAt) && w.utilization === 0) continue
    out.push({
      key: key.slice(0, 24),
      label: (KNOWN[key] ?? key.replace(/_/g, ' ')).slice(0, 40),
      pct: Math.max(0, Math.min(100, w.utilization)),
      ...(Number.isFinite(resetsAt) ? { resetsAt } : {}),
    })
  }
  // dashboard order: the 5h session meter first, then the weekly ones
  const rank = (k: string) => (k === 'five_hour' ? 0 : k === 'seven_day' ? 1 : 2)
  out.sort((a, b) => rank(a.key) - rank(b.key) || a.key.localeCompare(b.key))
  return out.slice(0, 12)
}

async function keychainToken(): Promise<string> {
  const { stdout } = await execP('security', ['find-generic-password', '-s', KEYCHAIN_SERVICE, '-w'], { timeout: 8_000 })
  const creds = JSON.parse(stdout.trim()) as { claudeAiOauth?: { accessToken?: string } }
  const token = creds.claudeAiOauth?.accessToken
  if (!token) throw new Error('no Claude Code login found')
  return token
}

export class UsageSource {
  private cached: UsageReport | null = null
  private cachedAt = 0

  async fetch(): Promise<UsageReport> {
    if (this.cached && Date.now() - this.cachedAt < CACHE_MS) return this.cached
    let report: UsageReport
    try {
      const token = await keychainToken()
      const res = await fetch(USAGE_URL, {
        headers: { Authorization: `Bearer ${token}`, 'anthropic-beta': 'oauth-2025-04-20' },
        signal: AbortSignal.timeout(10_000),
      })
      if (!res.ok) throw new Error(res.status === 401 ? 'Claude login expired — open claude on the Mac once' : `usage endpoint said ${res.status}`)
      const json = (await res.json()) as Record<string, unknown>
      report = { windows: parseUsage(json) }
    } catch (e) {
      report = { windows: [], error: (e as Error).message.slice(0, 200) }
    }
    this.cached = report
    this.cachedAt = Date.now()
    return report
  }
}

/** Deterministic source for tests. */
export class FakeUsageSource extends UsageSource {
  override async fetch(): Promise<UsageReport> {
    return {
      windows: [
        { key: 'five_hour', label: 'Session', pct: 9, resetsAt: 1787085599000 },
        { key: 'seven_day', label: 'Week (all models)', pct: 15, resetsAt: 1787518799000 },
      ],
    }
  }
}
