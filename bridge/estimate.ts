// The honest little estimator behind "~4m left": per-agent history of past
// task durations + the running task's todo rate. No fabricated countdowns —
// when there is nothing credible to say, it says nothing (null). Pure and
// unit-tested; formatting lives here too so the bubble and tests agree.

const MIN_REMAINING_MS = 30_000
const MAX_REMAINING_MS = 4 * 3600_000

export function median(xs: number[]): number | null {
  if (!xs.length) return null
  const s = [...xs].sort((a, b) => a - b)
  const mid = Math.floor(s.length / 2)
  return s.length % 2 ? s[mid]! : (s[mid - 1]! + s[mid]!) / 2
}

/** Remaining time for the RUNNING task, or null when nothing credible:
 *  - todos moving → rate-based (elapsed per done step × steps left)
 *  - else, history → typical minus elapsed
 *  - a task already far past typical with no todo signal → null (we don't know)
 *  Clamped to [30s, 4h] so it never reads as a stopwatch promise. */
export function estimateRemaining(history: number[], elapsedMs: number, todosDone = 0, todosTotal = 0): number | null {
  if (todosTotal >= 2 && todosDone >= 1 && todosDone < todosTotal) {
    const rate = elapsedMs / todosDone
    return clamp(rate * (todosTotal - todosDone))
  }
  if (todosTotal >= 2 && todosDone >= todosTotal) return MIN_REMAINING_MS // wrapping up
  const typical = median(history)
  if (typical === null) return null
  if (elapsedMs > typical * 2) return null // clearly not a typical task — say nothing
  return clamp(typical - elapsedMs)
}

/** The queue's worth of waiting, from history alone (null without history). */
export function estimateQueue(history: number[], queued: number): number | null {
  if (queued <= 0) return null
  const typical = median(history)
  return typical === null ? null : clamp(typical * queued)
}

function clamp(ms: number): number {
  return Math.max(MIN_REMAINING_MS, Math.min(MAX_REMAINING_MS, ms))
}

/** "45s" · "3m" · "1h 20m" — coarse on purpose; estimates aren't stopwatches. */
export function fmtDur(ms: number): string {
  const s = Math.max(0, Math.round(ms / 1000))
  if (s < 60) return `${s}s`
  const m = Math.round(s / 60)
  if (m < 60) return `${m}m`
  const h = Math.floor(m / 60)
  const rem = m % 60
  return rem ? `${h}h ${rem}m` : `${h}h`
}
