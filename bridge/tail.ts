// Live desktop→phone transcript tail: watch an agent's Claude Code session
// file (~/.claude/projects/<munged cwd>/<sid>.jsonl) and forward turns that
// appear there — i.e. work done ON THE MAC (Conductor, a terminal) — to the
// phone as a-hist entries, so the mirrored chat stays the same conversation
// wherever it was typed. The engine's own runs write the same file, so the
// tail SUSPENDS while a task runs and re-anchors to end-of-file afterwards
// (with a grace delay: the CLI flushes its last rows just after the result).
//
// Parsing is pure and exported for tests; the watcher is a cheap stat poll
// with fs.watch layered on top for snappiness (watch alone misses files that
// don't exist yet and is unreliable across editors/atomic writes).

import { existsSync, statSync, watch, type FSWatcher } from 'node:fs'
import { open } from 'node:fs/promises'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { MAX_HIST_TEXT } from '../src/protocol'
import { histText } from './sessions'

const POLL_MS = 2500
const JUMP_GRACE_MS = 1500
// How far back to read the existing transcript to learn the model of an ALREADY
// running/idle desktop session on adopt/retarget (growth alone would leave it at
// the config default until the desktop next writes). A few assistant turns fit.
const MODEL_PRIME_BYTES = 64 * 1024

export interface TailRow {
  role: 'user' | 'assistant'
  text: string
  ts: number
}

/** The transcript path for a cwd+session. Claude munges the cwd into one path
 *  segment; '/' certainly becomes '-', and some versions fold '.' too — try
 *  both and keep whichever project dir exists. */
export function transcriptPathFor(cwd: string, sid: string, base = join(homedir(), '.claude', 'projects')): string {
  const plain = join(base, cwd.replace(/\//g, '-'), `${sid}.jsonl`)
  if (existsSync(plain)) return plain
  const folded = join(base, cwd.replace(/[/.]/g, '-'), `${sid}.jsonl`)
  return existsSync(folded) ? folded : plain
}

/** Pure: a chunk of complete JSONL lines → the turns worth forwarding. Skips
 *  sidechains (subagents), tool results, command/system wrappers, empties. */
export function parseTranscript(chunk: string): TailRow[] {
  const out: TailRow[] = []
  for (const line of chunk.split('\n')) {
    const s = line.trim()
    if (!s) continue
    let row: Record<string, unknown>
    try {
      row = JSON.parse(s) as Record<string, unknown>
    } catch {
      continue // torn line (shouldn't happen — caller feeds complete lines)
    }
    const type = row['type']
    if (type !== 'user' && type !== 'assistant') continue
    if (row['isSidechain'] === true) continue
    const message = row['message'] as { content?: unknown } | undefined
    const content = message?.content
    // a user row with array content is tool_result plumbing, not typing
    if (type === 'user' && typeof content !== 'string') continue
    const text = histText(message)
    if (!text) continue
    const ts = typeof row['timestamp'] === 'string' ? Date.parse(row['timestamp']) : NaN
    out.push({ role: type, text: text.slice(0, MAX_HIST_TEXT), ts: Number.isFinite(ts) ? ts : Date.now() })
  }
  return out
}

/** Pure: the model id of the LAST assistant turn in a chunk of transcript, or
 *  null if none. Claude stamps every assistant line with `message.model`, which
 *  is the only way to learn what model a desktop-driven (Conductor/terminal)
 *  session is actually running under. Skips sidechains (subagents) and the
 *  synthetic placeholder the CLI writes for injected system turns. */
export function modelFromTranscript(chunk: string): string | null {
  let found: string | null = null
  for (const line of chunk.split('\n')) {
    const s = line.trim()
    if (!s) continue
    let row: Record<string, unknown>
    try {
      row = JSON.parse(s) as Record<string, unknown>
    } catch {
      continue
    }
    if (row['type'] !== 'assistant' || row['isSidechain'] === true) continue
    const model = (row['message'] as { model?: unknown } | undefined)?.model
    if (typeof model === 'string' && model && model !== '<synthetic>') found = model
  }
  return found
}

export interface TailOpts {
  cwd: string
  /** the CURRENT session id (re-read on every tick; changing it retargets) */
  sid(): string | undefined
  /** forward turns to the phone (the caller owns offsets/persistence) */
  send(rows: TailRow[]): void
  /** the transcript GREW outside our own runs — the desktop is working. Fires
   *  on raw byte growth, so tool-heavy work with no text turns still counts. */
  onActivity?(): void
  /** the model a desktop turn ran under, from `message.model`. Fires on adopt
   *  (priming the existing file) and on each desktop-driven assistant turn, so
   *  the phone header shows the REAL model, not the bridge's config default. */
  onModel?(model: string): void
  /** override for tests */
  projectsDir?: string
}

export class SessionTail {
  private timer: ReturnType<typeof setInterval> | null = null
  private graceTimer: ReturnType<typeof setTimeout> | null = null
  private watcher: FSWatcher | null = null
  private path: string | null = null
  private cursor = 0
  private remainder = ''
  private suspended = false
  private scanning = false

  constructor(private opts: TailOpts) {}

  start(): void {
    if (this.timer) return
    this.retarget()
    this.timer = setInterval(() => void this.scan(), POLL_MS)
  }

  stop(): void {
    if (this.timer) clearInterval(this.timer)
    if (this.graceTimer) clearTimeout(this.graceTimer)
    this.timer = null
    this.watcher?.close()
    this.watcher = null
  }

  /** A task started on THIS bridge — its turns already reach the chat live. */
  suspend(): void {
    this.suspended = true
    if (this.graceTimer) {
      clearTimeout(this.graceTimer)
      this.graceTimer = null
    }
  }

  /** The task ended: wait out the CLI's trailing writes, then re-anchor to the
   *  end of the file and resume watching for desktop activity. */
  resumeAtEnd(): void {
    if (this.graceTimer) clearTimeout(this.graceTimer)
    this.graceTimer = setTimeout(() => {
      this.graceTimer = null
      this.anchorEnd()
      this.suspended = false
    }, JUMP_GRACE_MS)
  }

  /** The session id changed (fresh run, desktop switch): follow the new file
   *  from its current end. */
  retarget(): void {
    this.watcher?.close()
    this.watcher = null
    this.path = null
    this.remainder = ''
    this.cursor = 0
    const sid = this.opts.sid()
    if (!sid) return
    this.path = transcriptPathFor(this.opts.cwd, sid, this.opts.projectsDir)
    this.anchorEnd()
    this.armWatch()
    void this.primeModel() // learn the model of an already-running desktop session
  }

  /** Read the tail end of the existing transcript once (not its growth) to learn
   *  the model a desktop session is already running under — otherwise an idle
   *  Mac-started session shows the config default until it next writes a turn. */
  private async primeModel(): Promise<void> {
    if (!this.path || !this.opts.onModel) return
    try {
      const size = statSync(this.path).size
      if (size === 0) return
      const start = Math.max(0, size - MODEL_PRIME_BYTES)
      const fh = await open(this.path, 'r')
      let text: string
      try {
        const buf = Buffer.alloc(size - start)
        await fh.read(buf, 0, buf.length, start)
        text = buf.toString('utf8')
      } finally {
        await fh.close()
      }
      // A backward read can start mid-line; drop that leading partial.
      const nl = text.indexOf('\n')
      const chunk = start > 0 && nl >= 0 ? text.slice(nl + 1) : text
      const model = modelFromTranscript(chunk)
      if (model) this.opts.onModel(model)
    } catch {
      /* no transcript yet — the live tail will learn the model on first growth */
    }
  }

  private anchorEnd(): void {
    this.remainder = ''
    try {
      this.cursor = this.path ? statSync(this.path).size : 0
    } catch {
      this.cursor = 0 // file not written yet — start from its beginning
    }
  }

  private armWatch(): void {
    if (!this.path || this.watcher) return
    try {
      this.watcher = watch(this.path, () => void this.scan())
    } catch {
      /* not there yet — the poll keeps trying and re-arms below */
    }
  }

  private async scan(): Promise<void> {
    if (this.scanning) return
    this.scanning = true
    try {
      const sid = this.opts.sid()
      if (!sid) return
      const want = transcriptPathFor(this.opts.cwd, sid, this.opts.projectsDir)
      if (want !== this.path) {
        // session changed under us (mirror drift) — follow the new file
        this.watcher?.close()
        this.watcher = null
        this.path = want
        this.anchorEnd()
      }
      this.armWatch()
      if (!this.path) return
      let size = 0
      try {
        size = statSync(this.path).size
      } catch {
        return // nothing yet
      }
      if (size < this.cursor) this.anchorEnd() // truncated/rotated — re-anchor
      if (size === this.cursor) return
      const fh = await open(this.path, 'r')
      let text: string
      try {
        const buf = Buffer.alloc(size - this.cursor)
        await fh.read(buf, 0, buf.length, this.cursor)
        text = buf.toString('utf8')
      } finally {
        await fh.close()
      }
      this.cursor = size
      const whole = this.remainder + text
      const lastNl = whole.lastIndexOf('\n')
      const complete = lastNl >= 0 ? whole.slice(0, lastNl + 1) : ''
      this.remainder = lastNl >= 0 ? whole.slice(lastNl + 1) : whole
      if (this.suspended) return // consume silently while our own run writes
      this.opts.onActivity?.() // growth alone means the desktop is at work
      if (!complete) return
      const model = modelFromTranscript(complete)
      if (model) this.opts.onModel?.(model) // the desktop turn names its model
      const rows = parseTranscript(complete)
      if (rows.length) this.opts.send(rows)
    } finally {
      this.scanning = false
    }
  }
}
