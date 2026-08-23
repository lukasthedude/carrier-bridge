// Keep Conductor's chat in sync with a phone-driven session.
//
// Conductor renders each session from its own `session_messages` table, which a
// background `claude --session-mirror` process fills from the transcript. That
// mirror reliably STALLS on long externally-driven sessions (observed: it stops
// importing mid-session and never recovers, even across a Conductor relaunch) —
// so prompts sent from the phone stop appearing in Conductor's chat.
//
// The bridge can't fix Conductor's mirror, but Conductor DOES re-read
// `session_messages` from disk on a cold start, and it renders rows the bridge
// inserts (verified on the real app). So we take over the mirror's job for our
// own sessions: read the transcript, and append any turns Conductor is missing
// in exactly its format — user prompts as plain-text `user` rows, assistant
// prose as `assistant` rows carrying the SDK stream-json (with the `usage` +
// `parent_tool_use_id` shape Conductor's renderer needs, or the bubble renders
// malformed). Deduped by prompt text and by SDK message uuid, so it is a no-op
// on a healthy session (the mirror already wrote everything) and only fills the
// gap on a stalled one — the two never fight.
//
// We deliberately sync only the VISIBLE conversation (prompts + assistant
// text), not tool calls/results/system frames: it reads cleanly, and every
// extra frame type is another chance to malform a row Conductor chokes on.

import { existsSync, readFileSync } from 'node:fs'
import { DatabaseSync } from 'node:sqlite'
import { randomUUID } from 'node:crypto'

export interface SyncRow {
  role: 'user' | 'assistant'
  content: string // plain text for user; stream-json for assistant
  createdAt: string // ISO — the transcript line's own timestamp, so order holds
  sdkId: string | null // assistant message uuid (dedup key); null for user
}

export interface ExistingState {
  userContents: Set<string> // prompts Conductor already shows
  sdkIds: Set<string> // assistant uuids Conductor already shows
  lastCreatedAt: string | null // Conductor's newest row — only sync past it
}

/** Extract only the text blocks of an SDK/transcript `message.content`. */
function textOf(content: unknown): string {
  if (typeof content === 'string') return content
  if (Array.isArray(content)) {
    return content
      .map((b) => (b && typeof b === 'object' && (b as { type?: string }).type === 'text' ? String((b as { text?: string }).text ?? '') : ''))
      .join('')
  }
  return ''
}

/** PURE: transcript text + what Conductor already has → the rows to insert,
 *  in transcript order. Mirrors Conductor's own transform closely enough to
 *  render, and skips anything it already imported. */
export function missingRows(transcript: string, existing: ExistingState, sessionId: string): SyncRow[] {
  const seenUser = new Set(existing.userContents)
  const seenSdk = new Set(existing.sdkIds)
  const after = existing.lastCreatedAt
  const rows: SyncRow[] = []
  for (const line of transcript.split('\n')) {
    const s = line.trim()
    if (!s) continue
    let d: Record<string, unknown>
    try {
      d = JSON.parse(s) as Record<string, unknown>
    } catch {
      continue
    }
    const ts = typeof d['timestamp'] === 'string' ? (d['timestamp'] as string) : null
    if (!ts || (after && ts <= after)) continue
    const type = d['type']

    // A real user PROMPT: a `user` line whose content is plain text (not a
    // tool_result carrier), or the queued form the CLI writes when you stack
    // messages while it works.
    if (type === 'user') {
      const msg = (d['message'] ?? {}) as { content?: unknown }
      const isToolResult = Array.isArray(msg.content) && msg.content.some((b) => b && typeof b === 'object' && (b as { type?: string }).type === 'tool_result')
      if (!isToolResult) {
        const txt = textOf(msg.content).trim()
        if (txt && !seenUser.has(txt)) {
          rows.push({ role: 'user', content: txt, createdAt: ts, sdkId: null })
          seenUser.add(txt)
        }
      }
      continue
    }
    if (type === 'queue-operation') {
      const txt = String(d['content'] ?? '').trim()
      if (txt && !seenUser.has(txt)) {
        rows.push({ role: 'user', content: txt, createdAt: ts, sdkId: null })
        seenUser.add(txt)
      }
      continue
    }

    // Assistant TEXT (the visible reply; pure tool_use / thinking-only lines
    // carry no text and are skipped).
    if (type === 'assistant') {
      const uuid = typeof d['uuid'] === 'string' ? (d['uuid'] as string) : null
      const msg = (d['message'] ?? {}) as { content?: unknown; model?: string }
      const txt = textOf(msg.content)
      if (txt.trim() && !(uuid && seenSdk.has(uuid))) {
        const stream = {
          type: 'assistant',
          uuid,
          message: {
            role: 'assistant',
            model: msg.model ?? '',
            content: [{ type: 'text', text: txt }],
            usage: { cache_read_input_tokens: 0, cache_creation_input_tokens: 0, input_tokens: 0, output_tokens: 0, service_tier: 'standard' },
          },
          session_id: sessionId,
          timestamp: ts,
          parent_tool_use_id: null,
        }
        rows.push({ role: 'assistant', content: JSON.stringify(stream), createdAt: ts, sdkId: uuid })
        if (uuid) seenSdk.add(uuid)
      }
      continue
    }
  }
  return rows
}

/** Read + write Conductor's DB for one session. Best-effort throughout: a
 *  locked DB, a missing transcript, a format drift — none of it may ever throw
 *  into the engine, so every path swallows and returns 0. */
export class ConductorSync {
  constructor(private readonly dbPath: string) {}

  /** Append the turns Conductor is missing for `sessionId`; returns how many
   *  rows were written (0 = already in sync, the healthy-mirror case). `meta`
   *  lets a PHONE-BORN session materialize its `sessions` row — Conductor only
   *  creates those for sessions it started itself, and without one the
   *  workspace opens to a broken/empty chat even after a relaunch. */
  sync(sessionId: string, transcriptPath: string, meta?: { workspaceId?: string; model?: string; title?: string }): number {
    if (!existsSync(this.dbPath) || !existsSync(transcriptPath)) return 0
    let db: DatabaseSync | null = null
    try {
      const transcript = readFileSync(transcriptPath, 'utf8')
      db = new DatabaseSync(this.dbPath)
      this.ensureSessionRow(db, sessionId, meta)
      const existing = this.readExisting(db, sessionId)
      const rows = missingRows(transcript, existing, sessionId)
      if (!rows.length) return 0
      // Reuse the session's own turn_id / sender_id so the rows read as native.
      const native = db.prepare("SELECT turn_id, sender_id FROM session_messages WHERE session_id=? AND turn_id IS NOT NULL ORDER BY created_at DESC LIMIT 1").get(sessionId) as { turn_id?: string; sender_id?: string } | undefined
      const turnId = native?.turn_id ?? randomUUID()
      const senderId = native?.sender_id ?? null
      const insert = db.prepare(
        'INSERT INTO session_messages (id, session_id, role, content, created_at, sent_at, turn_id, queue_order, sender_id, sdk_message_id) VALUES (?,?,?,?,?,?,?,?,?,?)',
      )
      let qo = (db.prepare('SELECT max(queue_order) m FROM session_messages WHERE session_id=?').get(sessionId) as { m?: number } | undefined)?.m ?? 0
      db.exec('BEGIN')
      for (const r of rows) {
        if (r.role === 'user') qo += 1
        insert.run(randomUUID(), sessionId, r.role, r.content, r.createdAt, r.createdAt, turnId, r.role === 'user' ? qo : null, r.role === 'user' ? senderId : null, r.sdkId)
      }
      const newest = rows[rows.length - 1]!.createdAt
      db.prepare('UPDATE sessions SET updated_at=?, last_user_message_at=? WHERE id=?').run(newest, newest, sessionId)
      db.exec('COMMIT')
      return rows.length
    } catch {
      try {
        db?.exec('ROLLBACK')
      } catch {
        /* nothing open */
      }
      return 0
    } finally {
      try {
        db?.close()
      } catch {
        /* already closed */
      }
    }
  }

  /** Conductor renders a chat only through its `sessions` row. Native sessions
   *  get one from the app itself; a phone-born session has none, so the
   *  workspace the bridge registered would open to a broken chat even after a
   *  relaunch. Create it once, in Conductor's own shape (id == claude session
   *  id, like every native row); never touch an existing one. */
  private ensureSessionRow(db: DatabaseSync, sessionId: string, meta?: { workspaceId?: string; model?: string; title?: string }): void {
    const has = db.prepare('SELECT 1 FROM sessions WHERE id=?').get(sessionId)
    if (has) return
    const now = new Date().toISOString()
    db.prepare(
      "INSERT INTO sessions (id, claude_session_id, workspace_id, status, model, title, created_at, updated_at) VALUES (?,?,?,'idle',?,?,?,?)",
    ).run(sessionId, sessionId, meta?.workspaceId ?? null, meta?.model ?? null, (meta?.title ?? 'Untitled').slice(0, 120), now, now)
  }

  /** What is sitting in CONDUCTOR's own queue for this session — rows the desktop
   *  has accepted but not sent yet (`sent_at IS NULL`, not cancelled), in the
   *  order it will send them. Read-only on purpose: these belong to the desktop's
   *  queue, and writing here would hand Conductor work the bridge is also about
   *  to run. Surfacing them is what stops the phone claiming "Idle" while the Mac
   *  visibly has a stack waiting. */
  queued(sessionId: string, limit = 20): { text: string; order: number }[] {
    if (!existsSync(this.dbPath)) return []
    try {
      const db = new DatabaseSync(this.dbPath, { readOnly: true })
      try {
        const rows = db
          .prepare(
            "SELECT content, queue_order FROM session_messages WHERE session_id=? AND sent_at IS NULL AND cancelled_at IS NULL AND role='user' ORDER BY queue_order",
          )
          .all(sessionId) as { content?: string; queue_order?: number }[]
        return rows
          .filter((r) => typeof r.content === 'string' && r.content.trim())
          .slice(0, limit)
          .map((r, i) => ({ text: String(r.content).trim(), order: typeof r.queue_order === 'number' ? r.queue_order : i }))
      } finally {
        db.close()
      }
    } catch {
      return [] // a locked or absent DB must never disturb the status beat
    }
  }

  private readExisting(db: DatabaseSync, sessionId: string): ExistingState {
    const users = db.prepare("SELECT content FROM session_messages WHERE session_id=? AND role='user'").all(sessionId) as { content: string }[]
    const sdk = db.prepare('SELECT sdk_message_id FROM session_messages WHERE session_id=? AND sdk_message_id IS NOT NULL').all(sessionId) as { sdk_message_id: string }[]
    // Only SENT rows may set the watermark. Conductor's queue lives in this same
    // table as rows with `sent_at IS NULL`, stamped `created_at` when you queue
    // them — so a message queued at 10:05 pushed this watermark to 10:05, and
    // `missingRows` then skipped every transcript turn older than that FOREVER
    // (it drops anything at or before `after`). Queueing anything in Conductor
    // silently froze the chat mirror for that session; the more you queued, the
    // further back the freeze reached.
    const last = db.prepare("SELECT max(created_at) m FROM session_messages WHERE session_id=? AND sent_at IS NOT NULL").get(sessionId) as { m?: string } | undefined
    return {
      userContents: new Set(users.map((r) => r.content)),
      sdkIds: new Set(sdk.map((r) => r.sdk_message_id)),
      lastCreatedAt: last?.m ?? null,
    }
  }
}
