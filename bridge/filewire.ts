// Files the bridge hands the phone — a PDF the agent rendered, a chart, any
// document — ride Carrier's ORDINARY file lane, exactly as the PWA sends a file
// to a friend: one `file-meta` (custody, pushed like a message) followed by the
// bytes as binary chunk frames sealed for the owner under deterministic custody
// ids, then `file-done`. The phone reassembles, renders the usual file chip,
// and opens a PDF natively; a gap comes back as `file-req`, answered from the
// ledger below. No new wire kind anywhere. Pure: frames in, frames out — the
// socket lives in relay.ts and the owner pin in peer.ts.

import { chunkCustodyId, fromB64u } from '../src/crypto'
import { CHUNK_SIZE, chunkCount, encodeChunkFrame, expandRanges, MAX_SEND_FILE_SIZE, type Inner } from '../src/protocol'

/** One file the bridge has put on the wire and still holds for repair. */
export interface OutFile {
  fid: string
  /** the message id the phone files the bubble under (the file-meta's `id`) */
  id: string
  name: string
  mime: string
  bytes: Uint8Array
  chunks: number
  /** when it was sent (ms) — the ledger forgets it after its TTL */
  at: number
}

export interface ChunkFrame {
  index: number
  frame: Uint8Array
  /** deterministic per (fid, index, owner): a re-served chunk REPLACES the
   *  mailboxed copy instead of stacking (the chunkCustodyId discipline) */
  custodyId: string
}

// Extension → MIME for what an agent is likely to hand over. Anything else is
// an octet stream: the phone still offers it as a save/share chip.
const MIME_BY_EXT: Record<string, string> = {
  pdf: 'application/pdf',
  png: 'image/png',
  jpg: 'image/jpeg',
  jpeg: 'image/jpeg',
  gif: 'image/gif',
  webp: 'image/webp',
  svg: 'image/svg+xml',
  heic: 'image/heic',
  mp4: 'video/mp4',
  mov: 'video/quicktime',
  webm: 'video/webm',
  mp3: 'audio/mpeg',
  m4a: 'audio/mp4',
  wav: 'audio/wav',
  ogg: 'audio/ogg',
  txt: 'text/plain',
  md: 'text/markdown',
  csv: 'text/csv',
  json: 'application/json',
  html: 'text/html',
  htm: 'text/html',
  xml: 'application/xml',
  zip: 'application/zip',
  ts: 'text/plain',
  js: 'text/plain',
  mjs: 'text/plain',
  py: 'text/plain',
  sh: 'text/plain',
  yaml: 'text/plain',
  yml: 'text/plain',
  toml: 'text/plain',
  log: 'text/plain',
}

export function guessMime(name: string): string {
  const ext = name.slice(name.lastIndexOf('.') + 1).toLowerCase()
  return (ext !== name && MIME_BY_EXT[ext]) || 'application/octet-stream'
}

/** The wire's file name: just the basename, no control characters, within the
 *  validator's 200 chars (the extension survives a long name being cut). */
export function safeFileName(raw: string, fallback = 'file'): string {
  // eslint-disable-next-line no-control-regex
  const base = raw.replace(/\\/g, '/').split('/').pop()!.replace(/[\x00-\x1f\x7f]/g, '').trim()
  if (!base) return fallback
  if (base.length <= 200) return base
  const dot = base.lastIndexOf('.')
  const ext = dot > 0 && base.length - dot <= 12 ? base.slice(dot) : ''
  return base.slice(0, 200 - ext.length) + ext
}

/** Everything the phone needs to receive `file`: the meta frame and the sealed
 *  chunk frames (all of them, or just `indexes` for a repair). Mirrors net.ts's
 *  classic 1:1 send byte-for-byte — static box under the bridge's identity key
 *  (the bridge keeps no ratchet, so no per-file key), so a phone on any build
 *  that speaks the file lane can open it. */
export function buildFileFrames(file: OutFile, ownerPk: string, mySk: Uint8Array, indexes?: number[]): { meta: Inner; chunks: ChunkFrame[]; done: Inner } {
  if (file.bytes.length > MAX_SEND_FILE_SIZE) throw new Error(`file too large for the wire (${file.bytes.length} > ${MAX_SEND_FILE_SIZE})`)
  if (file.bytes.length === 0) throw new Error('empty file')
  const fidBytes = fromB64u(file.fid)
  const theirPk = fromB64u(ownerPk)
  const total = chunkCount(file.bytes.length)
  const meta: Inner = { kind: 'file-meta', id: file.id, ts: file.at, fid: file.fid, name: file.name, mime: file.mime.slice(0, 100), size: file.bytes.length, chunks: total }
  const list = indexes ?? Array.from({ length: total }, (_, i) => i)
  const chunks: ChunkFrame[] = []
  for (const i of list) {
    if (i < 0 || i >= total) continue
    const data = file.bytes.subarray(i * CHUNK_SIZE, (i + 1) * CHUNK_SIZE)
    chunks.push({ index: i, frame: encodeChunkFrame(fidBytes, i, data, theirPk, mySk), custodyId: chunkCustodyId(file.fid, i, ownerPk) })
  }
  return { meta, chunks, done: { kind: 'file-done', fid: file.fid } }
}

// How long a sent file stays answerable. A phone that was off for a weekend
// drains its mailbox and asks for whatever the relay evicted; a day covers the
// realistic gap without the bridge hoarding every PDF it ever made. Bounded by
// count and bytes too — the ledger is RAM.
const LEDGER_TTL_MS = 24 * 60 * 60_000
const LEDGER_MAX_FILES = 48
const LEDGER_MAX_BYTES = 160 * 1024 * 1024

/** Sent files kept for `file-req` repair: bounded, expiring, newest wins. */
export class OutFileLedger {
  private files = new Map<string, OutFile>()
  constructor(private opts: { ttlMs?: number; maxFiles?: number; maxBytes?: number } = {}) {}

  add(file: OutFile): void {
    this.sweep()
    this.files.delete(file.fid)
    this.files.set(file.fid, file)
    const maxFiles = this.opts.maxFiles ?? LEDGER_MAX_FILES
    const maxBytes = this.opts.maxBytes ?? LEDGER_MAX_BYTES
    let bytes = 0
    for (const f of this.files.values()) bytes += f.bytes.length
    // insertion order = oldest first; evict from the head until within caps
    for (const [fid, f] of this.files) {
      if (this.files.size <= maxFiles && bytes <= maxBytes) break
      if (fid === file.fid) break // never evict the one just added
      this.files.delete(fid)
      bytes -= f.bytes.length
    }
  }

  get(fid: string): OutFile | undefined {
    this.sweep()
    return this.files.get(fid)
  }

  /** The chunk indexes a `file-req` is owed — null when the file is unknown
   *  (gone / never ours), which the caller answers with `file-gone`. Ranges are
   *  inclusive and clamped to the file, exactly as the PWA serves them. */
  ranges(fid: string, need: [number, number][]): number[] | null {
    const f = this.get(fid)
    if (!f) return null
    return expandRanges(need, f.chunks)
  }

  get size(): number {
    this.sweep()
    return this.files.size
  }

  private sweep(): void {
    const ttl = this.opts.ttlMs ?? LEDGER_TTL_MS
    const now = Date.now()
    for (const [fid, f] of this.files) if (now - f.at > ttl) this.files.delete(fid)
  }
}

/** A cheap page count for the result line ("4 pages"): Chromium writes page
 *  objects in the clear, so counting `/Type /Page` (not `/Pages`) is reliable
 *  for what we render. Falls back to the largest `/Count` in a Pages node, and
 *  to undefined for a PDF we can't read — never a wrong number. */
export function pdfPageCount(bytes: Uint8Array): number | undefined {
  const text = latin1(bytes)
  const pages = text.match(/\/Type\s*\/Page(?![s\w])/g)
  if (pages && pages.length > 0) return pages.length
  let best = 0
  for (const m of text.matchAll(/\/Type\s*\/Pages[^>]*?\/Count\s+(\d+)/g)) best = Math.max(best, Number(m[1]))
  return best > 0 ? best : undefined
}

/** "236 KB" / "1.4 MB" — the size as the phone's chip and the tool result say it. */
export function fmtBytes(n: number): string {
  if (n < 1024) return `${n} B`
  if (n < 1024 * 1024) return `${Math.round(n / 1024)} KB`
  return `${(n / (1024 * 1024)).toFixed(1)} MB`
}

export function isPdf(bytes: Uint8Array): boolean {
  return bytes.length > 5 && bytes[0] === 0x25 && bytes[1] === 0x50 && bytes[2] === 0x44 && bytes[3] === 0x46 && bytes[4] === 0x2d // %PDF-
}

function latin1(bytes: Uint8Array): string {
  let s = ''
  const step = 0x8000
  for (let i = 0; i < bytes.length; i += step) s += String.fromCharCode.apply(null, Array.from(bytes.subarray(i, i + step)))
  return s
}

