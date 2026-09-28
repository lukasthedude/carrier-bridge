import { NONCE_BYTES, PK_BYTES, fromB64u, open, openSym, seal, sealPre, sealSym, toB64u, utf8Decode, utf8Encode } from './crypto'
import { CLEAR_TAGS_MAX, isClearKey, isClearTag } from './cleartag'

export class ProtocolError extends Error {}

export const MAX_TEXT = 4000
/** The guardian ask's descriptor line (guard-req): a name + fingerprint, a
 *  hostname, or "a photo". Short on purpose — the ask is a decision prompt,
 *  never a report of what a child is saying. */
export const MAX_GUARD_LABEL = 120
// --- Mr. Translate (sender-side auto-translation) ----------------------------
/** The pre-translation text riding a translated `msg`/`edit`: `t` = what the
 *  sender actually typed, `l` = its language tag. The TRANSLATED text is the
 *  message's ordinary `text` (an old build renders it and drops `orig` whole —
 *  the replyTo/preview contract), `orig` only feeds the small snippet above the
 *  bubble. Sender-side clamped to MAX_TEXT so validOrig can never fire
 *  divergently between sender and receiver copies. */
export interface MsgOrig {
  t: string
  l: string
}
// --- status (a short "what I'm up to" line that rides the hello) ------------
/** Longest status text, in UTF-16 chars — a one-liner, enforced on both ends. */
export const MAX_STATUS_TEXT = 80
// --- public profile: bio + one link (ride the hello like avatar/status) ------
/** Longest public bio, in UTF-16 chars — a short tagline, not a paragraph. */
export const MAX_BIO = 140
/** Longest public profile link (a URL), in chars. */
export const MAX_LINK = 256
/** A status lives at most 24 h from when it was set; receivers re-clamp on
 *  receipt (clampStatusLine), so no client can pin a longer-lived one. */
export const STATUS_TTL_MS = 24 * 60 * 60 * 1000
// --- link previews (sender-generated, ride E2E inside msg/gmsg) --------------
export const MAX_PREVIEW_URL = 2048
export const MAX_PREVIEW_TITLE = 200
export const MAX_PREVIEW_DESC = 300
export const MAX_PREVIEW_SITE = 100
/** Thumbnail data-URL chars. Small enough that url+title+desc+img+4000-char
 *  text still fits a v1 frame (see MAX_PREVIEW_FRAME_BYTES). */
export const MAX_PREVIEW_IMG = 32_000
/** SENDER-side byte ceiling for a preview-bearing inner (UTF-8 bytes of the
 *  JSON, which is what gets sealed): keeps the v1 envelope (base64 ≈ 4/3×)
 *  under MAX_FRAME with headroom — group frames are ALWAYS v1 — and keeps a v2
 *  frame inside the largest DR pad bucket (45,056). Over budget: shed the
 *  image, then the whole preview. Receivers only enforce the per-field caps. */
export const MAX_PREVIEW_FRAME_BYTES = 45_000
/** The same ceiling for a frame that takes the CARRIER lane. Far lower, and not
 *  for politeness: the lane fragments every frame, and only the 16384 ratchet
 *  bucket seals under corfrag's FRAG_MAX_SEALED. An inner sized for the relay's
 *  budget pads to 45056, seals past what any shard can hold, and the message is
 *  never placed at all — it WAITS, for ever, re-driving every beat. That is the
 *  bug HIST_FILL_BYTES_COR (net.ts) already exists to avoid, and this is the
 *  same number for the same reason. */
export const MAX_PREVIEW_FRAME_BYTES_COR = 12_000
/** Thumbnail chars for a carried card. Sized so a card still fits beside a
 *  typical message inside the budget above; a long message sheds the picture
 *  (fitCards) and lands as a text-only card rather than not at all. */
export const MAX_PREVIEW_IMG_COR = 6_000
/** The face on a shared contact card (`msg`/`gmsg` `face`): a small square JPEG
 *  data URL of the person whose code the text carries, downscaled by the sender
 *  so the recipient sees a picture instead of a blank circle for someone they
 *  don't have yet. An order of magnitude under MAX_PREVIEW_IMG because it paints
 *  at 40-64 px and rides the same frame budget as everything else in the message. */
export const MAX_SHARE_FACE = 12_000
/** Max SDP/ICE payload carried by an rtc/call-sig frame (a real offer is a few KB). */
export const MAX_SIG = 20_000
export const CHUNK_SIZE = 16 * 1024 // cross-browser-safe SCTP message size
/** Most pks one message may name (group @-mentions). Groups cap well below this,
 *  so it is a junk bound rather than a product limit — every optional array on
 *  the wire carries one (caps .slice(0,16), receipt ids 256). */
export const MAX_MENTIONS = 64
export const MAX_FILE_SIZE = 25 * 1024 * 1024
/** What this build will SEND. Deliberately below MAX_FILE_SIZE, which stays the
 *  RECEIVE/wire ceiling: the file-meta validators reject anything over that and
 *  the ProtocolError is swallowed at the frame boundary, so lowering the wire
 *  ceiling instead would make a peer on an older build watch a 22 MB file vanish
 *  with no error on either side. Two constants keep the cap a local policy
 *  decision that costs nothing across versions.
 *
 *  Everything derived from MAX_FILE_SIZE — chunk counts, custody tiers, the
 *  mailbox item cap the relay must exceed, LINK_SNAPSHOT_BUDGET's headroom — is
 *  therefore untouched by moving this one (see the "caps move together" chain in
 *  VERSIONS.md v1.365; that chain only binds when the WIRE ceiling moves). */
export const MAX_SEND_FILE_SIZE = 20 * 1024 * 1024
/** The one sentence for an over-cap file. net.ts throws it and the UI banners
 *  print it, so the number can never drift between the two the way "25 MB" and
 *  the COR lane's "20 MB" already had. */
export const FILE_TOO_BIG = 'Files are limited to 20 MB.'
export const MAX_FILE_CHUNKS = Math.ceil(MAX_FILE_SIZE / CHUNK_SIZE) + 1
/** Files at or under this many plaintext bytes ride relay custody even for
 *  OFFLINE targets, so a photo or voice memo completes on the recipient's next
 *  open with zero sender rendezvous — delivery like a text. This constant is
 *  the LEGACY tier: what to assume of a relay that does not advertise its
 *  per-recipient mailbox cap (`mbb` in `ready`; ≈2.7 MB wire ≈ 18% of the
 *  historical 15 MB mailbox). Advertising relays get the derived tier —
 *  custodyPerCopyMax below — which admits every legal file on the current
 *  default server cap. */
export const SMALL_FILE_CUSTODY_MAX = 2 * 1024 * 1024
/** Per-send byte budget for offline-copy custody deposits in group/multidevice
 *  fans: eager copies stop once the wire cost crosses it and the rest stay
 *  lazy (repaired by the standing file-req + the multi-source group serve).
 *  Never gates ONLINE streams. Sized to always cover at least one max-size
 *  copy (pinned by test) while bounding the sender's worst-case offline-fan
 *  upload per send. */
export const CUSTODY_FAN_BUDGET = 64 * 1024 * 1024
/** Relay-custody payload of one full chunk: BIN_HEADER(44) + CHUNK_SIZE +
 *  box MAC(16) = 16,444 bytes, base64url-unpadded on the wire =
 *  ceil(4 · 16,444 / 3). Pinned against a real encodeChunkFrame by test, so a
 *  frame-layout change fails loudly before any budget math silently drifts. */
export const CHUNK_WIRE_BYTES = 21_926
/** Per-recipient mailbox bytes assumed of a relay that predates the `mbb`
 *  advertisement (the historical server cap). */
export const LEGACY_MAILBOX_BYTES = 15 * 1024 * 1024
/** Custody never plans to fill a mailbox to the brim: this reserve keeps room
 *  for traffic that must never contend with media (texts, metas, receipts)
 *  even while a max-size file sits in custody. */
export const CUSTODY_MAILBOX_HEADROOM = 2 * 1024 * 1024

/** Relay-custody wire cost of depositing one whole copy of a file. The last
 *  chunk is counted full — a deliberate overestimate, so budget math never
 *  admits a copy the mailbox can't actually hold. */
export function custodyWireCost(size: number): number {
  return chunkCount(size) * CHUNK_WIRE_BYTES
}

/** Largest file (plaintext bytes) worth streaming into relay custody for an
 *  OFFLINE target, given the relay's advertised per-recipient mailbox cap.
 *  No advertisement → the legacy 2 MB tier, bit-for-bit today's behavior.
 *  Advertised → whole chunks that fit the cap minus the headroom reserve,
 *  clamped to MAX_FILE_SIZE (the default 40 MiB server cap admits every
 *  legal file). */
export function custodyPerCopyMax(mbb?: number): number {
  if (!mbb) return SMALL_FILE_CUSTODY_MAX
  const chunks = Math.floor((mbb - CUSTODY_MAILBOX_HEADROOM) / CHUNK_WIRE_BYTES)
  return Math.min(MAX_FILE_SIZE, Math.max(0, chunks) * CHUNK_SIZE)
}

/** Should this file's chunks take the CUSTODY lane even while a DIRECT channel
 *  is up? The direct lane was the one path that left the relay holding nothing:
 *  a receiver that died mid-stream (renderer gone, app frozen at a lock) while
 *  the sender walked away left no third copy anywhere — the card said "Waiting
 *  for {name}. Retries when they return", potentially forever (2026-08-23
 *  field report: an 812KB photo). Small files — the everyday photo tier — now
 *  always ride custody: the relay forwards live, so an attentive receiver
 *  still sees them immediately, and holds every chunk until the durable
 *  {t:'got'}, so the transfer survives EITHER side vanishing mid-flight.
 *  Bounded twice: by the small tier (big files keep the direct lane for its
 *  bandwidth — their recovery stays the pull plane), and by what the
 *  advertised mailbox can actually hold (a tiny-cap relay keeps direct).
 *  P2P-only mode never consults this — its chokepoint returns before any
 *  relay fallback exists. */
export function chunksPreferCustody(size: number, mbb?: number): boolean {
  return size <= SMALL_FILE_CUSTODY_MAX && size <= custodyPerCopyMax(mbb)
}

/** Mid-stream abort bound: past this many plaintext bytes, a full stream to a
 *  peer that went offline would evict its own head out of the mailbox — stop
 *  and leave the remainder to the pull plane. Derived from the same cap the
 *  deposits ride against (no headroom reserve: this guards a stream already
 *  in flight, not a planned deposit). */
export function custodyAbortBytes(mbb: number = LEGACY_MAILBOX_BYTES): number {
  return Math.floor(mbb / CHUNK_WIRE_BYTES) * CHUNK_SIZE
}
/** Longest voice-memo duration a meta may claim (seconds) — recordings cap at
 *  10 min, so anything past 2 h is junk. */
export const MAX_VOICE_DUR = 7200
/** Longest `peaks` waveform string (32 bars encode to 43 b64url chars). */
const MAX_VOICE_PEAKS_CHARS = 64
/** Longest `hi-avatar` data-URL (chars). A high-res profile photo sent on request
 *  (`hi-avatar-req`), in ONE frame — no chunking. Sized so the DR-sealed v2 wire
 *  frame (base64 ≈ 4/3× + envelope) stays well under MAX_FRAME_V2 (131_072); it
 *  exceeds the 45,056 pad bucket, so `pad()` sends it exact-length. It cannot ride
 *  a v1 frame (that caps at MAX_FRAME 65_536), so senders only emit it on the
 *  ratcheted channel — a contact still on v1 just keeps the hello's ≤512px avatar. */
export const MAX_HIRES = 80_000
/** Ceiling for a chunk-streamed profile photo (`hi-avatar-meta`), in plaintext
 *  bytes. The sender aims well under this (see SHARE_PHOTO_MAX_BYTES in ui.ts);
 *  this is the RECEIVER's refusal point, so a peer can't make you assemble
 *  megabytes because you tapped their face. Roughly a 1536px JPEG at q0.9 with
 *  headroom — generous for a photo, nowhere near the file lane's own limit. */
export const MAX_AVATAR_BYTES = 3_000_000
/** Longest note doc (chars of the serialized NoteBlock[] JSON) a `dev-sync
 *  op:'note'` may carry — the same one-v2-frame budget as MAX_HIRES (the op is
 *  v2-only, like hi-avatar). A doc past this simply stays local: the editor
 *  keeps working, the mirror just skips a note that couldn't fit a frame. */
export const NOTE_DOC_MAX = 80_000
/** A doc past one frame rides as `dev-sync op:'note-part'` slices (i of n, same
 *  id + updatedAt, joined on arrival). The per-slice budget is in bytes of the
 *  slice AS IT TRAVELS — UTF-8, JSON-escaped, then base64 — because the doc's
 *  block JSON is a quarter quotes and its text may be umlauts and emoji: the
 *  sealed v2 frame of an 80,000-CHARACTER doc can pass MAX_FRAME_V2 and be
 *  dropped unread. 60,000 bytes seals to ~80 KB with the envelope: room to
 *  spare under 131,072. The cap on slices bounds what a receiver assembles in
 *  memory (~1 MB of doc) and what an offline sibling's mailbox holds per note. */
export const NOTE_PART_BYTES = 60_000
export const NOTE_PARTS_MAX = 16
/** Most notes one `dev-sync op:'note-digest'` lists (id + stamp, ~70 bytes each,
 *  so the widest digest is a fraction of a v2 frame). A note is one pad per
 *  contact/group plus the self note, so this is far above any real roster; a
 *  sender past it lists its newest and the tail waits for a later edge. */
export const NOTE_DIGEST_MAX = 500
/** Small groups only (v1): fan-out cost is O(N) per message. */
export const MAX_GROUP_MEMBERS = 10
/** Most subscribers a channel accepts (v1). Bounds the owner's per-post fan;
 *  far above MAX_GROUP_MEMBERS because a channel sends ONE copy per subscriber
 *  (no device fan, no N-way receipt/typing mesh). Enforced owner-side on csub;
 *  here it also caps the dev-sync channel mirror's roster. */
export const MAX_CHANNEL_SUBS = 100
/** Longest channel `about` a cwelcome may carry. */
export const MAX_CHANNEL_ABOUT = 300
/** Most backfilled posts one cwelcome may carry (the sender also byte-budgets
 *  the frame as a whole — fitCwelcome in channels.ts). */
export const MAX_CWELCOME_RECENT = 10
/** Most pks a `dev-sync op:'blocklist'` snapshot may carry. Generous — nobody
 *  blocks a thousand people — but bounded, because the op is a whole list on one
 *  frame and 1000 × 43-char pks still sits comfortably inside a v2 frame. */
export const MAX_BLOCKLIST = 1000
/** Most linked devices a `dev-list` roster may carry ON THE WIRE. Deliberately
 *  looser than the product cap (1 linked device today, devices.ts) so raising
 *  the cap later never hard-drops rosters on builds from this era. */
export const MAX_DEVICES = 8
/** Longest device label ("Sebastians MacBook"). */
export const MAX_DEV_NAME = 32
/** Most tasks an `a-status` snapshot carries (queued + the running one). */
export const MAX_AGENT_QUEUE = 20
/** Most questions one `a-ask` batches (mirrors the SDK's AskUserQuestion cap). */
export const MAX_AGENT_QUESTIONS = 4
/** Most agents an `a-host` roster carries — live AND archived (the mirror now
 *  parks recently-archived desktop workspaces on the phone too).
 *
 *  Raised 64 → 128 for operators who keep a big fleet mirrored (`mirrorLive`);
 *  the roster is ONE v1 frame, so `fitHostRoster` below — not this count — is
 *  what actually keeps it sendable. A phone still on a pre-128 shell rejects a
 *  roster over ITS cap and keeps the fleet it last accepted, so a Mac only
 *  crosses 64 when its owner raises the window on purpose. */
export const MAX_HOST_AGENTS = 128
/** Byte budget for the `a-host` roster's serialized JSON. The bridge has no
 *  ratchet — every frame it sends is v1, and a v1 frame over MAX_FRAME (65_536)
 *  is DROPPED unread by the receiver, which for the roster means the phone's
 *  fleet silently freezes. base64 costs 4/3, so ~49KB of JSON is the real
 *  ceiling; this leaves headroom for the envelope and the projects list. */
const HOST_ROSTER_BUDGET = 45_000
/** Trim a roster to what fits one v1 frame: the longest PREFIX inside the byte
 *  budget, capped at MAX_HOST_AGENTS. Order is the caller's cut order (live
 *  before archived, most recent first — see announceRoster), because absence
 *  from a roster is authoritative: the phone deletes what the host stops
 *  naming, so an overflowing roster must drop the rows that matter least.
 *
 *  Counting alone is not enough — a 128-row roster of maxed-out names, projects
 *  and branches serializes past 53KB, and every row past the budget would take
 *  the WHOLE fleet down with it. */
/** The largest a hello's serialized inner may grow before the outer v1 frame
 *  risks MAX_FRAME. A stored 46k-char avatar (from a build before the cap
 *  dropped to 44k) plus the ~1.6k `pqk` plus full rdv/door lists can cross it,
 *  which would make the WHOLE hello undecodable — silently losing the name, the
 *  pqk and the routing. */
const HELLO_FIT_BUDGET = 47_500

/** Shed the avatar from a hello that would otherwise overflow the frame. The
 *  avatar is the one heavy, sheddable field: receivers keep their last-known
 *  avatar on absence (a hello never CLEARS it), so dropping it here preserves
 *  the load-bearing fields — name, pqk, relay/rdv — while a photo the peer
 *  already has simply doesn't re-ride this one hello. */
export function fitHello(inner: Extract<Inner, { kind: 'hello' }>): Extract<Inner, { kind: 'hello' }> {
  if (utf8Encode(JSON.stringify(inner)).length <= HELLO_FIT_BUDGET) return inner
  if (inner.avatar === undefined) return inner // nothing left to shed — it rides anyway
  const { avatar: _shed, ...rest } = inner
  return rest
}

export function fitHostRoster<T extends { pk: string; name: string; state: string; project?: string; branch?: string }>(agents: T[]): T[] {
  const capped = agents.slice(0, MAX_HOST_AGENTS)
  let bytes = 0
  for (let i = 0; i < capped.length; i++) {
    // UTF-8 BYTES, not string length: a workspace named in emoji costs 4 bytes
    // a character on the wire and 2 in `.length`, and the frame is sized in the
    // former.
    bytes += utf8Encode(JSON.stringify(capped[i])).length + 1 // + the comma
    // Never trim to NOTHING: an empty roster is not "too big to send", it is
    // "the host forgot every agent", and the phone deletes the chats to match.
    // One row that somehow overruns the budget alone rides anyway — an
    // oversized frame is dropped unread, which freezes the fleet instead.
    if (bytes > HOST_ROSTER_BUDGET) return capped.slice(0, Math.max(1, i))
  }
  return capped
}
/** Most resumable sessions an `a-sessions` list carries. */
export const MAX_HOST_SESSIONS = 60
/** Most Conductor workspaces one `a-ws` reply carries — the most recently
 *  touched ones; `total` says how many the registry really holds. Sized so a
 *  full frame (id + name + branch per row) stays well inside a v1 frame. */
export const MAX_HOST_WS = 60
/** Most transcript entries one `a-hist` chunk carries (frames stay ≪ 64KB). */
export const MAX_HIST_ENTRIES = 12
/** Longest text one backfilled transcript entry keeps. */
export const MAX_HIST_TEXT = 2500
/** Most tool lines one `a-live` snapshot carries. */
export const MAX_LIVE_TOOLS = 12
/** Most todo items one `a-live` snapshot carries. */
export const MAX_LIVE_TODOS = 20
/** Longest streaming-text tail one `a-live` snapshot carries. */
export const MAX_LIVE_TEXT = 1600
/** Longest streaming-THINKING tail one `a-live` snapshot carries — the agent's
 *  reasoning as it streams, shown only in the (opt-in) Activity view. */
export const MAX_LIVE_THINK = 1600
/** Most files one `a-diff` carries (the rest fold into `more`). */
export const MAX_DIFF_FILES = 40
/** One `a-img` slice's b64u payload cap: 33KB of image bytes → 44KB text —
 *  sized so the slice fits ONE frame even on the v1 static envelope (64KB
 *  hard cap), no ratchet session required. */
export const MAX_IMG_SLICE = 45_000
/** Most slices one agent image may span (~360KB of image — a downscaled
 *  screenshot runs 60-200KB; anything bigger should shrink, not stream). */
export const MAX_IMG_SLICES = 11
/** Longest one file's clamped patch may run ON THE WIRE. The sender budgets the
 *  whole frame far lower (a v1 frame is ≤64KB); this only bounds a bad peer. */
export const MAX_DIFF_PATCH = 16_000
/** Most saved Claude accounts one `a-auth` snapshot carries. */
export const MAX_AUTH_PROFILES = 12
/** Most branches one `a-ci` ship board carries. The phone shows a handful and
 *  the Mac sends the newest — a board nobody can read is not a board. */
export const MAX_CI_RUNS = 10
/** Most jobs one board row carries (the gate workflow has six). */
export const MAX_CI_JOBS = 12
/** Most machines one `a-ci` board reports on (this fleet is two boxes + the
 *  Mac; a repo with a runner farm gets the first few and no more). */
export const MAX_CI_RUNNERS = 6
const MAX_FRAME = 65_536
// A v2 (ratcheted) frame carries a plaintext DR header + length-padded, AEAD'd
// payload, so it runs larger than v1 for the same content. The relay accepts
// 200 KB; this cap only bounds JSON.parse before we know the version.
const MAX_FRAME_V2 = 131_072
const MAX_MSG_NUM = 0xffff_ffff // u32 ceiling for a DR message/previous-chain number
const FID_BYTES = 16
const GID_BYTES = 16 // a group id is 16 random bytes (22 b64u chars) — never collides with a 32-byte pk
// ML-KEM-768 (FIPS-203) fixed sizes. Hardcoded here (not imported from pq.ts) so
// the core wire module never pulls the post-quantum lib into its bundle; the
// standard fixes these, and test/protocol.test.ts pins them to pq.ts's consts.
const PQ_EK_BYTES = 1184 // hello.pqk (encapsulation key)
const PQ_CT_BYTES = 1088 // dr-init.kct (ciphertext)

/** True iff `x` is a b64u string decoding to exactly `n` bytes. Never throws
 *  (a malformed string is just `false`), so callers choose drop-field vs throw. */
function isB64uBytes(x: unknown, n: number): boolean {
  if (typeof x !== 'string') return false
  try {
    return fromB64u(x).length === n
  } catch {
    return false
  }
}
const SID_BYTES = 16 // a Double Ratchet session id (see ratchet.ts)
const BIN_HEADER = FID_BYTES + 4 + NONCE_BYTES

/** A link preview the SENDER generated at compose time. It rides E2E inside
 *  the msg/gmsg frame, so receivers render it with zero network fetches.
 *  Optional + whitelisted: an old build drops it and shows the plain text.
 *  Receivers must derive any displayed domain from `url` (never `site`/`title`,
 *  which are sender-controlled) and drop the preview when `url` doesn't appear
 *  in `text` (see net.ts) — a card may never point where the text doesn't. */
export interface LinkPreview {
  url: string
  title?: string
  desc?: string
  site?: string
  /** small JPEG thumbnail as a data URL, downscaled by the sender */
  img?: string
}

/** A short, self-expiring "what I'm up to" line ("flying — back tonight ✈️")
 *  that rides the hello like the rest of the profile, so it's E2E-sealed and
 *  the relay never sees it. `at` = when it was set (freshness display), `until`
 *  = when it stops showing; both are RE-CLAMPED by the receiver (see
 *  clampStatusLine) so nobody can future-date or immortalize one. `mute` means
 *  the sender also silenced their own notifications for the duration — shown
 *  to others as a small "won't be pinged" mark, like iMessage's moon. */
export interface StatusLine {
  text: string
  at: number
  until: number
  mute?: true
}

/** One control act a member re-offers the group (`ghist`): the current state of
 *  a message THAT MEMBER authored, so a group converges even when the live act
 *  was placed with a carrier and never landed. Exactly one shape applies per
 *  entry, checked in this order on receipt: `del` (tombstone — outranks the
 *  rest, since a deleted message has no text or reactions worth repairing),
 *  then `text`+`edited` (an edit, LWW against the row's own editedAt), then
 *  `react` (the author's own reaction, '' meaning removed). Nothing here can
 *  create a row: an id the receiver does not hold is skipped, never minted.
 *  Bounded per frame by MAX_GROUP_ACTS. */
export interface GroupAct {
  id: string
  del?: true
  text?: string
  edited?: number
  orig?: MsgOrig
  react?: string
}

/** Most control acts one `ghist` frame carries. Sized like the other group
 *  bounds: a frame stays well inside the v1 cap, and a member with more than
 *  this many repairable acts in the window is re-offered across ticks. */
export const MAX_GROUP_ACTS = 64

/** One conversation's slice of a `dev-sync op:'hist'` digest: the message ids
 *  this device holds inside the history window, so a sibling can request the
 *  ones it lacks. `del` = the subset tombstoned here (the sibling deletes its
 *  live copies — a lost `del` echo finally converges). `upto` = the newest
 *  inbound ts read on this device (the sibling advances its read watermark, so
 *  a backfilled message the account already read never mints an unread badge). */
export interface HistConvoDigest {
  convo: string
  ids: string[]
  del?: string[]
  upto?: number
  /** ACT fingerprints (additive, v1.694): `<id>:<fp>` for the rows in `ids`
   *  that carry a reaction or an edit here (cormode.ts rowActFp over the
   *  reaction map + editedAt). A sibling that holds the row with a DIFFERENT
   *  fingerprint requests it like a missing one, and the fill merges what it
   *  lacks — before this, the digest named ids only, so a reaction that reached
   *  one device never converged on a sibling that already held the message.
   *  Old builds drop the field and repair ids alone, as before. */
  rx?: string[]
}

/** One line of a `dev-sync op:'note-digest'`: a note's subject (contact pk, gid,
 *  or the account identity pk) and the `updatedAt` the sender holds for it.
 *  `0` = "no row here" — the asking side's way of naming a note it never got. */
export interface NoteDigestEntry {
  id: string
  at: number
}

/** One message row riding a `dev-sync op:'hist-fill'` — the snapshot a sibling
 *  stores when its own copy was lost (an evicted echo, a contact's expired
 *  re-drive). Content mirrors what the original frame carried; file BYTES never
 *  ride (the receiver lazy-pulls them from the filler by `fid`, the echo path).
 *  A `deleted` row carries NO content — it fills as the tombstone placeholder. */
export interface HistRow {
  id: string
  ts: number
  dir: 'in' | 'out'
  kind: 'text' | 'file'
  text?: string
  replyTo?: string
  preview?: LinkPreview
  /** the shared-contact card's picture (see the `msg` frame's `face`) */
  face?: string
  fid?: string
  name?: string
  mime?: string
  size?: number
  album?: string
  voice?: true
  dur?: number
  peaks?: string
  sticker?: true
  fk?: string
  deferred?: true
  /** Mr. Translate: the pre-translation text+language (`text` is the translation) */
  orig?: MsgOrig
  /** group/channel in-rows: the member identity that sent it */
  sender?: string
  /** out-rows: the filler's aggregate tick, so a backfilled send doesn't show
   *  a stale "Sent" next to the phone's "Read" */
  st?: 'sent' | 'delivered' | 'read'
  edited?: number
  reactions?: Record<string, string>
  deleted?: true
  once?: true
  onceAt?: number
  expireAt?: number
}

/** One gate job on an `a-ci` board row (the workflow's triage/checks/e2e/legs/…).
 *  `secs` is what it HAS taken: its duration once finished, elapsed so far while
 *  it runs. `step` names the step that failed, so a red row says what broke
 *  without opening a browser. `wait` = seconds it sat queued before a runner
 *  picked it up, which on two boxes is often the honest answer to "why is this
 *  slow" — the job didn't run long, it waited. */
export interface CiJob {
  name: string
  /** loose: queued | running | success | failure | skipped | cancelled | … */
  state: string
  secs?: number
  wait?: number
  step?: string
  /** WHICH MACHINE — the runner label the job asked for (`carrier-ci-big`).
   *  Read off the job's own `labels`, not off `runner_name`, so a job that is
   *  still queued already says which box it is waiting for. */
  on?: string
}

/** One branch on the ship board, gate through deploy. Every timestamp is real
 *  wall-clock (ms) so the phone can tick elapsed locally between frames, and
 *  `eta` is the Mac's estimate of REMAINING ms as of `ts` — the same contract
 *  a-live's estimate uses. */
export interface CiRun {
  /** stable row id: the branch (one gate per branch at a time, by design) */
  key: string
  branch: string
  /** the PR title, or the commit subject the run is for */
  title?: string
  sha?: string
  /** loose: queued | running | passed | failed | cancelled | merged | deploying
   *  | live | deploy-failed. Unknown values render neutral, never dropped. */
  state: string
  /** loose: docs | ui | full | stamp — what tier of gate this change bought */
  tier?: string
  startedAt: number
  endedAt?: number
  eta?: number
  jobs?: CiJob[]
  pr?: number
  /** the run's page (https), for "open on GitHub" */
  url?: string
  mergedAt?: number
  /** when production finished serving it — `liveAt - startedAt` is the whole trip */
  liveAt?: number
}

/**
 * One machine the gate runs on: a self-hosted runner, or this Mac.
 *
 * The board says what each branch is doing; this says whether the machinery
 * behind it is even up. A branch stuck on "waiting for a runner" and a box
 * sitting OFFLINE are the same fact reported from two ends, and until now the
 * phone only ever saw the first one.
 */
export interface CiRunner {
  /** the LABEL the workflow targets (`carrier-ci-big`) rather than the runner's
   *  registration name — on this fleet the big box is registered as plain
   *  `carrier-ci`, so the name is the one thing that does NOT identify it */
  name: string
  /** loose: idle | busy | offline */
  state: string
  /** what it is running right now, and for which branch */
  job?: string
  branch?: string
  /** what the box IS, from the fleet table the repo already documents:
   *  vCPU, GB of RAM, and the Playwright workers it is allowed to feed */
  cores?: number
  ram?: number
  workers?: number
  /** the jobs pinned to it — the gate's split is deterministic, not first-come */
  takes?: string[]
  /** jobs sitting in front of it RIGHT NOW — the difference between a box that
   *  is merely busy and one that has a line out the door */
  queued?: number
  /** MEASURED off the runs ON THE BOARD rather than declared anywhere: how many
   *  jobs it finished there and what they cost it in total, plus the median
   *  seconds a job spent waiting in front of it. The wait is the honest half of
   *  "why is the gate slow" — often the box wasn't slow, the job just queued. */
  ran?: number
  workSecs?: number
  waitSecs?: number
  /** this Mac rather than a runner (the local-gate escape hatch), with its
   *  1-minute load average — the one capacity number a laptop can report */
  self?: true
  load?: number
}

/** How long the trip usually takes, so the board answers "when is this live?"
 *  with a number instead of a shrug. Medians, per gate tier, from the runs the
 *  Mac has actually watched. */
export interface CiStats {
  tiers?: { tier: string; ms: number; n: number }[]
  /** merge → production serving it */
  deployMs?: number
  /** how many finished runs the medians rest on */
  n?: number
  /** of those, how many were green first time */
  green?: number
}

/** Plaintext content of a frame — everything here is invisible on the wire. */
export type Inner =
  // `gid` is set only on hellos sent in a group context (create/add/mesh/accept)
  // — the receiver uses it to classify the sender as a group-only contact rather
  // than a 1:1 chat. Optional + whitelisted, so old builds simply ignore it.
  // `status` is the sender's current self-expiring status line (absent = none —
  // a hello is the full profile snapshot, so absence CLEARS a stored one).
  // `zen` rides the same full-snapshot rule: present while Zen Mode is on,
  // absent clears it — so a restored old backup self-heals on the next hello.
  // `rdv` (multi-rendezvous): the fallback switchboards this contact keeps a
  // listener on, so delivery survives their home relay dying. Full-snapshot
  // like `relay` (absence clears); E2E only — no relay ever learns the list.
  // `knk` = "I opted into COR notifications: after placing carrier copies, nudge
  // my phone through my relay (the contentless onion knock)". A FIELD, not a cap
  // — the caps array sits at its 16-entry receiver cap and truncates the tail.
  // Full-snapshot semantics like `zen`: absent = off or an old build, and senders
  // then never emit a knock, so the relay never even sees the timing signal.
  // `fb` = "the `zen` beside me is Feierabend, not Zen Mode" — a FLAVOUR flag on
  // an already-sent field, so it only ever changes the PICTURE on the pill (the
  // sunset instead of the sky) and its copy. Meaningless without `zen`, which is
  // what old builds see: they drop it and show the ordinary zen pill, exactly as
  // before. Full-snapshot like `zen` — the hello that ends Feierabend carries
  // neither. `pqk` = the post-quantum ML-KEM encapsulation key (field-presence IS
  // the capability; caps is at its 16-slot ceiling).
  | { kind: 'hello'; name: string; pk: string; at?: number; avatar?: string; caps?: string[]; gid?: string; status?: StatusLine; zen?: true; fb?: true; knk?: true; relay?: string; relayInvite?: string; rdv?: string[]; rdvh?: ('o' | 'f')[]; rdvs?: string[]; bio?: string; link?: string; admitTok?: string; pqk?: string }
  // `replyTo` = the id of the message this one quotes. Optional + whitelisted,
  // so an old build simply drops it and shows a plain message. `preview` is
  // the sender-generated link card (same forward-compat story). `via` = the
  // sender's IDENTITY pk when the frame left one of their linked devices
  // (multidevice): a hint that lets a receiver missing that device's roster
  // hold the frame briefly instead of minting a stranger chat. NEVER used for
  // attribution — that comes only from the identity-authenticated dev-list.
  // `ttl` = disappearing message: both sides hard-delete their copy at the
  // sender-anchored deadline ts + ttl seconds. `once` = view-once: the receiver
  // renders a tap-to-reveal chip and destroys the content after one viewing
  // (answered by `once-open`). Both optional + whitelisted — an old build
  // strips them and keeps the message, which is why view-once SENDS are gated
  // on the `dis1` capability (a stripped `once` would render plainly).
  // `face` is the shared-contact card's picture: when `text` carries someone's
  // contact code, the sender attaches that person's announced photo so the card
  // isn't a blank circle for a recipient who doesn't have them yet. Bound to the
  // code the same way `preview` is bound to its URL (see net.ts faceFor), and it
  // only ever FILLS A GAP — a recipient who has that person keeps their own copy.
  // `orig` = Mr. Translate's pre-translation text+language (`text` is already
  // the translation). Optional + whitelisted on all four text kinds; edits
  // carry their own `orig` (or none — an untranslated edit CLEARS the stored one).
  // `tag` marks a message that is a specific ARTIFACT, not prose — today only
  // 'plan' (an agent's plan, sent before its approval ask so the phone can
  // render the plan card). Whitelisted; an old build's validator drops the
  // field and shows the same words as a plain bubble.
  // `ptn` = the sender's next per-message pickup-tag counter for this axis (a
  // COR heal hint: the receiver re-anchors its listen window when the gap is
  // hopeless — see cormode.ts ptagHintFold). Rides msg/ack/read because those
  // are the frames a live pair keeps exchanging; an old build's validator
  // drops the field and behaves exactly as today.
  // `lane` = the CONVERSATION this content belongs to, STATED on the frame:
  // 'cor' for the carrier-lane chat (cor:<pk>), absent for the ordinary one —
  // the field chat-del has always carried, now on every content kind that
  // files by conversation (msg/edit/del/nopv/react/dis/once-open/once-again/
  // file-meta). Before it, the receiver could only read the lane off the
  // TRANSPORT (a carrier wrapper = cor, anything else = ordinary), which is why
  // a cor: chat's frames were pinned off the direct WebRTC channel: a frame
  // that took the fast road landed in the wrong chat. With the lane on the
  // frame the road no longer decides where content files, so an open direct
  // channel carries a COR chat too. A cor: sender stamps it on every frame;
  // the direct road is taken only toward a peer advertising 'cln' (files by
  // lane), and an old build's validator drops the field and keeps reading the
  // transport — on the carrier lane still the right answer. An UNKNOWN lane
  // drops the whole frame (the chat-del valve): filing it into the ordinary
  // chat would be the exact leak the field exists to close.
  | { kind: 'msg'; id: string; ts: number; text: string; replyTo?: string; preview?: LinkPreview; face?: string; via?: string; ttl?: number; once?: true; orig?: MsgOrig; tag?: 'plan'; ptn?: number; ptc?: number; lane?: 'cor' }
  | { kind: 'edit'; id: string; ts: number; text: string; via?: string; orig?: MsgOrig; lane?: 'cor' } // edit a prior msg's text (ts = edit time)
  | { kind: 'del'; id: string; ts?: number; via?: string; lane?: 'cor' } // tombstone a prior msg (both sides drop its content). `ts` (2026-09-22) = the deleted message's own send stamp, so a receiver that never got the message (the sender retracted it from custody) can seat the tombstone where the message would have sat instead of ever showing the words; old receivers ignore it
  // Drop a prior msg's link card, keeping its words — the sender's "I didn't
  // want that picture" undo. Its own kind rather than a field on `edit`
  // because nobody edited anything: an edit stamps "edited" under the bubble,
  // and a card the sender took back is not a changed message. An old build
  // drops the whole frame (unknown kind) and keeps its card; nothing breaks,
  // the two sides just disagree about one thumbnail.
  | { kind: 'nopv'; id: string; lane?: 'cor' }
  | { kind: 'react'; id: string; emoji: string; ts?: number; via?: string; lane?: 'cor' } // my reaction on any msg (mine or theirs); '' = remove. ts = when the tap happened (optional: old builds don't send it)
  // "My messages to you now disappear after `ttl` seconds" (0 = I turned it
  // off) — the sender-scoped disappearing-messages announce. Informational,
  // never authoritative: the receiver stores it for display and inserts the
  // status row, but it changes nothing about the receiver's OWN sending.
  // Latest-wins by `ts` on apply AND in relay custody (one mailbox slot), so a
  // toggle flurry collapses to the final state. Additive: old builds drop it.
  | { kind: 'dis'; ttl: number; ts: number; via?: string; lane?: 'cor' }
  // Recipient → sender: "I opened your view-once message `id` — destroy your
  // copy." Same reliability class as `del`: one durable mailbox deposit, no
  // app-level ack, never a push. Additive: old builds drop it.
  | { kind: 'once-open'; id: string; via?: string; lane?: 'cor' }
  // Recipient → sender: "may I see view-once `id` one more time?" A REQUEST,
  // never a command: the sender's app answers only through a deliberate Allow,
  // which re-sends the content as a fresh view-once message (a whole new
  // one-view cycle) — or through silence. Durable + silent like once-open.
  | { kind: 'once-again'; id: string; via?: string; lane?: 'cor' }
  // "Delete this whole conversation on your device too" — the chat-wide sibling
  // of `del`, sent when the deleter ticks "Also delete for {name}". It carries
  // no ids: it means every message of one conversation, and `lane` says WHICH —
  // 'cor' for the carrier-lane chat (cor:<pk>), absent for the ordinary one.
  //
  // Stated, never inferred from the transport, unlike del/edit/react: with COR
  // mode on EVERY eligible frame rides the carrier lane, so a wipe aimed at the
  // ordinary chat would arrive looking like a carrier-lane one and empty the
  // wrong conversation. The sibling kinds survive that only because they also
  // carry an id that then matches nothing.
  //
  // Same reliability class as `del`: one durable mailbox deposit, no app-level
  // ack, NEVER a push (a wipe must not buzz a phone). Additive — an old build
  // drops the kind, so their copy simply stays, exactly as a `del` to an old
  // build leaves the message standing.
  //
  // `ts` is the deleter's clock, carried for the receiver's status line only
  // (never trusted for ordering — nothing here is ordered against it).
  | { kind: 'chat-del'; ts: number; lane?: 'cor' }
  // The guardian link (guard.ts + SAFETY.md "For families"): a guarded device
  // asks its paired guardian to approve one action, and the guardian answers.
  // `label` is a MINIMAL descriptor for the guardian's decision — a display
  // name + safety-number fingerprint for a contact, a bare hostname for a
  // link, "a photo" for a reveal. It is NEVER message content, never a URL
  // with its path, never image bytes: the ask must not become a side channel
  // that reports a child's conversations to a parent (or to anyone who ever
  // compels one). An old build drops both kinds silently and the child device
  // falls back to the local PIN, so no cap is needed.
  | { kind: 'guard-req'; id: string; ts: number; what: 'contact' | 'link' | 'reveal'; label: string }
  | { kind: 'guard-resp'; id: string; ts: number; ok: boolean }
  | { kind: 'ack'; ids: string[]; at?: number; ptn?: number } // `at` = when their device took delivery (ms); bumps their last-seen. `ptn`: see the msg kind
  | { kind: 'read'; ids: string[]; at?: number; ptn?: number } // `at` = when they read it (ms); bumps their last-seen. `ptn`: see the msg kind
  | { kind: 'typing'; on: boolean; lane?: 'cor' } // `lane`: the COR chat's own dots — only ever sent over the direct channel
  // `fk` = a random 32-byte per-file key root: when present, this fid's chunks
  // are sealed under crypto_secretbox with deriveFileKey(fk, recipientPk)
  // instead of the static box, giving file bodies the meta's forward secrecy.
  // The decode mode is pinned per fid by the FIRST meta and never re-decided.
  // Optional + whitelisted; senders only attach it to fk-capable receivers.
  // `album` groups a multi-photo send: every photo of one batch carries the
  // same random id, and receivers render consecutive album-mates as one tight
  // cluster. Optional + whitelisted — an old build renders separate photos.
  // `voice`/`dur`/`peaks` mark a recorded voice memo (a plain 16 kHz WAV on the
  // wire): duration in seconds and a 32-bar waveform (b64url, one byte per bar)
  // so the bubble renders without decoding audio. Optional + whitelisted — an
  // old build just shows the same file as a playable audio attachment.
  // `ttl`/`once` = disappearing / view-once, exactly as on `msg`.
  // `sticker` marks a sticker send (small transparent WebP/PNG): the receiver
  // renders it borderless at sticker size instead of as a framed photo.
  // Optional + whitelisted — an old build strips it and shows a normal image.
  | { kind: 'file-meta'; id: string; ts: number; fid: string; name: string; mime: string; size: number; chunks: number; via?: string; fk?: string; album?: string; voice?: true; dur?: number; peaks?: string; sticker?: true; ttl?: number; once?: true; ptc?: number; lane?: 'cor' }
  | { kind: 'file-done'; fid: string }
  | { kind: 'file-req'; fid: string; need: [number, number][]; mid?: string; gid?: string }
  | { kind: 'file-gone'; fid: string }
  | { kind: 'rtc'; sig: string }
  | { kind: 'bye' }
  // Silent tombstone: the sender deleted their account. Mailboxed so an offline
  // contact still gets it; never pushed (it must not feel like a new message).
  | { kind: 'gone' }
  // COR-native presence: "I was here at `at`" — the carrier lane's own last-seen
  // stamp, sealed per contact and carried by volunteers only (never mailboxed
  // at a relay, never pushed). A cor: chat's "last seen" comes from this and
  // from content frames' own stamps; an old build drops the kind unread.
  | { kind: 'seen'; at: number }
  // --- Zen Mode "wave me when you're back" (opt-in, one-shot) ------------------
  // A watcher arms `op:'arm'` on a contact who is in Zen; that contact silently
  // records it and, on leaving Zen, sends `op:'back'` — the ONLY variant flagged
  // push:true, so it wakes an offline watcher exactly like a message (the relay
  // stays blind, it is byte-for-byte a message push). `op:'drop'` disarms.
  // Additive: an old build drops the whole kind, so the wake simply never comes
  // (and the watcher's UI hides the option, gated on the `zn` hello capability).
  | { kind: 'zen-watch'; op: 'arm' | 'drop' | 'back' }
  // --- high-res avatar (on-demand, viewer-triggered) --------------------------
  // The hello carries a ≤512px avatar (it must fit a v1 frame). When you open a
  // contact's photo full-screen, you ask for the crisp version with `hi-avatar-req`
  // and they reply with `hi-avatar` — one big frame (≤MAX_HIRES) on the ratcheted
  // channel, cached locally by pk, NEVER a chat message. Both additive: an old
  // build never advertises the `hires` cap, so it's never asked and never replies.
  | { kind: 'hi-avatar-req' }
  | { kind: 'hi-avatar'; data: string }
  // …and the successor, because ONE frame was never enough: MAX_HIRES caps the
  // reply at ~58KB of JPEG, which for any real photo means the ladder bottoms out
  // at 512px — the same size as the hello thumbnail, so the whole round-trip
  // bought nothing (measured: every source ≥1290px landed on the 512px rung).
  // `hi-avatar-meta` announces a photo streamed over the ORDINARY chunk lane
  // instead (binary chunk frames, same repair/backpressure as a file), with no
  // message row and no ack — the contact-facing twin of `dev-snap-meta`. Gated on
  // the `hires2` cap so an old build still gets the single `hi-avatar` frame.
  // `face` rides only between MY OWN devices: the tag (ownphoto.ts faceTag) of the
  // avatar this photo belongs to, so the sibling keeps it only if that is still
  // the face it wears. Absent toward contacts, and ignored by builds before it.
  | { kind: 'hi-avatar-meta'; fid: string; size: number; chunks: number; face?: string }
  // --- Double Ratchet handshake (forward secrecy) -----------------------------
  // These three ride the ordinary v1 crypto_box channel (so they bootstrap a
  // session and are readable by any DR-capable build); actual messages then
  // move to the v2 envelope. `sid` = 16-byte session id; `eph`/`rpk` = 32-byte
  // X25519 pubs. Additive — a build without DR drops them as unknown kinds.
  | { kind: 'dr-init'; sid: string; eph: string; rpk: string; kct?: string }
  | { kind: 'dr-ack'; sid: string; pq?: 1; kc?: string }
  | { kind: 'dr-reset'; sid: string }
  // --- group chat (client-side fan-out) ---------------------------------------
  // Every group frame is an ordinary pairwise-sealed message that carries the
  // group id, member set, and sender INSIDE the ciphertext, so the relay only
  // ever sees N unrelated 1:1 sends and never learns a group exists. `sender`
  // is trusted only when it equals the crypto_box-authenticated relay `from`.
  | { kind: 'gmsg'; gid: string; sender: string; id: string; ts: number; text: string; replyTo?: string; preview?: LinkPreview; face?: string; mentions?: string[]; orig?: MsgOrig }
  | { kind: 'gedit'; gid: string; sender: string; id: string; ts: number; text: string; orig?: MsgOrig }
  | { kind: 'gdel'; gid: string; sender: string; id: string }
  | { kind: 'gnopv'; gid: string; sender: string; id: string } // the group twin of `nopv`
  | { kind: 'greact'; gid: string; sender: string; id: string; emoji: string; ts?: number } // '' = remove; ts as on `react`
  // `fk` = the per-file key root, exactly as on file-meta (each member gets a
  // pairwise meta, so a mixed group can mix fk and box members per fid).
  // `voice`/`dur`/`peaks` = voice memo, `sticker` = sticker, exactly as on file-meta.
  | { kind: 'gfile-meta'; gid: string; sender: string; id: string; ts: number; fid: string; name: string; mime: string; size: number; chunks: number; fk?: string; album?: string; voice?: true; dur?: number; peaks?: string; sticker?: true }
  // The control-act REPAIR between members (C4). A reaction, edit or
  // delete-for-everyone is retried only until it is PLACED, never until it is
  // delivered — no ack, no ledger — so one that is placed and never lands is
  // lost for that member, permanently and silently: the sender's own copy
  // updates, the member keeps seeing the message, and neither side is told the
  // group now disagrees. This re-offers a member the acts I authored, so the
  // group converges on its own. Deliberately NOT a backfill: `acts` can only
  // MODIFY rows the receiver already holds, never mint one, so a member can
  // neither inject history nor resurrect what someone tombstoned. `sender` is
  // trusted exactly as on every other group frame (groupSenderOf), and the
  // receiver additionally refuses any act whose row it did not receive FROM
  // this member — a member may repair only its own rows.
  | { kind: 'ghist'; gid: string; sender: string; acts: GroupAct[] }
  | { kind: 'gack'; gid: string; ids: string[]; at?: number } // `at` = delivery moment (ms); bumps the member's last-seen
  | { kind: 'gread'; gid: string; ids: string[]; at?: number } // `at` = read moment (ms); bumps the member's last-seen
  | { kind: 'gtyping'; gid: string; on: boolean }
  // Authoritative roster snapshot from the admin; higher epoch wins.
  | { kind: 'ginvite'; gid: string; name: string; members: string[]; epoch: number; admin: string; avatar?: string; cor?: true }
  | { kind: 'gleave'; gid: string }
  | { kind: 'gbye'; gid: string }
  // --- channels (one-to-many broadcast; dark behind the access gate) ----------
  // A channel is a broadcast list only the OWNER holds — posts fan out as
  // ordinary pairwise-sealed 1:1 sends, so the relay sees N unrelated deposits
  // and never learns a channel exists (the gmsg property). No `sender` field
  // anywhere: the owner is the only author, and receivers trust the crypto-
  // authenticated envelope `from` against their stored ownerPk instead. No
  // roster ever rides a frame — subscribers stay invisible to each other. A
  // chid shares the gid shape (16 random bytes, same validator); records are
  // disambiguated by store lookup, never by id shape.
  // `relay` = the subscriber's non-default home relay (the makeInviteCode
  // rule), so a federated owner deposits posts into the right mailbox.
  | { kind: 'csub'; chid: string; ts: number; relay?: string; cor?: 1 } // subscribe: possession of the channel code IS admission
  // Owner → subscriber: confirmed + authoritative meta (higher epoch wins, like
  // ginvite) + the owner's welcome line, which the subscriber inserts as the
  // channel's first message (their client supplies a standard line when the
  // owner set none). There is deliberately NO history backfill — what happened
  // before you joined stays with the people who were there. `recent` is the
  // retired backfill field: still accepted (a v1.403-era owner may send it)
  // but never emitted and never inserted. fitCwelcome byte-budgets the frame
  // under the v1 ceiling (the avatar is the one sheddable weight).
  // `subs` (welcome + every post) = the subscriber count as of that frame, so
  // every subscriber's header can show it — refreshed at post cadence, which
  // is the only rhythm the channel has anyway.
  | { kind: 'cwelcome'; chid: string; name: string; epoch: number; ts: number; about?: string; avatar?: string; welcome?: string; subs?: number; recent?: { id: string; ts: number; text: string }[]; cor?: 1 }
  | { kind: 'cpost'; chid: string; id: string; ts: number; text: string; subs?: number }
  | { kind: 'cdel'; chid: string; id: string; ts: number } // owner retracts a post
  // A channel carries text and nothing else. `cfile-meta` (owner posts a photo
  // or file, v1.403–v1.484) is retired: no build emits it, and an owner still on
  // an old one hits the unknown-kind valve below, so the frame drops before it
  // can open an assembler. Its chunks then have nothing to attach to and age out
  // of the orphan buffer, exactly as they already did under Zen. Deliberately
  // NOT re-used for anything else — a stale owner must keep missing, not collide.
  // Silent delivery ack — plumbing, never rendered, no read variant ever:
  // without it an owner's out-row never leaves 'sent' and the sent-sweep would
  // re-deposit every post to every subscriber daily for 30 days.
  | { kind: 'cack'; chid: string; ids: string[] }
  | { kind: 'cunsub'; chid: string; ts: number }
  | { kind: 'cbye'; chid: string; ts: number; reason?: 'removed' | 'closed' | 'full' }
  // --- 1:1 calls (WebRTC audio/video) -----------------------------------------
  // Signaling only; DTLS-SRTP media flows phone-to-phone (or via coturn), never
  // through the relay. `call-offer` carries NO SDP — it's a privacy-safe ring
  // (re-sent every 2s for the ring window); real SDP/ICE ride `call-sig` after
  // the callee accepts, so a declined ring discloses zero network info.
  // `emergency` marks a Carrier Emergency Call (rings through Zen Mode, caller
  // re-rings up to 3 windows). Additive: an old build rebuilds the offer
  // without it and rings normally. NEVER a new relay call enum — the old
  // server's push branch matches `call:'ring'` literally.
  | { kind: 'call-offer'; call: string; mode: 'audio' | 'video'; emergency?: true }
  | { kind: 'call-ring'; call: string } // callee's device is ringing (offer ack) — caller shows "Ringing…"
  | { kind: 'call-accept'; call: string }
  | { kind: 'call-sig'; call: string; sig: string } // JSON RtcSignal {t:'sdp'|'ice', ...}
  | { kind: 'call-end'; call: string; reason: string } // hangup | decline | busy | cancel | answered — taken on another device (loose; old builds treat unknowns as a plain end, which also stops their ring)
  | { kind: 'call-log'; call: string; ts: number; mode: 'audio' | 'video'; outcome: string; emergency?: true } // e.g. 'missed'; emergency = red row for an offline callee
  // --- group calls (audio-only full mesh) -------------------------------------
  // Membership is soft state: a call exists (per observer) while someone beats
  // `gcall-here` for it. `ring:true` beats (starter, for the ring window) fire
  // the existing call push. Media legs are pairwise CallMedia; SDP/ICE ride
  // `gcall-sig`. Same group-blind fanout as gmsg — the relay never sees a gid.
  | { kind: 'gcall-here'; gid: string; call: string; startTs: number; mode: string; ring?: true }
  | { kind: 'gcall-leave'; gid: string; call: string; reason: string } // leave | decline | busy (loose)
  | { kind: 'gcall-sig'; gid: string; call: string; sig: string }
  | { kind: 'gcall-log'; gid: string; call: string; startTs: number; mode: string; outcome: string }
  // --- Claude Remote (a headless "bridge" peer = a Claude Code agent) ----------
  // The bridge advertises caps:['cc'] in its hello; the owner then drops TASKS as
  // ordinary `msg` frames (so custody/receipts/push are unchanged) and the bridge
  // replies with `msg` frames too. These three kinds carry only presence-grade
  // state + a structured question, never task content — and every one is
  // additive, so a build without them just drops the frame (forward-compatible).
  //
  // `a-status` (bridge→owner, volatile like typing): a live snapshot of the
  // agent — current state, model, the model menu, and the task queue.
  // `project`/`branch` (optional) name the worktree this agent runs in;
  // `mode` = permission mode ('default'|'plan'|'auto'|'bypass'|…; 'bypass' is
  // the host's bypassPermissions — the full name is 17 chars, one over the
  // loose-enum cap, and a dropped field read as "asks before risky" for an
  // agent that never asks), `effort` = reasoning effort.
  // `progress` = how chatty the agent is ('all' forwards every note, 'final'
  // reports only the result — the live card streams either way).
  | { kind: 'a-status'; ts: number; state: string; model: string; models: string[]; queue: { id: string; title: string; state: string }[]; recent?: { title: string; ok: boolean; at: number }[]; project?: string; branch?: string; mode?: string; effort?: string; progress?: string; bg?: number }
  // `a-ctl` (owner→bridge): switch the model / permission mode / reasoning
  // effort, cancel a task (id or 'all'), reorder a queued task (`move` it to
  // index `to` among the queued), promote a queued task into the RUNNING one
  // (`steer` — its text is injected into the live turn), rewrite a queued
  // task's prompt (`retext`), or ask for a fresh status. `ts` lets the bridge
  // ignore a mailbox-stale cancel.
  | { kind: 'a-ctl'; ts: number; model?: string; cancel?: string; sync?: true; mode?: string; effort?: string; progress?: string; move?: { id: string; to: number }; steer?: string; retext?: { id: string; text: string } }
  // `a-ask` (bridge→owner): a structured question that upgrades the plain
  // numbered-options `msg` (which carries the push) into tappable option chips.
  // `msgId` ties it to that companion message; the owner answers with a `msg`.
  | { kind: 'a-ask'; ask: string; msgId: string; questions: { q: string; header?: string; multi?: boolean; options: { label: string; desc?: string }[] }[] }
  // --- Claude Remote host layer (one Mac = a HOST of many agents) --------------
  // A host advertises caps:['cc','host'] and, over the owner channel, announces
  // its fleet + projects (`a-host`) and a project's resumable sessions
  // (`a-sessions`); the owner asks it to spawn/attach (`a-spawn`), close
  // (`a-close`), or list sessions (`a-list`). Each spawned agent is its own
  // identity/contact and speaks the ordinary a-status/a-ctl/a-ask/msg protocol.
  // A project's `ws` (optional) = how many Conductor workspaces the desktop
  // holds for it (live + archived) — the phone offers "Open a workspace" only
  // when there is something to browse. Absent = no Conductor on this Mac (or a
  // bridge that predates it); the phone just doesn't offer the door.
  | { kind: 'a-host'; ts: number; agents: { pk: string; name: string; state: string; project?: string; branch?: string }[]; projects: { name: string; ws?: number }[] }
  | { kind: 'a-sessions'; project: string; sessions: { id: string; title: string; branch?: string; updatedAt: number }[] }
  // `attach` = continue a Claude Code session by id; `ws` = open a Conductor
  // WORKSPACE by registry id (the host adopts it as an agent — runtime +
  // transcript backfill — or revives it if it was archived, or simply
  // re-announces if it is already mirrored). Exactly one of the two, or neither
  // (a fresh worktree). Additive: an old host ignores `ws` and spawns fresh —
  // which is why the phone only offers the door when the host's roster named
  // a workspace count (see a-host).
  // `mode`/`progress` seed the new agent's settings at birth (the same loose
  // strings a-ctl moves later): picked on the phone's setup sheet, so an agent
  // starts as "full access, just the result" without a follow-up control frame
  // racing its first task. Absent = the Mac's config defaults, as ever.
  | { kind: 'a-spawn'; ts: number; project: string; branch?: string; attach?: string; ws?: string; mode?: string; progress?: string }
  // `a-ws-req` (owner→HOST) → `a-ws` (host→owner): BROWSE the desktop's
  // Conductor workspaces for a project — the sidebar, on demand — so a Mac
  // with hundreds of workspaces need not mirror every one as an agent (the
  // roster carries the ones someone is working in; the rest wait here). Rows
  // are the most recently touched first, live before archived, capped at
  // MAX_HOST_WS with `total` saying how many there really are. `agent` names
  // the pk of the agent already mirroring this workspace (the phone opens that
  // chat instead of asking for a second one); `state` is a loose enum like
  // a-status ('live' | 'archived' today). Volatile both ways: the phone
  // re-asks when its sheet opens. `error` = the honest reason there is no list.
  | { kind: 'a-ws-req'; ts: number; project: string }
  | { kind: 'a-ws'; ts: number; project: string; total: number; ws: { id: string; name: string; state: string; branch?: string; updatedAt?: number; agent?: string }[]; error?: string }
  // `archive:true` = Conductor-style archive: the host stops the agent and
  // removes its worktree but KEEPS the record (and flips the Conductor
  // workspace to archived) — the phone keeps the chat in its Archived folder.
  | { kind: 'a-close'; ts: number; pk: string; archive?: true }
  // `a-revive` (owner→host): bring an ARCHIVED agent back — the mirror image of
  // a-close{archive}. The host un-parks the record (flipping the Conductor
  // workspace back to live / re-adding the worktree) and re-announces the
  // roster, which un-parks the phone's chat.
  | { kind: 'a-revive'; ts: number; pk: string }
  // `a-img` (owner→agent): one slice of an attached image, mailboxed like a
  // message. Small images ride whole (total 1); bigger ones split across a few
  // frames and the bridge reassembles by (id, seq). The image joins the NEXT
  // task's prompt as a real vision block — the agent SEES the screenshot. The
  // phone renders its own local copy as a normal outgoing photo bubble, so
  // this lane carries bytes, not presentation.
  | { kind: 'a-img'; id: string; ts: number; seq: number; total: number; mime: string; data: string; name?: string }
  | { kind: 'a-list'; project: string }
  // agent→owner, once, after attaching to an existing session: the recent
  // transcript (chunked oldest-first; `off`/`total` place each chunk), so the
  // phone chat opens with the same conversation the desktop already had.
  | { kind: 'a-hist'; sid: string; off: number; total: number; entries: { role: string; text: string; ts: number }[] }
  // `a-live` (agent→owner, volatile like a-status): a SNAPSHOT of the running
  // turn — the streaming tail of the assistant's current text, the recent tool
  // calls (each one line, oldest first), and the todo list. Snapshot rather
  // than delta so a dropped frame costs nothing and the newest one always wins;
  // `task` names the task it belongs to, and its absence means nothing is live
  // (the phone clears its card). States are loose enums, like a-status.
  // `started` (ts) lets the phone tick elapsed locally; `eta` = the bridge's
  // remaining-time estimate in ms AS OF this frame's ts (the phone counts it
  // down between frames). Both optional — absent means "don't show".
  // A tool's `since` (ts) is when THAT call started, sent only while it is
  // still running: a test suite or a build holds one tool open for minutes with
  // nothing else moving, and the phone ticks its own clock from this so the
  // chat can say "still running" instead of looking finished.
  | { kind: 'a-live'; ts: number; task?: string; text?: string; thinking?: string; tools?: { name: string; line: string; state: string; since?: number }[]; todos?: { text: string; state: string }[]; started?: number; eta?: number }
  // `a-diff-req` (owner→agent) → `a-diff` (agent→owner): the agent worktree's
  // changes against its branch base — Conductor's diff panel over the wire.
  // Volatile both ways: the phone re-requests when its sheet opens, so neither
  // side mailboxes stale diffs. The sender clamps patches to keep the whole
  // frame inside a v1 frame; `patch` absent = stat-only (budget ran out or
  // binary), `more` counts files dropped past the list cap, `clean` = no
  // changes at all.
  | { kind: 'a-diff-req'; ts: number }
  | { kind: 'a-diff'; ts: number; base?: string; files: { path: string; plus: number; minus: number; patch?: string; binary?: true }[]; more?: number; clean?: true }
  // `a-usage-req` (owner→HOST) → `a-usage` (host→owner): the Claude plan's
  // usage meters, the way claude.ai's dashboard shows them — one row per
  // rolling window (5h / 7d / per-model buckets when the plan has them), each
  // a percentage plus when it resets. Volatile both ways; the Mac reads it
  // from the Claude Code login it already holds. `error` = couldn't read
  // (logged out, endpoint changed) — an honest line instead of stale bars.
  | { kind: 'a-usage-req'; ts: number }
  | { kind: 'a-usage'; ts: number; windows: { key: string; label: string; pct: number; resetsAt?: number }[]; error?: string }
  // `a-auth-req` (owner→HOST) → `a-auth` (host→owner): which Claude account the
  // Mac is signed into and the saved ones it can switch to. Volatile both ways
  // (the phone re-asks when its sheet opens). `a-auth-ctl` (owner→HOST) drives
  // it: switch/remove name a saved account by email; `add` starts a headless
  // `claude auth login` whose sign-in URL comes back in `url` (pending:'add' —
  // opened in the PHONE's browser), and the code that page shows returns via
  // op:'code'. Credentials never cross the wire — emails and plan names only.
  // `busy` = agents mid-task (they finish on the old account); `err`/`note` =
  // the last op's honest outcome.
  | { kind: 'a-auth-req'; ts: number }
  | { kind: 'a-auth-ctl'; ts: number; op: 'switch' | 'add' | 'code' | 'cancel' | 'remove'; email?: string; code?: string }
  | { kind: 'a-auth'; ts: number; profiles: { email: string; sub?: string }[]; active?: string; org?: string; busy?: number; pending?: 'add'; url?: string; err?: string; note?: string }
  // `a-ci-req` (owner→HOST) → `a-ci` (host→owner): the SHIP BOARD — one row per
  // branch in flight, from "the gate is running" to "it's live", plus how long
  // that trip usually takes. The Mac reads it from the GitHub CLI it already has
  // (nothing here is Carrier's own state), so `error` carries the honest reason
  // when it can't — a signed-out `gh` is a sentence, never an empty board.
  // Volatile both ways: the phone asks when its panel opens and re-asks while it
  // watches. `state`/`tier`/job `state` are LOOSE enums like a-status — a lane
  // this phone doesn't know renders neutral instead of dropping the row.
  // `runners` answers the other half of the question — WHERE the gate runs and
  // whether those machines are up. Optional, so a bridge that predates it simply
  // omits the card; a repo with no self-hosted runners never fills it.
  // `a-ci-ctl` (owner→HOST) acts on one row: cancel the run, re-run its failed
  // jobs (the flake path), or flip whether the Mac pings the phone when a gate
  // lands. ORDER AND REMOVAL ARE NOT HERE — they're the phone's own view state
  // (see ciboard.ts): a board arranged on one phone is not a fact about the Mac.
  | { kind: 'a-ci-req'; ts: number }
  | { kind: 'a-ci-ctl'; ts: number; op: 'cancel' | 'rerun' | 'notify' | 'auto'; key?: string; on?: boolean }
  // `a-prefs` (owner→HOST): how this owner wants to be woken, persisted on the
  // Mac and applied to every agent it runs, present and future. `wake` false =
  // the Settings "Agent notifications" switch is off: results, questions and
  // delivered files still land (mailboxed like anything else) but ride WITHOUT
  // the push flag, so no banner ever leaves the relay — the phone-side SW mute
  // can only ever soften a wake to a silent banner (Apple revokes a push that
  // shows nothing), and the only true off switch is the sender not asking for
  // a wake at all. Re-asserted by the phone when it sees a host's roster, so a
  // Mac paired later (or one that lost its state) converges without a toggle.
  | { kind: 'a-prefs'; ts: number; wake: boolean }
  // `auto` mirrors the Mac's gate-babysitter switch (keep a red gate retrying)
  | { kind: 'a-ci'; ts: number; runs: CiRun[]; stats?: CiStats; runners?: CiRunner[]; notify?: boolean; auto?: boolean; error?: string }
  // --- multidevice (dark until the md fleet flip; see devices.ts) ---------------
  // One account = the identity key (the primary device's key, unchanged) plus
  // linked devices, each its own keypair/relay account. The roster below is the
  // ONLY thing that ties them together, and it travels E2E — the relay never
  // learns devices exist. Every kind here is additive: old builds drop them.
  //
  // `dev-list` (primary → each contact + own devices): the authoritative roster
  // of my linked-device pks (the identity pk is implicit device 0 and never
  // listed). Higher epoch wins, like ginvite. Trusted only when it arrives
  // crypto-authenticated FROM the identity pk itself over a ratcheted (v2)
  // channel — enforced by the receiver in net.ts, never here.
  | { kind: 'dev-list'; epoch: number; devices: { pk: string; name?: string; at?: number }[] }
  // `dev-sync` (my devices only): keeps devices mirrored. `op` discriminates and
  // an unknown op drops the frame (null), so this family grows without new kinds.
  // `peer` is the conversation: a contact pk or a group gid.
  | { kind: 'dev-sync'; op: 'echo'; ts: number; peer: string; inner: Inner } // a message I sent elsewhere
  | { kind: 'dev-sync'; op: 'act'; ts: number; peer: string; inner: Inner } // a CONTACT's act (react/edit/del/nopv) that reached this device — mirrored so my other devices converge even when the contact fanned to one of them only (the echo's twin for the other person's acts; `peer` = the conversation it landed in)
  | { kind: 'dev-sync'; op: 'read'; ts: number; peer: string; ids: string[]; upto?: number; clr?: true; rt?: string[] } // I read these elsewhere; `upto` = max message ts read (a watermark that survives the mailbox race where a read beats its message). `clr` marks the read that left NOTHING unread anywhere: net.ts restates the last read with it, and relayFrame turns it into the relay's lock-screen clear wake for my other devices (the sibling's apply is an idempotent repeat either way). `rt` (v1.713) is the PER-CHAT twin: the opaque clear tags (cleartag.ts) of the chats this read covered, which relayFrame hands the relay as the `clrt` hint — the sibling's SW takes exactly those chats' rows off its bundle, the relay learns only a random string
  | { kind: 'dev-sync'; op: 'clearkey'; ts: number; key: string } // the account's clear-tag secret (cleartag.ts), primary → linked devices: minted once, mirrored on link and re-sent by the device-online repair. v2-only from the identity pk, like the roster
  | { kind: 'dev-sync'; op: 'receipt'; ts: number; peer: string; from: string; ids: string[]; status: 'delivered' | 'read' } // a contact's ack/read advanced one of MY outbound rows on another of my devices — converge this device's copy, so "Read"/"Delivered" agrees across my devices even when the contact's no-retry receipt reached only one of them. `peer` = contact pk (1:1) | gid (group); `from` = the contact/member the receipt is FROM (the deliv key for a group row)
  | { kind: 'dev-sync'; op: 'contact-add'; ts: number; peer: string; name: string; caps?: string[] }
  | { kind: 'dev-sync'; op: 'contact-del'; ts: number; peer: string }
  | { kind: 'dev-sync'; op: 'mute'; ts: number; peer: string; muted: boolean } // muted a chat elsewhere; `peer` = contact pk | gid
  | { kind: 'dev-sync'; op: 'hidden'; ts: number; peer: string; chat: boolean; note: boolean } // one chat's two VIEW flags as a snapshot: `chat` = archived out of the Chats list (⋯ → Archive chat / Settings → Archived), `note` = its note hidden from the Notes list. Authored on ANY device (syncs both ways) and re-sent by the primary's device-online repair; `ts` is the chat's own `hiddenAt` clock, never the send time, so the receiver's last-writer-wins can't be beaten by a replay. `peer` = contact pk | gid | chid
  // The WHOLE blocklist, not one pk — absence has to mean "not blocked", or a
  // device that missed an UNblock could never converge (an add-only op can only
  // ever grow). Sent on every change and re-gossiped when a device comes back.
  | { kind: 'dev-sync'; op: 'blocklist'; ts: number; pks: string[] }
  | { kind: 'dev-sync'; op: 'cor'; ts: number; on: boolean } // toggled Carrier Onion Routing on/off elsewhere
  | { kind: 'dev-sync'; op: 'read-receipts'; ts: number; on: boolean } // toggled read receipts on/off elsewhere (account-level preference; syncs both ways so my devices agree on what "Read" means)
  // My WHOLE disappearing-messages config (global ttl seconds with 0 = off,
  // apply-to mode, and every per-chat override; a chat absent from `chats` has
  // no override). Full snapshot like `blocklist` — absence must clear, or a
  // device that missed a change could never converge. LWW by `ts` on apply;
  // sent on every change, re-gossiped when a device comes back, and seeded by
  // the link snapshot's settings/contacts.
  | { kind: 'dev-sync'; op: 'dis'; ts: number; ttl: number; mode: 'all' | 'pick'; chats: { peer: string; ttl: number }[] }
  // My WHOLE Work Mode config: the master switch, every work-flagged chat id
  // (contact pk / gid / chid — a chat absent from `ids` is not work), the manual
  // Feierabend override and the work-hours schedule. Full snapshot + LWW by `ts`
  // (the `dis` shape, for the same convergence reason). `fbOn` is tri-state on
  // purpose (see Settings.workFbOn); absent optional = clear that field.
  | { kind: 'dev-sync'; op: 'work'; ts: number; on: boolean; ids: string[]; fbOn?: boolean; fbAt?: number; schedOn?: boolean; schedDays?: number[]; schedStart?: string; schedEnd?: string }
  // My WHOLE Mr. Translate config (my writing language + every per-chat
  // destination; a chat absent from `chats` has translation off). Full
  // snapshot + LWW by `ts`, exactly the `dis` shape and for the same reason:
  // absence must clear or a device that missed a turn-off never converges.
  // `readLang` and `rxChats` are the receive side, and both are PRESENCE-GATED
  // rather than full-snapshot: absent means the sibling's build predates them,
  // not "clear it". They deliberately do not fold into `chats`, whose validator
  // hard-requires `to` and whose apply overwrites wholesale — an older device
  // echoing its snapshot back would silently wipe every declared source
  // language on this one.
  | { kind: 'dev-sync'; op: 'xlate'; ts: number; myLang?: string; chats: { peer: string; to: string }[]; readLang?: string; rxChats?: { peer: string; said?: string; off?: true }[] }
  | { kind: 'dev-sync'; op: 'group-state'; ts: number; gid: string; pending?: boolean; removed?: boolean } // I accepted (pending:false) / left (removed:true) a group elsewhere
  | { kind: 'dev-sync'; op: 'group'; ts: number; gid: string; name: string; members: string[]; admin: string; epoch: number; pending?: boolean; removed?: boolean; avatar?: string; cor?: true } // full roster gossip, primary → linked device on its return (heals a lost one-shot ginvite mirror)
  // The full channel record, primary → linked device (one-shot on change AND in
  // the reconnect gossip — its own standing repair, like op:'group'). Epoch is
  // the LWW clock. `subscribers`/`subRelays` ride only for a channel I OWN;
  // `homeRelay` is the owner's relay from the join code (subscriber side).
  // A channel's `muted` deliberately does NOT ride here — op:'mute' owns it
  // (peer = chid), and a record mirror carrying it would clobber that LWW.
  | { kind: 'dev-sync'; op: 'channel'; ts: number; chid: string; name: string; ownerPk: string; epoch: number; about?: string; avatar?: string; welcome?: string; subCount?: number; subscribers?: string[]; subRelays?: Record<string, string>; homeRelay?: string; pending?: boolean; removed?: boolean; removedReason?: 'removed' | 'closed' | 'full' }
  // One incoming channel post, subscriber primary → its linked devices (posts
  // arrive on the subscribing account pk only — the owner knows no dev-lists).
  // One-shot, idempotent by post id; a missed mirror heals through the history
  // gap repair below (op:'hist'), like every other content mirror.
  | { kind: 'dev-sync'; op: 'channel-post'; ts: number; chid: string; post: { id: string; ts: number; text: string } }
  | { kind: 'dev-sync'; op: 'contact-profile'; ts: number; peer: string; name: string; avatar?: string; status?: StatusLine; bio?: string; link?: string; zen?: true; fb?: true; knk?: true; caps?: string[]; seen?: number } // a contact's public profile as the primary last heard it — their hello lands only where THEY sent it. `seen` = the sender's stored last-seen (ms), so a linked device converges on the primary's value instead of guessing its own. `knk` mirrors the contact's COR-notifications opt-in so any device can knock
  | { kind: 'dev-sync'; op: 'contact-devices'; ts: number; peer: string; epoch: number; devices: { pk: string; name?: string; at?: number }[] } // a contact's linked-device roster as the PRIMARY last applied it. Their `dev-list` is v2-only and a linked device can never complete a ratchet with them (mayContentSend blocks its dr-ack), so their roster reaches my devices ONLY through here — without it my laptop cannot attribute that contact's device frames and mints an unhealable "Unknown" chat. Same shape and epoch rule as `dev-list`; the receiver re-runs the full applyDevList guard locally.
  | { kind: 'dev-sync'; op: 'contact-override'; ts: number; peer: string; nickname?: string; avatar?: string } // MY local override of a contact (custom name + custom photo) — authored on ANY device, so it syncs BOTH ways (unlike contact-profile). Full snapshot: an absent field means that override is cleared. `avatar` = the custom photo → the receiver's `customAvatar`.
  | { kind: 'dev-sync'; op: 'profile'; ts: number; name: string; avatar?: string; status?: StatusLine; zen?: true; relay?: string }
  // A private note (notes.ts doc JSON, or '' = the note was emptied/deleted),
  // last-writer-wins by updatedAt. `id` is the note's subject: a contact pk, a
  // gid, or the account identity pk (the self note). Attachment BYTES never ride
  // this frame — blocks carry fid+meta and the sibling pulls them through the
  // ordinary file-req chunk machinery.
  //
  // `bo` ("built on") is the stamp of the version the SENDER last received from a
  // sibling — its `StoredNote.baseAt`. A receiver whose own stamp equals it
  // knows the sender built on exactly what it holds and fast-forwards; one that
  // has edited since merges the two against the version they shared instead of
  // letting the newer stamp replace the older doc whole. Optional: absent from
  // a sender that never received (or an older build), and ignored by one.
  | { kind: 'dev-sync'; op: 'note'; ts: number; id: string; doc: string; updatedAt: number; bo?: number }
  // One slice (i of n) of a doc too big for a frame — same id + updatedAt on
  // every slice, joined in order on arrival and then applied exactly like
  // `note`. NOTE_PART_BYTES sizes a slice, NOTE_PARTS_MAX bounds the count.
  // Old builds drop the op unread (the digest repair re-offers once they update).
  | { kind: 'dev-sync'; op: 'note-part'; ts: number; id: string; updatedAt: number; i: number; n: number; doc: string; bo?: number }
  // The notes' standing repair: every note's subject + the updatedAt
  // this device holds for it, offered to a sibling on its return / on a fresh
  // ratchet. The receiver pushes (op:'note') whatever it holds newer and answers
  // with a digest of just what it holds older or not at all (`at: 0`), which
  // the first side then pushes — two hops, no third op. Authored on ANY device
  // (notes are), v2-only like `note`. Old builds drop the op unread.
  | { kind: 'dev-sync'; op: 'note-digest'; ts: number; notes: NoteDigestEntry[] }
  // Message-history gap repair between my own devices — the standing repair for
  // every content mirror (echoes, contact fan-outs) that is otherwise a one-shot
  // deposit: evicted from a mailbox (7d TTL, cap pressure) or dropped on a
  // decrypt failure, a message would be missing on one device FOREVER while the
  // other holds it. On device-online each side digests its recent window
  // (op:'hist', chunked by `seq`), the receiver diffs against its own DB and
  // requests what it lacks (op:'hist-req'), and the holder answers with row
  // snapshots (op:'hist-fill'). Deterministic exclusions, mirrored on BOTH
  // sides: sys rows (local decorations), call rows (`call.` ids outlive the
  // wire id cap; their echo remains the carrier), unopened inbound view-once
  // (single-surface until revealed). Tombstoned rows fill as tombstones and
  // deleted ids ride `del`, so a fill can never resurrect a deleted message.
  | { kind: 'dev-sync'; op: 'hist'; ts: number; seq: number; convos: HistConvoDigest[]; ask?: 1 }
  | { kind: 'dev-sync'; op: 'hist-req'; ts: number; convo: string; ids: string[] }
  | { kind: 'dev-sync'; op: 'hist-fill'; ts: number; convo: string; rows: HistRow[] }
  // Chats deleted on one of my devices, with WHEN — the account-level tombstone
  // behind the repair above. `contact-del` already mirrors the deletion, but it
  // is a one-shot with no standing repair: a sibling that was offline past the
  // mailbox TTL keeps the whole conversation, and refills it the moment the
  // person writes again and re-mints the contact. This op carries the watermark
  // instead of the removal, so it is safe to re-gossip on every device-online
  // (it empties history up to `at` and never touches the contact or anything
  // newer), which is what makes the delete converge. Old builds drop the op and
  // keep today's one-shot behaviour.
  | { kind: 'dev-sync'; op: 'wiped'; ts: number; convos: { convo: string; at: number }[] }
  | { kind: 'dev-sync'; op: 'unlink'; ts: number } // linked device detached itself
  // Best-effort remote wipe, primary → a revoked device. `epoch` must exceed the
  // receiver's roster epoch so a replayed wipe can't kill a re-linked device.
  | { kind: 'dev-wipe'; epoch: number }
  // Pairing bootstrap, primary → joining device: echoes the one-time `token`
  // from the link-code the new device displayed (proof the user pasted it on
  // the primary — a stranger who saw the code can't forge this without also
  // holding the primary's key), plus the account the device is joining.
  | { kind: 'dev-link-offer'; token: string; identityPk: string; name: string; avatar?: string }
  // History-snapshot transfer header/progress (primary → joining device). The
  // snapshot rides the ordinary chunk machinery under `fid` but must NEVER
  // render as a chat message, hence not file-meta. `have` acks progress.
  // `fk` = the snapshot's per-file key root (chunks sealed like file-meta.fk,
  // key = deriveFileKey(fk, devicePk)); optional + whitelisted, exactly the
  // file-meta contract. Safe to add post-PR1: no client ever produced this
  // kind before the linking flow shipped, so no old validator meets it.
  | { kind: 'dev-snap-meta'; fid: string; size: number; chunks: number; msgs: number; fk?: string }
  | { kind: 'dev-snap-ack'; fid: string; have: number }

  // Carrier Connect (WhatsApp onboarding bridge) control channel. The app's
  // Settings "Connect WhatsApp" flow speaks these to the always-on bot over E2E,
  // so a tester links their OWN WhatsApp from Settings — never a visible bot
  // chat: app→bot link/reply/enable/status/unlink, bot→app code/linked/state/
  // error. op-discriminated like dev-sync; an unknown op drops (forward-compat).
  | { kind: 'wa-ctl'; op: 'link'; phone: string } //   app→bot: link this E.164 number
  | { kind: 'wa-ctl'; op: 'reply'; text: string } //   app→bot: set the auto-reply text
  | { kind: 'wa-ctl'; op: 'enable'; on: boolean } //   app→bot: auto-reply on/off
  | { kind: 'wa-ctl'; op: 'status' } //                app→bot: request a state snapshot
  | { kind: 'wa-ctl'; op: 'unlink' } //                app→bot: log WhatsApp out + stop
  | { kind: 'wa-ctl'; op: 'code'; code: string } //    bot→app: pairing code to enter in WhatsApp
  | { kind: 'wa-ctl'; op: 'linked' } //                bot→app: WhatsApp connected
  | { kind: 'wa-ctl'; op: 'state'; linked: boolean; enabled: boolean; phone?: string; reply?: string } // bot→app: snapshot
  | { kind: 'wa-ctl'; op: 'error'; code: string; message: string } // bot→app: cooldown / bad-number / logged-out…

/** Most inclusive [start, end] ranges one file-req may carry. */
export const MAX_REQ_RANGES = 256

/** Longest disappearing-message ttl a frame may carry (seconds) — a validator
 *  cap, far above the UI's presets, so future presets never need a bump. */
export const MAX_DIS_TTL_S = 90 * 24 * 3600

/** Inner → wire bytes (the plaintext that a v1 seal or v2 ratchet encrypts). */
export function serializeInner(inner: Inner): Uint8Array {
  return utf8Encode(JSON.stringify(inner))
}

/** Which frames wake an OFFLINE recipient via the relay's blind push: real
 *  messages/files, plus a Zen `zen-watch/back` ping — which the relay can't tell
 *  apart from a message (same contentless "New message" wake). Pure + exported
 *  so the transport's push decision is pinned by a unit test. */
export function pushForFrame(inner: Inner): boolean {
  // guard-req wakes the guardian: an ask nobody sees is a child stuck waiting
  // (the fallback is the local PIN, which defeats the point of the link).
  // guard-resp does NOT — the child's device is in hand, watching for it.
  return inner.kind === 'msg' || inner.kind === 'file-meta' || inner.kind === 'guard-req' || (inner.kind === 'zen-watch' && inner.op === 'back')
}

/** A roster's device array, shared by `dev-list` and its own-device mirror
 *  `dev-sync op:'contact-devices'` — the mirror must never validate looser than
 *  the frame it mirrors. A corrupt entry throws (a roster must never half-apply);
 *  junk OPTIONAL fields drop like a hello's avatar/caps. */
function parseDevices(raw: unknown): { pk: string; name?: string; at?: number }[] {
  if (!Array.isArray(raw) || raw.length > MAX_DEVICES) throw new ProtocolError('bad dev-list')
  const seen = new Set<string>()
  return raw.map((e) => {
    const d = e as Record<string, unknown>
    const pk = d['pk']
    if (!isPk(pk) || seen.has(pk)) throw new ProtocolError('bad dev-list entry')
    seen.add(pk)
    const name = isText(d['name'], MAX_DEV_NAME) ? d['name'] : undefined
    const at = isTs(d['at']) ? d['at'] : undefined
    return { pk, ...(name ? { name } : {}), ...(at ? { at } : {}) }
  })
}

/** Decrypted plaintext bytes → validated Inner (or null for an unknown kind).
 *  Throws ProtocolError on malformed JSON/shape. Used by both transports after
 *  their respective decryption (v1 crypto_box open, v2 ratchet decrypt+unpad). */
export function parseInner(plain: Uint8Array): Inner | null {
  let raw: unknown
  try {
    raw = JSON.parse(utf8Decode(plain))
  } catch {
    throw new ProtocolError('inner payload is not JSON')
  }
  return validateInner(raw)
}

/** A wire envelope, parsed WITHOUT any key — so the receiver can read the frame
 *  version and (for v2) the session id + DR header before deciding how to open
 *  it. Throws ProtocolError on anything malformed or an unknown version. */
export type ParsedEnvelope =
  | { v: 1; nonce: Uint8Array; cipher: Uint8Array }
  | { v: 2; sid: Uint8Array; rpk: Uint8Array; pn: number; n: number; cipher: Uint8Array }

export function parseEnvelope(rawText: string): ParsedEnvelope {
  if (rawText.length > MAX_FRAME_V2) throw new ProtocolError('frame too large')
  let envelope: unknown
  try {
    envelope = JSON.parse(rawText)
  } catch {
    throw new ProtocolError('frame is not JSON')
  }
  if (typeof envelope !== 'object' || envelope === null) throw new ProtocolError('bad frame shape')
  const e = envelope as Record<string, unknown>
  if (e['v'] === 1) {
    if (typeof e['n'] !== 'string' || typeof e['c'] !== 'string') throw new ProtocolError('bad frame shape')
    const nonce = fromB64u(e['n'])
    if (nonce.length !== NONCE_BYTES) throw new ProtocolError('bad nonce')
    return { v: 1, nonce, cipher: fromB64u(e['c']) }
  }
  if (e['v'] === 2) {
    if (typeof e['sid'] !== 'string' || typeof e['rpk'] !== 'string' || typeof e['c'] !== 'string') {
      throw new ProtocolError('bad v2 frame')
    }
    const pn = e['pn']
    const n = e['n']
    if (!Number.isInteger(pn) || !Number.isInteger(n) || (pn as number) < 0 || (n as number) < 0) {
      throw new ProtocolError('bad v2 header')
    }
    if ((pn as number) > MAX_MSG_NUM || (n as number) > MAX_MSG_NUM) throw new ProtocolError('bad v2 header')
    const sid = fromB64u(e['sid'])
    const rpk = fromB64u(e['rpk'])
    if (sid.length !== SID_BYTES || rpk.length !== PK_BYTES) throw new ProtocolError('bad v2 header')
    return { v: 2, sid, rpk, pn: pn as number, n: n as number, cipher: fromB64u(e['c']) }
  }
  throw new ProtocolError('unknown frame version')
}

/** v1 JSON frame: {v:1, n:<b64u nonce>, c:<b64u crypto_box ciphertext>}. */
export function encodeFrame(inner: Inner, theirPk: Uint8Array, mySk: Uint8Array): string {
  const { nonce, cipher } = seal(serializeInner(inner), theirPk, mySk)
  return JSON.stringify({ v: 1, n: toB64u(nonce), c: toB64u(cipher) })
}

/** v2 JSON frame: {v:2, sid, rpk, pn, n, c}. The ratchet produced `header`+
 *  `cipher`; this only frames them (no keys involved). */
export function encodeEnvelopeV2(sid: Uint8Array, rpk: Uint8Array, pn: number, n: number, cipher: Uint8Array): string {
  return JSON.stringify({ v: 2, sid: toB64u(sid), rpk: toB64u(rpk), pn, n, c: toB64u(cipher) })
}

/**
 * v1 decode: returns the decrypted inner message, or null for a valid frame of
 * an unknown kind (forward compatibility: drop, don't crash). Throws
 * ProtocolError on a v2 frame (a v1-only build cannot read it) or on anything
 * malformed, and CryptoError on a forged/tampered one.
 */
export function decodeFrame(rawText: string, theirPk: Uint8Array, mySk: Uint8Array): Inner | null {
  if (rawText.length > MAX_FRAME) throw new ProtocolError('frame too large')
  const env = parseEnvelope(rawText)
  if (env.v !== 1) throw new ProtocolError('not a v1 frame')
  return parseInner(open(env.nonce, env.cipher, theirPk, mySk))
}

/** Whitelist-rebuild a msg/gmsg link preview. A bad `url` (or none) drops the
 *  whole preview; a bad optional field drops just that field — the message
 *  itself always survives (mirrors the hello avatar handling, never a throw). */
/** The `ptn` heal hint: a positive integer counter, junk drops the FIELD (never
 *  the frame — old senders omit it, and a hostile value can only harm the
 *  sender's own delivery axis anyway; the fold in cormode.ts clamps again). */
function validPtn(raw: unknown): number | undefined {
  return typeof raw === 'number' && Number.isInteger(raw) && raw > 0 && raw <= 2 ** 31 ? raw : undefined
}
/** `ptc` = the per-message pickup-tag counter THIS message was minted under
 *  (msg/file-meta, sealed like the rest). It lets the recipient advance its
 *  receive window whatever road the message took (a floor deposit, a re-drive
 *  under a fresh tag, a carrier), where before only a carrier hand-over under
 *  the window's own tag could — the wedge behind "their messages never arrive"
 *  once a hole opened. Zero is a valid counter here (the first message of an
 *  axis); junk drops the field. */
function validPtc(raw: unknown): number | undefined {
  return typeof raw === 'number' && Number.isInteger(raw) && raw >= 0 && raw <= 2 ** 31 ? raw : undefined
}

function validPreview(raw: unknown): LinkPreview | undefined {
  if (typeof raw !== 'object' || raw === null) return undefined
  const p = raw as Record<string, unknown>
  const url = p['url']
  if (typeof url !== 'string' || !/^https?:\/\//i.test(url) || url.length > MAX_PREVIEW_URL) return undefined
  const str = (v: unknown, max: number): string | undefined => (typeof v === 'string' && v.length > 0 && v.length <= max ? v : undefined)
  const title = str(p['title'], MAX_PREVIEW_TITLE)
  const desc = str(p['desc'], MAX_PREVIEW_DESC)
  const site = str(p['site'], MAX_PREVIEW_SITE)
  const img =
    typeof p['img'] === 'string' && p['img'].startsWith('data:image/') && p['img'].length <= MAX_PREVIEW_IMG ? p['img'] : undefined
  return { url, ...(title ? { title } : {}), ...(desc ? { desc } : {}), ...(site ? { site } : {}), ...(img ? { img } : {}) }
}

/** Whitelist-rebuild a shared contact card's face. A data URL under the cap or
 *  nothing — junk drops the field, never the message (the preview/avatar
 *  contract). The card falls back to the blank circle it draws today. */
function validFace(raw: unknown): string | undefined {
  return typeof raw === 'string' && raw.startsWith('data:image/') && raw.length <= MAX_SHARE_FACE ? raw : undefined
}

/** Whitelist-rebuild a hello's status. Junk (wrong shape, over-long or empty
 *  text, a window that never ran) drops the field, never the hello — the same
 *  contract as avatar/caps/gid. Whitespace collapses so a multi-line paste
 *  can't stretch the pinned banner. */
function validStatus(raw: unknown): StatusLine | undefined {
  if (typeof raw !== 'object' || raw === null) return undefined
  const s = raw as Record<string, unknown>
  if (typeof s['text'] !== 'string' || s['text'].length > MAX_STATUS_TEXT * 2) return undefined
  const text = s['text'].replace(/\s+/g, ' ').trim()
  if (!text || text.length > MAX_STATUS_TEXT) return undefined
  if (!isTs(s['at']) || !isTs(s['until']) || s['until'] <= s['at']) return undefined
  return { text, at: s['at'], until: s['until'], ...(s['mute'] === true ? { mute: true as const } : {}) }
}

/** A relay share/invite code as it may ride the hello: bearer b64url, ≤64. */
export function validShareCode(raw: unknown): string | undefined {
  return typeof raw === 'string' && /^[A-Za-z0-9_-]{1,64}$/.test(raw) ? raw : undefined
}

/** Whitelist-rebuild a federation home-relay URL — the `wss://` (or `ws://` for
 *  local dev) endpoint a contact advertises so multi-homing can reach them on
 *  their OWN relay. Junk drops the field, never the frame (same contract as
 *  avatar/caps). Length-capped; normalized through `URL` so an exact string
 *  match decides "same relay as me" both sides run through this. */
export function validRelayUrl(raw: unknown): string | undefined {
  if (typeof raw !== 'string' || raw.length < 6 || raw.length > 256) return undefined
  try {
    const u = new URL(raw)
    if (u.protocol !== 'wss:' && u.protocol !== 'ws:') return undefined
    return u.toString()
  } catch {
    return undefined
  }
}

/** Fallback switchboards one hello may advertise (`rdv`). Two on purpose:
 *  each is another party that sees the pair's opaque tags beside a guest IP,
 *  so the set stays as small as redundancy allows. */
export const RDV_MAX_ADVERT = 2
/** …except when a corn daemon endpoint rides along: a third slot exists so a
 *  household can advertise its machine AND keep two wss doors — an old build
 *  slices to two, which is why myRdv orders corn first and a wss beside it
 *  (the old app keeps one live door either way). */
export const RDV_MAX_WITH_CORN = 3

/** A rendezvous DAEMON endpoint as it may ride an rdv list: `corn:<nodeId>.<nodePk>`
 *  — the volunteer machine's session handle and its channel key, reachable for
 *  a sealed WebRTC introduction through any relay both sides can see. Distinct
 *  from a `wss:` switchboard entry: a corn endpoint is a machine you open a
 *  DIRECT channel to, so the caller must hold it to the accepted-contact trust
 *  rule (it only ever enters from a committed contact's hello or the user's
 *  own hand). Whitelist-rebuilt like everything else on the wire. */
export function validCornEndpoint(raw: unknown): string | undefined {
  if (typeof raw !== 'string' || raw.length > 160) return undefined
  const m = /^corn:([A-Za-z0-9_-]{8,64})\.([A-Za-z0-9_-]{32,64})$/.exec(raw)
  return m ? raw : undefined
}

/** Split a valid corn endpoint into its parts (call validCornEndpoint first). */
export function parseCornEndpoint(u: string): { nodeId: string; nodePk: string } | null {
  const m = /^corn:([A-Za-z0-9_-]{8,64})\.([A-Za-z0-9_-]{32,64})$/.exec(u)
  return m ? { nodeId: m[1]!, nodePk: m[2]! } : null
}

/** Whitelist-rebuild a hello's advertised fallback-switchboard list (`rdv`,
 *  multi-rendezvous): relay URLs and corn daemon endpoints, deduped, capped at
 *  RDV_MAX_ADVERT. Junk drops entries, never the frame; an empty result drops
 *  the field (absence = none advertised — full-snapshot like `relay`). A build
 *  from before the corn scheme drops those entries here, which is the graceful
 *  degrade: it keeps the wss fallbacks and never dials what it cannot speak. */
export function validRdvList(raw: unknown): string[] | undefined {
  if (!Array.isArray(raw)) return undefined
  const cap = Array.isArray(raw) && raw.some((v) => typeof v === 'string' && v.startsWith('corn:')) ? RDV_MAX_WITH_CORN : RDV_MAX_ADVERT
  const out: string[] = []
  for (const v of raw) {
    if (out.length >= cap) break
    const u = validRelayUrl(v) ?? validCornEndpoint(v)
    if (u && !out.includes(u)) out.push(u)
  }
  return out.length ? out : undefined
}

/** Volunteer STRANGER doors one hello may advertise (`rdvs`). Exactly the
 *  split floor's minimum: a message to these is fragments-or-wait, and two
 *  operator classes is the floor, so fewer than two doors could never take a
 *  message anyway — and more is more third parties seeing the pair's opaque
 *  tags for no added reachability. */
export const RDV_STRANGER_MAX = 2

/** Whitelist-rebuild a hello's advertised volunteer-door list (`rdvs`):
 *  corn endpoints ONLY, deduped, capped. Deliberately a separate field from
 *  `rdv` rather than a third ownness hint: builds v1.492–v1.506 dial any corn
 *  they see in `rdv` and rest a WHOLE copy there (they predate the hints), so
 *  a stranger's machine may never enter that field — an old sender must stay
 *  completely blind to these doors (validateInner strips unknown keys), which
 *  is the graceful degrade the transition rule asks for: old apps keep
 *  routing over relays, never over strangers. */
export function validDoorList(raw: unknown): string[] | undefined {
  if (!Array.isArray(raw)) return undefined
  const out: string[] = []
  for (const v of raw) {
    if (out.length >= RDV_STRANGER_MAX) break
    const u = validCornEndpoint(v)
    if (u && !out.includes(u)) out.push(u)
  }
  return out.length ? out : undefined
}

/** Whitelist-rebuild a hello's `rdvh` ownness hints, aligned index-for-index
 *  to `rdv`: 'o' = the advertiser's OWN machine (a whole copy may rest there —
 *  it is theirs), 'f' = a friend household (third-party custody: fragments
 *  only). Absent = all 'o', the legacy meaning every pre-hint build implied.
 *  Longer than the rdv list is clamped; junk letters fold to 'o' (the
 *  conservative read is the one that grants LESS third-party custody). */
export function validRdvHints(raw: unknown, rdvLen: number): ('o' | 'f')[] | undefined {
  if (!Array.isArray(raw) || rdvLen <= 0) return undefined
  const out: ('o' | 'f')[] = []
  for (let i = 0; i < rdvLen; i++) out.push(raw[i] === 'f' ? 'f' : 'o')
  return out.some((h) => h === 'f') ? out : undefined // all-'o' = the absent default; drop the field
}

/** Clean a public bio: collapse whitespace to single spaces, trim, cap at
 *  MAX_BIO. Empty ⇒ undefined (drops the field). Shared by the store setter and
 *  the wire validator so both ends agree. */
export function normalizeBio(raw: unknown): string | undefined {
  if (typeof raw !== 'string') return undefined
  const s = raw.replace(/\s+/g, ' ').trim().slice(0, MAX_BIO)
  return s || undefined
}

/** Clean + safety-check a public profile link. Keeps the user's spelling (a bare
 *  domain like `fanmoments.io` stays as typed, for display), but only returns it
 *  when it resolves to an http(s) URL with a dotted host — so a `javascript:` or
 *  junk value drops the field entirely. Shared by store, UI, and wire validator;
 *  `linkHref` below turns the stored value into something openable. */
export function normalizeProfileLink(raw: unknown): string | undefined {
  if (typeof raw !== 'string') return undefined
  const s = raw.trim()
  if (!s || s.length > MAX_LINK || /\s/.test(s)) return undefined
  try {
    const u = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(s) ? s : 'https://' + s)
    if ((u.protocol !== 'http:' && u.protocol !== 'https:') || !u.hostname.includes('.')) return undefined
    return s
  } catch {
    return undefined
  }
}

/** The openable https(s) URL for a stored profile link — prepends `https://`
 *  when the user typed a bare domain. Returns undefined if it isn't a valid
 *  link (so callers never open junk). */
export function linkHref(raw: string | undefined): string | undefined {
  if (!normalizeProfileLink(raw)) return undefined
  const s = (raw as string).trim()
  return /^[a-z][a-z0-9+.-]*:\/\//i.test(s) ? s : 'https://' + s
}

/** Whitelist-rebuild a file-meta's voice-memo trio. Junk drops each field, never
 *  the frame; `dur`/`peaks` only mean anything on a voice memo, so without a
 *  literal `voice: true` the whole trio drops. Shared by file-meta and
 *  gfile-meta so the two paths can never drift. */
function validVoice(o: Record<string, unknown>): { voice?: true; dur?: number; peaks?: string } {
  if (o['voice'] !== true) return {}
  const d = o['dur']
  const dur = typeof d === 'number' && Number.isFinite(d) && d > 0 && d <= MAX_VOICE_DUR ? d : undefined
  const p = o['peaks']
  const peaks = typeof p === 'string' && p.length > 0 && p.length <= MAX_VOICE_PEAKS_CHARS && /^[A-Za-z0-9_-]+$/.test(p) ? p : undefined
  return { voice: true as const, ...(dur !== undefined ? { dur } : {}), ...(peaks ? { peaks } : {}) }
}

/** Whitelist-rebuild one hist-fill row snapshot. Field caps mirror the live
 *  frames these rows replay (msg / file-meta); a junk row drops ALONE — one
 *  bad snapshot must not stall the other 63 rows' repair. A tombstone carries
 *  nothing but its identity (whatever a buggy sender attached, deleted content
 *  stays deleted), and a view-once row is rebuilt content-free (chip shape):
 *  the reveal path lives only where the original copy landed. */
function validHistRow(x: unknown): HistRow | null {
  if (typeof x !== 'object' || x === null) return null
  const o = x as Record<string, unknown>
  if (!isId(o['id']) || !isTs(o['ts'])) return null
  if (o['dir'] !== 'in' && o['dir'] !== 'out') return null
  if (o['kind'] !== 'text' && o['kind'] !== 'file') return null
  const base: HistRow = { id: o['id'], ts: o['ts'], dir: o['dir'], kind: o['kind'] }
  const sender = isPk(o['sender']) ? o['sender'] : undefined
  if (sender) base.sender = sender
  if (o['deleted'] === true) return { ...base, deleted: true }
  if (o['st'] === 'sent' || o['st'] === 'delivered' || o['st'] === 'read') base.st = o['st']
  if (isTs(o['expireAt'])) base.expireAt = o['expireAt']
  const once = o['once'] === true
  if (once) {
    base.once = true
    if (isTs(o['onceAt'])) base.onceAt = o['onceAt']
  }
  if (base.kind === 'file') {
    if (!isFid(o['fid'])) return null
    base.fid = o['fid']
    if (typeof o['name'] === 'string' && o['name'].length > 0) base.name = o['name'].slice(0, 200)
    if (typeof o['mime'] === 'string') base.mime = o['mime'].slice(0, 100)
    if (typeof o['size'] === 'number' && Number.isInteger(o['size']) && o['size'] >= 0 && o['size'] <= MAX_FILE_SIZE) base.size = o['size']
    if (isId(o['album'])) base.album = o['album']
    Object.assign(base, validVoice(o))
    if (o['sticker'] === true) base.sticker = true
    if (o['deferred'] === true) base.deferred = true
  }
  if (once) return base // chip shape: no text/preview/reply/reactions/fk
  if (base.kind === 'file' && isPk(o['fk'])) base.fk = o['fk'] // whitelist; an fkRoot shares a pk's 32-byte size
  if (typeof o['text'] === 'string' && o['text'].length > 0) base.text = o['text'].slice(0, MAX_TEXT)
  const orig = validOrig(o['orig'])
  if (orig) base.orig = orig
  if (isId(o['replyTo'])) base.replyTo = o['replyTo']
  const preview = validPreview(o['preview'])
  if (preview) base.preview = preview
  const face = validFace(o['face'])
  if (face) base.face = face
  if (isTs(o['edited'])) base.edited = o['edited']
  const rawReactions = o['reactions']
  if (typeof rawReactions === 'object' && rawReactions !== null && !Array.isArray(rawReactions)) {
    const reactions: Record<string, string> = {}
    let n = 0
    for (const [actor, emoji] of Object.entries(rawReactions)) {
      if (!isPk(actor) || typeof emoji !== 'string' || emoji.length === 0 || emoji.length > 16) continue
      reactions[actor] = emoji
      if (++n >= 64) break
    }
    if (n) base.reactions = reactions
  }
  return base
}

/** Whitelist-rebuild a msg/file-meta's disappearing pair. Junk drops each
 *  field, never the frame (the replyTo/fk contract); `once` must be a literal
 *  true. Shared by both kinds so the two paths can never drift. */
function validDisFields(o: Record<string, unknown>): { ttl?: number; once?: true } {
  const t = o['ttl']
  const ttl = typeof t === 'number' && Number.isInteger(t) && t > 0 && t <= MAX_DIS_TTL_S ? t : undefined
  return { ...(ttl !== undefined ? { ttl } : {}), ...(o['once'] === true ? { once: true as const } : {}) }
}

/** A short language tag ('de', 'en', 'pt-br', 'zh_hant' — Mozilla's registry
 *  uses underscore variants) — Mr. Translate's `orig.l`, destination settings,
 *  and the xlate dev-sync all speak this shape. */
export function isLangTag(x: unknown): x is string {
  return typeof x === 'string' && /^[a-z]{2,3}([-_][a-z0-9]{2,8})?$/i.test(x)
}

/** Whitelist-rebuild a translated message's `orig` (Mr. Translate). Junk drops
 *  the field, never the frame (the replyTo/fk contract). `t` capped at MAX_TEXT
 *  (senders clamp before building, so a drop here means a modified client);
 *  `l` = a short lowercase language tag ('de', 'pt-br'). Shared by msg/edit/
 *  gmsg/gedit and the hist-fill row so the paths can never drift. */
function validOrig(x: unknown): MsgOrig | undefined {
  if (typeof x !== 'object' || x === null) return undefined
  const o = x as Record<string, unknown>
  const t = o['t']
  const l = o['l']
  if (typeof t !== 'string' || t.length === 0 || t.length > MAX_TEXT) return undefined
  if (!isLangTag(l)) return undefined
  return { t, l: l.toLowerCase() }
}

/** Receiver-side policy for an announced status: clamp `at` to now (no
 *  future-dating), cap the remaining life at 24 h from RECEIPT (a modified
 *  client can't pin a forever status), and return undefined once expired —
 *  e.g. a hello that sat in the relay mailbox past the status's own clock. */
export function clampStatusLine(s: StatusLine | undefined, now: number): StatusLine | undefined {
  if (!s) return undefined
  const until = Math.min(s.until, now + STATUS_TTL_MS)
  if (until <= now) return undefined
  return { text: s.text, at: Math.min(s.at, now), until, ...(s.mute ? { mute: true as const } : {}) }
}

/** How far in the future a hello's mint stamp (`at`, the SENDER's wall clock)
 *  may run before the receiver stops believing it. The stamp orders hellos so
 *  a custody-delayed copy can't roll a profile back — but stored raw, ONE hello
 *  minted on a badly future-skewed clock out-orders every honest hello that
 *  follows, freezing the contact's profile, caps and PQ key forever (the
 *  hello-poisoning hole behind the v1.631 stale-ek session forks). */
export const HELLO_AT_SKEW_MAX_MS = 48 * 3_600_000

/** Receiver-side policy for the stored hello stamp: never persist a stamp more
 *  than the skew allowance ahead of OUR clock. A same-skewed sender's next
 *  hello clamps to the same value and still applies (the order guard is
 *  strictly-less-than). */
export function clampHelloAt(at: number, now: number): number {
  return Math.min(at, now + HELLO_AT_SKEW_MAX_MS)
}

/** True when a STORED hello stamp could not have been minted honestly — it sits
 *  beyond the skew allowance, i.e. it predates the clamp above (or the clock
 *  that minted it was insane). The order guard must ignore it, or the contact
 *  is frozen on a poisoned stamp forever. */
export function helloAtPoisoned(storedAt: number | undefined, now: number): boolean {
  return typeof storedAt === 'number' && storedAt > now + HELLO_AT_SKEW_MAX_MS
}

/** A content frame's stated conversation lane: absent (the ordinary chat),
 *  'cor' (the carrier-lane chat), or null for a lane this build has never heard
 *  of — the caller DROPS that frame (chat-del's valve) rather than file it where
 *  it does not belong. */
function validLane(o: Record<string, unknown>): 'cor' | undefined | null {
  if (o['lane'] === undefined) return undefined
  return o['lane'] === 'cor' ? 'cor' : null
}

function validateInner(raw: unknown): Inner | null {
  if (typeof raw !== 'object' || raw === null) throw new ProtocolError('bad inner shape')
  const o = raw as Record<string, unknown>
  switch (o['kind']) {
    case 'hello': {
      if (typeof o['name'] !== 'string' || o['name'].length > 64) throw new ProtocolError('bad hello')
      if (typeof o['pk'] !== 'string' || fromB64u(o['pk']).length !== 32) throw new ProtocolError('bad hello')
      const avatar =
        typeof o['avatar'] === 'string' && o['avatar'].startsWith('data:image/') && o['avatar'].length <= 60_000
          ? o['avatar']
          : undefined
      // Optional capability advertisement (e.g. ['g'] = supports group chat).
      // Unknown to old builds, which simply ignore it.
      const caps = Array.isArray(o['caps'])
        ? o['caps'].filter((c): c is string => typeof c === 'string' && c.length <= 8).slice(0, 24)
        : undefined
      // An invalid gid drops the field but keeps the hello (like avatar/caps).
      const gid = isGid(o['gid']) ? o['gid'] : undefined
      const status = validStatus(o['status'])
      // Federation: the home relay this contact wants to be reached on. Absent
      // (default users omit it) ⇒ the receiver treats them as being on its own
      // build's default relay. Old builds ignore the field entirely.
      const relay = validRelayUrl(o['relay'])
      // Contact sharing: the standing invite code for the sender's own relay
      // ("use mine") — a bearer string, only meaningful next to `relay`. Junk
      // drops the field, never the frame.
      const relayInvite = relay ? validShareCode(o['relayInvite']) : undefined
      // Multi-rendezvous: the fallback switchboards they listen on. Same
      // full-snapshot contract as `relay`; junk drops entries, never the frame.
      const rdv = validRdvList(o['rdv'])
      const rdvh = rdv ? validRdvHints(o['rdvh'], rdv.length) : undefined
      // Volunteer stranger doors (fragments-only lane) — a separate field so
      // pre-hint builds can never whole-copy to one. Full-snapshot like `rdv`.
      const rdvs = validDoorList(o['rdvs'])
      // Mint stamp (newest-wins): a hello that rides carrier custody can be
      // re-served days later by a slow holder, and without an order a stale
      // copy would roll a contact's rdv list back. Junk drops the field — an
      // unstamped hello sorts oldest, so legacy peers can never beat a stamped
      // one they follow.
      const at = typeof o['at'] === 'number' && Number.isFinite(o['at']) && o['at'] > 0 ? o['at'] : undefined
      // Public profile: a short bio + one link. Junk drops each field (never the
      // frame); absence is meaningful (full-snapshot clear), handled on apply.
      const bio = normalizeBio(o['bio'])
      const link = normalizeProfileLink(o['link'])
      // Admission wall: the per-contact token the sender hands me so my future
      // messages to them clear their relay (bearer string; junk drops the field).
      const admitTok = typeof o['admitTok'] === 'string' && o['admitTok'].length > 0 && o['admitTok'].length <= 64 ? o['admitTok'] : undefined
      // `fb` only ever qualifies `zen` — kept out on its own so a stray flag can
      // never paint a sunset over a contact who is simply reachable.
      // Post-quantum encapsulation key (ML-KEM-768). Field-presence IS the PQ
      // capability (the caps array is at its 16-slot ceiling). Junk drops the
      // field, never the frame; absence is a full-snapshot clear, handled on apply.
      const pqk = isB64uBytes(o['pqk'], PQ_EK_BYTES) ? (o['pqk'] as string) : undefined
      return { kind: 'hello', name: o['name'], pk: o['pk'], ...(at ? { at } : {}), ...(avatar ? { avatar } : {}), ...(caps ? { caps } : {}), ...(gid ? { gid } : {}), ...(status ? { status } : {}), ...(o['zen'] === true ? { zen: true as const } : {}), ...(o['zen'] === true && o['fb'] === true ? { fb: true as const } : {}), ...(o['knk'] === true ? { knk: true as const } : {}), ...(relay ? { relay } : {}), ...(relayInvite ? { relayInvite } : {}), ...(rdv ? { rdv } : {}), ...(rdvh ? { rdvh } : {}), ...(rdvs ? { rdvs } : {}), ...(bio ? { bio } : {}), ...(link ? { link } : {}), ...(admitTok ? { admitTok } : {}), ...(pqk ? { pqk } : {}) }
    }
    case 'msg': {
      if (!isId(o['id']) || !isTs(o['ts'])) throw new ProtocolError('bad msg')
      if (typeof o['text'] !== 'string' || o['text'].length === 0 || o['text'].length > MAX_TEXT) {
        throw new ProtocolError('bad msg text')
      }
      const replyTo = isId(o['replyTo']) ? o['replyTo'] : undefined // whitelist; junk is dropped
      const preview = validPreview(o['preview'])
      const face = validFace(o['face'])
      const via = isPk(o['via']) ? o['via'] : undefined // whitelist; junk is dropped
      const orig = validOrig(o['orig'])
      const tag = o['tag'] === 'plan' ? ('plan' as const) : undefined // whitelist; junk is dropped
      const ptn = validPtn(o['ptn'])
      const ptc = validPtc(o['ptc'])
      const lane = validLane(o)
      if (lane === null) return null // a lane this build can't file — drop, never misfile
      return { kind: 'msg', id: o['id'], ts: o['ts'], text: o['text'], ...(replyTo ? { replyTo } : {}), ...(preview ? { preview } : {}), ...(face ? { face } : {}), ...(via ? { via } : {}), ...(orig ? { orig } : {}), ...(tag ? { tag } : {}), ...(ptn !== undefined ? { ptn } : {}), ...(ptc !== undefined ? { ptc } : {}), ...validDisFields(o), ...(lane ? { lane } : {}) }
    }
    case 'edit': {
      if (!isId(o['id']) || !isTs(o['ts'])) throw new ProtocolError('bad edit')
      if (typeof o['text'] !== 'string' || o['text'].length === 0 || o['text'].length > MAX_TEXT) throw new ProtocolError('bad edit text')
      const via = isPk(o['via']) ? o['via'] : undefined
      const orig = validOrig(o['orig'])
      const lane = validLane(o)
      if (lane === null) return null
      return { kind: 'edit', id: o['id'], ts: o['ts'], text: o['text'], ...(via ? { via } : {}), ...(orig ? { orig } : {}), ...(lane ? { lane } : {}) }
    }
    case 'del': {
      if (!isId(o['id'])) throw new ProtocolError('bad del')
      const via = isPk(o['via']) ? o['via'] : undefined
      const lane = validLane(o)
      if (lane === null) return null
      const ts = isTs(o['ts']) ? o['ts'] : undefined
      return { kind: 'del', id: o['id'], ...(ts ? { ts } : {}), ...(via ? { via } : {}), ...(lane ? { lane } : {}) }
    }
    case 'nopv': {
      if (!isId(o['id'])) throw new ProtocolError('bad nopv')
      const lane = validLane(o)
      if (lane === null) return null
      return { kind: 'nopv', id: o['id'], ...(lane ? { lane } : {}) }
    }
    case 'react': {
      // emoji is a short opaque string ('' removes). Capped, not whitelisted, so
      // adding emoji to the picker later never needs a protocol bump.
      if (!isId(o['id'])) throw new ProtocolError('bad react')
      if (typeof o['emoji'] !== 'string' || o['emoji'].length > 16) throw new ProtocolError('bad react emoji')
      const via = isPk(o['via']) ? o['via'] : undefined
      const rts = isTs(o['ts']) ? o['ts'] : undefined // optional; junk drops the FIELD (old senders omit it)
      const lane = validLane(o)
      if (lane === null) return null
      return { kind: 'react', id: o['id'], emoji: o['emoji'], ...(rts !== undefined ? { ts: rts } : {}), ...(via ? { via } : {}), ...(lane ? { lane } : {}) }
    }
    case 'dis': {
      // ttl = 0 is meaningful ("I turned it off"), so the range check admits it.
      const ttl = o['ttl']
      if (typeof ttl !== 'number' || !Number.isInteger(ttl) || ttl < 0 || ttl > MAX_DIS_TTL_S) throw new ProtocolError('bad dis')
      if (!isTs(o['ts'])) throw new ProtocolError('bad dis')
      const via = isPk(o['via']) ? o['via'] : undefined
      const lane = validLane(o)
      if (lane === null) return null
      return { kind: 'dis', ttl, ts: o['ts'], ...(via ? { via } : {}), ...(lane ? { lane } : {}) }
    }
    case 'once-open': {
      if (!isId(o['id'])) throw new ProtocolError('bad once-open')
      const via = isPk(o['via']) ? o['via'] : undefined
      const lane = validLane(o)
      if (lane === null) return null
      return { kind: 'once-open', id: o['id'], ...(via ? { via } : {}), ...(lane ? { lane } : {}) }
    }
    case 'chat-del': {
      // No ids and no `via`: one conversation, named by `lane`, and nothing
      // downstream reads a device hint for a whole-chat wipe.
      if (!isTs(o['ts'])) throw new ProtocolError('bad chat-del')
      // A lane from a future version DROPS the frame (the intra-kind valve, as
      // for an unknown wa-ctl/zen-watch op) rather than degrading to the
      // ordinary chat: every other optional field here degrades because losing
      // it costs a nicety, and this one would empty the wrong conversation.
      if (o['lane'] !== undefined && o['lane'] !== 'cor') return null
      return { kind: 'chat-del', ts: o['ts'], ...(o['lane'] === 'cor' ? { lane: 'cor' as const } : {}) }
    }
    case 'guard-req': {
      if (!isId(o['id']) || !isTs(o['ts'])) throw new ProtocolError('bad guard-req')
      // An unknown `what` DROPS the frame (the intra-kind valve): a future ask
      // type rendered under the wrong words would have a parent approving
      // something they weren't shown.
      const what = o['what']
      if (what !== 'contact' && what !== 'link' && what !== 'reveal') return null
      if (typeof o['label'] !== 'string') throw new ProtocolError('bad guard-req label')
      // Receiver-clamped: the descriptor is a short line for a sheet, and a
      // sender that got creative must not be able to smuggle a transcript.
      return { kind: 'guard-req', id: o['id'], ts: o['ts'], what, label: o['label'].slice(0, MAX_GUARD_LABEL) }
    }
    case 'guard-resp': {
      if (!isId(o['id']) || !isTs(o['ts'])) throw new ProtocolError('bad guard-resp')
      if (typeof o['ok'] !== 'boolean') throw new ProtocolError('bad guard-resp ok')
      return { kind: 'guard-resp', id: o['id'], ts: o['ts'], ok: o['ok'] }
    }
    case 'once-again': {
      if (!isId(o['id'])) throw new ProtocolError('bad once-again')
      const via = isPk(o['via']) ? o['via'] : undefined
      const lane = validLane(o)
      if (lane === null) return null
      return { kind: 'once-again', id: o['id'], ...(via ? { via } : {}), ...(lane ? { lane } : {}) }
    }
    case 'ack':
    case 'read': {
      const ids = o['ids']
      if (!Array.isArray(ids) || ids.length === 0 || ids.length > 256 || !ids.every(isId)) {
        throw new ProtocolError('bad receipt')
      }
      // A receipt may carry `at` — when their device actually delivered (`ack`) or
      // they actually read (`read`) — so the receiver can keep last-seen consistent
      // with the "Delivered"/"Read" mark: a receipt PROVES activity at that moment,
      // and without it "Read 16:30" could sit beside "last seen hours ago" (plainly
      // impossible). Optional (older clients omit it); the receiver clamps it to
      // now, so a bogus future time can't fake recent activity.
      const at = typeof o['at'] === 'number' && o['at'] > 0 ? o['at'] : undefined
      const ptn = validPtn(o['ptn'])
      return { kind: o['kind'], ids: ids as string[], ...(at !== undefined ? { at } : {}), ...(ptn !== undefined ? { ptn } : {}) }
    }
    case 'typing': {
      if (typeof o['on'] !== 'boolean') throw new ProtocolError('bad typing')
      const lane = validLane(o)
      if (lane === null) return null
      return { kind: 'typing', on: o['on'], ...(lane ? { lane } : {}) }
    }
    case 'file-meta': {
      if (!isId(o['id']) || !isTs(o['ts']) || !isFid(o['fid'])) throw new ProtocolError('bad file-meta')
      if (typeof o['name'] !== 'string' || o['name'].length === 0 || o['name'].length > 200) {
        throw new ProtocolError('bad file name')
      }
      if (typeof o['mime'] !== 'string' || o['mime'].length > 100) throw new ProtocolError('bad file mime')
      if (typeof o['size'] !== 'number' || !Number.isInteger(o['size']) || o['size'] < 0 || o['size'] > MAX_FILE_SIZE) {
        throw new ProtocolError('file too large')
      }
      const chunks = o['chunks']
      if (typeof chunks !== 'number' || !Number.isInteger(chunks) || chunks < 1 || chunks > MAX_FILE_CHUNKS) {
        throw new ProtocolError('bad chunk count')
      }
      if (chunks !== chunkCount(o['size'])) throw new ProtocolError('chunk count mismatch')
      const via = isPk(o['via']) ? o['via'] : undefined
      const fk = isPk(o['fk']) ? o['fk'] : undefined // whitelist; an fkRoot shares a pk's 32-byte size
      const lane = validLane(o)
      if (lane === null) return null
      return {
        kind: 'file-meta',
        id: o['id'],
        ts: o['ts'],
        fid: o['fid'],
        name: o['name'],
        mime: o['mime'],
        size: o['size'],
        chunks,
        ...(via ? { via } : {}),
        ...(fk ? { fk } : {}),
        ...(isId(o['album']) ? { album: o['album'] as string } : {}), // whitelist; junk drops the field
        ...validVoice(o),
        ...(o['sticker'] === true ? { sticker: true as const } : {}), // whitelist; junk drops the field
        ...validDisFields(o),
        ...(validPtc(o['ptc']) !== undefined ? { ptc: validPtc(o['ptc']) } : {}),
        ...(lane ? { lane } : {}),
      }
    }
    case 'file-done': {
      if (!isFid(o['fid'])) throw new ProtocolError('bad file-done')
      return { kind: 'file-done', fid: o['fid'] }
    }
    case 'file-req': {
      // Receiver-driven repair: "resend me these chunk ranges" (inclusive).
      if (!isFid(o['fid'])) throw new ProtocolError('bad file-req')
      const need = o['need']
      if (!Array.isArray(need) || need.length === 0 || need.length > MAX_REQ_RANGES) {
        throw new ProtocolError('bad file-req ranges')
      }
      const ranges: [number, number][] = []
      for (const r of need) {
        if (!Array.isArray(r) || r.length !== 2) throw new ProtocolError('bad file-req range')
        const [a, b] = r as unknown[]
        if (
          typeof a !== 'number' || typeof b !== 'number' ||
          !Number.isInteger(a) || !Number.isInteger(b) ||
          a < 0 || b < a || b >= MAX_FILE_CHUNKS
        ) {
          throw new ProtocolError('bad file-req range')
        }
        ranges.push([a, b])
      }
      // Optional shared message id: an OWN-device pull passes it so a sibling can
      // serve a copy it stored under a different (per-device) fid. Whitelisted;
      // junk is dropped. Ignored unless the requester is one of my devices.
      const mid = isId(o['mid']) ? o['mid'] : undefined
      // Optional group id: with mid, lets ANY current member serve a group
      // file the original sender can't (multi-source repair) — the serving
      // side roster-checks the requester. Junk dropped; an old build strips it
      // and still serves by fid exactly as before.
      const gid = isGid(o['gid']) ? o['gid'] : undefined
      return { kind: 'file-req', fid: o['fid'], need: ranges, ...(mid ? { mid } : {}), ...(gid ? { gid } : {}) }
    }
    case 'file-gone': {
      if (!isFid(o['fid'])) throw new ProtocolError('bad file-gone')
      return { kind: 'file-gone', fid: o['fid'] }
    }
    case 'rtc': {
      // WebRTC signaling (SDP / ICE), carried E2E-encrypted so even the relay
      // never sees your network candidates.
      if (typeof o['sig'] !== 'string' || o['sig'].length === 0 || o['sig'].length > MAX_SIG) throw new ProtocolError('bad rtc')
      return { kind: 'rtc', sig: o['sig'] }
    }
    case 'bye':
      return { kind: 'bye' }
    case 'gone':
      return { kind: 'gone' }
    case 'seen': {
      if (typeof o['at'] !== 'number' || !Number.isFinite(o['at']) || o['at'] <= 0) throw new ProtocolError('bad seen')
      return { kind: 'seen', at: o['at'] }
    }
    case 'hi-avatar-req':
      return { kind: 'hi-avatar-req' }
    case 'hi-avatar': {
      // The high-res photo, sent on request — a data URL like the hello avatar but
      // far larger. Bounded so the sealed v2 frame stays under MAX_FRAME_V2; junk or
      // an over-cap payload drops the frame (a known kind, so throw, not null).
      if (typeof o['data'] !== 'string' || !o['data'].startsWith('data:image/') || o['data'].length > MAX_HIRES) {
        throw new ProtocolError('bad hi-avatar')
      }
      return { kind: 'hi-avatar', data: o['data'] }
    }
    case 'hi-avatar-meta': {
      // Header for a chunk-streamed profile photo. Bounded by its OWN ceiling
      // (MAX_AVATAR_BYTES), not MAX_FILE_SIZE: a profile photo that claims to be
      // a 100 MB file would have the receiver open an assembler for it, and this
      // lane answers no user gesture beyond opening a face.
      if (!isFid(o['fid'])) throw new ProtocolError('bad hi-avatar-meta')
      if (typeof o['size'] !== 'number' || !Number.isInteger(o['size']) || o['size'] < 1 || o['size'] > MAX_AVATAR_BYTES) {
        throw new ProtocolError('hi-avatar too large')
      }
      const achunks = o['chunks']
      if (typeof achunks !== 'number' || !Number.isInteger(achunks) || achunks < 1 || achunks > MAX_FILE_CHUNKS) {
        throw new ProtocolError('bad chunk count')
      }
      if (achunks !== chunkCount(o['size'])) throw new ProtocolError('chunk count mismatch')
      // A face tag is exactly what faceTag mints (12 bytes, b64url). Anything else
      // reads as absent — which an own device treats as "not my photo".
      const face = typeof o['face'] === 'string' && /^[A-Za-z0-9_-]{16}$/.test(o['face']) ? o['face'] : undefined
      return { kind: 'hi-avatar-meta', fid: o['fid'], size: o['size'], chunks: achunks, ...(face ? { face } : {}) }
    }
    case 'gmsg': {
      if (!isGid(o['gid']) || !isPk(o['sender']) || !isId(o['id']) || !isTs(o['ts'])) throw new ProtocolError('bad gmsg')
      if (typeof o['text'] !== 'string' || o['text'].length === 0 || o['text'].length > MAX_TEXT) {
        throw new ProtocolError('bad gmsg text')
      }
      const greplyTo = isId(o['replyTo']) ? o['replyTo'] : undefined
      const gpreview = validPreview(o['preview'])
      // Optional, and junk drops the FIELD rather than the frame — the same
      // contract replyTo/preview/caps follow. An older build never reads the key
      // at all (this validator is a whitelist rebuild), so a mention-carrying
      // message renders there exactly as it does today: plain text, no chip.
      const gface = validFace(o['face'])
      const gmentions = Array.isArray(o['mentions']) ? (o['mentions'] as unknown[]).filter(isPk).slice(0, MAX_MENTIONS) : undefined
      const gorig = validOrig(o['orig'])
      return { kind: 'gmsg', gid: o['gid'], sender: o['sender'], id: o['id'], ts: o['ts'], text: o['text'], ...(greplyTo ? { replyTo: greplyTo } : {}), ...(gpreview ? { preview: gpreview } : {}), ...(gface ? { face: gface } : {}), ...(gmentions?.length ? { mentions: gmentions } : {}), ...(gorig ? { orig: gorig } : {}) }
    }
    case 'gedit': {
      if (!isGid(o['gid']) || !isPk(o['sender']) || !isId(o['id']) || !isTs(o['ts'])) throw new ProtocolError('bad gedit')
      if (typeof o['text'] !== 'string' || o['text'].length === 0 || o['text'].length > MAX_TEXT) throw new ProtocolError('bad gedit text')
      const gorig = validOrig(o['orig'])
      return { kind: 'gedit', gid: o['gid'], sender: o['sender'], id: o['id'], ts: o['ts'], text: o['text'], ...(gorig ? { orig: gorig } : {}) }
    }
    case 'gdel': {
      if (!isGid(o['gid']) || !isPk(o['sender']) || !isId(o['id'])) throw new ProtocolError('bad gdel')
      return { kind: 'gdel', gid: o['gid'], sender: o['sender'], id: o['id'] }
    }
    case 'gnopv': {
      if (!isGid(o['gid']) || !isPk(o['sender']) || !isId(o['id'])) throw new ProtocolError('bad gnopv')
      return { kind: 'gnopv', gid: o['gid'], sender: o['sender'], id: o['id'] }
    }
    case 'ghist': {
      // The member-to-member control-act repair (C4). A junk ACT drops alone —
      // one malformed entry must not cost the group the rest of the repair
      // (the dis-chats contract) — but a malformed FRAME still throws, so a
      // bad gid/sender can never reach the group plane's trust gate.
      if (!isGid(o['gid']) || !isPk(o['sender'])) throw new ProtocolError('bad ghist')
      const raw = o['acts']
      if (!Array.isArray(raw) || raw.length > MAX_GROUP_ACTS) throw new ProtocolError('bad ghist acts')
      const acts: GroupAct[] = []
      for (const a of raw) {
        if (typeof a !== 'object' || a === null) continue
        const e = a as Record<string, unknown>
        if (!isId(e['id'])) continue
        // Tombstone outranks everything: a deleted row keeps no text or
        // reactions, so a frame claiming both is honoured as the delete only.
        if (e['del'] === true) {
          acts.push({ id: e['id'], del: true })
          continue
        }
        const edited = isTs(e['edited']) ? e['edited'] : undefined
        if (typeof e['text'] === 'string' && e['text'].length <= MAX_TEXT && edited !== undefined) {
          const aOrig = validOrig(e['orig'])
          acts.push({ id: e['id'], text: e['text'], edited, ...(aOrig ? { orig: aOrig } : {}) })
          continue
        }
        // '' is a REMOVED reaction and must survive the round trip, so this
        // tests the type rather than truthiness.
        if (typeof e['react'] === 'string' && e['react'].length <= 16) acts.push({ id: e['id'], react: e['react'] })
      }
      return { kind: 'ghist', gid: o['gid'], sender: o['sender'], acts }
    }
    case 'greact': {
      if (!isGid(o['gid']) || !isPk(o['sender']) || !isId(o['id'])) throw new ProtocolError('bad greact')
      if (typeof o['emoji'] !== 'string' || o['emoji'].length > 16) throw new ProtocolError('bad greact emoji')
      const gts = isTs(o['ts']) ? o['ts'] : undefined // optional, as on react
      return { kind: 'greact', gid: o['gid'], sender: o['sender'], id: o['id'], emoji: o['emoji'], ...(gts !== undefined ? { ts: gts } : {}) }
    }
    case 'gfile-meta': {
      if (!isGid(o['gid']) || !isPk(o['sender']) || !isId(o['id']) || !isTs(o['ts']) || !isFid(o['fid'])) {
        throw new ProtocolError('bad gfile-meta')
      }
      if (typeof o['name'] !== 'string' || o['name'].length === 0 || o['name'].length > 200) {
        throw new ProtocolError('bad file name')
      }
      if (typeof o['mime'] !== 'string' || o['mime'].length > 100) throw new ProtocolError('bad file mime')
      if (typeof o['size'] !== 'number' || !Number.isInteger(o['size']) || o['size'] < 0 || o['size'] > MAX_FILE_SIZE) {
        throw new ProtocolError('file too large')
      }
      const chunks = o['chunks']
      if (typeof chunks !== 'number' || !Number.isInteger(chunks) || chunks < 1 || chunks > MAX_FILE_CHUNKS) {
        throw new ProtocolError('bad chunk count')
      }
      if (chunks !== chunkCount(o['size'])) throw new ProtocolError('chunk count mismatch')
      const gfk = isPk(o['fk']) ? o['fk'] : undefined // whitelist; an fkRoot shares a pk's 32-byte size
      return {
        kind: 'gfile-meta',
        gid: o['gid'],
        sender: o['sender'],
        id: o['id'],
        ts: o['ts'],
        fid: o['fid'],
        name: o['name'],
        mime: o['mime'],
        size: o['size'],
        chunks,
        ...(gfk ? { fk: gfk } : {}),
        ...(isId(o['album']) ? { album: o['album'] as string } : {}), // whitelist; junk drops the field
        ...validVoice(o),
        ...(o['sticker'] === true ? { sticker: true as const } : {}), // whitelist; junk drops the field
      }
    }
    case 'gack':
    case 'gread': {
      if (!isGid(o['gid'])) throw new ProtocolError('bad group receipt')
      const ids = o['ids']
      if (!Array.isArray(ids) || ids.length === 0 || ids.length > 256 || !ids.every(isId)) {
        throw new ProtocolError('bad group receipt')
      }
      // `at` mirrors the 1:1 receipts: proof-of-activity for the member's
      // last-seen. Optional (older clients omit it); receiver clamps to now.
      if (typeof o['at'] === 'number' && o['at'] > 0) {
        return { kind: o['kind'], gid: o['gid'], ids: ids as string[], at: o['at'] }
      }
      return { kind: o['kind'], gid: o['gid'], ids: ids as string[] }
    }
    case 'gtyping': {
      if (!isGid(o['gid']) || typeof o['on'] !== 'boolean') throw new ProtocolError('bad gtyping')
      return { kind: 'gtyping', gid: o['gid'], on: o['on'] }
    }
    case 'ginvite': {
      if (!isGid(o['gid']) || !isPk(o['admin'])) throw new ProtocolError('bad ginvite')
      if (typeof o['name'] !== 'string' || o['name'].length === 0 || o['name'].length > 64) {
        throw new ProtocolError('bad group name')
      }
      const epoch = o['epoch']
      if (typeof epoch !== 'number' || !Number.isInteger(epoch) || epoch < 1) throw new ProtocolError('bad epoch')
      const members = o['members']
      if (!Array.isArray(members) || members.length < 1 || members.length > MAX_GROUP_MEMBERS || !members.every(isPk)) {
        throw new ProtocolError('bad members')
      }
      const gAvatar =
        typeof o['avatar'] === 'string' && o['avatar'].startsWith('data:image/') && o['avatar'].length <= 60_000 ? o['avatar'] : undefined
      // `cor` marks a COR GROUP — the group's own lane, set at creation and
      // immutable after (applyGinvite ignores it for a group it already holds).
      // An old build's validator strips the field and simply sees a normal
      // group, which it treats normally — it could not ride carriers anyway;
      // the roster gossip from an updated admin re-carries it after an update.
      return { kind: 'ginvite', gid: o['gid'], name: o['name'], members: members as string[], epoch, admin: o['admin'], ...(gAvatar ? { avatar: gAvatar } : {}), ...(o['cor'] === true ? { cor: true as const } : {}) }
    }
    case 'gleave': {
      if (!isGid(o['gid'])) throw new ProtocolError('bad gleave')
      return { kind: 'gleave', gid: o['gid'] }
    }
    case 'gbye': {
      if (!isGid(o['gid'])) throw new ProtocolError('bad gbye')
      return { kind: 'gbye', gid: o['gid'] }
    }
    case 'csub': {
      if (!isGid(o['chid']) || !isTs(o['ts'])) throw new ProtocolError('bad csub')
      const csubRelay = validRelayUrl(o['relay']) // junk drops the field, like hello's
      return { kind: 'csub', chid: o['chid'], ts: o['ts'], ...(csubRelay ? { relay: csubRelay } : {}), ...(o['cor'] === 1 ? { cor: 1 as const } : {}) }
    }
    case 'cwelcome': {
      if (!isGid(o['chid']) || !isTs(o['ts'])) throw new ProtocolError('bad cwelcome')
      if (typeof o['name'] !== 'string' || o['name'].length === 0 || o['name'].length > 64) {
        throw new ProtocolError('bad channel name')
      }
      const cEpoch = o['epoch']
      if (typeof cEpoch !== 'number' || !Number.isInteger(cEpoch) || cEpoch < 1) throw new ProtocolError('bad epoch')
      const cAbout =
        typeof o['about'] === 'string' && o['about'].length > 0 && o['about'].length <= MAX_CHANNEL_ABOUT ? o['about'] : undefined
      const cAvatar =
        typeof o['avatar'] === 'string' && o['avatar'].startsWith('data:image/') && o['avatar'].length <= 60_000 ? o['avatar'] : undefined
      const cWelcome = typeof o['welcome'] === 'string' && o['welcome'].length > 0 && o['welcome'].length <= MAX_TEXT ? o['welcome'] : undefined
      const cwSubs = isSubCount(o['subs']) ? o['subs'] : undefined
      // The retired backfill field, still whitelist-rebuilt entry by entry so a
      // v1.403-era frame stays valid — the receiver ignores it either way.
      let cRecent: { id: string; ts: number; text: string }[] | undefined
      if (Array.isArray(o['recent'])) {
        cRecent = []
        for (const e of o['recent'].slice(0, MAX_CWELCOME_RECENT)) {
          const r = e as Record<string, unknown>
          if (isId(r['id']) && isTs(r['ts']) && typeof r['text'] === 'string' && r['text'].length > 0 && r['text'].length <= MAX_TEXT) {
            cRecent.push({ id: r['id'], ts: r['ts'], text: r['text'] })
          }
        }
        if (cRecent.length === 0) cRecent = undefined
      }
      return { kind: 'cwelcome', chid: o['chid'], name: o['name'], epoch: cEpoch, ts: o['ts'], ...(cAbout ? { about: cAbout } : {}), ...(cAvatar ? { avatar: cAvatar } : {}), ...(cWelcome ? { welcome: cWelcome } : {}), ...(cwSubs !== undefined ? { subs: cwSubs } : {}), ...(cRecent ? { recent: cRecent } : {}), ...(o['cor'] === 1 ? { cor: 1 as const } : {}) }
    }
    case 'cpost': {
      if (!isGid(o['chid']) || !isId(o['id']) || !isTs(o['ts'])) throw new ProtocolError('bad cpost')
      if (typeof o['text'] !== 'string' || o['text'].length === 0 || o['text'].length > MAX_TEXT) {
        throw new ProtocolError('bad cpost text')
      }
      const cpSubs = isSubCount(o['subs']) ? o['subs'] : undefined
      return { kind: 'cpost', chid: o['chid'], id: o['id'], ts: o['ts'], text: o['text'], ...(cpSubs !== undefined ? { subs: cpSubs } : {}) }
    }
    case 'cdel': {
      if (!isGid(o['chid']) || !isId(o['id']) || !isTs(o['ts'])) throw new ProtocolError('bad cdel')
      return { kind: 'cdel', chid: o['chid'], id: o['id'], ts: o['ts'] }
    }
    // No 'cfile-meta' case: channels are text-only, and an old owner's file post
    // falls through to the unknown-kind drop rather than throwing. That matters —
    // a ProtocolError would leave the frame un-processable in the mailbox drain,
    // where a silent drop acks and clears it.
    case 'cack': {
      if (!isGid(o['chid'])) throw new ProtocolError('bad cack')
      const cIds = o['ids']
      if (!Array.isArray(cIds) || cIds.length === 0 || cIds.length > 256 || !cIds.every(isId)) {
        throw new ProtocolError('bad cack')
      }
      return { kind: 'cack', chid: o['chid'], ids: cIds as string[] }
    }
    case 'cunsub': {
      if (!isGid(o['chid']) || !isTs(o['ts'])) throw new ProtocolError('bad cunsub')
      return { kind: 'cunsub', chid: o['chid'], ts: o['ts'] }
    }
    case 'cbye': {
      if (!isGid(o['chid']) || !isTs(o['ts'])) throw new ProtocolError('bad cbye')
      const cReason = o['reason'] === 'removed' || o['reason'] === 'closed' || o['reason'] === 'full' ? o['reason'] : undefined
      return { kind: 'cbye', chid: o['chid'], ts: o['ts'], ...(cReason ? { reason: cReason } : {}) }
    }
    case 'call-offer': {
      if (!isId(o['call']) || (o['mode'] !== 'audio' && o['mode'] !== 'video')) throw new ProtocolError('bad call-offer')
      return { kind: 'call-offer', call: o['call'], mode: o['mode'], ...(o['emergency'] === true ? { emergency: true as const } : {}) }
    }
    case 'call-ring': {
      if (!isId(o['call'])) throw new ProtocolError('bad call-ring')
      return { kind: 'call-ring', call: o['call'] }
    }
    case 'call-accept': {
      if (!isId(o['call'])) throw new ProtocolError('bad call-accept')
      return { kind: 'call-accept', call: o['call'] }
    }
    case 'call-sig': {
      if (!isId(o['call'])) throw new ProtocolError('bad call-sig')
      if (typeof o['sig'] !== 'string' || o['sig'].length === 0 || o['sig'].length > MAX_SIG) throw new ProtocolError('bad call-sig')
      return { kind: 'call-sig', call: o['call'], sig: o['sig'] }
    }
    case 'call-end': {
      // `reason` enum is deliberately loose: an unknown reason still ends the
      // call (no ghost rings from a future client) — the handler maps it to hangup.
      if (!isId(o['call'])) throw new ProtocolError('bad call-end')
      if (typeof o['reason'] !== 'string' || o['reason'].length === 0 || o['reason'].length > 16) throw new ProtocolError('bad call-end')
      return { kind: 'call-end', call: o['call'], reason: o['reason'] }
    }
    case 'call-log': {
      if (!isId(o['call']) || !isTs(o['ts']) || (o['mode'] !== 'audio' && o['mode'] !== 'video')) throw new ProtocolError('bad call-log')
      if (typeof o['outcome'] !== 'string' || o['outcome'].length === 0 || o['outcome'].length > 16) throw new ProtocolError('bad call-log')
      return { kind: 'call-log', call: o['call'], ts: o['ts'], mode: o['mode'], outcome: o['outcome'], ...(o['emergency'] === true ? { emergency: true as const } : {}) }
    }
    // `mode`/`reason`/`outcome` stay loose (like call-end.reason): an unknown
    // value degrades gracefully instead of dropping a beat (= a phantom hangup).
    case 'gcall-here': {
      if (!isGid(o['gid']) || !isId(o['call']) || !isTs(o['startTs']) || !isLoose16(o['mode'])) throw new ProtocolError('bad gcall-here')
      if (o['ring'] !== undefined && o['ring'] !== true) throw new ProtocolError('bad gcall-here')
      return { kind: 'gcall-here', gid: o['gid'], call: o['call'], startTs: o['startTs'], mode: o['mode'], ...(o['ring'] === true ? { ring: true } : {}) }
    }
    case 'gcall-leave': {
      if (!isGid(o['gid']) || !isId(o['call']) || !isLoose16(o['reason'])) throw new ProtocolError('bad gcall-leave')
      return { kind: 'gcall-leave', gid: o['gid'], call: o['call'], reason: o['reason'] }
    }
    case 'gcall-sig': {
      if (!isGid(o['gid']) || !isId(o['call'])) throw new ProtocolError('bad gcall-sig')
      if (typeof o['sig'] !== 'string' || o['sig'].length === 0 || o['sig'].length > MAX_SIG) throw new ProtocolError('bad gcall-sig')
      return { kind: 'gcall-sig', gid: o['gid'], call: o['call'], sig: o['sig'] }
    }
    case 'gcall-log': {
      if (!isGid(o['gid']) || !isId(o['call']) || !isTs(o['startTs']) || !isLoose16(o['mode']) || !isLoose16(o['outcome'])) throw new ProtocolError('bad gcall-log')
      return { kind: 'gcall-log', gid: o['gid'], call: o['call'], startTs: o['startTs'], mode: o['mode'], outcome: o['outcome'] }
    }
    case 'a-status': {
      // A volatile agent snapshot. `state` is a loose enum (idle|busy|waiting
      // today) so a future state degrades gracefully instead of dropping the
      // beat. Malformed → throw; over-long optionals are clamped/trimmed.
      if (!isTs(o['ts']) || !isLoose16(o['state']) || !isModelName(o['model'])) throw new ProtocolError('bad a-status')
      const models = Array.isArray(o['models']) ? o['models'].filter(isModelName).slice(0, 16) : []
      const rawQueue = o['queue']
      if (!Array.isArray(rawQueue) || rawQueue.length > MAX_AGENT_QUEUE) throw new ProtocolError('bad a-status queue')
      const queue = rawQueue.map((e) => {
        const q = e as Record<string, unknown>
        if (!isId(q['id']) || !isLoose16(q['state'])) throw new ProtocolError('bad a-status task')
        if (typeof q['title'] !== 'string' || q['title'].length > 80) throw new ProtocolError('bad a-status title')
        return { id: q['id'], title: q['title'], state: q['state'] }
      })
      // The last few finished tasks (the row's "✓ shipped" line + the Mac
      // panel's Recent log). Malformed entries are DROPPED, not thrown — an
      // older phone meeting a newer bridge must keep its status beat.
      const rawRecent = Array.isArray(o['recent']) ? o['recent'].slice(0, 5) : []
      const recent = rawRecent.flatMap((e) => {
        const r = e as Record<string, unknown>
        if (typeof r['title'] !== 'string' || r['title'].length > 80 || typeof r['ok'] !== 'boolean' || !isTs(r['at'])) return []
        return [{ title: r['title'], ok: r['ok'], at: r['at'] as number }]
      })
      const sProject = isText(o['project'], 120) ? o['project'] : undefined
      const sBranch = isText(o['branch'], 120) ? o['branch'] : undefined
      const sMode = isLoose16(o['mode']) ? o['mode'] : undefined
      const sEffort = isLoose16(o['effort']) ? o['effort'] : undefined
      const sProgress = isLoose16(o['progress']) ? o['progress'] : undefined
      // Background tasks the agent's process is carrying (a gate watch, a long
      // build) — the state where the turn is over but the agent is still
      // watching something. Junk DROPS the field, never the frame: an old
      // bridge sends none and an old phone ignores it, and either way the
      // status beat itself has to survive.
      const bg = typeof o['bg'] === 'number' && Number.isInteger(o['bg']) && o['bg'] > 0 && o['bg'] <= 99 ? o['bg'] : undefined
      return { kind: 'a-status', ts: o['ts'], state: o['state'], model: o['model'], models, queue, ...(recent.length ? { recent } : {}), ...(sProject ? { project: sProject } : {}), ...(sBranch ? { branch: sBranch } : {}), ...(sMode ? { mode: sMode } : {}), ...(sEffort ? { effort: sEffort } : {}), ...(sProgress ? { progress: sProgress } : {}), ...(bg !== undefined ? { bg } : {}) }
    }
    case 'a-ctl': {
      if (!isTs(o['ts'])) throw new ProtocolError('bad a-ctl')
      const model = isModelName(o['model']) ? o['model'] : undefined
      const cancel = isId(o['cancel']) ? o['cancel'] : undefined // a task id, or 'all'
      const sync = o['sync'] === true ? (true as const) : undefined
      const mode = isLoose16(o['mode']) ? o['mode'] : undefined
      const effort = isLoose16(o['effort']) ? o['effort'] : undefined
      const progress = isLoose16(o['progress']) ? o['progress'] : undefined
      const steer = isId(o['steer']) ? o['steer'] : undefined
      let move: { id: string; to: number } | undefined
      if (o['move'] && typeof o['move'] === 'object') {
        const mv = o['move'] as Record<string, unknown>
        if (isId(mv['id']) && typeof mv['to'] === 'number' && Number.isInteger(mv['to']) && mv['to'] >= 0 && mv['to'] <= MAX_AGENT_QUEUE) move = { id: mv['id'], to: mv['to'] }
      }
      // Rewrite a QUEUED task's prompt in place — the phone's queue sheet edits
      // what a task will say before it runs. A junk field drops (the frame
      // survives), and an older bridge that doesn't know the verb simply leaves
      // the task as it was.
      let retext: { id: string; text: string } | undefined
      if (o['retext'] && typeof o['retext'] === 'object') {
        const rt = o['retext'] as Record<string, unknown>
        if (isId(rt['id']) && typeof rt['text'] === 'string' && rt['text'].length > 0 && rt['text'].length <= MAX_TEXT) retext = { id: rt['id'], text: rt['text'] }
      }
      if (!model && !cancel && !sync && !mode && !effort && !progress && !steer && !move && !retext) throw new ProtocolError('empty a-ctl')
      return { kind: 'a-ctl', ts: o['ts'], ...(model ? { model } : {}), ...(cancel ? { cancel } : {}), ...(sync ? { sync } : {}), ...(mode ? { mode } : {}), ...(effort ? { effort } : {}), ...(progress ? { progress } : {}), ...(move ? { move } : {}), ...(steer ? { steer } : {}), ...(retext ? { retext } : {}) }
    }
    case 'a-ask': {
      if (!isId(o['ask']) || !isId(o['msgId'])) throw new ProtocolError('bad a-ask')
      const qs = o['questions']
      if (!Array.isArray(qs) || qs.length < 1 || qs.length > MAX_AGENT_QUESTIONS) throw new ProtocolError('bad a-ask questions')
      const questions = qs.map((raw) => {
        const q = raw as Record<string, unknown>
        if (typeof q['q'] !== 'string' || q['q'].length === 0 || q['q'].length > 500) throw new ProtocolError('bad a-ask q')
        const header = typeof q['header'] === 'string' && q['header'].length > 0 && q['header'].length <= 16 ? q['header'] : undefined
        const opts = q['options']
        if (!Array.isArray(opts) || opts.length < 2 || opts.length > 8) throw new ProtocolError('bad a-ask options')
        const options = opts.map((o2) => {
          const c = o2 as Record<string, unknown>
          if (typeof c['label'] !== 'string' || c['label'].length === 0 || c['label'].length > 120) throw new ProtocolError('bad a-ask option')
          const desc = typeof c['desc'] === 'string' && c['desc'].length > 0 && c['desc'].length <= 250 ? c['desc'] : undefined
          return { label: c['label'], ...(desc ? { desc } : {}) }
        })
        const multi = q['multi'] === true ? (true as const) : undefined
        return { q: q['q'], ...(header ? { header } : {}), ...(multi ? { multi } : {}), options }
      })
      return { kind: 'a-ask', ask: o['ask'], msgId: o['msgId'], questions }
    }
    case 'a-host': {
      if (!isTs(o['ts'])) throw new ProtocolError('bad a-host')
      const rawAgents = o['agents']
      if (!Array.isArray(rawAgents) || rawAgents.length > MAX_HOST_AGENTS) throw new ProtocolError('bad a-host agents')
      const agents = rawAgents.map((e) => {
        const a = e as Record<string, unknown>
        if (!isPk(a['pk']) || !isText(a['name'], 64) || !isLoose16(a['state'])) throw new ProtocolError('bad a-host agent')
        const project = isText(a['project'], 120) ? a['project'] : undefined
        const branch = isText(a['branch'], 120) ? a['branch'] : undefined
        return { pk: a['pk'], name: a['name'], state: a['state'], ...(project ? { project } : {}), ...(branch ? { branch } : {}) }
      })
      const rawProjects = o['projects']
      if (!Array.isArray(rawProjects) || rawProjects.length > 64) throw new ProtocolError('bad a-host projects')
      const projects = rawProjects.map((e) => {
        const p = e as Record<string, unknown>
        if (!isText(p['name'], 64)) throw new ProtocolError('bad a-host project')
        // junk drops the count, never the project (old hosts send none at all)
        const ws = typeof p['ws'] === 'number' && Number.isInteger(p['ws']) && p['ws'] >= 0 && p['ws'] <= 100_000 ? p['ws'] : undefined
        return { name: p['name'], ...(ws !== undefined ? { ws } : {}) }
      })
      return { kind: 'a-host', ts: o['ts'], agents, projects }
    }
    case 'a-sessions': {
      if (!isText(o['project'], 64)) throw new ProtocolError('bad a-sessions')
      const raw = o['sessions']
      if (!Array.isArray(raw) || raw.length > MAX_HOST_SESSIONS) throw new ProtocolError('bad a-sessions list')
      const sessions = raw.map((e) => {
        const s = e as Record<string, unknown>
        if (!isText(s['id'], 64) || !isText(s['title'], 120) || !isTs(s['updatedAt'])) throw new ProtocolError('bad a-sessions item')
        const branch = isText(s['branch'], 120) ? s['branch'] : undefined
        return { id: s['id'], title: s['title'], updatedAt: s['updatedAt'], ...(branch ? { branch } : {}) }
      })
      return { kind: 'a-sessions', project: o['project'], sessions }
    }
    case 'a-spawn': {
      if (!isTs(o['ts']) || !isText(o['project'], 64)) throw new ProtocolError('bad a-spawn')
      const branch = isText(o['branch'], 120) ? o['branch'] : undefined
      const attach = isText(o['attach'], 64) ? o['attach'] : undefined
      const ws = isText(o['ws'], 64) ? o['ws'] : undefined
      const mode = isLoose16(o['mode']) ? o['mode'] : undefined
      const progress = isLoose16(o['progress']) ? o['progress'] : undefined
      return { kind: 'a-spawn', ts: o['ts'], project: o['project'], ...(branch ? { branch } : {}), ...(attach ? { attach } : {}), ...(ws ? { ws } : {}), ...(mode ? { mode } : {}), ...(progress ? { progress } : {}) }
    }
    case 'a-ws-req': {
      if (!isTs(o['ts']) || !isText(o['project'], 64)) throw new ProtocolError('bad a-ws-req')
      return { kind: 'a-ws-req', ts: o['ts'], project: o['project'] }
    }
    case 'a-ws': {
      if (!isTs(o['ts']) || !isText(o['project'], 64)) throw new ProtocolError('bad a-ws')
      const total = o['total']
      if (typeof total !== 'number' || !Number.isInteger(total) || total < 0 || total > 100_000) throw new ProtocolError('bad a-ws total')
      const raw = o['ws']
      if (!Array.isArray(raw) || raw.length > MAX_HOST_WS) throw new ProtocolError('bad a-ws list')
      const ws = raw.map((e) => {
        const w = e as Record<string, unknown>
        if (!isText(w['id'], 64) || !isText(w['name'], 64) || !isLoose16(w['state'])) throw new ProtocolError('bad a-ws item')
        const branch = isText(w['branch'], 120) ? w['branch'] : undefined
        const updatedAt = isTs(w['updatedAt']) ? w['updatedAt'] : undefined
        const agent = isPk(w['agent']) ? w['agent'] : undefined
        return { id: w['id'], name: w['name'], state: w['state'], ...(branch ? { branch } : {}), ...(updatedAt ? { updatedAt } : {}), ...(agent ? { agent } : {}) }
      })
      const error = isText(o['error'], 200) ? o['error'] : undefined
      return { kind: 'a-ws', ts: o['ts'], project: o['project'], total, ws, ...(error ? { error } : {}) }
    }
    case 'a-close': {
      if (!isTs(o['ts']) || !isPk(o['pk'])) throw new ProtocolError('bad a-close')
      const archive = o['archive'] === true ? (true as const) : undefined
      return { kind: 'a-close', ts: o['ts'], pk: o['pk'], ...(archive ? { archive } : {}) }
    }
    case 'a-revive': {
      if (!isTs(o['ts']) || !isPk(o['pk'])) throw new ProtocolError('bad a-revive')
      return { kind: 'a-revive', ts: o['ts'], pk: o['pk'] }
    }
    case 'a-img': {
      // One slice of an attached image. Only real image types (the bridge feeds
      // this straight to the model as a vision block); slice text and count are
      // hard-capped so a bad peer can't stream unbounded "image".
      if (!isId(o['id']) || !isTs(o['ts'])) throw new ProtocolError('bad a-img')
      const seq = o['seq']
      const total = o['total']
      if (typeof seq !== 'number' || typeof total !== 'number' || !Number.isInteger(seq) || !Number.isInteger(total)) throw new ProtocolError('bad a-img seq')
      if (total < 1 || total > MAX_IMG_SLICES || seq < 0 || seq >= total) throw new ProtocolError('bad a-img range')
      const mime = o['mime']
      if (mime !== 'image/jpeg' && mime !== 'image/png' && mime !== 'image/webp' && mime !== 'image/gif') throw new ProtocolError('bad a-img mime')
      if (typeof o['data'] !== 'string' || o['data'].length === 0 || o['data'].length > MAX_IMG_SLICE) throw new ProtocolError('bad a-img data')
      const iName = isText(o['name'], 120) ? o['name'] : undefined
      return { kind: 'a-img', id: o['id'], ts: o['ts'], seq, total, mime, data: o['data'], ...(iName ? { name: iName } : {}) }
    }
    case 'a-list': {
      if (!isText(o['project'], 64)) throw new ProtocolError('bad a-list')
      return { kind: 'a-list', project: o['project'] }
    }
    case 'dr-init': {
      if (!isSid(o['sid']) || !isPk(o['eph']) || !isPk(o['rpk'])) throw new ProtocolError('bad dr-init')
      // Hybrid PQ ciphertext (ML-KEM-768). Unlike hello.pqk, a PRESENT-but-junk
      // kct is frame-fatal: silently dropping it would derive a classical root on
      // one side and a hybrid root on the other — an undecryptable session. An
      // honest build never emits a malformed kct; an old build omits it entirely.
      if (o['kct'] !== undefined && !isB64uBytes(o['kct'], PQ_CT_BYTES)) throw new ProtocolError('bad dr-init kct')
      return { kind: 'dr-init', sid: o['sid'], eph: o['eph'], rpk: o['rpk'], ...(o['kct'] !== undefined ? { kct: o['kct'] as string } : {}) }
    }
    case 'dr-ack': {
      if (!isSid(o['sid'])) throw new ProtocolError('bad dr-ack')
      // pq:1 echo — the responder confirms it mixed the KEM secret. Whitelist: a
      // value other than 1 drops the field, so an old responder (no field) reads
      // as "classical" and the initiator falls back deterministically.
      // kc — the key-confirmation tag (16-byte MAC over the derived session key,
      // ratchet.ts confirmTag): the PROOF behind the pq claim. Optional both
      // ways: an old responder never sends it (its absent ack stays accepted —
      // the failure-streak heal covers unproven sessions), and an old initiator
      // strips it here without noticing. Malformed shapes drop the field rather
      // than the frame — a garbled proof must read as "no proof", never wedge
      // the handshake.
      const kc = isB64uBytes(o['kc'], 16) ? (o['kc'] as string) : undefined
      return { kind: 'dr-ack', sid: o['sid'], ...(o['pq'] === 1 ? { pq: 1 as const } : {}), ...(kc ? { kc } : {}) }
    }
    case 'dr-reset': {
      if (!isSid(o['sid'])) throw new ProtocolError('bad dr-reset')
      return { kind: 'dr-reset', sid: o['sid'] }
    }
    case 'a-hist': {
      if (!isText(o['sid'], 64)) throw new ProtocolError('bad a-hist sid')
      if (typeof o['off'] !== 'number' || !Number.isInteger(o['off']) || o['off'] < 0) throw new ProtocolError('bad a-hist off')
      // `total` is a running line, not a frame bound (entries stays ≤12): the
      // LIVE tail keeps counting up over a session's whole life, so the cap is
      // generous — it only exists so a garbage number can't parse as sane.
      if (typeof o['total'] !== 'number' || !Number.isInteger(o['total']) || o['total'] < 1 || o['total'] > 100_000) throw new ProtocolError('bad a-hist total')
      const rawEntries = o['entries']
      if (!Array.isArray(rawEntries) || rawEntries.length < 1 || rawEntries.length > MAX_HIST_ENTRIES) throw new ProtocolError('bad a-hist entries')
      const entries = rawEntries.map((raw) => {
        const e = raw as Record<string, unknown>
        if (!isLoose16(e['role']) || !isTs(e['ts'])) throw new ProtocolError('bad a-hist entry')
        if (typeof e['text'] !== 'string' || e['text'].length === 0 || e['text'].length > MAX_HIST_TEXT) throw new ProtocolError('bad a-hist text')
        return { role: e['role'], text: e['text'], ts: e['ts'] }
      })
      return { kind: 'a-hist', sid: o['sid'], off: o['off'], total: o['total'], entries }
    }
    case 'a-live': {
      if (!isTs(o['ts'])) throw new ProtocolError('bad a-live')
      const task = isId(o['task']) ? o['task'] : undefined
      const text = typeof o['text'] === 'string' && o['text'].length > 0 && o['text'].length <= MAX_LIVE_TEXT ? o['text'] : undefined
      const thinking = typeof o['thinking'] === 'string' && o['thinking'].length > 0 && o['thinking'].length <= MAX_LIVE_THINK ? o['thinking'] : undefined
      let tools: { name: string; line: string; state: string; since?: number }[] | undefined
      if (o['tools'] !== undefined) {
        const raw = o['tools']
        if (!Array.isArray(raw) || raw.length > MAX_LIVE_TOOLS) throw new ProtocolError('bad a-live tools')
        tools = raw.map((x) => {
          const t = x as Record<string, unknown>
          if (!isText(t['name'], 48) || !isText(t['line'], 200) || !isLoose16(t['state'])) throw new ProtocolError('bad a-live tool')
          // `since` is a hint, not a fact the card depends on: junk drops to
          // undefined (the line still renders) rather than failing the frame
          const since = isTs(t['since']) ? t['since'] : undefined
          return { name: t['name'], line: t['line'], state: t['state'], ...(since ? { since } : {}) }
        })
      }
      let todos: { text: string; state: string }[] | undefined
      if (o['todos'] !== undefined) {
        const raw = o['todos']
        if (!Array.isArray(raw) || raw.length > MAX_LIVE_TODOS) throw new ProtocolError('bad a-live todos')
        todos = raw.map((x) => {
          const t = x as Record<string, unknown>
          if (!isText(t['text'], 200) || !isLoose16(t['state'])) throw new ProtocolError('bad a-live todo')
          return { text: t['text'], state: t['state'] }
        })
      }
      const started = isTs(o['started']) ? o['started'] : undefined
      const eta = typeof o['eta'] === 'number' && Number.isFinite(o['eta']) && o['eta'] >= 0 && o['eta'] <= 7 * 86_400_000 ? o['eta'] : undefined
      return { kind: 'a-live', ts: o['ts'], ...(task ? { task } : {}), ...(text ? { text } : {}), ...(thinking ? { thinking } : {}), ...(tools ? { tools } : {}), ...(todos ? { todos } : {}), ...(started ? { started } : {}), ...(eta !== undefined ? { eta } : {}) }
    }
    case 'a-diff-req': {
      if (!isTs(o['ts'])) throw new ProtocolError('bad a-diff-req')
      return { kind: 'a-diff-req', ts: o['ts'] }
    }
    case 'a-usage-req': {
      if (!isTs(o['ts'])) throw new ProtocolError('bad a-usage-req')
      return { kind: 'a-usage-req', ts: o['ts'] }
    }
    case 'a-auth-req': {
      if (!isTs(o['ts'])) throw new ProtocolError('bad a-auth-req')
      return { kind: 'a-auth-req', ts: o['ts'] }
    }
    case 'a-auth-ctl': {
      if (!isTs(o['ts'])) throw new ProtocolError('bad a-auth-ctl')
      const op = o['op']
      if (op !== 'switch' && op !== 'add' && op !== 'code' && op !== 'cancel' && op !== 'remove') throw new ProtocolError('bad a-auth-ctl op')
      const email = isText(o['email'], 120) ? o['email'] : undefined
      const code = isText(o['code'], 600) ? o['code'] : undefined
      if ((op === 'switch' || op === 'remove') && !email) throw new ProtocolError('bad a-auth-ctl email')
      if (op === 'code' && !code) throw new ProtocolError('bad a-auth-ctl code')
      return { kind: 'a-auth-ctl', ts: o['ts'], op, ...(email ? { email } : {}), ...(code ? { code } : {}) }
    }
    case 'a-auth': {
      if (!isTs(o['ts'])) throw new ProtocolError('bad a-auth')
      const raw = o['profiles']
      if (!Array.isArray(raw) || raw.length > MAX_AUTH_PROFILES) throw new ProtocolError('bad a-auth profiles')
      const profiles = raw.map((x) => {
        const p = x as Record<string, unknown>
        if (!isText(p['email'], 120)) throw new ProtocolError('bad a-auth email')
        const sub = isText(p['sub'], 24) ? p['sub'] : undefined
        return { email: p['email'], ...(sub ? { sub } : {}) }
      })
      const active = isText(o['active'], 120) ? o['active'] : undefined
      const org = isText(o['org'], 120) ? o['org'] : undefined
      const busy = typeof o['busy'] === 'number' && Number.isInteger(o['busy']) && o['busy'] > 0 && o['busy'] <= MAX_HOST_AGENTS ? o['busy'] : undefined
      const pending = o['pending'] === 'add' ? ('add' as const) : undefined
      // the phone renders this as a tappable sign-in link — https or nothing
      const url = isText(o['url'], 900) && o['url'].startsWith('https://') ? o['url'] : undefined
      const err = isText(o['err'], 300) ? o['err'] : undefined
      const note = isText(o['note'], 300) ? o['note'] : undefined
      return { kind: 'a-auth', ts: o['ts'], profiles, ...(active ? { active } : {}), ...(org ? { org } : {}), ...(busy ? { busy } : {}), ...(pending ? { pending } : {}), ...(url ? { url } : {}), ...(err ? { err } : {}), ...(note ? { note } : {}) }
    }
    case 'a-ci-req': {
      if (!isTs(o['ts'])) throw new ProtocolError('bad a-ci-req')
      return { kind: 'a-ci-req', ts: o['ts'] }
    }
    case 'a-prefs': {
      if (!isTs(o['ts'])) throw new ProtocolError('bad a-prefs')
      if (typeof o['wake'] !== 'boolean') throw new ProtocolError('bad a-prefs wake')
      return { kind: 'a-prefs', ts: o['ts'], wake: o['wake'] }
    }
    case 'a-ci-ctl': {
      if (!isTs(o['ts'])) throw new ProtocolError('bad a-ci-ctl')
      const op = o['op']
      if (op !== 'cancel' && op !== 'rerun' && op !== 'notify' && op !== 'auto') throw new ProtocolError('bad a-ci-ctl op')
      const key = isText(o['key'], 200) ? o['key'] : undefined
      if ((op === 'cancel' || op === 'rerun') && !key) throw new ProtocolError('bad a-ci-ctl key')
      const on = typeof o['on'] === 'boolean' ? o['on'] : undefined
      if ((op === 'notify' || op === 'auto') && on === undefined) throw new ProtocolError('bad a-ci-ctl on')
      return { kind: 'a-ci-ctl', ts: o['ts'], op, ...(key ? { key } : {}), ...(on !== undefined ? { on } : {}) }
    }
    case 'a-ci': {
      if (!isTs(o['ts'])) throw new ProtocolError('bad a-ci')
      const raw = o['runs']
      if (!Array.isArray(raw) || raw.length > MAX_CI_RUNS) throw new ProtocolError('bad a-ci runs')
      const runs = raw.map((x) => {
        const r = x as Record<string, unknown>
        if (!isText(r['key'], 200) || !isText(r['branch'], 200) || !isLoose16(r['state'])) throw new ProtocolError('bad a-ci run')
        if (!isTs(r['startedAt'])) throw new ProtocolError('bad a-ci startedAt')
        const jobsRaw = r['jobs']
        if (jobsRaw !== undefined && (!Array.isArray(jobsRaw) || jobsRaw.length > MAX_CI_JOBS)) throw new ProtocolError('bad a-ci jobs')
        const jobs = Array.isArray(jobsRaw)
          ? jobsRaw.map((y) => {
              const j = y as Record<string, unknown>
              if (!isText(j['name'], 48) || !isLoose16(j['state'])) throw new ProtocolError('bad a-ci job')
              return {
                name: j['name'],
                state: j['state'],
                ...(isSecs(j['secs']) ? { secs: j['secs'] } : {}),
                ...(isSecs(j['wait']) ? { wait: j['wait'] } : {}),
                ...(isText(j['step'], 120) ? { step: j['step'] } : {}),
                ...(isText(j['on'], 40) ? { on: j['on'] } : {}),
              }
            })
          : undefined
        return {
          key: r['key'],
          branch: r['branch'],
          state: r['state'],
          startedAt: r['startedAt'],
          ...(isText(r['title'], 200) ? { title: r['title'] } : {}),
          ...(isText(r['sha'], 40) ? { sha: r['sha'] } : {}),
          ...(isLoose16(r['tier']) ? { tier: r['tier'] } : {}),
          ...(isTs(r['endedAt']) ? { endedAt: r['endedAt'] } : {}),
          ...(typeof r['eta'] === 'number' && Number.isFinite(r['eta']) && r['eta'] >= 0 && r['eta'] <= 7 * 86_400_000 ? { eta: r['eta'] } : {}),
          ...(jobs ? { jobs } : {}),
          ...(typeof r['pr'] === 'number' && Number.isInteger(r['pr']) && r['pr'] > 0 && r['pr'] <= 1_000_000 ? { pr: r['pr'] } : {}),
          ...(isText(r['url'], 300) && r['url'].startsWith('https://') ? { url: r['url'] } : {}),
          ...(isTs(r['mergedAt']) ? { mergedAt: r['mergedAt'] } : {}),
          ...(isTs(r['liveAt']) ? { liveAt: r['liveAt'] } : {}),
        }
      })
      const rawStats = o['stats']
      let stats: CiStats | undefined
      if (rawStats && typeof rawStats === 'object') {
        const s = rawStats as Record<string, unknown>
        const tRaw = s['tiers']
        const tiers = Array.isArray(tRaw)
          ? tRaw.slice(0, 8).flatMap((y) => {
              const e = y as Record<string, unknown>
              return isLoose16(e['tier']) && isDurMs(e['ms']) && isCount(e['n']) ? [{ tier: e['tier'], ms: e['ms'], n: e['n'] }] : []
            })
          : undefined
        stats = {
          ...(tiers?.length ? { tiers } : {}),
          ...(isDurMs(s['deployMs']) ? { deployMs: s['deployMs'] } : {}),
          ...(isCount(s['n']) ? { n: s['n'] } : {}),
          ...(isCount(s['green']) ? { green: s['green'] } : {}),
        }
      }
      const rawRunners = o['runners']
      if (rawRunners !== undefined && (!Array.isArray(rawRunners) || rawRunners.length > MAX_CI_RUNNERS)) throw new ProtocolError('bad a-ci runners')
      const runners = Array.isArray(rawRunners)
        ? rawRunners.map((x) => {
            const m = x as Record<string, unknown>
            if (!isText(m['name'], 40) || !isLoose16(m['state'])) throw new ProtocolError('bad a-ci runner')
            const takesRaw = m['takes']
            const takes = Array.isArray(takesRaw) ? takesRaw.slice(0, MAX_CI_JOBS).filter((v): v is string => isText(v, 48)) : undefined
            return {
              name: m['name'],
              state: m['state'],
              ...(isText(m['job'], 48) ? { job: m['job'] } : {}),
              ...(isText(m['branch'], 200) ? { branch: m['branch'] } : {}),
              ...(isCount(m['cores']) ? { cores: m['cores'] } : {}),
              ...(isCount(m['ram']) ? { ram: m['ram'] } : {}),
              ...(isCount(m['workers']) ? { workers: m['workers'] } : {}),
              ...(takes?.length ? { takes } : {}),
              ...(isCount(m['queued']) ? { queued: m['queued'] } : {}),
              ...(isCount(m['ran']) ? { ran: m['ran'] } : {}),
              ...(isSecs(m['workSecs']) ? { workSecs: m['workSecs'] } : {}),
              ...(isSecs(m['waitSecs']) ? { waitSecs: m['waitSecs'] } : {}),
              ...(m['self'] === true ? { self: true as const } : {}),
              ...(typeof m['load'] === 'number' && Number.isFinite(m['load']) && m['load'] >= 0 && m['load'] <= 1024 ? { load: m['load'] } : {}),
            }
          })
        : undefined
      const error = isText(o['error'], 200) ? o['error'] : undefined
      const notify = typeof o['notify'] === 'boolean' ? o['notify'] : undefined
      const auto = typeof o['auto'] === 'boolean' ? o['auto'] : undefined
      return { kind: 'a-ci', ts: o['ts'], runs, ...(stats ? { stats } : {}), ...(runners?.length ? { runners } : {}), ...(notify !== undefined ? { notify } : {}), ...(auto !== undefined ? { auto } : {}), ...(error ? { error } : {}) }
    }
    case 'a-usage': {
      if (!isTs(o['ts'])) throw new ProtocolError('bad a-usage')
      const raw = o['windows']
      if (!Array.isArray(raw) || raw.length > 12) throw new ProtocolError('bad a-usage windows')
      const windows = raw.map((x) => {
        const w = x as Record<string, unknown>
        if (!isText(w['key'], 24) || !isText(w['label'], 40)) throw new ProtocolError('bad a-usage window')
        const pct = w['pct']
        if (typeof pct !== 'number' || !Number.isFinite(pct) || pct < 0 || pct > 100) throw new ProtocolError('bad a-usage pct')
        const resetsAt = isTs(w['resetsAt']) ? w['resetsAt'] : undefined
        return { key: w['key'], label: w['label'], pct, ...(resetsAt ? { resetsAt } : {}) }
      })
      const error = isText(o['error'], 200) ? o['error'] : undefined
      return { kind: 'a-usage', ts: o['ts'], windows, ...(error ? { error } : {}) }
    }
    case 'a-diff': {
      if (!isTs(o['ts'])) throw new ProtocolError('bad a-diff')
      const base = isText(o['base'], 120) ? o['base'] : undefined
      const raw = o['files']
      if (!Array.isArray(raw) || raw.length > MAX_DIFF_FILES) throw new ProtocolError('bad a-diff files')
      const files = raw.map((x) => {
        const f = x as Record<string, unknown>
        if (!isText(f['path'], 300)) throw new ProtocolError('bad a-diff path')
        const plus = f['plus']
        const minus = f['minus']
        if (typeof plus !== 'number' || !Number.isInteger(plus) || plus < 0 || typeof minus !== 'number' || !Number.isInteger(minus) || minus < 0) throw new ProtocolError('bad a-diff counts')
        const patch = typeof f['patch'] === 'string' && f['patch'].length > 0 && f['patch'].length <= MAX_DIFF_PATCH ? f['patch'] : undefined
        const binary = f['binary'] === true ? (true as const) : undefined
        return { path: f['path'], plus, minus, ...(patch ? { patch } : {}), ...(binary ? { binary } : {}) }
      })
      const more = typeof o['more'] === 'number' && Number.isInteger(o['more']) && o['more'] > 0 ? o['more'] : undefined
      const clean = o['clean'] === true ? (true as const) : undefined
      return { kind: 'a-diff', ts: o['ts'], files, ...(base ? { base } : {}), ...(more ? { more } : {}), ...(clean ? { clean } : {}) }
    }
    case 'dev-list': {
      const epoch = o['epoch']
      if (typeof epoch !== 'number' || !Number.isInteger(epoch) || epoch < 1) throw new ProtocolError('bad dev-list epoch')
      return { kind: 'dev-list', epoch, devices: parseDevices(o['devices']) }
    }
    case 'dev-sync': {
      if (!isTs(o['ts'])) throw new ProtocolError('bad dev-sync')
      switch (o['op']) {
        case 'echo': {
          // isConvo, not isPk||isGid: a COR chat is a SEPARATE conversation
          // keyed `cor:<pk>` (v1.358), and the echo mirrors under the
          // CONVERSATION key — the pk-only check here silently rejected every
          // mirror of a COR chat at the receiver since the lane existed (the
          // sender never validates on encode, so nothing ever surfaced). Same
          // fix on read/receipt/mute below; hist always accepted cor:.
          const peer = o['peer']
          if (!isConvo(peer)) throw new ProtocolError('bad dev-sync peer')
          // Re-validate the wrapped frame with the SAME machinery it would face
          // arriving bare. An echo of a kind this build can't render (unknown, or
          // outside the whitelist) drops the whole frame — a mirror can't carry
          // what the chat itself couldn't; the whitelist also bounds nesting to
          // depth 1 (dev-* kinds are not echoable).
          const inner = validateInner(o['inner'])
          if (!inner || !ECHOABLE.has(inner.kind)) return null
          return { kind: 'dev-sync', op: 'echo', ts: o['ts'], peer, inner }
        }
        case 'act': {
          // The other person's act, mirrored by the sibling that received it:
          // the same nesting rule as an echo, narrowed to the four 1:1 acts a
          // contact can make on a row (ACTABLE). Group acts never ride this
          // op — every member fans them per device, and gossipGroupActsTo is
          // their standing repair.
          const peer = o['peer']
          if (!isConvo(peer)) throw new ProtocolError('bad dev-sync peer')
          const inner = validateInner(o['inner'])
          if (!inner || !ACTABLE.has(inner.kind)) return null
          return { kind: 'dev-sync', op: 'act', ts: o['ts'], peer, inner }
        }
        case 'read': {
          const peer = o['peer']
          if (!isConvo(peer)) throw new ProtocolError('bad dev-sync peer')
          const ids = o['ids']
          if (!Array.isArray(ids) || ids.length === 0 || ids.length > 256 || !ids.every(isId)) {
            throw new ProtocolError('bad dev-sync read')
          }
          const upto = typeof o['upto'] === 'number' && Number.isFinite(o['upto']) && o['upto'] > 0 ? o['upto'] : undefined
          // Junk tags drop silently (never the whole read): the sibling's apply
          // never looks at them, and the relay hint is best-effort.
          const rt = Array.isArray(o['rt']) ? (o['rt'] as unknown[]).filter(isClearTag).slice(0, CLEAR_TAGS_MAX) : []
          return { kind: 'dev-sync', op: 'read', ts: o['ts'], peer, ids: ids as string[], ...(upto ? { upto } : {}), ...(o['clr'] === true ? { clr: true as const } : {}), ...(rt.length ? { rt } : {}) }
        }
        case 'clearkey': {
          if (!isClearKey(o['key'])) throw new ProtocolError('bad dev-sync clearkey')
          return { kind: 'dev-sync', op: 'clearkey', ts: o['ts'], key: o['key'] }
        }
        case 'receipt': {
          const peer = o['peer']
          if (!isConvo(peer)) throw new ProtocolError('bad dev-sync peer')
          if (!isPk(o['from'])) throw new ProtocolError('bad dev-sync receipt from')
          const ids = o['ids']
          if (!Array.isArray(ids) || ids.length === 0 || ids.length > 256 || !ids.every(isId)) {
            throw new ProtocolError('bad dev-sync receipt')
          }
          // Only the two states a receipt can carry — never 'sending'/'sent'/'failed'
          // (those never travel; upgradeStatus is forward-only regardless).
          if (o['status'] !== 'delivered' && o['status'] !== 'read') throw new ProtocolError('bad dev-sync receipt status')
          return { kind: 'dev-sync', op: 'receipt', ts: o['ts'], peer, from: o['from'], ids: ids as string[], status: o['status'] }
        }
        case 'contact-add': {
          const peer = o['peer']
          if (!isPk(peer)) throw new ProtocolError('bad dev-sync peer')
          if (typeof o['name'] !== 'string' || o['name'].length === 0 || o['name'].length > 64) {
            throw new ProtocolError('bad dev-sync name')
          }
          const caps = Array.isArray(o['caps'])
            ? o['caps'].filter((c): c is string => typeof c === 'string' && c.length <= 8).slice(0, 24)
            : undefined
          return { kind: 'dev-sync', op: 'contact-add', ts: o['ts'], peer, name: o['name'], ...(caps ? { caps } : {}) }
        }
        case 'contact-del': {
          const peer = o['peer']
          if (!isPk(peer)) throw new ProtocolError('bad dev-sync peer')
          return { kind: 'dev-sync', op: 'contact-del', ts: o['ts'], peer }
        }
        case 'mute': {
          const peer = o['peer']
          if (!isConvo(peer)) throw new ProtocolError('bad dev-sync peer')
          return { kind: 'dev-sync', op: 'mute', ts: o['ts'], peer, muted: o['muted'] === true }
        }
        case 'hidden': {
          const peer = o['peer']
          if (!isConvo(peer)) throw new ProtocolError('bad dev-sync peer')
          // strict booleans, like mute: anything else reads as "shown" — the
          // safe side, since a chat wrongly shown is a tap away from re-archiving
          // and a chat wrongly hidden looks deleted.
          return { kind: 'dev-sync', op: 'hidden', ts: o['ts'], peer, chat: o['chat'] === true, note: o['note'] === true }
        }
        case 'blocklist': {
          // A full snapshot, so an EMPTY list is legal and meaningful ("nothing
          // blocked") — never confuse it with a missing field. Junk entries drop
          // the whole frame rather than silently un-blocking part of the list.
          const pks = o['pks']
          if (!Array.isArray(pks) || pks.length > MAX_BLOCKLIST || !pks.every(isPk)) throw new ProtocolError('bad dev-sync blocklist')
          return { kind: 'dev-sync', op: 'blocklist', ts: o['ts'], pks: pks as string[] }
        }
        case 'cor':
          return { kind: 'dev-sync', op: 'cor', ts: o['ts'], on: o['on'] === true }
        case 'read-receipts':
          return { kind: 'dev-sync', op: 'read-receipts', ts: o['ts'], on: o['on'] === true }
        case 'dis': {
          // Bad global fields drop the frame (a half-applied config is worse
          // than a late one); junk CHAT ENTRIES drop individually — one bad
          // override must not stall the other 200 chats' convergence.
          const ttl = o['ttl']
          if (typeof ttl !== 'number' || !Number.isInteger(ttl) || ttl < 0 || ttl > MAX_DIS_TTL_S) throw new ProtocolError('bad dev-sync dis')
          if (o['mode'] !== 'all' && o['mode'] !== 'pick') throw new ProtocolError('bad dev-sync dis mode')
          const rawChats = o['chats']
          if (!Array.isArray(rawChats) || rawChats.length > 2048) throw new ProtocolError('bad dev-sync dis chats')
          const chats: { peer: string; ttl: number }[] = []
          for (const c of rawChats) {
            if (typeof c !== 'object' || c === null) continue
            const e = c as Record<string, unknown>
            const t = e['ttl']
            if (isPk(e['peer']) && typeof t === 'number' && Number.isInteger(t) && t >= 0 && t <= MAX_DIS_TTL_S) chats.push({ peer: e['peer'], ttl: t })
          }
          return { kind: 'dev-sync', op: 'dis', ts: o['ts'], ttl, mode: o['mode'], chats }
        }
        case 'work': {
          // The blocklist discipline, not dis's: `ids` is a full snapshot where
          // absence means "not work", so an individually-dropped junk id would
          // silently unflag that chat on the receiver — a bad entry drops the
          // WHOLE frame. Junk optional config fields degrade to absent instead:
          // a garbled schedule field must not stall the flag set's convergence.
          const ids = o['ids']
          if (!Array.isArray(ids) || ids.length > 2048 || !ids.every((x) => isPk(x) || isGid(x))) throw new ProtocolError('bad dev-sync work ids')
          const fbOn = typeof o['fbOn'] === 'boolean' ? o['fbOn'] : undefined
          const fbAt = typeof o['fbAt'] === 'number' && Number.isFinite(o['fbAt']) && o['fbAt'] > 0 ? o['fbAt'] : undefined
          const schedOn = o['schedOn'] === true ? (true as const) : undefined
          const rawDays = o['schedDays']
          const schedDays = Array.isArray(rawDays) ? [...new Set(rawDays.filter((n): n is number => Number.isInteger(n) && n >= 0 && n <= 6))].slice(0, 7) : undefined
          const hhmm = (v: unknown): string | undefined => (typeof v === 'string' && /^\d{2}:\d{2}$/.test(v) ? v : undefined)
          const schedStart = hhmm(o['schedStart'])
          const schedEnd = hhmm(o['schedEnd'])
          return { kind: 'dev-sync', op: 'work', ts: o['ts'], on: o['on'] === true, ids: ids as string[], ...(fbOn !== undefined ? { fbOn } : {}), ...(fbAt !== undefined ? { fbAt } : {}), ...(schedOn ? { schedOn } : {}), ...(schedDays ? { schedDays } : {}), ...(schedStart ? { schedStart } : {}), ...(schedEnd ? { schedEnd } : {}) }
        }
        case 'xlate': {
          // The `dis` contract: junk chat entries drop individually, a bad
          // frame-level field drops the frame. `myLang` is optional (absent =
          // the account never picked one).
          const myLang = isLangTag(o['myLang']) ? o['myLang'].toLowerCase() : undefined
          const rawChats = o['chats']
          if (!Array.isArray(rawChats) || rawChats.length > 2048) throw new ProtocolError('bad dev-sync xlate')
          const chats: { peer: string; to: string }[] = []
          for (const c of rawChats) {
            if (typeof c !== 'object' || c === null) continue
            const e = c as Record<string, unknown>
            if (isPk(e['peer']) && isLangTag(e['to'])) chats.push({ peer: e['peer'], to: e['to'].toLowerCase() })
          }
          const readLang = isLangTag(o['readLang']) ? o['readLang'].toLowerCase() : undefined
          // Presence-gated, unlike `chats`: an ABSENT rxChats means the sender
          // doesn't speak this shape and must leave my per-chat receive config
          // alone, where an empty ARRAY means "I have none, clear yours". The
          // two must stay distinguishable, so this stays undefined when absent.
          const rawRx = o['rxChats']
          let rxChats: { peer: string; said?: string; off?: true }[] | undefined
          if (rawRx !== undefined) {
            if (!Array.isArray(rawRx) || rawRx.length > 2048) throw new ProtocolError('bad dev-sync xlate')
            rxChats = []
            for (const c of rawRx) {
              if (typeof c !== 'object' || c === null) continue
              const e = c as Record<string, unknown>
              if (!isPk(e['peer'])) continue
              const said = isLangTag(e['said']) ? e['said'].toLowerCase() : undefined
              const off = e['off'] === true ? (true as const) : undefined
              if (!said && !off) continue // an entry that says nothing is not an entry
              rxChats.push({ peer: e['peer'], ...(said ? { said } : {}), ...(off ? { off } : {}) })
            }
          }
          return { kind: 'dev-sync', op: 'xlate', ts: o['ts'], ...(myLang ? { myLang } : {}), chats, ...(readLang ? { readLang } : {}), ...(rxChats ? { rxChats } : {}) }
        }
        case 'group-state': {
          const gid = o['gid']
          if (!isGid(gid)) throw new ProtocolError('bad dev-sync group-state')
          const pending = typeof o['pending'] === 'boolean' ? o['pending'] : undefined
          const removed = typeof o['removed'] === 'boolean' ? o['removed'] : undefined
          return { kind: 'dev-sync', op: 'group-state', ts: o['ts'], gid, ...(pending !== undefined ? { pending } : {}), ...(removed !== undefined ? { removed } : {}) }
        }
        case 'group': {
          // Same field discipline as ginvite — this op carries the identical
          // roster shape, just over the own-device channel.
          const gid = o['gid']
          if (!isGid(gid) || !isPk(o['admin'])) throw new ProtocolError('bad dev-sync group')
          if (typeof o['name'] !== 'string' || o['name'].length === 0 || o['name'].length > 64) {
            throw new ProtocolError('bad dev-sync group name')
          }
          const epoch = o['epoch']
          if (typeof epoch !== 'number' || !Number.isInteger(epoch) || epoch < 1) throw new ProtocolError('bad dev-sync group epoch')
          const members = o['members']
          if (!Array.isArray(members) || members.length < 1 || members.length > MAX_GROUP_MEMBERS || !members.every(isPk)) {
            throw new ProtocolError('bad dev-sync group members')
          }
          const gAvatar =
            typeof o['avatar'] === 'string' && o['avatar'].startsWith('data:image/') && o['avatar'].length <= 60_000 ? o['avatar'] : undefined
          return { kind: 'dev-sync', op: 'group', ts: o['ts'], gid, name: o['name'], members: members as string[], admin: o['admin'], epoch, ...(o['pending'] === true ? { pending: true } : {}), ...(o['removed'] === true ? { removed: true } : {}), ...(gAvatar ? { avatar: gAvatar } : {}), ...(o['cor'] === true ? { cor: true as const } : {}) }
        }
        case 'channel': {
          // cwelcome-discipline for the record's own-device mirror: corrupt ids
          // throw (a record must never half-apply), junk optionals drop.
          const chid = o['chid']
          if (!isGid(chid) || !isPk(o['ownerPk'])) throw new ProtocolError('bad dev-sync channel')
          if (typeof o['name'] !== 'string' || o['name'].length === 0 || o['name'].length > 64) {
            throw new ProtocolError('bad dev-sync channel name')
          }
          const chEpoch = o['epoch']
          if (typeof chEpoch !== 'number' || !Number.isInteger(chEpoch) || chEpoch < 1) throw new ProtocolError('bad dev-sync channel epoch')
          const chAbout =
            typeof o['about'] === 'string' && o['about'].length > 0 && o['about'].length <= MAX_CHANNEL_ABOUT ? o['about'] : undefined
          const chAvatar =
            typeof o['avatar'] === 'string' && o['avatar'].startsWith('data:image/') && o['avatar'].length <= 60_000 ? o['avatar'] : undefined
          const chWelcome = typeof o['welcome'] === 'string' && o['welcome'].length > 0 && o['welcome'].length <= MAX_TEXT ? o['welcome'] : undefined
          const chSubCount = isSubCount(o['subCount']) ? o['subCount'] : undefined
          let chSubs: string[] | undefined
          if (Array.isArray(o['subscribers'])) {
            if (o['subscribers'].length > MAX_CHANNEL_SUBS || !o['subscribers'].every(isPk)) throw new ProtocolError('bad dev-sync channel subscribers')
            chSubs = o['subscribers'] as string[]
          }
          let chRelays: Record<string, string> | undefined
          if (typeof o['subRelays'] === 'object' && o['subRelays'] !== null && !Array.isArray(o['subRelays'])) {
            const entries: [string, string][] = []
            for (const [pk, url] of Object.entries(o['subRelays'] as Record<string, unknown>).slice(0, MAX_CHANNEL_SUBS)) {
              const u = validRelayUrl(url)
              if (isPk(pk) && u) entries.push([pk, u])
            }
            if (entries.length) chRelays = Object.fromEntries(entries)
          }
          const chHome = validRelayUrl(o['homeRelay'])
          const chReason =
            o['removedReason'] === 'removed' || o['removedReason'] === 'closed' || o['removedReason'] === 'full' ? o['removedReason'] : undefined
          return { kind: 'dev-sync', op: 'channel', ts: o['ts'], chid, name: o['name'], ownerPk: o['ownerPk'], epoch: chEpoch, ...(chAbout ? { about: chAbout } : {}), ...(chAvatar ? { avatar: chAvatar } : {}), ...(chWelcome ? { welcome: chWelcome } : {}), ...(chSubCount !== undefined ? { subCount: chSubCount } : {}), ...(chSubs ? { subscribers: chSubs } : {}), ...(chRelays ? { subRelays: chRelays } : {}), ...(chHome ? { homeRelay: chHome } : {}), ...(o['pending'] === true ? { pending: true } : {}), ...(o['removed'] === true ? { removed: true } : {}), ...(chReason ? { removedReason: chReason } : {}) }
        }
        case 'channel-post': {
          const chid = o['chid']
          if (!isGid(chid)) throw new ProtocolError('bad dev-sync channel-post')
          const p = o['post'] as Record<string, unknown> | null | undefined
          if (typeof p !== 'object' || p === null || !isId(p['id']) || !isTs(p['ts']) || typeof p['text'] !== 'string' || p['text'].length === 0 || p['text'].length > MAX_TEXT) {
            throw new ProtocolError('bad dev-sync channel-post')
          }
          return { kind: 'dev-sync', op: 'channel-post', ts: o['ts'], chid, post: { id: p['id'], ts: p['ts'], text: p['text'] } }
        }
        case 'contact-profile': {
          // The hello's profile snapshot, re-validated with the SAME helpers a
          // live hello faces — junk drops each field (never the frame), and
          // absence stays meaningful (full-snapshot clear on apply).
          const peer = o['peer']
          if (!isPk(peer)) throw new ProtocolError('bad dev-sync peer')
          if (typeof o['name'] !== 'string' || o['name'].length === 0 || o['name'].length > 64) {
            throw new ProtocolError('bad dev-sync name')
          }
          const avatar =
            typeof o['avatar'] === 'string' && o['avatar'].startsWith('data:image/') && o['avatar'].length <= 60_000 ? o['avatar'] : undefined
          const caps = Array.isArray(o['caps'])
            ? o['caps'].filter((c): c is string => typeof c === 'string' && c.length <= 8).slice(0, 24)
            : undefined
          const status = validStatus(o['status'])
          const bio = normalizeBio(o['bio'])
          const link = normalizeProfileLink(o['link'])
          // The sender's stored last-seen for this contact — junk drops the
          // field; receivers merge it forward-only, clamped to their own clock.
          const seen = typeof o['seen'] === 'number' && Number.isFinite(o['seen']) && o['seen'] > 0 ? o['seen'] : undefined
          return { kind: 'dev-sync', op: 'contact-profile', ts: o['ts'], peer, name: o['name'], ...(avatar ? { avatar } : {}), ...(status ? { status } : {}), ...(bio ? { bio } : {}), ...(link ? { link } : {}), ...(o['zen'] === true ? { zen: true as const } : {}), ...(o['zen'] === true && o['fb'] === true ? { fb: true as const } : {}), ...(o['knk'] === true ? { knk: true as const } : {}), ...(caps ? { caps } : {}), ...(seen ? { seen } : {}) }
        }
        case 'contact-devices': {
          // Same validation as a real dev-list (parseDevices), so a mirrored
          // roster can never be looser than the one it mirrors.
          const peer = o['peer']
          if (!isPk(peer)) throw new ProtocolError('bad dev-sync peer')
          const epoch = o['epoch']
          if (typeof epoch !== 'number' || !Number.isInteger(epoch) || epoch < 1) throw new ProtocolError('bad dev-sync contact-devices epoch')
          return { kind: 'dev-sync', op: 'contact-devices', ts: o['ts'], peer, epoch, devices: parseDevices(o['devices']) }
        }
        case 'contact-override': {
          // MY override of a contact (custom name + custom photo). Full snapshot,
          // like contact-profile: an absent field means that override is CLEARED
          // on apply, so a revert propagates both ways. Junk drops the field, not
          // the frame; an override with neither field is a valid "clear both".
          const peer = o['peer']
          if (!isPk(peer)) throw new ProtocolError('bad dev-sync peer')
          const nickname = typeof o['nickname'] === 'string' && o['nickname'].length > 0 && o['nickname'].length <= 64 ? o['nickname'] : undefined
          const avatar =
            typeof o['avatar'] === 'string' && o['avatar'].startsWith('data:image/') && o['avatar'].length <= 60_000 ? o['avatar'] : undefined
          return { kind: 'dev-sync', op: 'contact-override', ts: o['ts'], peer, ...(nickname ? { nickname } : {}), ...(avatar ? { avatar } : {}) }
        }
        case 'profile': {
          if (typeof o['name'] !== 'string' || o['name'].length === 0 || o['name'].length > 64) {
            throw new ProtocolError('bad dev-sync name')
          }
          const avatar =
            typeof o['avatar'] === 'string' && o['avatar'].startsWith('data:image/') && o['avatar'].length <= 60_000
              ? o['avatar']
              : undefined
          const status = validStatus(o['status'])
          const relay = validRelayUrl(o['relay'])
          return { kind: 'dev-sync', op: 'profile', ts: o['ts'], name: o['name'], ...(avatar ? { avatar } : {}), ...(status ? { status } : {}), ...(o['zen'] === true ? { zen: true as const } : {}), ...(relay ? { relay } : {}) }
        }
        case 'note': {
          const id = o['id']
          if (!isPk(id) && !isGid(id)) throw new ProtocolError('bad dev-sync note')
          if (typeof o['doc'] !== 'string' || o['doc'].length > NOTE_DOC_MAX) throw new ProtocolError('bad dev-sync note')
          if (!isTs(o['updatedAt'])) throw new ProtocolError('bad dev-sync note')
          return { kind: 'dev-sync', op: 'note', ts: o['ts'], id, doc: o['doc'], updatedAt: o['updatedAt'], ...(isTs(o['bo']) ? { bo: o['bo'] } : {}) }
        }
        case 'note-part': {
          const id = o['id']
          if (!isPk(id) && !isGid(id)) throw new ProtocolError('bad dev-sync note-part')
          if (typeof o['doc'] !== 'string' || o['doc'].length > NOTE_DOC_MAX) throw new ProtocolError('bad dev-sync note-part')
          if (!isTs(o['updatedAt'])) throw new ProtocolError('bad dev-sync note-part')
          const i = o['i']
          const n = o['n']
          if (typeof n !== 'number' || !Number.isInteger(n) || n < 1 || n > NOTE_PARTS_MAX) throw new ProtocolError('bad dev-sync note-part')
          if (typeof i !== 'number' || !Number.isInteger(i) || i < 0 || i >= n) throw new ProtocolError('bad dev-sync note-part')
          return { kind: 'dev-sync', op: 'note-part', ts: o['ts'], id, updatedAt: o['updatedAt'], i, n, doc: o['doc'], ...(isTs(o['bo']) ? { bo: o['bo'] } : {}) }
        }
        case 'note-digest': {
          const raw = o['notes']
          if (!Array.isArray(raw) || raw.length > NOTE_DIGEST_MAX) throw new ProtocolError('bad dev-sync note-digest')
          const notes: NoteDigestEntry[] = []
          for (const n of raw) {
            // A junk line drops alone — one bad entry must not stall the other
            // notes' repair (the hist digest's rule).
            if (typeof n !== 'object' || n === null) continue
            const e = n as Record<string, unknown>
            const id = e['id']
            const at = e['at']
            if (!isPk(id) && !isGid(id)) continue
            if (at !== 0 && !isTs(at)) continue
            notes.push({ id, at: at as number })
          }
          return { kind: 'dev-sync', op: 'note-digest', ts: o['ts'], notes }
        }
        case 'hist': {
          const seq = o['seq']
          if (typeof seq !== 'number' || !Number.isInteger(seq) || seq < 0 || seq > 64) throw new ProtocolError('bad dev-sync hist')
          const raw = o['convos']
          if (!Array.isArray(raw) || raw.length > 64) throw new ProtocolError('bad dev-sync hist')
          const convos: HistConvoDigest[] = []
          for (const c of raw) {
            // A junk entry drops alone — one bad conversation must not stall
            // the other convos' repair (the dis-chats contract).
            if (typeof c !== 'object' || c === null) continue
            const e = c as Record<string, unknown>
            const convo = e['convo']
            const ids = e['ids']
            if (!isConvo(convo) || !Array.isArray(ids) || ids.length === 0 || ids.length > 512 || !ids.every(isId)) continue
            const rawDel = e['del']
            const del = Array.isArray(rawDel) && rawDel.length > 0 && rawDel.length <= 512 && rawDel.every(isId) ? (rawDel as string[]) : undefined
            const upto = isTs(e['upto']) ? e['upto'] : undefined
            // `rx` (additive): junk entries drop alone, an over-long list drops
            // whole — the ids still repair, only the act fingerprints wait.
            const rawRx = e['rx']
            const rx = Array.isArray(rawRx) && rawRx.length > 0 && rawRx.length <= 512 ? (rawRx.filter(isActEntry) as string[]) : []
            convos.push({ convo, ids: ids as string[], ...(del ? { del } : {}), ...(upto ? { upto } : {}), ...(rx.length ? { rx } : {}) })
          }
          // `ask` (additive): the sender wants the receiver's digest BACK even
          // when this one surfaces nothing to request — the session-heal edge's
          // shape, where the healed side's own digest can never name its holes.
          // Old builds drop the field and simply don't answer, as before.
          return { kind: 'dev-sync', op: 'hist', ts: o['ts'], seq, convos, ...(o['ask'] === 1 ? { ask: 1 as const } : {}) }
        }
        case 'hist-req': {
          const convo = o['convo']
          if (!isConvo(convo)) throw new ProtocolError('bad dev-sync hist-req')
          const ids = o['ids']
          if (!Array.isArray(ids) || ids.length === 0 || ids.length > 256 || !ids.every(isId)) throw new ProtocolError('bad dev-sync hist-req')
          return { kind: 'dev-sync', op: 'hist-req', ts: o['ts'], convo, ids: ids as string[] }
        }
        case 'hist-fill': {
          const convo = o['convo']
          if (!isConvo(convo)) throw new ProtocolError('bad dev-sync hist-fill')
          const raw = o['rows']
          if (!Array.isArray(raw) || raw.length === 0 || raw.length > 64) throw new ProtocolError('bad dev-sync hist-fill')
          const rows: HistRow[] = []
          for (const r of raw) {
            const row = validHistRow(r)
            if (row) rows.push(row)
          }
          if (!rows.length) return null // every row was junk — nothing to apply
          return { kind: 'dev-sync', op: 'hist-fill', ts: o['ts'], convo, rows }
        }
        case 'wiped': {
          const raw = o['convos']
          if (!Array.isArray(raw) || raw.length === 0 || raw.length > 64) throw new ProtocolError('bad dev-sync wiped')
          const convos: { convo: string; at: number }[] = []
          for (const c of raw) {
            // A junk entry drops alone, as in the hist digest: one bad
            // conversation must not stall the others' convergence.
            if (typeof c !== 'object' || c === null) continue
            const e = c as Record<string, unknown>
            if (!isConvo(e['convo']) || !isTs(e['at'])) continue
            convos.push({ convo: e['convo'], at: e['at'] })
          }
          if (!convos.length) return null // every entry was junk — nothing to apply
          return { kind: 'dev-sync', op: 'wiped', ts: o['ts'], convos }
        }
        case 'unlink':
          return { kind: 'dev-sync', op: 'unlink', ts: o['ts'] }
        default:
          return null // unknown op from a future version: drop silently (the intra-kind valve)
      }
    }
    case 'dev-wipe': {
      const epoch = o['epoch']
      if (typeof epoch !== 'number' || !Number.isInteger(epoch) || epoch < 1) throw new ProtocolError('bad dev-wipe')
      return { kind: 'dev-wipe', epoch }
    }
    case 'dev-link-offer': {
      if (!isText(o['token'], 64) || !isPk(o['identityPk'])) throw new ProtocolError('bad dev-link-offer')
      if (typeof o['name'] !== 'string' || o['name'].length === 0 || o['name'].length > 64) {
        throw new ProtocolError('bad dev-link-offer name')
      }
      const avatar =
        typeof o['avatar'] === 'string' && o['avatar'].startsWith('data:image/') && o['avatar'].length <= 60_000
          ? o['avatar']
          : undefined
      return { kind: 'dev-link-offer', token: o['token'], identityPk: o['identityPk'], name: o['name'], ...(avatar ? { avatar } : {}) }
    }
    case 'dev-snap-meta': {
      if (!isFid(o['fid'])) throw new ProtocolError('bad dev-snap-meta')
      if (typeof o['size'] !== 'number' || !Number.isInteger(o['size']) || o['size'] < 0 || o['size'] > MAX_FILE_SIZE) {
        throw new ProtocolError('snapshot too large')
      }
      const chunks = o['chunks']
      if (typeof chunks !== 'number' || !Number.isInteger(chunks) || chunks < 1 || chunks > MAX_FILE_CHUNKS) {
        throw new ProtocolError('bad chunk count')
      }
      if (chunks !== chunkCount(o['size'])) throw new ProtocolError('chunk count mismatch')
      const msgs = o['msgs']
      if (typeof msgs !== 'number' || !Number.isInteger(msgs) || msgs < 0 || msgs > 1_000_000) {
        throw new ProtocolError('bad dev-snap-meta')
      }
      const fk = isPk(o['fk']) ? o['fk'] : undefined // whitelist; an fkRoot shares a pk's 32-byte size
      return { kind: 'dev-snap-meta', fid: o['fid'], size: o['size'], chunks, msgs, ...(fk ? { fk } : {}) }
    }
    case 'dev-snap-ack': {
      if (!isFid(o['fid'])) throw new ProtocolError('bad dev-snap-ack')
      const have = o['have']
      if (typeof have !== 'number' || !Number.isInteger(have) || have < 0 || have > MAX_FILE_CHUNKS) {
        throw new ProtocolError('bad dev-snap-ack')
      }
      return { kind: 'dev-snap-ack', fid: o['fid'], have }
    }
    case 'wa-ctl': {
      // op-discriminated; an unknown op drops (forward-compat valve, like dev-sync).
      switch (o['op']) {
        case 'link':
          return typeof o['phone'] === 'string' && o['phone'].length > 0 && o['phone'].length <= 32 ? { kind: 'wa-ctl', op: 'link', phone: o['phone'] } : null
        case 'reply':
          return typeof o['text'] === 'string' && o['text'].length <= 2000 ? { kind: 'wa-ctl', op: 'reply', text: o['text'] } : null
        case 'enable':
          return typeof o['on'] === 'boolean' ? { kind: 'wa-ctl', op: 'enable', on: o['on'] } : null
        case 'status':
          return { kind: 'wa-ctl', op: 'status' }
        case 'unlink':
          return { kind: 'wa-ctl', op: 'unlink' }
        case 'code':
          return typeof o['code'] === 'string' && o['code'].length > 0 && o['code'].length <= 16 ? { kind: 'wa-ctl', op: 'code', code: o['code'] } : null
        case 'linked':
          return { kind: 'wa-ctl', op: 'linked' }
        case 'state':
          return typeof o['linked'] === 'boolean' && typeof o['enabled'] === 'boolean'
            ? { kind: 'wa-ctl', op: 'state', linked: o['linked'], enabled: o['enabled'], ...(typeof o['phone'] === 'string' ? { phone: o['phone'] } : {}), ...(typeof o['reply'] === 'string' ? { reply: o['reply'] } : {}) }
            : null
        case 'error':
          return typeof o['code'] === 'string' && typeof o['message'] === 'string' && o['message'].length <= 2000 ? { kind: 'wa-ctl', op: 'error', code: o['code'], message: o['message'] } : null
        default:
          return null
      }
    }
    case 'zen-watch':
      // op-discriminated; an unknown op drops (forward-compat valve, like wa-ctl).
      return o['op'] === 'arm' || o['op'] === 'drop' || o['op'] === 'back' ? { kind: 'zen-watch', op: o['op'] } : null
    default:
      return null // unknown kind from a future version: drop silently
  }
}

/** The kinds a `dev-sync` echo may wrap: exactly what a device would have
 *  rendered had the frame arrived bare (content, not control), plus call rows
 *  and `once-open` (a view-once opened on one of my devices must consume the
 *  mirrored copies on the others). Excluding dev-* keeps echo nesting at depth 1. */
const ECHOABLE = new Set<string>(['msg', 'edit', 'del', 'nopv', 'react', 'file-meta', 'gmsg', 'gedit', 'gdel', 'gnopv', 'greact', 'gfile-meta', 'cpost', 'cdel', 'call-log', 'once-open'])
/** The 1:1 acts a CONTACT can make on a row, as `dev-sync op:'act'` mirrors them. */
const ACTABLE = new Set<string>(['react', 'edit', 'del', 'nopv'])

/** One `HistConvoDigest.rx` entry: a wire id, a colon, an 8-hex fingerprint
 *  (cormode.ts rowActFp). Ids are base64url, so the colon can only be ours. */
function isActEntry(x: unknown): x is string {
  if (typeof x !== 'string' || x.length > 24 + 1 + 8) return false
  const at = x.indexOf(':')
  return at > 0 && isId(x.slice(0, at)) && /^[0-9a-f]{8}$/.test(x.slice(at + 1))
}

function isId(x: unknown): x is string {
  return typeof x === 'string' && x.length > 0 && x.length <= 24
}

/** A conversation key as the hist ops carry it: a contact pk, a gid/chid, or a
 *  COR chat's `cor:<pk>` (its own conversation, the same person on the wire). */
function isConvo(x: unknown): x is string {
  if (typeof x !== 'string') return false
  if (x.startsWith('cor:')) return isPk(x.slice(4))
  return isPk(x) || isGid(x)
}

function isTs(x: unknown): x is number {
  return typeof x === 'number' && Number.isFinite(x) && x > 0
}

/** A loose enum string (mode/reason/outcome): non-empty, ≤16 chars, any value. */
function isLoose16(x: unknown): x is string {
  return typeof x === 'string' && x.length > 0 && x.length <= 16
}

/** A duration in SECONDS on a ci board row: non-negative, and capped a long way
 *  past any real gate (a run that claims a month is a bad peer, not news). */
function isSecs(x: unknown): x is number {
  return typeof x === 'number' && Number.isFinite(x) && x >= 0 && x <= 30 * 86_400
}

/** A duration in MILLISECONDS (a board median), same shape one unit down. */
function isDurMs(x: unknown): x is number {
  return typeof x === 'number' && Number.isFinite(x) && x >= 0 && x <= 30 * 86_400_000
}

/** A small non-negative tally (how many runs a median rests on). */
function isCount(x: unknown): x is number {
  return typeof x === 'number' && Number.isInteger(x) && x >= 0 && x <= 100_000
}

/** A model alias or full id: 'sonnet', 'opus', 'claude-opus-4-8', … (≤48 chars). */
function isModelName(x: unknown): x is string {
  return typeof x === 'string' && x.length > 0 && x.length <= 48
}

/** A non-empty display string within `max` chars (name/project/branch/title/id). */
function isText(x: unknown, max: number): x is string {
  return typeof x === 'string' && x.length > 0 && x.length <= max
}

function isFid(x: unknown): x is string {
  if (typeof x !== 'string') return false
  try {
    return fromB64u(x).length === FID_BYTES
  } catch {
    return false
  }
}

/** A subscriber count on a channel frame: a small non-negative integer. Loose
 *  ceiling far above MAX_CHANNEL_SUBS so a future cap raise never drops it. */
function isSubCount(x: unknown): x is number {
  return typeof x === 'number' && Number.isInteger(x) && x >= 0 && x <= 1_000_000
}

function isGid(x: unknown): x is string {
  if (typeof x !== 'string') return false
  try {
    return fromB64u(x).length === GID_BYTES
  } catch {
    return false
  }
}

function isSid(x: unknown): x is string {
  if (typeof x !== 'string') return false
  try {
    return fromB64u(x).length === SID_BYTES
  } catch {
    return false
  }
}

function isPk(x: unknown): x is string {
  if (typeof x !== 'string') return false
  try {
    return fromB64u(x).length === PK_BYTES
  } catch {
    return false
  }
}

// --- binary frames (file chunks): fid(16) ‖ index(u32 BE) ‖ nonce(24) ‖ ciphertext ---

export function encodeChunkFrame(
  fid: Uint8Array,
  index: number,
  chunk: Uint8Array,
  theirPk: Uint8Array,
  mySk: Uint8Array,
): Uint8Array {
  if (fid.length !== FID_BYTES) throw new ProtocolError('bad fid')
  const { nonce, cipher } = seal(chunk, theirPk, mySk)
  return packChunkFrame(fid, index, nonce, cipher)
}

/** encodeChunkFrame with the sender→recipient X25519 already paid (boxPre) —
 *  byte-identical output, so CHUNK_WIRE_BYTES and every budget built on it
 *  keep holding. The COR file fan seals hundreds of chunks to one identity;
 *  this is where 2 of its 3 per-chunk scalarmults go away. */
export function encodeChunkFramePre(fid: Uint8Array, index: number, chunk: Uint8Array, pre: Uint8Array): Uint8Array {
  if (fid.length !== FID_BYTES) throw new ProtocolError('bad fid')
  const { nonce, cipher } = sealPre(chunk, pre)
  return packChunkFrame(fid, index, nonce, cipher)
}

function packChunkFrame(fid: Uint8Array, index: number, nonce: Uint8Array, cipher: Uint8Array): Uint8Array {
  const out = new Uint8Array(BIN_HEADER + cipher.length)
  out.set(fid, 0)
  new DataView(out.buffer).setUint32(FID_BYTES, index)
  out.set(nonce, FID_BYTES + 4)
  out.set(cipher, BIN_HEADER)
  return out
}

// Fountain SYMBOL frames (the COR file lane's k-of-n redundancy, v1.654): the
// SAME 44-byte layout with the index word's top bit set and `seq` in the low
// bits; the body of a coded symbol (seq ≥ k) is the XOR of a deterministic
// block subset (fountain.ts frameIndices, sid = first 4 bytes of the fid),
// always exactly CHUNK_SIZE bytes (short last block zero-padded). Systematic
// symbols (seq < k) are NOT flagged — they are byte-identical plain chunk
// frames, so every legacy path reads them. OLD BUILDS provably drop a flagged
// frame: their peekChunkFrame/decodeChunkFrame throw on index ≥ MAX_FILE_CHUNKS
// (the flag bit dwarfs it), and senders only mint symbols for a recipient whose
// EVERY device advertises 'cfs' — the both-sides device rule, because the
// cor-mail path confirms undecodable frames (they'd be destroyed, not retried).
export const SYM_FLAG = 0x80000000
/** Junk bound for a flagged seq (k ≤ MAX_FILE_CHUNKS; repair mints past k, so
 *  the bound is a small multiple, not a product limit). */
export const MAX_SYM_SEQ = 8 * 1024

export function encodeSymFrame(fid: Uint8Array, seq: number, body: Uint8Array, pre: Uint8Array): Uint8Array {
  if (fid.length !== FID_BYTES) throw new ProtocolError('bad fid')
  if (seq < 0 || seq >= MAX_SYM_SEQ) throw new ProtocolError('bad sym seq')
  if (body.length !== CHUNK_SIZE) throw new ProtocolError('bad sym body')
  const { nonce, cipher } = sealPre(body, pre)
  return packChunkFrame(fid, (SYM_FLAG | seq) >>> 0, nonce, cipher)
}

/** Decrypt a FLAGGED symbol frame (box mode — COR files never ride fk). The
 *  body must be a full block: a truncated coded symbol can't XOR. */
export function decodeSymFrame(buf: ArrayBuffer, theirPk: Uint8Array, mySk: Uint8Array): { fid: string; seq: number; body: Uint8Array } {
  if (buf.byteLength < BIN_HEADER + 16 || buf.byteLength > BIN_HEADER + CHUNK_SIZE + 64) {
    throw new ProtocolError('bad chunk frame size')
  }
  const bytes = new Uint8Array(buf)
  const word = new DataView(buf).getUint32(FID_BYTES)
  if (!(word & SYM_FLAG)) throw new ProtocolError('not a sym frame')
  const seq = word & ~SYM_FLAG & 0x7fffffff
  if (seq >= MAX_SYM_SEQ) throw new ProtocolError('bad sym seq')
  const nonce = bytes.subarray(FID_BYTES + 4, BIN_HEADER)
  const body = open(nonce, bytes.subarray(BIN_HEADER), theirPk, mySk)
  if (body.length !== CHUNK_SIZE) throw new ProtocolError('bad sym body')
  return { fid: toB64u(bytes.subarray(0, FID_BYTES)), seq, body }
}

export function decodeChunkFrame(
  buf: ArrayBuffer,
  theirPk: Uint8Array,
  mySk: Uint8Array,
): { fid: string; index: number; data: Uint8Array } {
  if (buf.byteLength < BIN_HEADER + 16 /* box MAC */ || buf.byteLength > BIN_HEADER + CHUNK_SIZE + 64) {
    throw new ProtocolError('bad chunk frame size')
  }
  const bytes = new Uint8Array(buf)
  const fid = bytes.subarray(0, FID_BYTES)
  const index = new DataView(buf).getUint32(FID_BYTES)
  const nonce = bytes.subarray(FID_BYTES + 4, BIN_HEADER)
  const data = open(nonce, bytes.subarray(BIN_HEADER), theirPk, mySk)
  if (data.length > CHUNK_SIZE || index >= MAX_FILE_CHUNKS) throw new ProtocolError('bad chunk')
  return { fid: toB64u(fid), index, data }
}

// fk-mode codec: the same layout and size guards, sealed under the transfer's
// per-recipient file key (crypto_secretbox) instead of the sender→receiver
// static box — secretbox's nonce and MAC sizes equal crypto_box's, so the two
// modes are indistinguishable on the wire and every bound above still holds.

export function encodeChunkFrameFk(fid: Uint8Array, index: number, chunk: Uint8Array, fk: Uint8Array): Uint8Array {
  if (fid.length !== FID_BYTES) throw new ProtocolError('bad fid')
  const { nonce, cipher } = sealSym(chunk, fk)
  const out = new Uint8Array(BIN_HEADER + cipher.length)
  out.set(fid, 0)
  new DataView(out.buffer).setUint32(FID_BYTES, index)
  out.set(nonce, FID_BYTES + 4)
  out.set(cipher, BIN_HEADER)
  return out
}

export function decodeChunkFrameFk(buf: ArrayBuffer, fk: Uint8Array): { fid: string; index: number; data: Uint8Array } {
  if (buf.byteLength < BIN_HEADER + 16 /* secretbox MAC = box MAC */ || buf.byteLength > BIN_HEADER + CHUNK_SIZE + 64) {
    throw new ProtocolError('bad chunk frame size')
  }
  const bytes = new Uint8Array(buf)
  const fid = bytes.subarray(0, FID_BYTES)
  const index = new DataView(buf).getUint32(FID_BYTES)
  const nonce = bytes.subarray(FID_BYTES + 4, BIN_HEADER)
  const data = openSym(nonce, bytes.subarray(BIN_HEADER), fk)
  if (data.length > CHUNK_SIZE || index >= MAX_FILE_CHUNKS) throw new ProtocolError('bad chunk')
  return { fid: toB64u(fid), index, data }
}

/** A chunk frame's plaintext routing header, readable without any key. The
 *  receiver must find the transfer BEFORE it can decrypt (the decode mode is
 *  pinned per fid), and a pre-meta chunk is stashed raw under these. Routing
 *  only — nothing is trusted until one of the decoders authenticates the frame,
 *  which re-parses this same header. Same guards as the decoders, so a frame
 *  that peeks clean can still be rejected only by its crypto. */
export function peekChunkFrame(buf: ArrayBuffer): { fid: string; index: number; sym?: true } {
  if (buf.byteLength < BIN_HEADER + 16 || buf.byteLength > BIN_HEADER + CHUNK_SIZE + 64) {
    throw new ProtocolError('bad chunk frame size')
  }
  const word = new DataView(buf).getUint32(FID_BYTES)
  // Flagged = a fountain SYMBOL (this build routes it to the peeler; builds
  // that predate the lane threw here, which is the compat story — see SYM_FLAG).
  if (word & SYM_FLAG) {
    const seq = word & ~SYM_FLAG & 0x7fffffff
    if (seq >= MAX_SYM_SEQ) throw new ProtocolError('bad chunk')
    // `index` keeps the FLAGGED word so (fid, index) stays unique across both
    // planes — the orphan buffer keys on the pair. Mask SYM_FLAG for the seq.
    return { fid: toB64u(new Uint8Array(buf).subarray(0, FID_BYTES)), index: word >>> 0, sym: true }
  }
  if (word >= MAX_FILE_CHUNKS) throw new ProtocolError('bad chunk')
  return { fid: toB64u(new Uint8Array(buf).subarray(0, FID_BYTES)), index: word }
}

// --- chunker / assembler ---

export function chunkCount(size: number): number {
  return Math.max(1, Math.ceil(size / CHUNK_SIZE))
}

export async function* chunkBlob(blob: Blob): AsyncGenerator<{ index: number; data: Uint8Array }> {
  const total = chunkCount(blob.size)
  for (let i = 0; i < total; i++) {
    const slice = blob.slice(i * CHUNK_SIZE, (i + 1) * CHUNK_SIZE)
    yield { index: i, data: new Uint8Array(await slice.arrayBuffer()) }
  }
}

export interface FileMeta {
  fid: string
  name: string
  mime: string
  size: number
  chunks: number
}

/**
 * Tracks which chunks of an incoming file have arrived. Chunk *data* lives in
 * IndexedDB (so a transfer survives reloads); this only tracks presence, and
 * can be rebuilt at any time from the stored message + persisted chunk keys.
 */
export class ChunkTracker {
  private have = new Set<number>()

  constructor(readonly meta: FileMeta, already?: Iterable<number>) {
    if (meta.size > MAX_FILE_SIZE || meta.chunks > MAX_FILE_CHUNKS || meta.chunks < 1) {
      throw new ProtocolError('file too large')
    }
    if (already) for (const i of already) this.add(i)
  }

  /** Marks a chunk as received. Returns false for an already-seen index. */
  add(index: number): boolean {
    if (!Number.isInteger(index) || index < 0 || index >= this.meta.chunks) {
      throw new ProtocolError('chunk index out of range')
    }
    if (this.have.has(index)) return false
    this.have.add(index)
    return true
  }

  /** Forget a mark whose durable write failed — the persist-first receive
   *  path records custody only for chunks actually on disk. */
  remove(index: number): void {
    this.have.delete(index)
  }

  get complete(): boolean {
    return this.have.size === this.meta.chunks
  }

  get progress(): number {
    return this.have.size / this.meta.chunks
  }

  /** Missing chunk indexes as inclusive [start, end] ranges (for a file-req). */
  missing(maxRanges = MAX_REQ_RANGES): [number, number][] {
    const out: [number, number][] = []
    let start = -1
    for (let i = 0; i < this.meta.chunks; i++) {
      if (!this.have.has(i)) {
        if (start < 0) start = i
      } else if (start >= 0) {
        out.push([start, i - 1])
        start = -1
        if (out.length >= maxRanges) return out
      }
    }
    if (start >= 0 && out.length < maxRanges) out.push([start, this.meta.chunks - 1])
    return out
  }
}

/** Expand file-req ranges into sorted, deduplicated, in-bounds chunk indexes. */
export function expandRanges(need: [number, number][], chunks: number): number[] {
  const set = new Set<number>()
  for (const [a, b] of need) {
    for (let i = Math.max(0, a); i <= Math.min(b, chunks - 1); i++) set.add(i)
  }
  return [...set].sort((x, y) => x - y)
}

/** Build the final blob from persisted chunks; throws unless byte-exact. */
export function assembleBlob(meta: FileMeta, parts: Map<number, ArrayBuffer>): Blob {
  const ordered: BlobPart[] = []
  for (let i = 0; i < meta.chunks; i++) {
    const p = parts.get(i)
    if (!p) throw new ProtocolError('file incomplete')
    ordered.push(p)
  }
  const blob = new Blob(ordered, { type: meta.mime || 'application/octet-stream' })
  if (blob.size !== meta.size) throw new ProtocolError('file size mismatch')
  return blob
}
