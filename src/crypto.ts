import sodium, { type StateAddress } from './sodium'

export class CryptoError extends Error {}

export const NONCE_BYTES = 24 // crypto_box_NONCEBYTES
export const PK_BYTES = 32 // crypto_box_PUBLICKEYBYTES

// Domain-separation strings. Frozen forever: changing one changes every user's
// displayed digits for that primitive.
const SAFETY_DOMAIN = 'p2pchat.safety.v1'
const GROUP_DOMAIN = 'p2pchat.group.v1'

export async function initCrypto(): Promise<void> {
  await sodium.ready
  if (sodium.crypto_box_NONCEBYTES !== NONCE_BYTES || sodium.crypto_box_PUBLICKEYBYTES !== PK_BYTES) {
    throw new CryptoError('libsodium constant mismatch')
  }
}

export interface Identity {
  publicKey: Uint8Array
  privateKey: Uint8Array
}

export function generateIdentity(): Identity {
  const kp = sodium.crypto_box_keypair()
  return { publicKey: kp.publicKey, privateKey: kp.privateKey }
}

/** Recover the full identity from just its 32-byte private key (the public
 *  key is deterministically the X25519 base-point multiple of it). Lets a
 *  recovery phrase carry only the secret. */
export function identityFromPrivateKey(privateKey: Uint8Array): Identity {
  if (privateKey.length !== PK_BYTES) throw new CryptoError('bad private key length')
  return { publicKey: sodium.crypto_scalarmult_base(privateKey), privateKey }
}

// --- passphrase-based symmetric encryption (account export, device lock) ---
//
// Uses the platform's Web Crypto: PBKDF2-HMAC-SHA256 to stretch the passphrase
// (600k iterations — the OWASP 2023 floor), then AES-256-GCM for the payload.
// Native, hardware-accelerated, zero bundle cost, and available in both the
// browser (secure context) and Node ≥20 — no extra libsodium build needed.
// (Argon2id would be more brute-force-resistant; a future hardening if we ever
// bundle the libsodium "sumo" build.)

export const KDF_ITERATIONS = 600_000
const KDF_SALT_BYTES = 16
const AES_IV_BYTES = 12

export interface KdfParams {
  salt: Uint8Array
  iterations: number
}

export function defaultKdfParams(): KdfParams {
  return { salt: randomBytes(KDF_SALT_BYTES), iterations: KDF_ITERATIONS }
}

/** Stretch a passphrase into an AES-256-GCM key (non-extractable). */
export async function deriveKey(passphrase: string, p: KdfParams): Promise<CryptoKey> {
  const base = await crypto.subtle.importKey('raw', toArrayBuffer(utf8Encode(passphrase)), 'PBKDF2', false, ['deriveKey'])
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt: toArrayBuffer(p.salt), iterations: p.iterations, hash: 'SHA-256' },
    base,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  )
}

/** Raw 32-byte key from the same PBKDF2 the AES path uses — for the streaming
 *  (secretstream) backup, which needs key BYTES rather than a WebCrypto handle. */
export async function deriveKeyBytes(passphrase: string, p: KdfParams): Promise<Uint8Array> {
  const base = await crypto.subtle.importKey('raw', toArrayBuffer(utf8Encode(passphrase)), 'PBKDF2', false, ['deriveBits'])
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt: toArrayBuffer(p.salt), iterations: p.iterations, hash: 'SHA-256' }, base, 256)
  return new Uint8Array(bits)
}

// --- secretstream (chunked authenticated encryption; the v3 backup format) ---
// Thin pass-throughs so backup.ts never touches sodium directly.

export function secretstreamInitPush(key: Uint8Array): { state: StateAddress; header: Uint8Array } {
  const r = sodium.crypto_secretstream_xchacha20poly1305_init_push(key)
  return { state: r.state, header: r.header }
}
export function secretstreamPush(state: StateAddress, chunk: Uint8Array, final: boolean): Uint8Array {
  return sodium.crypto_secretstream_xchacha20poly1305_push(state, chunk, null, final ? sodium.crypto_secretstream_xchacha20poly1305_TAG_FINAL : sodium.crypto_secretstream_xchacha20poly1305_TAG_MESSAGE)
}
export function secretstreamInitPull(header: Uint8Array, key: Uint8Array): StateAddress {
  return sodium.crypto_secretstream_xchacha20poly1305_init_pull(header, key)
}
export function secretstreamPull(state: StateAddress, cipher: Uint8Array): { message: Uint8Array; final: boolean } {
  const r = sodium.crypto_secretstream_xchacha20poly1305_pull(state, cipher, null)
  if (!r) throw new CryptoError('backup stream is corrupt')
  return { message: r.message, final: r.tag === sodium.crypto_secretstream_xchacha20poly1305_TAG_FINAL }
}

/** Authenticated symmetric encryption under a derived key. `nonce` is the IV. */
export async function aesEncrypt(plain: Uint8Array, key: CryptoKey): Promise<Sealed> {
  const nonce = randomBytes(AES_IV_BYTES)
  const cipher = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: toArrayBuffer(nonce) }, key, toArrayBuffer(plain))
  return { nonce, cipher: new Uint8Array(cipher) }
}

/** Throws CryptoError on a wrong key or tampering. */
export async function aesDecrypt(nonce: Uint8Array, cipher: Uint8Array, key: CryptoKey): Promise<Uint8Array> {
  try {
    const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: toArrayBuffer(nonce) }, key, toArrayBuffer(cipher))
    return new Uint8Array(plain)
  } catch {
    throw new CryptoError('wrong passphrase or corrupt data')
  }
}

function toArrayBuffer(u8: Uint8Array): ArrayBuffer {
  return u8.buffer.slice(u8.byteOffset, u8.byteOffset + u8.byteLength) as ArrayBuffer
}

/** Wrap raw 32 key bytes as a non-extractable AES-256-GCM key — the bulk-crypto
 *  DEK for a hybrid envelope (auto-backup seals only this key, not the payload). */
export async function importAesKeyRaw(raw: Uint8Array): Promise<CryptoKey> {
  return crypto.subtle.importKey('raw', toArrayBuffer(raw), 'AES-GCM', false, ['encrypt', 'decrypt'])
}

export function toB64u(bytes: Uint8Array): string {
  return sodium.to_base64(bytes, sodium.base64_variants.URLSAFE_NO_PADDING)
}

export function fromB64u(s: string): Uint8Array {
  try {
    return sodium.from_base64(s, sodium.base64_variants.URLSAFE_NO_PADDING)
  } catch {
    throw new CryptoError('invalid base64url')
  }
}

export function utf8Encode(s: string): Uint8Array {
  return sodium.from_string(s)
}

export function utf8Decode(b: Uint8Array): string {
  return sodium.to_string(b)
}

export function randomBytes(n: number): Uint8Array {
  return sodium.randombytes_buf(n)
}

/** A uniform random integer in [0, n) with NO modulo bias — rejection-sampled
 *  over as many bytes as the range needs. `x % n` over one byte skews toward the
 *  low values whenever n does not divide 256, which quietly biases any
 *  "unpredictable" shuffle built on it (COR path + carrier selection). n must be
 *  a positive integer. */
export function randomInt(n: number): number {
  if (!Number.isInteger(n) || n <= 0) throw new CryptoError('bad range')
  if (n === 1) return 0
  const bytes = Math.max(1, Math.ceil(Math.log2(n) / 8))
  const max = 256 ** bytes
  const limit = Math.floor(max / n) * n // largest multiple of n that fits `bytes` bytes
  let x: number
  do {
    x = 0
    const r = randomBytes(bytes)
    for (let i = 0; i < bytes; i++) x = x * 256 + r[i]!
  } while (x >= limit)
  return x % n
}

export interface Sealed {
  nonce: Uint8Array
  cipher: Uint8Array
}

/** Authenticated encryption to `theirPk`, provably from the holder of `mySk`. */
export function seal(plain: Uint8Array, theirPk: Uint8Array, mySk: Uint8Array): Sealed {
  const nonce = sodium.randombytes_buf(NONCE_BYTES)
  const cipher = sodium.crypto_box_easy(plain, nonce, theirPk, mySk)
  return { nonce, cipher }
}

/** The crypto_box subkey for (theirPk, mySk), so a hot loop pays the X25519
 *  once per recipient instead of once per frame — a COR file fan seals hundreds
 *  of chunks to ONE identity. sealPre under this key is byte-identical to
 *  seal() (NaCl box IS secretbox under the beforenm subkey; the cross-engine
 *  suite pins it). Callers must wipe the key when the pass ends (wipe()) —
 *  it is a pairwise secret and never persists. */
export function boxPre(theirPk: Uint8Array, mySk: Uint8Array): Uint8Array {
  if (theirPk.length !== PK_BYTES) throw new CryptoError('bad public key length')
  try {
    return sodium.crypto_box_beforenm(theirPk, mySk)
  } catch {
    throw new CryptoError('bad DH point')
  }
}

/** seal() with the X25519 already paid — same bytes on the wire. */
export function sealPre(plain: Uint8Array, pre: Uint8Array): Sealed {
  const nonce = sodium.randombytes_buf(NONCE_BYTES)
  const cipher = sodium.crypto_secretbox_easy(plain, nonce, pre)
  return { nonce, cipher }
}

/** Best-effort zeroization for a cached secret (beforenm subkey / DH). */
export function wipe(secret: Uint8Array): void {
  secret.fill(0)
}

/** Throws CryptoError on forgery, tampering, or wrong keys. */
export function open(nonce: Uint8Array, cipher: Uint8Array, theirPk: Uint8Array, mySk: Uint8Array): Uint8Array {
  try {
    return sodium.crypto_box_open_easy(cipher, nonce, theirPk, mySk)
  } catch {
    throw new CryptoError('decryption failed: wrong key or tampered data')
  }
}

/** Authenticated symmetric encryption under a shared 32-byte key (per-file
 *  chunk keys). secretbox's nonce and MAC sizes equal crypto_box's, so frames
 *  sealed either way are byte-size-identical. */
export function sealSym(plain: Uint8Array, key: Uint8Array): Sealed {
  const nonce = sodium.randombytes_buf(NONCE_BYTES)
  const cipher = sodium.crypto_secretbox_easy(plain, nonce, key)
  return { nonce, cipher }
}

/** Throws CryptoError on forgery, tampering, or a wrong key. */
export function openSym(nonce: Uint8Array, cipher: Uint8Array, key: Uint8Array): Uint8Array {
  try {
    return sodium.crypto_secretbox_open_easy(cipher, nonce, key)
  } catch {
    throw new CryptoError('decryption failed: wrong key or tampered data')
  }
}

/** Open an anonymous sealed box addressed to our key (used for relay auth). */
export function sealOpen(sealed: Uint8Array, myPk: Uint8Array, mySk: Uint8Array): Uint8Array {
  try {
    return sodium.crypto_box_seal_open(sealed, myPk, mySk)
  } catch {
    throw new CryptoError('seal open failed')
  }
}

/** Anonymous sealed box TO a public key — encrypt-only, no sender key. The
 *  ephemeral sender key is baked in and discarded, so the box is unlinkable and
 *  openable solely by `theirPk`'s owner. Inverse of sealOpen(); used to seal an
 *  auto-backup to the user's own identity (opened later via the recovery code). */
export function sealTo(plain: Uint8Array, theirPk: Uint8Array): Uint8Array {
  if (theirPk.length !== PK_BYTES) throw new CryptoError('bad public key length')
  return sodium.crypto_box_seal(plain, theirPk)
}

/** X25519 shared secret between my secret key and their public key. Symmetric —
 *  both sides derive the same 32 bytes — which is what lets two people agree on
 *  a value no third party can compute, WITHOUT a round trip. COR mode uses it
 *  for pickup tags: a tag derived from both public keys alone would be
 *  computable by the relay (it sees every connected key), so the secret has to
 *  be a DH, not a hash of the pair. Throws on an all-zero / small-order result
 *  rather than returning a degenerate secret. */
export function dhShared(mySk: Uint8Array, theirPk: Uint8Array): Uint8Array {
  if (theirPk.length !== PK_BYTES) throw new CryptoError('bad public key length')
  try {
    return sodium.crypto_scalarmult(mySk, theirPk)
  } catch {
    throw new CryptoError('bad DH point')
  }
}

export function blake2b(outLen: number, ...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((n, p) => n + p.length, 0)
  const buf = new Uint8Array(total)
  let off = 0
  for (const p of parts) {
    buf.set(p, off)
    off += p.length
  }
  return sodium.crypto_generichash(outLen, buf, null)
}

/**
 * COR sender-authentication tag. The onion/carrier lane strips the relay-stamped
 * sender, so the wrapper carries a CLAIMED `corFrom`. Unauthenticated, a stranger
 * could set it to anyone — enough to fake a session reset "from" a contact and
 * force a forward-secrecy downgrade. This binds the frame to possession of
 * corFrom's SECRET key: a BLAKE2b MAC keyed by the pairwise DH secret, which is
 * symmetric — `dhShared(mySk, theirPk) == dhShared(theirSk, myPk)` — so only the
 * real sender can produce a tag the recipient recomputes from
 * `dhShared(recipientSk, corFromPk)`. Prefixing the secret to BLAKE2b is a secure
 * MAC (no length extension). 128-bit tag: ample for authentication.
 */
export function corAuthTag(mySk: Uint8Array, theirPk: Uint8Array, frame: string): string {
  return corAuthTagPre(dhShared(mySk, theirPk), frame)
}

/** corAuthTag with the pairwise DH already paid — a file fan recomputed the
 *  SAME 32 bytes once per chunk. The caller wipes the cached secret. */
export function corAuthTagPre(dh: Uint8Array, frame: string): string {
  return toB64u(blake2b(16, dh, utf8Encode('p2pchat.corfrom.v1'), utf8Encode(frame)))
}

/**
 * 40 decimal digits (~133 bits) committing to both identity keys.
 * Identical on both devices; compared out-of-band to rule out a
 * man-in-the-middle on the pairing channel.
 */
export function safetyNumber(pkA: Uint8Array, pkB: Uint8Array): string {
  if (pkA.length !== PK_BYTES || pkB.length !== PK_BYTES) throw new CryptoError('bad public key length')
  const [lo, hi] = compareBytes(pkA, pkB) <= 0 ? [pkA, pkB] : [pkB, pkA]
  return digitsFrom(blake2b(40, utf8Encode(SAFETY_DOMAIN), lo, hi))
}

/**
 * 40 decimal digits committing to a group's exact member set. Order-independent
 * (the pks are sorted first), so it is identical on every member's device iff
 * their rosters match — compared out-of-band to confirm the same membership.
 * Attests *who is in the group*, not the security of each link (that stays with
 * the pairwise safety numbers).
 */
export function groupFingerprint(memberPks: Uint8Array[]): string {
  if (memberPks.some((pk) => pk.length !== PK_BYTES)) throw new CryptoError('bad public key length')
  const sorted = [...memberPks].sort(compareBytes)
  return digitsFrom(blake2b(40, utf8Encode(GROUP_DOMAIN), ...sorted))
}

/**
 * Per-recipient file id for a group send: a group file streams to each member
 * under a DISTINCT id derived from the local file id + that member's pk, so the
 * relay sees N unrelated file ids instead of one shared tag linking the group.
 * Deterministic, so the sender recomputes it for repair without storing a map;
 * unguessable to the relay (it can't invert the hash to see the shared source).
 */
export function deriveWireFid(localFid: Uint8Array, memberPk: Uint8Array): Uint8Array {
  return blake2b(16, utf8Encode('p2pchat.gfid.v1'), localFid, memberPk)
}

/**
 * Relay custody id for one fanned copy of a reliable message (a group member's
 * copy, or one device of a 1:1 multidevice contact). DETERMINISTIC per
 * (message, wire target), so every retry/re-drive of the same copy re-deposits
 * under the SAME id and the relay dedupes it into the existing mailbox item —
 * a random id here made each custody re-drive stack a fresh full copy into a
 * dormant recipient's mailbox (an app reload re-drives the whole undelivered
 * backlog, so held mail grew without bound). Like deriveWireFid, the hash keeps
 * copies of one message unlinkable across targets at the relay, and the 16-byte
 * digest (22 b64u chars) stays under the relay's 24-char custody-id cap.
 */
export function deriveCustodyId(msgId: string, targetPk: string): string {
  return toB64u(blake2b(16, utf8Encode('p2pchat.cid.v1'), utf8Encode(msgId), utf8Encode('|'), utf8Encode(targetPk)))
}

/**
 * Relay custody id for ONE mailboxed file chunk. Deterministic per (wire fid,
 * chunk index, target) so a re-deposit — an interrupted send retried, or a
 * repair re-serving ranges into a mailbox — REPLACES the held copy instead of
 * stacking a duplicate (the deriveCustodyId discipline, applied to bytes). The
 * wire fid is already per-target (deriveWireFid), so ids stay unlinkable
 * across mailboxes. 'fc.' + 21 digest chars = 24, exactly the relay's
 * clientId cap; the 'fc' dot-base lets onRelaySent skip receipt handling
 * (CONTROL_CUSTODY_IDS — a 128-chunk deposit must not repaint 128 times).
 */
export function chunkCustodyId(wireFid: string, index: number, targetPk: string): string {
  return 'fc.' + deriveCustodyId(wireFid + '#' + index, targetPk).slice(0, 21)
}

/** 40-byte digest → 40 decimal digits (8 groups of 5), the shared display form. */
function digitsFrom(h: Uint8Array): string {
  let digits = ''
  for (let i = 0; i < 8; i++) {
    const c = h.subarray(i * 5, i * 5 + 5)
    // 5 bytes → 40-bit big-endian integer (safe inside Number)
    const v = c[0]! * 4294967296 + c[1]! * 16777216 + c[2]! * 65536 + c[3]! * 256 + c[4]!
    digits += String(v % 100000).padStart(5, '0')
  }
  return digits
}

/** "1234567890…" → ["12345 67890 …", "… …"] — two display rows of four groups. */
export function formatSafetyNumber(digits: string): [string, string] {
  const groups = digits.match(/.{5}/g) ?? []
  return [groups.slice(0, 4).join(' '), groups.slice(4, 8).join(' ')]
}

function compareBytes(a: Uint8Array, b: Uint8Array): number {
  for (let i = 0; i < a.length; i++) {
    const d = a[i]! - b[i]!
    if (d !== 0) return d
  }
  return 0
}
