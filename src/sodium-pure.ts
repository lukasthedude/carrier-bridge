// Pure-JS twin of the libsodium surface Carrier uses, built on the audited
// @noble libraries. sodium.ts selects this engine when WebAssembly is
// unavailable (Apple Lockdown Mode kills it); everywhere else the real
// libsodium WASM stays in charge. Every construction here is byte-for-byte
// compatible with libsodium — a Lockdown device talks to WASM devices over the
// wire and restores their backups — and test/sodium-pure.test.ts proves each
// primitive against real libsodium in BOTH directions. Nothing here may change
// without those vectors staying green.

import { ed25519, x25519 } from '@noble/curves/ed25519'
import { hsalsa, xsalsa20poly1305 } from '@noble/ciphers/salsa.js'
import { chacha20, hchacha, xchacha20poly1305 } from '@noble/ciphers/chacha.js'
import { Poly1305 } from '@noble/ciphers/_poly1305.js'
import { equalBytes } from '@noble/ciphers/utils.js'
import { blake2b } from '@noble/hashes/blake2b'

// --- byte/word plumbing -----------------------------------------------------

const enc = new TextEncoder()
// fatal:true matches libsodium's to_string, which rejects invalid UTF-8.
const dec = new TextDecoder('utf-8', { fatal: true })

/** Native-endian u32 view over a copy (noble's h(sa|cha)cha byte-swap on BE
 *  hosts expects exactly this shape; the copy also guarantees alignment). */
function words(b: Uint8Array): Uint32Array {
  return new Uint32Array(b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength))
}

/** Words are plain integers after the core runs; serialize them LE, the wire
 *  order libsodium uses on every platform. */
function wordsToBytes(w: Uint32Array): Uint8Array {
  const out = new Uint8Array(w.length * 4)
  const dv = new DataView(out.buffer)
  for (let i = 0; i < w.length; i++) dv.setUint32(i * 4, w[i]! >>> 0, true)
  return out
}

function cat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0))
  let off = 0
  for (const p of parts) {
    out.set(p, off)
    off += p.length
  }
  return out
}

function le64(n: number): Uint8Array {
  const b = new Uint8Array(8)
  let v = n
  for (let i = 0; i < 8; i++) {
    b[i] = v % 256
    v = Math.floor(v / 256)
  }
  return b
}

const SIGMA = words(enc.encode('expand 32-byte k'))
const ZERO16_WORDS = new Uint32Array(4)
const PAD16 = new Uint8Array(16)

function randombytes_buf(n: number): Uint8Array {
  const out = new Uint8Array(n)
  // getRandomValues caps a single request at 65536 bytes.
  for (let i = 0; i < n; i += 65536) crypto.getRandomValues(out.subarray(i, Math.min(i + 65536, n)))
  return out
}

// --- base64url, libsodium-strict --------------------------------------------
// libsodium's from_base64 rejects padding characters, dangling single chars
// (length % 4 === 1) and non-canonical trailing bits; pasted codes rely on the
// same rejections here.

const B64_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'
const B64_LOOKUP = (() => {
  const t = new Int8Array(128).fill(-1)
  for (let i = 0; i < 64; i++) t[B64_CHARS.charCodeAt(i)] = i
  return t
})()

// libsodium.js enum values (bit 1 = base, bit 2 = no padding, bit 4 = urlsafe).
const base64_variants = { ORIGINAL: 1, ORIGINAL_NO_PADDING: 3, URLSAFE: 5, URLSAFE_NO_PADDING: 7 } as const

function checkVariant(variant?: number): void {
  // Carrier only ever uses the default (URLSAFE_NO_PADDING — libsodium.js's
  // default too). Refuse the rest loudly instead of silently mis-encoding.
  if (variant !== undefined && variant !== base64_variants.URLSAFE_NO_PADDING)
    throw new Error('unsupported base64 variant')
}

function to_base64(b: Uint8Array, variant?: number): string {
  checkVariant(variant)
  let out = ''
  for (let i = 0; i < b.length; i += 3) {
    const n = (b[i]! << 16) | ((b[i + 1] ?? 0) << 8) | (b[i + 2] ?? 0)
    out += B64_CHARS[(n >> 18) & 63]! + B64_CHARS[(n >> 12) & 63]!
    if (i + 1 < b.length) out += B64_CHARS[(n >> 6) & 63]!
    if (i + 2 < b.length) out += B64_CHARS[n & 63]!
  }
  return out
}

function from_base64(s: string, variant?: number): Uint8Array {
  checkVariant(variant)
  if (s.length % 4 === 1) throw new Error('invalid input')
  const rem = s.length % 4
  const out = new Uint8Array(Math.floor(s.length / 4) * 3 + (rem === 2 ? 1 : rem === 3 ? 2 : 0))
  let acc = 0
  let bits = 0
  let o = 0
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i)
    const v = c < 128 ? B64_LOOKUP[c]! : -1
    if (v < 0) throw new Error('invalid input')
    acc = (acc << 6) | v
    bits += 6
    if (bits >= 8) {
      bits -= 8
      out[o++] = (acc >> bits) & 0xff
    }
  }
  if (bits > 0 && (acc & ((1 << bits) - 1)) !== 0) throw new Error('invalid input')
  return out
}

// --- X25519 + crypto_box ----------------------------------------------------

function crypto_scalarmult(sk: Uint8Array, pk: Uint8Array): Uint8Array {
  // noble already refuses small-order inputs; the explicit all-zero check
  // keeps libsodium's contract even if that ever loosens.
  const s = x25519.getSharedSecret(sk, pk)
  if (s.every((b) => b === 0)) throw new Error('weak public key')
  return s
}

/** crypto_box's beforenm: HSalsa20(X25519(sk, pk), zeros) — the NaCl subkey. */
function boxSharedKey(theirPk: Uint8Array, mySk: Uint8Array): Uint8Array {
  const out = new Uint32Array(8)
  hsalsa(SIGMA, words(crypto_scalarmult(mySk, theirPk)), ZERO16_WORDS, out)
  return wordsToBytes(out)
}

// --- secretstream (XChaCha20-Poly1305), libsodium's exact state machine -----
// Only the v3 backup format uses this, but it still has to be byte-exact: a
// backup written under one engine restores under the other.

interface StreamState {
  k: Uint8Array
  nonce: Uint8Array // counter (LE32) ‖ inonce (8) — libsodium's 12-byte layout
}

const TAG_REKEY = 2

function streamSubkey(key: Uint8Array, in16: Uint8Array): Uint8Array {
  const out = new Uint32Array(8)
  hchacha(SIGMA, words(key), words(in16), out)
  return wordsToBytes(out)
}

function streamState(key: Uint8Array, header: Uint8Array): StreamState {
  return { k: streamSubkey(key, header.subarray(0, 16)), nonce: cat(Uint8Array.of(1, 0, 0, 0), header.subarray(16, 24)) }
}

/** Poly1305 over the exact sequence libsodium MACs; `eblock` is the encrypted
 *  64-byte tag block both sides reproduce identically. */
function streamMac(st: StreamState, ad: Uint8Array | null, eblock: Uint8Array, cMsg: Uint8Array): Uint8Array {
  const ks0 = chacha20(st.k, st.nonce, new Uint8Array(64), undefined, 0)
  const poly = new Poly1305(ks0.subarray(0, 32))
  const adlen = ad?.length ?? 0
  if (ad && adlen) poly.update(ad)
  poly.update(PAD16.subarray(0, (16 - (adlen & 15)) & 15))
  poly.update(eblock)
  poly.update(cMsg)
  // libsodium's exact quirk, not the usual pad-to-16: the C source computes
  // (0x10 - sizeof block + mlen) & 0xf — i.e. mlen & 15 — and both ends must
  // agree on the MAC input, so the quirk is the spec.
  poly.update(PAD16.subarray(0, cMsg.length & 15))
  poly.update(le64(adlen))
  poly.update(le64(64 + cMsg.length))
  return poly.digest()
}

function streamAdvance(st: StreamState, mac: Uint8Array, tag: number): void {
  for (let i = 0; i < 8; i++) st.nonce[4 + i]! ^= mac[i]!
  let carry = 1
  for (let i = 0; i < 4; i++) {
    const v = st.nonce[i]! + carry
    st.nonce[i] = v & 0xff
    carry = v >> 8
  }
  const wrapped = st.nonce[0] === 0 && st.nonce[1] === 0 && st.nonce[2] === 0 && st.nonce[3] === 0
  if ((tag & TAG_REKEY) !== 0 || wrapped) {
    const mixed = chacha20(st.k, st.nonce, cat(st.k, st.nonce.subarray(4)), undefined, 0)
    st.k = mixed.slice(0, 32)
    st.nonce.set(mixed.subarray(32, 40), 4)
    st.nonce[0] = 1
    st.nonce[1] = st.nonce[2] = st.nonce[3] = 0
  }
}

function secretstream_push(state: unknown, m: Uint8Array, ad: Uint8Array | null, tag: number): Uint8Array {
  const st = state as StreamState
  const block = new Uint8Array(64)
  block[0] = tag
  const eblock = chacha20(st.k, st.nonce, block, undefined, 1)
  const cMsg = chacha20(st.k, st.nonce, m, undefined, 2)
  const mac = streamMac(st, ad, eblock, cMsg)
  const out = new Uint8Array(1 + cMsg.length + 16)
  out[0] = eblock[0]!
  out.set(cMsg, 1)
  out.set(mac, 1 + cMsg.length)
  streamAdvance(st, mac, tag)
  return out
}

function secretstream_pull(state: unknown, c: Uint8Array, ad: Uint8Array | null): { message: Uint8Array; tag: number } | false {
  const st = state as StreamState
  if (c.length < 17) return false
  const block = new Uint8Array(64)
  block[0] = c[0]!
  const dblock = chacha20(st.k, st.nonce, block, undefined, 1) // [0] = plain tag, rest = keystream
  const tag = dblock[0]!
  dblock[0] = c[0]! // restore the ciphertext byte: this is the block push MACed
  const cMsg = c.subarray(1, c.length - 16)
  const mac = streamMac(st, ad, dblock, cMsg)
  // constant-time; on mismatch the state stays untouched (wasm parity)
  if (!equalBytes(mac, c.subarray(c.length - 16))) return false
  const message = chacha20(st.k, st.nonce, cMsg, undefined, 2)
  streamAdvance(st, mac, tag)
  return { message, tag }
}

// --- the libsodium-shaped surface -------------------------------------------

export const pureSodium = {
  base64_variants,
  crypto_box_NONCEBYTES: 24,
  crypto_box_PUBLICKEYBYTES: 32,
  crypto_secretstream_xchacha20poly1305_TAG_MESSAGE: 0,
  crypto_secretstream_xchacha20poly1305_TAG_FINAL: 3,

  crypto_box_keypair(): { publicKey: Uint8Array; privateKey: Uint8Array; keyType: string } {
    const privateKey = randombytes_buf(32)
    return { publicKey: x25519.getPublicKey(privateKey), privateKey, keyType: 'x25519' }
  },
  crypto_scalarmult,
  crypto_scalarmult_base(sk: Uint8Array): Uint8Array {
    return x25519.getPublicKey(sk)
  },

  crypto_box_easy(m: Uint8Array, nonce: Uint8Array, theirPk: Uint8Array, mySk: Uint8Array): Uint8Array {
    return xsalsa20poly1305(boxSharedKey(theirPk, mySk), nonce).encrypt(m)
  },
  // The NaCl subkey by itself, so a hot loop (a file fan seals hundreds of
  // frames to ONE recipient) pays the X25519 once: crypto_box_easy under this
  // key IS crypto_secretbox_easy — byte-identical, pinned by the cross-engine
  // suite.
  crypto_box_beforenm(theirPk: Uint8Array, mySk: Uint8Array): Uint8Array {
    return boxSharedKey(theirPk, mySk)
  },
  crypto_box_open_easy(c: Uint8Array, nonce: Uint8Array, theirPk: Uint8Array, mySk: Uint8Array): Uint8Array {
    return xsalsa20poly1305(boxSharedKey(theirPk, mySk), nonce).decrypt(c)
  },

  // Sealed box, libsodium's construction: ephemeral keypair, nonce =
  // BLAKE2b-24(epk ‖ rpk), output epk ‖ box. Anonymous — the ephemeral secret
  // is dropped on the floor.
  crypto_box_seal(m: Uint8Array, theirPk: Uint8Array): Uint8Array {
    const esk = randombytes_buf(32)
    const epk = x25519.getPublicKey(esk)
    const nonce = blake2b(cat(epk, theirPk), { dkLen: 24 })
    return cat(epk, xsalsa20poly1305(boxSharedKey(theirPk, esk), nonce).encrypt(m))
  },
  crypto_box_seal_open(sealed: Uint8Array, myPk: Uint8Array, mySk: Uint8Array): Uint8Array {
    if (sealed.length < 48) throw new Error('ciphertext is too short')
    const epk = sealed.subarray(0, 32)
    const nonce = blake2b(cat(epk, myPk), { dkLen: 24 })
    return xsalsa20poly1305(boxSharedKey(epk, mySk), nonce).decrypt(sealed.subarray(32))
  },

  crypto_secretbox_easy(m: Uint8Array, nonce: Uint8Array, key: Uint8Array): Uint8Array {
    return xsalsa20poly1305(key, nonce).encrypt(m)
  },
  crypto_secretbox_open_easy(c: Uint8Array, nonce: Uint8Array, key: Uint8Array): Uint8Array {
    return xsalsa20poly1305(key, nonce).decrypt(c)
  },

  crypto_aead_xchacha20poly1305_ietf_encrypt(m: Uint8Array, ad: Uint8Array | null, _nsec: null, npub: Uint8Array, key: Uint8Array): Uint8Array {
    return xchacha20poly1305(key, npub, ad ?? undefined).encrypt(m)
  },
  crypto_aead_xchacha20poly1305_ietf_decrypt(_nsec: null, c: Uint8Array, ad: Uint8Array | null, npub: Uint8Array, key: Uint8Array): Uint8Array {
    return xchacha20poly1305(key, npub, ad ?? undefined).decrypt(c)
  },

  crypto_secretstream_xchacha20poly1305_init_push(key: Uint8Array): { state: unknown; header: Uint8Array } {
    const header = randombytes_buf(24)
    return { state: streamState(key, header), header }
  },
  crypto_secretstream_xchacha20poly1305_push: secretstream_push,
  crypto_secretstream_xchacha20poly1305_init_pull(header: Uint8Array, key: Uint8Array): unknown {
    return streamState(key, header)
  },
  crypto_secretstream_xchacha20poly1305_pull: secretstream_pull,

  crypto_generichash(outLen: number, m: Uint8Array | string, key: Uint8Array | null): Uint8Array {
    return blake2b(typeof m === 'string' ? enc.encode(m) : m, { dkLen: outLen, key: key ?? undefined })
  },

  // Ed25519 verify only — Carrier verifies release signatures (relverify.ts)
  // but never signs on-device, so the signing half deliberately isn't here.
  // libsodium returns false on any malformed input; noble throws — match it.
  // libsodium also rejects small-order A and R outright (noble's default
  // ZIP-215 rules accept them, e.g. the all-zeros key "verifying" an
  // all-zeros signature) — the explicit isSmallOrder checks keep the engines
  // byte-for-byte agreed on exactly the degenerate inputs an attacker picks.
  crypto_sign_verify_detached(sig: Uint8Array, m: Uint8Array, pk: Uint8Array): boolean {
    try {
      if (sig.length !== 64 || pk.length !== 32) return false
      if (ed25519.ExtendedPoint.fromHex(pk).isSmallOrder()) return false
      if (ed25519.ExtendedPoint.fromHex(sig.subarray(0, 32)).isSmallOrder()) return false
      return ed25519.verify(sig, m, pk, { zip215: false })
    } catch {
      return false
    }
  },

  randombytes_buf,
  to_base64,
  from_base64,
  to_string(b: Uint8Array): string {
    return dec.decode(b)
  },
  from_string(s: string): Uint8Array {
    return enc.encode(s)
  },
}
