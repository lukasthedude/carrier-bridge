import sodium from './sodium'
import { blake2b, fromB64u, utf8Encode } from './crypto'

// Proof of work on NEW-account registration: the relay hands a fresh salt in
// its challenge, and the registering client must find a counter whose digest
// starts with `bits` zero bits before its `verify` is accepted. Grinding costs
// the client ~2^bits hashes; checking costs the relay exactly one. That
// asymmetry is the whole feature — an account stops being free to mint, while
// a real person waits a second or two, once, and sees no puzzle.
//
// Deliberately NOT a captcha service: no third party, no fingerprinting, no
// stored state (the salt lives on the socket and dies with it), and nothing
// that needs a human. It rate-limits by cost, not by human-ness — a GPU still
// out-hashes a phone, so this stacks with the relay's REG_* burst brake rather
// than replacing it.
//
// PREIMAGE — frozen forever, and the server's verifier in server/index.mjs
// (powVerify) is the byte-for-byte twin of this. Any drift refuses every new
// account, so test/pow.test.ts pins a fixed vector on this side and
// test/relay.test.ts solves against the real relay on the other.
//
//   domain   = "carrier.pow.v1"
//   salt     = 16 relay-chosen random bytes, wire-encoded b64u
//   pk       = the hello's pk EXACTLY as its b64u wire string
//   counter  = base-10 ASCII, 1..15 digits, hashed as the string it is (never
//              re-serialized through a number — JSON floats would drift)
//   preimage = "carrier.pow.v1|" || salt_raw || "|" || pk || "|" || counter
//   digest   = BLAKE2b-256(preimage), unkeyed
//   valid    = digest has >= bits leading zero bits, MSB first
const POW_DOMAIN = 'carrier.pow.v1'

/** Ceiling on accepted difficulty. 2^26 hashes is already ~a minute on a slow
 *  phone; anything past it is a relay (honest or not) burning a stranger's
 *  battery, so the client refuses rather than grinds. */
export const POW_MAX_BITS = 26

/** Wall-clock ceiling on one grind. A solve is a lottery, not a countdown —
 *  the tail runs several times the average — so this sits far above the
 *  expected time at POW_MAX_BITS and only ever catches a hostile difficulty
 *  or a device that can't finish. Giving up reads as "relay unreachable". */
export const POW_BUDGET_MS = 90_000

/** How many hashes between yields to the event loop. Big enough that the
 *  yield overhead stays noise, small enough that the setup screen keeps
 *  painting (a frame budget is ~16ms; 1024 hashes is well under that). */
const YIELD_EVERY = 1024

/** Does `digest` open with at least `bits` zero bits, most-significant first? */
export function powDigestOk(digest: Uint8Array, bits: number): boolean {
  const whole = bits >> 3
  if (digest.length < whole + (bits & 7 ? 1 : 0)) return false
  for (let i = 0; i < whole; i++) if (digest[i] !== 0) return false
  const rem = bits & 7
  if (rem === 0) return true
  const partial = digest[whole]
  return partial !== undefined && partial >> (8 - rem) === 0
}

/** The verifier twin of the grind: one hash, no secrets, no timing concerns
 *  (salt, pk and counter are all public — the check is "is this digest small
 *  enough", not "does this equal a secret"). */
export function powCheck(saltB64u: string, pk: string, counter: string, bits: number): boolean {
  if (!Number.isInteger(bits) || bits < 1 || bits > POW_MAX_BITS) return false
  if (!/^\d{1,15}$/.test(counter)) return false
  let salt: Uint8Array
  try {
    salt = fromB64u(saltB64u)
  } catch {
    return false
  }
  return powDigestOk(blake2b(32, utf8Encode(`${POW_DOMAIN}|`), salt, utf8Encode(`|${pk}|${counter}`)), bits)
}

/**
 * Grind until the digest opens with `bits` zero bits, yielding to the event
 * loop often enough that the caller's screen keeps animating. Returns the
 * winning counter, or null if the difficulty is out of range or the budget
 * ran out — callers treat null as "no verdict" and fall back to their normal
 * retry path.
 *
 * Runs on the main thread on purpose: CSP pins `worker-src 'self'` (no blob
 * workers) and the single-file build can't construct a module worker at all,
 * so chunk-and-yield is the one shape that behaves identically in the hosted
 * PWA, the single-file build, the bridge and the tests.
 */
export async function solvePow(saltB64u: string, pk: string, bits: number, opts: { budgetMs?: number; yieldEvery?: number } = {}): Promise<string | null> {
  if (!Number.isInteger(bits) || bits < 1 || bits > POW_MAX_BITS) return null
  let salt: Uint8Array
  try {
    salt = fromB64u(saltB64u)
  } catch {
    return null
  }
  const budgetMs = opts.budgetMs ?? POW_BUDGET_MS
  const yieldEvery = opts.yieldEvery ?? YIELD_EVERY
  const deadline = Date.now() + budgetMs
  // Everything but the counter is fixed, so build the preimage ONCE and rewrite
  // only its last few digits per attempt. Worth the fiddliness: allocating a
  // fresh buffer per hash (what powCheck does, once) costs ~3x here, and a
  // slower honest solver isn't neutral — it forces a LOWER difficulty for the
  // same wait, which makes the gate cheaper to attack too. pow.test.ts pins
  // this path against powCheck's readable one across counter lengths.
  const head = utf8Encode(`${POW_DOMAIN}|`)
  const tail = utf8Encode(`|${pk}|`)
  const fixed = head.length + salt.length + tail.length
  const buf = new Uint8Array(fixed + 15) // + the counter's 15-digit wire cap
  buf.set(head, 0)
  buf.set(salt, head.length)
  buf.set(tail, head.length + salt.length)
  // 15 digits is far past what any real difficulty reaches — treat exhausting
  // the counter like a spent budget rather than wrapping.
  for (let n = 0; n < 1e15; n++) {
    let digits = 1
    for (let d = n; d >= 10; d = Math.floor(d / 10)) digits++
    for (let i = digits - 1, d = n; i >= 0; i--, d = Math.floor(d / 10)) buf[fixed + i] = 48 + (d % 10)
    if (powDigestOk(sodium.crypto_generichash(32, buf.subarray(0, fixed + digits), null), bits)) return String(n)
    if (n % yieldEvery === yieldEvery - 1) {
      if (Date.now() > deadline) return null
      await new Promise((r) => setTimeout(r, 0))
    }
  }
  return null
}
