// The crypto engine facade. Everything that used to import libsodium-wrappers
// imports this instead; behind it sit two byte-compatible engines:
//
//   wasm — real libsodium, fast, the engine everywhere WASM works
//   pure — src/sodium-pure.ts on @noble, the engine under Apple Lockdown Mode
//          (which kills WebAssembly outright and used to kill the app with it)
//
// Selection happens once inside `ready`: a sync probe skips the WASM attempt
// entirely when it can't work, and a real init failure or hang (3s) falls back
// instead of leaving the user on "Failed to start". libsodium-wrappers is a
// DYNAMIC import so the static graph stays WASM-free — the /lockdown entrance
// in main.ts must run no matter what — and the wasm bytes drop out of the boot
// path bundle. (Its module body is safe to evaluate without WebAssembly; only
// `ready` rejects. Verified — the single-file build inlines dynamic imports
// eagerly and still must not die.)
//
// test/sodium-pure.test.ts pins the two engines to each other byte-for-byte.

import { noteEngineFallback, wasmBlocked } from './lockdown'
import { pureSodium } from './sodium-pure'

type Surface = typeof pureSodium

/** Opaque secretstream state — a heap pointer under wasm, an object under
 *  pure. Callers only ever round-trip it. */
export type StateAddress = unknown

let impl: Surface | null = null

async function select(): Promise<void> {
  if (!wasmBlocked()) {
    let timer: ReturnType<typeof setTimeout> | undefined
    try {
      const mod = await import('libsodium-wrappers')
      await Promise.race([
        mod.default.ready,
        new Promise((_, reject) => {
          timer = setTimeout(() => reject(new Error('libsodium init timeout')), 3000)
        }),
      ])
      // The wrapper's surface is a superset of ours (extra params are optional
      // output-format knobs Carrier never passes). First bind wins — a test
      // hook (or a fallback that already happened) is never overwritten.
      if (!impl) impl = mod.default as unknown as Surface
      return
    } catch {
      // Chunk failed to load, init threw, or the 3s race was lost on a cold
      // phone — all recoverable here, and none of them mean Lockdown Mode (see
      // lockdown.ts: this is a speed event, not an OS state).
      noteEngineFallback()
    } finally {
      clearTimeout(timer)
    }
  }
  if (!impl) impl = pureSodium
}

const readyP = select()

function req(): Surface {
  // Same contract as libsodium-wrappers: touching the API before `ready`
  // resolves is a bug at the call site.
  if (!impl) throw new Error('sodium not ready')
  return impl
}

/** Vitest-only: pin the engine regardless of what `ready` selected, so suites
 *  can drive full flows (ratchet, backup) through the pure engine. */
export function __forceEngineForTests(engine: 'pure'): void {
  if (engine === 'pure') impl = pureSodium
}

const sodium = {
  ready: readyP,
  base64_variants: pureSodium.base64_variants,
  crypto_box_NONCEBYTES: 24,
  crypto_box_PUBLICKEYBYTES: 32,
  crypto_secretstream_xchacha20poly1305_TAG_MESSAGE: 0,
  crypto_secretstream_xchacha20poly1305_TAG_FINAL: 3,

  crypto_box_keypair: (): { publicKey: Uint8Array; privateKey: Uint8Array; keyType: string } => req().crypto_box_keypair(),
  crypto_scalarmult: (sk: Uint8Array, pk: Uint8Array): Uint8Array => req().crypto_scalarmult(sk, pk),
  crypto_scalarmult_base: (sk: Uint8Array): Uint8Array => req().crypto_scalarmult_base(sk),

  crypto_box_easy: (m: Uint8Array, nonce: Uint8Array, pk: Uint8Array, sk: Uint8Array): Uint8Array =>
    req().crypto_box_easy(m, nonce, pk, sk),
  crypto_box_beforenm: (pk: Uint8Array, sk: Uint8Array): Uint8Array => req().crypto_box_beforenm(pk, sk),
  crypto_box_open_easy: (c: Uint8Array, nonce: Uint8Array, pk: Uint8Array, sk: Uint8Array): Uint8Array =>
    req().crypto_box_open_easy(c, nonce, pk, sk),
  crypto_box_seal: (m: Uint8Array, pk: Uint8Array): Uint8Array => req().crypto_box_seal(m, pk),
  crypto_box_seal_open: (c: Uint8Array, pk: Uint8Array, sk: Uint8Array): Uint8Array => req().crypto_box_seal_open(c, pk, sk),

  crypto_secretbox_easy: (m: Uint8Array, nonce: Uint8Array, key: Uint8Array): Uint8Array =>
    req().crypto_secretbox_easy(m, nonce, key),
  crypto_secretbox_open_easy: (c: Uint8Array, nonce: Uint8Array, key: Uint8Array): Uint8Array =>
    req().crypto_secretbox_open_easy(c, nonce, key),

  crypto_aead_xchacha20poly1305_ietf_encrypt: (m: Uint8Array, ad: Uint8Array | null, nsec: null, npub: Uint8Array, key: Uint8Array): Uint8Array =>
    req().crypto_aead_xchacha20poly1305_ietf_encrypt(m, ad, nsec, npub, key),
  crypto_aead_xchacha20poly1305_ietf_decrypt: (nsec: null, c: Uint8Array, ad: Uint8Array | null, npub: Uint8Array, key: Uint8Array): Uint8Array =>
    req().crypto_aead_xchacha20poly1305_ietf_decrypt(nsec, c, ad, npub, key),

  crypto_secretstream_xchacha20poly1305_init_push: (key: Uint8Array): { state: StateAddress; header: Uint8Array } =>
    req().crypto_secretstream_xchacha20poly1305_init_push(key),
  crypto_secretstream_xchacha20poly1305_push: (state: StateAddress, m: Uint8Array, ad: Uint8Array | null, tag: number): Uint8Array =>
    req().crypto_secretstream_xchacha20poly1305_push(state, m, ad, tag),
  crypto_secretstream_xchacha20poly1305_init_pull: (header: Uint8Array, key: Uint8Array): StateAddress =>
    req().crypto_secretstream_xchacha20poly1305_init_pull(header, key),
  crypto_secretstream_xchacha20poly1305_pull: (state: StateAddress, c: Uint8Array, ad: Uint8Array | null): { message: Uint8Array; tag: number } | false =>
    req().crypto_secretstream_xchacha20poly1305_pull(state, c, ad),

  crypto_generichash: (outLen: number, m: Uint8Array | string, key: Uint8Array | null): Uint8Array =>
    req().crypto_generichash(outLen, m, key),

  crypto_sign_verify_detached: (sig: Uint8Array, m: Uint8Array, pk: Uint8Array): boolean =>
    req().crypto_sign_verify_detached(sig, m, pk),

  // UTF-8 and randomness are engine-independent pure JS (the cross-vector
  // suite pins byte-parity), and they must not trap module-scope use:
  // libsodium-wrappers' from_string/to_string are pure and usable BEFORE
  // `ready`, and corfrag.ts builds its domain constants at import time on
  // exactly that. base64 stays engine-delegated — it was never available
  // pre-ready, and the wasm path keeps its speed on hot frame encodes.
  randombytes_buf: pureSodium.randombytes_buf,
  to_string: pureSodium.to_string,
  from_string: pureSodium.from_string,
  to_base64: (b: Uint8Array, variant?: number): string => req().to_base64(b, variant),
  from_base64: (s: string, variant?: number): Uint8Array => req().from_base64(s, variant),
}

export default sodium
