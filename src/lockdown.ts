// Apple's Lockdown Mode (iOS/macOS) hard-disables WebAssembly, WebRTC,
// getUserMedia and the Web Audio API in Safari — the app must detect it and
// adapt rather than die on the crypto init. This module is a leaf with NO app
// imports on purpose: crypto.ts sits below store.ts in the import graph
// (store → admit → crypto → sodium → here), so calling loadSettings() would be
// a cycle. The one settings key is read raw instead — a deliberate duplication
// of SETTINGS_KEY in store.ts.

let probed: boolean | undefined

/** True when WebAssembly is absent or refuses to compile (the Lockdown Mode
 *  signature). Probing an 8-byte module (magic + version) is synchronous and
 *  covers both shapes — a removed global (ReferenceError) and a present-but-
 *  neutered one (CompileError). Our CSP carries wasm-unsafe-eval, so a normal
 *  browser never trips this. */
export function wasmBlocked(): boolean {
  if (probed !== undefined) return probed
  try {
    new WebAssembly.Module(Uint8Array.of(0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00))
    probed = false
  } catch {
    probed = true
  }
  return probed
}

// sodium.ts falls back to the pure engine whenever libsodium doesn't come up:
// the probe passing but instantiation failing (the exotic environment this
// used to be about), the chunk failing to load, or `ready` losing the 3s race
// on a cold phone boot. Those last two happen on perfectly healthy browsers,
// and they say NOTHING about WebRTC, the camera, the mic or IndexedDB — so a
// fallback must never reach lockdownDetected(). It did until 2026-08-16, when
// one iPhone open put a user in a Lockdown Mode with no way out: a detected
// state refuses to switch off (ui.ts, correctly — the OS owns it), so every
// reload re-detected and calls, voice memos, camera scanning, COR and
// translation stayed gone. Recorded for the diagnostic line, nothing else.
let fellBack = false

export function noteEngineFallback(): void {
  fellBack = true
}

/** Diagnostics only — the pure engine is running. NOT a Lockdown signal. */
export function engineFellBack(): boolean {
  return fellBack
}

/** Lockdown observed on THIS device: the WebAssembly probe, and only the
 *  probe — the one signal the OS genuinely owns, deterministic on every boot,
 *  and true for both shapes Apple ships. Distinct from lockdownActive(): a
 *  detected state can't be toggled away in settings, so anything that can also
 *  be true on a healthy browser has to stay out of here. */
export function lockdownDetected(): boolean {
  return wasmBlocked()
}

/** The user forced the mode (settings toggle or the /lockdown entrance). Read
 *  per call so the settings toggle applies live, no reload. */
export function lockdownForced(): boolean {
  try {
    return JSON.parse(localStorage.getItem('p2pchat.settings') ?? '{}').lockdownMode === true
  } catch {
    return false
  }
}

/** The single gate every degraded feature checks at use time. */
export function lockdownActive(): boolean {
  return lockdownDetected() || lockdownForced()
}
