// The bridge's relay client: one long-lived WebSocket that speaks the exact v2
// contract the PWA does (hello → sealed-box challenge → verify → ready), takes
// custody by got'ing only after the handler has persisted, and reconnects with
// backoff. Transport only — it moves opaque encrypted frame strings; peer.ts
// does the crypto. Modeled on src/relay.ts + test/relay.test.ts.

import WebSocket from 'ws'
import { fromB64u, sealOpen, toB64u, type Identity } from '../src/crypto'
import { solvePow } from '../src/pow'

export interface RelayHandlers {
  onReady(): void
  /** Deliver an inbound frame; resolve only once it's durably handled, then the
   *  relay is told we took custody (got). */
  onFrame(from: string, data: string, id?: string): void | Promise<void>
  onSent(id: string): void
  onSignupGate(code: string, msg: string): void
  onConnectionChange(connected: boolean): void
}

const PING_MS = 25_000
const BACKOFF_START = 1000
const BACKOFF_FACTOR = 1.7
const BACKOFF_MAX = 15_000
/** How long to hold off after the relay refused to REGISTER this identity
 *  (`reg-limit`: its new-account brake is saturated — thecarrier.org allows 200
 *  fresh accounts an hour, shared by everyone). The ordinary 15s backoff turned
 *  that into a reconnect storm: every unregistered agent re-helloing four times
 *  a minute for the rest of the hour, each try burning nothing but also winning
 *  nothing. The window is an hour; a few minutes between tries is plenty, and
 *  the first refusal is worth one clear line on the console. Env-tunable so the
 *  relay suite can see a retry without waiting minutes. */
const REG_LIMIT_BACKOFF_MS = Number(process.env['CARRIER_BRIDGE_REG_LIMIT_BACKOFF_MS']) || 5 * 60_000

interface Queued {
  to: string
  data: string
  push: boolean
  store: boolean
  /** a binary chunk frame (b64u in transit) — the relay relays it as `bin` so
   *  the phone routes it to the file assembler instead of the frame decoder */
  bin?: boolean
  id?: string
  /** coalesce key for presence-grade frames (see send()) */
  volatile?: string
  /** relay-visible push flavor ('done'|'ask') — shapes the wake's title only */
  cc?: string
}

export class BridgeRelay {
  private ws: WebSocket | null = null
  private pk: string
  private connected = false
  private closing = false
  private backoff = BACKOFF_START
  private pingTimer: ReturnType<typeof setInterval> | null = null
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null
  private queue: Queued[] = []
  private signupCode: string
  /** the relay's registration brake refused us — the next reconnect waits
   *  REG_LIMIT_BACKOFF_MS instead of the ordinary backoff (cleared on ready) */
  private regLimited = false
  private static regLimitNoted = false
  /** the relay's per-recipient mailbox cap (`mbb` in ready), null until known
   *  or when the relay predates the advertisement — the file lane sizes its
   *  custody deposits by it (protocol.ts custodyPerCopyMax) */
  mailboxBytes: number | null = null

  constructor(
    private url: string,
    private identity: Identity,
    signupCode: string,
    private priv: boolean,
    private handlers: RelayHandlers,
  ) {
    this.pk = toB64u(identity.publicKey)
    this.signupCode = signupCode
  }

  start(): void {
    this.closing = false
    this.open()
  }

  stop(): void {
    this.closing = true
    if (this.pingTimer) clearInterval(this.pingTimer)
    if (this.reconnectTimer) clearTimeout(this.reconnectTimer)
    try {
      this.ws?.close()
    } catch {
      /* already closed */
    }
  }

  /** Enqueue a frame; sent immediately if connected, else on next ready.
   *  `volatile` marks presence-grade frames (a-status/a-live/typing/…): while
   *  the socket is down they are DROPPED, not queued — a reconnect must never
   *  replay a burst of stale snapshots — and in the brief queued window a newer
   *  one replaces the older with the same (to, key), so the latest always wins. */
  send(to: string, data: string, opts: { push?: boolean; store?: boolean; id?: string; volatile?: string; cc?: string; bin?: boolean } = {}): void {
    if (opts.volatile && !this.connected) return
    const item: Queued = { to, data, push: !!opts.push, store: opts.store !== false, ...(opts.bin ? { bin: true } : {}), ...(opts.id ? { id: opts.id } : {}), ...(opts.volatile ? { volatile: opts.volatile } : {}), ...(opts.cc ? { cc: opts.cc } : {}) }
    if (opts.volatile) {
      const i = this.queue.findIndex((q) => q.to === to && q.volatile === opts.volatile)
      if (i >= 0) {
        this.queue[i] = item
        if (this.connected) this.drain()
        return
      }
    }
    this.queue.push(item)
    if (this.queue.length > 512) this.queue.shift() // safety cap; oldest goes first
    if (this.connected) this.drain()
  }

  private open(): void {
    const ws = new WebSocket(this.url)
    this.ws = ws
    ws.on('open', () => {
      const hello: Record<string, unknown> = { t: 'hello', pk: this.pk, v: 2, fg: true }
      if (this.signupCode) hello['signup'] = this.signupCode
      if (this.priv) hello['priv'] = true
      this.raw(hello)
    })
    ws.on('message', (buf: WebSocket.RawData) => this.onMessage(String(buf)))
    ws.on('close', () => this.onClose())
    ws.on('error', () => {
      /* 'close' follows; reconnect is handled there */
    })
  }

  private onMessage(text: string): void {
    let m: Record<string, unknown>
    try {
      m = JSON.parse(text) as Record<string, unknown>
    } catch {
      return
    }
    switch (m['t']) {
      case 'challenge': {
        let open: string
        try {
          open = toB64u(sealOpen(fromB64u(m['c'] as string), this.identity.publicKey, this.identity.privateKey))
        } catch {
          /* can't open — not our challenge; the relay will time us out */
          return
        }
        // A relay that asks new accounts for proof of work asks the bridge too,
        // the first time this key registers there. Same solver as the app.
        const pow = m['pow'] as { b?: unknown; s?: unknown } | undefined
        if (pow && typeof pow.b === 'number' && typeof pow.s === 'string') {
          const { b: bits, s: salt } = pow as { b: number; s: string }
          void solvePow(salt, toB64u(this.identity.publicKey), bits).then((n) => {
            if (n !== null) this.raw({ t: 'verify', open, pow: n })
            // null = out-of-range difficulty or spent budget; the relay times
            // us out and the usual backoff reconnect takes it from there.
          })
          return
        }
        this.raw({ t: 'verify', open })
        return
      }
      case 'ready': {
        this.connected = true
        this.backoff = BACKOFF_START
        this.mailboxBytes = typeof m['mbb'] === 'number' && m['mbb'] > 0 ? (m['mbb'] as number) : null
        this.signupCode = '' // consumed once; never resend it
        this.handlers.onConnectionChange(true)
        this.startPing()
        this.drain()
        this.handlers.onReady()
        return
      }
      case 'frame': {
        const from = m['from'] as string
        const data = m['data'] as string
        const id = typeof m['id'] === 'string' ? m['id'] : undefined
        void this.deliver(from, data, id)
        return
      }
      case 'mail': {
        for (const it of (m['items'] as Record<string, unknown>[]) ?? []) {
          const id = typeof it['id'] === 'string' ? (it['id'] as string) : undefined
          void this.deliver(it['from'] as string, it['data'] as string, id)
        }
        return
      }
      case 'sent': {
        if (typeof m['id'] === 'string') this.handlers.onSent(m['id'])
        return
      }
      case 'err': {
        const code = m['code']
        if (code === 'signup' || code === 'signup-bad' || code === 'signup-limit') {
          this.handlers.onSignupGate(String(code), String(m['msg'] ?? ''))
        } else if (code === 'reg-limit') {
          // Not a gate — the relay will take us once its window turns over. A
          // fleet of new agents on first boot can hit this together; say so
          // ONCE (every agent socket sees it), then wait properly.
          this.regLimited = true
          if (!BridgeRelay.regLimitNoted) {
            BridgeRelay.regLimitNoted = true
            console.error(`[relay] the relay is not taking new accounts right now (${String(m['msg'] ?? 'reg-limit')}) — agents that aren't registered yet retry every ${Math.round(REG_LIMIT_BACKOFF_MS / 60_000)} min; already-registered ones are unaffected.`)
          }
        } else if (code === 'pow-bad') {
          console.error(`[relay] the relay refused this identity's proof of work (${String(m['msg'] ?? 'pow-bad')}) — update the bridge (npm ci / git pull) and restart.`)
        }
        return
      }
      default:
        return // presence/pong/ice — nothing to do
    }
  }

  /** Hand a frame to the app, then take custody (got) only once it settled. */
  private async deliver(from: string, data: string, id?: string): Promise<void> {
    try {
      await this.handlers.onFrame(from, data, id)
    } catch (e) {
      console.error(`[relay] frame handler threw: ${(e as Error).message}`)
      return // don't got — let the relay redeliver
    }
    if (id) this.raw({ t: 'got', id })
  }

  private drain(): void {
    if (!this.connected || !this.ws) return
    for (const q of this.queue.splice(0)) {
      this.raw({ t: 'send', to: q.to, data: q.data, push: q.push, store: q.store, ...(q.bin ? { bin: true } : {}), ...(q.id ? { id: q.id } : {}), ...(q.cc ? { cc: q.cc } : {}) })
    }
  }

  private startPing(): void {
    if (this.pingTimer) clearInterval(this.pingTimer)
    this.pingTimer = setInterval(() => this.raw({ t: 'ping' }), PING_MS)
  }

  private onClose(): void {
    this.connected = false
    if (this.pingTimer) clearInterval(this.pingTimer)
    this.handlers.onConnectionChange(false)
    if (this.closing) return
    if (this.reconnectTimer) clearTimeout(this.reconnectTimer)
    const wait = this.regLimited ? REG_LIMIT_BACKOFF_MS : this.backoff
    this.regLimited = false
    this.reconnectTimer = setTimeout(() => this.open(), wait)
    this.backoff = Math.min(this.backoff * BACKOFF_FACTOR, BACKOFF_MAX)
  }

  private raw(m: unknown): void {
    try {
      this.ws?.send(JSON.stringify(m))
    } catch {
      /* socket gone; reconnect will replay the queue */
    }
  }
}
