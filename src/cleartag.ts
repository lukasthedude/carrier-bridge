// Per-chat lock-screen clears across my own devices — the opaque tags.
//
// A read on one of my devices should take THAT chat's banner off my other
// devices' lock screens. The relay carries the clear wake, and the relay must
// not learn which chat was read (it already knows who sent me what; read
// timing per contact is a new fact it never had). So the reading device names
// the chat by a tag only my own devices can mint: a keyed hash of the chat's
// key under a random account secret every device holds (Settings.clearKey,
// minted by the primary, mirrored by `dev-sync op:'clearkey'` and the link
// snapshot). The receiving device's service worker holds no keys, so the app
// projects the mirror {tag → sender pks} into the SW's prefs cache
// (store.syncMutedCache), and the SW closes exactly the bundle entries those
// senders raised. The relay sees a random string; nothing else.
//
// Tags rotate by epoch (CLEAR_TAG_EPOCH_MS) so a relay can only link "the
// same chat was read again" inside one window. The mirror carries the previous,
// current and next epochs, so a phone whose app has not opened for up to a
// week still recognises the tag a sibling sends today.
import { blake2b, fromB64u, randomBytes, toB64u, utf8Encode } from './crypto'

// Structural slices of store.ts's Contact / Group / Channel — NOT imported from
// there: protocol.ts imports this module, and the bridge/whatsapp projects
// compile protocol.ts without Vite's import.meta typings, which store.ts needs.
type ContactLike = { pk: string; gone?: boolean; devices?: readonly { pk: string }[] }
type GroupLike = { gid: string; members: readonly string[]; removed?: boolean }
type ChannelLike = { chid: string; ownerPk: string; removed?: boolean }

export const CLEAR_TAG_EPOCH_MS = 7 * 86_400_000
/** Tags per clear — a coalesced catch-up covers several chats in one wake. */
export const CLEAR_TAGS_MAX = 8
/** Mirror ceiling: chats × three epochs. Past it the newest chats win, and a
 *  chat that falls off simply keeps the account-wide (inbox-zero) clear. */
export const CLEAR_MIRROR_MAX = 3000

export const clearEpoch = (atMs: number): number => Math.floor(atMs / CLEAR_TAG_EPOCH_MS)

/** A fresh account clear key (32 random bytes, b64u). Primary-minted. */
export function mintClearKey(): string {
  return toB64u(randomBytes(32))
}

export function isClearKey(s: unknown): s is string {
  return typeof s === 'string' && /^[A-Za-z0-9_-]{43}$/.test(s)
}

/** The relay-visible shape of a tag: 12 hash bytes, b64u — 16 chars. */
export function isClearTag(s: unknown): s is string {
  return typeof s === 'string' && /^[A-Za-z0-9_-]{16}$/.test(s)
}

/** The tag for one chat in one epoch. `chat` is the conversation's bare key
 *  (contact pk, gid or chid — a `cor:` chat uses its contact's pk, since the
 *  banner it earned names that sender, or nobody). */
export function clearTag(key: string, chat: string, epoch: number): string {
  return toB64u(blake2b(12, utf8Encode('clear.tag.v1'), fromB64u(key), utf8Encode(`${chat}|${epoch}`)))
}

/** The tags a reading device sends for `chats` (the current epoch only: the
 *  receiver's mirror spans the neighbours, so a clock a day apart still hits). */
export function clearTagsFor(key: string, chats: readonly string[], now = Date.now()): string[] {
  const epoch = clearEpoch(now)
  const out: string[] = []
  for (const chat of chats) {
    const t = clearTag(key, chat, epoch)
    if (!out.includes(t)) out.push(t)
    if (out.length >= CLEAR_TAGS_MAX) break
  }
  return out
}

/** The SW mirror: every tag a sibling could send for a chat this device knows,
 *  mapped to the sender pks that chat's wakes arrive under. A 1:1 chat's wakes
 *  come from the contact's identity OR one of its linked devices; a group's
 *  from any member (or their devices) — never me; a channel's posts push under
 *  the owner's pk. Previous, current and next epochs, so the mirror written at
 *  this app open serves for a week either way. Pure, so the projection is
 *  unit-pinned; the SW only ever does a lookup in it.
 *
 *  Stated bound: a wake names its SENDER and nothing else (the relay never
 *  learns the chat), so a group's tag also takes off a row one of its members
 *  raised in their 1:1 chat at the same moment. Over-clearing that row is the
 *  lesser evil against the account-wide rule this replaces, under which one
 *  unread chat anywhere kept every banner up. */
export function computeClearTagMirror(key: string, contacts: readonly ContactLike[], groups: readonly GroupLike[], channels: readonly ChannelLike[], me: string | undefined, now = Date.now()): Record<string, string[]> {
  const devicesOf = new Map<string, string[]>()
  for (const c of contacts) if (c.devices?.length) devicesOf.set(c.pk, c.devices.map((d) => d.pk))
  const entries: { chat: string; pks: string[] }[] = []
  for (const c of contacts) {
    if (c.gone) continue
    entries.push({ chat: c.pk, pks: [c.pk, ...(devicesOf.get(c.pk) ?? [])] })
  }
  for (const g of groups) {
    if (g.removed) continue
    const pks: string[] = []
    for (const m of g.members) {
      if (m === me) continue
      pks.push(m, ...(devicesOf.get(m) ?? []))
    }
    if (pks.length) entries.push({ chat: g.gid, pks })
  }
  for (const ch of channels) if (!ch.removed) entries.push({ chat: ch.chid, pks: [ch.ownerPk] })
  const epoch = clearEpoch(now)
  const out: Record<string, string[]> = {}
  let n = 0
  // Newest chats first is not knowable here (no timestamps on every record),
  // so the cap simply keeps the head of the roster — well above any real one.
  for (const e of entries) {
    for (const ep of [epoch - 1, epoch, epoch + 1]) {
      if (n >= CLEAR_MIRROR_MAX) return out
      out[clearTag(key, e.chat, ep)] = [...new Set(e.pks)]
      n++
    }
  }
  return out
}
