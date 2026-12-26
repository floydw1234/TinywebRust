import { sha256 } from '@noble/hashes/sha2.js'
import { fromHex, toHex } from './hex'
import { REMOTE_WORDLIST } from './wordlist'

/**
 * Remote invite, UX revision 2: a link plus 3 random words.
 *
 * The founder's client picks 3 words from REMOTE_WORDLIST (2048
 * words) at invite creation. The words are shown only to the
 * founder, who tells them to the joiner by voice; they are never
 * in the link. The link carries the invite payload sealed with a
 * key derived from the words, so without the words the link is
 * undecryptable ciphertext. The box stores only a hash of the
 * word-derived key (the verifier) — never the words.
 *
 * Digests mirror rust/src/identity.rs:
 *   word_key      = SHA256("TWREMOTEWORDS1\0" || invite_id || words)
 *   verifier_hash = SHA256("TWREMOTEVERIFIER\0" || word_key)
 *   invite digest = SHA256("TWREMOTEINVITE2\0" || invite_id ||
 *     role_byte || sponsor || kind_byte || SHA256(household_id) ||
 *     expires_at (u64 LE) || verifier_hash), signed by the founder.
 * Words are normalized: trimmed, lowercased, joined by one space.
 * The sealed payload is AES-GCM (key = word_key, random 12-byte
 * IV prepended), base64url-encoded.
 */

export type RemoteRole = 'super_user' | 'user' | 'fledgling'

export const REMOTE_ROLE_BYTES: Record<RemoteRole, number> = {
  user: 0,
  super_user: 1,
  fledgling: 2,
}

export const REMOTE_INVITE_TTL_SECONDS = 24 * 60 * 60
export const REMOTE_INVITE_MAX_FAILED_ATTEMPTS = 5

const INVITE_DOMAIN = new TextEncoder().encode('TWREMOTEINVITE2\0')
const WORDS_DOMAIN = new TextEncoder().encode('TWREMOTEWORDS1\0')
const VERIFIER_DOMAIN = new TextEncoder().encode('TWREMOTEVERIFIER\0')

function u64le(v: number): Uint8Array {
  const b = new Uint8Array(8)
  const view = new DataView(b.buffer)
  view.setUint32(0, v & 0xffffffff, true)
  view.setUint32(4, Math.floor(v / 0x100000000), true)
  return b
}

function concat(parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0))
  let off = 0
  for (const p of parts) {
    out.set(p, off)
    off += p.length
  }
  return out
}

/** The 3 words as the word key takes them: capitals, commas and extra spaces don't count. */
export function normalizeWords(words: string[]): string {
  const clean = words.join(' ').toLowerCase().split(/[\s,]+/).filter((w) => w.length > 0)
  if (clean.length !== 3 || clean.some((w) => !/^[a-z]+$/.test(w))) {
    throw new Error('Enter the 3 invite words (letters only).')
  }
  return clean.join(' ')
}

/** Pick 3 fresh invite words at random from the wordlist. */
export function generateInviteWords(): string[] {
  const words: string[] = []
  const buf = new Uint32Array(3)
  crypto.getRandomValues(buf)
  for (let i = 0; i < 3; i++) words.push(REMOTE_WORDLIST[buf[i] % REMOTE_WORDLIST.length])
  return words
}

export function wordKeyFor(inviteId: string, words: string[]): Uint8Array {
  const inviteBytes = fromHex(inviteId)
  if (inviteBytes.length !== 16) throw new Error('invite_id must be 16 bytes (32 hex chars)')
  return sha256(concat([WORDS_DOMAIN, inviteBytes, new TextEncoder().encode(normalizeWords(words))]))
}

export function verifierHashFor(wordKey: Uint8Array): Uint8Array {
  if (wordKey.length !== 32) throw new Error('word key must be 32 bytes')
  return sha256(concat([VERIFIER_DOMAIN, wordKey]))
}

export function remoteInviteDigest(args: {
  inviteId: string
  role: RemoteRole
  sponsor: string
  membershipKind: 'resident' | 'helper'
  householdId: string
  expiresAt: number
  verifierHash: string
}): Uint8Array {
  const inviteBytes = fromHex(args.inviteId)
  if (inviteBytes.length !== 16) throw new Error('invite_id must be 16 bytes (32 hex chars)')
  return sha256(
    concat([
      INVITE_DOMAIN,
      inviteBytes,
      new Uint8Array([REMOTE_ROLE_BYTES[args.role]]),
      fromHex(args.sponsor),
      new Uint8Array([args.membershipKind === 'helper' ? 1 : 0]),
      sha256(new TextEncoder().encode(args.householdId)),
      u64le(args.expiresAt),
      fromHex(args.verifierHash),
    ]),
  )
}

/** A fresh single-use invite id: 16 random bytes, lowercase hex. */
export function newInviteId(): string {
  const bytes = new Uint8Array(16)
  crypto.getRandomValues(bytes)
  return toHex(bytes)
}

export interface SealedInvitePayload {
  v: 2
  invite_id: string
  household_id: string
  role: string
  membership_kind: string
  sponsor: string
  issuer: string
  expires_at: number
  signature: string
}

function b64urlEncode(bytes: Uint8Array): string {
  let bin = ''
  for (const b of bytes) bin += String.fromCharCode(b)
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

function b64urlDecode(text: string): Uint8Array {
  const b64 = text.replace(/-/g, '+').replace(/_/g, '/')
  const padded = b64 + '='.repeat((4 - (b64.length % 4)) % 4)
  const bin = atob(padded)
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  return out
}

async function aesKey(wordKey: Uint8Array): Promise<CryptoKey> {
  return crypto.subtle.importKey('raw', wordKey as BufferSource, 'AES-GCM', false, ['encrypt', 'decrypt'])
}

/** Seal the invite payload with the word key; returns base64url(iv || ciphertext). */
export async function sealInvitePayload(payload: SealedInvitePayload, wordKey: Uint8Array): Promise<string> {
  const iv = new Uint8Array(12)
  crypto.getRandomValues(iv)
  const ct = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: iv as BufferSource },
    await aesKey(wordKey),
    new TextEncoder().encode(JSON.stringify(payload)) as BufferSource,
  )
  return b64urlEncode(concat([iv, new Uint8Array(ct)]))
}

/** Open a sealed payload; throws when the words are wrong or it is tampered with. */
export async function unsealInvitePayload(sealed: string, wordKey: Uint8Array): Promise<SealedInvitePayload> {
  const raw = b64urlDecode(sealed.trim())
  if (raw.length < 13) throw new Error('Invite link payload is too short.')
  let plain: ArrayBuffer
  try {
    plain = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: raw.slice(0, 12) as BufferSource },
      await aesKey(wordKey),
      raw.slice(12) as BufferSource,
    )
  } catch {
    throw new Error('Those words do not open this invite link — check the 3 words and try again.')
  }
  let value: unknown
  try {
    value = JSON.parse(new TextDecoder().decode(plain))
  } catch {
    throw new Error('Invite link payload is not readable.')
  }
  const v = value as Record<string, unknown>
  const need = (field: string): string => {
    const s = v[field]
    if (typeof s !== 'string' || !s) throw new Error(`Invite payload is missing ${field}.`)
    return s
  }
  const inviteId = need('invite_id')
  if (!/^[0-9a-f]{32}$/.test(inviteId)) throw new Error('Invite payload invite_id must be 32 lowercase hex chars.')
  const expiresAt = v.expires_at
  if (typeof expiresAt !== 'number' || !Number.isFinite(expiresAt)) {
    throw new Error('Invite payload is missing a numeric expires_at.')
  }
  if (expiresAt <= Math.floor(Date.now() / 1000)) throw new Error('This invite has expired — ask the founder for a new one.')
  return {
    v: 2,
    invite_id: inviteId,
    household_id: need('household_id'),
    role: need('role'),
    membership_kind: need('membership_kind'),
    sponsor: need('sponsor'),
    issuer: need('issuer'),
    expires_at: expiresAt,
    signature: need('signature'),
  }
}

export interface RemoteInviteLink {
  inviteId: string
  /** Only in the old form (`#/remote/<id>/<sealed>`); new links carry the id alone. */
  sealed?: string
  /** The box the link names, when it names one. */
  box?: string
}

/** Build the invite link: `<box>/join#<invite_id>`; the box checks the words. */
export function buildRemoteInviteLink(inviteId: string): string {
  return `${window.location.origin}/join#${inviteId}`
}

/**
 * Read an invite from what was pasted or opened: `https://<box>/join#<id>`,
 * `tinyweb://join?box=<https box>&invite=<id>`, or the old
 * `<box>#/remote/<id>/<sealed>`.
 */
export function parseRemoteInviteLink(text: string): RemoteInviteLink {
  const trimmed = text.trim()
  const join = trimmed.match(/^(https:\/\/[^/#?\s]+)?\/join\/?#([0-9a-fA-F]{32})$/)
  if (join) return { inviteId: join[2].toLowerCase(), ...(join[1] ? { box: join[1] } : {}) }
  if (trimmed.startsWith('tinyweb://join')) {
    const q = new URLSearchParams(trimmed.slice(trimmed.indexOf('?') + 1))
    const box = q.get('box') || ''
    const invite = q.get('invite') || ''
    if (/^https:\/\/[^/#?\s]+$/.test(box) && /^[0-9a-fA-F]{32}$/.test(invite)) return { inviteId: invite.toLowerCase(), box }
  }
  const old = trimmed.match(/remote\/([0-9a-f]{32})\/([A-Za-z0-9_-]+)/)
  if (old) return { inviteId: old[1], sealed: old[2] }
  throw new Error('Paste the whole invite link you were sent (it ends in /join# and a long code).')
}

/** Read a remote invite from the current URL fragment, if any. */
export function remoteInviteFromLocation(): RemoteInviteLink | null {
  try {
    return parseRemoteInviteLink(window.location.hash || '')
  } catch {
    return null
  }
}
