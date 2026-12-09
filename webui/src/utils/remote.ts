import { sha256 } from '@noble/hashes/sha2.js'
import type { RemoteInvite } from '../api'
import { fromHex, toHex } from './hex'

/**
 * Founder-signed remote invite payload (remote-intro slice).
 * The founder hands this JSON to the joiner out of band; the
 * joiner pastes it into the Enroll view to redeem it. The digest
 * mirrors rust/src/identity.rs `remote_invite_digest`:
 * SHA256("TWREMOTEINVITE\0" || invite_id (16 raw) ||
 * joiner (32) || role_byte || sponsor (32) || kind_byte ||
 * SHA256(household_id) || expires_at (u64 LE)), signed by the
 * founder's member key.
 */

export type RemoteRole = 'super_user' | 'user' | 'fledgling'

export const REMOTE_ROLE_BYTES: Record<RemoteRole, number> = {
  user: 0,
  super_user: 1,
  fledgling: 2,
}

export const REMOTE_INVITE_TTL_SECONDS = 900

const DOMAIN = new TextEncoder().encode('TWREMOTEINVITE\0')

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

export function remoteInviteDigest(args: {
  inviteId: string
  joinerMemberPubkey: string
  role: RemoteRole
  sponsor: string
  membershipKind: 'resident' | 'helper'
  householdId: string
  expiresAt: number
}): Uint8Array {
  const inviteBytes = fromHex(args.inviteId)
  if (inviteBytes.length !== 16) throw new Error('invite_id must be 16 bytes (32 hex chars)')
  return sha256(
    concat([
      DOMAIN,
      inviteBytes,
      fromHex(args.joinerMemberPubkey),
      new Uint8Array([REMOTE_ROLE_BYTES[args.role]]),
      fromHex(args.sponsor),
      new Uint8Array([args.membershipKind === 'helper' ? 1 : 0]),
      sha256(new TextEncoder().encode(args.householdId)),
      u64le(args.expiresAt),
    ]),
  )
}

/** A fresh single-use invite id: 16 random bytes, lowercase hex. */
export function newInviteId(): string {
  const bytes = new Uint8Array(16)
  crypto.getRandomValues(bytes)
  return toHex(bytes)
}

export interface RemoteInvitePayload extends RemoteInvite {}

/** Parse and validate a pasted invite payload; throws with the reason. */
export function parseRemoteInvitePayload(text: string): RemoteInvitePayload {
  let value: unknown
  try {
    value = JSON.parse(text)
  } catch {
    throw new Error('Invite payload is not valid JSON — paste the whole payload the founder gave you.')
  }
  const v = value as Record<string, unknown>
  const need = (field: string): string => {
    const s = v[field]
    if (typeof s !== 'string' || !s) throw new Error(`Invite payload is missing ${field}.`)
    return s
  }
  const inviteId = need('invite_id')
  if (!/^[0-9a-f]{32}$/.test(inviteId)) throw new Error('Invite payload invite_id must be 32 lowercase hex chars.')
  const joiner = need('joiner_member_pubkey')
  if (!/^[0-9a-f]{64}$/.test(joiner)) throw new Error('Invite payload joiner_member_pubkey must be 64 hex chars.')
  const expiresAt = v.expires_at
  if (typeof expiresAt !== 'number' || !Number.isFinite(expiresAt)) {
    throw new Error('Invite payload is missing a numeric expires_at.')
  }
  if (expiresAt <= Math.floor(Date.now() / 1000)) throw new Error('This invite has expired — ask the founder for a new one.')
  return {
    invite_id: inviteId,
    joiner_member_pubkey: joiner,
    role: need('role'),
    sponsor: need('sponsor'),
    membership_kind: need('membership_kind'),
    household_id: need('household_id'),
    expires_at: expiresAt,
    created_at: typeof v.created_at === 'number' ? v.created_at : 0,
    signature: need('signature'),
    status: typeof v.status === 'string' ? v.status : 'pending',
    used_at: typeof v.used_at === 'number' ? v.used_at : null,
  }
}
