import { describe, expect, it } from 'vitest'
import { newInviteId, parseRemoteInvitePayload, remoteInviteDigest, REMOTE_INVITE_TTL_SECONDS } from './remote'

const payload = {
  invite_id: 'a1'.repeat(16),
  joiner_member_pubkey: 'b2'.repeat(32),
  role: 'user',
  sponsor: 'c3'.repeat(32),
  membership_kind: 'resident',
  household_id: 'c3'.repeat(32),
  expires_at: Math.floor(Date.now() / 1000) + REMOTE_INVITE_TTL_SECONDS,
  created_at: Math.floor(Date.now() / 1000),
  signature: 'd4'.repeat(64),
  status: 'pending',
  used_at: null,
}

describe('remote invite payload', () => {
  it('parses a founder payload and keeps every bound field', () => {
    const parsed = parseRemoteInvitePayload(JSON.stringify(payload))
    expect(parsed.invite_id).toBe(payload.invite_id)
    expect(parsed.joiner_member_pubkey).toBe(payload.joiner_member_pubkey)
    expect(parsed.sponsor).toBe(payload.sponsor)
    expect(parsed.household_id).toBe(payload.household_id)
  })

  it('refuses malformed, incomplete and expired payloads with a reason', () => {
    expect(() => parseRemoteInvitePayload('not json')).toThrow(/not valid JSON/)
    expect(() => parseRemoteInvitePayload(JSON.stringify({ invite_id: 'x' }))).toThrow(/invite_id/)
    expect(() =>
      parseRemoteInvitePayload(JSON.stringify({ ...payload, expires_at: 1 })),
    ).toThrow(/expired/)
  })

  it('digest binds joiner, role and expiry (changing any changes the digest)', () => {
    const base = {
      inviteId: payload.invite_id,
      joinerMemberPubkey: payload.joiner_member_pubkey,
      role: 'user' as const,
      sponsor: payload.sponsor,
      membershipKind: 'resident' as const,
      householdId: payload.household_id,
      expiresAt: payload.expires_at,
    }
    const digest = remoteInviteDigest(base)
    expect(digest.length).toBe(32)
    expect(remoteInviteDigest({ ...base, role: 'super_user' })).not.toEqual(digest)
    expect(remoteInviteDigest({ ...base, joinerMemberPubkey: 'e5'.repeat(32) })).not.toEqual(digest)
    expect(remoteInviteDigest({ ...base, expiresAt: payload.expires_at + 1 })).not.toEqual(digest)
  })

  it('invite ids are 32 lowercase hex chars and unique', () => {
    const a = newInviteId()
    const b = newInviteId()
    expect(a).toMatch(/^[0-9a-f]{32}$/)
    expect(a).not.toBe(b)
  })
})
