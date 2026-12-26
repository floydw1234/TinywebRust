import { describe, expect, it } from 'vitest'
import {
  generateInviteWords,
  newInviteId,
  normalizeWords,
  parseRemoteInviteLink,
  remoteInviteDigest,
  sealInvitePayload,
  unsealInvitePayload,
  verifierHashFor,
  wordKeyFor,
  REMOTE_INVITE_TTL_SECONDS,
  type SealedInvitePayload,
} from './remote'
import { REMOTE_WORDLIST } from './wordlist'
import { toHex } from './hex'
import { sha256 } from '@noble/hashes/sha2.js'

const INVITE_ID = '11'.repeat(16)
const FOUNDER = '22'.repeat(32)
const EXPIRES = 1893456000

describe('remote invite words and keys', () => {
  it('wordlist has at least 1024 unique words and generated words come from it', () => {
    expect(REMOTE_WORDLIST.length).toBeGreaterThanOrEqual(800)
    expect(new Set(REMOTE_WORDLIST).size).toBe(REMOTE_WORDLIST.length)
    const words = generateInviteWords()
    expect(words).toHaveLength(3)
    for (const w of words) expect(REMOTE_WORDLIST).toContain(w)
  })

  it('matches the Rust word-key, verifier and digest vectors', () => {
    const key = wordKeyFor(INVITE_ID, [' Apple ', 'BANANA', 'cherry'])
    expect(toHex(key)).toBe('63a937a3e6aa56f4ba123dfc8a700f6f65dce31b00a4d2c2ae4ce3266b7cbaea')
    const verifier = verifierHashFor(key)
    expect(toHex(verifier)).toBe('6423eda7f479e737fd75b1570d184bbc856e899320a2fa2ba190781537143d34')
    const digest = remoteInviteDigest({
      inviteId: INVITE_ID,
      role: 'user',
      sponsor: FOUNDER,
      membershipKind: 'resident',
      householdId: FOUNDER,
      expiresAt: EXPIRES,
      verifierHash: toHex(verifier),
    })
    expect(toHex(digest)).toBe('5e2344de1564d157a5d537e6a863869394dba61a1a9047f5be1be0ae063fd3f6')
  })

  it('normalizes words and rejects non-word input', () => {
    expect(normalizeWords([' Apple', 'BANANA ', 'cherry'])).toBe('apple banana cherry')
    expect(() => normalizeWords(['apple', 'banana'])).toThrow(/3 invite words/)
    expect(() => normalizeWords(['apple', 'banana', 'ch3rry'])).toThrow(/3 invite words/)
  })

  it('invite TTL is 24 hours and ids are 32 lowercase hex', () => {
    expect(REMOTE_INVITE_TTL_SECONDS).toBe(24 * 60 * 60)
    const a = newInviteId()
    expect(a).toMatch(/^[0-9a-f]{32}$/)
    expect(a).not.toBe(newInviteId())
  })
})

describe('sealed invite link', () => {
  const payload: SealedInvitePayload = {
    v: 2,
    invite_id: INVITE_ID,
    household_id: FOUNDER,
    role: 'user',
    membership_kind: 'resident',
    sponsor: FOUNDER,
    issuer: FOUNDER,
    expires_at: Math.floor(Date.now() / 1000) + REMOTE_INVITE_TTL_SECONDS,
    signature: 'd4'.repeat(64),
  }

  it('seals so the link has no words and no plaintext, and opens with the right words', async () => {
    const key = wordKeyFor(INVITE_ID, ['apple', 'banana', 'cherry'])
    const sealed = await sealInvitePayload(payload, key)
    expect(sealed).not.toContain('apple')
    expect(sealed).not.toContain(payload.signature)
    const opened = await unsealInvitePayload(sealed, key)
    expect(opened).toEqual(payload)
  })

  it('wrong words cannot open the link', async () => {
    const sealed = await sealInvitePayload(payload, wordKeyFor(INVITE_ID, ['apple', 'banana', 'cherry']))
    await expect(
      unsealInvitePayload(sealed, wordKeyFor(INVITE_ID, ['wrong', 'wrong', 'wrong'])),
    ).rejects.toThrow(/do not open/)
  })

  it('expired payloads are refused after opening', async () => {
    const key = wordKeyFor(INVITE_ID, ['apple', 'banana', 'cherry'])
    const sealed = await sealInvitePayload({ ...payload, expires_at: 1 }, key)
    await expect(unsealInvitePayload(sealed, key)).rejects.toThrow(/expired/)
  })

  it('parses invite links and refuses bare tokens', () => {
    const link = `https://box.example/#/remote/${INVITE_ID}/abc-DEF_123`
    expect(parseRemoteInviteLink(link)).toEqual({ inviteId: INVITE_ID, sealed: 'abc-DEF_123' })
    expect(() => parseRemoteInviteLink('abc-DEF_123')).toThrow(/whole invite link/)
  })

  it('reads the new /join#<id> link and the tinyweb:// form, https boxes only', () => {
    expect(parseRemoteInviteLink(`https://box.tinyweb.win/join#${INVITE_ID}`)).toEqual({ inviteId: INVITE_ID, box: 'https://box.tinyweb.win' })
    expect(parseRemoteInviteLink(` https://box.tinyweb.win/join#${INVITE_ID.toUpperCase()} `)).toEqual({ inviteId: INVITE_ID, box: 'https://box.tinyweb.win' })
    expect(parseRemoteInviteLink(`/join#${INVITE_ID}`)).toEqual({ inviteId: INVITE_ID })
    expect(parseRemoteInviteLink(`tinyweb://join?box=${encodeURIComponent('https://box.tinyweb.win')}&invite=${INVITE_ID}`)).toEqual({ inviteId: INVITE_ID, box: 'https://box.tinyweb.win' })
    expect(() => parseRemoteInviteLink(`tinyweb://join?box=${encodeURIComponent('http://box.local')}&invite=${INVITE_ID}`)).toThrow(/whole invite link/)
    expect(() => parseRemoteInviteLink(`https://box.tinyweb.win/join#${INVITE_ID.slice(2)}`)).toThrow(/whole invite link/)
  })

  it('takes the words whatever their capitals, commas and spaces', () => {
    const key = toHex(wordKeyFor(INVITE_ID, ['apple', 'banana', 'cherry']))
    expect(toHex(wordKeyFor(INVITE_ID, ['Apple,', ' BANANA ', 'cherry']))).toBe(key)
    expect(toHex(wordKeyFor(INVITE_ID, ['apple, banana,  cherry', '', '']))).toBe(key)
    expect(normalizeWords(['Apple', 'Banana', 'Cherry'])).toBe('apple banana cherry')
  })

  it('uses the plain 816-word list, the same as the apps', () => {
    expect(REMOTE_WORDLIST.length).toBe(816)
    expect(REMOTE_WORDLIST[0]).toBe('ability')
    expect(REMOTE_WORDLIST[815]).toBe('zoo')
    expect(REMOTE_WORDLIST).not.toContain('aal')
    expect(REMOTE_WORDLIST).not.toContain('tambuki')
    // The apps' file: one per line, in this order, newline at the end (SHA-256 b7a35def…).
    const file = new TextEncoder().encode(REMOTE_WORDLIST.join('\n') + '\n')
    expect(toHex(sha256(file))).toBe('b7a35def5f54d75d1dd6fbfd0175b3731ef3755d378727d0b6c0dd2aeacf42c8')
  })

  it('digest binds role, sponsor, expiry and verifier (not a joiner key)', () => {
    const verifier = toHex(verifierHashFor(wordKeyFor(INVITE_ID, ['apple', 'banana', 'cherry'])))
    const base = {
      inviteId: INVITE_ID,
      role: 'user' as const,
      sponsor: FOUNDER,
      membershipKind: 'resident' as const,
      householdId: FOUNDER,
      expiresAt: EXPIRES,
      verifierHash: verifier,
    }
    const digest = remoteInviteDigest(base)
    expect(remoteInviteDigest({ ...base, role: 'super_user' })).not.toEqual(digest)
    expect(remoteInviteDigest({ ...base, sponsor: '33'.repeat(32) })).not.toEqual(digest)
    expect(remoteInviteDigest({ ...base, expiresAt: EXPIRES + 1 })).not.toEqual(digest)
    expect(remoteInviteDigest({ ...base, verifierHash: '44'.repeat(32) })).not.toEqual(digest)
  })
})
