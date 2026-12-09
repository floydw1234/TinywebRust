import sodium from 'libsodium-wrappers'
import { sha256 } from '@noble/hashes/sha2.js'
import { describe, expect, it } from 'vitest'
import {
  ENROLL_ROLE_BYTES,
  enrollmentApprovalDigestV2,
  presenceDigest,
  signEnrollmentApprovalV2,
  signPresenceProof,
} from './enrollment'
import { fromHex, toHex } from './hex'

const NOW = 1_700_000_000

function filled(v: number): Uint8Array {
  return new Uint8Array(32).fill(v)
}

function u64le(v: number): Uint8Array {
  const b = new Uint8Array(8)
  new DataView(b.buffer).setUint32(0, v >>> 0, true)
  new DataView(b.buffer).setUint32(4, Math.floor(v / 0x100000000) >>> 0, true)
  return b
}

function concat(parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0))
  let o = 0
  for (const p of parts) {
    out.set(p, o)
    o += p.length
  }
  return out
}

describe('enrollmentApprovalDigestV2', () => {
  it('matches the Rust known-answer layout (fledgling + sponsor)', () => {
    const member = filled(0x11)
    const device = filled(0x22)
    const certHash = filled(0x33)
    const sponsor = filled(0x44)
    const expected = sha256(
      concat([
        new TextEncoder().encode('TWENROLLAPPROVE2\0'),
        member,
        device,
        certHash,
        u64le(NOW),
        new Uint8Array([2]),
        sponsor,
      ]),
    )
    expect(toHex(enrollmentApprovalDigestV2(member, device, certHash, NOW, 'fledgling', sponsor))).toBe(
      toHex(expected),
    )
  })

  it('binds role and sponsor, and zeroes the sponsor for non-fledgling roles', () => {
    const member = filled(0x11)
    const device = filled(0x22)
    const certHash = filled(0x33)
    const sponsor = filled(0x44)
    const user = enrollmentApprovalDigestV2(member, device, certHash, NOW, 'user')
    const userWithSponsorArg = enrollmentApprovalDigestV2(member, device, certHash, NOW, 'user', sponsor)
    const fledgling = enrollmentApprovalDigestV2(member, device, certHash, NOW, 'fledgling', sponsor)
    expect(toHex(userWithSponsorArg)).toBe(toHex(user))
    expect(toHex(fledgling)).not.toBe(toHex(user))
    expect(ENROLL_ROLE_BYTES).toEqual({ user: 0, super_user: 1, fledgling: 2 })
    expect(() => enrollmentApprovalDigestV2(member, device, certHash, NOW, 'fledgling')).toThrow(
      /sponsor/,
    )
  })

  it('signs a signature the approver device key verifies over the digest', async () => {
    await sodium.ready
    const kp = sodium.crypto_sign_keypair()
    const sigHex = signEnrollmentApprovalV2(
      kp.privateKey,
      filled(0x11),
      filled(0x22),
      filled(0x33),
      NOW,
      'user',
    )
    const digest = enrollmentApprovalDigestV2(filled(0x11), filled(0x22), filled(0x33), NOW, 'user')
    expect(sodium.crypto_sign_verify_detached(fromHex(sigHex), digest, kp.publicKey)).toBe(true)
  })
})

describe('presenceDigest', () => {
  it('matches the Rust TWPRESENCE layout', () => {
    const nonce = filled(0xaa)
    const codeHash = filled(0xbb)
    const parentDevice = filled(0xcc)
    const expected = sha256(
      concat([new TextEncoder().encode('TWPRESENCE\0'), nonce, codeHash, parentDevice]),
    )
    expect(toHex(presenceDigest(nonce, codeHash, parentDevice))).toBe(toHex(expected))
  })

  it('signs a proof the joiner device key verifies over the digest', async () => {
    await sodium.ready
    const kp = sodium.crypto_sign_keypair()
    const nonceHex = toHex(filled(0xaa))
    const codeHashHex = toHex(filled(0xbb))
    const parentHex = toHex(filled(0xcc))
    const sigHex = signPresenceProof(kp.privateKey, nonceHex, codeHashHex, parentHex)
    const digest = presenceDigest(filled(0xaa), filled(0xbb), filled(0xcc))
    expect(sodium.crypto_sign_verify_detached(fromHex(sigHex), digest, kp.publicKey)).toBe(true)
  })
})
