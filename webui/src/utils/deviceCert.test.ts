import sodium from 'libsodium-wrappers'
import { sha256 } from '@noble/hashes/sha2.js'
import { beforeAll, describe, expect, it } from 'vitest'
import { buildDeviceRevocationAuth, deviceRevocationDigest } from './deviceCert'
import { toHex } from './hex'

function u64le(v: number): Uint8Array {
  const b = new Uint8Array(8)
  new DataView(b.buffer).setUint32(0, v & 0xffffffff, true)
  new DataView(b.buffer).setUint32(4, Math.floor(v / 0x100000000), true)
  return b
}

describe('founder device revocation auth', () => {
  beforeAll(async () => {
    await sodium.ready
  })

  it('matches the Rust device_revocation_digest and signs it with the founder device key', () => {
    const founder = sodium.crypto_sign_keypair()
    const founderMember = sodium.crypto_sign_keypair().publicKey
    const targetMember = new Uint8Array(32).fill(0x11)
    const targetDevice = new Uint8Array(32).fill(0x22)
    const timestamp = 1_700_000_000
    const reason = 'bench revoke proof'

    // Independent construction from rust/src/identity.rs:
    // SHA256("TWDEVREVOKE\0" || member || device || ts LE u64 || SHA256(reason))
    const parts = [
      new TextEncoder().encode('TWDEVREVOKE\0'),
      targetMember,
      targetDevice,
      u64le(timestamp),
      sha256(new TextEncoder().encode(reason)),
    ]
    const total = parts.reduce((n, p) => n + p.length, 0)
    const buf = new Uint8Array(total)
    let off = 0
    for (const p of parts) {
      buf.set(p, off)
      off += p.length
    }
    const expectedDigest = sha256(buf)
    expect(toHex(deviceRevocationDigest(targetMember, targetDevice, timestamp, reason))).toBe(
      toHex(expectedDigest),
    )

    const auth = buildDeviceRevocationAuth(
      founder.privateKey,
      founderMember,
      founder.publicKey,
      targetMember,
      targetDevice,
      reason,
      timestamp,
    )
    expect(auth.founder_member_pubkey).toBe(toHex(founderMember))
    expect(auth.founder_device_pubkey).toBe(toHex(founder.publicKey))
    expect(auth.timestamp).toBe(timestamp)
    expect(
      sodium.crypto_sign_verify_detached(
        sodium.from_hex(auth.signature),
        expectedDigest,
        founder.publicKey,
      ),
    ).toBe(true)
  })
})
