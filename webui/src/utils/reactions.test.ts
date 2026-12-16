import { describe, expect, it } from 'vitest'
import sodium from 'libsodium-wrappers'
import { sha256 } from '@noble/hashes/sha2.js'
import { computeEnvelopeDigest } from './envelope'
import { toHex } from './hex'
import {
  deserializeMessageReaction,
  deserializeRawEnvelope,
  CONTENT_MESSAGE_REACTION,
  type MessageReactionData,
} from './protobuf'
import { buildReactionEnvelopeWithKeys, reactionDigest } from './reactions'

function seq(start: number, len = 32): Uint8Array {
  const b = new Uint8Array(len)
  for (let i = 0; i < len; i++) b[i] = (start + i) & 0xff
  return b
}

function u32le(v: number): Uint8Array {
  const b = new Uint8Array(4)
  new DataView(b.buffer).setUint32(0, v, true)
  return b
}

function u64le(v: number): Uint8Array {
  const b = new Uint8Array(8)
  const view = new DataView(b.buffer)
  view.setUint32(0, v & 0xffffffff, true)
  view.setUint32(4, Math.floor(v / 0x100000000), true)
  return b
}

/** Independent TWREACT digest recomputation (field order from reactions.rs). */
function expectedDigest(r: MessageReactionData): Uint8Array {
  const enc = new TextEncoder()
  const parts: Uint8Array[] = [enc.encode('TWREACT\0')]
  const lp = (s: string) => {
    const bytes = enc.encode(s)
    parts.push(u32le(bytes.length))
    parts.push(bytes)
  }
  lp(r.targetId)
  lp(r.context)
  lp(r.emoji)
  parts.push(new Uint8Array([r.removed ? 1 : 0]))
  parts.push(u64le(r.updatedAt))
  parts.push(r.actorMemberPubkey)
  parts.push(r.actorDevicePubkey)
  const combined = new Uint8Array(parts.reduce((n, p) => n + p.length, 0))
  let off = 0
  for (const p of parts) {
    combined.set(p, off)
    off += p.length
  }
  return sha256(combined)
}

describe('message reaction record (rust/src/reactions.rs)', () => {
  const updatedAt = 1700000100

  function record(): MessageReactionData {
    return {
      targetId: ':aabb:0:1700000000',
      context: 'aabbcc',
      emoji: '❤️',
      removed: false,
      updatedAt,
      actorMemberPubkey: seq(32),
      actorDevicePubkey: seq(96),
      signature: seq(128, 64),
    }
  }

  it('pins content type 163', () => {
    expect(CONTENT_MESSAGE_REACTION).toBe(163)
  })

  it('digest matches the TWREACT field order exactly', () => {
    const r = record()
    expect(toHex(reactionDigest(r))).toBe(toHex(expectedDigest(r)))
    const other = { ...r, signature: seq(200, 64) }
    expect(toHex(reactionDigest(other))).toBe(toHex(expectedDigest(r)))
  })

  it('builds a verifiable type-163 envelope with a verifiable record signature', async () => {
    await sodium.ready
    const deviceKp = sodium.crypto_sign_seed_keypair(seq(7))
    const memberKp = sodium.crypto_sign_seed_keypair(seq(77))
    const keys = {
      memberPubkey: memberKp.publicKey,
      devicePubkey: deviceKp.publicKey,
      deviceSecret: deviceKp.privateKey,
    }
    const bytes = await buildReactionEnvelopeWithKeys(
      ':aabb:0:1700000000',
      'aabbcc',
      '👍',
      false,
      keys,
      updatedAt,
    )
    const env = deserializeRawEnvelope(bytes)
    expect(env.header.version).toBe(1)
    expect(env.header.contentType).toBe(163)
    expect(env.header.schemaVersion).toBe(1)
    expect(env.header.timestamp).toBe(updatedAt)
    expect(toHex(env.header.senderPubkey)).toBe(toHex(deviceKp.publicKey))
    expect(env.header.recipientsPubkey).toEqual([])
    expect(env.keywraps).toEqual([])
    const digest = computeEnvelopeDigest(env.header, env.payloadCiphertext)
    expect(
      sodium.crypto_sign_verify_detached(env.signature, digest, deviceKp.publicKey),
    ).toBe(true)
    const rec = deserializeMessageReaction(env.payloadCiphertext)
    expect(rec.targetId).toBe(':aabb:0:1700000000')
    expect(rec.emoji).toBe('👍')
    expect(rec.removed).toBe(false)
    expect(
      sodium.crypto_sign_verify_detached(rec.signature, reactionDigest(rec), deviceKp.publicKey),
    ).toBe(true)
  })

  it('removal carries empty emoji and removed=true', async () => {
    await sodium.ready
    const deviceKp = sodium.crypto_sign_seed_keypair(seq(7))
    const memberKp = sodium.crypto_sign_seed_keypair(seq(77))
    const keys = {
      memberPubkey: memberKp.publicKey,
      devicePubkey: deviceKp.publicKey,
      deviceSecret: deviceKp.privateKey,
    }
    const bytes = await buildReactionEnvelopeWithKeys(
      ':aabb:0:1700000000',
      'aabbcc',
      '👍',
      true,
      keys,
      updatedAt,
    )
    const rec = deserializeMessageReaction(deserializeRawEnvelope(bytes).payloadCiphertext)
    expect(rec.removed).toBe(true)
    expect(rec.emoji).toBe('')
  })

  it('rejects an empty target/context and an empty live emoji', async () => {
    await sodium.ready
    const deviceKp = sodium.crypto_sign_seed_keypair(seq(7))
    const memberKp = sodium.crypto_sign_seed_keypair(seq(77))
    const keys = {
      memberPubkey: memberKp.publicKey,
      devicePubkey: deviceKp.publicKey,
      deviceSecret: deviceKp.privateKey,
    }
    await expect(
      buildReactionEnvelopeWithKeys('', 'aabbcc', '👍', false, keys, updatedAt),
    ).rejects.toThrow()
    await expect(
      buildReactionEnvelopeWithKeys(':aabb:0:1', '', '👍', false, keys, updatedAt),
    ).rejects.toThrow()
    await expect(
      buildReactionEnvelopeWithKeys(':aabb:0:1', 'aabbcc', '', false, keys, updatedAt),
    ).rejects.toThrow()
  })
})
