import { describe, expect, it } from 'vitest'
import sodium from 'libsodium-wrappers'
import { sha256 } from '@noble/hashes/sha2.js'
import { computeEnvelopeDigest } from './envelope'
import { toHex } from './hex'
import { deserializeRawEnvelope } from './protobuf'
import {
  buildPhotoCommentEnvelopeWithKeys,
  photoCommentDigest,
  photoCommentPayloadJson,
  CONTENT_PHOTO_COMMENT,
  type PhotoCommentRecordData,
} from './photoComments'

function seq(start: number, len = 32): Uint8Array {
  const b = new Uint8Array(len)
  for (let i = 0; i < len; i++) b[i] = (start + i) & 0xff
  return b
}

function parse(bytes: Uint8Array): Record<string, unknown> {
  return JSON.parse(new TextDecoder().decode(bytes)) as Record<string, unknown>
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

/** Independent TWPHOTO digest recomputation (field order from photocomments.rs). */
function expectedDigest(r: PhotoCommentRecordData): Uint8Array {
  const textBytes = new TextEncoder().encode(r.text)
  const parts: Uint8Array[] = [
    new TextEncoder().encode('TWPHOTO\0'),
    r.photoBlobId,
    r.commentId,
    r.actorMemberPubkey,
    r.actorDevicePubkey,
    u64le(r.createdAt),
    u32le(textBytes.length),
    textBytes,
  ]
  const combined = new Uint8Array(parts.reduce((n, p) => n + p.length, 0))
  let off = 0
  for (const p of parts) {
    combined.set(p, off)
    off += p.length
  }
  return sha256(combined)
}

describe('photo comment record (rust/src/photocomments.rs)', () => {
  const createdAt = 1700000100

  function record(): PhotoCommentRecordData {
    return {
      photoBlobId: seq(0),
      commentId: seq(64, 16),
      text: 'bench comment 1700000100',
      actorMemberPubkey: seq(32),
      actorDevicePubkey: seq(96),
      createdAt,
      signature: seq(128, 64),
    }
  }

  it('pins content type 176', () => {
    expect(CONTENT_PHOTO_COMMENT).toBe(176)
  })

  it('digest matches the TWPHOTO field order exactly', () => {
    const r = record()
    expect(toHex(photoCommentDigest(r))).toBe(toHex(expectedDigest(r)))
    // Signature is excluded: changing it must not change the digest.
    const other = { ...r, signature: seq(200, 64) }
    expect(toHex(photoCommentDigest(other))).toBe(toHex(expectedDigest(r)))
  })

  it('payload JSON carries exactly the Rust parser fields, hex lowercase', () => {
    const r = record()
    const payload = parse(photoCommentPayloadJson(r))
    expect(Object.keys(payload).sort()).toEqual(
      [
        'actor_device_pubkey',
        'actor_member_pubkey',
        'comment_id',
        'created_at',
        'photo',
        'signature',
        'text',
      ].sort(),
    )
    expect(payload).toEqual({
      photo: toHex(r.photoBlobId),
      text: r.text,
      comment_id: toHex(r.commentId),
      actor_member_pubkey: toHex(r.actorMemberPubkey),
      actor_device_pubkey: toHex(r.actorDevicePubkey),
      created_at: createdAt,
      signature: toHex(r.signature),
    })
  })

  it('rejects text the Rust parser rejects', () => {
    const r = record()
    expect(() => photoCommentPayloadJson({ ...r, text: '' })).toThrow()
    expect(() => photoCommentPayloadJson({ ...r, text: 'a'.repeat(4097) })).toThrow()
    expect(() => photoCommentDigest({ ...r, photoBlobId: seq(0, 31) })).toThrow()
  })

  it('builds a verifiable type-176 envelope with a verifiable record signature', async () => {
    await sodium.ready
    const deviceKp = sodium.crypto_sign_seed_keypair(seq(7))
    const memberKp = sodium.crypto_sign_seed_keypair(seq(77))
    const keys = {
      memberPubkey: memberKp.publicKey,
      devicePubkey: deviceKp.publicKey,
      deviceSecret: deviceKp.privateKey,
    }
    const commentId = seq(64, 16)
    const bytes = await buildPhotoCommentEnvelopeWithKeys(
      seq(0),
      'hello wall',
      keys,
      createdAt,
      commentId,
    )
    const env = deserializeRawEnvelope(bytes)
    expect(env.header.version).toBe(1)
    expect(env.header.contentType).toBe(176)
    expect(env.header.schemaVersion).toBe(1)
    expect(env.header.timestamp).toBe(createdAt)
    expect(toHex(env.header.senderPubkey)).toBe(toHex(deviceKp.publicKey))
    expect(env.header.recipientsPubkey).toEqual([])
    expect(env.header.groupId).toBeNull()
    expect(env.payloadNonce).toEqual(new Uint8Array(24))
    expect(toHex(env.ephemeralPubkey)).toBe(toHex(deviceKp.publicKey))
    expect(env.keywraps).toEqual([])
    const digest = computeEnvelopeDigest(env.header, env.payloadCiphertext)
    expect(sodium.crypto_sign_verify_detached(env.signature, digest, deviceKp.publicKey)).toBe(true)

    const payload = parse(env.payloadCiphertext)
    expect(payload.photo).toBe(toHex(seq(0)))
    expect(payload.text).toBe('hello wall')
    expect(payload.comment_id).toBe(toHex(commentId))
    expect(payload.actor_member_pubkey).toBe(toHex(memberKp.publicKey))
    expect(payload.actor_device_pubkey).toBe(toHex(deviceKp.publicKey))
    expect(payload.created_at).toBe(createdAt)
    // Record signature verifies over the independently recomputed TWPHOTO digest.
    const rec: PhotoCommentRecordData = {
      photoBlobId: seq(0),
      commentId,
      text: 'hello wall',
      actorMemberPubkey: memberKp.publicKey,
      actorDevicePubkey: deviceKp.publicKey,
      createdAt,
      signature: new Uint8Array(64),
    }
    const sigHex = payload.signature as string
    const sig = new Uint8Array(sigHex.length / 2)
    for (let i = 0; i < sig.length; i++) sig[i] = parseInt(sigHex.substr(i * 2, 2), 16)
    expect(sodium.crypto_sign_verify_detached(sig, expectedDigest(rec), deviceKp.publicKey)).toBe(
      true,
    )
  })
})
