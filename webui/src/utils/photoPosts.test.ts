import { describe, expect, it } from 'vitest'
import sodium from 'libsodium-wrappers'
import { sha256 } from '@noble/hashes/sha2.js'
import { computeEnvelopeDigest } from './envelope'
import { fromHex, toHex } from './hex'
import { deserializeRawEnvelope } from './protobuf'
import {
  buildPhotoPostEnvelopeWithKeys,
  derivePostId,
  photoPostDigest,
  photoPostPayloadJson,
  CONTENT_PHOTO_POST,
  MAX_CAPTION_BYTES,
  POST_ID_SIZE,
  type PhotoPostRecordData,
} from './photoPosts'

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

function concat(parts: Uint8Array[]): Uint8Array {
  const combined = new Uint8Array(parts.reduce((n, p) => n + p.length, 0))
  let off = 0
  for (const p of parts) {
    combined.set(p, off)
    off += p.length
  }
  return combined
}

/** Independent derived post_id recomputation (spec: TWPOSTID domain). */
function expectedPostId(blobId: Uint8Array): Uint8Array {
  const digest = sha256(concat([new TextEncoder().encode('TWPOSTID\0'), blobId]))
  return digest.slice(0, 16)
}

/** Independent TWPOST digest recomputation (field order from photoposts.rs). */
function expectedDigest(r: PhotoPostRecordData): Uint8Array {
  const captionBytes = new TextEncoder().encode(r.caption)
  const parts: Uint8Array[] = [
    new TextEncoder().encode('TWPOST\0'),
    r.blobId,
    r.postId,
    r.posterMemberPubkey,
    r.posterDevicePubkey,
    u64le(r.createdAt),
    u32le(captionBytes.length),
    captionBytes,
  ]
  return sha256(concat(parts))
}

describe('photo post record (rust/src/photoposts.rs)', () => {
  const createdAt = 1700000200

  function record(): PhotoPostRecordData {
    const blobId = seq(0)
    return {
      blobId,
      postId: expectedPostId(blobId),
      caption: 'bench post 1700000200',
      posterMemberPubkey: seq(32),
      posterDevicePubkey: seq(96),
      createdAt,
      signature: seq(128, 64),
    }
  }

  it('pins content type 184 and sizes', () => {
    expect(CONTENT_PHOTO_POST).toBe(184)
    expect(POST_ID_SIZE).toBe(16)
    expect(MAX_CAPTION_BYTES).toBe(2000)
  })

  it('derivePostId matches the TWPOSTID derivation exactly', () => {
    const blobId = seq(0)
    expect(toHex(derivePostId(blobId))).toBe(toHex(expectedPostId(blobId)))
    expect(derivePostId(blobId).length).toBe(16)
    // A different blob derives a different id.
    expect(toHex(derivePostId(seq(50)))).toBe(toHex(expectedPostId(seq(50))))
    expect(toHex(derivePostId(seq(50)))).not.toBe(toHex(derivePostId(blobId)))
    expect(() => derivePostId(seq(0, 31))).toThrow()
  })

  it('digest matches the TWPOST field order exactly', () => {
    const r = record()
    expect(toHex(photoPostDigest(r))).toBe(toHex(expectedDigest(r)))
    // Signature is excluded: changing it must not change the digest.
    const other = { ...r, signature: seq(200, 64) }
    expect(toHex(photoPostDigest(other))).toBe(toHex(expectedDigest(r)))
  })

  it('payload JSON carries exactly the Rust parser fields, hex lowercase', () => {
    const r = record()
    const payload = parse(photoPostPayloadJson(r))
    expect(Object.keys(payload).sort()).toEqual(
      [
        'blob_id',
        'caption',
        'created_at',
        'post_id',
        'poster_device_pubkey',
        'poster_member_pubkey',
        'signature',
      ].sort(),
    )
    expect(payload).toEqual({
      post_id: toHex(r.postId),
      blob_id: toHex(r.blobId),
      caption: r.caption,
      poster_member_pubkey: toHex(r.posterMemberPubkey),
      poster_device_pubkey: toHex(r.posterDevicePubkey),
      created_at: createdAt,
      signature: toHex(r.signature),
    })
    // Hex fields are lowercase (toHex of seq bytes already is, but pin length/case).
    expect(payload.post_id).toMatch(/^[0-9a-f]{32}$/)
    expect(payload.blob_id).toMatch(/^[0-9a-f]{64}$/)
    expect(payload.signature).toMatch(/^[0-9a-f]{128}$/)
  })

  it('accepts empty caption, 2000 bytes ok, 2001 throws', () => {
    const r = record()
    expect(() => photoPostPayloadJson({ ...r, caption: '' })).not.toThrow()
    expect(parse(photoPostPayloadJson({ ...r, caption: '' })).caption).toBe('')
    expect(() => photoPostPayloadJson({ ...r, caption: 'a'.repeat(2000) })).not.toThrow()
    expect(() => photoPostPayloadJson({ ...r, caption: 'a'.repeat(2001) })).toThrow()
    // UTF-8 bytes, not chars: 1001 two-byte chars = 2002 bytes throws.
    expect(() => photoPostPayloadJson({ ...r, caption: 'é'.repeat(1000) })).not.toThrow()
    expect(() => photoPostPayloadJson({ ...r, caption: 'é'.repeat(1001) })).toThrow()
    expect(() => photoPostDigest({ ...r, blobId: seq(0, 31) })).toThrow()
    expect(() => photoPostDigest({ ...r, postId: seq(0, 15) })).toThrow()
  })

  it('builds a verifiable type-184 envelope with a verifiable record signature', async () => {
    await sodium.ready
    const deviceKp = sodium.crypto_sign_seed_keypair(seq(7))
    const memberKp = sodium.crypto_sign_seed_keypair(seq(77))
    const keys = {
      memberPubkey: memberKp.publicKey,
      devicePubkey: deviceKp.publicKey,
      deviceSecret: deviceKp.privateKey,
    }
    const blobId = seq(0)
    const bytes = await buildPhotoPostEnvelopeWithKeys(
      blobId,
      'hello wall post',
      keys,
      createdAt,
    )
    const env = deserializeRawEnvelope(bytes)
    expect(env.header.version).toBe(1)
    expect(env.header.contentType).toBe(184)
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
    expect(payload.blob_id).toBe(toHex(blobId))
    expect(payload.post_id).toBe(toHex(expectedPostId(blobId)))
    expect(payload.caption).toBe('hello wall post')
    expect(payload.poster_member_pubkey).toBe(toHex(memberKp.publicKey))
    expect(payload.poster_device_pubkey).toBe(toHex(deviceKp.publicKey))
    expect(payload.created_at).toBe(createdAt)
    // Record signature verifies over the independently recomputed TWPOST digest.
    const rec: PhotoPostRecordData = {
      blobId,
      postId: expectedPostId(blobId),
      caption: 'hello wall post',
      posterMemberPubkey: memberKp.publicKey,
      posterDevicePubkey: deviceKp.publicKey,
      createdAt,
      signature: new Uint8Array(64),
    }
    const sigHex = payload.signature as string
    const sig = fromHex(sigHex)
    expect(sodium.crypto_sign_verify_detached(sig, expectedDigest(rec), deviceKp.publicKey)).toBe(
      true,
    )
    // And over the module digest as well.
    expect(sodium.crypto_sign_verify_detached(sig, photoPostDigest(rec), deviceKp.publicKey)).toBe(
      true,
    )
  })

  it('builds an envelope with an empty caption', async () => {
    await sodium.ready
    const deviceKp = sodium.crypto_sign_seed_keypair(seq(7))
    const memberKp = sodium.crypto_sign_seed_keypair(seq(77))
    const keys = {
      memberPubkey: memberKp.publicKey,
      devicePubkey: deviceKp.publicKey,
      deviceSecret: deviceKp.privateKey,
    }
    const bytes = await buildPhotoPostEnvelopeWithKeys(seq(0), '', keys, createdAt)
    const env = deserializeRawEnvelope(bytes)
    expect(env.header.contentType).toBe(184)
    expect(parse(env.payloadCiphertext).caption).toBe('')
  })

  it('rejects a caption over 2000 bytes in the envelope builder', async () => {
    await sodium.ready
    const deviceKp = sodium.crypto_sign_seed_keypair(seq(7))
    const memberKp = sodium.crypto_sign_seed_keypair(seq(77))
    const keys = {
      memberPubkey: memberKp.publicKey,
      devicePubkey: deviceKp.publicKey,
      deviceSecret: deviceKp.privateKey,
    }
    await expect(
      buildPhotoPostEnvelopeWithKeys(seq(0), 'a'.repeat(2001), keys, createdAt),
    ).rejects.toThrow()
  })
})
