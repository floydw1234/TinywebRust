import sodium from 'libsodium-wrappers'
import { sha256 } from '@noble/hashes/sha2.js'
import {
  getDeviceStore,
  getEnrollmentMeta,
  getMemberStore,
  initEnrollmentStores,
} from './enrollment'
import { computeEnvelopeDigest } from './envelope'
import { fromHex, toHex } from './hex'
import { serializeRawEnvelope } from './protobuf'

/**
 * Photo-wall posts (184) — the client half of
 * rust/src/photoposts.rs.
 *
 * A PhotoPostRecord is a signed JSON object carried in the
 * clear as the payload of a CONTENT_PHOTO_POST (184)
 * envelope: header version 1, schema version 1, timestamp =
 * created_at, sender = the posting member's DEVICE pubkey, no
 * recipients, no group, a 24-byte zero payload nonce, ephemeral
 * pubkey = the device pubkey, no key wraps, and an Ed25519
 * device-key signature over the envelope signing digest (see
 * utils/envelope.ts). Submission is POST /content/submit; the
 * node requires the record poster to equal the blob sender.
 *
 * Payload JSON (byte-checked against
 * `photo_post_payload_json` / `parse_photo_post_payload`
 * in photoposts.rs): exactly the fields
 *   {"post_id": "<32 hex>", "blob_id": "<64 hex>",
 *    "caption": "...",
 *    "poster_member_pubkey": "<64 hex>",
 *    "poster_device_pubkey": "<64 hex>",
 *    "created_at": <unix seconds>, "signature": "<128 hex>"}
 * with caption 0..=2000 UTF-8 bytes (empty allowed).
 *
 * post_id is DERIVED: first 16 bytes of
 *   SHA256("TWPOSTID\0" || blob_id raw 32).
 *
 * Record signature: Ed25519 by the poster DEVICE key over
 *   SHA256("TWPOST\0" || blob_id raw 32 || post_id raw 16 ||
 *          poster_member raw 32 || poster_device raw 32 ||
 *          created_at u64 LE || caption lp)
 * where `lp` is a u32 LE length prefix + UTF-8 bytes and the
 * signature field itself is excluded (`photo_post_digest`).
 */

export const CONTENT_PHOTO_POST = 184
export const POST_ID_SIZE = 16
export const MAX_CAPTION_BYTES = 2000

function utf8ByteLength(s: string): number {
  return new TextEncoder().encode(s).length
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

function digestOf(parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((n, p) => n + p.length, 0)
  const combined = new Uint8Array(total)
  let offset = 0
  for (const p of parts) {
    combined.set(p, offset)
    offset += p.length
  }
  return sha256(combined)
}

function requireBytes(name: string, bytes: Uint8Array, len: number): void {
  if (bytes.length !== len) throw new Error(`${name} is not ${len} bytes`)
}

// ---- Record + digest (pure) ----

export interface PhotoPostRecordData {
  blobId: Uint8Array // 32 bytes
  postId: Uint8Array // 16 bytes
  caption: string
  posterMemberPubkey: Uint8Array // 32 bytes
  posterDevicePubkey: Uint8Array // 32 bytes
  createdAt: number // unix seconds
  signature: Uint8Array // 64 bytes; excluded from the digest
}

/** Derived post id: first 16 bytes of SHA256("TWPOSTID\0" || blob_id raw 32). */
export function derivePostId(blobId: Uint8Array): Uint8Array {
  requireBytes('blob_id', blobId, 32)
  const digest = digestOf([new TextEncoder().encode('TWPOSTID\0'), blobId])
  return digest.slice(0, POST_ID_SIZE)
}

/** TWPOST digest (rust/src/photoposts.rs `photo_post_digest`; signature excluded). */
export function photoPostDigest(record: PhotoPostRecordData): Uint8Array {
  requireBytes('blob_id', record.blobId, 32)
  requireBytes('post_id', record.postId, POST_ID_SIZE)
  requireBytes('poster_member_pubkey', record.posterMemberPubkey, 32)
  requireBytes('poster_device_pubkey', record.posterDevicePubkey, 32)
  const captionBytes = new TextEncoder().encode(record.caption)
  return digestOf([
    new TextEncoder().encode('TWPOST\0'),
    record.blobId,
    record.postId,
    record.posterMemberPubkey,
    record.posterDevicePubkey,
    u64le(record.createdAt),
    u32le(captionBytes.length),
    captionBytes,
  ])
}

/** The type-184 payload JSON; every hex field is lowercase. */
export function photoPostPayloadJson(record: PhotoPostRecordData): Uint8Array {
  if (utf8ByteLength(record.caption) > MAX_CAPTION_BYTES) {
    throw new Error('caption is too long')
  }
  requireBytes('blob_id', record.blobId, 32)
  requireBytes('post_id', record.postId, POST_ID_SIZE)
  requireBytes('poster_member_pubkey', record.posterMemberPubkey, 32)
  requireBytes('poster_device_pubkey', record.posterDevicePubkey, 32)
  requireBytes('signature', record.signature, 64)
  return new TextEncoder().encode(
    JSON.stringify({
      post_id: toHex(record.postId),
      blob_id: toHex(record.blobId),
      caption: record.caption,
      poster_member_pubkey: toHex(record.posterMemberPubkey),
      poster_device_pubkey: toHex(record.posterDevicePubkey),
      created_at: record.createdAt,
      signature: toHex(record.signature),
    }),
  )
}

// ---- Envelope construction (mirrors build_photo_post_envelope_with_keys) ----

export interface PhotoPostKeys {
  memberPubkey: Uint8Array
  devicePubkey: Uint8Array
  deviceSecret: Uint8Array
}

/** Build one signed type-184 photo-post envelope with explicit keys. */
export async function buildPhotoPostEnvelopeWithKeys(
  blobId: Uint8Array,
  caption: string,
  keys: PhotoPostKeys,
  createdAt: number,
): Promise<Uint8Array> {
  await sodium.ready
  if (utf8ByteLength(caption) > MAX_CAPTION_BYTES) {
    throw new Error('caption is too long')
  }
  requireBytes('blob_id', blobId, 32)
  const record: PhotoPostRecordData = {
    blobId,
    postId: derivePostId(blobId),
    caption,
    posterMemberPubkey: keys.memberPubkey,
    posterDevicePubkey: keys.devicePubkey,
    createdAt,
    signature: new Uint8Array(64),
  }
  record.signature = sodium.crypto_sign_detached(
    photoPostDigest(record),
    keys.deviceSecret,
  )
  const payload = photoPostPayloadJson(record)
  const header = {
    version: 1,
    contentType: CONTENT_PHOTO_POST,
    schemaVersion: 1,
    timestamp: createdAt,
    senderPubkey: keys.devicePubkey,
    recipientsPubkey: [] as Uint8Array[],
    groupId: null,
  }
  const envelopeDigest = computeEnvelopeDigest(header, payload)
  const signature = sodium.crypto_sign_detached(envelopeDigest, keys.deviceSecret)
  return serializeRawEnvelope({
    header,
    payloadNonce: new Uint8Array(24),
    ephemeralPubkey: keys.devicePubkey,
    payloadCiphertext: payload,
    keywraps: [],
    signature,
  })
}

// ---- Enrolled-identity wrappers (photoComments.ts enrolledKeys pattern) ----

async function enrolledKeys(): Promise<PhotoPostKeys> {
  await initEnrollmentStores()
  const meta = getEnrollmentMeta()
  if (!meta) {
    throw new Error(
      'Photo posts need the enrolled identity from the Enroll tab (member + device keys).',
    )
  }
  const memberStore = getMemberStore()
  const deviceStore = getDeviceStore()
  if (!memberStore.isKeypairLoaded() || !deviceStore.isKeypairLoaded()) {
    throw new Error(
      'Enrollment keys are not loaded in this browser (storage was cleared?). Reset and re-enroll from the Enroll tab.',
    )
  }
  return {
    memberPubkey: memberStore.getPublicKey(),
    devicePubkey: deviceStore.getPublicKey(),
    deviceSecret: deviceStore._getPrivateKey(),
  }
}

/** Whether the enrolled member + device keys are available. */
export async function photoPostsIdentityReady(): Promise<boolean> {
  try {
    await enrolledKeys()
    return true
  } catch {
    return false
  }
}

function nowSeconds(): number {
  return Math.floor(Date.now() / 1000)
}

/** Build a signed type-184 photo-post envelope as the enrolled identity. */
export async function buildPhotoPostEnvelope(
  blobIdHex: string,
  caption: string,
  createdAt: number = nowSeconds(),
): Promise<Uint8Array> {
  await sodium.ready
  let blobId: Uint8Array
  try {
    blobId = fromHex(blobIdHex)
  } catch {
    throw new Error('blob_id is not 32 bytes of hex')
  }
  if (blobId.length !== 32) throw new Error('blob_id is not 32 bytes of hex')
  const keys = await enrolledKeys()
  return buildPhotoPostEnvelopeWithKeys(blobId, caption, keys, createdAt)
}
