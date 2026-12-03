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
 * Photo-wall comments (176) — the client half of
 * rust/src/photocomments.rs.
 *
 * A PhotoCommentRecord is a signed JSON object carried in the
 * clear as the payload of a CONTENT_PHOTO_COMMENT (176)
 * envelope: header version 1, schema version 1, timestamp =
 * created_at, sender = the acting member's DEVICE pubkey, no
 * recipients, no group, a 24-byte zero payload nonce, ephemeral
 * pubkey = the device pubkey, no key wraps, and an Ed25519
 * device-key signature over the envelope signing digest (see
 * utils/envelope.ts). Submission is POST /content/submit; the
 * node requires the record actor to equal the TWREQUEST
 * requester.
 *
 * Payload JSON (byte-checked against
 * `photo_comment_payload_json` / `parse_photo_comment_payload`
 * in photocomments.rs): exactly the fields
 *   {"photo": "<64 hex>", "text": "...",
 *    "comment_id": "<32 hex>",
 *    "actor_member_pubkey": "<64 hex>",
 *    "actor_device_pubkey": "<64 hex>",
 *    "created_at": <unix seconds>, "signature": "<128 hex>"}
 * with text 1..=4096 UTF-8 bytes.
 *
 * Record signature: Ed25519 by the actor DEVICE key over
 *   SHA256("TWPHOTO\0" || photo raw 32 || comment_id raw 16 ||
 *          actor_member raw 32 || actor_device raw 32 ||
 *          created_at u64 LE || text lp)
 * where `lp` is a u32 LE length prefix + UTF-8 bytes and the
 * signature field itself is excluded (`photo_comment_digest`).
 * The Dec 1, 2026 live break was a shape mismatch on exactly
 * this digest, so the field order above is pinned by tests.
 */

export const CONTENT_PHOTO_COMMENT = 176
export const COMMENT_ID_SIZE = 16
export const MAX_COMMENT_TEXT_BYTES = 4096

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

export interface PhotoCommentRecordData {
  photoBlobId: Uint8Array // 32 bytes
  commentId: Uint8Array // 16 bytes
  text: string
  actorMemberPubkey: Uint8Array // 32 bytes
  actorDevicePubkey: Uint8Array // 32 bytes
  createdAt: number // unix seconds
  signature: Uint8Array // 64 bytes; excluded from the digest
}

/** TWPHOTO digest (rust/src/photocomments.rs `photo_comment_digest`; signature excluded). */
export function photoCommentDigest(record: PhotoCommentRecordData): Uint8Array {
  requireBytes('photo', record.photoBlobId, 32)
  requireBytes('comment_id', record.commentId, COMMENT_ID_SIZE)
  requireBytes('actor_member_pubkey', record.actorMemberPubkey, 32)
  requireBytes('actor_device_pubkey', record.actorDevicePubkey, 32)
  const textBytes = new TextEncoder().encode(record.text)
  return digestOf([
    new TextEncoder().encode('TWPHOTO\0'),
    record.photoBlobId,
    record.commentId,
    record.actorMemberPubkey,
    record.actorDevicePubkey,
    u64le(record.createdAt),
    u32le(textBytes.length),
    textBytes,
  ])
}

/** The type-176 payload JSON; every hex field is lowercase. */
export function photoCommentPayloadJson(record: PhotoCommentRecordData): Uint8Array {
  if (record.text.length === 0 || utf8ByteLength(record.text) > MAX_COMMENT_TEXT_BYTES) {
    throw new Error('comment text is empty or too long')
  }
  requireBytes('photo', record.photoBlobId, 32)
  requireBytes('comment_id', record.commentId, COMMENT_ID_SIZE)
  requireBytes('actor_member_pubkey', record.actorMemberPubkey, 32)
  requireBytes('actor_device_pubkey', record.actorDevicePubkey, 32)
  requireBytes('signature', record.signature, 64)
  return new TextEncoder().encode(
    JSON.stringify({
      photo: toHex(record.photoBlobId),
      text: record.text,
      comment_id: toHex(record.commentId),
      actor_member_pubkey: toHex(record.actorMemberPubkey),
      actor_device_pubkey: toHex(record.actorDevicePubkey),
      created_at: record.createdAt,
      signature: toHex(record.signature),
    }),
  )
}

// ---- Envelope construction (mirrors build_photo_comment_envelope_with_keys) ----

export interface PhotoCommentKeys {
  memberPubkey: Uint8Array
  devicePubkey: Uint8Array
  deviceSecret: Uint8Array
}

/** Build one signed type-176 photo-comment envelope with explicit keys. */
export async function buildPhotoCommentEnvelopeWithKeys(
  photoBlobId: Uint8Array,
  text: string,
  keys: PhotoCommentKeys,
  createdAt: number,
  commentId: Uint8Array = sodium.randombytes_buf(COMMENT_ID_SIZE),
): Promise<Uint8Array> {
  await sodium.ready
  const record: PhotoCommentRecordData = {
    photoBlobId,
    commentId,
    text,
    actorMemberPubkey: keys.memberPubkey,
    actorDevicePubkey: keys.devicePubkey,
    createdAt,
    signature: new Uint8Array(64),
  }
  record.signature = sodium.crypto_sign_detached(
    photoCommentDigest(record),
    keys.deviceSecret,
  )
  const payload = photoCommentPayloadJson(record)
  const header = {
    version: 1,
    contentType: CONTENT_PHOTO_COMMENT,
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

// ---- Enrolled-identity wrappers (chores.ts enrolledKeys pattern) ----

async function enrolledKeys(): Promise<PhotoCommentKeys> {
  await initEnrollmentStores()
  const meta = getEnrollmentMeta()
  if (!meta) {
    throw new Error(
      'Photo comments need the enrolled identity from the Enroll tab (member + device keys).',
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
export async function photoCommentsIdentityReady(): Promise<boolean> {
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

/** Build a signed type-176 photo-comment envelope as the enrolled identity. */
export async function buildPhotoCommentEnvelope(
  photoIdHex: string,
  text: string,
  createdAt: number = nowSeconds(),
): Promise<Uint8Array> {
  await sodium.ready
  let photoBlobId: Uint8Array
  try {
    photoBlobId = fromHex(photoIdHex)
  } catch {
    throw new Error('photo is not 32 bytes of hex')
  }
  if (photoBlobId.length !== 32) throw new Error('photo is not 32 bytes of hex')
  const keys = await enrolledKeys()
  return buildPhotoCommentEnvelopeWithKeys(photoBlobId, text, keys, createdAt)
}
