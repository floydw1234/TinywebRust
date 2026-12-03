import sodium from 'libsodium-wrappers'
import { sha256 } from '@noble/hashes/sha2.js'
import {
  getDeviceStore,
  getEnrollmentMeta,
  getMemberStore,
  initEnrollmentStores,
} from './enrollment'
import { computeEnvelopeDigest } from './envelope'
import {
  CONTENT_MISSED_CALL_NOTE,
  serializeMissedCallNote,
  serializeRawEnvelope,
  type MissedCallNoteData,
} from './protobuf'

/**
 * Missed-call notes (172) — the client half of
 * rust/src/missed.rs and iPhone
 * TinyWeb/Protocol/MissedNotes.swift.
 *
 * One MissedCallNote record per missed call, carried in the
 * clear as the payload of a CONTENT_MISSED_CALL_NOTE (172)
 * envelope and signed by the calling member's DEVICE key.
 * The caller may attach a voice note (voice_blob_id 32 bytes
 * + duration + format, e.g. "m4a"); a note with no voice
 * fields is a plain missed-call note. There is no version
 * rule: every missed call is a distinct note, read back by
 * the callee newest first (GET /missed-notes?since=...,
 * which only ever returns notes addressed to the caller).
 *
 * Record signature: Ed25519 by the caller DEVICE key over
 *   SHA256("TWMISS\0" || call_id raw 16 || caller_member
 *          raw 32 || caller_device raw 32 || callee_member
 *          raw 32 || created_at u64 LE || lp(voice_blob_id)
 *          || voice_duration_seconds u64 LE ||
 *          lp(voice_format))
 * where `lp` is a u32 LE length prefix + bytes and the
 * signature field itself is excluded
 * (rust/src/missed.rs `missed_note_digest`). The envelope
 * (header version 1, schema version 1, timestamp =
 * created_at, sender = caller device key, no recipients, no
 * group, 24-byte zero nonce, ephemeral = device key, no key
 * wraps) is signed by the same device key over the
 * TWENVELOPE digest. Submission is POST /content/submit; the
 * node requires the note's caller to equal the TWREQUEST
 * requester and the callee to be registered.
 */

export { CONTENT_MISSED_CALL_NOTE }

export const CALL_ID_SIZE = 16
export const VOICE_BLOB_ID_SIZE = 32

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

/** TWMISS digest (rust/src/missed.rs `missed_note_digest`; signature excluded). */
export function missedNoteDigest(n: MissedCallNoteData): Uint8Array {
  if (n.callId.length !== CALL_ID_SIZE) throw new Error('call_id is not 16 bytes')
  if (n.callerMemberPubkey.length !== 32) throw new Error('caller_member_pubkey is not 32 bytes')
  if (n.callerDevicePubkey.length !== 32) throw new Error('caller_device_pubkey is not 32 bytes')
  if (n.calleeMemberPubkey.length !== 32) throw new Error('callee_member_pubkey is not 32 bytes')
  if (n.voiceBlobId.length !== 0 && n.voiceBlobId.length !== VOICE_BLOB_ID_SIZE) {
    throw new Error('voice_blob_id is neither empty nor 32 bytes')
  }
  const enc = new TextEncoder()
  const parts: Uint8Array[] = [enc.encode('TWMISS\0')]
  const lp = (bytes: Uint8Array) => {
    parts.push(u32le(bytes.length))
    parts.push(bytes)
  }
  parts.push(n.callId)
  parts.push(n.callerMemberPubkey)
  parts.push(n.callerDevicePubkey)
  parts.push(n.calleeMemberPubkey)
  parts.push(u64le(n.createdAt))
  lp(n.voiceBlobId || new Uint8Array(0))
  parts.push(u64le(n.voiceDurationSeconds || 0))
  lp(enc.encode(n.voiceFormat || ''))
  return digestOf(parts)
}

export interface MissedNoteKeys {
  memberPubkey: Uint8Array
  devicePubkey: Uint8Array
  deviceSecret: Uint8Array
}

export interface MissedNoteFields {
  callId: Uint8Array // 16 bytes
  calleeMemberPubkey: Uint8Array // 32 bytes
  createdAt: number // unix seconds
  voiceBlobId?: Uint8Array // 32 bytes, or empty/omitted for a plain note
  voiceDurationSeconds?: number // 0 when no voice note
  voiceFormat?: string // '' when no voice note
}

/** Build one signed type-172 missed-note envelope with explicit keys. */
export async function buildMissedNoteEnvelopeWithKeys(
  fields: MissedNoteFields,
  keys: MissedNoteKeys,
): Promise<Uint8Array> {
  await sodium.ready
  const hasVoice = !!fields.voiceBlobId && fields.voiceBlobId.length > 0
  const record: MissedCallNoteData = {
    callId: fields.callId,
    callerMemberPubkey: keys.memberPubkey,
    callerDevicePubkey: keys.devicePubkey,
    calleeMemberPubkey: fields.calleeMemberPubkey,
    createdAt: fields.createdAt,
    voiceBlobId: hasVoice ? (fields.voiceBlobId as Uint8Array) : new Uint8Array(0),
    voiceDurationSeconds: hasVoice ? fields.voiceDurationSeconds || 0 : 0,
    voiceFormat: hasVoice ? fields.voiceFormat || '' : '',
    signature: new Uint8Array(64),
  }
  // Field-shape checks (the node rejects these as malformed).
  missedNoteDigest(record)
  record.signature = sodium.crypto_sign_detached(missedNoteDigest(record), keys.deviceSecret)
  const payload = serializeMissedCallNote(record)
  const header = {
    version: 1,
    contentType: CONTENT_MISSED_CALL_NOTE,
    schemaVersion: 1,
    timestamp: record.createdAt,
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

async function enrolledKeys(): Promise<MissedNoteKeys> {
  await initEnrollmentStores()
  const meta = getEnrollmentMeta()
  if (!meta) {
    throw new Error(
      'Missed-call notes need the enrolled identity from the Enroll tab (member + device keys).',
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
export async function missedNotesIdentityReady(): Promise<boolean> {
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

/** Build a signed type-172 missed-note envelope as the enrolled identity. */
export async function buildMissedNoteEnvelope(
  fields: Omit<MissedNoteFields, 'createdAt'> & { createdAt?: number },
): Promise<Uint8Array> {
  const keys = await enrolledKeys()
  return buildMissedNoteEnvelopeWithKeys(
    { ...fields, createdAt: fields.createdAt ?? nowSeconds() },
    keys,
  )
}
