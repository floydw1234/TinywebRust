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
  CONTENT_CALL_SIGNAL,
  serializeCallSignal,
  serializeRawEnvelope,
  type CallSignalData,
} from './protobuf'

/**
 * Call signaling client half (Calls C1; SETUP_API.md "Call
 * signaling").
 *
 * Records ride in the clear as Envelope payloads, signed
 * twice: the record itself by the sender DEVICE key over
 * its domain digest (TWCALL), and the envelope by the same
 * device key over the TWENVELOPE digest — exactly the
 * watch/events pattern (utils/watch.ts). Submission goes
 * through POST /content/submit, whose TWREQUEST headers are
 * signed with the enrolled member key by api.ts; the node
 * requires the record sender to equal that authenticated
 * member. Media never touches the box: WebRTC runs direct
 * between the two ends, and the DTLS fingerprint carried in
 * these signed notes binds the media path to the family
 * keys.
 */

async function enrolledKeys(): Promise<{
  memberPubkey: Uint8Array
  devicePubkey: Uint8Array
  deviceSecret: Uint8Array
}> {
  await initEnrollmentStores()
  const meta = getEnrollmentMeta()
  if (!meta) {
    throw new Error('Calls needs the enrolled identity from the Enroll tab (member + device keys).')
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

export async function callsIdentityReady(): Promise<boolean> {
  try {
    await enrolledKeys()
    return true
  } catch {
    return false
  }
}

/** This browser's enrolled member/device pubkeys (hex via callers). */
export async function ownCallIdentity(): Promise<{
  memberPubkey: Uint8Array
  devicePubkey: Uint8Array
}> {
  const keys = await enrolledKeys()
  return { memberPubkey: keys.memberPubkey, devicePubkey: keys.devicePubkey }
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

/** TWCALL digest (rust/src/calls.rs call_signal_digest; signature excluded). */
export function callSignalDigest(s: CallSignalData): Uint8Array {
  const enc = new TextEncoder()
  const parts: Uint8Array[] = [enc.encode('TWCALL\0')]
  const lp = (bytes: Uint8Array) => {
    parts.push(u32le(bytes.length))
    parts.push(bytes)
  }
  parts.push(s.callId)
  lp(enc.encode(s.kind || ''))
  parts.push(s.fromMemberPubkey)
  parts.push(s.fromDevicePubkey)
  parts.push(s.toMemberPubkey)
  parts.push(s.toDevicePubkey)
  lp(enc.encode(s.mediaFingerprint || ''))
  lp(enc.encode(s.payload || ''))
  parts.push(u64le(s.createdAt))
  return digestOf(parts)
}

export type CallSignalKind = 'invite' | 'accept' | 'decline' | 'end' | 'candidate'

/** Signed envelope carrying one call signal to a member's device. */
export async function buildCallSignalEnvelope(args: {
  callId: Uint8Array
  kind: CallSignalKind
  toMemberPubkey: Uint8Array
  toDevicePubkey: Uint8Array
  mediaFingerprint: string
  payload: string
}): Promise<Uint8Array> {
  await sodium.ready
  const keys = await enrolledKeys()
  const now = Math.floor(Date.now() / 1000)
  const record: CallSignalData = {
    callId: args.callId,
    kind: args.kind,
    fromMemberPubkey: keys.memberPubkey,
    fromDevicePubkey: keys.devicePubkey,
    toMemberPubkey: args.toMemberPubkey,
    toDevicePubkey: args.toDevicePubkey,
    mediaFingerprint: args.mediaFingerprint || '',
    payload: args.payload || '',
    createdAt: now,
    signature: new Uint8Array(0),
  }
  record.signature = sodium.crypto_sign_detached(callSignalDigest(record), keys.deviceSecret)
  const payload = serializeCallSignal(record)
  const header = {
    version: 1,
    contentType: CONTENT_CALL_SIGNAL,
    schemaVersion: 1,
    timestamp: record.createdAt,
    senderPubkey: keys.devicePubkey,
    recipientsPubkey: [] as Uint8Array[],
    groupId: null,
  }
  const envelopeDigest = computeEnvelopeDigest(header, payload)
  const envelopeSignature = sodium.crypto_sign_detached(envelopeDigest, keys.deviceSecret)
  return serializeRawEnvelope({
    header,
    payloadNonce: new Uint8Array(24),
    ephemeralPubkey: keys.devicePubkey,
    payloadCiphertext: payload,
    keywraps: [],
    signature: envelopeSignature,
  })
}

/** DTLS fingerprint from an SDP (`a=fingerprint:sha-256 AA:BB:…`), or ''. */
export function fingerprintFromSdp(sdp: string): string {
  const m = sdp.match(/a=fingerprint:\S+\s+([0-9A-Fa-f:]+)/)
  return m ? m[1].toUpperCase() : ''
}
