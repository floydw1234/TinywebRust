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
  CONTENT_COUCH_CHAT,
  CONTENT_COUCH_SEAT,
  CONTENT_TV_STATE,
  serializeCouchChat,
  serializeCouchSeat,
  serializeRawEnvelope,
  serializeTvState,
  type CouchChatData,
  type CouchSeatData,
  type TvStateData,
} from './protobuf'

/**
 * Watch Together TV client half (SETUP_API.md "Watch Together").
 *
 * TvState (169), CouchSeat (170) and CouchChat (171) ride in the
 * clear as Envelope payloads, signed twice: the record itself by
 * the actor DEVICE key over its domain digest (TWTV / TWSEAT /
 * TWCHAT), and the envelope by the same device key over the
 * TWENVELOPE digest — exactly the watch/calls pattern. Submission
 * goes through POST /content/submit, whose TWREQUEST headers are
 * signed with the enrolled member key by api.ts; the node
 * requires the record actor to equal that authenticated member.
 * TvState/CouchSeat carry a version clock (`updated_at`): stamps
 * from this publisher must be strictly increasing, so builders go
 * through a max(now, last+1) stamper seeded from any held clock
 * the caller has seen (noteStampSeen).
 */

async function enrolledKeys(): Promise<{
  memberPubkey: Uint8Array
  devicePubkey: Uint8Array
  deviceSecret: Uint8Array
}> {
  await initEnrollmentStores()
  const meta = getEnrollmentMeta()
  if (!meta) {
    throw new Error('TV needs the enrolled identity from the Enroll tab (member + device keys).')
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

export async function tvIdentityReady(): Promise<boolean> {
  try {
    await enrolledKeys()
    return true
  } catch {
    return false
  }
}

/** This browser's enrolled member/device pubkeys. */
export async function ownTvIdentity(): Promise<{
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

function f64le(v: number): Uint8Array {
  const b = new Uint8Array(8)
  new DataView(b.buffer).setFloat64(0, v, true)
  return b
}

export const TV_PLAYBACK_RATE_MIN = 0.25
export const TV_PLAYBACK_RATE_MAX = 4
export const TV_PLAYBACK_RATE_DEFAULT = 1

/** Proto default 0 means 1.0×. */
export function tvPlaybackRateEffective(rate: number | undefined): number {
  if (rate === undefined || rate === 0) return TV_PLAYBACK_RATE_DEFAULT
  return rate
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

// ---- Strictly-increasing stamp (version clock) ----

let lastStamp = 0

/** Seed the stamper from a held record's clock so the next stamp beats it. */
export function noteStampSeen(v: number): void {
  if (Number.isFinite(v) && v > lastStamp) lastStamp = Math.floor(v)
}

/** Next stamp: max(now, last+1). Strictly increasing per publisher. */
export function nextStamp(): number {
  const now = Math.floor(Date.now() / 1000)
  lastStamp = Math.max(now, lastStamp + 1)
  return lastStamp
}

function stampOrNext(explicit: number | undefined): number {
  if (explicit !== undefined) {
    noteStampSeen(explicit)
    return Math.floor(explicit)
  }
  return nextStamp()
}

// ---- Digests (rust/src/tv.rs; signature excluded) ----

/** TWTV digest. */
export function tvStateDigest(s: TvStateData): Uint8Array {
  const enc = new TextEncoder()
  const parts: Uint8Array[] = [enc.encode('TWTV\0')]
  const lp = (bytes: Uint8Array) => {
    parts.push(u32le(bytes.length))
    parts.push(bytes)
  }
  parts.push(s.itemId)
  lp(enc.encode(s.status || ''))
  parts.push(u64le(s.positionSeconds || 0))
  parts.push(u64le(s.stampedAt || 0))
  parts.push(s.remoteMemberPubkey)
  parts.push(s.remoteDevicePubkey)
  parts.push(s.sessionId)
  parts.push(u64le(s.updatedAt))
  parts.push(s.actorMemberPubkey)
  parts.push(s.actorDevicePubkey)
  parts.push(f64le(tvPlaybackRateEffective(s.playbackRate)))
  return digestOf(parts)
}

/** TWSEAT digest. */
export function couchSeatDigest(s: CouchSeatData): Uint8Array {
  const parts: Uint8Array[] = [new TextEncoder().encode('TWSEAT\0')]
  parts.push(s.sessionId)
  parts.push(new Uint8Array([s.seated ? 1 : 0]))
  parts.push(u64le(s.updatedAt))
  parts.push(s.actorMemberPubkey)
  parts.push(s.actorDevicePubkey)
  return digestOf(parts)
}

/** TWCHAT digest. */
export function couchChatDigest(c: CouchChatData): Uint8Array {
  const enc = new TextEncoder()
  const parts: Uint8Array[] = [enc.encode('TWCHAT\0')]
  const lp = (bytes: Uint8Array) => {
    parts.push(u32le(bytes.length))
    parts.push(bytes)
  }
  parts.push(c.sessionId)
  parts.push(c.messageId)
  lp(enc.encode(c.kind || ''))
  lp(enc.encode(c.text || ''))
  parts.push(u64le(c.createdAt))
  parts.push(c.actorMemberPubkey)
  parts.push(c.actorDevicePubkey)
  return digestOf(parts)
}

// ---- Envelope builders ----

function envelopeBytes(
  contentType: number,
  timestamp: number,
  devicePubkey: Uint8Array,
  deviceSecret: Uint8Array,
  payload: Uint8Array,
): Uint8Array {
  const header = {
    version: 1,
    contentType,
    schemaVersion: 1,
    timestamp,
    senderPubkey: devicePubkey,
    recipientsPubkey: [] as Uint8Array[],
    groupId: null,
  }
  const envelopeDigest = computeEnvelopeDigest(header, payload)
  const envelopeSignature = sodium.crypto_sign_detached(envelopeDigest, deviceSecret)
  return serializeRawEnvelope({
    header,
    payloadNonce: new Uint8Array(24),
    ephemeralPubkey: devicePubkey,
    payloadCiphertext: payload,
    keywraps: [],
    signature: envelopeSignature,
  })
}

export type TvStatus = 'playing' | 'paused' | 'off'

/**
 * Signed TvState envelope. The remote holder defaults to the
 * actor (a turn-on / self-hold); pass explicit remote keys only
 * for a remote pass. An `off` state carries an empty item_id.
 */
export async function buildTvStateEnvelope(args: {
  itemId: Uint8Array
  status: TvStatus
  positionSeconds: number
  sessionId: Uint8Array
  remoteMemberPubkey?: Uint8Array
  remoteDevicePubkey?: Uint8Array
  stampedAt?: number
  updatedAt?: number
  playbackRate?: number
}): Promise<Uint8Array> {
  await sodium.ready
  const keys = await enrolledKeys()
  const updatedAt = stampOrNext(args.updatedAt)
  const playbackRate = tvPlaybackRateEffective(args.playbackRate)
  if (playbackRate < TV_PLAYBACK_RATE_MIN || playbackRate > TV_PLAYBACK_RATE_MAX) {
    throw new Error(
      `playback_rate must be between ${TV_PLAYBACK_RATE_MIN} and ${TV_PLAYBACK_RATE_MAX}`,
    )
  }
  const record: TvStateData = {
    itemId: args.status === 'off' ? new Uint8Array(0) : args.itemId,
    status: args.status,
    positionSeconds: Math.max(0, Math.floor(args.positionSeconds || 0)),
    stampedAt: args.stampedAt !== undefined ? Math.floor(args.stampedAt) : Math.floor(Date.now() / 1000),
    remoteMemberPubkey: args.remoteMemberPubkey || keys.memberPubkey,
    remoteDevicePubkey: args.remoteDevicePubkey || keys.devicePubkey,
    sessionId: args.sessionId,
    updatedAt,
    actorMemberPubkey: keys.memberPubkey,
    actorDevicePubkey: keys.devicePubkey,
    signature: new Uint8Array(0),
    playbackRate,
  }
  record.signature = sodium.crypto_sign_detached(tvStateDigest(record), keys.deviceSecret)
  const payload = serializeTvState(record)
  return envelopeBytes(CONTENT_TV_STATE, record.updatedAt, keys.devicePubkey, keys.deviceSecret, payload)
}

/** Signed CouchSeat envelope (seated=true sits / heartbeats, false leaves). */
export async function buildCouchSeatEnvelope(args: {
  sessionId: Uint8Array
  seated: boolean
  updatedAt?: number
}): Promise<Uint8Array> {
  await sodium.ready
  const keys = await enrolledKeys()
  const record: CouchSeatData = {
    sessionId: args.sessionId,
    seated: args.seated,
    updatedAt: stampOrNext(args.updatedAt),
    actorMemberPubkey: keys.memberPubkey,
    actorDevicePubkey: keys.devicePubkey,
    signature: new Uint8Array(0),
  }
  record.signature = sodium.crypto_sign_detached(couchSeatDigest(record), keys.deviceSecret)
  const payload = serializeCouchSeat(record)
  return envelopeBytes(CONTENT_COUCH_SEAT, record.updatedAt, keys.devicePubkey, keys.deviceSecret, payload)
}

export type CouchChatKind = 'text' | 'remote_request'

/** Signed CouchChat envelope; the header timestamp is created_at. */
export async function buildCouchChatEnvelope(args: {
  sessionId: Uint8Array
  kind: CouchChatKind
  text: string
  createdAt?: number
}): Promise<Uint8Array> {
  await sodium.ready
  const keys = await enrolledKeys()
  const record: CouchChatData = {
    sessionId: args.sessionId,
    messageId: sodium.randombytes_buf(16),
    kind: args.kind,
    text: args.text || '',
    createdAt: args.createdAt !== undefined ? Math.floor(args.createdAt) : Math.floor(Date.now() / 1000),
    actorMemberPubkey: keys.memberPubkey,
    actorDevicePubkey: keys.devicePubkey,
    signature: new Uint8Array(0),
  }
  record.signature = sodium.crypto_sign_detached(couchChatDigest(record), keys.deviceSecret)
  const payload = serializeCouchChat(record)
  return envelopeBytes(CONTENT_COUCH_CHAT, record.createdAt, keys.devicePubkey, keys.deviceSecret, payload)
}

/** Live position: position_seconds advanced by now-stamped_at while playing. */
export function livePositionSeconds(tv: {
  status: string
  position_seconds: number
  stamped_at: number
  playback_rate?: number
}, nowSeconds: number): number {
  if (tv.status !== 'playing') return tv.position_seconds
  const rate = tvPlaybackRateEffective(tv.playback_rate)
  return tv.position_seconds + Math.max(0, nowSeconds - tv.stamped_at) * rate
}
