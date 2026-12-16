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
 * Game-room voice lobby (177/178) — the client half of
 * rust/src/lobby.rs and iPhone TinyWeb/Protocol/Lobby.swift +
 * Digests.swift (TWLOBBYP / TWLOBBYS).
 *
 * Presence (177) and WebRTC mesh signals (178) are signed JSON
 * carried in the clear as the payload of an envelope: header
 * version 1, schema version 1, timestamp = the record `ts`,
 * sender = the acting member's DEVICE pubkey, no recipients, no
 * group, a 24-byte zero payload nonce, ephemeral pubkey = the
 * device pubkey, no key wraps, and an Ed25519 device-key
 * signature over the envelope signing digest (utils/envelope.ts).
 * Submission is POST /content/submit; the node requires the
 * record actor to equal the TWREQUEST requester. This bench
 * implements presence + signaling only — no WebRTC audio.
 *
 * Presence payload JSON (rust/src/lobby.rs
 * `lobby_presence_payload_json` / `parse_lobby_presence_payload`):
 *   {"room": "...", "action": "join|leave|heartbeat",
 *    "ts": <unix seconds>,
 *    "actor_member_pubkey": "<64 hex>",
 *    "actor_device_pubkey": "<64 hex>",
 *    "signature": "<128 hex>"}
 * Record signature: Ed25519 by the actor DEVICE key over
 *   SHA256("TWLOBBYP\0" || lp(room) || lp(action) ||
 *          u64le(ts) || actor_member raw 32 || actor_device raw 32)
 * where `lp` is a u32 LE length prefix + UTF-8 bytes and the
 * signature field itself is excluded (`lobby_presence_digest`).
 *
 * Signal payload JSON (`lobby_signal_payload_json` /
 * `parse_lobby_signal_payload`):
 *   {"room": "...", "to": "<64 hex device>",
 *    "kind": "offer|answer|ice", "data": "...",
 *    "ts": <unix seconds>,
 *    "from_member_pubkey": "<64 hex>",
 *    "from_device_pubkey": "<64 hex>",
 *    "to_member_pubkey": "<64 hex>", "signature": "<128 hex>"}
 * Record signature: Ed25519 by the FROM DEVICE key over
 *   SHA256("TWLOBBYS\0" || lp(room) || to_device raw 32 ||
 *          to_member raw 32 || lp(kind) || lp(data) ||
 *          u64le(ts) || from_member raw 32 || from_device raw 32)
 * signature excluded (`lobby_signal_digest`). The node also
 * requires `to` to be a trusted enrolled device of
 * `to_member_pubkey`.
 *
 * Presence folds to the latest action per member per room; a
 * member is present when the latest action is join/heartbeat
 * and its ts is younger than 60 s (`LOBBY_PRESENCE_TTL_SECONDS`,
 * `lobby_member_present`). Signals are pruned after 600 s on
 * read server-side.
 */

export const CONTENT_LOBBY_PRESENCE = 177
export const CONTENT_LOBBY_SIGNAL = 178
/** Standing lobby room (iPhone `GameRoomLobby.roomName`). */
export const LOBBY_ROOM = 'game-room'
export const LOBBY_PRESENCE_TTL_SECONDS = 60
export const LOBBY_SIGNAL_RETENTION_SECONDS = 600
/** iPhone `GameRoomLobby.heartbeatIntervalSeconds`. */
export const LOBBY_HEARTBEAT_INTERVAL_SECONDS = 20

export const PRESENCE_ACTIONS = ['join', 'leave', 'heartbeat'] as const
export type PresenceAction = (typeof PRESENCE_ACTIONS)[number]
export const SIGNAL_KINDS = ['offer', 'answer', 'ice'] as const
export type LobbySignalKind = (typeof SIGNAL_KINDS)[number]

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

function lp(bytes: Uint8Array): Uint8Array[] {
  return [u32le(bytes.length), bytes]
}

function requireBytes(name: string, bytes: Uint8Array, len: number): void {
  if (bytes.length !== len) throw new Error(`${name} is not ${len} bytes`)
}

function hex32(name: string, hex: string): Uint8Array {
  let bytes: Uint8Array
  try {
    bytes = fromHex(hex.trim().toLowerCase())
  } catch {
    throw new Error(`${name} is not 32 bytes of hex`)
  }
  if (bytes.length !== 32) throw new Error(`${name} is not 32 bytes of hex`)
  return bytes
}

// ---- Presence (177) ----

export interface LobbyPresenceRecordData {
  room: string
  action: string // 'join' | 'leave' | 'heartbeat'
  ts: number // unix seconds
  actorMemberPubkey: Uint8Array // 32 bytes
  actorDevicePubkey: Uint8Array // 32 bytes
  signature: Uint8Array // 64 bytes; excluded from the digest
}

/** TWLOBBYP digest (rust/src/lobby.rs `lobby_presence_digest`; signature excluded). */
export function lobbyPresenceDigest(record: LobbyPresenceRecordData): Uint8Array {
  requireBytes('actor_member_pubkey', record.actorMemberPubkey, 32)
  requireBytes('actor_device_pubkey', record.actorDevicePubkey, 32)
  if (!record.room) throw new Error('presence missing room field')
  if (!PRESENCE_ACTIONS.includes(record.action as PresenceAction)) {
    throw new Error(`unknown presence action ${JSON.stringify(record.action)}`)
  }
  const enc = new TextEncoder()
  return digestOf([
    enc.encode('TWLOBBYP\0'),
    ...lp(enc.encode(record.room)),
    ...lp(enc.encode(record.action)),
    u64le(record.ts),
    record.actorMemberPubkey,
    record.actorDevicePubkey,
  ])
}

/** The type-177 payload JSON; every hex field is lowercase. */
export function lobbyPresencePayloadJson(record: LobbyPresenceRecordData): Uint8Array {
  lobbyPresenceDigest(record)
  requireBytes('signature', record.signature, 64)
  return new TextEncoder().encode(
    JSON.stringify({
      room: record.room,
      action: record.action,
      ts: record.ts,
      actor_member_pubkey: toHex(record.actorMemberPubkey),
      actor_device_pubkey: toHex(record.actorDevicePubkey),
      signature: toHex(record.signature),
    }),
  )
}

// ---- Signal (178) ----

export interface LobbySignalRecordData {
  room: string
  toDevicePubkey: Uint8Array // 32 bytes (`to` in the payload JSON)
  toMemberPubkey: Uint8Array // 32 bytes
  kind: string // 'offer' | 'answer' | 'ice'
  data: string
  ts: number // unix seconds
  fromMemberPubkey: Uint8Array // 32 bytes
  fromDevicePubkey: Uint8Array // 32 bytes
  signature: Uint8Array // 64 bytes; excluded from the digest
}

/** TWLOBBYS digest (rust/src/lobby.rs `lobby_signal_digest`; signature excluded). */
export function lobbySignalDigest(record: LobbySignalRecordData): Uint8Array {
  requireBytes('to', record.toDevicePubkey, 32)
  requireBytes('to_member_pubkey', record.toMemberPubkey, 32)
  requireBytes('from_member_pubkey', record.fromMemberPubkey, 32)
  requireBytes('from_device_pubkey', record.fromDevicePubkey, 32)
  if (!record.room) throw new Error('lobby signal missing room field')
  if (!SIGNAL_KINDS.includes(record.kind as LobbySignalKind)) {
    throw new Error(`unknown lobby signal kind ${JSON.stringify(record.kind)}`)
  }
  const enc = new TextEncoder()
  return digestOf([
    enc.encode('TWLOBBYS\0'),
    ...lp(enc.encode(record.room)),
    record.toDevicePubkey,
    record.toMemberPubkey,
    ...lp(enc.encode(record.kind)),
    ...lp(enc.encode(record.data)),
    u64le(record.ts),
    record.fromMemberPubkey,
    record.fromDevicePubkey,
  ])
}

/** The type-178 payload JSON; every hex field is lowercase. */
export function lobbySignalPayloadJson(record: LobbySignalRecordData): Uint8Array {
  lobbySignalDigest(record)
  requireBytes('signature', record.signature, 64)
  return new TextEncoder().encode(
    JSON.stringify({
      room: record.room,
      to: toHex(record.toDevicePubkey),
      kind: record.kind,
      data: record.data,
      ts: record.ts,
      from_member_pubkey: toHex(record.fromMemberPubkey),
      from_device_pubkey: toHex(record.fromDevicePubkey),
      to_member_pubkey: toHex(record.toMemberPubkey),
      signature: toHex(record.signature),
    }),
  )
}

// ---- Presence freshness (rust/src/lobby.rs `lobby_member_present`) ----

/** Present iff the latest action is join/heartbeat and younger than the TTL. */
export function lobbyMemberPresent(action: string, ts: number, now: number): boolean {
  return (
    (action === 'join' || action === 'heartbeat') &&
    Math.max(0, now - ts) < LOBBY_PRESENCE_TTL_SECONDS
  )
}

export interface LobbyPresenceEntryLike {
  action: string
  ts: number
}

/** Keep only fresh entries, per the contract's 60 s staleness window. */
export function filterFreshPresence<T extends LobbyPresenceEntryLike>(
  members: T[],
  now: number = Math.floor(Date.now() / 1000),
): T[] {
  return members.filter((m) => lobbyMemberPresent(m.action, m.ts, now))
}

// ---- Envelope construction ----

export interface LobbyKeys {
  memberPubkey: Uint8Array
  devicePubkey: Uint8Array
  deviceSecret: Uint8Array
}

function buildEnvelope(
  payload: Uint8Array,
  contentType: number,
  ts: number,
  keys: LobbyKeys,
): Uint8Array {
  const header = {
    version: 1,
    contentType,
    schemaVersion: 1,
    timestamp: ts,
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

/** Build one signed type-177 presence envelope with explicit keys. */
export async function buildLobbyPresenceEnvelopeWithKeys(
  room: string,
  action: PresenceAction,
  keys: LobbyKeys,
  ts: number,
): Promise<Uint8Array> {
  await sodium.ready
  const record: LobbyPresenceRecordData = {
    room,
    action,
    ts,
    actorMemberPubkey: keys.memberPubkey,
    actorDevicePubkey: keys.devicePubkey,
    signature: new Uint8Array(64),
  }
  record.signature = sodium.crypto_sign_detached(lobbyPresenceDigest(record), keys.deviceSecret)
  const payload = lobbyPresencePayloadJson(record)
  return buildEnvelope(payload, CONTENT_LOBBY_PRESENCE, ts, keys)
}

export interface LobbySignalFields {
  room: string
  toDevicePubkey: Uint8Array // 32 bytes
  toMemberPubkey: Uint8Array // 32 bytes
  kind: LobbySignalKind
  data: string
  ts: number
}

/** Build one signed type-178 signal envelope with explicit keys. */
export async function buildLobbySignalEnvelopeWithKeys(
  fields: LobbySignalFields,
  keys: LobbyKeys,
): Promise<Uint8Array> {
  await sodium.ready
  const record: LobbySignalRecordData = {
    room: fields.room,
    toDevicePubkey: fields.toDevicePubkey,
    toMemberPubkey: fields.toMemberPubkey,
    kind: fields.kind,
    data: fields.data,
    ts: fields.ts,
    fromMemberPubkey: keys.memberPubkey,
    fromDevicePubkey: keys.devicePubkey,
    signature: new Uint8Array(64),
  }
  record.signature = sodium.crypto_sign_detached(lobbySignalDigest(record), keys.deviceSecret)
  const payload = lobbySignalPayloadJson(record)
  return buildEnvelope(payload, CONTENT_LOBBY_SIGNAL, fields.ts, keys)
}

// ---- Enrolled-identity wrappers ----

async function enrolledKeys(): Promise<LobbyKeys> {
  await initEnrollmentStores()
  const meta = getEnrollmentMeta()
  if (!meta) {
    throw new Error(
      'Lobby needs the enrolled identity from the Enroll tab (member + device keys).',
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
export async function lobbyIdentityReady(): Promise<boolean> {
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

/** Build a signed type-177 presence envelope as the enrolled identity. */
export async function buildLobbyPresenceEnvelope(
  action: PresenceAction,
  room: string = LOBBY_ROOM,
  ts: number = nowSeconds(),
): Promise<Uint8Array> {
  const keys = await enrolledKeys()
  return buildLobbyPresenceEnvelopeWithKeys(room, action, keys, ts)
}

/** Build a signed type-178 signal envelope as the enrolled identity. */
export async function buildLobbySignalEnvelope(args: {
  toDeviceHex: string
  toMemberHex: string
  kind: LobbySignalKind
  data: string
  room?: string
  ts?: number
}): Promise<Uint8Array> {
  const keys = await enrolledKeys()
  return buildLobbySignalEnvelopeWithKeys(
    {
      room: args.room ?? LOBBY_ROOM,
      toDevicePubkey: hex32('to', args.toDeviceHex),
      toMemberPubkey: hex32('to_member_pubkey', args.toMemberHex),
      kind: args.kind,
      data: args.data,
      ts: args.ts ?? nowSeconds(),
    },
    keys,
  )
}
