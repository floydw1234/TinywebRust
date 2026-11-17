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
  CONTENT_BLOB_ANNOUNCEMENT,
  CONTENT_WATCH_LIBRARY_ITEM,
  CONTENT_WATCH_PROGRESS,
  serializeBlobAnnouncement,
  serializeWatchLibraryItem,
  serializeWatchProgress,
  serializeRawEnvelope,
  type BlobAnnouncementData,
  type WatchLibraryItemData,
  type WatchProgressData,
} from './protobuf'

/**
 * Watch library client half (SETUP_API.md "Watch library" + blobs).
 *
 * Records ride in the clear as Envelope payloads, signed twice:
 * the record itself by the actor DEVICE key over its domain
 * digest (TWBLOB / TWWATCH / TWPROG), and the envelope by the
 * same device key over the TWENVELOPE digest — exactly the
 * events pattern (utils/events.ts). Submission goes through
 * POST /content/submit, whose TWREQUEST headers are signed with
 * the enrolled member key by api.ts; the node requires the
 * record actor to equal that authenticated member.
 */

async function enrolledKeys(): Promise<{
  memberPubkey: Uint8Array
  devicePubkey: Uint8Array
  deviceSecret: Uint8Array
}> {
  await initEnrollmentStores()
  const meta = getEnrollmentMeta()
  if (!meta) {
    throw new Error('Watch needs the enrolled identity from the Enroll tab (member + device keys).')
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

export async function watchIdentityReady(): Promise<boolean> {
  try {
    await enrolledKeys()
    return true
  } catch {
    return false
  }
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

/** TWBLOB digest (rust/src/blobs.rs blob_digest; signature excluded). */
export function blobDigest(a: BlobAnnouncementData): Uint8Array {
  const enc = new TextEncoder()
  const parts: Uint8Array[] = [enc.encode('TWBLOB\0')]
  const lp = (bytes: Uint8Array) => {
    parts.push(u32le(bytes.length))
    parts.push(bytes)
  }
  parts.push(a.blobId)
  parts.push(u64le(a.size))
  lp(enc.encode(a.kind || ''))
  lp(enc.encode(a.filename || ''))
  parts.push(a.senderMemberPubkey)
  parts.push(a.senderDevicePubkey)
  parts.push(u64le(a.createdAt))
  parts.push(u64le(a.updatedAt))
  parts.push(new Uint8Array([a.deleted ? 1 : 0]))
  lp(a.groupId || new Uint8Array(0))
  lp(a.sessionId || new Uint8Array(0))
  parts.push(u32le((a.keyWraps || []).length))
  for (const w of a.keyWraps || []) {
    parts.push(w.recipientMemberPubkey)
    parts.push(w.recipientDevicePubkey)
    parts.push(w.ephemeralPubkey)
    parts.push(w.keyNonce)
    lp(w.wrappedKey)
  }
  parts.push(a.actorMemberPubkey)
  parts.push(a.actorDevicePubkey)
  parts.push(new Uint8Array([a.library ? 1 : 0]))
  return digestOf(parts)
}

/** TWWATCH digest (rust/src/watch.rs watch_item_digest; signature excluded). */
export function watchItemDigest(item: WatchLibraryItemData): Uint8Array {
  const enc = new TextEncoder()
  const parts: Uint8Array[] = [enc.encode('TWWATCH\0')]
  const lp = (bytes: Uint8Array) => {
    parts.push(u32le(bytes.length))
    parts.push(bytes)
  }
  parts.push(item.itemId)
  lp(enc.encode(item.title || ''))
  lp(enc.encode(item.kind || ''))
  lp(enc.encode(item.showTitle || ''))
  parts.push(u32le(item.season || 0))
  parts.push(u32le(item.episode || 0))
  parts.push(u64le(item.runtimeSeconds || 0))
  parts.push(item.mediaBlobId)
  parts.push(item.posterBlobId || new Uint8Array(0))
  lp(enc.encode(item.format || ''))
  parts.push(item.addedByMemberPubkey)
  parts.push(item.addedByDevicePubkey)
  parts.push(u64le(item.createdAt))
  parts.push(u64le(item.updatedAt))
  parts.push(new Uint8Array([item.deleted ? 1 : 0]))
  parts.push(item.actorMemberPubkey)
  parts.push(item.actorDevicePubkey)
  return digestOf(parts)
}

/** TWPROG digest (rust/src/watch.rs watch_progress_digest; signature excluded). */
export function watchProgressDigest(p: WatchProgressData): Uint8Array {
  const parts: Uint8Array[] = [new TextEncoder().encode('TWPROG\0')]
  parts.push(p.itemId)
  parts.push(u64le(p.positionSeconds || 0))
  parts.push(new Uint8Array([p.watched ? 1 : 0]))
  parts.push(u64le(p.updatedAt))
  parts.push(p.actorMemberPubkey)
  parts.push(p.actorDevicePubkey)
  return digestOf(parts)
}

function envelopeBytes(
  contentType: number,
  updatedAt: number,
  devicePubkey: Uint8Array,
  deviceSecret: Uint8Array,
  groupId: Uint8Array,
  payload: Uint8Array,
): Uint8Array {
  const header = {
    version: 1,
    contentType,
    schemaVersion: 1,
    timestamp: updatedAt,
    senderPubkey: devicePubkey,
    recipientsPubkey: [] as Uint8Array[],
    groupId: groupId.length > 0 ? groupId : null,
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

/** Signed envelope announcing a library blob (raw file bytes, no wraps). */
export async function buildLibraryBlobEnvelope(args: {
  blobId: Uint8Array
  size: number
  filename: string
}): Promise<Uint8Array> {
  await sodium.ready
  const keys = await enrolledKeys()
  const now = Math.floor(Date.now() / 1000)
  const record: BlobAnnouncementData = {
    blobId: args.blobId,
    size: args.size,
    kind: 'video',
    filename: args.filename,
    senderMemberPubkey: keys.memberPubkey,
    senderDevicePubkey: keys.devicePubkey,
    createdAt: now,
    updatedAt: now,
    deleted: false,
    groupId: new Uint8Array(0),
    sessionId: new Uint8Array(0),
    keyWraps: [],
    signature: new Uint8Array(0),
    actorMemberPubkey: keys.memberPubkey,
    actorDevicePubkey: keys.devicePubkey,
    library: true,
  }
  record.signature = sodium.crypto_sign_detached(blobDigest(record), keys.deviceSecret)
  const payload = serializeBlobAnnouncement(record)
  return envelopeBytes(
    CONTENT_BLOB_ANNOUNCEMENT,
    record.updatedAt,
    keys.devicePubkey,
    keys.deviceSecret,
    record.groupId,
    payload,
  )
}

/** Signed envelope creating one library item. */
export async function buildWatchItemEnvelope(args: {
  itemId: Uint8Array
  title: string
  kind: 'movie' | 'episode'
  showTitle: string
  season: number
  episode: number
  runtimeSeconds: number
  mediaBlobId: Uint8Array
}): Promise<Uint8Array> {
  await sodium.ready
  const keys = await enrolledKeys()
  const now = Math.floor(Date.now() / 1000)
  const record: WatchLibraryItemData = {
    itemId: args.itemId,
    title: args.title,
    kind: args.kind,
    showTitle: args.kind === 'movie' ? '' : args.showTitle,
    season: args.kind === 'movie' ? 0 : args.season,
    episode: args.kind === 'movie' ? 0 : args.episode,
    runtimeSeconds: args.runtimeSeconds,
    mediaBlobId: args.mediaBlobId,
    posterBlobId: new Uint8Array(0),
    format: 'mp4',
    addedByMemberPubkey: keys.memberPubkey,
    addedByDevicePubkey: keys.devicePubkey,
    createdAt: now,
    updatedAt: now,
    deleted: false,
    signature: new Uint8Array(0),
    actorMemberPubkey: keys.memberPubkey,
    actorDevicePubkey: keys.devicePubkey,
  }
  record.signature = sodium.crypto_sign_detached(watchItemDigest(record), keys.deviceSecret)
  const payload = serializeWatchLibraryItem(record)
  return envelopeBytes(
    CONTENT_WATCH_LIBRARY_ITEM,
    record.updatedAt,
    keys.devicePubkey,
    keys.deviceSecret,
    new Uint8Array(0),
    payload,
  )
}

/** Signed envelope reporting resume progress for one item. */
export async function buildWatchProgressEnvelope(args: {
  itemId: Uint8Array
  positionSeconds: number
  watched: boolean
}): Promise<Uint8Array> {
  await sodium.ready
  const keys = await enrolledKeys()
  const now = Math.floor(Date.now() / 1000)
  const record: WatchProgressData = {
    itemId: args.itemId,
    positionSeconds: Math.max(0, Math.floor(args.positionSeconds)),
    watched: args.watched,
    updatedAt: now,
    actorMemberPubkey: keys.memberPubkey,
    actorDevicePubkey: keys.devicePubkey,
    signature: new Uint8Array(0),
  }
  record.signature = sodium.crypto_sign_detached(watchProgressDigest(record), keys.deviceSecret)
  const payload = serializeWatchProgress(record)
  return envelopeBytes(
    CONTENT_WATCH_PROGRESS,
    record.updatedAt,
    keys.devicePubkey,
    keys.deviceSecret,
    new Uint8Array(0),
    payload,
  )
}

/** SHA-256 of file bytes (noble, not WebCrypto: the page may run on plain HTTP). */
export async function sha256File(file: File): Promise<{ hash: Uint8Array; bytes: Uint8Array }> {
  const bytes = new Uint8Array(await file.arrayBuffer())
  return { hash: sha256(bytes), bytes }
}

/** Runtime in seconds from the file's own video metadata, or 0 if unreadable. */
export function probeRuntimeSeconds(file: File): Promise<number> {
  return new Promise((resolve) => {
    const url = URL.createObjectURL(file)
    const video = document.createElement('video')
    video.preload = 'metadata'
    const done = (seconds: number) => {
      URL.revokeObjectURL(url)
      resolve(seconds)
    }
    video.onloadedmetadata = () => done(Number.isFinite(video.duration) ? Math.round(video.duration) : 0)
    video.onerror = () => done(0)
    video.src = url
  })
}
