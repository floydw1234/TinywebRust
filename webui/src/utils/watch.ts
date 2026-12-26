import { sha256 } from '@noble/hashes/sha2.js'
import { currentSigner, signerReady, type RecordSigner } from './signer'
import { computeEnvelopeDigest } from './envelope'
import { readSlice } from './pieceUpload'
import { fromHex } from './hex'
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

export type { RecordSigner } from './signer'

export async function watchIdentityReady(): Promise<boolean> {
  return signerReady()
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

async function envelopeBytes(
  contentType: number,
  updatedAt: number,
  signer: RecordSigner,
  groupId: Uint8Array,
  payload: Uint8Array,
): Promise<Uint8Array> {
  const devicePubkey = signer.devicePubkey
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
  const envelopeSignature = await signer.sign(envelopeDigest)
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
  kind?: string
}, signer?: RecordSigner): Promise<Uint8Array> {
  const keys = signer ?? (await currentSigner())
  const now = Math.floor(Date.now() / 1000)
  const record: BlobAnnouncementData = {
    blobId: args.blobId,
    size: args.size,
    kind: args.kind || 'video',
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
  record.signature = await keys.sign(blobDigest(record))
  const payload = serializeBlobAnnouncement(record)
  return envelopeBytes(
    CONTENT_BLOB_ANNOUNCEMENT,
    record.updatedAt,
    keys,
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
  posterBlobId?: Uint8Array
}, signer?: RecordSigner): Promise<Uint8Array> {
  const keys = signer ?? (await currentSigner())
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
    posterBlobId: args.posterBlobId && args.posterBlobId.length > 0 ? args.posterBlobId : new Uint8Array(0),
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
  record.signature = await keys.sign(watchItemDigest(record))
  const payload = serializeWatchLibraryItem(record)
  return envelopeBytes(
    CONTENT_WATCH_LIBRARY_ITEM,
    record.updatedAt,
    keys,
    new Uint8Array(0),
    payload,
  )
}

/** The library item as the box lists it (GET /watch/items). */
export interface ListedWatchItem {
  item_id: string
  title: string
  kind: string
  show_title: string
  season: number
  episode: number
  runtime_seconds: number
  media_blob_id: string
  poster_blob_id: string
  format: string
  added_by_member_pubkey: string
  added_by_device_pubkey: string
  created_at: number
  updated_at: number
}

/** Longest this waits for the clock to pass a version just made. */
const MAX_VERSION_WAIT_MS = 3000

/**
 * The current second, once it is past `heldAt`: a version is stamped in
 * whole seconds and must be newer than the one held, and the box takes
 * nothing a browser stamps ahead of its own clock. So an item changed this
 * very second (added a moment ago) is removed a second later. A clock far
 * behind the item's is not waited out: the box then says what is wrong.
 */
async function aSecondAfter(heldAt: number): Promise<number> {
  const until = Date.now() + MAX_VERSION_WAIT_MS
  let now = Math.floor(Date.now() / 1000)
  while (now <= heldAt && Date.now() < until) {
    await new Promise((resolve) => setTimeout(resolve, Math.max(50, (now + 1) * 1000 - Date.now())))
    now = Math.floor(Date.now() / 1000)
  }
  return now
}

/**
 * Signed envelope removing one library item: the listed item issued
 * again with deleted = true, a newer updated_at and this device as the
 * actor (rust/src/watch.rs verify_item_inner; Android
 * Watch.buildWatchItemTombstone). The box takes it from the person who
 * added the item, on any of their devices, if they are a parent.
 */
export async function buildWatchItemTombstone(
  item: ListedWatchItem,
  signer?: RecordSigner,
  nowSeconds?: number,
): Promise<Uint8Array> {
  const keys = signer ?? (await currentSigner())
  const now = nowSeconds ?? (await aSecondAfter(item.updated_at))
  // A version at the held updated_at with other bytes is refused, so step past it.
  const updatedAt = Math.max(now, item.updated_at + 1, item.created_at)
  const record: WatchLibraryItemData = {
    itemId: fromHex(item.item_id),
    title: item.title,
    kind: item.kind,
    showTitle: item.show_title || '',
    season: item.season || 0,
    episode: item.episode || 0,
    runtimeSeconds: item.runtime_seconds || 0,
    mediaBlobId: fromHex(item.media_blob_id),
    posterBlobId: item.poster_blob_id ? fromHex(item.poster_blob_id) : new Uint8Array(0),
    format: item.format || '',
    addedByMemberPubkey: fromHex(item.added_by_member_pubkey),
    addedByDevicePubkey: fromHex(item.added_by_device_pubkey),
    createdAt: item.created_at,
    updatedAt,
    deleted: true,
    signature: new Uint8Array(0),
    actorMemberPubkey: keys.memberPubkey,
    actorDevicePubkey: keys.devicePubkey,
  }
  record.signature = await keys.sign(watchItemDigest(record))
  return envelopeBytes(
    CONTENT_WATCH_LIBRARY_ITEM,
    record.updatedAt,
    keys,
    new Uint8Array(0),
    serializeWatchLibraryItem(record),
  )
}

/** Signed envelope reporting resume progress for one item. */
export async function buildWatchProgressEnvelope(args: {
  itemId: Uint8Array
  positionSeconds: number
  watched: boolean
}): Promise<Uint8Array> {
  const keys = await currentSigner()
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
  record.signature = await keys.sign(watchProgressDigest(record))
  const payload = serializeWatchProgress(record)
  return envelopeBytes(
    CONTENT_WATCH_PROGRESS,
    record.updatedAt,
    keys,
    new Uint8Array(0),
    payload,
  )
}

/** Bytes read and hashed at a time by `sha256File`. */
export const HASH_SLICE_BYTES = 16 * 1024 * 1024

/**
 * SHA-256 of a file, read 16 MiB at a time (noble, not WebCrypto: the page
 * may run on plain HTTP, and WebCrypto cannot hash in parts). The file is
 * never read whole: a browser cannot read 2 GB or more in one go, and a
 * movie may be 10 GB. `onProgress` gets the percent hashed.
 */
export async function sha256File(
  file: Blob,
  onProgress: (percent: number) => void = () => {},
): Promise<{ hash: Uint8Array; size: number }> {
  const hasher = sha256.create()
  const size = file.size
  for (let at = 0; at < size; at += HASH_SLICE_BYTES) {
    hasher.update(await readSlice(file, at, Math.min(size, at + HASH_SLICE_BYTES)))
    onProgress(Math.floor((Math.min(size, at + HASH_SLICE_BYTES) / size) * 100))
  }
  return { hash: hasher.digest(), size }
}

/** SHA-256 of raw bytes (a blob's id is the hash of its bytes). */
export function sha256Bytes(bytes: Uint8Array): Uint8Array {
  return sha256(bytes)
}

/** Poster seek point: the earlier of 45 s or 10% of the duration. */
export function posterSeekSeconds(durationSeconds: number): number {
  return Math.min(45, durationSeconds * 0.1)
}

/** Poster canvas size: 640 px wide, aspect preserved. */
export function posterCanvasSize(videoWidth: number, videoHeight: number): { width: number; height: number } {
  const width = 640
  return { width, height: Math.max(1, Math.round((width * videoHeight) / videoWidth)) }
}

export interface PosterFrame {
  bytes: Uint8Array
  width: number
  height: number
  seekSeconds: number
  durationSeconds: number
}

/**
 * Grab one frame from a video file as a 640 px-wide JPEG (quality
 * 0.85), seeking to the earlier of 45 s or 10% of the duration.
 * Throws on any failure; the caller decides whether that is fatal
 * (in the add flow it is not — the item is added without a poster).
 */
export function capturePosterFrame(file: File): Promise<PosterFrame> {
  return new Promise((resolve, reject) => {
    const url = URL.createObjectURL(file)
    const video = document.createElement('video')
    video.muted = true
    video.playsInline = true
    video.preload = 'auto'
    let settled = false
    const cleanup = () => {
      URL.revokeObjectURL(url)
      video.removeAttribute('src')
      video.load()
    }
    const fail = (msg: string) => {
      if (settled) return
      settled = true
      cleanup()
      reject(new Error(msg))
    }
    const timer = setTimeout(() => fail('Timed out grabbing the poster frame.'), 30000)
    video.onerror = () => {
      clearTimeout(timer)
      fail('The video could not be loaded to grab a poster frame.')
    }
    video.onloadedmetadata = () => {
      const duration = video.duration
      if (!Number.isFinite(duration) || duration <= 0 || video.videoWidth <= 0 || video.videoHeight <= 0) {
        clearTimeout(timer)
        fail('The video has no readable duration or picture size.')
        return
      }
      const seekSeconds = posterSeekSeconds(duration)
      video.onseeked = () => {
        try {
          const { width, height } = posterCanvasSize(video.videoWidth, video.videoHeight)
          const canvas = document.createElement('canvas')
          canvas.width = width
          canvas.height = height
          const ctx = canvas.getContext('2d')
          if (!ctx) throw new Error('Canvas is not available to draw the poster frame.')
          ctx.drawImage(video, 0, 0, width, height)
          canvas.toBlob(
            (blob) => {
              clearTimeout(timer)
              if (!blob) {
                fail('Encoding the poster frame as JPEG failed.')
                return
              }
              void blob
                .arrayBuffer()
                .then((buf) => {
                  if (settled) return
                  settled = true
                  cleanup()
                  resolve({
                    bytes: new Uint8Array(buf),
                    width,
                    height,
                    seekSeconds,
                    durationSeconds: duration,
                  })
                })
                .catch((e) => fail(e instanceof Error ? e.message : String(e)))
            },
            'image/jpeg',
            0.85,
          )
        } catch (e) {
          clearTimeout(timer)
          fail(e instanceof Error ? e.message : String(e))
        }
      }
      // Some browsers report seeked only after a play tick; seeking a
      // muted, inline video that is not playing still fires seeked.
      video.currentTime = seekSeconds
    }
    video.src = url
  })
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
