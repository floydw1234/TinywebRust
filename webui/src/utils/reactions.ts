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
  CONTENT_MESSAGE_REACTION,
  serializeMessageReaction,
  serializeRawEnvelope,
  type MessageReactionData,
} from './protobuf'

/**
 * Message reactions (163) — the client half of
 * rust/src/reactions.rs and iPhone
 * TinyWeb/Protocol/Reactions.swift.
 *
 * One MessageReaction record per (target message, reacting
 * member), carried in the clear as the payload of a
 * CONTENT_MESSAGE_REACTION (163) envelope and signed by the
 * reacting member's DEVICE key. Set, change and remove are
 * the same record re-issued with a later `updated_at` (the
 * version clock; the envelope header timestamp is the same
 * value); a version with `removed = true` (and empty emoji)
 * means the member has no reaction on that target. The node
 * keeps the newest version per (target_id, reacting member).
 *
 * `target_id` is the target message's thread-item id
 * (`Message.threadItemId` on iPhone, utils/message.ts
 * `threadItemId` here): "<session hex>:<sender member hex>:
 * <message index>:<header timestamp>". `context` names the
 * thread: the DM partner's member pubkey hex, or the group
 * id hex (GET /reactions?context=... reads a whole thread).
 *
 * Record signature: Ed25519 by the actor DEVICE key over
 *   SHA256("TWREACT\0" || lp(target_id) || lp(context) ||
 *          lp(emoji) || removed(1 byte) || updated_at u64 LE ||
 *          actor_member raw 32 || actor_device raw 32)
 * where `lp` is a u32 LE length prefix + UTF-8 bytes and the
 * signature field itself is excluded
 * (rust/src/reactions.rs `reaction_digest`). The envelope
 * (header version 1, schema version 1, sender = device key,
 * no recipients, no group, 24-byte zero nonce, ephemeral =
 * device key, no key wraps) is signed by the same device key
 * over the TWENVELOPE digest (utils/envelope.ts). Submission
 * is POST /content/submit (api.ts `submitContent`); the node
 * requires the reacting member to equal the TWREQUEST
 * requester.
 */

export { CONTENT_MESSAGE_REACTION }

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

/** TWREACT digest (rust/src/reactions.rs `reaction_digest`; signature excluded). */
export function reactionDigest(r: MessageReactionData): Uint8Array {
  if (r.actorMemberPubkey.length !== 32) throw new Error('actor_member_pubkey is not 32 bytes')
  if (r.actorDevicePubkey.length !== 32) throw new Error('actor_device_pubkey is not 32 bytes')
  const enc = new TextEncoder()
  const parts: Uint8Array[] = [enc.encode('TWREACT\0')]
  const lp = (s: string) => {
    const bytes = enc.encode(s || '')
    parts.push(u32le(bytes.length))
    parts.push(bytes)
  }
  lp(r.targetId)
  lp(r.context)
  lp(r.emoji)
  parts.push(new Uint8Array([r.removed ? 1 : 0]))
  parts.push(u64le(r.updatedAt))
  parts.push(r.actorMemberPubkey)
  parts.push(r.actorDevicePubkey)
  return digestOf(parts)
}

export interface ReactionKeys {
  memberPubkey: Uint8Array
  devicePubkey: Uint8Array
  deviceSecret: Uint8Array
}

/** Build one signed type-163 reaction envelope with explicit keys. */
export async function buildReactionEnvelopeWithKeys(
  targetId: string,
  context: string,
  emoji: string,
  removed: boolean,
  keys: ReactionKeys,
  updatedAt: number,
): Promise<Uint8Array> {
  await sodium.ready
  if (!targetId) throw new Error('reaction target_id is empty')
  if (!context) throw new Error('reaction context is empty')
  if (!removed && !emoji) throw new Error('reaction emoji is empty and removed is false')
  const record: MessageReactionData = {
    targetId,
    context,
    emoji: removed ? '' : emoji,
    removed,
    updatedAt,
    actorMemberPubkey: keys.memberPubkey,
    actorDevicePubkey: keys.devicePubkey,
    signature: new Uint8Array(64),
  }
  record.signature = sodium.crypto_sign_detached(reactionDigest(record), keys.deviceSecret)
  const payload = serializeMessageReaction(record)
  const header = {
    version: 1,
    contentType: CONTENT_MESSAGE_REACTION,
    schemaVersion: 1,
    timestamp: updatedAt,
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

async function enrolledKeys(): Promise<ReactionKeys> {
  await initEnrollmentStores()
  const meta = getEnrollmentMeta()
  if (!meta) {
    throw new Error(
      'Reactions need the enrolled identity from the Enroll tab (member + device keys).',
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
export async function reactionsIdentityReady(): Promise<boolean> {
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

/**
 * Build a signed type-163 reaction envelope as the enrolled
 * identity. `updatedAt` must be later than any version the
 * node already holds for (targetId, this member) — the page
 * passes max(now, lastKnown + 1), mirroring iPhone
 * `toggleReaction`.
 */
export async function buildReactionEnvelope(
  targetId: string,
  context: string,
  emoji: string,
  removed: boolean,
  updatedAt: number = nowSeconds(),
): Promise<Uint8Array> {
  const keys = await enrolledKeys()
  return buildReactionEnvelopeWithKeys(targetId, context, emoji, removed, keys, updatedAt)
}
