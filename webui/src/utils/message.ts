import sodium from 'libsodium-wrappers'
// SHA-256 comes from @noble/hashes: the standard libsodium-wrappers build
// does not export crypto_hash_sha256 (it exists only in the -sumo build).
import { sha256 } from '@noble/hashes/sha2.js'
import keyStore from './keystore'
import { encryptPayloadMulti } from './encryption'
import { toHex } from './hex'
import type { MessageHeaderData, TinyMessage } from './protobuf'

/**
 * Message construction + signing — ported from the C web-ui
 * (client/web-ui/src/utils/message.js), matching the node backend
 * (src/packages/validation/message_validation.c).
 *
 * Digest = SHA256( "TWMESSAGE\0" || header fields (little-endian) ||
 *                  SHA256(ciphertext) )
 * Plaintext is the raw UTF-8 message text, as in the C web-ui.
 */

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

export function computeMessageDigest(header: MessageHeaderData, ciphertext: Uint8Array): Uint8Array {
  const domain = new Uint8Array([84, 87, 77, 69, 83, 83, 65, 71, 69, 0]) // "TWMESSAGE\0"
  const parts: Uint8Array[] = [domain]
  parts.push(u32le(header.version))
  parts.push(u64le(header.timestamp))
  if (header.senderPubkey.length !== 32) throw new Error('Invalid sender_pubkey length')
  parts.push(header.senderPubkey)
  parts.push(u32le(header.recipientsPubkey.length))
  for (const pk of header.recipientsPubkey) {
    if (pk.length !== 32) throw new Error('Invalid recipient_pubkey length')
    parts.push(pk)
  }
  const groupId = header.groupId || new Uint8Array(0)
  parts.push(u32le(groupId.length))
  if (groupId.length > 0) parts.push(groupId)
  parts.push(sha256(ciphertext))

  const total = parts.reduce((n, p) => n + p.length, 0)
  const combined = new Uint8Array(total)
  let offset = 0
  for (const p of parts) {
    combined.set(p, offset)
    offset += p.length
  }
  return sha256(combined)
}

export async function createSignedMessage(
  header: MessageHeaderData,
  plaintext: Uint8Array,
): Promise<TinyMessage> {
  await sodium.ready
  if (!header.senderPubkey || header.senderPubkey.length === 0) {
    header.senderPubkey = keyStore.getPublicKey()
  }

  // Sender is always a recipient (appended last) so they can read their own messages.
  const senderInList = header.recipientsPubkey.some((pk) =>
    sodium.memcmp(header.senderPubkey, pk),
  )
  if (!senderInList) {
    header.recipientsPubkey = [...header.recipientsPubkey, header.senderPubkey]
  }

  const encryptionPubkeys = header.recipientsPubkey.map((pk) =>
    sodium.crypto_sign_ed25519_pk_to_curve25519(pk),
  )
  const encrypted = await encryptPayloadMulti(plaintext, encryptionPubkeys)

  const message: TinyMessage = {
    header: { ...header },
    encryptedPayload: encrypted,
    signature: new Uint8Array(0),
    sessionId: new Uint8Array(0),
    messageIndex: 0,
  }
  const digest = computeMessageDigest(message.header, encrypted.ciphertext)
  message.signature = sodium.crypto_sign_detached(digest, keyStore._getPrivateKey())
  return message
}

/**
 * The thread-item id reactions and replies point at — one
 * construction for every thread (iPhone `Message.threadItemId`
 * in TinyWeb/Wire/Messages.swift): the sender-session id hex
 * (empty for direct messages), the sender member pubkey hex,
 * the sender-session message index (0 for direct messages)
 * and the header timestamp, colon-joined. The last component
 * is the target message's timestamp (the brief's
 * `replyToTimestamp`); the full string is what reaction
 * `target_id`s and payload `reply_to`s carry.
 */
export function threadItemId(msg: TinyMessage): string {
  return `${toHex(msg.sessionId)}:${toHex(msg.header.senderPubkey)}:${msg.messageIndex}:${msg.header.timestamp}`
}

/** The timestamp component of a thread-item id, or 0 when malformed. */
export function threadItemTimestamp(id: string): number {
  const parts = id.split(':')
  const ts = Number(parts[parts.length - 1])
  return Number.isFinite(ts) ? ts : 0
}

/**
 * Message payload versions (iPhone `MessagePayload` in
 * TinyWeb/Protocol/Reactions.swift). v1 is the plain UTF-8
 * text itself and must decode forever; v2 is JSON
 * `{"v":2,"text":...,"reply_to":"<thread item id>"}` and is
 * only emitted when the send replies to a specific message.
 * The same payload rides inside group messages (as the
 * GroupMessage `text` field; GroupMessage.reply_to_timestamp
 * field 4 stays 0 in both clients).
 */
export function encodeMessagePayload(text: string, replyToId?: string | null): string {
  if (!replyToId) return text
  return JSON.stringify({ v: 2, text, reply_to: replyToId })
}

/**
 * Decode a decrypted payload: returns the display text and
 * the replied-to thread-item id, if any. Anything that is
 * not a well-formed v2 object is v1 plain text, verbatim.
 */
export function decodeMessagePayload(raw: string): { text: string; replyToId: string | null } {
  try {
    const parsed: unknown = JSON.parse(raw)
    if (
      parsed !== null &&
      typeof parsed === 'object' &&
      (parsed as { v?: unknown }).v === 2 &&
      typeof (parsed as { text?: unknown }).text === 'string'
    ) {
      const replyTo = (parsed as { reply_to?: unknown }).reply_to
      return {
        text: (parsed as { text: string }).text,
        replyToId: typeof replyTo === 'string' && replyTo.length > 0 ? replyTo : null,
      }
    }
  } catch {
    /* not JSON: v1 plain text */
  }
  return { text: raw, replyToId: null }
}

export async function createDirectMessage(
  recipientPubkey: Uint8Array,
  messageText: string,
  replyToId?: string | null,
): Promise<TinyMessage> {
  const header: MessageHeaderData = {
    version: 1,
    timestamp: Math.floor(Date.now() / 1000),
    senderPubkey: keyStore.getPublicKey(),
    recipientsPubkey: [recipientPubkey],
    groupId: null,
  }
  // Plain sends stay v1 plain text; a reply sends the v2 JSON
  // payload whose reply_to is the target's thread-item id
  // (its last component is the target's header timestamp).
  const payload = encodeMessagePayload(messageText, replyToId)
  return createSignedMessage(header, new TextEncoder().encode(payload))
}
