// SHA-256 comes from @noble/hashes: the standard libsodium-wrappers build
// does not export crypto_hash_sha256 (it exists only in the -sumo build).
import { sha256 } from '@noble/hashes/sha2.js'
import { type ClientRequestHeaderData } from './protobuf'

/**
 * The envelope signing digest every bench envelope builder signs:
 *
 * Digest = SHA256( "TWENVELOPE\0" || header fields (little-endian) ||
 *                  SHA256(ciphertext) )
 *
 * (matching rust/src/validation.rs `compute_envelope_signing_digest`).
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

export function computeEnvelopeDigest(
  header: ClientRequestHeaderData,
  ciphertext: Uint8Array,
): Uint8Array {
  const domain = new Uint8Array([84, 87, 69, 78, 86, 69, 76, 79, 80, 69, 0]) // "TWENVELOPE\0"
  const parts: Uint8Array[] = [domain]
  parts.push(u32le(header.version))
  parts.push(u32le(header.contentType))
  parts.push(u32le(header.schemaVersion))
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
