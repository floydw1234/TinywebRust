import { describe, expect, it } from 'vitest'
import sodium from 'libsodium-wrappers'
import { computeEnvelopeDigest } from './envelope'
import { toHex } from './hex'
import { deserializeRawEnvelope } from './protobuf'
import {
  buildEventRsvpEnvelopeWithKeys,
  eventRsvpPayloadJson,
  CONTENT_EVENT_RSVP,
  type RsvpKeys,
} from './rsvp'

function seq(start: number, len = 32): Uint8Array {
  const b = new Uint8Array(len)
  for (let i = 0; i < len; i++) b[i] = (start + i) & 0xff
  return b
}

function parse(bytes: Uint8Array): Record<string, unknown> {
  return JSON.parse(new TextDecoder().decode(bytes)) as Record<string, unknown>
}

describe('event RSVP record (rust/src/rsvp.rs)', () => {
  it('pins content type 180', () => {
    expect(CONTENT_EVENT_RSVP).toBe(180)
  })

  it('payload JSON carries exactly event and status, hex lowercase', () => {
    const eventId = seq(0, 16)
    const payload = parse(eventRsvpPayloadJson(eventId, 'yes'))
    expect(Object.keys(payload).sort()).toEqual(['event', 'status'])
    expect(payload).toEqual({ event: toHex(eventId), status: 'yes' })
    expect(parse(eventRsvpPayloadJson(eventId, 'no'))).toEqual({
      event: toHex(eventId),
      status: 'no',
    })
  })

  it('rejects what the Rust parser rejects', () => {
    const eventId = seq(0, 16)
    expect(() => eventRsvpPayloadJson(seq(0, 15), 'yes')).toThrow()
    expect(() => eventRsvpPayloadJson(eventId, 'maybe')).toThrow()
    expect(() => eventRsvpPayloadJson(eventId, '')).toThrow()
  })

  it('builds a verifiable type-180 envelope signed by the device key', async () => {
    await sodium.ready
    // Derive a real keypair so the signature verifies.
    const kp = sodium.crypto_sign_seed_keypair(seq(7, 32))
    const keys: RsvpKeys = {
      memberPubkey: seq(32),
      devicePubkey: kp.publicKey,
      deviceSecret: kp.privateKey,
    }
    const eventId = seq(0, 16)
    const updatedAt = 1700000200
    const bytes = await buildEventRsvpEnvelopeWithKeys(eventId, 'yes', keys, updatedAt)
    const env = deserializeRawEnvelope(bytes)
    expect(env.header.contentType).toBe(180)
    expect(env.header.version).toBe(1)
    expect(env.header.schemaVersion).toBe(1)
    expect(env.header.timestamp).toBe(updatedAt)
    expect(toHex(env.header.senderPubkey)).toBe(toHex(kp.publicKey))
    expect(env.header.recipientsPubkey).toEqual([])
    expect(env.header.groupId).toBeNull()
    expect(env.payloadNonce).toEqual(new Uint8Array(24))
    expect(toHex(env.ephemeralPubkey)).toBe(toHex(kp.publicKey))
    expect(env.keywraps).toEqual([])
    expect(parse(env.payloadCiphertext)).toEqual({ event: toHex(eventId), status: 'yes' })
    const digest = computeEnvelopeDigest(env.header, env.payloadCiphertext)
    expect(sodium.crypto_sign_verify_detached(env.signature, digest, kp.publicKey)).toBe(true)
  })
})
