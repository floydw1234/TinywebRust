import { describe, expect, it } from 'vitest'
import sodium from 'libsodium-wrappers'
import { computeEnvelopeDigest } from './envelope'
import { toHex } from './hex'
import { deserializeRawEnvelope } from './protobuf'
import {
  announcementPayloadJson,
  DEFAULT_SHOW_FOR,
  SHOW_FOR_CHOICES,
  type ShowFor,
  buildAnnouncementEnvelopeWithKeys,
  buildChoreDefinitionEnvelopeWithKeys,
  buildChoreUpdateEnvelopeWithKeys,
  choreDefinitionPayloadJson,
  choreUpdatePayloadJson,
  CONTENT_CHORE_DEFINITION,
  CONTENT_CHORE_UPDATE,
  CONTENT_HOUSE_ANNOUNCEMENT,
} from './chores'
import { secretSigner } from './signer'

function seq(start: number, len = 32): Uint8Array {
  const b = new Uint8Array(len)
  for (let i = 0; i < len; i++) b[i] = start + i
  return b
}

function parse(bytes: Uint8Array): Record<string, unknown> {
  return JSON.parse(new TextDecoder().decode(bytes)) as Record<string, unknown>
}

async function deviceKeys(seed: Uint8Array) {
  await sodium.ready
  const kp = sodium.crypto_sign_seed_keypair(seed)
  return secretSigner(new Uint8Array(32), kp.publicKey, kp.privateKey)
}

describe('house payload shapes (rust/src/intercom.rs, rust/src/chores.rs)', () => {
  it('announcement payload is exactly {"text": ...}', () => {
    const payload = parse(announcementPayloadJson('Quiet hour'))
    expect(payload).toEqual({ text: 'Quiet hour' })
    expect(Object.keys(payload)).toEqual(['text'])
  })

  it('chore definition payload carries title, lowercase kid hex, repeat', () => {
    const payload = parse(choreDefinitionPayloadJson('Dishes', toHex(seq(0)).toUpperCase(), 'daily'))
    expect(payload).toEqual({ title: 'Dishes', kid: toHex(seq(0)), repeat: 'daily' })
  })

  it('chore update payload carries the id as a decimal string', () => {
    expect(parse(choreUpdatePayloadJson(42, 'mark_done'))).toEqual({
      chore: '42',
      action: 'mark_done',
    })
    expect(parse(choreUpdatePayloadJson('7', 'reopen'))).toEqual({
      chore: '7',
      action: 'reopen',
    })
  })

  it('rejects payloads the Rust parsers reject', () => {
    expect(() => announcementPayloadJson('')).toThrow()
    expect(() => announcementPayloadJson('a'.repeat(4097))).toThrow()
    expect(() => choreDefinitionPayloadJson('', toHex(seq(0)), 'none')).toThrow()
    expect(() => choreDefinitionPayloadJson('Dishes', 'abcd', 'none')).toThrow()
    expect(() => choreDefinitionPayloadJson('Dishes', toHex(seq(0)), 'monthly' as never)).toThrow()
    expect(() => choreUpdatePayloadJson('0', 'confirm')).toThrow()
    expect(() => choreUpdatePayloadJson('-3', 'confirm')).toThrow()
    expect(() => choreUpdatePayloadJson('abc', 'confirm')).toThrow()
    expect(() => choreUpdatePayloadJson('3', 'bogus' as never)).toThrow()
  })
})

describe('house envelopes (signed broadcast shape)', () => {
  const createdAt = 1700000100

  async function checkEnvelope(
    bytes: Uint8Array,
    contentType: number,
    devicePubkey: Uint8Array,
    expectedPayload: Record<string, unknown>,
  ) {
    await sodium.ready
    const env = deserializeRawEnvelope(bytes)
    expect(env.header.version).toBe(1)
    expect(env.header.contentType).toBe(contentType)
    expect(env.header.schemaVersion).toBe(1)
    expect(env.header.timestamp).toBe(createdAt)
    expect(toHex(env.header.senderPubkey)).toBe(toHex(devicePubkey))
    expect(env.header.recipientsPubkey).toEqual([])
    expect(env.header.groupId).toBeNull()
    expect(env.payloadNonce).toEqual(new Uint8Array(24))
    expect(toHex(env.ephemeralPubkey)).toBe(toHex(devicePubkey))
    expect(env.keywraps).toEqual([])
    expect(parse(env.payloadCiphertext)).toEqual(expectedPayload)
    const digest = computeEnvelopeDigest(env.header, env.payloadCiphertext)
    expect(sodium.crypto_sign_verify_detached(env.signature, digest, devicePubkey)).toBe(true)
  }

  it('names how long an announcement shows, leaving 1 day out for the Dec 20 iPhone app', async () => {
    const keys = await deviceKeys(seq(0))
    await checkEnvelope(await buildAnnouncementEnvelopeWithKeys('Soon', keys, createdAt, 4 * 3600), 179, keys.devicePubkey, {
      text: 'Soon',
      show_for_seconds: 14400,
    })
    await checkEnvelope(await buildAnnouncementEnvelopeWithKeys('All week', keys, createdAt, 7 * 24 * 3600), 179, keys.devicePubkey, {
      text: 'All week',
      show_for_seconds: 604800,
    })
    await checkEnvelope(await buildAnnouncementEnvelopeWithKeys('Today', keys, createdAt, 24 * 3600), 179, keys.devicePubkey, { text: 'Today' })
    expect(DEFAULT_SHOW_FOR).toBe(86400)
    expect([...SHOW_FOR_CHOICES]).toEqual([14400, 86400, 604800])
    expect(() => announcementPayloadJson('x', 3600 as ShowFor)).toThrow()
  })

  it('builds a verifiable type-179 announcement envelope', async () => {
    const keys = await deviceKeys(seq(0))
    const bytes = await buildAnnouncementEnvelopeWithKeys('Quiet hour', keys, createdAt)
    expect(CONTENT_HOUSE_ANNOUNCEMENT).toBe(179)
    await checkEnvelope(bytes, 179, keys.devicePubkey, { text: 'Quiet hour' })
  })

  it('builds a verifiable type-181 chore definition envelope', async () => {
    const keys = await deviceKeys(seq(32))
    const bytes = await buildChoreDefinitionEnvelopeWithKeys(
      'Dishes',
      toHex(seq(64)),
      'weekly',
      keys,
      createdAt,
    )
    expect(CONTENT_CHORE_DEFINITION).toBe(181)
    await checkEnvelope(bytes, 181, keys.devicePubkey, {
      title: 'Dishes',
      kid: toHex(seq(64)),
      repeat: 'weekly',
    })
  })

  it('builds a verifiable type-182 chore update envelope', async () => {
    const keys = await deviceKeys(seq(96))
    const bytes = await buildChoreUpdateEnvelopeWithKeys('12', 'confirm', keys, createdAt)
    expect(CONTENT_CHORE_UPDATE).toBe(182)
    await checkEnvelope(bytes, 182, keys.devicePubkey, { chore: '12', action: 'confirm' })
  })
})
