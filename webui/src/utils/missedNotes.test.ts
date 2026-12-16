import { describe, expect, it } from 'vitest'
import sodium from 'libsodium-wrappers'
import { computeEnvelopeDigest } from './envelope'
import { toHex } from './hex'
import {
  deserializeMissedCallNote,
  deserializeRawEnvelope,
  CONTENT_MISSED_CALL_NOTE,
  type MissedCallNoteData,
} from './protobuf'
import { buildMissedNoteEnvelopeWithKeys, missedNoteDigest } from './missedNotes'

function filled(v: number, len: number): Uint8Array {
  return new Uint8Array(len).fill(v)
}

describe('missed-call note record (rust/src/missed.rs)', () => {
  it('pins content type 172', () => {
    expect(CONTENT_MISSED_CALL_NOTE).toBe(172)
  })

  it('digest matches the pinned Rust known-answer vectors', () => {
    // rust/src/missed.rs `digest_known_answer`: fixed record,
    // digest pinned byte-for-byte so the apps reproduce it.
    const note: MissedCallNoteData = {
      callId: filled(1, 16),
      callerMemberPubkey: filled(2, 32),
      callerDevicePubkey: filled(3, 32),
      calleeMemberPubkey: filled(4, 32),
      createdAt: 1700000100,
      voiceBlobId: filled(5, 32),
      voiceDurationSeconds: 12,
      voiceFormat: 'm4a',
      signature: filled(0, 64),
    }
    expect(toHex(missedNoteDigest(note))).toBe(
      '9bd7548043c070f1faeea977e9f24e9398ecb7133d792511d02feb048b8fc3a0',
    )
    const plain: MissedCallNoteData = {
      ...note,
      voiceBlobId: new Uint8Array(0),
      voiceDurationSeconds: 0,
      voiceFormat: '',
    }
    expect(toHex(missedNoteDigest(plain))).toBe(
      '27aa490610ef451fb8e5d3f4f023793dae1dd062bef527adcab92883efd4e011',
    )
    // Signature field is excluded from the digest.
    expect(toHex(missedNoteDigest({ ...note, signature: filled(0xff, 64) }))).toBe(
      toHex(missedNoteDigest(note)),
    )
  })

  it('builds a verifiable type-172 envelope with and without voice', async () => {
    await sodium.ready
    const deviceKp = sodium.crypto_sign_seed_keypair(filled(7, 32))
    const memberKp = sodium.crypto_sign_seed_keypair(filled(77, 32))
    const keys = {
      memberPubkey: memberKp.publicKey,
      devicePubkey: deviceKp.publicKey,
      deviceSecret: deviceKp.privateKey,
    }
    for (const voice of [false, true]) {
      const bytes = await buildMissedNoteEnvelopeWithKeys(
        {
          callId: filled(9, 16),
          calleeMemberPubkey: filled(4, 32),
          createdAt: 1700000100,
          voiceBlobId: voice ? filled(5, 32) : new Uint8Array(0),
          voiceDurationSeconds: voice ? 12 : 0,
          voiceFormat: voice ? 'm4a' : '',
        },
        keys,
      )
      const env = deserializeRawEnvelope(bytes)
      expect(env.header.contentType).toBe(172)
      expect(env.header.timestamp).toBe(1700000100)
      expect(toHex(env.header.senderPubkey)).toBe(toHex(deviceKp.publicKey))
      expect(env.keywraps).toEqual([])
      const digest = computeEnvelopeDigest(env.header, env.payloadCiphertext)
      expect(
        sodium.crypto_sign_verify_detached(env.signature, digest, deviceKp.publicKey),
      ).toBe(true)
      const rec = deserializeMissedCallNote(env.payloadCiphertext)
      expect(toHex(rec.callId)).toBe(toHex(filled(9, 16)))
      expect(rec.voiceBlobId.length).toBe(voice ? 32 : 0)
      expect(rec.voiceDurationSeconds).toBe(voice ? 12 : 0)
      expect(
        sodium.crypto_sign_verify_detached(rec.signature, missedNoteDigest(rec), deviceKp.publicKey),
      ).toBe(true)
    }
  })

  it('rejects a bad call id and voice fields without a blob id', async () => {
    await sodium.ready
    const deviceKp = sodium.crypto_sign_seed_keypair(filled(7, 32))
    const memberKp = sodium.crypto_sign_seed_keypair(filled(77, 32))
    const keys = {
      memberPubkey: memberKp.publicKey,
      devicePubkey: deviceKp.publicKey,
      deviceSecret: deviceKp.privateKey,
    }
    await expect(
      buildMissedNoteEnvelopeWithKeys(
        { callId: filled(9, 15), calleeMemberPubkey: filled(4, 32), createdAt: 1700000100 },
        keys,
      ),
    ).rejects.toThrow()
    await expect(
      buildMissedNoteEnvelopeWithKeys(
        {
          callId: filled(9, 16),
          calleeMemberPubkey: filled(4, 32),
          createdAt: 1700000100,
          voiceBlobId: filled(5, 31),
        },
        keys,
      ),
    ).rejects.toThrow()
  })
})
