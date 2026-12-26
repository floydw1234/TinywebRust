import { describe, expect, it } from 'vitest'
import sodium from 'libsodium-wrappers'
import { computeEnvelopeDigest } from './envelope'
import { fromHex, toHex } from './hex'
import { CONTENT_WATCH_LIBRARY_ITEM, deserializeRawEnvelope, serializeWatchLibraryItem } from './protobuf'
import { secretSigner } from './signer'
import { buildWatchItemTombstone, watchItemDigest, type ListedWatchItem } from './watch'

function seq(start: number, len = 32): Uint8Array {
  const b = new Uint8Array(len)
  for (let i = 0; i < len; i++) b[i] = (start + i) & 0xff
  return b
}

const listed: ListedWatchItem = {
  item_id: toHex(seq(1, 16)),
  title: 'Hler',
  kind: 'movie',
  show_title: '',
  season: 0,
  episode: 0,
  runtime_seconds: 5400,
  media_blob_id: toHex(seq(40)),
  poster_blob_id: '',
  format: 'mp4',
  // Added from the phone; removed here from another device of the same person.
  added_by_member_pubkey: toHex(seq(32)),
  added_by_device_pubkey: toHex(seq(90)),
  created_at: 1_800_000_000,
  updated_at: 1_800_000_100,
}

describe('removing a library item from the web (rust/src/watch.rs verify_item_inner)', () => {
  it('issues the listed item again, deleted, newer, signed by this device', async () => {
    await sodium.ready
    const kp = sodium.crypto_sign_seed_keypair(seq(7, 32))
    const signer = secretSigner(seq(32), kp.publicKey, kp.privateKey)
    const bytes = await buildWatchItemTombstone(listed, signer, 1_800_000_500)
    const env = deserializeRawEnvelope(bytes)
    expect(env.header.contentType).toBe(CONTENT_WATCH_LIBRARY_ITEM)
    expect(env.header.timestamp).toBe(1_800_000_500)
    expect(toHex(env.header.senderPubkey)).toBe(toHex(kp.publicKey))
    expect(sodium.crypto_sign_verify_detached(env.signature, computeEnvelopeDigest(env.header, env.payloadCiphertext), kp.publicKey)).toBe(true)

    // The payload is exactly the listed item with deleted set, this device as actor, and a record signature over TWWATCH.
    const record = {
      itemId: fromHex(listed.item_id),
      title: 'Hler',
      kind: 'movie',
      showTitle: '',
      season: 0,
      episode: 0,
      runtimeSeconds: 5400,
      mediaBlobId: fromHex(listed.media_blob_id),
      posterBlobId: new Uint8Array(0),
      format: 'mp4',
      addedByMemberPubkey: fromHex(listed.added_by_member_pubkey),
      addedByDevicePubkey: fromHex(listed.added_by_device_pubkey),
      createdAt: listed.created_at,
      updatedAt: 1_800_000_500,
      deleted: true,
      signature: new Uint8Array(0),
      actorMemberPubkey: seq(32),
      actorDevicePubkey: kp.publicKey,
    }
    record.signature = sodium.crypto_sign_detached(watchItemDigest(record), kp.privateKey)
    expect(toHex(env.payloadCiphertext)).toBe(toHex(serializeWatchLibraryItem(record)))
  })

  it('steps past the held version when the clock is behind it', async () => {
    await sodium.ready
    const kp = sodium.crypto_sign_seed_keypair(seq(9, 32))
    const signer = secretSigner(seq(32), kp.publicKey, kp.privateKey)
    const env = deserializeRawEnvelope(await buildWatchItemTombstone(listed, signer, 1_700_000_000))
    expect(env.header.timestamp).toBe(listed.updated_at + 1)
  })

  it('removes an item added this very second a second later, never ahead of the clock', async () => {
    await sodium.ready
    const kp = sodium.crypto_sign_seed_keypair(seq(11, 32))
    const signer = secretSigner(seq(32), kp.publicKey, kp.privateKey)
    const justNow = Math.floor(Date.now() / 1000)
    const env = deserializeRawEnvelope(await buildWatchItemTombstone({ ...listed, created_at: justNow, updated_at: justNow }, signer))
    expect(env.header.timestamp).toBe(justNow + 1)
    expect(env.header.timestamp).toBeLessThanOrEqual(Math.floor(Date.now() / 1000))
  })
})
