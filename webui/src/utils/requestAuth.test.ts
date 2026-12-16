import { sha256 } from '@noble/hashes/sha2.js'
import sodium from 'libsodium-wrappers'
import { beforeAll, describe, expect, it } from 'vitest'
import { fromHex } from './hex'
import keyStore from './keystore'
import { computeRequestDigest, signRequest } from './requestAuth'

/** Matches `request_digest_matches_manual_sha256` in TinyWebC rust/src/api.rs */
const RUST_TEST_PUBKEY = new Uint8Array(32).fill(3)

function digestHex(
  method: string,
  uri: string,
  query: string,
  timestamp: string,
  pubkey: Uint8Array,
  body: Uint8Array,
  nonce?: Uint8Array,
): string {
  return Buffer.from(computeRequestDigest(method, uri, query, timestamp, pubkey, body, nonce)).toString('hex')
}

function manualDigestHex(
  method: string,
  uri: string,
  query: string,
  timestamp: string,
  pubkey: Uint8Array,
  body: Uint8Array,
  nonce?: Uint8Array,
): string {
  const parts: Uint8Array[] = [
    new Uint8Array([84, 87, 82, 69, 81, 85, 69, 83, 84, 0]), // "TWREQUEST\0"
    new TextEncoder().encode(method),
    new TextEncoder().encode(uri),
  ]
  if (query.length > 0) parts.push(new TextEncoder().encode(query))
  parts.push(new TextEncoder().encode(timestamp))
  parts.push(pubkey)
  if (nonce) parts.push(nonce)
  parts.push(sha256(body))
  const combined = new Uint8Array(parts.reduce((n, p) => n + p.length, 0))
  let offset = 0
  for (const p of parts) {
    combined.set(p, offset)
    offset += p.length
  }
  return Buffer.from(sha256(combined)).toString('hex')
}

describe('computeRequestDigest', () => {
  it('matches the Rust manual SHA-256 test vector with a non-empty body', () => {
    const body = new TextEncoder().encode('payload')
    expect(
      digestHex('GET', '/messages/recent', 'user=ab', '1700000000', RUST_TEST_PUBKEY, body),
    ).toBe('bd3b069281af465123b4b82dc1e5f240a2c9b840ba3606aecf125f0710d36259')
  })

  it('changes when the request body changes', () => {
    const base = {
      method: 'GET',
      uri: '/messages/recent',
      query: 'user=ab',
      timestamp: '1700000000',
      pubkey: RUST_TEST_PUBKEY,
    }
    const a = digestHex(base.method, base.uri, base.query, base.timestamp, base.pubkey, new TextEncoder().encode('payload'))
    const b = digestHex(base.method, base.uri, base.query, base.timestamp, base.pubkey, new TextEncoder().encode('other'))
    expect(a).not.toBe(b)
  })

  it('uses SHA-256 of empty input for an empty body', () => {
    const emptyBodyHash = Buffer.from(sha256(new Uint8Array(0))).toString('hex')
    expect(emptyBodyHash).toBe('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855')
    const digest = digestHex('GET', '/health', '', '1700000000', RUST_TEST_PUBKEY, new Uint8Array(0))
    expect(digest).not.toBe(
      digestHex('GET', '/health', '', '1700000000', RUST_TEST_PUBKEY, new TextEncoder().encode('x')),
    )
  })

  it('inserts the 16 raw nonce bytes after the pubkey and before the body hash', () => {
    const body = new TextEncoder().encode('payload')
    const nonce = new Uint8Array(16)
    for (let i = 0; i < nonce.length; i++) nonce[i] = i
    const actual = digestHex('GET', '/messages/recent', 'user=ab', '1700000000', RUST_TEST_PUBKEY, body, nonce)
    // Independently built digest in the documented position must match exactly.
    expect(actual).toBe(
      manualDigestHex('GET', '/messages/recent', 'user=ab', '1700000000', RUST_TEST_PUBKEY, body, nonce),
    )
    // The nonce is covered: it differs from the legacy (no-nonce) digest.
    expect(actual).not.toBe(
      digestHex('GET', '/messages/recent', 'user=ab', '1700000000', RUST_TEST_PUBKEY, body),
    )
    expect(actual).not.toBe(
      manualDigestHex('GET', '/messages/recent', 'user=ab', '1700000000', RUST_TEST_PUBKEY, body),
    )
  })

  it('changes when only the nonce changes', () => {
    const body = new TextEncoder().encode('payload')
    const a = digestHex('GET', '/health', '', '1700000000', RUST_TEST_PUBKEY, body, new Uint8Array(16).fill(1))
    const b = digestHex('GET', '/health', '', '1700000000', RUST_TEST_PUBKEY, body, new Uint8Array(16).fill(2))
    expect(a).not.toBe(b)
  })

  it('rejects a nonce that is not 16 bytes', () => {
    expect(() =>
      computeRequestDigest('GET', '/health', '', '1700000000', RUST_TEST_PUBKEY, new Uint8Array(0), new Uint8Array(15)),
    ).toThrow()
    expect(() =>
      computeRequestDigest('GET', '/health', '', '1700000000', RUST_TEST_PUBKEY, new Uint8Array(0), new Uint8Array(17)),
    ).toThrow()
  })
})

describe('signRequest', () => {
  beforeAll(async () => {
    await sodium.ready
    await keyStore.generateKeypair()
  })

  it('sends a 32-char lowercase hex X-Nonce covered by the signature in the documented position', async () => {
    const body = new TextEncoder().encode('payload')
    const auth = await signRequest('POST', '/messages', 'user=ab', body)
    expect(auth['X-Nonce']).toMatch(/^[0-9a-f]{32}$/)
    const nonce = fromHex(auth['X-Nonce'])
    expect(nonce).toHaveLength(16)
    const pubkey = fromHex(auth['X-User-Pubkey'])
    const signature = fromHex(auth['X-Signature'])
    const digestWithNonce = computeRequestDigest(
      'POST',
      '/messages',
      'user=ab',
      auth['X-Timestamp'],
      pubkey,
      body,
      nonce,
    )
    expect(sodium.crypto_sign_verify_detached(signature, digestWithNonce, pubkey)).toBe(true)
    // A signature computed without the nonce must not verify when X-Nonce is present.
    const legacyDigest = computeRequestDigest('POST', '/messages', 'user=ab', auth['X-Timestamp'], pubkey, body)
    expect(sodium.crypto_sign_verify_detached(signature, legacyDigest, pubkey)).toBe(false)
  })

  it('generates a fresh nonce for every request, so two signatures of the same request differ', async () => {
    const body = new TextEncoder().encode('same body')
    const a = await signRequest('GET', '/messages/recent', 'user=ab', body)
    const b = await signRequest('GET', '/messages/recent', 'user=ab', body)
    expect(a['X-Nonce']).toMatch(/^[0-9a-f]{32}$/)
    expect(b['X-Nonce']).toMatch(/^[0-9a-f]{32}$/)
    expect(a['X-Nonce']).not.toBe(b['X-Nonce'])
    expect(a['X-Signature']).not.toBe(b['X-Signature'])
  })
})
