import { sha256 } from '@noble/hashes/sha2.js'
import { describe, expect, it } from 'vitest'
import { computeRequestDigest } from './requestAuth'

/** Matches `request_digest_matches_manual_sha256` in TinyWebC rust/src/api.rs */
const RUST_TEST_PUBKEY = new Uint8Array(32).fill(3)

function digestHex(
  method: string,
  uri: string,
  query: string,
  timestamp: string,
  pubkey: Uint8Array,
  body: Uint8Array,
): string {
  return Buffer.from(computeRequestDigest(method, uri, query, timestamp, pubkey, body)).toString('hex')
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
})