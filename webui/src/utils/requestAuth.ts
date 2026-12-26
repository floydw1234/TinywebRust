import sodium from 'libsodium-wrappers'
import { sha256 } from '@noble/hashes/sha2.js'
import { toHex } from './hex'
import keyStore from './keystore'
import { getWebSession } from './webSession'
import type { BrowserKey } from './webSignin'

/**
 * Request authentication — ported from the C web-ui
 * (client/web-ui/src/utils/requestAuth.js), matching the node backend
 * (`compute_request_digest` in TinyWebC rust/src/api.rs).
 *
 * Digest = SHA256( "TWREQUEST\0" || method || uri || query? || timestamp || pubkey || nonce || SHA256(body) )
 * signed with the identity Ed25519 key. Empty bodies use SHA256 of empty input.
 * The nonce is 16 fresh random bytes per request (TWREQUEST nonce spec);
 * its 16 raw bytes sit after the pubkey and before the body hash, and it is
 * sent as the X-Nonce header (32 lowercase hex chars). Without a nonce the
 * digest is the legacy one above without the nonce segment.
 * Sent as headers: X-User-Pubkey, X-Signature, X-Timestamp, X-Nonce
 *
 * Note: SHA-256 comes from @noble/hashes, not WebCrypto, because this
 * page may be served over plain HTTP on a Tailscale IP, which is not a
 * "secure context" — crypto.subtle would be unavailable there. (The
 * standard libsodium-wrappers build does not export crypto_hash_sha256;
 * that function exists only in the -sumo build.) The digest bytes are
 * identical either way.
 */

/** Length in bytes of the X-Nonce value (sent as 32 lowercase hex chars). */
export const NONCE_BYTES = 16

/** @internal Exported for unit tests. Fresh cryptographically random nonce for one signed request. */
export function generateNonce(): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(NONCE_BYTES))
}

/**
 * @internal Exported for unit tests — must match `compute_request_digest` on the node.
 * When `nonce` is given it must be 16 bytes; its raw bytes are inserted
 * after `pubkey` and before the body hash. When omitted, the legacy
 * (pre-nonce) digest is computed exactly as before.
 */
export function computeRequestDigest(
  method: string,
  uri: string,
  query: string,
  timestamp: string,
  pubkey: Uint8Array,
  body: Uint8Array = new Uint8Array(0),
  nonce?: Uint8Array | null,
): Uint8Array {
  if (nonce != null && nonce.length !== NONCE_BYTES) {
    throw new Error(`Nonce must be ${NONCE_BYTES} bytes, got ${nonce.length}`)
  }
  const domain = new Uint8Array([84, 87, 82, 69, 81, 85, 69, 83, 84, 0]) // "TWREQUEST\0"
  const parts: Uint8Array[] = [domain]
  parts.push(new TextEncoder().encode(method))
  parts.push(new TextEncoder().encode(uri))
  // Backend only hashes the query when it is non-empty.
  if (query && query.length > 0) {
    parts.push(new TextEncoder().encode(query))
  }
  parts.push(new TextEncoder().encode(timestamp))
  parts.push(pubkey)
  if (nonce != null) {
    parts.push(nonce)
  }
  parts.push(sha256(body))

  const total = parts.reduce((n, p) => n + p.length, 0)
  const combined = new Uint8Array(total)
  let offset = 0
  for (const p of parts) {
    combined.set(p, offset)
    offset += p.length
  }
  return sha256(combined)
}

/**
 * Signed request headers: a member's (X-User-Pubkey) or, in a tab
 * signed in with the member's phone, the browser's own (X-Web-Pass).
 */
export type AuthHeaders = Record<string, string>

/**
 * Headers for a request a browser signs with its own key under its web
 * pass: the same digest a member signs, over the browser's key.
 */
export async function signWebPassRequest(
  key: BrowserKey,
  method: string,
  uri: string,
  query = '',
  body: Uint8Array = new Uint8Array(0),
  now: number = Math.floor(Date.now() / 1000),
  nonce: Uint8Array = generateNonce(),
): Promise<AuthHeaders> {
  const timestamp = now.toString()
  const digest = computeRequestDigest(method, uri, query, timestamp, key.publicKey, body, nonce)
  return {
    'X-Web-Pass': toHex(key.publicKey),
    'X-Signature': toHex(await key.sign(digest)),
    'X-Timestamp': timestamp,
    'X-Nonce': toHex(nonce),
  }
}

/**
 * Sign a request to the node.
 * @param method HTTP method, e.g. "GET"
 * @param uri    Path the node sees, e.g. "/messages/recent" (no proxy prefix)
 * @param query  Query string without the leading "?", e.g. "user=ab12&limit=50"
 */
export async function signRequest(
  method: string,
  uri: string,
  query = '',
  body: Uint8Array = new Uint8Array(0),
): Promise<AuthHeaders> {
  const session = getWebSession()
  if (session) return signWebPassRequest(session.key, method, uri, query, body)
  await sodium.ready
  await keyStore.init()
  if (!keyStore.isKeypairLoaded()) {
    throw new Error('No keypair loaded. Generate or import an identity first.')
  }
  const pubkey = keyStore.getPublicKey()
  const timestamp = Math.floor(Date.now() / 1000).toString()
  // Fresh nonce for every signed request, retries included: each call here
  // re-generates and re-signs, so no two calls share a nonce.
  const nonce = generateNonce()
  const digest = computeRequestDigest(method, uri, query, timestamp, pubkey, body, nonce)
  const signature = sodium.crypto_sign_detached(digest, keyStore._getPrivateKey())
  return {
    'X-User-Pubkey': sodium.to_hex(pubkey),
    'X-Signature': sodium.to_hex(signature),
    'X-Timestamp': timestamp,
    'X-Nonce': toHex(nonce),
  }
}
