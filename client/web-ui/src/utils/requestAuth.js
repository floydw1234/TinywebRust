import sodium from 'libsodium-wrappers';
import keyStore from './keystore.js';

/**
 * Request authentication utility
 * Signs HTTP requests to authenticate the requester
 */

// Ensure sodium is ready
async function ensureSodiumReady() {
  await sodium.ready;
}

/**
 * Exact bytes fetch will send for `body` (empty when there is no body).
 * Strings are UTF-8, matching how fetch encodes them and how the
 * server receives them.
 */
export function bodyToBytes(body) {
  if (body === undefined || body === null) return new Uint8Array(0);
  if (typeof body === 'string') return new TextEncoder().encode(body);
  if (body instanceof Uint8Array) return body;
  if (body instanceof ArrayBuffer) return new Uint8Array(body);
  if (ArrayBuffer.isView(body)) {
    return new Uint8Array(body.buffer, body.byteOffset, body.byteLength);
  }
  throw new Error(`Unsupported request body type for signing: ${typeof body}`);
}

/**
 * Compute the current body-bound request signing digest, matching
 * rust/src/api.rs `compute_request_digest_with_nonce` exactly:
 * SHA256("TWREQUEST\0" || method || uri || query-if-non-empty ||
 * timestamp || pubkey32 || nonce16-if-present || SHA256(body)).
 * A GET with no body hashes the empty body, so SHA256("") is appended.
 * @param {string} method - HTTP method (e.g., "GET", "POST")
 * @param {string} uri - URI path (e.g., "/messages/recent")
 * @param {string} query - Query string without "?" (e.g., "user=abc" or "")
 * @param {string} timestamp - Unix timestamp as string (literal X-Timestamp)
 * @param {Uint8Array} pubkey - 32-byte Ed25519 public key
 * @param {Uint8Array|null} nonce - 16-byte nonce, or null/undefined for none
 * @param {*} body - Request body (Uint8Array, ArrayBuffer, string, or empty)
 * @returns {Promise<Uint8Array>} - SHA256 digest (32 bytes)
 */
export async function computeRequestDigest(method, uri, query, timestamp, pubkey, nonce, body) {
  await ensureSodiumReady();

  const domain = new Uint8Array([84, 87, 82, 69, 81, 85, 69, 83, 84, 0]); // "TWREQUEST\0"
  const bodyHash = new Uint8Array(
    await crypto.subtle.digest('SHA-256', bodyToBytes(body)),
  );

  const parts = [];
  parts.push(domain);
  parts.push(new TextEncoder().encode(method));
  parts.push(new TextEncoder().encode(uri));
  if (query && query.length > 0) {
    parts.push(new TextEncoder().encode(query));
  }
  parts.push(new TextEncoder().encode(timestamp));
  parts.push(pubkey);
  if (nonce !== undefined && nonce !== null) {
    if (nonce.length !== 16) throw new Error('Request nonce must be 16 bytes');
    parts.push(nonce);
  }
  parts.push(bodyHash);

  const totalLength = parts.reduce((sum, part) => sum + part.length, 0);
  const combined = new Uint8Array(totalLength);
  let offset = 0;
  for (const part of parts) {
    combined.set(part, offset);
    offset += part.length;
  }

  const hashBuffer = await crypto.subtle.digest('SHA-256', combined);
  return new Uint8Array(hashBuffer);
}

/**
 * Sign an HTTP request. Every signed request carries a fresh 16-byte
 * nonce in X-Nonce (lowercase hex), bound into the digest after the
 * pubkey, so a replayed request is rejected by the server.
 * @param {string} method - HTTP method
 * @param {string} uri - URI path
 * @param {string} query - Query string without "?" (including "?" is stripped by caller)
 * @param {*} body - Request body exactly as fetch will send it (empty for GET)
 * @returns {Promise<Object>} Object with headers: { X-User-Pubkey, X-Signature, X-Timestamp, X-Nonce }
 */
export async function signRequest(method, uri, query = '', body = undefined) {
  await ensureSodiumReady();
  await keyStore.init();

  if (!keyStore.isKeypairLoaded()) {
    throw new Error('No keypair loaded. Please load or generate keys first.');
  }

  const pubkey = keyStore.getPublicKey();
  const pubkeyHex = sodium.to_hex(pubkey);
  const timestamp = Math.floor(Date.now() / 1000).toString();
  const nonce = sodium.randombytes_buf(16);
  const digest = await computeRequestDigest(method, uri, query, timestamp, pubkey, nonce, body);

  const privateKey = keyStore._getPrivateKey();
  const signature = sodium.crypto_sign_detached(digest, privateKey);
  const signatureHex = sodium.to_hex(signature);

  return {
    'X-User-Pubkey': pubkeyHex,
    'X-Signature': signatureHex,
    'X-Timestamp': timestamp,
    'X-Nonce': sodium.to_hex(nonce)
  };
}

/**
 * Add authentication headers to a fetch options object. The digest
 * binds `options.body` exactly as fetch will send it; a missing body
 * (every GET caller) is hashed as the empty body.
 * @param {string} method - HTTP method
 * @param {string} url - Full URL or path
 * @param {Object} options - Existing fetch options
 * @returns {Promise<Object>} Updated fetch options with auth headers
 */
export async function addAuthHeaders(method, url, options = {}) {
  let urlObj;
  try {
    urlObj = new URL(url);
  } catch (e) {
    const baseUrl = window.location.origin;
    urlObj = new URL(url, baseUrl);
  }

  const uri = urlObj.pathname;
  let query = urlObj.search;
  if (query && query.startsWith('?')) {
    query = query.substring(1);
  }

  const authHeaders = await signRequest(method, uri, query, options.body);

  const existingHeaders = options.headers || {};
  const headers = {
    ...existingHeaders,
    ...authHeaders
  };

  return {
    ...options,
    headers
  };
}
