import { TextEncoder, TextDecoder } from 'util';
import { webcrypto } from 'crypto';

global.TextEncoder = TextEncoder;
global.TextDecoder = TextDecoder;
if (!global.crypto || !global.crypto.subtle) global.crypto = webcrypto;

import sodium from 'libsodium-wrappers';
import { computeRequestDigest, signRequest, addAuthHeaders } from './requestAuth';
import keyStore from './keystore';

const hex = (b) => Array.from(b).map((x) => x.toString(16).padStart(2, '0')).join('');
const PUBKEY = new Uint8Array(32).fill(3);
const NONCE = new Uint8Array(16).fill(0xab);

// Known answers computed from rust/src/api.rs
// compute_request_digest_with_nonce: SHA256("TWREQUEST\0" || method || uri
// || query-if-non-empty || timestamp || pubkey32 || nonce16 || SHA256(body)).
test('digest with nonce and body matches the Rust known vector', async () => {
  const digest = await computeRequestDigest(
    'GET', '/messages/recent', 'user=ab', '1700000000', PUBKEY, NONCE,
    new TextEncoder().encode('payload'),
  );
  expect(hex(digest)).toBe('2471cdc6dc3d7db4c6d02d3e841bcfb32ac6ebfd8bc08931aff5abfc2df1a9e5');
});

test('GET with empty body still hashes the empty body (Rust known vector)', async () => {
  for (const body of [undefined, null, '', new Uint8Array(0)]) {
    const digest = await computeRequestDigest(
      'GET', '/enroll/pending', '', '1700000000', PUBKEY, NONCE, body,
    );
    expect(hex(digest)).toBe('1a49315b0607ae9fcd2962085092aca95ee85d9b74fa6aa35fc20e3a48377ae3');
  }
});

test('string body is hashed as its UTF-8 bytes (POST {} vector)', async () => {
  const digest = await computeRequestDigest(
    'POST', '/auth/login', '', '1700000000', PUBKEY, NONCE, '{}',
  );
  expect(hex(digest)).toBe('e5b7d4b1a8ea57ec6072bc4674384cdea0bdf6faa9b7a972a1cf4ee7b87c9077');
});

test('absent nonce equals Rust compute_request_digest (no nonce bytes)', async () => {
  const digest = await computeRequestDigest(
    'GET', '/messages/recent', 'user=ab', '1700000000', PUBKEY, null,
    new TextEncoder().encode('payload'),
  );
  expect(hex(digest)).toBe('bd3b069281af465123b4b82dc1e5f240a2c9b840ba3606aecf125f0710d36259');
});

test('signRequest sends a fresh 16-byte X-Nonce and verifies against the body-bound digest', async () => {
  await sodium.ready;
  await keyStore.init();
  await keyStore.generateKeypair();
  const body = new TextEncoder().encode('payload');
  const a = await signRequest('POST', '/messages/submit', '', body);
  const b = await signRequest('POST', '/messages/submit', '', body);
  expect(a['X-Nonce']).toMatch(/^[0-9a-f]{32}$/);
  expect(b['X-Nonce']).toMatch(/^[0-9a-f]{32}$/);
  expect(a['X-Nonce']).not.toBe(b['X-Nonce']);
  const digest = await computeRequestDigest(
    'POST', '/messages/submit', '', a['X-Timestamp'], keyStore.getPublicKey(),
    sodium.from_hex(a['X-Nonce']), body,
  );
  expect(sodium.crypto_sign_verify_detached(
    sodium.from_hex(a['X-Signature']), digest, keyStore.getPublicKey(),
  )).toBe(true);
});

test('addAuthHeaders signs the exact fetch body and empty GET body', async () => {
  await sodium.ready;
  await keyStore.init();
  if (!keyStore.isKeypairLoaded()) await keyStore.generateKeypair();
  const body = new Uint8Array([1, 2, 3, 4]);
  const put = await addAuthHeaders('PUT', 'http://node/blobs/abc', {
    method: 'PUT', headers: {}, body,
  });
  expect(put.body).toBe(body);
  expect(put.headers['X-Nonce']).toMatch(/^[0-9a-f]{32}$/);
  const putDigest = await computeRequestDigest(
    'PUT', '/blobs/abc', '', put.headers['X-Timestamp'], keyStore.getPublicKey(),
    sodium.from_hex(put.headers['X-Nonce']), body,
  );
  expect(sodium.crypto_sign_verify_detached(
    sodium.from_hex(put.headers['X-Signature']), putDigest, keyStore.getPublicKey(),
  )).toBe(true);

  const get = await addAuthHeaders('GET', 'http://node/messages/conversation?user=ab&with=cd', {
    method: 'GET', headers: {},
  });
  const getDigest = await computeRequestDigest(
    'GET', '/messages/conversation', 'user=ab&with=cd', get.headers['X-Timestamp'],
    keyStore.getPublicKey(), sodium.from_hex(get.headers['X-Nonce']), new Uint8Array(0),
  );
  expect(sodium.crypto_sign_verify_detached(
    sodium.from_hex(get.headers['X-Signature']), getDigest, keyStore.getPublicKey(),
  )).toBe(true);
});
