import { TextEncoder, TextDecoder } from 'util';
import sodium from 'libsodium-wrappers';

global.TextEncoder = TextEncoder;
global.TextDecoder = TextDecoder;
import {
  validateChatMediaFile, assertCiphertextWithinCap, encryptBlob, decryptBlob,
  wrapBlobKey, unwrapBlobKey, buildBlobAnnouncementEnvelope,
  parseBlobAnnouncementEnvelope, blobDigest, encodeDirectMessagePayload,
  encodeDirectMessagePayloadMinimal, decodeChatPayload, resolveMediaState, sha256Bytes,
  MAX_CHAT_PHOTO_BYTES, MAX_CHAT_VIDEO_BYTES,
} from './chatMedia';

beforeAll(async () => { await sodium.ready; });

test('sha256 matches FIPS known-answer vectors', () => {
  const hex = (b) => Array.from(b).map(x => x.toString(16).padStart(2, '0')).join('');
  expect(hex(sha256Bytes(new Uint8Array(0)))).toBe('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
  expect(hex(sha256Bytes(new TextEncoder().encode('abc')))).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  expect(hex(sha256Bytes(new TextEncoder().encode('abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq')))).toBe('248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1');
});

test('file validation allows photo/video and refuses others visibly', () => {
  expect(validateChatMediaFile({ type: 'image/png', size: 10 })).toEqual({ kind: 'photo' });
  expect(validateChatMediaFile({ type: 'video/webm', size: 10 })).toEqual({ kind: 'video' });
  expect(() => validateChatMediaFile({ type: 'application/pdf', size: 10 })).toThrow(/Unsupported media type/);
  expect(() => validateChatMediaFile({ type: 'image/jpeg', size: MAX_CHAT_PHOTO_BYTES + 1 })).toThrow(/too large/);
  expect(() => validateChatMediaFile({ type: 'video/mp4', size: MAX_CHAT_VIDEO_BYTES + 1 })).toThrow(/too large/);
});

test('ciphertext cap check refuses oversize prepared media', () => {
  expect(() => assertCiphertextWithinCap('photo', MAX_CHAT_PHOTO_BYTES)).not.toThrow();
  expect(() => assertCiphertextWithinCap('photo', MAX_CHAT_PHOTO_BYTES + 1)).toThrow(/was not sent/);
  expect(() => assertCiphertextWithinCap('video', MAX_CHAT_VIDEO_BYTES + 1)).toThrow(/was not sent/);
});

test('blob encrypt/decrypt round-trips and id is the sha256', async () => {
  const plaintext = new TextEncoder().encode('fake jpeg bytes');
  const { blobBytes, blobId, blobKey } = await encryptBlob(plaintext);
  expect(blobId).toEqual(sha256Bytes(blobBytes));
  expect(Array.from(await decryptBlob(blobBytes, blobKey))).toEqual(Array.from(plaintext));
  const wrongKey = sodium.randombytes_buf(sodium.crypto_secretbox_KEYBYTES);
  await expect(decryptBlob(blobBytes, wrongKey)).rejects.toThrow(/could not be decrypted/);
});

test('blob key wraps open only for the named recipient', async () => {
  const alice = sodium.crypto_sign_keypair();
  const bob = sodium.crypto_sign_keypair();
  const eve = sodium.crypto_sign_keypair();
  const blobKey = sodium.randombytes_buf(sodium.crypto_secretbox_KEYBYTES);
  const wraps = await wrapBlobKey(blobKey, [alice.publicKey, bob.publicKey]);
  expect(await unwrapBlobKey(wraps, bob.publicKey, bob.privateKey)).toEqual(blobKey);
  await expect(unwrapBlobKey(wraps, eve.publicKey, eve.privateKey)).rejects.toThrow(/No blob key wrap/);
});

test('announcement envelope round-trips and digest is tamper-evident', async () => {
  const alice = sodium.crypto_sign_keypair();
  const blobId = sha256Bytes(new Uint8Array([1, 2, 3]));
  const record = {
    blob_id: blobId, size: 42, kind: 'photo', filename: 'cat.jpg',
    sender_member_pubkey: alice.publicKey, sender_device_pubkey: alice.publicKey,
    created_at: 1700000000, updated_at: 1700000000, deleted: false,
    group_id: new Uint8Array(0), session_id: new Uint8Array(0),
    key_wraps: await wrapBlobKey(sodium.randombytes_buf(32), [alice.publicKey]), library: false,
  };
  const envelopeBytes = await buildBlobAnnouncementEnvelope(record, alice.publicKey, alice.privateKey);
  const parsed = parseBlobAnnouncementEnvelope(envelopeBytes);
  expect(parsed.kind).toBe('photo');
  expect(parsed.size).toBe(42);
  expect(parsed.deleted).toBe(false);
  expect(parsed.blob_id).toEqual(blobId);
  expect(parsed.key_wraps).toHaveLength(1);
  const tampered = { ...record, size: 43, actor_member_pubkey: alice.publicKey, actor_device_pubkey: alice.publicKey };
  expect(blobDigest(tampered)).not.toEqual(blobDigest({ ...record, actor_member_pubkey: alice.publicKey, actor_device_pubkey: alice.publicKey }));
});

test('chat payload: media protobuf round-trips, legacy text stays text', () => {
  const blobId = sha256Bytes(new Uint8Array([9, 9, 9]));
  const payload = encodeDirectMessagePayload('a caption', blobId);
  const decoded = decodeChatPayload(payload);
  expect(decoded.isMedia).toBe(true);
  expect(decoded.text).toBe('a caption');
  expect(decoded.mediaRef).toEqual(blobId);
  const legacy = decodeChatPayload(new TextEncoder().encode('hello there'));
  expect(legacy.isMedia).toBe(false);
  expect(legacy.text).toBe('hello there');
  const emptyCaption = decodeChatPayload(encodeDirectMessagePayload('', blobId));
  expect(emptyCaption.isMedia).toBe(true);
  expect(emptyCaption.text).toBe('');
});

test('chat payload: Android-shaped minimal protobuf decodes as media', () => {
  const blobId = sha256Bytes(new Uint8Array([7, 7, 7]));
  const caption = 'crossproof bench photo caption';
  const androidPayload = encodeDirectMessagePayloadMinimal(caption, blobId);
  const benchPayload = encodeDirectMessagePayload(caption, blobId);
  expect(androidPayload.length).toBeLessThan(benchPayload.length);
  const fromAndroid = decodeChatPayload(androidPayload);
  expect(fromAndroid.isMedia).toBe(true);
  expect(fromAndroid.text).toBe(caption);
  expect(fromAndroid.mediaRef).toEqual(blobId);
  const fromBench = decodeChatPayload(benchPayload);
  expect(fromBench.isMedia).toBe(true);
  expect(fromBench.mediaRef).toEqual(blobId);
});

test('chat payload: non-protobuf bytes stay legacy text', () => {
  const garbage = new Uint8Array([0xff, 0xfe, 0xfd]);
  const decoded = decodeChatPayload(garbage);
  expect(decoded.isMedia).toBe(false);
  expect(decoded.mediaRef).toBe(null);
});

test('four media states resolve from facts', () => {
  expect(resolveMediaState({ announcement: { deleted: true }, fetchStatus: 200, decryptFailed: false })).toBe('removed');
  expect(resolveMediaState({ announcement: { deleted: false }, fetchStatus: 404, decryptFailed: false })).toBe('pending');
  expect(resolveMediaState({ announcement: { deleted: false }, fetchStatus: 200, decryptFailed: false })).toBe('ready');
  expect(resolveMediaState({ announcement: { deleted: false }, fetchStatus: 200, decryptFailed: true })).toBe('decrypt-failed');
  expect(resolveMediaState({ announcement: null, fetchStatus: 404, decryptFailed: false })).toBe('pending');
});
