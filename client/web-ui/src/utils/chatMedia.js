/**
 * Chat media (bench slice, design docs/chat-media-design.md):
 * prepare -> encrypt -> announce (165) -> PUT bytes -> message
 * with media_ref = blob_id. Mirrors rust/src/blobs.rs byte-for-byte
 * where the box checks us (TWBLOB digest, TWENVELOPE digest,
 * crypto_box blob-key wraps). Blob bytes are nonce(24) || secretbox
 * ciphertext under a fresh per-blob key; blob_id = SHA256(bytes).
 */
import protobuf from 'protobufjs';
import sodium from 'libsodium-wrappers';

export const CONTENT_BLOB_ANNOUNCEMENT = 165;
export const MAX_CHAT_PHOTO_BYTES = 10 * 1024 * 1024;
export const MAX_CHAT_VIDEO_BYTES = 50 * 1024 * 1024;
export const MAX_PHOTO_LONG_EDGE = 2048;
export const MAX_VIDEO_SECONDS = 60;
export const PHOTO_MIME_TYPES = ['image/jpeg', 'image/png', 'image/webp'];
export const VIDEO_MIME_TYPES = ['video/mp4', 'video/webm'];
const BLOB_NONCE_BYTES = 24;

async function ready() { await sodium.ready; }

// SHA-256 (FIPS 180-4) in plain JS: libsodium-wrappers does not
// export crypto_hash_sha256, and blob ids must match the box's
// SHA256 exactly. Known-answer tested in chatMedia.test.js.
const SHA256_K = [
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];
export function sha256Bytes(input) {
  const bytes = new Uint8Array(input);
  const bitLen = bytes.length * 8;
  const paddedLen = (((bytes.length + 8) >> 6) + 1) << 6;
  const msg = new Uint8Array(paddedLen);
  msg.set(bytes);
  msg[bytes.length] = 0x80;
  const view = new DataView(msg.buffer);
  view.setUint32(paddedLen - 4, bitLen >>> 0, false);
  view.setUint32(paddedLen - 8, Math.floor(bitLen / 4294967296), false);
  let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
  let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
  const w = new Uint32Array(64);
  const rotr = (x, n) => ((x >>> n) | (x << (32 - n))) >>> 0;
  for (let block = 0; block < paddedLen; block += 64) {
    for (let t = 0; t < 16; t++) w[t] = view.getUint32(block + t * 4, false);
    for (let t = 16; t < 64; t++) {
      const s0 = (rotr(w[t - 15], 7) ^ rotr(w[t - 15], 18) ^ (w[t - 15] >>> 3)) >>> 0;
      const s1 = (rotr(w[t - 2], 17) ^ rotr(w[t - 2], 19) ^ (w[t - 2] >>> 10)) >>> 0;
      w[t] = (w[t - 16] + s0 + w[t - 7] + s1) >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let t = 0; t < 64; t++) {
      const s1 = (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) >>> 0;
      const ch = ((e & f) ^ (~e & g)) >>> 0;
      const temp1 = (h + s1 + ch + SHA256_K[t] + w[t]) >>> 0;
      const s0 = (rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) >>> 0;
      const maj = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
      const temp2 = (s0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + temp1) >>> 0; d = c; c = b; b = a; a = (temp1 + temp2) >>> 0;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
  }
  const out = new Uint8Array(32);
  const ov = new DataView(out.buffer);
  [h0, h1, h2, h3, h4, h5, h6, h7].forEach((v, i) => ov.setUint32(i * 4, v, false));
  return out;
}
function sha256(bytes) { return sha256Bytes(bytes); }
function u32le(n) { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, n, true); return b; }
function u64le(n) { const b = new Uint8Array(8); const v = new DataView(b.buffer); v.setUint32(0, Number(BigInt(n) & 0xffffffffn), true); v.setUint32(4, Number(BigInt(n) >> 32n), true); return b; }
function concat(parts) { const out = new Uint8Array(parts.reduce((s, p) => s + p.length, 0)); let o = 0; for (const p of parts) { out.set(p, o); o += p.length; } return out; }
function lenPrefixed(bytes) { return concat([u32le(bytes.length), bytes]); }

export function chatMediaCap(kind) {
  if (kind === 'photo') return MAX_CHAT_PHOTO_BYTES;
  if (kind === 'video') return MAX_CHAT_VIDEO_BYTES;
  return null;
}

/** Classify + cap-check a picked file. Throws a visible reason. */
export function validateChatMediaFile(file) {
  const type = (file && file.type) || '';
  const size = (file && file.size) || 0;
  let kind = null;
  if (PHOTO_MIME_TYPES.includes(type)) kind = 'photo';
  else if (VIDEO_MIME_TYPES.includes(type)) kind = 'video';
  else throw new Error(`Unsupported media type "${type || 'unknown'}". Chat media allows JPEG/PNG/WebP photos and MP4/WebM videos.`);
  const cap = chatMediaCap(kind);
  if (size > cap) throw new Error(`This ${kind} is too large for chat (${size} bytes over the ${cap}-byte cap). Pick a smaller file.`);
  return { kind };
}

export function assertCiphertextWithinCap(kind, ciphertextBytes) {
  const cap = chatMediaCap(kind);
  if (cap !== null && ciphertextBytes > cap) {
    throw new Error(`Prepared ${kind} is ${ciphertextBytes} bytes, over the ${cap}-byte chat cap. It was not sent.`);
  }
}

/** Downscale a photo to the long-edge cap and re-encode as JPEG. */
export async function preparePhotoFile(file) {
  const url = URL.createObjectURL(file);
  try {
    const img = await new Promise((resolve, reject) => {
      const el = new Image();
      el.onload = () => resolve(el);
      el.onerror = () => reject(new Error('Could not decode that photo. It was not sent.'));
      el.src = url;
    });
    const scale = Math.min(1, MAX_PHOTO_LONG_EDGE / Math.max(img.naturalWidth, img.naturalHeight));
    const w = Math.max(1, Math.round(img.naturalWidth * scale));
    const h = Math.max(1, Math.round(img.naturalHeight * scale));
    const canvas = document.createElement('canvas');
    canvas.width = w; canvas.height = h;
    canvas.getContext('2d').drawImage(img, 0, 0, w, h);
    const blob = await new Promise((resolve) => canvas.toBlob(resolve, 'image/jpeg', 0.85));
    if (!blob) throw new Error('Could not re-encode that photo. It was not sent.');
    return new Uint8Array(await blob.arrayBuffer());
  } finally { URL.revokeObjectURL(url); }
}

/** Videos are not transcoded in the browser: check duration/size only. */
export async function prepareVideoFile(file) {
  const url = URL.createObjectURL(file);
  try {
    const duration = await new Promise((resolve) => {
      const el = document.createElement('video');
      el.preload = 'metadata';
      el.onloadedmetadata = () => resolve(el.duration);
      el.onerror = () => resolve(NaN);
      el.src = url;
    });
    if (Number.isFinite(duration) && duration > MAX_VIDEO_SECONDS) {
      throw new Error(`That video is ${Math.round(duration)}s, over the ${MAX_VIDEO_SECONDS}s chat limit. It was not sent.`);
    }
    return new Uint8Array(await file.arrayBuffer());
  } finally { URL.revokeObjectURL(url); }
}

export async function prepareChatMedia(file) {
  const { kind } = validateChatMediaFile(file);
  const bytes = kind === 'photo' ? await preparePhotoFile(file) : await prepareVideoFile(file);
  assertCiphertextWithinCap(kind, bytes.length + BLOB_NONCE_BYTES + 16);
  return { kind, bytes, filename: file.name || '' };
}

/** Encrypt prepared bytes under a fresh per-blob key. */
export async function encryptBlob(plaintext) {
  await ready();
  const plain = new Uint8Array(plaintext);
  const blobKey = sodium.randombytes_buf(sodium.crypto_secretbox_KEYBYTES);
  const nonce = sodium.randombytes_buf(sodium.crypto_secretbox_NONCEBYTES);
  const ciphertext = sodium.crypto_secretbox_easy(plain, nonce, blobKey);
  const blobBytes = concat([nonce, ciphertext]);
  return { blobBytes, blobId: sha256(blobBytes), blobKey };
}

export async function decryptBlob(blobBytes, blobKey) {
  await ready();
  const bytes = new Uint8Array(blobBytes || []);
  if (bytes.length <= BLOB_NONCE_BYTES) throw new Error('Media bytes are too short to decrypt.');
  const nonce = bytes.slice(0, BLOB_NONCE_BYTES);
  const ciphertext = bytes.slice(BLOB_NONCE_BYTES);
  try {
    return sodium.crypto_secretbox_open_easy(ciphertext, nonce, new Uint8Array(blobKey));
  } catch (e) {
    throw new Error('Media could not be decrypted with the available key.');
  }
}

/** One BlobKeyWrap per recipient (member key acts as device key on bench). */
export async function wrapBlobKey(blobKey, recipientPubkeys) {
  await ready();
  const wraps = [];
  for (const recipient of recipientPubkeys) {
    const ephemeral = sodium.crypto_box_keypair();
    const keyNonce = sodium.randombytes_buf(sodium.crypto_box_NONCEBYTES);
    const curvePub = sodium.crypto_sign_ed25519_pk_to_curve25519(recipient);
    const wrappedKey = sodium.crypto_box_easy(blobKey, keyNonce, curvePub, ephemeral.privateKey);
    wraps.push({
      recipient_member_pubkey: new Uint8Array(recipient),
      recipient_device_pubkey: new Uint8Array(recipient),
      ephemeral_pubkey: ephemeral.publicKey,
      key_nonce: keyNonce,
      wrapped_key: wrappedKey,
    });
    sodium.memzero(ephemeral.privateKey);
  }
  return wraps;
}

export async function unwrapBlobKey(wraps, ownPubkey, ownSecretKey) {
  await ready();
  const wrap = (wraps || []).find((w) => sodium.memcmp(new Uint8Array(w.recipient_device_pubkey), ownPubkey));
  if (!wrap) throw new Error('No blob key wrap names this device.');
  try {
    const key = sodium.crypto_box_open_easy(
      new Uint8Array(wrap.wrapped_key), new Uint8Array(wrap.key_nonce),
      new Uint8Array(wrap.ephemeral_pubkey),
      sodium.crypto_sign_ed25519_sk_to_curve25519(ownSecretKey)
    );
    if (key.length !== sodium.crypto_secretbox_KEYBYTES) throw new Error('Unwrapped blob key has the wrong size.');
    return key;
  } catch (e) {
    if (e && e.message && e.message.includes('wrong size')) throw e;
    throw new Error('Blob key wrap could not be opened.');
  }
}

let _types = null;
function mediaTypes() {
  if (_types) return _types;
  const root = protobuf.parse(`
    syntax = "proto3"; package tinyweb;
    message BlobKeyWrap { bytes recipient_member_pubkey = 1; bytes recipient_device_pubkey = 2; bytes ephemeral_pubkey = 3; bytes key_nonce = 4; bytes wrapped_key = 5; }
    message BlobAnnouncement { bytes blob_id = 1; uint64 size = 2; string kind = 3; string filename = 4; bytes sender_member_pubkey = 5; bytes sender_device_pubkey = 6; uint64 created_at = 7; uint64 updated_at = 8; bool deleted = 9; bytes group_id = 10; bytes session_id = 11; repeated BlobKeyWrap key_wraps = 12; bytes signature = 13; bytes actor_member_pubkey = 14; bytes actor_device_pubkey = 15; bool library = 16; }
    message EnvelopeHeader { uint32 version = 1; uint32 content_type = 2; uint32 schema_version = 3; uint64 timestamp = 4; bytes sender_pubkey = 5; repeated bytes recipients_pubkey = 6; bytes group_id = 7; }
    message RecipientKeyWrap { bytes recipient_pubkey = 1; bytes key_nonce = 2; bytes wrapped_key = 3; }
    message Envelope { EnvelopeHeader header = 1; bytes payload_nonce = 2; bytes ephemeral_pubkey = 3; bytes payload_ciphertext = 4; repeated RecipientKeyWrap keywraps = 5; bytes signature = 6; }
    message DirectMessage { string text = 1; bytes media_ref = 2; uint64 reply_to_timestamp = 3; }
  `, { keepCase: true }).root;
  _types = {
    BlobAnnouncement: root.lookupType('tinyweb.BlobAnnouncement'),
    Envelope: root.lookupType('tinyweb.Envelope'),
    DirectMessage: root.lookupType('tinyweb.DirectMessage'),
  };
  return _types;
}

/** TWBLOB record digest, byte-identical to rust/src/blobs.rs. */
export function blobDigest(record) {
  const enc = new TextEncoder();
  const parts = [enc.encode('TWBLOB\0'), new Uint8Array(record.blob_id), u64le(record.size)];
  parts.push(lenPrefixed(enc.encode(record.kind || '')));
  parts.push(lenPrefixed(enc.encode(record.filename || '')));
  parts.push(new Uint8Array(record.sender_member_pubkey), new Uint8Array(record.sender_device_pubkey));
  parts.push(u64le(record.created_at), u64le(record.updated_at), new Uint8Array([record.deleted ? 1 : 0]));
  parts.push(lenPrefixed(new Uint8Array(record.group_id || [])), lenPrefixed(new Uint8Array(record.session_id || [])));
  const wraps = record.key_wraps || [];
  parts.push(u32le(wraps.length));
  for (const w of wraps) {
    parts.push(new Uint8Array(w.recipient_member_pubkey), new Uint8Array(w.recipient_device_pubkey),
      new Uint8Array(w.ephemeral_pubkey), new Uint8Array(w.key_nonce), lenPrefixed(new Uint8Array(w.wrapped_key)));
  }
  parts.push(new Uint8Array(record.actor_member_pubkey), new Uint8Array(record.actor_device_pubkey));
  parts.push(new Uint8Array([record.library ? 1 : 0]));
  return sha256(concat(parts));
}

/** TWENVELOPE signing digest, byte-identical to rust/src/validation.rs. */
export function envelopeDigest(header, payloadCiphertext) {
  const parts = [new TextEncoder().encode('TWENVELOPE\0'), u32le(header.version), u32le(header.content_type),
    u32le(header.schema_version), u64le(header.timestamp), new Uint8Array(header.sender_pubkey)];
  const recipients = header.recipients_pubkey || [];
  parts.push(u32le(recipients.length));
  for (const r of recipients) parts.push(new Uint8Array(r));
  parts.push(lenPrefixed(new Uint8Array(header.group_id || [])));
  parts.push(sha256(new Uint8Array(payloadCiphertext)));
  return sha256(concat(parts));
}

/**
 * Build a signed BlobAnnouncement envelope (type 165).
 * The bench keypair acts as both member and device key.
 */
export async function buildBlobAnnouncementEnvelope(record, signerPubkey, signerSecretKey) {
  await ready();
  const { BlobAnnouncement, Envelope } = mediaTypes();
  const full = {
    ...record,
    actor_member_pubkey: new Uint8Array(signerPubkey),
    actor_device_pubkey: new Uint8Array(signerPubkey),
    signature: new Uint8Array(0),
  };
  full.signature = sodium.crypto_sign_detached(blobDigest(full), signerSecretKey);
  const payload = BlobAnnouncement.encode(BlobAnnouncement.create(full)).finish();
  const header = {
    version: 1, content_type: CONTENT_BLOB_ANNOUNCEMENT, schema_version: 1,
    timestamp: record.updated_at, sender_pubkey: new Uint8Array(signerPubkey),
    recipients_pubkey: [], group_id: new Uint8Array(record.group_id || []),
  };
  const envelope = {
    header, payload_nonce: new Uint8Array(24), ephemeral_pubkey: new Uint8Array(signerPubkey),
    payload_ciphertext: payload, keywraps: [], signature: new Uint8Array(0),
  };
  envelope.signature = sodium.crypto_sign_detached(envelopeDigest(header, payload), signerSecretKey);
  return Envelope.encode(Envelope.create(envelope)).finish();
}

export function parseBlobAnnouncementEnvelope(envelopeBytes) {
  const { Envelope, BlobAnnouncement } = mediaTypes();
  const env = Envelope.decode(new Uint8Array(envelopeBytes));
  if (!env.header || Number(env.header.content_type) !== CONTENT_BLOB_ANNOUNCEMENT) return null;
  const record = BlobAnnouncement.decode(new Uint8Array(env.payload_ciphertext));
  return {
    blob_id: new Uint8Array(record.blob_id), size: Number(record.size), kind: record.kind,
    filename: record.filename || '', deleted: !!record.deleted,
    group_id: new Uint8Array(record.group_id || []),
    key_wraps: (record.key_wraps || []).map((w) => ({
      recipient_member_pubkey: new Uint8Array(w.recipient_member_pubkey),
      recipient_device_pubkey: new Uint8Array(w.recipient_device_pubkey),
      ephemeral_pubkey: new Uint8Array(w.ephemeral_pubkey),
      key_nonce: new Uint8Array(w.key_nonce), wrapped_key: new Uint8Array(w.wrapped_key),
    })),
  };
}

export function encodeDirectMessagePayload(text, mediaRef) {
  const { DirectMessage } = mediaTypes();
  const msg = DirectMessage.create({ text: text || '', media_ref: mediaRef ? new Uint8Array(mediaRef) : new Uint8Array(0), reply_to_timestamp: 0 });
  return DirectMessage.encode(msg).finish();
}

/** Proto3 minimal wire (omits zero defaults), matching Android/iPhone ProtoWriter. */
export function encodeDirectMessagePayloadMinimal(text, mediaRef) {
  const { DirectMessage } = mediaTypes();
  const obj = { text: text || '' };
  if (mediaRef && mediaRef.length) obj.media_ref = new Uint8Array(mediaRef);
  return DirectMessage.encode(DirectMessage.create(obj)).finish();
}

function normalizedDirectMessage(decoded) {
  const mediaRef = decoded.media_ref && decoded.media_ref.length > 0
    ? new Uint8Array(decoded.media_ref) : null;
  const replyToTimestamp = decoded.reply_to_timestamp ? Number(decoded.reply_to_timestamp) : 0;
  return { text: decoded.text || '', mediaRef, replyToTimestamp };
}

function directMessageWireForms(norm) {
  const { DirectMessage } = mediaTypes();
  const minimalObj = { text: norm.text };
  if (norm.mediaRef) minimalObj.media_ref = norm.mediaRef;
  if (norm.replyToTimestamp) minimalObj.reply_to_timestamp = norm.replyToTimestamp;
  const minimal = DirectMessage.encode(DirectMessage.create(minimalObj)).finish();
  const explicitDefaults = DirectMessage.encode(DirectMessage.create({
    text: norm.text,
    media_ref: norm.mediaRef || new Uint8Array(0),
    reply_to_timestamp: norm.replyToTimestamp,
  })).finish();
  return [minimal, explicitDefaults];
}

function bytesEqual(a, b) {
  return a.length === b.length && a.every((byte, i) => byte === b[i]);
}

/**
 * Decode a decrypted chat payload. Media payloads are DirectMessage
 * protobuf; legacy bench payloads are raw UTF-8 text. A protobuf
 * reading is accepted when wire bytes match either proto3-minimal
 * encoding (zero defaults omitted) or explicit-default encoding
 * (protobufjs bench send path), so cross-client payloads stay valid.
 */
export function decodeChatPayload(plaintext) {
  const bytes = new Uint8Array(plaintext);
  try {
    const { DirectMessage } = mediaTypes();
    const decoded = DirectMessage.decode(bytes);
    const norm = normalizedDirectMessage(decoded);
    if (directMessageWireForms(norm).some((wire) => bytesEqual(wire, bytes))) {
      return { text: norm.text, mediaRef: norm.mediaRef, isMedia: !!norm.mediaRef };
    }
  } catch (e) { /* fall through to raw text */ }
  return { text: new TextDecoder().decode(bytes), mediaRef: null, isMedia: false };
}

/** The design's four render states, from observable facts only. */
export function resolveMediaState({ announcement, fetchStatus, decryptFailed }) {
  if (announcement && announcement.deleted) return 'removed';
  if (decryptFailed) return 'decrypt-failed';
  if (fetchStatus === 404) return 'pending';
  if (fetchStatus === 200) return 'ready';
  return 'pending';
}

export const MEDIA_STATE_LABEL = {
  ready: '',
  pending: 'Media not yet available on this box — tap Retry.',
  removed: 'Media removed',
  'decrypt-failed': 'Media could not be decrypted.',
};
