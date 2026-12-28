//! Blob announcements and blob byte storage (Phase D1).
//!
//! A blob is family file ciphertext identified by its
//! SHA-256 (`blob id = SHA256(ciphertext)`). The bytes move
//! out of band over HTTP (`PUT/GET /blobs/:id` in the API
//! module) — never through gossip. This module owns the
//! signed announcement record that makes a blob findable,
//! the rebuildable index projection lives in the store
//! module, and the byte files live under the node data dir
//! named by blob id (hex).
//!
//! The node stores ciphertext only: it holds no blob key and
//! no blob plaintext, so it can never read family files.
//!
//! Payload protection choice (the message precedent, split
//! by context): chat *message* payloads are encrypted because
//! their content is private message text, and the node never
//! needs to read them. A blob announcement is in the
//! identity/control class with calendar events, reactions
//! and locations instead: its key wraps are themselves
//! sealed to recipient devices, its optional session
//! reference names no key material, and the node must read
//! the clear fields (blob id, size, sender, tombstone state)
//! to build its rebuildable index and to check uploads
//! against the announced size. So the record rides in the
//! clear, signed by the sender's device key — exactly the
//! events/reactions/locations envelope style. The blob bytes
//! of a file sent into a chat stay encrypted on the sending device
//! under a fresh key; only wraps of that key travel, here.
//! This is reversible: wrapping announcement payloads under
//! group sessions later changes the transport, not the
//! record (the index would then be built by recipients, not
//! the node — a trade this phase does not make).
//!
//! Key distribution reuses the Phase B4 session machinery:
//! a blob posted into a group is encrypted under a fresh key
//! wrapped for the same device set a session share would
//! reach (`sessions::compute_distribution`: trusted devices
//! of the conversation members, plus non-member parents at
//! `full` visibility — the parental visibility rule), one
//! [`BlobKeyWrap`] per device, produced with
//! `encryption::wrap_key_for_recipient`. Alternatively the
//! record references a sender session (`group_id` +
//! `session_id`) whose B4 distribution already delivered
//! the key material the clients bind the blob key to.
//!
//! Authorization: the actor issuing a version must sign with
//! an enrolled, currently trusted device. A first version
//! must be issued by the sender themselves; a tombstone may
//! also be issued by a recorded parent of the sender (the
//! same `parent_links` relation events use). Every
//! rejection is logged with its reason — nothing fails
//! silently.
//!
//! The blob layer is format-agnostic: `kind` is only the
//! coarse class (`photo`/`video`/`file`) the sender claims,
//! and no filename extension or media format is ever
//! inspected here. (Any format allowlist belongs to a Watch
//! feature at add time, not to this layer.)

pub(crate) mod routes;
pub(crate) mod tables;

use std::fmt;
use std::path::{Path, PathBuf};

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
#[cfg(test)]
use ed25519_dalek::{Signer, SigningKey};
use prost::Message as _;
use sha2::{Digest, Sha256};

use crate::content::{ContentKind, ReadTable, Rejection, Rules, Sound, Then};
use crate::keystore;
#[cfg(test)]
use crate::keystore::MemberKeystore;
use crate::proto::{BlobAnnouncement, Envelope};
#[cfg(test)]
use crate::proto::EnvelopeHeader;
use crate::sessions::{GROUP_ID_SIZE, SESSION_ID_SIZE};
use crate::store::{Store, PUBKEY_SIZE};
use crate::validation;

/// `CONTENT_BLOB_ANNOUNCEMENT` (`envelope.proto`). The next
/// free content type after `CONTENT_MEMBER_LOCATION` (164);
/// pinned by `content_type_is_165` below because the phone
/// apps depend on this exact number.
pub const CONTENT_BLOB_ANNOUNCEMENT: u32 = 165;

/// Domain separator for the blob signing digest.
pub const BLOB_DOMAIN: &[u8] = b"TWBLOB\0";

/// Blob id size in bytes (a SHA-256 digest).
pub const BLOB_ID_SIZE: usize = 32;

/// Hard cap on one blob's ciphertext size (10 GiB): a whole movie.
pub const MAX_BLOB_BYTES: u64 = 10 * 1024 * 1024 * 1024;

/// The most one upload request may carry. What one request carries is held
/// in memory while it is checked, so a bigger file goes up in pieces
/// (`PUT /blobs/:id?offset=N`), each written to disk before the next. No
/// app sends more at once: a request through Cloudflare carries 100 MB.
pub const MAX_ONE_REQUEST_BLOB_BYTES: u64 = 256 * 1024 * 1024;

/// Chat-media ciphertext cap for `photo` announcements that name
/// a conversation (`docs/chat-media-design.md` §5): 10 MiB.
/// `MAX_BLOB_BYTES` (10 GiB) is for library/file blobs.
pub const MAX_CHAT_PHOTO_BYTES: u64 = 10 * 1024 * 1024;

/// Chat-media ciphertext cap for `video` announcements that name
/// a conversation (`docs/chat-media-design.md` §5): 50 MiB.
pub const MAX_CHAT_VIDEO_BYTES: u64 = 50 * 1024 * 1024;

/// The chat-media announce cap for `kind`, or `None` when the
/// kind carries no chat cap (the 10 GiB layer cap still applies).
/// Only announcements whose `group_id` names a conversation are
/// chat-referenced; the photo wall and direct sends with an empty
/// `group_id` keep the layer cap (design §5).
pub fn chat_media_cap(kind: &str) -> Option<u64> {
    match kind {
        "photo" => Some(MAX_CHAT_PHOTO_BYTES),
        "video" => Some(MAX_CHAT_VIDEO_BYTES),
        _ => None,
    }
}

/// Error type for blob operations.
#[derive(Debug)]
pub enum Error {
    /// Keystore failure (not loaded, I/O, crypto).
    Keystore(keystore::Error),
    /// Store failure.
    Store(crate::store::Error),
    /// Encryption failure (wrapping a blob key).
    Encryption(crate::encryption::Error),
    /// Structurally invalid input.
    Malformed(String),
    /// A signature (record or envelope) does not verify.
    BadSignature,
    /// The acting device is not an enrolled, currently
    /// trusted device of the acting member.
    ActorNotEnrolled(String),
    /// The acting member may not issue this version.
    NotAuthorized(String),
    /// A newer (or conflicting same-clock) version is already
    /// held; this one changes nothing.
    StaleVersion(String),
    /// Blob byte storage (filesystem) failure.
    Io(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Keystore(e) => write!(f, "keystore error: {e}"),
            Error::Store(e) => write!(f, "store error: {e}"),
            Error::Encryption(e) => write!(f, "encryption error: {e}"),
            Error::Malformed(m) => write!(f, "malformed: {m}"),
            Error::BadSignature => write!(f, "signature does not verify"),
            Error::ActorNotEnrolled(m) => {
                write!(f, "acting device not enrolled/trusted: {m}")
            }
            Error::NotAuthorized(m) => write!(f, "actor not authorized: {m}"),
            Error::StaleVersion(m) => write!(f, "stale blob version: {m}"),
            Error::Io(m) => write!(f, "blob storage error: {m}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Keystore(e) => Some(e),
            Error::Store(e) => Some(e),
            Error::Encryption(e) => Some(e),
            _ => None,
        }
    }
}

impl From<keystore::Error> for Error {
    fn from(e: keystore::Error) -> Self {
        Error::Keystore(e)
    }
}

impl From<crate::store::Error> for Error {
    fn from(e: crate::store::Error) -> Self {
        Error::Store(e)
    }
}

impl From<crate::encryption::Error> for Error {
    fn from(e: crate::encryption::Error) -> Self {
        Error::Encryption(e)
    }
}

/// Blob result alias.
pub type Result<T> = std::result::Result<T, Error>;

fn malformed(msg: &str) -> Error {
    Error::Malformed(msg.to_string())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn key_arg<'a>(field: &'a [u8], name: &str) -> Result<&'a [u8; PUBKEY_SIZE]> {
    <&[u8; PUBKEY_SIZE]>::try_from(field)
        .map_err(|_| malformed(&format!("{name} is not {PUBKEY_SIZE} bytes")))
}

#[cfg(test)]
fn sign_digest_with(signing: &SigningKey, digest: &[u8; 32]) -> Vec<u8> {
    signing.sign(digest).to_bytes().to_vec()
}

fn verify_digest_signature(
    pubkey: &[u8; PUBKEY_SIZE],
    digest: &[u8; 32],
    signature: &[u8],
) -> Result<()> {
    let signature = <&[u8; 64]>::try_from(signature)
        .map_err(|_| malformed("signature is not 64 bytes"))?;
    let verifying_key = VerifyingKey::from_bytes(pubkey)
        .map_err(|e| malformed(&format!("signer public key is invalid: {e}")))?;
    verifying_key
        .verify(digest, &Signature::from_bytes(signature))
        .map_err(|_| Error::BadSignature)
}

/// The signing digest of a [`BlobAnnouncement`] record:
/// `SHA256("TWBLOB\0" || fields 1-12, 14, 15 in order)`.
/// The signature field (13) itself is excluded. Another
/// client must reproduce this byte for byte:
///
/// 1. `blob_id` — raw 32 bytes
/// 2. `size` — u64 little-endian (8 bytes)
/// 3. `kind` — u32 LE length prefix, then UTF-8 bytes
/// 4. `filename` — u32 LE length prefix, then UTF-8 bytes
/// 5. `sender_member_pubkey` — raw 32 bytes
/// 6. `sender_device_pubkey` — raw 32 bytes
/// 7. `created_at` — u64 little-endian (8 bytes)
/// 8. `updated_at` — u64 little-endian (8 bytes)
/// 9. `deleted` — one byte, 0 or 1
/// 10. `group_id` — u32 LE length prefix, then raw bytes
/// 11. `session_id` — u32 LE length prefix, then raw bytes
/// 12. `key_wraps` — u32 LE count, then per wrap, in order:
///     recipient_member_pubkey raw 32, recipient_device
///     raw 32, ephemeral_pubkey raw 32, key_nonce raw 24,
///     wrapped_key u32 LE length prefix + bytes
/// 14. `actor_member_pubkey` — raw 32 bytes
/// 15. `actor_device_pubkey` — raw 32 bytes
/// 16. `library` — one byte, 0 or 1 (Watch library mode)
///
/// Variable-length fields are length-prefixed so field
/// boundaries can never blur (the `reaction_digest` rule).
pub fn blob_digest(announcement: &BlobAnnouncement) -> [u8; 32] {
    fn put_len_prefixed(hasher: &mut Sha256, bytes: &[u8]) {
        hasher.update((bytes.len() as u32).to_le_bytes());
        hasher.update(bytes);
    }
    let mut hasher = Sha256::new();
    hasher.update(BLOB_DOMAIN);
    hasher.update(&announcement.blob_id);
    hasher.update(announcement.size.to_le_bytes());
    put_len_prefixed(&mut hasher, announcement.kind.as_bytes());
    put_len_prefixed(&mut hasher, announcement.filename.as_bytes());
    hasher.update(&announcement.sender_member_pubkey);
    hasher.update(&announcement.sender_device_pubkey);
    hasher.update(announcement.created_at.to_le_bytes());
    hasher.update(announcement.updated_at.to_le_bytes());
    hasher.update([announcement.deleted as u8]);
    put_len_prefixed(&mut hasher, &announcement.group_id);
    put_len_prefixed(&mut hasher, &announcement.session_id);
    hasher.update((announcement.key_wraps.len() as u32).to_le_bytes());
    for wrap in &announcement.key_wraps {
        hasher.update(&wrap.recipient_member_pubkey);
        hasher.update(&wrap.recipient_device_pubkey);
        hasher.update(&wrap.ephemeral_pubkey);
        hasher.update(&wrap.key_nonce);
        put_len_prefixed(&mut hasher, &wrap.wrapped_key);
    }
    hasher.update(&announcement.actor_member_pubkey);
    hasher.update(&announcement.actor_device_pubkey);
    hasher.update([announcement.library as u8]);
    hasher.finalize().into()
}

#[cfg(test)]
/// Build one signed blob envelope issuing `announcement` as
/// a new version, signed by the device key `device_label` of
/// member `actor`. The record's actor fields are filled in
/// from the keystore (any values the caller put there are
/// replaced); on a first version the caller sets the sender
/// fields to their own keys (the builder leaves them as the
/// caller set them, so a parent-issued tombstone keeps the
/// original sender). The record signature is computed here.
/// The record rides in the clear as the envelope payload —
/// no envelope key wraps, a zero-filled payload nonce, and
/// the actor device key as the ephemeral key, exactly like
/// an event/reaction/location envelope. The envelope's
/// header timestamp is the record's `updated_at` (its
/// version clock) and its header group is the record's
/// group.
pub fn build_blob_envelope(
    actor: &MemberKeystore,
    device_label: &str,
    announcement: &BlobAnnouncement,
) -> Result<Envelope> {
    let actor_member_pubkey = actor.member_public_key()?;
    let device_keystore = actor
        .device_keystore(device_label)
        .ok_or_else(|| malformed(&format!("no device key labelled {device_label:?}")))?;
    let secret = device_keystore.get_private_key()?;
    let device_signing = SigningKey::from_keypair_bytes(&secret)
        .map_err(|e| malformed(&format!("device secret is not a valid keypair: {e}")))?;
    build_blob_envelope_with_keys(&actor_member_pubkey, &device_signing, announcement)
}

#[cfg(test)]
/// [`build_blob_envelope`] with the acting member's pubkey
/// and device signing key given directly.
pub fn build_blob_envelope_with_keys(
    actor_member_pubkey: &[u8; PUBKEY_SIZE],
    device_signing: &SigningKey,
    announcement: &BlobAnnouncement,
) -> Result<Envelope> {
    let actor_device_pubkey = device_signing.verifying_key().to_bytes();

    let mut record = announcement.clone();
    record.actor_member_pubkey = actor_member_pubkey.to_vec();
    record.actor_device_pubkey = actor_device_pubkey.to_vec();
    let digest = blob_digest(&record);
    record.signature = sign_digest_with(device_signing, &digest);

    let mut envelope = Envelope {
        header: Some(EnvelopeHeader {
            version: 1,
            content_type: CONTENT_BLOB_ANNOUNCEMENT,
            schema_version: 1,
            timestamp: record.updated_at,
            sender_pubkey: actor_device_pubkey.to_vec(),
            recipients_pubkey: Vec::new(),
            group_id: record.group_id.clone(),
        }),
        payload_nonce: vec![0u8; 24],
        ephemeral_pubkey: actor_device_pubkey.to_vec(),
        payload_ciphertext: record.encode_to_vec(),
        keywraps: Vec::new(),
        signature: Vec::new(),
    };
    let envelope_digest = validation::compute_envelope_signing_digest(&envelope)
        .ok_or_else(|| malformed("blob envelope signing digest cannot be computed"))?;
    envelope.signature = sign_digest_with(device_signing, &envelope_digest);
    Ok(envelope)
}

/// Verify a blob envelope for ingest (gossip) or submission
/// (API): structure, header/payload agreement, the envelope
/// signature, the record signature, the acting device's
/// enrollment, the actor authorization rule, and the
/// version rule against what the store already holds. Every
/// rejection is logged with its reason before the error is
/// returned. Returns the parsed record on success.
pub fn verify_blob_envelope(
    store: &Store,
    envelope: &Envelope,
    now: u64,
) -> Result<BlobAnnouncement> {
    match verify_blob_envelope_inner(store, envelope, now) {
        Ok(record) => Ok(record),
        Err(e) => {
            let sender = envelope
                .header
                .as_ref()
                .map(|h| hex(&h.sender_pubkey))
                .unwrap_or_else(|| "none".to_string());
            eprintln!("blobs: rejected blob announcement sender={sender}: {e}");
            Err(e)
        }
    }
}

fn verify_blob_envelope_inner(
    store: &Store,
    envelope: &Envelope,
    now: u64,
) -> Result<BlobAnnouncement> {
    let header = envelope
        .header
        .as_ref()
        .ok_or_else(|| malformed("blob envelope has no header"))?;
    if header.content_type != CONTENT_BLOB_ANNOUNCEMENT {
        return Err(malformed(&format!(
            "content type {} is not a blob announcement",
            header.content_type
        )));
    }
    let record = BlobAnnouncement::decode(envelope.payload_ciphertext.as_slice())
        .map_err(|e| malformed(&format!("blob payload does not decode: {e}")))?;
    if record.blob_id.len() != BLOB_ID_SIZE {
        return Err(malformed("blob_id is not 32 bytes"));
    }
    if record.size > MAX_BLOB_BYTES {
        return Err(malformed("announced size exceeds the 10 GiB blob cap"));
    }
    // Chat-media cap (design §5): a live, non-library photo/video
    // announcement naming a conversation is chat-referenced and
    // gets the tighter cap. Tombstones keep the original size, so
    // they are exempt — refusing one would break deletion.
    if !record.deleted && !record.library && !record.group_id.is_empty() {
        if let Some(cap) = chat_media_cap(&record.kind) {
            if record.size > cap {
                return Err(malformed(&format!(
                    "announced chat {} size {} exceeds the {cap}-byte chat media cap",
                    record.kind, record.size
                )));
            }
        }
    }
    if record.kind.is_empty() {
        return Err(malformed("blob kind is empty"));
    }
    if !record.group_id.is_empty() && record.group_id.len() != GROUP_ID_SIZE {
        return Err(malformed("group_id is neither empty nor 16 bytes"));
    }
    if !record.session_id.is_empty() && record.session_id.len() != SESSION_ID_SIZE {
        return Err(malformed("session_id is neither empty nor 16 bytes"));
    }
    if record.library {
        // Watch library mode: the blob content IS the raw
        // file bytes, readable on the family's own box. No
        // key wraps and no session reference are carried (or
        // allowed); this relaxes nothing for encrypted blobs,
        // whose live announcements still require wraps or a
        // session below.
        if !record.key_wraps.is_empty() {
            return Err(malformed("library blob announcement must not carry key wraps"));
        }
        if !record.group_id.is_empty() || !record.session_id.is_empty() {
            return Err(malformed("library blob announcement must not name a group/session"));
        }
    } else if !record.deleted {
        // Key distribution: per-recipient wraps, or a
        // group-session reference. A live announcement with
        // neither gives recipients no way to get the key.
        let has_session = !record.session_id.is_empty();
        if record.key_wraps.is_empty() && !has_session {
            return Err(malformed(
                "blob announcement carries no key wraps and no session reference",
            ));
        }
        if has_session && record.group_id.is_empty() {
            return Err(malformed("session reference without a group_id"));
        }
    }
    for wrap in &record.key_wraps {
        key_arg(&wrap.recipient_member_pubkey, "wrap recipient_member_pubkey")?;
        key_arg(&wrap.recipient_device_pubkey, "wrap recipient_device_pubkey")?;
        key_arg(&wrap.ephemeral_pubkey, "wrap ephemeral_pubkey")?;
        if wrap.key_nonce.len() != 24 {
            return Err(malformed("wrap key_nonce is not 24 bytes"));
        }
        if wrap.wrapped_key.is_empty() {
            return Err(malformed("wrap wrapped_key is empty"));
        }
    }
    let sender_member = key_arg(&record.sender_member_pubkey, "sender_member_pubkey")?;
    let _sender_device = key_arg(&record.sender_device_pubkey, "sender_device_pubkey")?;
    let actor_member = key_arg(&record.actor_member_pubkey, "actor_member_pubkey")?;
    let actor_device = key_arg(&record.actor_device_pubkey, "actor_device_pubkey")?;
    if record.signature.len() != 64 {
        return Err(malformed("blob signature is not 64 bytes"));
    }
    if record.updated_at < record.created_at {
        return Err(malformed("blob updated_at is before its created_at"));
    }

    // Header and payload must agree about who issued this
    // version; the wraps ride inside the record, so the
    // envelope itself carries none.
    if header.sender_pubkey != record.actor_device_pubkey {
        return Err(malformed("header sender is not the blob's actor device"));
    }
    if !header.recipients_pubkey.is_empty() {
        return Err(malformed("blob envelope must not name recipients"));
    }
    if header.group_id != record.group_id {
        return Err(malformed("header group_id is not the blob's group_id"));
    }
    if !envelope.keywraps.is_empty() {
        return Err(malformed("blob envelope must not carry key wraps"));
    }
    if header.timestamp != record.updated_at {
        return Err(malformed(
            "header timestamp is not the blob's updated_at (its version clock)",
        ));
    }

    // Both signatures must verify: the envelope signature and
    // the record signature, both by the actor device.
    if !validation::verify_envelope_signature(envelope) {
        return Err(Error::BadSignature);
    }
    let digest = blob_digest(&record);
    verify_digest_signature(actor_device, &digest, &record.signature)?;

    // The sender must be registered and the acting device
    // must be an enrolled, currently trusted device of the
    // acting member.
    store
        .check_actor_member(sender_member)
        .map_err(|e| Error::ActorNotEnrolled(crate::store::actor_gate_message(e)))?;
    // A browser the member let in from their phone may announce library
    // files (Living Room uploads) and, let in for the whole house, a photo
    // for the wall (its bytes are plain, as the phones send them). Anything
    // for a chat, a group or a session needs one of the member's devices.
    let actor = store
        .check_actor_for(actor_member, actor_device, CONTENT_BLOB_ANNOUNCEMENT, crate::webpass::signed_at(envelope), now)
        .map_err(|e| Error::ActorNotEnrolled(crate::store::actor_gate_message(e)))?;
    let wall_photo = record.kind == "photo"
        && record.group_id.is_empty()
        && record.session_id.is_empty();
    let browser_may = match actor {
        crate::webpass::tables::Actor::Device => true,
        crate::webpass::tables::Actor::WebPass(crate::webpass::Scope::Household) => record.library || wall_photo,
        // Uploads only: Living Room files, never a photo (the wall lists
        // photo blobs even with no post).
        crate::webpass::tables::Actor::WebPass(_) => record.library && record.kind != "photo",
    };
    if !browser_may {
        return Err(Error::NotAuthorized(
            "a browser signed in from a phone may only add Living Room files and wall photos".into(),
        ));
    }

    // Authorization + version rule, against the projection.
    store.blobs_project_pending()?;
    let existing = store.blob_get(&record.blob_id)?;
    match &existing {
        None => {
            if actor_member != sender_member {
                return Err(Error::NotAuthorized(format!(
                    "first version of blob {} issued by member={} but sender is member={}",
                    hex(&record.blob_id),
                    hex(actor_member),
                    hex(sender_member)
                )));
            }
        }
        Some(current) => {
            if current.sender_member_pubkey != *sender_member {
                return Err(Error::NotAuthorized(format!(
                    "version of blob {} names sender member={} but the blob's sender is member={}",
                    hex(&record.blob_id),
                    hex(sender_member),
                    hex(&current.sender_member_pubkey)
                )));
            }
            // Only a tombstone may come from anyone but the
            // sender: a recorded parent of the sender.
            if actor_member != sender_member {
                if !record.deleted {
                    return Err(Error::NotAuthorized(format!(
                        "member={} may not re-issue blob {} of sender member={} (only its tombstone, as a parent)",
                        hex(actor_member),
                        hex(&record.blob_id),
                        hex(sender_member)
                    )));
                }
                let parents = store.parents_of(sender_member)?;
                if !parents.contains(actor_member) {
                    return Err(Error::NotAuthorized(format!(
                        "member={} is neither the sender of blob {} nor a recorded parent of member={}",
                        hex(actor_member),
                        hex(&record.blob_id),
                        hex(sender_member)
                    )));
                }
            }
            if record.updated_at < current.updated_at {
                return Err(Error::StaleVersion(format!(
                    "blob {} version at {} is older than the held version at {}",
                    hex(&record.blob_id),
                    record.updated_at,
                    current.updated_at
                )));
            }
            if record.updated_at == current.updated_at
                && record.encode_to_vec() != current.payload
            {
                return Err(Error::StaleVersion(format!(
                    "blob {} already has a different version at {}",
                    hex(&record.blob_id),
                    record.updated_at
                )));
            }
        }
    }
    Ok(record)
}

// ---------------------------------------------------------------------------
// Blob byte storage (files named by id under the data dir)
// ---------------------------------------------------------------------------

/// The on-disk path of one blob's ciphertext file.
pub fn blob_path(dir: &Path, blob_id: &[u8]) -> PathBuf {
    dir.join(hex(blob_id))
}

/// Check a received body length against the blob cap.
/// Split out so the oversize rule is testable without
/// allocating a body that big.
pub fn check_blob_len(len: u64, cap: u64) -> Result<()> {
    if len > cap {
        return Err(Error::Malformed(format!(
            "blob body of {len} bytes exceeds the {cap}-byte cap"
        )));
    }
    Ok(())
}

/// Store ciphertext bytes for `blob_id` (already verified:
/// SHA-256 of `bytes` equals `blob_id`, length equals the
/// announced size). Idempotent for identical bytes; a
/// colliding file with different bytes is refused. Writes
/// via a temporary file + rename so a partial upload never
/// masquerades as a complete blob.
pub fn blob_store_bytes(dir: &Path, blob_id: &[u8; BLOB_ID_SIZE], bytes: &[u8]) -> Result<()> {
    std::fs::create_dir_all(dir)
        .map_err(|e| Error::Io(format!("cannot create blob dir {}: {e}", dir.display())))?;
    let path = blob_path(dir, blob_id);
    if path.exists() {
        // Compare by length and hash, read in pieces: the held file may be
        // a movie far bigger than anything worth loading to compare.
        let held_len = std::fs::metadata(&path)
            .map_err(|e| Error::Io(format!("cannot read existing blob {}: {e}", hex(blob_id))))?
            .len();
        let same = held_len == bytes.len() as u64
            && hash_file(&path)? == <[u8; BLOB_ID_SIZE]>::from(Sha256::digest(bytes));
        if same {
            return Ok(());
        }
        return Err(Error::Malformed(format!(
            "blob id {} collides with different existing bytes ({} stored, {} received)",
            hex(blob_id),
            held_len,
            bytes.len()
        )));
    }
    let tmp = dir.join(format!(".{}.tmp-{}", hex(blob_id), std::process::id()));
    std::fs::write(&tmp, bytes)
        .map_err(|e| Error::Io(format!("cannot write blob {}: {e}", hex(blob_id))))?;
    std::fs::rename(&tmp, &path)
        .map_err(|e| Error::Io(format!("cannot commit blob {}: {e}", hex(blob_id))))?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Uploads in pieces
// ---------------------------------------------------------------------------
//
// A request through Cloudflare carries at most 100 MB, so a big movie goes up
// in pieces (`PUT /blobs/:id?offset=N`). The pieces are appended, in order, to
// one file under `<blob dir>/.partial/`; only when the last byte arrives is
// the whole file hashed against the id and moved into place, so a half
// upload never looks like a blob. `DirBlobStore::ids` skips the folder (its
// name is not a hex id).

/// Folder holding uploads still arriving in pieces.
pub const PARTIAL_DIR: &str = ".partial";

/// An upload left unfinished this long (since its last piece) is dropped.
pub const PARTIAL_UPLOAD_MAX_IDLE_SECS: u64 = 24 * 60 * 60;

/// Where an upload still arriving in pieces is kept.
pub fn partial_path(dir: &Path, blob_id: &[u8]) -> PathBuf {
    dir.join(PARTIAL_DIR).join(hex(blob_id))
}

/// How many bytes of `blob_id` have arrived so far (0 when none).
pub fn partial_received(dir: &Path, blob_id: &[u8]) -> Result<u64> {
    match std::fs::metadata(partial_path(dir, blob_id)) {
        Ok(meta) => Ok(meta.len()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(0),
        Err(e) => Err(Error::Io(format!(
            "cannot read upload of {}: {e}",
            hex(blob_id)
        ))),
    }
}

/// What one piece did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PieceOutcome {
    /// Appended; this many bytes have arrived so far.
    Partial { received: u64 },
    /// The piece did not start where the upload stands: send from `received`.
    WrongOffset { received: u64 },
    /// The last piece arrived and the whole file matched the id.
    Stored,
    /// The whole file did not hash to the id; the upload was dropped.
    HashMismatch { got: [u8; BLOB_ID_SIZE] },
}

/// Append one piece of `blob_id` (announced as `size` bytes) starting at
/// `offset`. A piece must start exactly where the upload stands, so pieces
/// arrive in order and a retried piece after a lost answer is told where to
/// carry on. A piece past `size` is refused by the caller before this.
pub fn blob_append_piece(
    dir: &Path,
    blob_id: &[u8; BLOB_ID_SIZE],
    size: u64,
    offset: u64,
    piece: &[u8],
) -> Result<PieceOutcome> {
    use std::io::Write as _;
    let received = partial_received(dir, blob_id)?;
    if offset != received {
        return Ok(PieceOutcome::WrongOffset { received });
    }
    let partial_dir = dir.join(PARTIAL_DIR);
    std::fs::create_dir_all(&partial_dir)
        .map_err(|e| Error::Io(format!("cannot create {}: {e}", partial_dir.display())))?;
    let path = partial_path(dir, blob_id);
    {
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(|e| Error::Io(format!("cannot open upload of {}: {e}", hex(blob_id))))?;
        file.write_all(piece)
            .map_err(|e| Error::Io(format!("cannot write upload of {}: {e}", hex(blob_id))))?;
        file.sync_data()
            .map_err(|e| Error::Io(format!("cannot flush upload of {}: {e}", hex(blob_id))))?;
    }
    let received = offset + piece.len() as u64;
    if received < size {
        return Ok(PieceOutcome::Partial { received });
    }
    // The last byte is in: hash the whole file before it may count.
    let got = hash_file(&path)?;
    if got != *blob_id {
        let _ = std::fs::remove_file(&path);
        return Ok(PieceOutcome::HashMismatch { got });
    }
    std::fs::create_dir_all(dir)
        .map_err(|e| Error::Io(format!("cannot create blob dir {}: {e}", dir.display())))?;
    let dest = blob_path(dir, blob_id);
    if dest.exists() {
        // Same id, same hash: the bytes are the same; keep the one held.
        let _ = std::fs::remove_file(&path);
        return Ok(PieceOutcome::Stored);
    }
    std::fs::rename(&path, &dest)
        .map_err(|e| Error::Io(format!("cannot commit blob {}: {e}", hex(blob_id))))?;
    Ok(PieceOutcome::Stored)
}

/// Store a blob read from `source` as it arrives (a box fetching it from
/// another box): written under `.partial/` while it is hashed, then moved
/// into place only if it hashes to `blob_id`. More than `cap` bytes, or
/// bytes that hash to anything else, store nothing.
pub fn blob_store_from_reader(
    dir: &Path,
    blob_id: &[u8; BLOB_ID_SIZE],
    source: &mut dyn std::io::Read,
    cap: u64,
) -> Result<()> {
    use std::io::Write as _;
    static FETCHES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let partial_dir = dir.join(PARTIAL_DIR);
    std::fs::create_dir_all(&partial_dir)
        .map_err(|e| Error::Io(format!("cannot create {}: {e}", partial_dir.display())))?;
    let n = FETCHES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = partial_dir.join(format!("{}.fetch-{}-{n}", hex(blob_id), std::process::id()));
    let outcome = (|| {
        let mut file = std::fs::File::create(&tmp)
            .map_err(|e| Error::Io(format!("cannot create {}: {e}", tmp.display())))?;
        let mut hasher = Sha256::new();
        let mut total = 0u64;
        let mut buf = vec![0u8; 1 << 20];
        loop {
            let got = source
                .read(&mut buf)
                .map_err(|e| Error::Io(format!("blob {} transfer: {e}", hex(blob_id))))?;
            if got == 0 {
                break;
            }
            total += got as u64;
            if total > cap {
                return Err(Error::Malformed(format!(
                    "blob {} runs past the {cap}-byte cap",
                    hex(blob_id)
                )));
            }
            hasher.update(&buf[..got]);
            file.write_all(&buf[..got])
                .map_err(|e| Error::Io(format!("cannot write {}: {e}", tmp.display())))?;
        }
        let digest: [u8; BLOB_ID_SIZE] = hasher.finalize().into();
        if digest != *blob_id {
            return Err(Error::Malformed(format!(
                "blob bytes hash to {}, not the requested id {}",
                hex(&digest),
                hex(blob_id)
            )));
        }
        file.sync_data()
            .map_err(|e| Error::Io(format!("cannot flush {}: {e}", tmp.display())))?;
        let dest = blob_path(dir, blob_id);
        if dest.exists() {
            // Same id, same hash: the bytes are the same; keep the one held.
            return Ok(());
        }
        std::fs::rename(&tmp, &dest)
            .map_err(|e| Error::Io(format!("cannot commit blob {}: {e}", hex(blob_id))))
    })();
    let _ = std::fs::remove_file(&tmp);
    outcome
}

/// Drop the unfinished upload of `blob_id`, if any.
pub fn blob_drop_partial(dir: &Path, blob_id: &[u8]) {
    let _ = std::fs::remove_file(partial_path(dir, blob_id));
}

/// SHA-256 of a file, read in pieces (a movie may be up to 10 GiB).
fn hash_file(path: &Path) -> Result<[u8; BLOB_ID_SIZE]> {
    use std::io::Read as _;
    let mut file = std::fs::File::open(path)
        .map_err(|e| Error::Io(format!("cannot open {}: {e}", path.display())))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| Error::Io(format!("cannot read {}: {e}", path.display())))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().into())
}

/// Drop uploads that got no piece for `max_idle_secs`. Returns how many.
pub fn sweep_stale_partials(dir: &Path, max_idle_secs: u64) -> usize {
    let Ok(entries) = std::fs::read_dir(dir.join(PARTIAL_DIR)) else {
        return 0;
    };
    let now = std::time::SystemTime::now();
    let mut swept = 0usize;
    for entry in entries.flatten() {
        let Ok(meta) = entry.metadata() else { continue };
        let idle = meta
            .modified()
            .ok()
            .and_then(|m| now.duration_since(m).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if idle >= max_idle_secs && std::fs::remove_file(entry.path()).is_ok() {
            eprintln!(
                "blobs: dropped unfinished upload {} (no piece for {idle} s)",
                entry.file_name().to_string_lossy()
            );
            swept += 1;
        }
    }
    swept
}

/// Read one blob's ciphertext bytes, `Ok(None)` when no file
/// is held for the id.
pub fn blob_read_bytes(dir: &Path, blob_id: &[u8]) -> Result<Option<Vec<u8>>> {
    let path = blob_path(dir, blob_id);
    match std::fs::read(&path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(Error::Io(format!(
            "cannot read blob {}: {e}",
            hex(blob_id)
        ))),
    }
}

/// Where one blob's ciphertext is held and how many of its bytes may be
/// served: at most `max_bytes` (extra bytes on disk, from corruption or a
/// partial write, are never served). `Ok(None)` when no file is held. The
/// bytes are not read: a movie may be many gigabytes, so it is served
/// straight from the file.
pub fn blob_file_capped(
    dir: &Path,
    blob_id: &[u8],
    max_bytes: u64,
) -> Result<Option<(PathBuf, u64)>> {
    let path = blob_path(dir, blob_id);
    match std::fs::metadata(&path) {
        Ok(meta) => Ok(Some((path, max_bytes.min(meta.len())))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(Error::Io(format!(
            "cannot read blob {}: {e}",
            hex(blob_id)
        ))),
    }
}

/// Whether ciphertext bytes are held for `blob_id`.
pub fn blob_has_bytes(dir: &Path, blob_id: &[u8]) -> bool {
    blob_path(dir, blob_id).exists()
}

/// Delete one blob's byte file; returns whether a file went.
pub fn blob_delete_bytes(dir: &Path, blob_id: &[u8]) -> Result<bool> {
    let path = blob_path(dir, blob_id);
    match std::fs::remove_file(&path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(Error::Io(format!(
            "cannot delete blob {}: {e}",
            hex(blob_id)
        ))),
    }
}

/// Reclaim the bytes of every tombstoned blob in the index
/// projection. Returns how many files were deleted. The
/// announcement envelopes stay (the envelope store is the
/// source of truth); only the out-of-band bytes go.
pub fn sweep_tombstoned_blobs(store: &Store, dir: &Path) -> Result<usize> {
    let mut swept = 0usize;
    for record in store.blobs_list(true)? {
        if record.deleted {
            blob_drop_partial(dir, &record.blob_id);
        }
        if record.deleted && blob_delete_bytes(dir, &record.blob_id)? {
            eprintln!("blobs: swept tombstoned blob {}", hex(&record.blob_id));
            swept += 1;
        }
    }
    Ok(swept)
}

/// What a file is and who it is for (`CONTENT_BLOB_ANNOUNCEMENT`). The
/// file itself is uploaded separately.
pub struct BlobKind;

impl ContentKind for BlobKind {
    fn rules(&self) -> &'static Rules {
        &Rules {
            content_type: CONTENT_BLOB_ANNOUNCEMENT,
            name: "blob announcement",
            title: "Blob announcement",
            author: "Blob actor",
            table: Some(ReadTable {
                name: "blobs",
                project: Store::blobs_project_pending,
                current_only: true,
            }),
            house_only: false,
            members_may_submit: true,
            guests_may_submit: true,
            guests_may_read: true,
            relayed: true,
            members_read_all: true,
        }
    }

    fn check_record(
        &self,
        store: &Store,
        envelope: &Envelope,
        now: u64,
    ) -> std::result::Result<Sound, Rejection> {
        let blob = verify_blob_envelope(store, envelope, now).map_err(Rejection::record)?;
        let then = blob.deleted.then_some(Then::FreeFiles);
        Ok(Sound::by(blob.actor_member_pubkey).then(then))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keystore::MemberKeystore;
    use crate::proto::BlobKeyWrap;

    fn make_member(store: &Store, name: &str) -> MemberKeystore {
        let mut ks = MemberKeystore::new();
        ks.generate_member_key().unwrap();
        ks.add_device_key("phone").unwrap();
        let member_pk = ks.member_public_key().unwrap();
        let now = 1_700_000_000;
        let cert = crate::identity::issue_device_certificate(&ks, "phone", now, 0).unwrap();
        store.user_register(&member_pk, name).unwrap();
        store.device_add(&cert, now).unwrap();
        ks
    }

    fn test_store() -> Store {
        let store = Store::open_in_memory().unwrap();
        store.init_schema().unwrap();
        store
    }

    fn scratch_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "tinyweb-blob-test-{}-{}",
            std::process::id(),
            tag
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn base_announcement(
        sender: &MemberKeystore,
        ciphertext: &[u8],
        updated_at: u64,
    ) -> BlobAnnouncement {
        let blob_id: [u8; 32] = Sha256::digest(ciphertext).into();
        let member_pk = sender.member_public_key().unwrap();
        let device_pk = sender.device_public_key("phone").unwrap();
        BlobAnnouncement {
            blob_id: blob_id.to_vec(),
            size: ciphertext.len() as u64,
            kind: "photo".to_string(),
            filename: "cat.jpg".to_string(),
            sender_member_pubkey: member_pk.to_vec(),
            sender_device_pubkey: device_pk.to_vec(),
            created_at: updated_at,
            updated_at,
            deleted: false,
            group_id: Vec::new(),
            session_id: Vec::new(),
            key_wraps: vec![BlobKeyWrap {
                recipient_member_pubkey: member_pk.to_vec(),
                recipient_device_pubkey: device_pk.to_vec(),
                ephemeral_pubkey: device_pk.to_vec(),
                key_nonce: vec![7u8; 24],
                wrapped_key: vec![6u8; 48],
            }],
            signature: Vec::new(),
            actor_member_pubkey: Vec::new(),
            actor_device_pubkey: Vec::new(),
            library: false,
        }
    }

    #[test]
    fn content_type_is_165() {
        // Pinned: next free value after CONTENT_MEMBER_LOCATION
        // (164). The phone apps depend on this number.
        assert_eq!(CONTENT_BLOB_ANNOUNCEMENT, 165);
    }

    #[test]
    fn build_and_verify_round_trip() {
        let store = test_store();
        let alice = make_member(&store, "Alice");
        let record = base_announcement(&alice, b"ciphertext-bytes", 1_700_000_100);
        let envelope = build_blob_envelope(&alice, "phone", &record).unwrap();
        assert_eq!(
            envelope.header.as_ref().unwrap().content_type,
            CONTENT_BLOB_ANNOUNCEMENT
        );
        let verified = verify_blob_envelope(&store, &envelope, 1_700_000_200).unwrap();
        assert_eq!(verified.filename, "cat.jpg");
        assert_eq!(verified.kind, "photo");
        store.gossip_store_save_envelope(&envelope, u64::MAX / 2).unwrap();
        let again = verify_blob_envelope(&store, &envelope, 1_700_000_300).unwrap();
        assert_eq!(again, verified);
        let row = store.blob_get(&verified.blob_id).unwrap().unwrap();
        assert_eq!(row.size, verified.size);
        assert!(!row.deleted);
    }

    #[test]
    fn tampered_record_signature_is_rejected() {
        let store = test_store();
        let alice = make_member(&store, "Alice");
        let record = base_announcement(&alice, b"ciphertext-bytes", 1_700_000_100);
        let mut envelope = build_blob_envelope(&alice, "phone", &record).unwrap();
        let mut rec = BlobAnnouncement::decode(envelope.payload_ciphertext.as_slice()).unwrap();
        rec.signature[0] ^= 0xFF;
        envelope.payload_ciphertext = rec.encode_to_vec();
        // Re-sign the envelope only; the record sig stays bad.
        envelope.signature = Vec::new();
        let secret = alice
            .device_keystore("phone")
            .unwrap()
            .get_private_key()
            .unwrap();
        let signing = SigningKey::from_keypair_bytes(&secret).unwrap();
        let digest = validation::compute_envelope_signing_digest(&envelope).unwrap();
        envelope.signature = signing.sign(&digest).to_bytes().to_vec();
        let err = verify_blob_envelope(&store, &envelope, 1_700_000_200).unwrap_err();
        assert!(matches!(err, Error::BadSignature), "got {err}");
    }

    #[test]
    fn blob_bytes_round_trip_and_sweep() {
        let store = test_store();
        let alice = make_member(&store, "Alice");
        let dir = scratch_dir("bytes");
        let ciphertext = b"hello blob world";
        let record = base_announcement(&alice, ciphertext, 1_700_000_100);
        let envelope = build_blob_envelope(&alice, "phone", &record).unwrap();
        store.gossip_store_save_envelope(&envelope, u64::MAX / 2).unwrap();
        let mut blob_id = [0u8; 32];
        blob_id.copy_from_slice(&record.blob_id);
        blob_store_bytes(&dir, &blob_id, ciphertext).unwrap();
        // Idempotent re-store of identical bytes.
        blob_store_bytes(&dir, &blob_id, ciphertext).unwrap();
        assert_eq!(
            blob_read_bytes(&dir, &blob_id).unwrap().unwrap(),
            ciphertext.to_vec()
        );
        // A tombstone by the sender reclaims the bytes.
        let mut tomb = record.clone();
        tomb.deleted = true;
        tomb.updated_at = 1_700_000_200;
        tomb.key_wraps = Vec::new();
        let tomb_env = build_blob_envelope(&alice, "phone", &tomb).unwrap();
        verify_blob_envelope(&store, &tomb_env, 1_700_000_300).unwrap();
        store.gossip_store_save_envelope(&tomb_env, u64::MAX / 2).unwrap();
        assert_eq!(sweep_tombstoned_blobs(&store, &dir).unwrap(), 1);
        assert!(!blob_has_bytes(&dir, &blob_id));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn library_announcement_needs_no_wraps_but_encrypted_still_does() {
        let store = test_store();
        let alice = make_member(&store, "Alice");
        // Library mode: no wraps, no session — verifies.
        let mut record = base_announcement(&alice, b"raw mp4 bytes", 1_700_000_100);
        record.library = true;
        record.key_wraps = Vec::new();
        record.kind = "library".to_string();
        let envelope = build_blob_envelope(&alice, "phone", &record).unwrap();
        let verified = verify_blob_envelope(&store, &envelope, 1_700_000_200).unwrap();
        assert!(verified.library);
        assert!(verified.key_wraps.is_empty());
        // The same shape without the library flag is refused:
        // encrypted blobs keep the D1 key-distribution check.
        let mut enc = base_announcement(&alice, b"raw mp4 bytes", 1_700_000_100);
        enc.key_wraps = Vec::new();
        let env2 = build_blob_envelope(&alice, "phone", &enc).unwrap();
        assert!(verify_blob_envelope(&store, &env2, 1_700_000_200).is_err());
        // Library mode carrying wraps is refused.
        let mut bad = base_announcement(&alice, b"raw mp4 bytes", 1_700_000_100);
        bad.library = true;
        let env3 = build_blob_envelope(&alice, "phone", &bad).unwrap();
        assert!(verify_blob_envelope(&store, &env3, 1_700_000_200).is_err());
    }

    #[test]
    fn chat_media_cap_refuses_oversize_conversation_announce() {
        let store = test_store();
        let alice = make_member(&store, "Alice");
        // Oversize chat photo naming a conversation: refused.
        let mut rec = base_announcement(&alice, b"ciphertext-bytes", 1_700_000_100);
        rec.group_id = vec![3u8; 16];
        rec.size = MAX_CHAT_PHOTO_BYTES + 1;
        let env = build_blob_envelope(&alice, "phone", &rec).unwrap();
        let err = verify_blob_envelope(&store, &env, 1_700_000_200).unwrap_err();
        assert!(matches!(err, Error::Malformed(_)), "got {err}");
        // Oversize chat video naming a conversation: refused.
        let mut vid = base_announcement(&alice, b"ciphertext-bytes", 1_700_000_100);
        vid.kind = "video".to_string();
        vid.group_id = vec![3u8; 16];
        vid.size = MAX_CHAT_VIDEO_BYTES + 1;
        let env = build_blob_envelope(&alice, "phone", &vid).unwrap();
        assert!(verify_blob_envelope(&store, &env, 1_700_000_200).is_err());
        // At the cap exactly: accepted.
        let mut at_cap = base_announcement(&alice, b"ciphertext-bytes", 1_700_000_100);
        at_cap.group_id = vec![3u8; 16];
        at_cap.size = MAX_CHAT_PHOTO_BYTES;
        let env = build_blob_envelope(&alice, "phone", &at_cap).unwrap();
        assert!(verify_blob_envelope(&store, &env, 1_700_000_200).is_ok());
        // Same oversize photo with no conversation (photo-wall
        // shape): the layer cap alone applies, so it verifies.
        let mut wall = base_announcement(&alice, b"ciphertext-bytes", 1_700_000_100);
        wall.size = MAX_CHAT_PHOTO_BYTES + 1;
        let env = build_blob_envelope(&alice, "phone", &wall).unwrap();
        assert!(verify_blob_envelope(&store, &env, 1_700_000_200).is_ok());
        // A `file` announce naming a conversation has no chat cap.
        let mut file = base_announcement(&alice, b"ciphertext-bytes", 1_700_000_100);
        file.kind = "file".to_string();
        file.group_id = vec![3u8; 16];
        file.size = MAX_CHAT_VIDEO_BYTES + 1;
        let env = build_blob_envelope(&alice, "phone", &file).unwrap();
        assert!(verify_blob_envelope(&store, &env, 1_700_000_200).is_ok());
        // A tombstone keeps the original oversize size and must
        // still verify, or deletion would break.
        let mut tomb = base_announcement(&alice, b"ciphertext-bytes", 1_700_000_100);
        tomb.group_id = vec![3u8; 16];
        tomb.size = MAX_CHAT_PHOTO_BYTES + 1;
        tomb.deleted = true;
        tomb.key_wraps = Vec::new();
        let env = build_blob_envelope(&alice, "phone", &tomb).unwrap();
        assert!(verify_blob_envelope(&store, &env, 1_700_000_200).is_ok());
    }

    #[test]
    fn blob_digest_matches_bench_js_vector() {
        // Cross-implementation vector: the bench JS
        // `blobDigest` (the old JS bench, since removed)
        // produced e1aead… for this exact record; the box and
        // the bench must agree byte-for-byte or announces fail.
        let record = BlobAnnouncement {
            blob_id: (0u8..32).collect(),
            size: 42,
            kind: "photo".to_string(),
            filename: "cat.jpg".to_string(),
            sender_member_pubkey: vec![0x11; 32],
            sender_device_pubkey: vec![0x22; 32],
            created_at: 1_700_000_000,
            updated_at: 1_700_000_000,
            deleted: false,
            group_id: Vec::new(),
            session_id: Vec::new(),
            key_wraps: vec![BlobKeyWrap {
                recipient_member_pubkey: vec![0x33; 32],
                recipient_device_pubkey: vec![0x44; 32],
                ephemeral_pubkey: vec![0x55; 32],
                key_nonce: vec![0x07; 24],
                wrapped_key: vec![0x06; 48],
            }],
            signature: Vec::new(),
            actor_member_pubkey: vec![0x11; 32],
            actor_device_pubkey: vec![0x22; 32],
            library: false,
        };
        assert_eq!(
            hex(&blob_digest(&record)),
            "e1aead740a627906e91111ca0f148a576e0272599e4a4e8970b3173ab433990e"
        );
    }

    #[test]
    fn a_movie_of_up_to_ten_gib_may_be_announced() {
        // Will, Dec 25: a 2.2 GB movie would not go up; the cap is now 10 GiB.
        let store = test_store();
        let alice = make_member(&store, "Alice");
        for (size, ok) in [
            (2 * 1024 * 1024 * 1024 + 1, true),
            (MAX_BLOB_BYTES, true),
            (MAX_BLOB_BYTES + 1, false),
        ] {
            let mut record = base_announcement(&alice, b"stand-in", 1_700_000_100);
            record.size = size;
            record.kind = "video".to_string();
            record.library = true;
            record.key_wraps.clear();
            let envelope = build_blob_envelope(&alice, "phone", &record).unwrap();
            let got = verify_blob_envelope(&store, &envelope, 1_700_000_200);
            assert_eq!(got.is_ok(), ok, "size {size}: {got:?}");
        }
        assert_eq!(MAX_BLOB_BYTES, 10 * 1024 * 1024 * 1024);
        assert_eq!(MAX_ONE_REQUEST_BLOB_BYTES, 256 * 1024 * 1024);
        // The chat caps are unchanged.
        assert_eq!(MAX_CHAT_PHOTO_BYTES, 10 * 1024 * 1024);
        assert_eq!(MAX_CHAT_VIDEO_BYTES, 50 * 1024 * 1024);
    }

    #[test]
    fn a_fetched_blob_is_stored_only_if_it_hashes_to_its_id() {
        let dir = scratch_dir("fetch");
        let bytes: Vec<u8> = (0..3_000_000u32).map(|i| (i % 253) as u8).collect();
        let id: [u8; 32] = Sha256::digest(&bytes).into();
        let leftovers = || {
            std::fs::read_dir(dir.join(PARTIAL_DIR))
                .map(|d| d.count())
                .unwrap_or(0)
        };
        // Wrong bytes: nothing stored, nothing left behind.
        let mut wrong = bytes.clone();
        wrong[1_500_000] ^= 1;
        let err = blob_store_from_reader(&dir, &id, &mut wrong.as_slice(), MAX_BLOB_BYTES).unwrap_err();
        assert!(err.to_string().contains("hash to"), "{err}");
        assert!(!blob_has_bytes(&dir, &id));
        // More than the cap: refused while it arrives.
        let err = blob_store_from_reader(&dir, &id, &mut bytes.as_slice(), 1_000_000).unwrap_err();
        assert!(err.to_string().contains("cap"), "{err}");
        assert!(!blob_has_bytes(&dir, &id));
        assert_eq!(leftovers(), 0);
        // The right bytes: stored whole, and again is fine.
        blob_store_from_reader(&dir, &id, &mut bytes.as_slice(), MAX_BLOB_BYTES).unwrap();
        blob_store_from_reader(&dir, &id, &mut bytes.as_slice(), MAX_BLOB_BYTES).unwrap();
        assert_eq!(std::fs::read(blob_path(&dir, &id)).unwrap(), bytes);
        assert_eq!(leftovers(), 0);
        // A different file under the same id is a collision, found by hash.
        assert!(blob_store_bytes(&dir, &id, &wrong).is_err());
        blob_store_bytes(&dir, &id, &bytes).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn oversize_len_check() {
        assert!(check_blob_len(MAX_BLOB_BYTES, MAX_BLOB_BYTES).is_ok());
        assert!(check_blob_len(MAX_BLOB_BYTES + 1, MAX_BLOB_BYTES).is_err());
        assert!(check_blob_len(11, 10).is_err());
    }
}
