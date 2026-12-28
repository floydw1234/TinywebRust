//! Watch: family video library items + resume progress.
//!
//! No transcoding anywhere: what the box stores is exactly
//! what it serves, byte for byte. Library media is a library
//! blob whose content IS the raw file bytes (see
//! `blobs.rs` library mode), readable on the family's own
//! box — the events/reactions/locations precedent of
//! signed-but-readable records, applied to media the family
//! added to its own shelf. Item and progress records ride in
//! the clear, signed by the issuing member's device key.
//! The five-format rule is a conversion target enforced by
//! the adding client; this server records the declared
//! format and serves bytes without inspecting media formats.
//! V1: every enrolled member sees the whole library.

pub(crate) mod routes;
pub(crate) mod tables;

use std::fmt;

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
#[cfg(test)]
use ed25519_dalek::{Signer, SigningKey};
use prost::Message as _;
use sha2::{Digest, Sha256};

use crate::content::{ContentKind, Here, ReadTable, Refusal, Rejection, Rules, Sound};
use crate::keystore;
#[cfg(test)]
use crate::keystore::MemberKeystore;
use crate::proto::{Envelope, WatchLibraryItem, WatchProgress};
#[cfg(test)]
use crate::proto::EnvelopeHeader;
use crate::store::{Store, PUBKEY_SIZE};
use crate::validation;

/// `CONTENT_WATCH_LIBRARY_ITEM` (`envelope.proto`). Next free
/// after `CONTENT_BLOB_ANNOUNCEMENT` (165); pinned by test.
pub const CONTENT_WATCH_LIBRARY_ITEM: u32 = 166;
/// `CONTENT_WATCH_PROGRESS` (`envelope.proto`). Next free
/// after `CONTENT_WATCH_LIBRARY_ITEM` (166); pinned by test.
pub const CONTENT_WATCH_PROGRESS: u32 = 167;
pub const WATCH_ITEM_DOMAIN: &[u8] = b"TWWATCH\0";
pub const WATCH_PROGRESS_DOMAIN: &[u8] = b"TWPROG\0";
pub const ITEM_ID_SIZE: usize = 16;

#[derive(Debug)]
pub enum Error {
    Keystore(keystore::Error),
    Store(crate::store::Error),
    Malformed(String),
    BadSignature,
    ActorNotEnrolled(String),
    NotAuthorized(String),
    StaleVersion(String),
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Keystore(e) => write!(f, "keystore error: {e}"),
            Error::Store(e) => write!(f, "store error: {e}"),
            Error::Malformed(m) => write!(f, "malformed: {m}"),
            Error::BadSignature => write!(f, "signature does not verify"),
            Error::ActorNotEnrolled(m) => write!(f, "acting device not enrolled/trusted: {m}"),
            Error::NotAuthorized(m) => write!(f, "actor not authorized: {m}"),
            Error::StaleVersion(m) => write!(f, "stale watch version: {m}"),
        }
    }
}
impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self { Error::Keystore(e) => Some(e), Error::Store(e) => Some(e), _ => None }
    }
}
impl From<keystore::Error> for Error { fn from(e: keystore::Error) -> Self { Error::Keystore(e) } }
impl From<crate::store::Error> for Error { fn from(e: crate::store::Error) -> Self { Error::Store(e) } }
pub type Result<T> = std::result::Result<T, Error>;
fn malformed(msg: &str) -> Error { Error::Malformed(msg.to_string()) }
fn hex(bytes: &[u8]) -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() }
fn key_arg<'a>(field: &'a [u8], name: &str) -> Result<&'a [u8; PUBKEY_SIZE]> {
    <&[u8; PUBKEY_SIZE]>::try_from(field).map_err(|_| malformed(&format!("{name} is not {PUBKEY_SIZE} bytes")))
}

#[cfg(test)]
fn sign_digest_with(signing: &SigningKey, digest: &[u8; 32]) -> Vec<u8> { signing.sign(digest).to_bytes().to_vec() }
fn verify_digest_signature(pubkey: &[u8; PUBKEY_SIZE], digest: &[u8; 32], signature: &[u8]) -> Result<()> {
    let signature = <&[u8; 64]>::try_from(signature).map_err(|_| malformed("signature is not 64 bytes"))?;
    let vk = VerifyingKey::from_bytes(pubkey).map_err(|e| malformed(&format!("signer public key is invalid: {e}")))?;
    vk.verify(digest, &Signature::from_bytes(signature)).map_err(|_| Error::BadSignature)
}

fn put_lp(h: &mut Sha256, bytes: &[u8]) { h.update((bytes.len() as u32).to_le_bytes()); h.update(bytes); }
fn put_str(h: &mut Sha256, s: &str) { put_lp(h, s.as_bytes()); }

/// Item digest: `SHA256("TWWATCH\0" || fields in order)`,
/// signature (16) excluded:
/// 1 item_id raw, 2 title lp, 3 kind lp, 4 show_title lp,
/// 5 season u32 LE, 6 episode u32 LE, 7 runtime u64 LE,
/// 8 media_blob_id raw, 9 poster_blob_id raw (empty = none),
/// 10 format lp, 11 added_by_member raw 32,
/// 12 added_by_device raw 32, 13 created_at u64 LE,
/// 14 updated_at u64 LE, 15 deleted 1 byte,
/// 17 actor_member raw 32, 18 actor_device raw 32.
/// (lp = u32 LE length prefix + bytes.)
pub fn watch_item_digest(item: &WatchLibraryItem) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(WATCH_ITEM_DOMAIN);
    h.update(&item.item_id);
    put_str(&mut h, &item.title);
    put_str(&mut h, &item.kind);
    put_str(&mut h, &item.show_title);
    h.update(item.season.to_le_bytes());
    h.update(item.episode.to_le_bytes());
    h.update(item.runtime_seconds.to_le_bytes());
    h.update(&item.media_blob_id);
    h.update(&item.poster_blob_id);
    put_str(&mut h, &item.format);
    h.update(&item.added_by_member_pubkey);
    h.update(&item.added_by_device_pubkey);
    h.update(item.created_at.to_le_bytes());
    h.update(item.updated_at.to_le_bytes());
    h.update([item.deleted as u8]);
    h.update(&item.actor_member_pubkey);
    h.update(&item.actor_device_pubkey);
    h.finalize().into()
}

/// Progress digest: `SHA256("TWPROG\0" || fields in order)`,
/// signature (7) excluded:
/// 1 item_id raw, 2 position_seconds u64 LE, 3 watched 1 byte,
/// 4 updated_at u64 LE, 5 actor_member raw 32, 6 actor_device raw 32.
pub fn watch_progress_digest(p: &WatchProgress) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(WATCH_PROGRESS_DOMAIN);
    h.update(&p.item_id);
    h.update(p.position_seconds.to_le_bytes());
    h.update([p.watched as u8]);
    h.update(p.updated_at.to_le_bytes());
    h.update(&p.actor_member_pubkey);
    h.update(&p.actor_device_pubkey);
    h.finalize().into()
}

/// Declared format -> served Content-Type (library media only).
pub fn format_content_type(format: &str) -> &'static str {
    match format.to_ascii_lowercase().as_str() {
        "mp4" | "m4v" => "video/mp4",
        "mp3" => "audio/mpeg",
        "m4a" => "audio/mp4",
        "jpg" | "jpeg" => "image/jpeg",
        "png" => "image/png",
        _ => "application/octet-stream",
    }
}

#[cfg(test)]
fn build_envelope(content_type: u32, updated_at: u64, device_pk: [u8; 32], signing: &SigningKey, payload: Vec<u8>) -> Result<Envelope> {
    let mut envelope = Envelope {
        header: Some(EnvelopeHeader { version: 1, content_type, schema_version: 1, timestamp: updated_at, sender_pubkey: device_pk.to_vec(), recipients_pubkey: Vec::new(), group_id: Vec::new() }),
        payload_nonce: vec![0u8; 24], ephemeral_pubkey: device_pk.to_vec(), payload_ciphertext: payload, keywraps: Vec::new(), signature: Vec::new(),
    };
    let digest = validation::compute_envelope_signing_digest(&envelope).ok_or_else(|| malformed("envelope signing digest cannot be computed"))?;
    envelope.signature = sign_digest_with(signing, &digest);
    Ok(envelope)
}

#[cfg(test)]
fn device_signing(actor: &MemberKeystore, label: &str) -> Result<(Vec<u8>, SigningKey)> {
    let mpk = actor.member_public_key()?;
    let ks = actor.device_keystore(label).ok_or_else(|| malformed(&format!("no device key labelled {label:?}")))?;
    let secret = ks.get_private_key()?;
    let signing = SigningKey::from_keypair_bytes(&secret).map_err(|e| malformed(&format!("device secret invalid: {e}")))?;
    Ok((mpk.to_vec(), signing))
}

#[cfg(test)]
pub fn build_watch_item_envelope(actor: &MemberKeystore, device_label: &str, item: &WatchLibraryItem) -> Result<Envelope> {
    let (mpk, signing) = device_signing(actor, device_label)?;
    build_watch_item_envelope_with_keys(&<[u8; 32]>::try_from(mpk.as_slice()).unwrap(), &signing, item)
}

#[cfg(test)]
pub fn build_watch_item_envelope_with_keys(actor_member_pubkey: &[u8; PUBKEY_SIZE], device_signing: &SigningKey, item: &WatchLibraryItem) -> Result<Envelope> {
    let device_pk = device_signing.verifying_key().to_bytes();
    let mut record = item.clone();
    // First version: added_by is the adder. Later versions keep
    // the caller's added_by (the original adder).
    if record.added_by_member_pubkey.is_empty() { record.added_by_member_pubkey = actor_member_pubkey.to_vec(); }
    if record.added_by_device_pubkey.is_empty() { record.added_by_device_pubkey = device_pk.to_vec(); }
    record.actor_member_pubkey = actor_member_pubkey.to_vec();
    record.actor_device_pubkey = device_pk.to_vec();
    let digest = watch_item_digest(&record);
    record.signature = sign_digest_with(device_signing, &digest);
    build_envelope(CONTENT_WATCH_LIBRARY_ITEM, record.updated_at, device_pk, device_signing, record.encode_to_vec())
}

#[cfg(test)]
pub fn build_watch_progress_envelope(actor: &MemberKeystore, device_label: &str, progress: &WatchProgress) -> Result<Envelope> {
    let (mpk, signing) = device_signing(actor, device_label)?;
    build_watch_progress_envelope_with_keys(&<[u8; 32]>::try_from(mpk.as_slice()).unwrap(), &signing, progress)
}

#[cfg(test)]
pub fn build_watch_progress_envelope_with_keys(actor_member_pubkey: &[u8; PUBKEY_SIZE], device_signing: &SigningKey, progress: &WatchProgress) -> Result<Envelope> {
    let device_pk = device_signing.verifying_key().to_bytes();
    let mut record = progress.clone();
    record.actor_member_pubkey = actor_member_pubkey.to_vec();
    record.actor_device_pubkey = device_pk.to_vec();
    let digest = watch_progress_digest(&record);
    record.signature = sign_digest_with(device_signing, &digest);
    build_envelope(CONTENT_WATCH_PROGRESS, record.updated_at, device_pk, device_signing, record.encode_to_vec())
}

fn check_envelope_common(envelope: &Envelope, content_type: u32, updated_at: u64, actor_device: &[u8]) -> Result<()> {
    let header = envelope.header.as_ref().ok_or_else(|| malformed("envelope has no header"))?;
    if header.content_type != content_type { return Err(malformed(&format!("content type {} is not {}", header.content_type, content_type))); }
    if header.sender_pubkey != actor_device { return Err(malformed("header sender is not the actor device")); }
    if !header.recipients_pubkey.is_empty() { return Err(malformed("watch envelope must not name recipients")); }
    if !header.group_id.is_empty() { return Err(malformed("watch envelope must not name a group")); }
    if !envelope.keywraps.is_empty() { return Err(malformed("watch envelope must not carry key wraps")); }
    if header.timestamp != updated_at { return Err(malformed("header timestamp is not updated_at (version clock)")); }
    if !validation::verify_envelope_signature(envelope) { return Err(Error::BadSignature); }
    Ok(())
}

pub fn verify_watch_item_envelope(store: &Store, envelope: &Envelope, now: u64) -> Result<WatchLibraryItem> {
    match verify_item_inner(store, envelope, now) {
        Ok(r) => Ok(r),
        Err(e) => { let s = envelope.header.as_ref().map(|h| hex(&h.sender_pubkey)).unwrap_or_else(|| "none".into()); eprintln!("watch: rejected item sender={s}: {e}"); Err(e) }
    }
}

fn verify_item_inner(store: &Store, envelope: &Envelope, now: u64) -> Result<WatchLibraryItem> {
    let header = envelope.header.as_ref().ok_or_else(|| malformed("watch item envelope has no header"))?;
    if header.content_type != CONTENT_WATCH_LIBRARY_ITEM { return Err(malformed(&format!("content type {} is not a watch library item", header.content_type))); }
    let item = WatchLibraryItem::decode(envelope.payload_ciphertext.as_slice()).map_err(|e| malformed(&format!("watch item payload does not decode: {e}")))?;
    if item.item_id.len() != ITEM_ID_SIZE { return Err(malformed("item_id is not 16 bytes")); }
    if !item.deleted {
        if item.title.is_empty() { return Err(malformed("title is empty")); }
        if item.kind != "movie" && item.kind != "episode" { return Err(malformed("kind is not movie|episode")); }
        if item.kind == "movie" && (!item.show_title.is_empty() || item.season != 0 || item.episode != 0) { return Err(malformed("movie must have empty show_title and season/episode 0")); }
        if item.kind == "episode" && item.show_title.is_empty() { return Err(malformed("episode must have a show_title")); }
        if item.format.is_empty() { return Err(malformed("format is empty")); }
    }
    if item.media_blob_id.len() != crate::blobs::BLOB_ID_SIZE { return Err(malformed("media_blob_id is not 32 bytes")); }
    if !item.poster_blob_id.is_empty() && item.poster_blob_id.len() != crate::blobs::BLOB_ID_SIZE { return Err(malformed("poster_blob_id is neither empty nor 32 bytes")); }
    let added_by = key_arg(&item.added_by_member_pubkey, "added_by_member_pubkey")?;
    let _added_dev = key_arg(&item.added_by_device_pubkey, "added_by_device_pubkey")?;
    let actor_member = key_arg(&item.actor_member_pubkey, "actor_member_pubkey")?;
    let actor_device = key_arg(&item.actor_device_pubkey, "actor_device_pubkey")?;
    if item.signature.len() != 64 { return Err(malformed("signature is not 64 bytes")); }
    if item.updated_at < item.created_at { return Err(malformed("updated_at is before created_at")); }
    check_envelope_common(envelope, CONTENT_WATCH_LIBRARY_ITEM, item.updated_at, &item.actor_device_pubkey)?;
    let digest = watch_item_digest(&item);
    verify_digest_signature(actor_device, &digest, &item.signature)?;
    // A browser the member let in from their phone may add to the library.
    store
        .check_actor_for(actor_member, actor_device, CONTENT_WATCH_LIBRARY_ITEM, crate::webpass::signed_at(envelope), now)
        .map_err(|e| Error::ActorNotEnrolled(crate::store::actor_gate_message(e)))?;
    // Only the adder may issue versions of their item.
    crate::policy::family::edit_watch_item(actor_member, added_by)
        .map_err(|refusal| Error::NotAuthorized(refusal.message.into()))?;
    store.watch_items_project_pending()?;
    store.blobs_project_pending()?;
    if let Some(current) = store.watch_item_get(&item.item_id)? {
        // watch_item_get already projected; decode held payload for sender rule.
        let held = WatchLibraryItem::decode(current.payload.as_slice()).map_err(|e| malformed(&format!("held payload: {e}")))?;
        if held.added_by_member_pubkey != item.added_by_member_pubkey { return Err(Error::NotAuthorized("version names a different adder".into())); }
        if item.updated_at < current.updated_at { return Err(Error::StaleVersion(format!("item at {} older than held {}", item.updated_at, current.updated_at))); }
        if item.updated_at == current.updated_at && item.encode_to_vec() != current.payload { return Err(Error::StaleVersion(format!("item already has a different version at {}", item.updated_at))); }
    } else if !item.deleted {
        // Creation refuses a media blob this node does not hold
        // (no live announcement). Byte presence is also checked
        // at the API layer, which owns the blob directory.
        match store.blob_get(&item.media_blob_id)? {
            Some(b) if !b.deleted => {}
            _ => return Err(Error::NotAuthorized(format!("media blob {} is not held by this node", hex(&item.media_blob_id)))),
        }
    }
    Ok(item)
}

pub fn verify_watch_progress_envelope(store: &Store, envelope: &Envelope, now: u64) -> Result<WatchProgress> {
    match verify_progress_inner(store, envelope, now) {
        Ok(r) => Ok(r),
        Err(e) => { let s = envelope.header.as_ref().map(|h| hex(&h.sender_pubkey)).unwrap_or_else(|| "none".into()); eprintln!("watch: rejected progress sender={s}: {e}"); Err(e) }
    }
}

fn verify_progress_inner(store: &Store, envelope: &Envelope, now: u64) -> Result<WatchProgress> {
    let header = envelope.header.as_ref().ok_or_else(|| malformed("watch progress envelope has no header"))?;
    if header.content_type != CONTENT_WATCH_PROGRESS { return Err(malformed(&format!("content type {} is not watch progress", header.content_type))); }
    let p = WatchProgress::decode(envelope.payload_ciphertext.as_slice()).map_err(|e| malformed(&format!("watch progress payload does not decode: {e}")))?;
    if p.item_id.len() != ITEM_ID_SIZE { return Err(malformed("item_id is not 16 bytes")); }
    let actor_member = key_arg(&p.actor_member_pubkey, "actor_member_pubkey")?;
    let actor_device = key_arg(&p.actor_device_pubkey, "actor_device_pubkey")?;
    if p.signature.len() != 64 { return Err(malformed("signature is not 64 bytes")); }
    check_envelope_common(envelope, CONTENT_WATCH_PROGRESS, p.updated_at, &p.actor_device_pubkey)?;
    let digest = watch_progress_digest(&p);
    verify_digest_signature(actor_device, &digest, &p.signature)?;
    store
        .check_actor_for(actor_member, actor_device, CONTENT_WATCH_PROGRESS, crate::webpass::signed_at(envelope), now)
        .map_err(|e| Error::ActorNotEnrolled(crate::store::actor_gate_message(e)))?;
    store.watch_progress_project_pending()?;
    if let Some(current) = store.watch_progress_get(&p.actor_member_pubkey, &p.item_id)? {
        if p.updated_at < current.updated_at { return Err(Error::StaleVersion(format!("progress at {} older than held {}", p.updated_at, current.updated_at))); }
        if p.updated_at == current.updated_at && p.encode_to_vec() != current.payload { return Err(Error::StaleVersion(format!("progress already has a different version at {}", p.updated_at))); }
    }
    Ok(p)
}

/// How far a member has watched (`CONTENT_WATCH_PROGRESS`).
pub struct ProgressKind;

impl ContentKind for ProgressKind {
    fn rules(&self) -> &'static Rules {
        &Rules {
            content_type: CONTENT_WATCH_PROGRESS,
            name: "watch progress",
            title: "Watch progress",
            author: "Watch progress actor",
            table: Some(ReadTable {
                name: "watch_progress",
                project: Store::watch_progress_project_pending,
                current_only: true,
            }),
            house_only: false,
            members_may_submit: true,
            guests_may_submit: false,
            guests_may_read: false,
            relayed: false,
            members_read_all: false,
        }
    }

    fn check_record(
        &self,
        store: &Store,
        envelope: &Envelope,
        now: u64,
    ) -> std::result::Result<Sound, Rejection> {
        let record = verify_watch_progress_envelope(store, envelope, now).map_err(Rejection::record)?;
        Ok(Sound::by(record.actor_member_pubkey))
    }
}

/// A film or episode on the family's shelf
/// (`CONTENT_WATCH_LIBRARY_ITEM`).
pub struct ItemKind;

impl ContentKind for ItemKind {
    fn rules(&self) -> &'static Rules {
        &Rules {
            content_type: CONTENT_WATCH_LIBRARY_ITEM,
            name: "watch item",
            title: "Watch item",
            author: "Watch item actor",
            table: Some(ReadTable {
                name: "watch_items",
                project: Store::watch_items_project_pending,
                current_only: true,
            }),
            house_only: false,
            members_may_submit: true,
            guests_may_submit: false,
            guests_may_read: false,
            relayed: false,
            members_read_all: true,
        }
    }

    fn check_record(
        &self,
        store: &Store,
        envelope: &Envelope,
        now: u64,
    ) -> std::result::Result<Sound, Rejection> {
        let record = verify_watch_item_envelope(store, envelope, now).map_err(Rejection::record)?;
        Ok(Sound::by(record.actor_member_pubkey))
    }

    /// The film must be uploaded before it goes on the shelf.
    fn check_follows(&self, here: &Here, envelope: &Envelope) -> std::result::Result<(), Refusal> {
        let item = WatchLibraryItem::decode(envelope.payload_ciphertext.as_slice())
            .map_err(|e| Refusal::new(403, format!("Watch item rejected: {e}")))?;
        if item.deleted || crate::blobs::blob_has_bytes(here.blob_dir, &item.media_blob_id) {
            return Ok(());
        }
        Err(Refusal::new(400, "Media blob is not held by this node"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::BlobAnnouncement;

    fn make_member(store: &Store, name: &str) -> MemberKeystore {
        let mut ks = MemberKeystore::new();
        ks.generate_member_key().unwrap();
        ks.add_device_key("phone").unwrap();
        let mpk = ks.member_public_key().unwrap();
        let cert = crate::identity::issue_device_certificate(&ks, "phone", 1_700_000_000, 0).unwrap();
        store.user_register(&mpk, name).unwrap();
        store.device_add(&cert, 1_700_000_000).unwrap();
        ks
    }

    fn test_store() -> Store { let s = Store::open_in_memory().unwrap(); s.init_schema().unwrap(); s }

    fn announce_media(store: &Store, member: &MemberKeystore, bytes: &[u8]) -> Vec<u8> {
        let blob_id: [u8; 32] = Sha256::digest(bytes).into();
        let rec = BlobAnnouncement {
            blob_id: blob_id.to_vec(), size: bytes.len() as u64, kind: "library".into(), filename: "m.mp4".into(),
            sender_member_pubkey: member.member_public_key().unwrap().to_vec(),
            sender_device_pubkey: member.device_public_key("phone").unwrap().to_vec(),
            created_at: 1_700_000_000, updated_at: 1_700_000_000, deleted: false,
            group_id: Vec::new(), session_id: Vec::new(), key_wraps: Vec::new(),
            signature: Vec::new(), actor_member_pubkey: Vec::new(), actor_device_pubkey: Vec::new(), library: true,
        };
        let env = crate::blobs::build_blob_envelope(member, "phone", &rec).unwrap();
        store.gossip_store_save_envelope(&env, u64::MAX / 2).unwrap();
        blob_id.to_vec()
    }

    fn sample_item(media: Vec<u8>, updated: u64) -> WatchLibraryItem {
        WatchLibraryItem { item_id: vec![7u8; 16], title: "Test Movie".into(), kind: "movie".into(), show_title: String::new(), season: 0, episode: 0, runtime_seconds: 3600, media_blob_id: media, poster_blob_id: Vec::new(), format: "mp4".into(), added_by_member_pubkey: Vec::new(), added_by_device_pubkey: Vec::new(), created_at: updated, updated_at: updated, deleted: false, signature: Vec::new(), actor_member_pubkey: Vec::new(), actor_device_pubkey: Vec::new() }
    }

    #[test]
    fn content_types_are_166_and_167() {
        assert_eq!(CONTENT_WATCH_LIBRARY_ITEM, 166);
        assert_eq!(CONTENT_WATCH_PROGRESS, 167);
    }

    #[test]
    fn item_round_trip_and_missing_media_refused() {
        let store = test_store();
        let alice = make_member(&store, "Alice");
        // No media held yet: creation refused.
        let env = build_watch_item_envelope(&alice, "phone", &sample_item(vec![1u8; 32], 1_700_000_100)).unwrap();
        assert!(verify_watch_item_envelope(&store, &env, 1_700_000_200).is_err());
        // Announce + hold media, then it verifies and lists.
        let media = announce_media(&store, &alice, b"fake mp4 bytes");
        let env = build_watch_item_envelope(&alice, "phone", &sample_item(media, 1_700_000_100)).unwrap();
        let v = verify_watch_item_envelope(&store, &env, 1_700_000_200).unwrap();
        assert_eq!(v.title, "Test Movie");
        store.gossip_store_save_envelope(&env, u64::MAX / 2).unwrap();
        let items = store.watch_items_list(false).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].format, "mp4");
        // Tombstone leaves the listing.
        let mut tomb = sample_item(items[0].media_blob_id.clone(), 1_700_000_300);
        tomb.deleted = true;
        tomb.added_by_member_pubkey = alice.member_public_key().unwrap().to_vec();
        tomb.added_by_device_pubkey = alice.device_public_key("phone").unwrap().to_vec();
        let tenv = build_watch_item_envelope(&alice, "phone", &tomb).unwrap();
        verify_watch_item_envelope(&store, &tenv, 1_700_000_400).unwrap();
        store.gossip_store_save_envelope(&tenv, u64::MAX / 2).unwrap();
        assert_eq!(store.watch_items_list(false).unwrap().len(), 0);
        assert_eq!(store.watch_items_list(true).unwrap().len(), 1);
    }

    #[test]
    fn progress_supersede_and_bad_signature() {
        let store = test_store();
        let alice = make_member(&store, "Alice");
        let mk = |pos: u64, at: u64| WatchProgress { item_id: vec![7u8; 16], position_seconds: pos, watched: false, updated_at: at, actor_member_pubkey: Vec::new(), actor_device_pubkey: Vec::new(), signature: Vec::new() };
        let e1 = build_watch_progress_envelope(&alice, "phone", &mk(10, 1_700_000_100)).unwrap();
        verify_watch_progress_envelope(&store, &e1, 1_700_000_200).unwrap();
        store.gossip_store_save_envelope(&e1, u64::MAX / 2).unwrap();
        let e2 = build_watch_progress_envelope(&alice, "phone", &mk(99, 1_700_000_200)).unwrap();
        verify_watch_progress_envelope(&store, &e2, 1_700_000_300).unwrap();
        store.gossip_store_save_envelope(&e2, u64::MAX / 2).unwrap();
        let rows = store.watch_progress_for_member(&alice.member_public_key().unwrap()).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].position_seconds, 99);
        // Stale progress refused.
        let e_old = build_watch_progress_envelope(&alice, "phone", &mk(5, 1_700_000_150)).unwrap();
        assert!(matches!(verify_watch_progress_envelope(&store, &e_old, 1_700_000_300), Err(Error::StaleVersion(_))));
        // Bad record signature refused.
        let mut bad = e2.clone();
        let mut rec = WatchProgress::decode(bad.payload_ciphertext.as_slice()).unwrap();
        rec.signature[0] ^= 0xFF;
        bad.payload_ciphertext = rec.encode_to_vec();
        bad.signature = Vec::new();
        let secret = alice.device_keystore("phone").unwrap().get_private_key().unwrap();
        let signing = SigningKey::from_keypair_bytes(&secret).unwrap();
        let d = validation::compute_envelope_signing_digest(&bad).unwrap();
        bad.signature = signing.sign(&d).to_bytes().to_vec();
        assert!(matches!(verify_watch_progress_envelope(&store, &bad, 1_700_000_300), Err(Error::BadSignature)));
    }

    #[test]
    fn format_content_types() {
        assert_eq!(format_content_type("mp4"), "video/mp4");
        assert_eq!(format_content_type("mp3"), "audio/mpeg");
        assert_eq!(format_content_type("m4a"), "audio/mp4");
        assert_eq!(format_content_type("jpeg"), "image/jpeg");
        assert_eq!(format_content_type("png"), "image/png");
    }
}
