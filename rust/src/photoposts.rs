//! PhotoWall post object (content type 184).
//!
//! A [`PhotoPostRecord`] is a signed JSON object carried
//! in the clear as the payload of a `CONTENT_PHOTO_POST`
//! envelope. The envelope header names the posting device
//! and carries the post clock (`created_at`); the JSON
//! body names the photo (`blob_id` hex) and the caption.
//! One post per blob: a re-issued post for the same blob
//! with a later `created_at` replaces the held caption
//! via the `photo_posts` projection.

pub(crate) mod routes;
pub(crate) mod tables;

use std::fmt;

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
#[cfg(test)]
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::content::{ContentKind, Length, ReadTable, Rejection, Rules, Sound, TextLimit, TooLong};
use crate::keystore;
#[cfg(test)]
use crate::keystore::MemberKeystore;
use crate::proto::Envelope;
#[cfg(test)]
use crate::proto::EnvelopeHeader;
use crate::store::{Store, PUBKEY_SIZE};
use crate::validation;

/// `CONTENT_PHOTO_POST`.
pub const CONTENT_PHOTO_POST: u32 = 184;

pub const PHOTO_POST_DOMAIN: &[u8] = b"TWPOST\0";
pub const POST_ID_DOMAIN: &[u8] = b"TWPOSTID\0";
pub const POST_ID_SIZE: usize = 16;
pub const CAPTION: TextLimit = TextLimit { what: "caption", longest: Length::Bytes(2_000) };

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhotoPostRecord {
    pub post_id: [u8; POST_ID_SIZE],
    pub blob_id: [u8; 32],
    pub caption: String,
    pub poster_member_pubkey: [u8; PUBKEY_SIZE],
    pub poster_device_pubkey: [u8; PUBKEY_SIZE],
    pub created_at: u64,
    pub signature: [u8; 64],
}

#[derive(Debug)]
pub enum Error {
    Keystore(keystore::Error),
    Store(crate::store::Error),
    Malformed(String),
    TooLong(TooLong),
    BadSignature,
    ActorNotEnrolled(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Keystore(e) => write!(f, "keystore error: {e}"),
            Error::Store(e) => write!(f, "store error: {e}"),
            Error::Malformed(m) => write!(f, "malformed: {m}"),
            Error::TooLong(e) => e.fmt(f),
            Error::BadSignature => write!(f, "signature does not verify"),
            Error::ActorNotEnrolled(m) => write!(f, "acting device not enrolled/trusted: {m}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Keystore(e) => Some(e),
            Error::Store(e) => Some(e),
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
impl From<TooLong> for Error {
    fn from(e: TooLong) -> Self { Error::TooLong(e) }
}

pub type Result<T> = std::result::Result<T, Error>;

impl From<Error> for Rejection {
    fn from(e: Error) -> Self {
        match e {
            Error::TooLong(e) => Rejection::TooLong(e),
            other => Rejection::record(other),
        }
    }
}

fn malformed(msg: &str) -> Error {
    Error::Malformed(msg.to_string())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn decode_hex32(field: &str, name: &str) -> Result<[u8; 32]> {
    if field.len() != 64 || !field.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(malformed(&format!("{name} is not 32 bytes of hex")));
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&field[i * 2..i * 2 + 2], 16)
            .map_err(|_| malformed(&format!("{name} is not valid hex")))?;
    }
    Ok(out)
}

fn decode_hex16(field: &str, name: &str) -> Result<[u8; POST_ID_SIZE]> {
    if field.len() != POST_ID_SIZE * 2 || !field.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(malformed(&format!("{name} is not 16 bytes of hex")));
    }
    let mut out = [0u8; POST_ID_SIZE];
    for i in 0..POST_ID_SIZE {
        out[i] = u8::from_str_radix(&field[i * 2..i * 2 + 2], 16)
            .map_err(|_| malformed(&format!("{name} is not valid hex")))?;
    }
    Ok(out)
}

fn decode_sig(field: &str) -> Result<[u8; 64]> {
    if field.len() != 128 || !field.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(malformed("signature is not 64 bytes of hex"));
    }
    let mut out = [0u8; 64];
    for i in 0..64 {
        out[i] = u8::from_str_radix(&field[i * 2..i * 2 + 2], 16)
            .map_err(|_| malformed("signature is not valid hex"))?;
    }
    Ok(out)
}

fn put_lp(h: &mut Sha256, bytes: &[u8]) {
    h.update((bytes.len() as u32).to_le_bytes());
    h.update(bytes);
}

fn put_str(h: &mut Sha256, s: &str) {
    put_lp(h, s.as_bytes());
}

/// Derived post id: first 16 bytes of
/// `SHA256("TWPOSTID\0" || blob_id raw 32)`.
pub fn derive_post_id(blob_id: &[u8; 32]) -> [u8; POST_ID_SIZE] {
    let mut h = Sha256::new();
    h.update(POST_ID_DOMAIN);
    h.update(blob_id);
    let digest: [u8; 32] = h.finalize().into();
    let mut out = [0u8; POST_ID_SIZE];
    out.copy_from_slice(&digest[..POST_ID_SIZE]);
    out
}

/// Signing digest: `SHA256("TWPOST\0" || blob_id raw 32 || post_id raw 16
/// || poster_member raw 32 || poster_device raw 32 || created_at u64 LE ||
/// caption lp)`. Signature excluded.
pub fn photo_post_digest(record: &PhotoPostRecord) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(PHOTO_POST_DOMAIN);
    h.update(record.blob_id);
    h.update(record.post_id);
    h.update(record.poster_member_pubkey);
    h.update(record.poster_device_pubkey);
    h.update(record.created_at.to_le_bytes());
    put_str(&mut h, &record.caption);
    h.finalize().into()
}

pub fn photo_post_payload_json(record: &PhotoPostRecord) -> Vec<u8> {
    json!({
        "post_id": hex(&record.post_id),
        "blob_id": hex(&record.blob_id),
        "caption": record.caption,
        "poster_member_pubkey": hex(&record.poster_member_pubkey),
        "poster_device_pubkey": hex(&record.poster_device_pubkey),
        "created_at": record.created_at,
        "signature": hex(&record.signature),
    })
    .to_string()
    .into_bytes()
}

pub fn parse_photo_post_payload(payload: &[u8]) -> Result<PhotoPostRecord> {
    let v: Value = serde_json::from_slice(payload)
        .map_err(|e| malformed(&format!("post payload is not JSON: {e}")))?;
    let post_id_hex = v
        .get("post_id")
        .and_then(|x| x.as_str())
        .ok_or_else(|| malformed("post missing post_id field"))?;
    let blob_id_hex = v
        .get("blob_id")
        .and_then(|x| x.as_str())
        .ok_or_else(|| malformed("post missing blob_id field"))?;
    let caption = v
        .get("caption")
        .and_then(|x| x.as_str())
        .ok_or_else(|| malformed("post missing caption field"))?;
    CAPTION.check(caption)?;
    let member_hex = v
        .get("poster_member_pubkey")
        .and_then(|x| x.as_str())
        .ok_or_else(|| malformed("post missing poster_member_pubkey field"))?;
    let device_hex = v
        .get("poster_device_pubkey")
        .and_then(|x| x.as_str())
        .ok_or_else(|| malformed("post missing poster_device_pubkey field"))?;
    let created_at = v
        .get("created_at")
        .and_then(|x| x.as_u64())
        .ok_or_else(|| malformed("post missing created_at field"))?;
    let sig_hex = v
        .get("signature")
        .and_then(|x| x.as_str())
        .ok_or_else(|| malformed("post missing signature field"))?;
    let blob_id = decode_hex32(blob_id_hex, "blob_id")?;
    let post_id = decode_hex16(post_id_hex, "post_id")?;
    if post_id != derive_post_id(&blob_id) {
        return Err(malformed("post_id does not match derived post_id for blob_id"));
    }
    Ok(PhotoPostRecord {
        post_id,
        blob_id,
        caption: caption.to_string(),
        poster_member_pubkey: decode_hex32(member_hex, "poster_member_pubkey")?,
        poster_device_pubkey: decode_hex32(device_hex, "poster_device_pubkey")?,
        created_at,
        signature: decode_sig(sig_hex)?,
    })
}

fn verify_digest_signature(
    pubkey: &[u8; PUBKEY_SIZE],
    digest: &[u8; 32],
    signature: &[u8; 64],
) -> Result<()> {
    let verifying_key = VerifyingKey::from_bytes(pubkey)
        .map_err(|e| malformed(&format!("signer public key is invalid: {e}")))?;
    verifying_key
        .verify(digest, &Signature::from_bytes(signature))
        .map_err(|_| Error::BadSignature)
}

#[cfg(test)]
fn sign_digest_with(signing: &SigningKey, digest: &[u8; 32]) -> [u8; 64] {
    signing.sign(digest).to_bytes()
}

#[cfg(test)]
fn device_signing(actor: &MemberKeystore, label: &str) -> Result<SigningKey> {
    let ks = actor
        .device_keystore(label)
        .ok_or_else(|| malformed(&format!("no device key labelled {label:?}")))?;
    let secret = ks.get_private_key()?;
    SigningKey::from_keypair_bytes(&secret)
        .map_err(|e| malformed(&format!("device secret invalid: {e}")))
}

#[cfg(test)]
/// Build one signed photo-post envelope.
pub fn build_photo_post_envelope(
    actor: &MemberKeystore,
    device_label: &str,
    blob_id: [u8; 32],
    caption: &str,
    created_at: u64,
) -> Result<Envelope> {
    let poster_member_pubkey = actor.member_public_key()?;
    let device_signing = device_signing(actor, device_label)?;
    build_photo_post_envelope_with_keys(
        &poster_member_pubkey,
        &device_signing,
        blob_id,
        caption,
        created_at,
    )
}

#[cfg(test)]
pub fn build_photo_post_envelope_with_keys(
    poster_member_pubkey: &[u8; PUBKEY_SIZE],
    device_signing: &SigningKey,
    blob_id: [u8; 32],
    caption: &str,
    created_at: u64,
) -> Result<Envelope> {
    CAPTION.check(caption)?;
    let poster_device_pubkey = device_signing.verifying_key().to_bytes();
    let post_id = derive_post_id(&blob_id);
    let mut record = PhotoPostRecord {
        post_id,
        blob_id,
        caption: caption.to_string(),
        poster_member_pubkey: *poster_member_pubkey,
        poster_device_pubkey,
        created_at,
        signature: [0u8; 64],
    };
    let digest = photo_post_digest(&record);
    record.signature = sign_digest_with(device_signing, &digest);
    let payload = photo_post_payload_json(&record);
    let mut envelope = Envelope {
        header: Some(EnvelopeHeader {
            version: 1,
            content_type: CONTENT_PHOTO_POST,
            schema_version: 1,
            timestamp: created_at,
            sender_pubkey: poster_device_pubkey.to_vec(),
            recipients_pubkey: Vec::new(),
            group_id: Vec::new(),
        }),
        payload_nonce: vec![0u8; 24],
        ephemeral_pubkey: poster_device_pubkey.to_vec(),
        payload_ciphertext: payload,
        keywraps: Vec::new(),
        signature: Vec::new(),
    };
    let envelope_digest = validation::compute_envelope_signing_digest(&envelope)
        .ok_or_else(|| malformed("envelope signing digest cannot be computed"))?;
    envelope.signature = sign_digest_with(device_signing, &envelope_digest).to_vec();
    Ok(envelope)
}

pub fn verify_photo_post_envelope(
    store: &Store,
    envelope: &Envelope,
    now: u64,
) -> Result<PhotoPostRecord> {
    match verify_photo_post_envelope_inner(store, envelope, now) {
        Ok(record) => Ok(record),
        Err(e) => {
            let sender = envelope
                .header
                .as_ref()
                .map(|h| hex(&h.sender_pubkey))
                .unwrap_or_else(|| "none".to_string());
            eprintln!("photo_posts: rejected post sender={sender}: {e}");
            Err(e)
        }
    }
}

fn verify_photo_post_envelope_inner(
    store: &Store,
    envelope: &Envelope,
    now: u64,
) -> Result<PhotoPostRecord> {
    let header = envelope
        .header
        .as_ref()
        .ok_or_else(|| malformed("post envelope has no header"))?;
    if header.content_type != CONTENT_PHOTO_POST {
        return Err(malformed("content type is not a photo post"));
    }
    let record = parse_photo_post_payload(&envelope.payload_ciphertext)?;
    if header.sender_pubkey != record.poster_device_pubkey.as_slice() {
        return Err(malformed("header sender is not the post's poster device"));
    }
    if !header.recipients_pubkey.is_empty() || !header.group_id.is_empty() {
        return Err(malformed("post envelope must not name recipients or a group"));
    }
    if !envelope.keywraps.is_empty() {
        return Err(malformed("post envelope must not carry key wraps"));
    }
    if header.timestamp != record.created_at {
        return Err(malformed(
            "header timestamp is not the post's created_at",
        ));
    }
    if !validation::verify_envelope_signature(envelope) {
        return Err(Error::BadSignature);
    }
    let digest = photo_post_digest(&record);
    verify_digest_signature(
        &record.poster_device_pubkey,
        &digest,
        &record.signature,
    )?;
    store
        .check_actor_for(
            &record.poster_member_pubkey,
            &record.poster_device_pubkey,
            CONTENT_PHOTO_POST,
            crate::webpass::signed_at(envelope),
            now,
        )
        .map_err(|e| Error::ActorNotEnrolled(crate::store::actor_gate_message(e)))?;
    // Blob checks: must exist, be live, be a photo, and belong
    // to the poster (only own photo may be posted).
    let blob = store.blob_get(&record.blob_id)?.ok_or_else(|| {
        malformed(&format!(
            "blob {} not found",
            hex(&record.blob_id)
        ))
    })?;
    if blob.deleted {
        return Err(malformed(&format!(
            "blob {} is tombstoned",
            hex(&record.blob_id)
        )));
    }
    if blob.kind != "photo" {
        return Err(malformed(&format!(
            "blob {} kind is not photo",
            hex(&record.blob_id)
        )));
    }
    if blob.sender_member_pubkey != record.poster_member_pubkey.as_slice() {
        return Err(malformed(&format!(
            "poster member={} is not blob sender member={}",
            hex(&record.poster_member_pubkey),
            hex(&blob.sender_member_pubkey)
        )));
    }
    Ok(record)
}

/// A photo put on the wall by its owner (`CONTENT_PHOTO_POST`).
pub struct PostKind;

impl ContentKind for PostKind {
    fn rules(&self) -> &'static Rules {
        &Rules {
            content_type: CONTENT_PHOTO_POST,
            name: "photo post",
            title: "Photo post",
            author: "Photo post poster",
            table: Some(ReadTable {
                name: "photo_posts",
                project: Store::photo_posts_project_pending,
                current_only: true,
            }),
            house_only: false,
            members_may_submit: true,
            guests_may_submit: true,
            guests_may_read: true,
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
        let record = verify_photo_post_envelope(store, envelope, now).map_err(Rejection::from)?;
        Ok(Sound::by(record.poster_member_pubkey))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keystore::MemberKeystore;
    use crate::proto::{BlobAnnouncement, BlobKeyWrap};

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

    fn make_photo_blob(
        store: &Store,
        sender: &MemberKeystore,
        ciphertext: &[u8],
        created_at: u64,
    ) -> [u8; 32] {
        let blob_id: [u8; 32] = Sha256::digest(ciphertext).into();
        let member_pk = sender.member_public_key().unwrap();
        let device_pk = sender.device_public_key("phone").unwrap();
        let record = BlobAnnouncement {
            blob_id: blob_id.to_vec(),
            size: ciphertext.len() as u64,
            kind: "photo".to_string(),
            filename: "cat.jpg".to_string(),
            sender_member_pubkey: member_pk.to_vec(),
            sender_device_pubkey: device_pk.to_vec(),
            created_at,
            updated_at: created_at,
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
        };
        let envelope = crate::blobs::build_blob_envelope(sender, "phone", &record).unwrap();
        store
            .gossip_store_save_envelope(&envelope, u64::MAX / 2)
            .unwrap();
        store.blobs_project_pending().unwrap();
        blob_id
    }

    fn tombstone_blob(store: &Store, sender: &MemberKeystore, blob_id: [u8; 32], at: u64) {
        let member_pk = sender.member_public_key().unwrap();
        let device_pk = sender.device_public_key("phone").unwrap();
        let record = BlobAnnouncement {
            blob_id: blob_id.to_vec(),
            size: 3,
            kind: "photo".to_string(),
            filename: "cat.jpg".to_string(),
            sender_member_pubkey: member_pk.to_vec(),
            sender_device_pubkey: device_pk.to_vec(),
            created_at: at - 100,
            updated_at: at,
            deleted: true,
            group_id: Vec::new(),
            session_id: Vec::new(),
            key_wraps: Vec::new(),
            signature: Vec::new(),
            actor_member_pubkey: Vec::new(),
            actor_device_pubkey: Vec::new(),
            library: false,
        };
        let envelope = crate::blobs::build_blob_envelope(sender, "phone", &record).unwrap();
        store
            .gossip_store_save_envelope(&envelope, u64::MAX / 2)
            .unwrap();
        store.blobs_project_pending().unwrap();
    }

    #[test]
    fn content_type_is_184() {
        assert_eq!(CONTENT_PHOTO_POST, 184);
    }

    #[test]
    fn build_verify_round_trip() {
        let store = test_store();
        let alice = make_member(&store, "Alice");
        let blob_id = make_photo_blob(&store, &alice, b"ciphertext-1", 1_700_000_050);
        let env = build_photo_post_envelope(&alice, "phone", blob_id, "hello wall", 1_700_000_100).unwrap();
        assert_eq!(env.header.as_ref().unwrap().content_type, CONTENT_PHOTO_POST);
        let rec = verify_photo_post_envelope(&store, &env, 1_700_000_200).unwrap();
        assert_eq!(rec.caption, "hello wall");
        assert_eq!(rec.blob_id, blob_id);
        assert_eq!(rec.post_id, derive_post_id(&blob_id));
        // Known-answer: derived id is first 16 of SHA256(TWPOSTID\0||blob)
        let mut h = Sha256::new();
        h.update(b"TWPOSTID\0");
        h.update(blob_id);
        let d: [u8; 32] = h.finalize().into();
        assert_eq!(&rec.post_id[..], &d[..16]);
    }

    #[test]
    fn tampered_caption_fails() {
        let store = test_store();
        let alice = make_member(&store, "Alice");
        let blob_id = make_photo_blob(&store, &alice, b"ciphertext-2", 1_700_000_050);
        let mut env = build_photo_post_envelope(&alice, "phone", blob_id, "original", 1_700_000_100).unwrap();
        // Tamper caption in payload without re-signing record.
        let mut rec = parse_photo_post_payload(&env.payload_ciphertext).unwrap();
        rec.caption = "tampered".to_string();
        env.payload_ciphertext = photo_post_payload_json(&rec);
        let err = verify_photo_post_envelope(&store, &env, 1_700_000_200).unwrap_err();
        assert!(matches!(err, Error::BadSignature), "got {err}");
    }

    #[test]
    fn wrong_post_id_rejected() {
        let store = test_store();
        let alice = make_member(&store, "Alice");
        let blob_id = make_photo_blob(&store, &alice, b"ciphertext-3", 1_700_000_050);
        let mut env = build_photo_post_envelope(&alice, "phone", blob_id, "hi", 1_700_000_100).unwrap();
        let mut rec = parse_photo_post_payload(&env.payload_ciphertext).unwrap();
        rec.post_id = [0xFFu8; POST_ID_SIZE];
        // Re-sign record + envelope so only post_id check can fail.
        let secret = alice.device_keystore("phone").unwrap().get_private_key().unwrap();
        let signing = SigningKey::from_keypair_bytes(&secret).unwrap();
        let digest = photo_post_digest(&rec);
        rec.signature = signing.sign(&digest).to_bytes();
        env.payload_ciphertext = photo_post_payload_json(&rec);
        env.signature = Vec::new();
        let edigest = validation::compute_envelope_signing_digest(&env).unwrap();
        env.signature = signing.sign(&edigest).to_bytes().to_vec();
        assert!(verify_photo_post_envelope(&store, &env, 1_700_000_200).is_err());
    }

    #[test]
    fn post_for_other_members_blob_rejected() {
        let store = test_store();
        let alice = make_member(&store, "Alice");
        let bob = make_member(&store, "Bob");
        let blob_id = make_photo_blob(&store, &alice, b"ciphertext-4", 1_700_000_050);
        let env = build_photo_post_envelope(&bob, "phone", blob_id, "not mine", 1_700_000_100).unwrap();
        assert!(verify_photo_post_envelope(&store, &env, 1_700_000_200).is_err());
    }

    #[test]
    fn post_for_unknown_blob_rejected() {
        let store = test_store();
        let alice = make_member(&store, "Alice");
        let env = build_photo_post_envelope(&alice, "phone", [42u8; 32], "ghost", 1_700_000_100).unwrap();
        assert!(verify_photo_post_envelope(&store, &env, 1_700_000_200).is_err());
    }

    #[test]
    fn post_for_tombstoned_blob_rejected() {
        let store = test_store();
        let alice = make_member(&store, "Alice");
        let blob_id = make_photo_blob(&store, &alice, b"ciphertext-6", 1_700_000_050);
        tombstone_blob(&store, &alice, blob_id, 1_700_000_080);
        let env = build_photo_post_envelope(&alice, "phone", blob_id, "late", 1_700_000_100).unwrap();
        assert!(verify_photo_post_envelope(&store, &env, 1_700_000_200).is_err());
    }

    #[test]
    fn empty_caption_accepted() {
        let store = test_store();
        let alice = make_member(&store, "Alice");
        let blob_id = make_photo_blob(&store, &alice, b"ciphertext-7", 1_700_000_050);
        let env = build_photo_post_envelope(&alice, "phone", blob_id, "", 1_700_000_100).unwrap();
        let rec = verify_photo_post_envelope(&store, &env, 1_700_000_200).unwrap();
        assert_eq!(rec.caption, "");
    }

    #[test]
    fn caption_length_boundaries() {
        let store = test_store();
        let alice = make_member(&store, "Alice");
        let blob_id = make_photo_blob(&store, &alice, b"ciphertext-8", 1_700_000_050);
        let ok_caption = "a".repeat(2_000);
        let env = build_photo_post_envelope(&alice, "phone", blob_id, &ok_caption, 1_700_000_100).unwrap();
        assert!(verify_photo_post_envelope(&store, &env, 1_700_000_200).is_ok());
        let too_long = "a".repeat(2_001);
        assert!(build_photo_post_envelope(&alice, "phone", blob_id, &too_long, 1_700_000_100).is_err());
        // Also via parse path: hand-built payload with 2001 bytes rejected.
        let mut rec = parse_photo_post_payload(&env.payload_ciphertext).unwrap();
        rec.caption = too_long;
        assert!(parse_photo_post_payload(&photo_post_payload_json(&rec)).is_err());
    }

    #[test]
    fn store_fold_replace_and_query() {
        let store = test_store();
        let alice = make_member(&store, "Alice");
        let bob = make_member(&store, "Bob");
        // Two photo blobs: legacy (no post) and posted.
        let legacy_blob = make_photo_blob(&store, &alice, b"legacy-photo-bytes", 1_700_000_300);
        let posted_blob = make_photo_blob(&store, &alice, b"posted-photo-bytes!", 1_700_000_100);
        // Comment on posted blob (2 comments) via photocomments.
        for (i, text) in ["c1", "c2"].iter().enumerate() {
            let mut cid = [0u8; crate::photocomments::COMMENT_ID_SIZE];
            cid[0] = (i + 1) as u8;
            let cenv = crate::photocomments::build_photo_comment_envelope(
                &bob, "phone", posted_blob, cid, text, 1_700_000_150,
            ).unwrap();
            store.gossip_store_save_envelope(&cenv, u64::MAX / 2).unwrap();
        }
        store.photo_comments_project_pending().unwrap();

        let save_post = |env: &Envelope| store.gossip_store_save_envelope(env, u64::MAX / 2).unwrap();
        // First post at t=200, then later replaces, older does not.
        let p1 = build_photo_post_envelope(&alice, "phone", posted_blob, "first caption", 1_700_000_200).unwrap();
        verify_photo_post_envelope(&store, &p1, 1_700_000_400).unwrap();
        save_post(&p1);
        store.photo_posts_project_pending().unwrap();
        let rows = store.photo_posts_list().unwrap();
        let row = rows.iter().find(|r| r.blob_id == posted_blob.to_vec()).unwrap();
        assert_eq!(row.caption, "first caption");
        assert_eq!(row.created_at, 1_700_000_200);

        let p2 = build_photo_post_envelope(&alice, "phone", posted_blob, "second caption", 1_700_000_250).unwrap();
        save_post(&p2);
        store.photo_posts_project_pending().unwrap();
        let rows = store.photo_posts_list().unwrap();
        assert_eq!(rows.iter().find(|r| r.blob_id == posted_blob.to_vec()).unwrap().caption, "second caption");

        // Older re-issue does not replace.
        let p_old = build_photo_post_envelope(&alice, "phone", posted_blob, "old caption", 1_700_000_150).unwrap();
        save_post(&p_old);
        // Equal timestamp does not replace either.
        let p_eq = build_photo_post_envelope(&alice, "phone", posted_blob, "equal caption", 1_700_000_250).unwrap();
        save_post(&p_eq);
        store.photo_posts_project_pending().unwrap();
        let rows = store.photo_posts_list().unwrap();
        // Exactly one row per blob.
        assert_eq!(rows.iter().filter(|r| r.blob_id == posted_blob.to_vec()).count(), 1);
        assert_eq!(rows.iter().find(|r| r.blob_id == posted_blob.to_vec()).unwrap().caption, "second caption");

        // Query: legacy returns caption "" post_id None; posted returns its data.
        let list = store.photo_wall_posts().unwrap();
        assert_eq!(list.len(), 2);
        // Ordering: created_at desc = COALESCE(post, blob). legacy blob 300 > posted post 250, so legacy first.
        assert_eq!(list[0].blob_id, legacy_blob.to_vec());
        assert_eq!(list[1].blob_id, posted_blob.to_vec());
        let legacy = &list[0];
        assert!(legacy.post_id.is_none());
        assert_eq!(legacy.caption, "");
        assert_eq!(legacy.created_at, 1_700_000_300);
        assert_eq!(legacy.blob_created_at, 1_700_000_300);
        assert_eq!(legacy.comment_count, 0);
        let posted = &list[1];
        assert_eq!(posted.post_id.as_deref(), Some(&derive_post_id(&posted_blob)[..]));
        assert_eq!(posted.caption, "second caption");
        assert_eq!(posted.created_at, 1_700_000_250);
        assert_eq!(posted.blob_created_at, 1_700_000_100);
        assert_eq!(posted.comment_count, 2);
        assert_eq!(posted.kind, "photo");
        assert_eq!(posted.filename, "cat.jpg");
        // Poster falls back to blob sender for legacy, post poster for posted (same member here).
        assert_eq!(posted.poster_member_pubkey, alice.member_public_key().unwrap().to_vec());
    }

    #[test]
    fn query_ordering_tie_break_blob_id_desc() {
        let store = test_store();
        let alice = make_member(&store, "Alice");
        // Same blob_created_at for both, no posts => tie on created_at, blob_id desc.
        let b1 = make_photo_blob(&store, &alice, b"tie-one", 1_700_000_500);
        let b2 = make_photo_blob(&store, &alice, b"tie-two", 1_700_000_500);
        let list = store.photo_wall_posts().unwrap();
        assert_eq!(list.len(), 2);
        let mut expected = vec![b1.to_vec(), b2.to_vec()];
        expected.sort_by(|a, b| b.cmp(a));
        assert_eq!(list[0].blob_id, expected[0]);
        assert_eq!(list[1].blob_id, expected[1]);
    }
}
