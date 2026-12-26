//! Photo-wall comments on family blobs.
//!
//! A [`PhotoCommentRecord`] is a signed JSON object carried
//! in the clear as the payload of a `CONTENT_PHOTO_COMMENT`
//! envelope. The envelope header names the authoring device
//! and carries the comment clock (`created_at`); the JSON
//! body names the photo (`photo` blob id hex) and the text.
//! Append-only — every box converges on the same comment
//! stream per photo via the `photo_comments` projection.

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

/// `CONTENT_PHOTO_COMMENT`. Next free after `CONTENT_GAME_CHAT` (175).
pub const CONTENT_PHOTO_COMMENT: u32 = 176;

pub const PHOTO_COMMENT_DOMAIN: &[u8] = b"TWPHOTO\0";
pub const COMMENT_ID_SIZE: usize = 16;
pub const TEXT: TextLimit = TextLimit { what: "comment", longest: Length::Bytes(4_096) };

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhotoCommentRecord {
    pub photo_blob_id: [u8; 32],
    pub comment_id: [u8; COMMENT_ID_SIZE],
    pub text: String,
    pub actor_member_pubkey: [u8; PUBKEY_SIZE],
    pub actor_device_pubkey: [u8; PUBKEY_SIZE],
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

fn decode_hex16(field: &str, name: &str) -> Result<[u8; COMMENT_ID_SIZE]> {
    if field.len() != COMMENT_ID_SIZE * 2 || !field.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(malformed(&format!("{name} is not 16 bytes of hex")));
    }
    let mut out = [0u8; COMMENT_ID_SIZE];
    for i in 0..COMMENT_ID_SIZE {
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

/// Signing digest: `SHA256("TWPHOTO\0" || photo raw 32 || comment_id raw 16
/// || actor_member raw 32 || actor_device raw 32 || created_at u64 LE ||
/// text lp)`. Signature excluded.
pub fn photo_comment_digest(record: &PhotoCommentRecord) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(PHOTO_COMMENT_DOMAIN);
    h.update(record.photo_blob_id);
    h.update(record.comment_id);
    h.update(record.actor_member_pubkey);
    h.update(record.actor_device_pubkey);
    h.update(record.created_at.to_le_bytes());
    put_str(&mut h, &record.text);
    h.finalize().into()
}

pub fn photo_comment_payload_json(record: &PhotoCommentRecord) -> Vec<u8> {
    json!({
        "photo": hex(&record.photo_blob_id),
        "text": record.text,
        "comment_id": hex(&record.comment_id),
        "actor_member_pubkey": hex(&record.actor_member_pubkey),
        "actor_device_pubkey": hex(&record.actor_device_pubkey),
        "created_at": record.created_at,
        "signature": hex(&record.signature),
    })
    .to_string()
    .into_bytes()
}

pub fn parse_photo_comment_payload(payload: &[u8]) -> Result<PhotoCommentRecord> {
    let v: Value = serde_json::from_slice(payload)
        .map_err(|e| malformed(&format!("comment payload is not JSON: {e}")))?;
    let photo = v
        .get("photo")
        .and_then(|x| x.as_str())
        .ok_or_else(|| malformed("comment missing photo field"))?;
    let text = v
        .get("text")
        .and_then(|x| x.as_str())
        .ok_or_else(|| malformed("comment missing text field"))?;
    if text.is_empty() {
        return Err(malformed("comment text is empty"));
    }
    TEXT.check(text)?;
    let comment_id_hex = v
        .get("comment_id")
        .and_then(|x| x.as_str())
        .ok_or_else(|| malformed("comment missing comment_id field"))?;
    let member_hex = v
        .get("actor_member_pubkey")
        .and_then(|x| x.as_str())
        .ok_or_else(|| malformed("comment missing actor_member_pubkey field"))?;
    let device_hex = v
        .get("actor_device_pubkey")
        .and_then(|x| x.as_str())
        .ok_or_else(|| malformed("comment missing actor_device_pubkey field"))?;
    let created_at = v
        .get("created_at")
        .and_then(|x| x.as_u64())
        .ok_or_else(|| malformed("comment missing created_at field"))?;
    let sig_hex = v
        .get("signature")
        .and_then(|x| x.as_str())
        .ok_or_else(|| malformed("comment missing signature field"))?;
    Ok(PhotoCommentRecord {
        photo_blob_id: decode_hex32(photo, "photo")?,
        comment_id: decode_hex16(comment_id_hex, "comment_id")?,
        text: text.to_string(),
        actor_member_pubkey: decode_hex32(member_hex, "actor_member_pubkey")?,
        actor_device_pubkey: decode_hex32(device_hex, "actor_device_pubkey")?,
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
/// Build one signed photo-comment envelope.
pub fn build_photo_comment_envelope(
    actor: &MemberKeystore,
    device_label: &str,
    photo_blob_id: [u8; 32],
    comment_id: [u8; COMMENT_ID_SIZE],
    text: &str,
    created_at: u64,
) -> Result<Envelope> {
    let actor_member_pubkey = actor.member_public_key()?;
    let device_signing = device_signing(actor, device_label)?;
    build_photo_comment_envelope_with_keys(
        &actor_member_pubkey,
        &device_signing,
        photo_blob_id,
        comment_id,
        text,
        created_at,
    )
}

#[cfg(test)]
pub fn build_photo_comment_envelope_with_keys(
    actor_member_pubkey: &[u8; PUBKEY_SIZE],
    device_signing: &SigningKey,
    photo_blob_id: [u8; 32],
    comment_id: [u8; COMMENT_ID_SIZE],
    text: &str,
    created_at: u64,
) -> Result<Envelope> {
    if text.is_empty() {
        return Err(malformed("comment text is empty"));
    }
    TEXT.check(text)?;
    let actor_device_pubkey = device_signing.verifying_key().to_bytes();
    let mut record = PhotoCommentRecord {
        photo_blob_id,
        comment_id,
        text: text.to_string(),
        actor_member_pubkey: *actor_member_pubkey,
        actor_device_pubkey,
        created_at,
        signature: [0u8; 64],
    };
    let digest = photo_comment_digest(&record);
    record.signature = sign_digest_with(device_signing, &digest);
    let payload = photo_comment_payload_json(&record);
    let mut envelope = Envelope {
        header: Some(EnvelopeHeader {
            version: 1,
            content_type: CONTENT_PHOTO_COMMENT,
            schema_version: 1,
            timestamp: created_at,
            sender_pubkey: actor_device_pubkey.to_vec(),
            recipients_pubkey: Vec::new(),
            group_id: Vec::new(),
        }),
        payload_nonce: vec![0u8; 24],
        ephemeral_pubkey: actor_device_pubkey.to_vec(),
        payload_ciphertext: payload,
        keywraps: Vec::new(),
        signature: Vec::new(),
    };
    let envelope_digest = validation::compute_envelope_signing_digest(&envelope)
        .ok_or_else(|| malformed("envelope signing digest cannot be computed"))?;
    envelope.signature = sign_digest_with(device_signing, &envelope_digest).to_vec();
    Ok(envelope)
}

pub fn verify_photo_comment_envelope(
    store: &Store,
    envelope: &Envelope,
    now: u64,
) -> Result<PhotoCommentRecord> {
    match verify_photo_comment_envelope_inner(store, envelope, now) {
        Ok(record) => Ok(record),
        Err(e) => {
            let sender = envelope
                .header
                .as_ref()
                .map(|h| hex(&h.sender_pubkey))
                .unwrap_or_else(|| "none".to_string());
            eprintln!("photo_comments: rejected comment sender={sender}: {e}");
            Err(e)
        }
    }
}

fn verify_photo_comment_envelope_inner(
    store: &Store,
    envelope: &Envelope,
    now: u64,
) -> Result<PhotoCommentRecord> {
    let header = envelope
        .header
        .as_ref()
        .ok_or_else(|| malformed("comment envelope has no header"))?;
    if header.content_type != CONTENT_PHOTO_COMMENT {
        return Err(malformed("content type is not a photo comment"));
    }
    let record = parse_photo_comment_payload(&envelope.payload_ciphertext)?;
    if header.sender_pubkey != record.actor_device_pubkey.as_slice() {
        return Err(malformed("header sender is not the comment's actor device"));
    }
    if !header.recipients_pubkey.is_empty() || !header.group_id.is_empty() {
        return Err(malformed("comment envelope must not name recipients or a group"));
    }
    if !envelope.keywraps.is_empty() {
        return Err(malformed("comment envelope must not carry key wraps"));
    }
    if header.timestamp != record.created_at {
        return Err(malformed(
            "header timestamp is not the comment's created_at",
        ));
    }
    if !validation::verify_envelope_signature(envelope) {
        return Err(Error::BadSignature);
    }
    let digest = photo_comment_digest(&record);
    verify_digest_signature(
        &record.actor_device_pubkey,
        &digest,
        &record.signature,
    )?;
    store
        .check_actor_for(
            &record.actor_member_pubkey,
            &record.actor_device_pubkey,
            CONTENT_PHOTO_COMMENT,
            crate::webpass::signed_at(envelope),
            now,
        )
        .map_err(|e| Error::ActorNotEnrolled(crate::store::actor_gate_message(e)))?;
    Ok(record)
}

/// A comment on a photo (`CONTENT_PHOTO_COMMENT`).
pub struct CommentKind;

impl ContentKind for CommentKind {
    fn rules(&self) -> &'static Rules {
        &Rules {
            content_type: CONTENT_PHOTO_COMMENT,
            name: "photo comment",
            title: "Photo comment",
            author: "Photo comment actor",
            table: Some(ReadTable {
                name: "photo_comments",
                project: Store::photo_comments_project_pending,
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
        let record = verify_photo_comment_envelope(store, envelope, now).map_err(Rejection::from)?;
        Ok(Sound::by(record.actor_member_pubkey))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keystore::MemberKeystore;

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

    #[test]
    fn content_type_is_176() {
        assert_eq!(CONTENT_PHOTO_COMMENT, 176);
    }

    #[test]
    fn post_fold_fetch_order_and_broadcast() {
        let store = test_store();
        let alice = make_member(&store, "Alice");
        let bob = make_member(&store, "Bob");
        let photo = [9u8; 32];
        let save = |env: &Envelope| store.gossip_store_save_envelope(env, u64::MAX / 2).unwrap();
        for (who, id_byte, text, at) in [
            (&alice, 1u8, "first", 1_700_000_100u64),
            (&bob, 2u8, "second", 1_700_000_200u64),
            (&alice, 3u8, "third", 1_700_000_300u64),
        ] {
            let mut comment_id = [0u8; COMMENT_ID_SIZE];
            comment_id[0] = id_byte;
            let env = build_photo_comment_envelope(who, "phone", photo, comment_id, text, at).unwrap();
            verify_photo_comment_envelope(&store, &env, 1_700_000_400).unwrap();
            save(&env);
        }
        let rows = store.photo_comments_for_blob(&photo, 0).unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].text, "first");
        assert_eq!(rows[1].text, "second");
        assert_eq!(rows[2].text, "third");
        let recent = store
            .gossip_store_fetch_recent_envelopes_by_type(CONTENT_PHOTO_COMMENT, 10)
            .unwrap();
        assert_eq!(recent.len(), 3);
    }

    #[test]
    fn malformed_payload_is_rejected_and_logged() {
        let store = test_store();
        let alice = make_member(&store, "Alice");
        let mut env = build_photo_comment_envelope(
            &alice,
            "phone",
            [1u8; 32],
            [2u8; COMMENT_ID_SIZE],
            "hi",
            1_700_000_100,
        )
        .unwrap();
        env.payload_ciphertext = br#"{"photo":"not-hex","text":"x"}"#.to_vec();
        let err = verify_photo_comment_envelope(&store, &env, 1_700_000_200).unwrap_err();
        assert!(matches!(err, Error::Malformed(_)), "got {err}");
        env = build_photo_comment_envelope(
            &alice,
            "phone",
            [1u8; 32],
            [2u8; COMMENT_ID_SIZE],
            "hi",
            1_700_000_100,
        )
        .unwrap();
        env.payload_ciphertext = b"not json at all".to_vec();
        assert!(verify_photo_comment_envelope(&store, &env, 1_700_000_200).is_err());
    }
}