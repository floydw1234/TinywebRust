//! Group calls: the roster notes behind a group call — and
//! behind the game room's standing voice lobby, which is a
//! group call anchored to the bulletin group.
//!
//! A [`GroupCallNote`] (content type 173, TWGCALL) announces
//! a call's life: "started" (with a fresh group call id),
//! "joined", "left", and "ended" (carrying the peak
//! participant count and the duration). The notes ride
//! `/content/submit` and are read back through
//! `/content/recent`; the apps fold them into the roster.
//! Signed, NOT encrypted — the events/reactions precedent.
//! Unlike the other record types the envelope header names
//! the conversation group the call belongs to.

use std::fmt;

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
#[cfg(test)]
use ed25519_dalek::{Signer, SigningKey};
use prost::Message as _;
use sha2::{Digest, Sha256};

use crate::content::{ContentKind, Rejection, Rules, Sound};
use crate::keystore;
#[cfg(test)]
use crate::keystore::MemberKeystore;
use crate::proto::{Envelope, GroupCallNote};
#[cfg(test)]
use crate::proto::EnvelopeHeader;
use crate::store::{Store, PUBKEY_SIZE};
use crate::validation;

/// `CONTENT_GROUP_CALL_NOTE` (`envelope.proto`). Allocated
/// after `CONTENT_MISSED_CALL_NOTE` (172); pinned by test.
pub const CONTENT_GROUP_CALL_NOTE: u32 = 173;

/// Domain separator for the group-call-note signing digest.
pub const GROUP_CALL_DOMAIN: &[u8] = b"TWGCALL\0";

/// `group_id` / `group_call_id` length in bytes.
pub const ID_SIZE: usize = 16;

/// The note kinds that make up a call's life.
pub const NOTE_KINDS: [&str; 4] = ["started", "joined", "left", "ended"];

/// Error type for group-call-note operations.
#[derive(Debug)]
pub enum Error {
    Keystore(keystore::Error),
    Store(crate::store::Error),
    Malformed(String),
    BadSignature,
    ActorNotEnrolled(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Keystore(e) => write!(f, "keystore error: {e}"),
            Error::Store(e) => write!(f, "store error: {e}"),
            Error::Malformed(m) => write!(f, "malformed: {m}"),
            Error::BadSignature => write!(f, "signature does not verify"),
            Error::ActorNotEnrolled(m) => {
                write!(f, "acting device not enrolled/trusted: {m}")
            }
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
    fn from(e: keystore::Error) -> Self { Error::Keystore(e) }
}
impl From<crate::store::Error> for Error {
    fn from(e: crate::store::Error) -> Self { Error::Store(e) }
}

pub type Result<T> = std::result::Result<T, Error>;

fn malformed(msg: &str) -> Error { Error::Malformed(msg.to_string()) }
fn hex(bytes: &[u8]) -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() }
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

fn put_lp(h: &mut Sha256, bytes: &[u8]) {
    h.update((bytes.len() as u32).to_le_bytes());
    h.update(bytes);
}

fn put_str(h: &mut Sha256, s: &str) { put_lp(h, s.as_bytes()); }

/// The signing digest of a [`GroupCallNote`]:
/// `SHA256("TWGCALL\0" || fields 1-8 in order)`, signature
/// (9) excluded: 1 group_id raw, 2 group_call_id raw,
/// 3 kind lp, 4 actor_member raw 32, 5 actor_device raw 32,
/// 6 created_at u64 LE, 7 participant_count u32 LE,
/// 8 duration_seconds u64 LE. (lp = u32 LE length prefix.)
pub fn group_call_note_digest(note: &GroupCallNote) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(GROUP_CALL_DOMAIN);
    h.update(&note.group_id);
    h.update(&note.group_call_id);
    put_str(&mut h, &note.kind);
    h.update(&note.actor_member_pubkey);
    h.update(&note.actor_device_pubkey);
    h.update(note.created_at.to_le_bytes());
    h.update((note.participant_count as u32).to_le_bytes());
    h.update(note.duration_seconds.to_le_bytes());
    h.finalize().into()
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
/// Build one signed group-call-note envelope from the device
/// key `device_label` of member `actor`. The note's actor
/// fields are filled in from the keystore and the signature
/// is computed here. The envelope header names the note's
/// conversation group; the header timestamp is the note's
/// `created_at`.
pub fn build_group_call_note_envelope(
    actor: &MemberKeystore,
    device_label: &str,
    note: &GroupCallNote,
) -> Result<Envelope> {
    let actor_member_pubkey = actor.member_public_key()?;
    let device_signing = device_signing(actor, device_label)?;
    build_group_call_note_envelope_with_keys(&actor_member_pubkey, &device_signing, note)
}

#[cfg(test)]
/// [`build_group_call_note_envelope`] with the acting
/// member's pubkey and device signing key given directly.
pub fn build_group_call_note_envelope_with_keys(
    actor_member_pubkey: &[u8; PUBKEY_SIZE],
    device_signing: &SigningKey,
    note: &GroupCallNote,
) -> Result<Envelope> {
    let actor_device_pubkey = device_signing.verifying_key().to_bytes();
    let mut record = note.clone();
    record.actor_member_pubkey = actor_member_pubkey.to_vec();
    record.actor_device_pubkey = actor_device_pubkey.to_vec();
    let digest = group_call_note_digest(&record);
    record.signature = sign_digest_with(device_signing, &digest);
    let mut envelope = Envelope {
        header: Some(EnvelopeHeader {
            version: 1,
            content_type: CONTENT_GROUP_CALL_NOTE,
            schema_version: 1,
            timestamp: record.created_at,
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
    let digest = validation::compute_envelope_signing_digest(&envelope)
        .ok_or_else(|| malformed("envelope signing digest cannot be computed"))?;
    envelope.signature = sign_digest_with(device_signing, &digest);
    Ok(envelope)
}

/// Verify a group-call-note envelope for ingest (gossip) or
/// submission (API): structure, header/payload agreement, the
/// envelope signature, the note signature, and the acting
/// device's enrollment. Every rejection is logged with its
/// reason. Returns the parsed note.
pub fn verify_group_call_note_envelope(
    store: &Store,
    envelope: &Envelope,
    now: u64,
) -> Result<GroupCallNote> {
    match verify_group_call_note_envelope_inner(store, envelope, now) {
        Ok(note) => Ok(note),
        Err(e) => {
            let sender = envelope
                .header
                .as_ref()
                .map(|h| hex(&h.sender_pubkey))
                .unwrap_or_else(|| "none".to_string());
            eprintln!("groupcalls: rejected note sender={sender}: {e}");
            Err(e)
        }
    }
}

fn verify_group_call_note_envelope_inner(
    store: &Store,
    envelope: &Envelope,
    now: u64,
) -> Result<GroupCallNote> {
    let header = envelope
        .header
        .as_ref()
        .ok_or_else(|| malformed("group call note envelope has no header"))?;
    if header.content_type != CONTENT_GROUP_CALL_NOTE {
        return Err(malformed(&format!(
            "content type {} is not a group call note",
            header.content_type
        )));
    }
    let note = GroupCallNote::decode(envelope.payload_ciphertext.as_slice())
        .map_err(|e| malformed(&format!("group call note payload does not decode: {e}")))?;
    if note.group_id.len() != ID_SIZE {
        return Err(malformed("group_id is not 16 bytes"));
    }
    if note.group_call_id.len() != ID_SIZE {
        return Err(malformed("group_call_id is not 16 bytes"));
    }
    if !NOTE_KINDS.contains(&note.kind.as_str()) {
        return Err(malformed(&format!("unknown group call note kind {:?}", note.kind)));
    }
    if note.kind != "ended" && (note.participant_count != 0 || note.duration_seconds != 0) {
        return Err(malformed("participant count and duration belong to the ended note only"));
    }
    let actor_member = key_arg(&note.actor_member_pubkey, "actor_member_pubkey")?;
    let actor_device = key_arg(&note.actor_device_pubkey, "actor_device_pubkey")?;
    if note.signature.len() != 64 {
        return Err(malformed("signature is not 64 bytes"));
    }
    if header.sender_pubkey != note.actor_device_pubkey {
        return Err(malformed("header sender is not the note's actor device"));
    }
    if header.group_id != note.group_id {
        return Err(malformed("header group is not the note's group"));
    }
    if !header.recipients_pubkey.is_empty() {
        return Err(malformed("group call note envelope must not name recipients"));
    }
    if !envelope.keywraps.is_empty() {
        return Err(malformed("group call note envelope must not carry key wraps"));
    }
    if header.timestamp != note.created_at {
        return Err(malformed("header timestamp is not the note's created_at"));
    }
    if !validation::verify_envelope_signature(envelope) {
        return Err(Error::BadSignature);
    }
    let digest = group_call_note_digest(&note);
    verify_digest_signature(actor_device, &digest, &note.signature)?;
    store
        .check_actor(actor_member, actor_device, now)
        .map_err(|e| Error::ActorNotEnrolled(crate::store::actor_gate_message(e)))?;
    Ok(note)
}

/// One entry in a group call's life (`CONTENT_GROUP_CALL_NOTE`).
pub struct NoteKind;

impl ContentKind for NoteKind {
    fn rules(&self) -> &'static Rules {
        &Rules {
            content_type: CONTENT_GROUP_CALL_NOTE,
            name: "group call note",
            title: "Group call note",
            author: "Group call note actor",
            table: None,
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
        let record = verify_group_call_note_envelope(store, envelope, now).map_err(Rejection::record)?;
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

    fn started_note(created_at: u64) -> GroupCallNote {
        GroupCallNote {
            group_id: vec![7u8; 16],
            group_call_id: vec![9u8; 16],
            kind: "started".to_string(),
            actor_member_pubkey: Vec::new(),
            actor_device_pubkey: Vec::new(),
            created_at,
            participant_count: 0,
            duration_seconds: 0,
            signature: Vec::new(),
        }
    }

    #[test]
    fn content_type_is_173() {
        assert_eq!(CONTENT_GROUP_CALL_NOTE, 173);
    }

    #[test]
    fn digest_known_answers() {
        // Pinned byte-for-byte so the apps reproduce them
        // exactly: SHA256("TWGCALL\0" || group || call ||
        // lp(kind) || actor_member || actor_device ||
        // created LE || count u32 LE || duration LE).
        let started = GroupCallNote {
            group_id: (0u8..16).collect(),
            group_call_id: (16u8..32).collect(),
            kind: "started".to_string(),
            actor_member_pubkey: vec![0x11u8; 32],
            actor_device_pubkey: vec![0x22u8; 32],
            created_at: 1_700_000_000,
            participant_count: 0,
            duration_seconds: 0,
            signature: vec![0u8; 64],
        };
        assert_eq!(
            hex(&group_call_note_digest(&started)),
            "b9e2e5db09951cc7d0cd47a5dffbcc2506983c509854c3d1e3d6f8c09212da6a"
        );
        let ended = GroupCallNote {
            kind: "ended".to_string(),
            participant_count: 4,
            duration_seconds: 125,
            ..started.clone()
        };
        assert_eq!(
            hex(&group_call_note_digest(&ended)),
            "23f85e1b4775bb419010f38601383b2ba8091a85566a554d063ced98f27dcef5"
        );
    }

    #[test]
    fn build_and_verify_round_trip() {
        let store = test_store();
        let alice = make_member(&store, "Alice");
        let env = build_group_call_note_envelope(&alice, "phone", &started_note(1_700_000_100)).unwrap();
        let header = env.header.as_ref().unwrap();
        assert_eq!(header.content_type, CONTENT_GROUP_CALL_NOTE);
        assert_eq!(header.group_id, vec![7u8; 16]);
        let verified = verify_group_call_note_envelope(&store, &env, 1_700_000_300).unwrap();
        assert_eq!(verified.kind, "started");
        assert_eq!(verified.group_call_id, vec![9u8; 16]);
        // An ended note may carry the summary fields.
        let mut ended = started_note(1_700_000_200);
        ended.kind = "ended".to_string();
        ended.participant_count = 2;
        ended.duration_seconds = 95;
        let env = build_group_call_note_envelope(&alice, "phone", &ended).unwrap();
        let verified = verify_group_call_note_envelope(&store, &env, 1_700_000_300).unwrap();
        assert_eq!(verified.participant_count, 2);
        assert_eq!(verified.duration_seconds, 95);
    }

    #[test]
    fn summary_fields_on_a_started_note_are_rejected() {
        let store = test_store();
        let alice = make_member(&store, "Alice");
        let mut note = started_note(1_700_000_100);
        note.participant_count = 3;
        let env = build_group_call_note_envelope(&alice, "phone", &note).unwrap();
        assert!(verify_group_call_note_envelope(&store, &env, 1_700_000_200).is_err());
    }

    #[test]
    fn tampered_note_signature_is_rejected() {
        let store = test_store();
        let alice = make_member(&store, "Alice");
        let mut envelope = build_group_call_note_envelope(&alice, "phone", &started_note(1_700_000_100)).unwrap();
        let mut record = GroupCallNote::decode(envelope.payload_ciphertext.as_slice()).unwrap();
        record.signature[0] ^= 0xFF;
        envelope.payload_ciphertext = record.encode_to_vec();
        let device_secret = alice
            .device_keystore("phone")
            .unwrap()
            .get_private_key()
            .unwrap();
        let device_signing = SigningKey::from_keypair_bytes(&device_secret).unwrap();
        let digest = validation::compute_envelope_signing_digest(&envelope).unwrap();
        envelope.signature = device_signing.sign(&digest).to_bytes().to_vec();
        let err = verify_group_call_note_envelope(&store, &envelope, 1_700_000_200).unwrap_err();
        assert!(matches!(err, Error::BadSignature), "got {err}");
    }
}
