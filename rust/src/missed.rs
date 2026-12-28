//! Missed-call notes: a sticky note in the callee's room.
//!
//! When a call is missed, the caller leaves one
//! [`MissedCallNote`] record addressed to the callee. The
//! caller may attach a voice note (blob id + duration +
//! format); a note with no voice fields is a plain
//! missed-call note and is equally valid.
//!
//! A note is a first-class content type: one record carried
//! in the clear as the payload of a
//! `CONTENT_MISSED_CALL_NOTE` envelope and signed by the
//! calling member's device key. Signed, NOT encrypted —
//! exactly the reactions (type 163) precedent. Unlike
//! versioned records (reactions, watch) there is no version
//! rule: every missed call is a distinct note, read back by
//! the callee newest first (`GET /missed-notes`).

pub(crate) mod routes;
pub(crate) mod tables;

use std::fmt;

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
#[cfg(test)]
use ed25519_dalek::{Signer, SigningKey};
use prost::Message as _;
use sha2::{Digest, Sha256};

use crate::content::{ContentKind, ReadTable, Rejection, Rules, Sound};
use crate::keystore;
#[cfg(test)]
use crate::keystore::MemberKeystore;
use crate::proto::{Envelope, MissedCallNote};
#[cfg(test)]
use crate::proto::EnvelopeHeader;
use crate::store::{Store, PUBKEY_SIZE};
use crate::validation;

/// `CONTENT_MISSED_CALL_NOTE` (`envelope.proto`). Next free
/// after `CONTENT_COUCH_CHAT` (171); pinned by test.
pub const CONTENT_MISSED_CALL_NOTE: u32 = 172;

/// Domain separator for the missed-note signing digest.
pub const MISSED_NOTE_DOMAIN: &[u8] = b"TWMISS\0";

/// `call_id` length in bytes.
pub const CALL_ID_SIZE: usize = 16;
/// `voice_blob_id` length in bytes when a voice note is attached.
pub const VOICE_BLOB_ID_SIZE: usize = 32;

/// Error type for missed-note operations.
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

/// The signing digest of a [`MissedCallNote`] record:
/// `SHA256("TWMISS\0" || fields 1-8 in order)`, signature (9)
/// excluded:
/// 1 call_id raw, 2 caller_member raw 32,
/// 3 caller_device raw 32, 4 callee_member raw 32,
/// 5 created_at u64 LE, 6 voice_blob_id lp,
/// 7 voice_duration_seconds u64 LE, 8 voice_format lp.
/// (lp = u32 LE length prefix + bytes.)
pub fn missed_note_digest(note: &MissedCallNote) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(MISSED_NOTE_DOMAIN);
    h.update(&note.call_id);
    h.update(&note.caller_member_pubkey);
    h.update(&note.caller_device_pubkey);
    h.update(&note.callee_member_pubkey);
    h.update(note.created_at.to_le_bytes());
    put_lp(&mut h, &note.voice_blob_id);
    h.update(note.voice_duration_seconds.to_le_bytes());
    put_str(&mut h, &note.voice_format);
    h.finalize().into()
}

#[cfg(test)]
fn build_envelope(
    created_at: u64,
    device_pk: [u8; 32],
    signing: &SigningKey,
    payload: Vec<u8>,
) -> Result<Envelope> {
    let mut envelope = Envelope {
        header: Some(EnvelopeHeader {
            version: 1,
            content_type: CONTENT_MISSED_CALL_NOTE,
            schema_version: 1,
            timestamp: created_at,
            sender_pubkey: device_pk.to_vec(),
            recipients_pubkey: Vec::new(),
            group_id: Vec::new(),
        }),
        payload_nonce: vec![0u8; 24],
        ephemeral_pubkey: device_pk.to_vec(),
        payload_ciphertext: payload,
        keywraps: Vec::new(),
        signature: Vec::new(),
    };
    let digest = validation::compute_envelope_signing_digest(&envelope)
        .ok_or_else(|| malformed("envelope signing digest cannot be computed"))?;
    envelope.signature = sign_digest_with(signing, &digest);
    Ok(envelope)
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
/// Build one signed missed-note envelope leaving `note` from
/// the device key `device_label` of member `actor` (the
/// caller). The record's `caller_member_pubkey` and
/// `caller_device_pubkey` fields are filled in from the
/// keystore (any values the caller put there are replaced)
/// and the record signature is computed here. The record
/// rides in the clear as the envelope payload — no key
/// wraps, a zero-filled payload nonce, and the device key as
/// the ephemeral key, exactly like a reaction envelope. The
/// envelope's header timestamp is the record's `created_at`.
pub fn build_missed_note_envelope(
    actor: &MemberKeystore,
    device_label: &str,
    note: &MissedCallNote,
) -> Result<Envelope> {
    let actor_member_pubkey = actor.member_public_key()?;
    let device_signing = device_signing(actor, device_label)?;
    build_missed_note_envelope_with_keys(&actor_member_pubkey, &device_signing, note)
}

#[cfg(test)]
/// [`build_missed_note_envelope`] with the calling member's
/// pubkey and device signing key given directly.
pub fn build_missed_note_envelope_with_keys(
    caller_member_pubkey: &[u8; PUBKEY_SIZE],
    device_signing: &SigningKey,
    note: &MissedCallNote,
) -> Result<Envelope> {
    let caller_device_pubkey = device_signing.verifying_key().to_bytes();
    let mut record = note.clone();
    record.caller_member_pubkey = caller_member_pubkey.to_vec();
    record.caller_device_pubkey = caller_device_pubkey.to_vec();
    let digest = missed_note_digest(&record);
    record.signature = sign_digest_with(device_signing, &digest);
    build_envelope(
        record.created_at,
        caller_device_pubkey,
        device_signing,
        record.encode_to_vec(),
    )
}

/// Verify a missed-note envelope for ingest (gossip) or
/// submission (API): structure, header/payload agreement,
/// the envelope signature, the record signature, the calling
/// device's enrollment, and the callee's enrollment. There
/// is deliberately no version rule — every missed call is a
/// distinct note. Every rejection is logged with its reason
/// before the error is returned. Returns the parsed record
/// on success.
pub fn verify_missed_note_envelope(
    store: &Store,
    envelope: &Envelope,
    now: u64,
) -> Result<MissedCallNote> {
    match verify_missed_note_envelope_inner(store, envelope, now) {
        Ok(note) => Ok(note),
        Err(e) => {
            let sender = envelope
                .header
                .as_ref()
                .map(|h| hex(&h.sender_pubkey))
                .unwrap_or_else(|| "none".to_string());
            eprintln!("missed: rejected note sender={sender}: {e}");
            Err(e)
        }
    }
}

fn verify_missed_note_envelope_inner(
    store: &Store,
    envelope: &Envelope,
    now: u64,
) -> Result<MissedCallNote> {
    let header = envelope
        .header
        .as_ref()
        .ok_or_else(|| malformed("missed note envelope has no header"))?;
    if header.content_type != CONTENT_MISSED_CALL_NOTE {
        return Err(malformed(&format!(
            "content type {} is not a missed-call note",
            header.content_type
        )));
    }
    let note = MissedCallNote::decode(envelope.payload_ciphertext.as_slice())
        .map_err(|e| malformed(&format!("missed note payload does not decode: {e}")))?;
    if note.call_id.len() != CALL_ID_SIZE {
        return Err(malformed("call_id is not 16 bytes"));
    }
    if !note.voice_blob_id.is_empty() && note.voice_blob_id.len() != VOICE_BLOB_ID_SIZE {
        return Err(malformed("voice_blob_id is neither empty nor 32 bytes"));
    }
    if note.voice_blob_id.is_empty()
        && (note.voice_duration_seconds != 0 || !note.voice_format.is_empty())
    {
        return Err(malformed(
            "voice duration/format present without a voice blob id",
        ));
    }
    let caller_member = key_arg(&note.caller_member_pubkey, "caller_member_pubkey")?;
    let caller_device = key_arg(&note.caller_device_pubkey, "caller_device_pubkey")?;
    let callee_member = key_arg(&note.callee_member_pubkey, "callee_member_pubkey")?;
    if note.signature.len() != 64 {
        return Err(malformed("signature is not 64 bytes"));
    }
    if header.sender_pubkey != note.caller_device_pubkey {
        return Err(malformed("header sender is not the note's caller device"));
    }
    if !header.recipients_pubkey.is_empty() {
        return Err(malformed("missed note envelope must not name recipients"));
    }
    if !header.group_id.is_empty() {
        return Err(malformed("missed note envelope must not name a group"));
    }
    if !envelope.keywraps.is_empty() {
        return Err(malformed("missed note envelope must not carry key wraps"));
    }
    if header.timestamp != note.created_at {
        return Err(malformed("header timestamp is not the note's created_at"));
    }
    if !validation::verify_envelope_signature(envelope) {
        return Err(Error::BadSignature);
    }
    let digest = missed_note_digest(&note);
    verify_digest_signature(caller_device, &digest, &note.signature)?;
    store
        .check_actor(caller_member, caller_device, now)
        .map_err(|e| Error::ActorNotEnrolled(crate::store::actor_gate_message(e)))?;
    store
        .check_actor_member(callee_member)
        .map_err(|e| Error::ActorNotEnrolled(crate::store::actor_gate_message(e)))?;
    Ok(note)
}

/// A missed call, with or without a voice note
/// (`CONTENT_MISSED_CALL_NOTE`).
pub struct NoteKind;

impl ContentKind for NoteKind {
    fn rules(&self) -> &'static Rules {
        &Rules {
            content_type: CONTENT_MISSED_CALL_NOTE,
            name: "missed-call note",
            title: "Missed-call note",
            author: "Missed-call note caller",
            table: Some(ReadTable {
                name: "missed_notes",
                project: Store::missed_notes_project_pending,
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
        let record = verify_missed_note_envelope(store, envelope, now).map_err(Rejection::record)?;
        Ok(Sound::by(record.caller_member_pubkey))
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

    fn base_note(callee: &MemberKeystore, created_at: u64) -> MissedCallNote {
        MissedCallNote {
            call_id: vec![7u8; 16],
            caller_member_pubkey: Vec::new(),
            caller_device_pubkey: Vec::new(),
            callee_member_pubkey: callee.member_public_key().unwrap().to_vec(),
            created_at,
            voice_blob_id: Vec::new(),
            voice_duration_seconds: 0,
            voice_format: String::new(),
            signature: Vec::new(),
        }
    }

    fn voice_note(callee: &MemberKeystore, created_at: u64) -> MissedCallNote {
        let mut n = base_note(callee, created_at);
        n.voice_blob_id = vec![9u8; 32];
        n.voice_duration_seconds = 12;
        n.voice_format = "m4a".to_string();
        n
    }

    #[test]
    fn content_type_is_172() {
        // Pinned: next free value after CONTENT_COUCH_CHAT
        // (171). The phone apps depend on this number.
        assert_eq!(CONTENT_MISSED_CALL_NOTE, 172);
    }

    #[test]
    fn digest_known_answer() {
        // Fixed record; digest pinned byte-for-byte so the
        // apps reproduce it exactly. Recompute by hand:
        // SHA256("TWMISS\0" || call_id || caller_member ||
        // caller_device || callee_member || created_at LE ||
        // lp(voice_blob_id) || duration LE || lp(format)).
        let note = MissedCallNote {
            call_id: vec![1u8; 16],
            caller_member_pubkey: vec![2u8; 32],
            caller_device_pubkey: vec![3u8; 32],
            callee_member_pubkey: vec![4u8; 32],
            created_at: 1_700_000_100,
            voice_blob_id: vec![5u8; 32],
            voice_duration_seconds: 12,
            voice_format: "m4a".to_string(),
            signature: vec![0u8; 64],
        };
        let digest = missed_note_digest(&note);
        assert_eq!(
            hex(&digest),
            "9bd7548043c070f1faeea977e9f24e9398ecb7133d792511d02feb048b8fc3a0"
        );
        // Plain note (no voice) has a different pinned digest.
        let plain = MissedCallNote {
            voice_blob_id: Vec::new(),
            voice_duration_seconds: 0,
            voice_format: String::new(),
            ..note.clone()
        };
        assert_eq!(
            hex(&missed_note_digest(&plain)),
            "27aa490610ef451fb8e5d3f4f023793dae1dd062bef527adcab92883efd4e011"
        );
        // Signature field is excluded from the digest.
        let mut other_sig = note.clone();
        other_sig.signature = vec![0xFFu8; 64];
        assert_eq!(missed_note_digest(&other_sig), digest);
    }

    #[test]
    fn build_and_verify_round_trip_with_and_without_voice() {
        let store = test_store();
        let alice = make_member(&store, "Alice");
        let bob = make_member(&store, "Bob");
        for note in [
            voice_note(&bob, 1_700_000_100),
            base_note(&bob, 1_700_000_200),
        ] {
            let envelope = build_missed_note_envelope(&alice, "phone", &note).unwrap();
            let header = envelope.header.as_ref().unwrap();
            assert_eq!(header.content_type, CONTENT_MISSED_CALL_NOTE);
            let verified =
                verify_missed_note_envelope(&store, &envelope, 1_700_000_300).unwrap();
            assert_eq!(verified.call_id, vec![7u8; 16]);
            assert_eq!(
                verified.caller_member_pubkey,
                alice.member_public_key().unwrap().to_vec()
            );
            assert_eq!(
                verified.callee_member_pubkey,
                bob.member_public_key().unwrap().to_vec()
            );
            assert_eq!(verified.voice_blob_id, note.voice_blob_id);
            assert_eq!(verified.voice_duration_seconds, note.voice_duration_seconds);
            assert_eq!(verified.voice_format, note.voice_format);
        }
    }

    #[test]
    fn tampered_record_signature_is_rejected() {
        let store = test_store();
        let alice = make_member(&store, "Alice");
        let bob = make_member(&store, "Bob");
        let note = voice_note(&bob, 1_700_000_100);
        let mut envelope = build_missed_note_envelope(&alice, "phone", &note).unwrap();
        let mut record =
            MissedCallNote::decode(envelope.payload_ciphertext.as_slice()).unwrap();
        record.signature[0] ^= 0xFF;
        envelope.payload_ciphertext = record.encode_to_vec();
        envelope.signature = Vec::new();
        let device_secret = alice
            .device_keystore("phone")
            .unwrap()
            .get_private_key()
            .unwrap();
        let device_signing = SigningKey::from_keypair_bytes(&device_secret).unwrap();
        let digest = validation::compute_envelope_signing_digest(&envelope).unwrap();
        envelope.signature = device_signing.sign(&digest).to_bytes().to_vec();
        let err = verify_missed_note_envelope(&store, &envelope, 1_700_000_200).unwrap_err();
        assert!(matches!(err, Error::BadSignature), "got {err}");
    }

    #[test]
    fn voice_fields_without_blob_rejected() {
        let store = test_store();
        let alice = make_member(&store, "Alice");
        let bob = make_member(&store, "Bob");
        let mut note = base_note(&bob, 1_700_000_100);
        note.voice_duration_seconds = 5;
        let envelope = build_missed_note_envelope(&alice, "phone", &note).unwrap();
        assert!(verify_missed_note_envelope(&store, &envelope, 1_700_000_200).is_err());
    }

    #[test]
    fn store_fetch_round_trip_newest_first() {
        let store = test_store();
        let alice = make_member(&store, "Alice");
        let bob = make_member(&store, "Bob");
        let bob_pk = bob.member_public_key().unwrap();
        let alice_pk = alice.member_public_key().unwrap();
        // Older plain note, then newer voice note, both to Bob.
        for note in [
            base_note(&bob, 1_700_000_100),
            voice_note(&bob, 1_700_000_200),
        ] {
            let env = build_missed_note_envelope(&alice, "phone", &note).unwrap();
            verify_missed_note_envelope(&store, &env, 1_700_000_300).unwrap();
            store.gossip_store_save_envelope(&env, u64::MAX / 2).unwrap();
        }
        let notes = store.missed_notes_for_callee(&bob_pk, 0).unwrap();
        assert_eq!(notes.len(), 2);
        // Newest first: the voice note leads.
        assert_eq!(notes[0].created_at, 1_700_000_200);
        assert_eq!(notes[0].voice_blob_id, vec![9u8; 32]);
        assert_eq!(notes[0].voice_duration_seconds, 12);
        assert_eq!(notes[0].voice_format, "m4a");
        assert_eq!(notes[0].caller_member_pubkey, alice_pk.to_vec());
        assert_eq!(notes[1].created_at, 1_700_000_100);
        assert!(notes[1].voice_blob_id.is_empty());
        // since filter + caller sees none of the callee's notes.
        assert_eq!(store.missed_notes_for_callee(&bob_pk, 1_700_000_100).unwrap().len(), 1);
        assert!(store.missed_notes_for_callee(&alice_pk, 0).unwrap().is_empty());
        // Re-projection does not duplicate.
        assert_eq!(store.missed_notes_for_callee(&bob_pk, 0).unwrap().len(), 2);
    }
}
