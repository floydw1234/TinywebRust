//! Call signaling (Calls C1): transient WebRTC setup notes.
//!
//! Phones swap small signed setup notes through the box
//! (invite / accept / decline / end / ICE candidate / restart). Media is
//! WebRTC, direct between the two ends, DTLS-SRTP encrypted,
//! with the DTLS fingerprint carried inside the signed notes
//! so the media path is bound to the family keys. The box
//! never sees media. Nothing is recorded or stored as
//! content — signals are transient relay traffic.
//!
//! A signal is a first-class content type: one [`CallSignal`]
//! record carried in the clear as the payload of a
//! `CONTENT_CALL_SIGNAL` envelope and signed by the sending
//! member's device key. Unlike versioned records (reactions,
//! watch) there is no version rule: every signal is a
//! distinct note, delivered oldest first to the device it is
//! addressed to. Ringing and busy handling are client
//! behaviors; this module only verifies and relays.
//!
//! Retention: signals are relay traffic, not content. The
//! envelope store keeps them only briefly (the API stores
//! call envelopes with a short expiry, see
//! `CALL_SIGNAL_RETENTION_SECONDS`) and the `call_signals`
//! projection prunes rows past the same horizon. Signals
//! never appear in any content listing.

pub(crate) mod routes;
pub(crate) mod tables;

use std::fmt;

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
#[cfg(test)]
use ed25519_dalek::{Signer, SigningKey};
use prost::Message as _;
use sha2::{Digest, Sha256};

use crate::content::{ContentKind, Keep, ReadTable, Rejection, Rules, Sound, Then};
use crate::keystore;
#[cfg(test)]
use crate::keystore::MemberKeystore;
use crate::proto::{CallSignal, Envelope};
#[cfg(test)]
use crate::proto::EnvelopeHeader;
use crate::store::{Store, PUBKEY_SIZE};
use crate::validation;

/// `CONTENT_CALL_SIGNAL` (`envelope.proto`). Next free after
/// `CONTENT_WATCH_PROGRESS` (167); pinned by test.
pub const CONTENT_CALL_SIGNAL: u32 = 168;

/// Domain separator for the call-signal signing digest.
pub const CALL_SIGNAL_DOMAIN: &[u8] = b"TWCALL\0";

/// `call_id` length in bytes.
pub const CALL_ID_SIZE: usize = 16;

/// How long a signal stays fetchable: long enough for a
/// ringing phone to poll it up, short enough that the box
/// holds no call history. Envelopes and projection rows past
/// this horizon are pruned.
pub const CALL_SIGNAL_RETENTION_SECONDS: u64 = 3600;

/// The signal kinds a client may send. `restart` is an ICE
/// restart: a fresh SDP offer for the same call id, validated
/// exactly like `invite`; its answer rides the `accept` kind.
pub const CALL_KINDS: [&str; 6] = ["invite", "accept", "decline", "end", "candidate", "restart"];

/// Error type for call-signal operations.
#[derive(Debug)]
pub enum Error {
    /// Keystore failure (not loaded, I/O, crypto).
    Keystore(keystore::Error),
    /// Store failure.
    Store(crate::store::Error),
    /// Structurally invalid input.
    Malformed(String),
    /// A signature (record or envelope) does not verify.
    BadSignature,
    /// The acting device is not an enrolled, currently
    /// trusted device of the acting member.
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
    fn from(e: keystore::Error) -> Self {
        Error::Keystore(e)
    }
}

impl From<crate::store::Error> for Error {
    fn from(e: crate::store::Error) -> Self {
        Error::Store(e)
    }
}

/// Call-signal result alias.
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

fn put_lp(h: &mut Sha256, bytes: &[u8]) {
    h.update((bytes.len() as u32).to_le_bytes());
    h.update(bytes);
}

fn put_str(h: &mut Sha256, s: &str) {
    put_lp(h, s.as_bytes());
}

/// The signing digest of a [`CallSignal`] record:
/// `SHA256("TWCALL\0" || fields in order)`, signature (10)
/// excluded:
/// 1 call_id raw, 2 kind lp, 3 from_member raw 32,
/// 4 from_device raw 32, 5 to_member raw 32,
/// 6 to_device raw 32, 7 media_fingerprint lp,
/// 8 payload lp, 9 created_at u64 LE.
/// (lp = u32 LE length prefix + bytes.)
pub fn call_signal_digest(signal: &CallSignal) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(CALL_SIGNAL_DOMAIN);
    h.update(&signal.call_id);
    put_str(&mut h, &signal.kind);
    h.update(&signal.from_member_pubkey);
    h.update(&signal.from_device_pubkey);
    h.update(&signal.to_member_pubkey);
    h.update(&signal.to_device_pubkey);
    put_str(&mut h, &signal.media_fingerprint);
    put_str(&mut h, &signal.payload);
    h.update(signal.created_at.to_le_bytes());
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
            content_type: CONTENT_CALL_SIGNAL,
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
/// Build one signed call-signal envelope sending `signal`
/// from the device key `device_label` of member `actor`. The
/// record's `from_member_pubkey` and `from_device_pubkey`
/// fields are filled in from the keystore (any values the
/// caller put there are replaced) and the record signature
/// is computed here. The record rides in the clear as the
/// envelope payload — no key wraps, a zero-filled payload
/// nonce, and the device key as the ephemeral key, exactly
/// like a reaction envelope. The envelope's header timestamp
/// is the record's `created_at`.
pub fn build_call_signal_envelope(
    actor: &MemberKeystore,
    device_label: &str,
    signal: &CallSignal,
) -> Result<Envelope> {
    let actor_member_pubkey = actor.member_public_key()?;
    let device_signing = device_signing(actor, device_label)?;
    build_call_signal_envelope_with_keys(&actor_member_pubkey, &device_signing, signal)
}

#[cfg(test)]
/// [`build_call_signal_envelope`] with the sending member's
/// pubkey and device signing key given directly.
pub fn build_call_signal_envelope_with_keys(
    from_member_pubkey: &[u8; PUBKEY_SIZE],
    device_signing: &SigningKey,
    signal: &CallSignal,
) -> Result<Envelope> {
    let from_device_pubkey = device_signing.verifying_key().to_bytes();

    let mut record = signal.clone();
    record.from_member_pubkey = from_member_pubkey.to_vec();
    record.from_device_pubkey = from_device_pubkey.to_vec();
    let digest = call_signal_digest(&record);
    record.signature = sign_digest_with(device_signing, &digest);

    build_envelope(
        record.created_at,
        from_device_pubkey,
        device_signing,
        record.encode_to_vec(),
    )
}

/// Verify a call-signal envelope for ingest (gossip) or
/// submission (API): structure, header/payload agreement, the
/// envelope signature, the record signature, the sending
/// device's enrollment, and the addressee's enrollment.
/// There is deliberately no version rule — every signal is a
/// distinct note. Every rejection is logged with its reason
/// before the error is returned. Returns the parsed record
/// on success.
pub fn verify_call_signal_envelope(
    store: &Store,
    envelope: &Envelope,
    now: u64,
) -> Result<CallSignal> {
    match verify_call_signal_envelope_inner(store, envelope, now) {
        Ok(signal) => Ok(signal),
        Err(e) => {
            let sender = envelope
                .header
                .as_ref()
                .map(|h| hex(&h.sender_pubkey))
                .unwrap_or_else(|| "none".to_string());
            eprintln!("calls: rejected signal sender={sender}: {e}");
            Err(e)
        }
    }
}

fn verify_call_signal_envelope_inner(
    store: &Store,
    envelope: &Envelope,
    now: u64,
) -> Result<CallSignal> {
    let header = envelope
        .header
        .as_ref()
        .ok_or_else(|| malformed("call signal envelope has no header"))?;
    if header.content_type != CONTENT_CALL_SIGNAL {
        return Err(malformed(&format!(
            "content type {} is not a call signal",
            header.content_type
        )));
    }
    let signal = CallSignal::decode(envelope.payload_ciphertext.as_slice())
        .map_err(|e| malformed(&format!("call signal payload does not decode: {e}")))?;
    if signal.call_id.len() != CALL_ID_SIZE {
        return Err(malformed("call_id is not 16 bytes"));
    }
    if !CALL_KINDS.contains(&signal.kind.as_str()) {
        return Err(malformed(&format!("kind {:?} is not a call signal kind", signal.kind)));
    }
    // Payload passthrough: the node never inspects SDP or ICE
    // bytes, but invite/accept/restart must carry an SDP and a
    // candidate must carry its candidate JSON.
    match signal.kind.as_str() {
        "invite" | "accept" | "candidate" | "restart" if signal.payload.is_empty() => {
            return Err(malformed(&format!("{} signal has an empty payload", signal.kind)));
        }
        _ => {}
    }
    let from_member = key_arg(&signal.from_member_pubkey, "from_member_pubkey")?;
    let from_device = key_arg(&signal.from_device_pubkey, "from_device_pubkey")?;
    let to_member = key_arg(&signal.to_member_pubkey, "to_member_pubkey")?;
    let to_device = key_arg(&signal.to_device_pubkey, "to_device_pubkey")?;
    if signal.signature.len() != 64 {
        return Err(malformed("signature is not 64 bytes"));
    }

    // Header and payload must agree about who sent this; a
    // call envelope carries no wraps, no recipients and no
    // group — the addressee is named by the record itself.
    if header.sender_pubkey != signal.from_device_pubkey {
        return Err(malformed("header sender is not the signal's from device"));
    }
    if !header.recipients_pubkey.is_empty() {
        return Err(malformed("call signal envelope must not name recipients"));
    }
    if !header.group_id.is_empty() {
        return Err(malformed("call signal envelope must not name a group"));
    }
    if !envelope.keywraps.is_empty() {
        return Err(malformed("call signal envelope must not carry key wraps"));
    }
    if header.timestamp != signal.created_at {
        return Err(malformed(
            "header timestamp is not the signal's created_at",
        ));
    }

    // Both signatures must verify: the envelope signature and
    // the record signature, both by the from device.
    if !validation::verify_envelope_signature(envelope) {
        return Err(Error::BadSignature);
    }
    let digest = call_signal_digest(&signal);
    verify_digest_signature(from_device, &digest, &signal.signature)?;

    // The sender must be registered and the sending device
    // must be an enrolled, currently trusted device of that
    // member; the addressee must likewise be a registered
    // member with that device enrolled and trusted.
    store
        .check_actor(from_member, from_device, now)
        .map_err(|e| Error::ActorNotEnrolled(crate::store::actor_gate_message(e)))?;
    store
        .check_actor(to_member, to_device, now)
        .map_err(|e| Error::ActorNotEnrolled(crate::store::actor_gate_message(e)))?;
    Ok(signal)
}

/// One step in setting up or ending a call (`CONTENT_CALL_SIGNAL`).
/// Passing traffic, so kept only briefly. An invite wakes the phones of
/// the member being called.
pub struct CallSignalKind;

impl ContentKind for CallSignalKind {
    fn rules(&self) -> &'static Rules {
        &Rules {
            content_type: CONTENT_CALL_SIGNAL,
            name: "call signal",
            title: "Call signal",
            author: "Call signal sender",
            table: Some(ReadTable {
                name: "call_signals",
                project: Store::call_signals_project_pending,
                current_only: true,
            }),
            house_only: false,
            members_may_submit: true,
            guests_may_submit: false,
            guests_may_read: false,
            relayed: true,
            members_read_all: false,
        }
    }

    fn check_record(
        &self,
        store: &Store,
        envelope: &Envelope,
        now: u64,
    ) -> std::result::Result<Sound, Rejection> {
        let signal = verify_call_signal_envelope(store, envelope, now).map_err(Rejection::record)?;
        let keep = Keep::Until(signal.created_at.saturating_add(CALL_SIGNAL_RETENTION_SECONDS));
        let callee = *key_arg(&signal.to_member_pubkey, "to_member_pubkey").map_err(Rejection::record)?;
        let then = (signal.kind == "invite").then_some(Then::Wake(callee));
        Ok(Sound::by(signal.from_member_pubkey).keeping(keep).then(then))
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

    fn base_signal(to: &MemberKeystore, kind: &str, payload: &str, created_at: u64) -> CallSignal {
        CallSignal {
            call_id: vec![7u8; 16],
            kind: kind.to_string(),
            from_member_pubkey: Vec::new(),
            from_device_pubkey: Vec::new(),
            to_member_pubkey: to.member_public_key().unwrap().to_vec(),
            to_device_pubkey: to.device_public_key("phone").unwrap().to_vec(),
            media_fingerprint: "AA:BB:CC".to_string(),
            payload: payload.to_string(),
            created_at,
            signature: Vec::new(),
        }
    }

    #[test]
    fn content_type_is_168() {
        // Pinned: next free value after CONTENT_WATCH_PROGRESS
        // (167). The phone apps depend on this number.
        assert_eq!(CONTENT_CALL_SIGNAL, 168);
    }

    #[test]
    fn build_and_verify_round_trip_all_kinds() {
        let store = test_store();
        let alice = make_member(&store, "Alice");
        let bob = make_member(&store, "Bob");
        for (kind, payload) in [
            ("invite", "v=0 o=- 1 1 IN IP4 0.0.0.0"),
            ("accept", "v=0 o=- 2 2 IN IP4 0.0.0.0"),
            ("decline", ""),
            ("end", ""),
            ("candidate", "{\"candidate\":\"candidate:1 1 udp 1 192.0.2.1 9 typ host\"}"),
            ("restart", "v=0 o=- 3 3 IN IP4 0.0.0.0"),
        ] {
            let signal = base_signal(&bob, kind, payload, 1_700_000_100);
            let envelope = build_call_signal_envelope(&alice, "phone", &signal).unwrap();
            let header = envelope.header.as_ref().unwrap();
            assert_eq!(header.content_type, CONTENT_CALL_SIGNAL);
            let verified = verify_call_signal_envelope(&store, &envelope, 1_700_000_200).unwrap();
            assert_eq!(verified.kind, kind);
            assert_eq!(verified.payload, payload);
            assert_eq!(verified.call_id, vec![7u8; 16]);
            assert_eq!(
                verified.from_member_pubkey,
                alice.member_public_key().unwrap().to_vec()
            );
            assert_eq!(
                verified.to_member_pubkey,
                bob.member_public_key().unwrap().to_vec()
            );
        }
    }

    #[test]
    fn tampered_record_signature_is_rejected() {
        let store = test_store();
        let alice = make_member(&store, "Alice");
        let bob = make_member(&store, "Bob");
        let signal = base_signal(&bob, "invite", "v=0 sdp", 1_700_000_100);
        let mut envelope = build_call_signal_envelope(&alice, "phone", &signal).unwrap();
        let mut record = CallSignal::decode(envelope.payload_ciphertext.as_slice()).unwrap();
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
        let err = verify_call_signal_envelope(&store, &envelope, 1_700_000_200).unwrap_err();
        assert!(matches!(err, Error::BadSignature), "got {err}");
    }

    #[test]
    fn unknown_kind_and_empty_invite_payload_rejected() {
        let store = test_store();
        let alice = make_member(&store, "Alice");
        let bob = make_member(&store, "Bob");
        let bad_kind = build_call_signal_envelope(
            &alice,
            "phone",
            &base_signal(&bob, "ring", "", 1_700_000_100),
        )
        .unwrap();
        assert!(verify_call_signal_envelope(&store, &bad_kind, 1_700_000_200).is_err());
        let empty_invite = build_call_signal_envelope(
            &alice,
            "phone",
            &base_signal(&bob, "invite", "", 1_700_000_100),
        )
        .unwrap();
        assert!(verify_call_signal_envelope(&store, &empty_invite, 1_700_000_200).is_err());
        // Restart follows invite exactly: empty SDP is rejected.
        let empty_restart = build_call_signal_envelope(
            &alice,
            "phone",
            &base_signal(&bob, "restart", "", 1_700_000_100),
        )
        .unwrap();
        assert!(verify_call_signal_envelope(&store, &empty_restart, 1_700_000_200).is_err());
        assert!(CALL_KINDS.contains(&"restart"));
    }
}
