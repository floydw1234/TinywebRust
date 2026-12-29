//! Message reactions.
//!
//! A reaction is a first-class content type: one versioned
//! [`MessageReaction`] record per (target message, reacting
//! member), carried in the clear as the payload of a
//! `CONTENT_MESSAGE_REACTION` envelope and signed by the
//! reacting member's device key. Set, change and remove are
//! the same record re-issued with a later `updated_at`; the
//! store projection (`Store::reactions_for_context` and
//! friends) keeps the newest version per (target_id, reacting
//! member), and a version with `removed = true` means that
//! member has no reaction on that target — so every box that
//! holds the envelopes converges on the same reactions (the
//! envelope store is the source of truth, the reactions table
//! is a rebuildable projection of it, as with events).
//!
//! Payload encryption: deliberately NONE. Reactions sit in
//! the identity/control class — like calendar events, the
//! record is signed but readable by the family box that hosts
//! the thread. This is a reversible choice: wrapping reaction
//! payloads under group sessions later changes the transport,
//! not this record.
//!
//! Authorization: the actor issuing a version must be the
//! reacting member themselves (a member reacts only for
//! themselves), signing with an enrolled, currently trusted
//! device of that member. Every rejection is logged with its
//! reason, here and at the API layer — nothing fails silently.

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
use crate::proto::{Envelope, MessageReaction};
#[cfg(test)]
use crate::proto::EnvelopeHeader;
use crate::store::{Store, PUBKEY_SIZE};
use crate::validation;

/// `CONTENT_MESSAGE_REACTION` (`envelope.proto`). The next
/// free content type after `CONTENT_CALENDAR_EVENT` (162);
/// pinned by `content_type_is_163` below because the iPhone
/// app build depends on this exact number.
pub const CONTENT_MESSAGE_REACTION: u32 = 163;

/// Domain separator for the reaction signing digest.
pub const REACTION_DOMAIN: &[u8] = b"TWREACT\0";

/// Error type for reaction operations.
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
    /// A newer (or conflicting same-clock) version is already
    /// held; this one changes nothing.
    StaleVersion(String),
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
            Error::StaleVersion(m) => write!(f, "stale reaction version: {m}"),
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

/// Reaction result alias.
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

/// The signing digest of a [`MessageReaction`] record:
/// `SHA256("TWREACT\0" || fields 1-7 in order)`. Strings are
/// hashed with a little-endian u32 length prefix so field
/// boundaries can never blur. The signature field itself is
/// excluded.
pub fn reaction_digest(reaction: &MessageReaction) -> [u8; 32] {
    fn put_len_prefixed(hasher: &mut Sha256, bytes: &[u8]) {
        hasher.update((bytes.len() as u32).to_le_bytes());
        hasher.update(bytes);
    }
    let mut hasher = Sha256::new();
    hasher.update(REACTION_DOMAIN);
    put_len_prefixed(&mut hasher, reaction.target_id.as_bytes());
    put_len_prefixed(&mut hasher, reaction.context.as_bytes());
    put_len_prefixed(&mut hasher, reaction.emoji.as_bytes());
    hasher.update([reaction.removed as u8]);
    hasher.update(reaction.updated_at.to_le_bytes());
    hasher.update(&reaction.actor_member_pubkey);
    hasher.update(&reaction.actor_device_pubkey);
    hasher.finalize().into()
}

#[cfg(test)]
/// Build one signed reaction envelope issuing `reaction` as a
/// new version, signed by the device key `device_label` of
/// member `actor`. The record's `actor_member_pubkey` and
/// `actor_device_pubkey` fields are filled in from the
/// keystore (any values the caller put there are replaced)
/// and the record signature is computed here. The record
/// rides in the clear as the envelope payload — no key wraps,
/// a zero-filled payload nonce, and the device key as the
/// ephemeral key, exactly like a calendar event envelope. The
/// envelope's header timestamp is the record's `updated_at`
/// (its version clock).
pub fn build_reaction_envelope(
    actor: &MemberKeystore,
    device_label: &str,
    reaction: &MessageReaction,
) -> Result<Envelope> {
    let actor_member_pubkey = actor.member_public_key()?;
    let device_keystore = actor
        .device_keystore(device_label)
        .ok_or_else(|| malformed(&format!("no device key labelled {device_label:?}")))?;
    let secret = device_keystore.get_private_key()?;
    let device_signing = SigningKey::from_keypair_bytes(&secret)
        .map_err(|e| malformed(&format!("device secret is not a valid keypair: {e}")))?;
    build_reaction_envelope_with_keys(&actor_member_pubkey, &device_signing, reaction)
}

#[cfg(test)]
/// [`build_reaction_envelope`] with the acting member's
/// pubkey and device signing key given directly.
pub fn build_reaction_envelope_with_keys(
    actor_member_pubkey: &[u8; PUBKEY_SIZE],
    device_signing: &SigningKey,
    reaction: &MessageReaction,
) -> Result<Envelope> {
    let actor_device_pubkey = device_signing.verifying_key().to_bytes();

    let mut record = reaction.clone();
    record.actor_member_pubkey = actor_member_pubkey.to_vec();
    record.actor_device_pubkey = actor_device_pubkey.to_vec();
    let digest = reaction_digest(&record);
    record.signature = sign_digest_with(device_signing, &digest);

    let mut envelope = Envelope {
        header: Some(EnvelopeHeader {
            version: 1,
            content_type: CONTENT_MESSAGE_REACTION,
            schema_version: 1,
            timestamp: record.updated_at,
            sender_pubkey: actor_device_pubkey.to_vec(),
            recipients_pubkey: Vec::new(),
            group_id: Vec::new(),
        }),
        payload_nonce: vec![0u8; 24],
        ephemeral_pubkey: actor_device_pubkey.to_vec(),
        payload_ciphertext: record.encode_to_vec(),
        keywraps: Vec::new(),
        signature: Vec::new(),
    };
    let envelope_digest = validation::compute_envelope_signing_digest(&envelope)
        .ok_or_else(|| malformed("reaction envelope signing digest cannot be computed"))?;
    envelope.signature = sign_digest_with(device_signing, &envelope_digest);
    Ok(envelope)
}

/// Verify a reaction envelope for ingest (gossip) or
/// submission (API): structure, header/payload agreement, the
/// envelope signature, the record signature, the acting
/// device's enrollment, and the version rule against what the
/// store already holds. Every rejection is logged with its
/// reason before the error is returned. Returns the parsed
/// record on success.
pub fn verify_reaction_envelope(
    store: &Store,
    envelope: &Envelope,
    now: u64,
) -> Result<MessageReaction> {
    match verify_reaction_envelope_inner(store, envelope, now) {
        Ok(reaction) => Ok(reaction),
        Err(e) => {
            let sender = envelope
                .header
                .as_ref()
                .map(|h| hex(&h.sender_pubkey))
                .unwrap_or_else(|| "none".to_string());
            eprintln!("reactions: rejected reaction sender={sender}: {e}");
            Err(e)
        }
    }
}

fn verify_reaction_envelope_inner(
    store: &Store,
    envelope: &Envelope,
    now: u64,
) -> Result<MessageReaction> {
    let header = envelope
        .header
        .as_ref()
        .ok_or_else(|| malformed("reaction envelope has no header"))?;
    if header.content_type != CONTENT_MESSAGE_REACTION {
        return Err(malformed(&format!(
            "content type {} is not a message reaction",
            header.content_type
        )));
    }
    let reaction = MessageReaction::decode(envelope.payload_ciphertext.as_slice())
        .map_err(|e| malformed(&format!("reaction payload does not decode: {e}")))?;
    if reaction.target_id.is_empty() {
        return Err(malformed("reaction target_id is empty"));
    }
    if reaction.context.is_empty() {
        return Err(malformed("reaction context is empty"));
    }
    if !reaction.removed && reaction.emoji.is_empty() {
        return Err(malformed("reaction emoji is empty and removed is false"));
    }
    let actor_member = key_arg(&reaction.actor_member_pubkey, "actor_member_pubkey")?;
    let actor_device = key_arg(&reaction.actor_device_pubkey, "actor_device_pubkey")?;
    if reaction.signature.len() != 64 {
        return Err(malformed("reaction signature is not 64 bytes"));
    }

    // Header and payload must agree about who issued this
    // version; a reaction envelope carries no wraps, no
    // recipients and no group — it is thread content addressed
    // to the node, not to a key (the thread is named by the
    // record's `context`, not the header).
    if header.sender_pubkey != reaction.actor_device_pubkey {
        return Err(malformed("header sender is not the reaction's actor device"));
    }
    if !header.recipients_pubkey.is_empty() {
        return Err(malformed("reaction envelope must not name recipients"));
    }
    if !header.group_id.is_empty() {
        return Err(malformed("reaction envelope must not name a group"));
    }
    if !envelope.keywraps.is_empty() {
        return Err(malformed("reaction envelope must not carry key wraps"));
    }
    if header.timestamp != reaction.updated_at {
        return Err(malformed(
            "header timestamp is not the reaction's updated_at (its version clock)",
        ));
    }

    // Both signatures must verify: the envelope signature and
    // the record signature, both by the actor device.
    if !validation::verify_envelope_signature(envelope) {
        return Err(Error::BadSignature);
    }
    let digest = reaction_digest(&reaction);
    verify_digest_signature(actor_device, &digest, &reaction.signature)?;

    // The reacting member must be registered and the acting
    // device must be an enrolled, currently trusted device
    // of that member.
    store
        .check_actor(actor_member, actor_device, now)
        .map_err(|e| Error::ActorNotEnrolled(crate::store::actor_gate_message(e)))?;

    // Version rule, against the projection of what this node
    // already holds: per (target_id, reacting member) the
    // greatest updated_at wins. The same clock value is
    // accepted only for the identical payload (a re-arrival);
    // a different payload at the same clock is a conflict.
    store.reactions_project_pending()?;
    if let Some(current) = store.reaction_get(&reaction.target_id, actor_member)? {
        if reaction.updated_at < current.updated_at {
            return Err(Error::StaleVersion(format!(
                "reaction on target {} by member={} at {} is older than the held version at {}",
                reaction.target_id,
                hex(actor_member),
                reaction.updated_at,
                current.updated_at
            )));
        }
        if reaction.updated_at == current.updated_at
            && reaction.encode_to_vec() != current.payload
        {
            return Err(Error::StaleVersion(format!(
                "reaction on target {} by member={} already has a different version at {}",
                reaction.target_id,
                hex(actor_member),
                reaction.updated_at
            )));
        }
    }
    Ok(reaction)
}

/// A reaction to a message (`CONTENT_MESSAGE_REACTION`).
pub struct ReactionKind;

impl ContentKind for ReactionKind {
    fn rules(&self) -> &'static Rules {
        &Rules {
            content_type: CONTENT_MESSAGE_REACTION,
            name: "message reaction",
            title: "Message reaction",
            author: "Reaction actor",
            table: Some(ReadTable {
                name: "reactions",
                project: Store::reactions_project_pending,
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
        let record = verify_reaction_envelope(store, envelope, now).map_err(Rejection::record)?;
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

    fn base_reaction(emoji: &str, removed: bool, updated_at: u64) -> MessageReaction {
        MessageReaction {
            target_id: "msg-1".to_string(),
            context: "group-1".to_string(),
            emoji: emoji.to_string(),
            removed,
            updated_at,
            actor_member_pubkey: Vec::new(),
            actor_device_pubkey: Vec::new(),
            signature: Vec::new(),
        }
    }

    fn test_store() -> Store {
        let store = Store::open_in_memory().unwrap();
        store.init_schema().unwrap();
        store
    }

    #[test]
    fn content_type_is_163() {
        // Pinned: next free value after CONTENT_CALENDAR_EVENT
        // (162). The iPhone app build depends on this number.
        assert_eq!(CONTENT_MESSAGE_REACTION, 163);
    }

    #[test]
    fn build_and_verify_round_trip() {
        let store = test_store();
        let alice = make_member(&store, "Alice");
        let reaction = base_reaction("❤️", false, 1_700_000_100);
        let envelope = build_reaction_envelope(&alice, "phone", &reaction).unwrap();
        let header = envelope.header.as_ref().unwrap();
        assert_eq!(header.content_type, CONTENT_MESSAGE_REACTION);
        let verified = verify_reaction_envelope(&store, &envelope, 1_700_000_200).unwrap();
        assert_eq!(verified.target_id, "msg-1");
        assert_eq!(verified.context, "group-1");
        assert_eq!(verified.emoji, "❤️");
        assert!(!verified.removed);
        assert_eq!(
            verified.actor_member_pubkey,
            alice.member_public_key().unwrap().to_vec()
        );
        // After storage + projection, the same version
        // re-verifies (a re-arrival, not a conflict).
        store.gossip_store_save_envelope(&envelope, u64::MAX / 2).unwrap();
        let again = verify_reaction_envelope(&store, &envelope, 1_700_000_300).unwrap();
        assert_eq!(again, verified);
    }

    #[test]
    fn tampered_record_signature_is_rejected() {
        let store = test_store();
        let alice = make_member(&store, "Alice");
        let reaction = base_reaction("❤️", false, 1_700_000_100);
        let mut envelope = build_reaction_envelope(&alice, "phone", &reaction).unwrap();
        let mut record =
            MessageReaction::decode(envelope.payload_ciphertext.as_slice()).unwrap();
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
        let err = verify_reaction_envelope(&store, &envelope, 1_700_000_200).unwrap_err();
        assert!(matches!(err, Error::BadSignature), "got {err}");
    }

    #[test]
    fn projection_latest_wins_and_removal() {
        let store = test_store();
        let alice = make_member(&store, "Alice");
        let bob = make_member(&store, "Bob");
        let alice_pk = alice.member_public_key().unwrap();
        for (ks, emoji, removed, at) in [
            (&alice, "❤️", false, 1_700_000_100u64),
            (&bob, "👍", false, 1_700_000_100u64),
            (&alice, "🎉", false, 1_700_000_200u64),
        ] {
            let env = build_reaction_envelope(ks, "phone", &base_reaction(emoji, removed, at))
                .unwrap();
            store.gossip_store_save_envelope(&env, u64::MAX / 2).unwrap();
        }
        let current = store.reactions_for_context("group-1", false, 0).unwrap();
        assert_eq!(current.len(), 2);
        let alice_row = current
            .iter()
            .find(|r| r.actor_member_pubkey == alice_pk)
            .unwrap();
        assert_eq!(alice_row.emoji, "🎉");
        assert_eq!(alice_row.updated_at, 1_700_000_200);
        assert_eq!(store.reactions_for_target("msg-1", false).unwrap().len(), 2);
        assert!(store
            .reaction_get("msg-1", &alice_pk)
            .unwrap()
            .is_some());

        let removed_env = build_reaction_envelope(
            &alice,
            "phone",
            &base_reaction("", true, 1_700_000_300),
        )
        .unwrap();
        store.gossip_store_save_envelope(&removed_env, u64::MAX / 2).unwrap();
        assert_eq!(store.reactions_for_context("group-1", false, 0).unwrap().len(), 1);
        assert_eq!(store.reactions_for_context("group-1", true, 0).unwrap().len(), 2);
        // Rebuild from the envelope store alone.
        store
            .connection()
            .execute_batch("DELETE FROM reactions; DELETE FROM reactions_meta;")
            .unwrap();
        assert_eq!(store.reactions_for_context("group-1", false, 0).unwrap().len(), 1);
    }

    #[test]
    fn supersede_and_removal_version_rule() {
        let store = test_store();
        let alice = make_member(&store, "Alice");
        let first = build_reaction_envelope(
            &alice,
            "phone",
            &base_reaction("❤️", false, 1_700_000_100),
        )
        .unwrap();
        verify_reaction_envelope(&store, &first, 1_700_000_200).unwrap();
        store.gossip_store_save_envelope(&first, u64::MAX / 2).unwrap();

        // An older version is stale.
        let stale = build_reaction_envelope(
            &alice,
            "phone",
            &base_reaction("👍", false, 1_700_000_050),
        )
        .unwrap();
        let err = verify_reaction_envelope(&store, &stale, 1_700_000_300).unwrap_err();
        assert!(matches!(err, Error::StaleVersion(_)), "got {err}");

        // A newer emoji supersedes; a still newer removal
        // (tombstone) verifies too.
        let newer = build_reaction_envelope(
            &alice,
            "phone",
            &base_reaction("🎉", false, 1_700_000_400),
        )
        .unwrap();
        verify_reaction_envelope(&store, &newer, 1_700_000_500).unwrap();
        store.gossip_store_save_envelope(&newer, u64::MAX / 2).unwrap();
        let removed = build_reaction_envelope(
            &alice,
            "phone",
            &base_reaction("", true, 1_700_000_600),
        )
        .unwrap();
        let verified = verify_reaction_envelope(&store, &removed, 1_700_000_700).unwrap();
        assert!(verified.removed);
    }
}
