//! Sender sessions for group conversations (DESIGN.md §9,
//! Phase B4).
//!
//! The decided scheme is Megolm-style **sender sessions**: for
//! each group conversation, each sending device holds one
//! shared **session root key**. The root key is handed out
//! **once** to every other member's enrolled device as a
//! signed share (a [`GroupKeyShare`] record in an envelope,
//! the key itself wrapped per recipient device with the
//! existing `crypto_box` wrap machinery). After the handout,
//! group messages are encrypted **once** under per-message
//! keys stepped forward from the root key by a one-way hash
//! ratchet — no per-message recipient wrap list rides along.
//!
//! Crypto choices (DESIGN.md §9): XChaCha20-Poly1305 with the
//! full 16-byte tag (the extended-nonce member of the
//! ChaCha20-Poly1305 family; the 24-byte nonce also matches
//! the frozen `Message` field shape). Megolm v1's AES-CBC +
//! truncated HMAC is deliberately NOT copied. Ratchet:
//! `message_key(i) = SHA256("TWMESSAGEKEY\0" || chain(i))`,
//! `chain(i+1) = SHA256("TWCHAINKEY\0" || chain(i))`, chain(0)
//! = root key. The per-message nonce is derived from the
//! message key, which is used exactly once, so nonce reuse is
//! impossible. The AEAD associated data binds group id,
//! session id, message index and sender member key, so a
//! ciphertext cannot be transplanted into another
//! conversation, session or position. (The frozen `Message`
//! signing digest predates the session fields, so the
//! member-key signature covers header + ciphertext hash and
//! the session id / index are authenticated by the AEAD
//! associated data instead.)
//!
//! Receiver window: a message up to [`MAX_MESSAGE_GAP`]
//! indices ahead of the next expected index is accepted, with
//! the skipped message keys cached in the store (bounded by
//! the gap) so out-of-order delivery still decrypts. Anything
//! further ahead is rejected, as is an already-consumed index
//! (replay). Every rejection is logged with its reason —
//! nothing fails silently.
//!
//! Rotation happens on membership change only: when a member
//! joins or a device is revoked, the sender starts a fresh
//! session ([`start_session`] again) and shares it with the
//! then-current device set. A new member reads from their
//! join point forward (they never receive the old session);
//! a revoked device receives no share of the new session.
//! There is deliberately no lost-phone re-keying beyond
//! this — William accepted that risk on Nov 14, 2026
//! (iMessage keys never rotate either).
//!
//! Parental visibility (settled model, Dec 2, 2026): a kid
//! (role `user`) is viewable only when the household master
//! switch is ON, the kid's per-member `monitored` flag is ON,
//! and a level is set. At `full` the trusted devices of every
//! admin (founder + super users) who is not already a
//! conversation member receive shares, and every key-holder
//! box's reader pubkey receives a box share; at
//! `recipients_and_times` those admins receive content-free
//! [`ConversationMetadata`] records, never a key. The old
//! `parents_of` link model grants nothing here. An admin who
//! IS a member is an ordinary member. [`compute_distribution`]
//! is where the rule is applied.

pub(crate) mod tables;

use std::fmt;

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{Key, KeyInit, XChaCha20Poly1305, XNonce};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
#[cfg(test)]
use ed25519_dalek::{Signer, SigningKey};
use prost::Message as _;
use sha2::{Digest, Sha256};
#[cfg(test)]
use zeroize::Zeroizing;

use crate::encryption::{self, SYMMETRIC_KEY_SIZE};
#[cfg(test)]
use crate::encryption::wrap_key_for_recipient;
use crate::content::{ContentKind, Here, Refusal, Rejection, Rules, Sound, Then};
use crate::scanner::BoxScanner;
use crate::keystore::{self, Keystore};
#[cfg(test)]
use crate::keystore::{fill_random, MemberKeystore};
use crate::proto::{Envelope, GroupKeyShare, Message};
#[cfg(test)]
use crate::proto::{ConversationMetadata, EnvelopeHeader, MessageHeader};
use crate::store::{Store, PUBKEY_SIZE};
use crate::visibility::tables::VisibilityLevel;
use crate::family::tables::HouseholdMemberRole;
use crate::validation;

/// `CONTENT_GROUP_KEY_SHARE` (`envelope.proto`).
pub const CONTENT_GROUP_KEY_SHARE: u32 = 25;
/// `CONTENT_CONVERSATION_METADATA` (`envelope.proto`).
pub const CONTENT_CONVERSATION_METADATA: u32 = 35;

/// Conversation (group) id size in bytes.
pub const GROUP_ID_SIZE: usize = 16;
/// Session id size in bytes.
pub const SESSION_ID_SIZE: usize = 16;
/// Maximum number of message indices a receiver will skip
/// ahead in one session. A message further ahead than this
/// is rejected ([`Error::TooFarAhead`]); the bound also caps
/// the skipped-key cache at `MAX_MESSAGE_GAP` entries.
pub const MAX_MESSAGE_GAP: u64 = 1000;

/// Domain separator for the chain-step hash.
const CHAIN_STEP_DOMAIN: &[u8] = b"TWCHAINKEY\0";
/// Domain separator for the message-key hash.
const MESSAGE_KEY_DOMAIN: &[u8] = b"TWMESSAGEKEY\0";
#[cfg(test)]
/// Domain separator for the message-nonce hash.
const MESSAGE_NONCE_DOMAIN: &[u8] = b"TWMSGNONCE\0";
/// Domain separator for the AEAD associated data.
const MESSAGE_AAD_DOMAIN: &[u8] = b"TWGROUPMSG\0";
/// Domain separator for the group key share signing digest.
pub const GROUP_SHARE_DOMAIN: &[u8] = b"TWGROUPSHARE\0";

/// Error type for sender-session operations.
#[derive(Debug)]
pub enum Error {
    /// Keystore failure (not loaded, I/O, crypto).
    Keystore(keystore::Error),
    /// Store failure.
    Store(crate::store::Error),
    /// Structurally invalid input (wrong field sizes, missing
    /// header, not a session message, ...).
    Malformed(String),
    /// A signature (share signature or envelope signature)
    /// does not verify.
    BadSignature,
    /// The share (or wrap) names a different recipient than
    /// the device trying to open it.
    NotRecipient,
    /// The sending device is not an enrolled, currently
    /// trusted device of its member.
    SenderNotEnrolled(String),
    /// The recipient device is not enrolled, or is revoked /
    /// otherwise not currently trusted.
    RecipientNotEnrolled(String),
    /// This device holds no state for the session (it never
    /// received — or no longer holds — a share).
    UnknownSession,
    /// The message index was already consumed: a replay.
    Replay { index: u64 },
    /// The message index is beyond the skip window.
    TooFarAhead { index: u64, next_index: u64 },
    /// AEAD or box failure (tampered ciphertext/wrap, wrong
    /// keys).
    Crypto(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Keystore(e) => write!(f, "keystore error: {e}"),
            Error::Store(e) => write!(f, "store error: {e}"),
            Error::Malformed(m) => write!(f, "malformed: {m}"),
            Error::BadSignature => write!(f, "signature does not verify"),
            Error::NotRecipient => write!(f, "not addressed to this device"),
            Error::SenderNotEnrolled(m) => write!(f, "sender device not enrolled/trusted: {m}"),
            Error::RecipientNotEnrolled(m) => {
                write!(f, "recipient device not enrolled/trusted: {m}")
            }
            Error::UnknownSession => write!(f, "no session state held for this session"),
            Error::Replay { index } => write!(f, "message index {index} already consumed"),
            Error::TooFarAhead { index, next_index } => {
                write!(f, "message index {index} too far ahead of next expected {next_index}")
            }
            Error::Crypto(m) => write!(f, "crypto error: {m}"),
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

impl From<encryption::Error> for Error {
    fn from(e: encryption::Error) -> Self {
        match e {
            encryption::Error::NotRecipient => Error::NotRecipient,
            encryption::Error::NotInitialized => {
                Error::Keystore(keystore::Error::NotLoaded)
            }
            other => Error::Crypto(other.to_string()),
        }
    }
}

/// Session result alias.
pub type Result<T> = std::result::Result<T, Error>;

fn malformed(msg: &str) -> Error {
    Error::Malformed(msg.to_string())
}

fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn key_arg<'a>(field: &'a [u8], name: &str) -> Result<&'a [u8; PUBKEY_SIZE]> {
    <&[u8; PUBKEY_SIZE]>::try_from(field)
        .map_err(|_| malformed(&format!("{name} is not {PUBKEY_SIZE} bytes")))
}

#[cfg(test)]
fn sign_digest(keystore: &Keystore, digest: &[u8; 32]) -> Result<Vec<u8>> {
    let secret = keystore.get_private_key()?;
    let signing = SigningKey::from_keypair_bytes(&secret)
        .map_err(|e| malformed(&format!("secret key is not a valid keypair: {e}")))?;
    Ok(signing.sign(digest).to_bytes().to_vec())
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

// ---------------------------------------------------------------------------
// Hash ratchet (per-message keys)
// ---------------------------------------------------------------------------

/// The message key for the message sent under `chain_key`:
/// `SHA256("TWMESSAGEKEY\0" || chain_key)`. One-way: holding
/// a message key reveals nothing about the chain.
pub fn derive_message_key(chain_key: &[u8; SYMMETRIC_KEY_SIZE]) -> [u8; SYMMETRIC_KEY_SIZE] {
    let mut hasher = Sha256::new();
    hasher.update(MESSAGE_KEY_DOMAIN);
    hasher.update(chain_key);
    hasher.finalize().into()
}

/// Step the chain forward: `SHA256("TWCHAINKEY\0" ||
/// chain_key)`. One-way: an old message key (or an old chain
/// key) cannot produce a later message key.
pub fn advance_chain_key(chain_key: &[u8; SYMMETRIC_KEY_SIZE]) -> [u8; SYMMETRIC_KEY_SIZE] {
    let mut hasher = Sha256::new();
    hasher.update(CHAIN_STEP_DOMAIN);
    hasher.update(chain_key);
    hasher.finalize().into()
}

#[cfg(test)]
/// The 24-byte XChaCha nonce for a message key:
/// `SHA256("TWMSGNONCE\0" || message_key)[..24]`. Message
/// keys are used exactly once, so the derived nonce is
/// unique per key.
fn message_nonce(message_key: &[u8; SYMMETRIC_KEY_SIZE]) -> [u8; 24] {
    let digest = {
        let mut hasher = Sha256::new();
        hasher.update(MESSAGE_NONCE_DOMAIN);
        hasher.update(message_key);
        hasher.finalize()
    };
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&digest[..24]);
    nonce
}

/// AEAD associated data binding a session ciphertext to its
/// conversation, session, position and sender.
fn message_aad(
    group_id: &[u8],
    session_id: &[u8],
    message_index: u64,
    sender_member_pubkey: &[u8; PUBKEY_SIZE],
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(MESSAGE_AAD_DOMAIN.len() + 16 + 16 + 8 + 32);
    aad.extend_from_slice(MESSAGE_AAD_DOMAIN);
    aad.extend_from_slice(group_id);
    aad.extend_from_slice(session_id);
    aad.extend_from_slice(&message_index.to_le_bytes());
    aad.extend_from_slice(sender_member_pubkey);
    aad
}

#[cfg(test)]
fn seal_message(
    message_key: &[u8; SYMMETRIC_KEY_SIZE],
    nonce: &[u8; 24],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(message_key));
    cipher
        .encrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| Error::Crypto("session message encryption failed".to_string()))
}

fn open_message(
    message_key: &[u8; SYMMETRIC_KEY_SIZE],
    nonce: &[u8; 24],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(message_key));
    cipher
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| Error::Crypto("session message decryption failed".to_string()))
}

// ---------------------------------------------------------------------------
// Group key shares
// ---------------------------------------------------------------------------

/// Signing digest for a group key share:
/// `SHA256("TWGROUPSHARE\0" || group_id || session_id ||
/// sender_member || sender_device || recipient_member ||
/// recipient_device || created_at (LE u64) ||
/// wrapped_key_hash)`. The wrapped-key hash binds the actual
/// key material in the envelope's wrap to this recipient, so
/// a relay cannot swap or retarget wraps.
pub fn group_share_digest(
    group_id: &[u8],
    session_id: &[u8],
    sender_member_pubkey: &[u8; PUBKEY_SIZE],
    sender_device_pubkey: &[u8; PUBKEY_SIZE],
    recipient_member_pubkey: &[u8; PUBKEY_SIZE],
    recipient_device_pubkey: &[u8; PUBKEY_SIZE],
    created_at: u64,
    wrapped_key_hash: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(GROUP_SHARE_DOMAIN);
    hasher.update(group_id);
    hasher.update(session_id);
    hasher.update(sender_member_pubkey);
    hasher.update(sender_device_pubkey);
    hasher.update(recipient_member_pubkey);
    hasher.update(recipient_device_pubkey);
    hasher.update(created_at.to_le_bytes());
    hasher.update(wrapped_key_hash);
    hasher.finalize().into()
}

#[cfg(test)]
/// Build one signed share envelope handing `root_key` of
/// session `session_id` in conversation `group_id` from the
/// sender's device `device_label` (in `sender`) to one
/// recipient device. The share record rides in the clear as
/// the envelope payload (it holds no key material); the root
/// key itself is the envelope's single key wrap. The
/// envelope's `payload_nonce` is zero-filled: there is no
/// payload cipher for a share.
pub fn build_share_envelope(
    sender: &MemberKeystore,
    device_label: &str,
    recipient_member_pubkey: &[u8; PUBKEY_SIZE],
    recipient_device_pubkey: &[u8; PUBKEY_SIZE],
    group_id: &[u8; GROUP_ID_SIZE],
    session_id: &[u8; SESSION_ID_SIZE],
    root_key: &[u8; SYMMETRIC_KEY_SIZE],
    created_at: u64,
) -> Result<Envelope> {
    let sender_member_pubkey = sender.member_public_key()?;
    let device_keystore = sender
        .device_keystore(device_label)
        .ok_or_else(|| malformed(&format!("no device key labelled {device_label:?}")))?;
    let sender_device_pubkey = device_keystore.get_public_key()?;

    let (ephemeral_pubkey, wrap) = wrap_key_for_recipient(recipient_device_pubkey, root_key)?;
    let wrapped_key_hash = sha256(&wrap.wrapped_key);
    let digest = group_share_digest(
        group_id,
        session_id,
        &sender_member_pubkey,
        &sender_device_pubkey,
        recipient_member_pubkey,
        recipient_device_pubkey,
        created_at,
        &wrapped_key_hash,
    );
    let signature = sign_digest(device_keystore, &digest)?;

    let share = GroupKeyShare {
        group_id: group_id.to_vec(),
        session_id: session_id.to_vec(),
        sender_member_pubkey: sender_member_pubkey.to_vec(),
        sender_device_pubkey: sender_device_pubkey.to_vec(),
        recipient_member_pubkey: recipient_member_pubkey.to_vec(),
        recipient_device_pubkey: recipient_device_pubkey.to_vec(),
        created_at,
        wrapped_key_hash: wrapped_key_hash.to_vec(),
        signature,
    };

    let mut envelope = Envelope {
        header: Some(EnvelopeHeader {
            version: 1,
            content_type: CONTENT_GROUP_KEY_SHARE,
            schema_version: 1,
            timestamp: created_at,
            sender_pubkey: sender_device_pubkey.to_vec(),
            recipients_pubkey: vec![recipient_device_pubkey.to_vec()],
            group_id: group_id.to_vec(),
        }),
        payload_nonce: vec![0u8; 24],
        ephemeral_pubkey,
        payload_ciphertext: share.encode_to_vec(),
        keywraps: vec![wrap],
        signature: Vec::new(),
    };
    let envelope_digest = validation::compute_envelope_signing_digest(&envelope)
        .ok_or_else(|| malformed("share envelope signing digest cannot be computed"))?;
    envelope.signature = sign_digest(device_keystore, &envelope_digest)?;
    Ok(envelope)
}

/// Verify a share envelope for ingest (node side) or
/// acceptance (recipient side): structure, header/payload
/// agreement, the wrap binding, the envelope signature, the
/// share signature, and — against `store` — that the sending
/// device and the recipient device are both enrolled and
/// currently trusted (not revoked, certificate valid) at
/// `now`. Every rejection is logged with its reason before
/// the error is returned. Returns the parsed share record.
pub fn verify_share_envelope(
    store: &Store,
    envelope: &Envelope,
    now: u64,
) -> Result<GroupKeyShare> {
    match verify_share_envelope_inner(store, envelope, now) {
        Ok(share) => Ok(share),
        Err(e) => {
            let sender = envelope
                .header
                .as_ref()
                .map(|h| hex(&h.sender_pubkey))
                .unwrap_or_else(|| "none".to_string());
            eprintln!("sessions: rejected group key share sender={sender}: {e}");
            Err(e)
        }
    }
}

fn verify_share_envelope_inner(
    store: &Store,
    envelope: &Envelope,
    now: u64,
) -> Result<GroupKeyShare> {
    verify_share_envelope_inner_checked(store, envelope, now, true)
}

fn verify_share_envelope_inner_checked(
    store: &Store,
    envelope: &Envelope,
    now: u64,
    check_enrollment: bool,
) -> Result<GroupKeyShare> {
    let header = envelope
        .header
        .as_ref()
        .ok_or_else(|| malformed("share envelope has no header"))?;
    if header.content_type != CONTENT_GROUP_KEY_SHARE {
        return Err(malformed(&format!(
            "content type {} is not a group key share",
            header.content_type
        )));
    }
    let share = GroupKeyShare::decode(envelope.payload_ciphertext.as_slice())
        .map_err(|e| malformed(&format!("share payload does not decode: {e}")))?;
    if share.group_id.len() != GROUP_ID_SIZE {
        return Err(malformed("share group_id is not 16 bytes"));
    }
    if share.session_id.len() != SESSION_ID_SIZE {
        return Err(malformed("share session_id is not 16 bytes"));
    }
    let sender_member = key_arg(&share.sender_member_pubkey, "sender_member_pubkey")?;
    let sender_device = key_arg(&share.sender_device_pubkey, "sender_device_pubkey")?;
    let recipient_member = key_arg(&share.recipient_member_pubkey, "recipient_member_pubkey")?;
    let recipient_device = key_arg(&share.recipient_device_pubkey, "recipient_device_pubkey")?;
    if share.wrapped_key_hash.len() != 32 {
        return Err(malformed("share wrapped_key_hash is not 32 bytes"));
    }

    // Header and payload must agree about who this share is
    // from, who it is for, and which conversation it keys.
    if header.sender_pubkey != share.sender_device_pubkey {
        return Err(malformed("header sender is not the share's sender device"));
    }
    if header.recipients_pubkey != vec![share.recipient_device_pubkey.clone()] {
        return Err(malformed("header recipients are not the share's recipient device"));
    }
    if header.group_id != share.group_id {
        return Err(malformed("header group_id is not the share's group_id"));
    }

    // Exactly one wrap, naming the recipient device, and the
    // share must bind that exact wrap.
    if envelope.keywraps.len() != 1 {
        return Err(malformed("share envelope must carry exactly one key wrap"));
    }
    let wrap = &envelope.keywraps[0];
    if wrap.recipient_pubkey != share.recipient_device_pubkey {
        return Err(malformed("key wrap does not name the share's recipient device"));
    }
    if sha256(&wrap.wrapped_key) != share.wrapped_key_hash.as_slice() {
        return Err(malformed("key wrap does not match the share's wrapped_key_hash"));
    }

    // The envelope signature (sender device, over the frozen
    // envelope digest) and the share signature (sender device,
    // over the share digest) must both verify.
    if !validation::verify_envelope_signature(envelope) {
        return Err(Error::BadSignature);
    }
    let mut wrapped_key_hash = [0u8; 32];
    wrapped_key_hash.copy_from_slice(&share.wrapped_key_hash);
    let digest = group_share_digest(
        &share.group_id,
        &share.session_id,
        sender_member,
        sender_device,
        recipient_member,
        recipient_device,
        share.created_at,
        &wrapped_key_hash,
    );
    verify_digest_signature(sender_device, &digest, &share.signature)?;

    // Enrollment: shares move only between enrolled, verified
    // devices (DESIGN.md §9 hard rule). Box shares skip this:
    // their recipient is a key-holder box reader key, gated by
    // `household_box_reader_pubkeys` in `accept_box_share`.
    store
        .check_actor(sender_member, sender_device, now)
        .map_err(|e| Error::SenderNotEnrolled(crate::store::actor_gate_message(e)))?;
    if check_enrollment {
        store
            .check_actor(recipient_member, recipient_device, now)
            .map_err(|e| Error::RecipientNotEnrolled(crate::store::actor_gate_message(e)))?;
    }
    Ok(share)
}

#[cfg(test)]
/// Accept a share envelope as the recipient device: verify
/// it (including the ingest enrollment checks), unwrap the
/// session root key with our device key, and store our
/// `received` ratchet state plus the share audit record.
/// Returns the session id.
pub fn accept_share(
    store: &Store,
    envelope: &Envelope,
    member: &MemberKeystore,
    device_label: &str,
    now: u64,
) -> Result<[u8; SESSION_ID_SIZE]> {
    let share = verify_share_envelope(store, envelope, now)?;
    let our_member = member.member_public_key()?;
    let device_keystore = member
        .device_keystore(device_label)
        .ok_or_else(|| malformed(&format!("no device key labelled {device_label:?}")))?;
    let our_device = device_keystore.get_public_key()?;
    if share.recipient_member_pubkey != our_member.as_slice()
        || share.recipient_device_pubkey != our_device.as_slice()
    {
        return Err(Error::NotRecipient);
    }
    let root_key = crate::encryption::unwrap_wrapped_key(
        &envelope.ephemeral_pubkey,
        &envelope.keywraps[0],
        device_keystore,
    )?;
    let sender_member = key_arg(&share.sender_member_pubkey, "sender_member_pubkey")?;
    let sender_device = key_arg(&share.sender_device_pubkey, "sender_device_pubkey")?;
    store.session_save(
        &share.session_id,
        &our_device,
        &share.group_id,
        sender_member,
        sender_device,
        "received",
        &root_key,
        0,
        now,
    )?;
    store.share_record_insert(
        &share.session_id,
        &share.group_id,
        sender_member,
        sender_device,
        &our_member,
        &our_device,
        &envelope.encode_to_vec(),
    )?;
    let mut session_id = [0u8; SESSION_ID_SIZE];
    session_id.copy_from_slice(&share.session_id);
    Ok(session_id)
}

#[cfg(test)]
/// Build a share envelope for a key-holder box's reader pubkey.
/// The reader key names both recipient fields: it is not a member
/// device, so these envelopes must not go through
/// [`verify_share_envelope`]/[`accept_share`]; use
/// [`accept_box_share`].
pub fn build_box_share_envelope(
    sender: &MemberKeystore,
    device_label: &str,
    reader_pubkey: &[u8; PUBKEY_SIZE],
    group_id: &[u8; GROUP_ID_SIZE],
    session_id: &[u8; SESSION_ID_SIZE],
    root_key: &[u8; SYMMETRIC_KEY_SIZE],
    created_at: u64,
) -> Result<Envelope> {
    build_share_envelope(
        sender, device_label, reader_pubkey, reader_pubkey, group_id, session_id, root_key,
        created_at,
    )
}

/// Accept a box share as the box: verify signatures (sender must
/// be enrolled; the box recipient is gated on being a current
/// key-holder reader), unwrap with the reader keypair, and store
/// `received` ratchet state owned by the reader pubkey so
/// [`decrypt_session_message`] works for the box. Never logs keys.
pub fn accept_box_share(
    store: &Store,
    envelope: &Envelope,
    reader_keystore: &Keystore,
    now: u64,
) -> Result<[u8; SESSION_ID_SIZE]> {
    let share = verify_share_envelope_inner_checked(store, envelope, now, false)?;
    let reader_pubkey = reader_keystore.get_public_key()?;
    if share.recipient_member_pubkey != reader_pubkey.as_slice()
        || share.recipient_device_pubkey != reader_pubkey.as_slice()
    {
        return Err(Error::NotRecipient);
    }
    if !store.household_box_reader_pubkeys()?.contains(&reader_pubkey) {
        return Err(Error::RecipientNotEnrolled(
            "reader is not a key-holder box".to_string(),
        ));
    }
    let root_key = crate::encryption::unwrap_wrapped_key(
        &envelope.ephemeral_pubkey,
        &envelope.keywraps[0],
        reader_keystore,
    )?;
    let sender_member = key_arg(&share.sender_member_pubkey, "sender_member_pubkey")?;
    let sender_device = key_arg(&share.sender_device_pubkey, "sender_device_pubkey")?;
    store.session_save(
        &share.session_id,
        &reader_pubkey,
        &share.group_id,
        sender_member,
        sender_device,
        "received",
        &root_key,
        0,
        now,
    )?;
    store.share_record_insert(
        &share.session_id,
        &share.group_id,
        sender_member,
        sender_device,
        &reader_pubkey,
        &reader_pubkey,
        &envelope.encode_to_vec(),
    )?;
    let mut session_id = [0u8; SESSION_ID_SIZE];
    session_id.copy_from_slice(&share.session_id);
    Ok(session_id)
}

// ---------------------------------------------------------------------------
// Distribution (membership + revocation + visibility)
// ---------------------------------------------------------------------------

/// The result of computing who receives what for one sender
/// session in one conversation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ShareDistribution {
    /// (member, device) pairs that receive a session share:
    /// every trusted device of every conversation member
    /// (except the sending device itself), plus the trusted
    /// devices of non-member admins when a kid in the
    /// conversation is at effective `full`.
    pub devices: Vec<([u8; PUBKEY_SIZE], [u8; PUBKEY_SIZE])>,
    /// Non-member admins at effective `recipients_and_times`
    /// for a kid in the conversation: content-free metadata
    /// records, never a key. (Field name kept from the retired
    /// parent-link model; these are admins as a class.)
    pub metadata_parents: Vec<[u8; PUBKEY_SIZE]>,
    /// The subset of non-member admins included in `devices`
    /// via effective `full` (informational).
    pub full_parents: Vec<[u8; PUBKEY_SIZE]>,
    /// Reader pubkeys of key-holder boxes, present only when
    /// some kid in the conversation is at effective `full`.
    pub box_reader_pubkeys: Vec<[u8; PUBKEY_SIZE]>,
}

/// Append (member, device) to a distribution's device list
/// if not already present.
fn push_device(
    dist: &mut ShareDistribution,
    member: [u8; PUBKEY_SIZE],
    device: [u8; PUBKEY_SIZE],
) {
    if !dist.devices.contains(&(member, device)) {
        dist.devices.push((member, device));
    }
}

/// Compute the share distribution for a session sent by
/// (`sender_member`, `sender_device`) in `group_id`, at
/// `now`: conversation membership from the store, only
/// enrolled + currently trusted devices, and the parental
/// visibility rule for children in the conversation whose
/// parents are not themselves members.
/// The trusted devices of the group's other members that a sender
/// session cannot reach: none of its shares came through this box to
/// them. A message under such a session is one they could never read
/// (Dec 25: an iPhone kept sending under a session the Android in the
/// same neighborhood never held, so its posts showed "[could not
/// decrypt]"), so the submit path refuses it as retired and the sender
/// rotates to a session shared with every device. Only the group's
/// members count, the people the message is addressed to: the sender's
/// own other devices and the parents a kid's visibility adds are not
/// what this guards, and their shares are left as they were.
pub fn session_misses_devices(
    store: &Store,
    group_id: &[u8],
    sender_member: &[u8; PUBKEY_SIZE],
    session_id: &[u8],
    now: u64,
) -> Result<Vec<([u8; PUBKEY_SIZE], [u8; PUBKEY_SIZE])>> {
    let reach = store.session_share_reach(session_id)?;
    let sender_device = reach.first().map(|(device, _)| *device).unwrap_or([0u8; PUBKEY_SIZE]);
    let reached: std::collections::BTreeSet<[u8; PUBKEY_SIZE]> = reach.iter().map(|(_, device)| *device).collect();
    let members = store.conversation_members(group_id)?;
    Ok(compute_distribution(store, group_id, sender_member, &sender_device, now)?
        .devices
        .into_iter()
        .filter(|(member, device)| member != sender_member && members.contains(member) && !reached.contains(device))
        .collect())
}

pub fn compute_distribution(
    store: &Store,
    group_id: &[u8],
    sender_member: &[u8; PUBKEY_SIZE],
    sender_device: &[u8; PUBKEY_SIZE],
    now: u64,
) -> Result<ShareDistribution> {
    let mut members = store.conversation_members(group_id)?;
    if !members.contains(sender_member) {
        members.push(*sender_member);
    }
    let member_set: std::collections::BTreeSet<[u8; PUBKEY_SIZE]> =
        members.iter().copied().collect();

    let mut distribution = ShareDistribution::default();

    // Members' trusted devices (the sending device already
    // holds the key by definition).
    for member in &members {
        for entry in store.device_list(member)? {
            if store.device_is_trusted(member, &entry.device_pubkey, now)?
                && !(*member == *sender_member && entry.device_pubkey == *sender_device)
            {
                push_device(&mut distribution, *member, entry.device_pubkey);
            }
        }
    }

    // Admin visibility for kids (role `user`) in the
    // conversation: admins as a class, never `parents_of` links.
    let admins = store.admin_member_pubkeys()?;
    let mut any_full = false;
    for child in &members {
        if store.member_role_get(child)? != crate::family::tables::HouseholdMemberRole::User {
            continue;
        }
        match store.visibility_effective_get(child)? {
            VisibilityLevel::Full => {
                any_full = true;
                for admin in &admins {
                    if member_set.contains(admin) {
                        continue; // a member admin is an ordinary member
                    }
                    if !distribution.full_parents.contains(admin) {
                        distribution.full_parents.push(*admin);
                    }
                    for entry in store.device_list(admin)? {
                        if store.device_is_trusted(admin, &entry.device_pubkey, now)? {
                            push_device(&mut distribution, *admin, entry.device_pubkey);
                        }
                    }
                }
            }
            VisibilityLevel::RecipientsAndTimes => {
                for admin in &admins {
                    if member_set.contains(admin) {
                        continue;
                    }
                    if !distribution.metadata_parents.contains(admin) {
                        distribution.metadata_parents.push(*admin);
                    }
                }
            }
            VisibilityLevel::None => {}
        }
    }
    if any_full {
        distribution.box_reader_pubkeys = store.household_box_reader_pubkeys()?;
    }

    // An admin who receives the key at `full` for any kid
    // needs no metadata records.
    distribution
        .metadata_parents
        .retain(|p| !distribution.full_parents.contains(p));
    Ok(distribution)
}

// ---------------------------------------------------------------------------
// Session lifecycle
// ---------------------------------------------------------------------------

#[cfg(test)]
/// A freshly started sender session: its id, the share
/// envelopes to distribute (one per recipient device), and
/// the distribution they were computed from (so the caller
/// can address metadata records for later messages).
#[derive(Debug)]
pub struct StartedSession {
    /// The new session's id.
    pub session_id: [u8; SESSION_ID_SIZE],
    /// One share envelope per recipient device.
    pub shares: Vec<Envelope>,
    /// One share envelope per key-holder box reader pubkey.
    pub box_shares: Vec<Envelope>,
    /// The distribution the shares were computed from.
    pub distribution: ShareDistribution,
}

#[cfg(test)]
/// Start a sender session for `group_id` from the sender's
/// device `device_label`: generate a fresh root key, store
/// our `own` ratchet state, and build one signed share
/// envelope per device in the current distribution. This is
/// both the initial session creation and the rotation
/// operation — after a membership change (a member joined,
/// a device was revoked), starting a fresh session and
/// sharing it with the then-current device set is exactly
/// the rotation the design calls for; old sessions are left
/// untouched so history stays readable by those who held it.
pub fn start_session(
    store: &Store,
    sender: &MemberKeystore,
    device_label: &str,
    group_id: &[u8; GROUP_ID_SIZE],
    now: u64,
) -> Result<StartedSession> {
    let sender_member = sender.member_public_key()?;
    let sender_device = sender
        .device_public_key(device_label)
        .ok_or_else(|| malformed(&format!("no device key labelled {device_label:?}")))?;

    let mut session_id = [0u8; SESSION_ID_SIZE];
    fill_random(&mut session_id)?;
    let mut root_key = Zeroizing::new([0u8; SYMMETRIC_KEY_SIZE]);
    fill_random(&mut *root_key)?;

    store.session_save(
        &session_id,
        &sender_device,
        group_id,
        &sender_member,
        &sender_device,
        "own",
        &*root_key,
        0,
        now,
    )?;

    let distribution = compute_distribution(store, group_id, &sender_member, &sender_device, now)?;
    let mut shares = Vec::with_capacity(distribution.devices.len());
    for (member, device) in &distribution.devices {
        let envelope = build_share_envelope(
            sender,
            device_label,
            member,
            device,
            group_id,
            &session_id,
            &root_key,
            now,
        )?;
        store.share_record_insert(
            &session_id,
            group_id,
            &sender_member,
            &sender_device,
            member,
            device,
            &envelope.encode_to_vec(),
        )?;
        shares.push(envelope);
    }
    let mut box_shares = Vec::with_capacity(distribution.box_reader_pubkeys.len());
    for reader in &distribution.box_reader_pubkeys {
        let envelope = build_box_share_envelope(
            sender,
            device_label,
            reader,
            group_id,
            &session_id,
            &root_key,
            now,
        )?;
        store.share_record_insert(
            &session_id,
            group_id,
            &sender_member,
            &sender_device,
            reader,
            reader,
            &envelope.encode_to_vec(),
        )?;
        box_shares.push(envelope);
    }
    Ok(StartedSession {
        session_id,
        shares,
        box_shares,
        distribution,
    })
}

#[cfg(test)]
/// Rotate a conversation's sender session after a membership
/// change: a fresh session shared with the current device
/// set. Identical to [`start_session`] by design — the name
/// exists so call sites read as the operation the design
/// describes.
pub fn rotate_session(
    store: &Store,
    sender: &MemberKeystore,
    device_label: &str,
    group_id: &[u8; GROUP_ID_SIZE],
    now: u64,
) -> Result<StartedSession> {
    start_session(store, sender, device_label, group_id, now)
}

// ---------------------------------------------------------------------------
// Session messages
// ---------------------------------------------------------------------------

#[cfg(test)]
/// Encrypt one group message under our `own` session
/// `session_id`: derive the message key at the current
/// index, step and persist the ratchet BEFORE sealing (an
/// index is never reused, even on failure), and return the
/// wire `Message` — legacy header/signature shape, session
/// fields set, no key wraps. The plaintext is the serialized
/// payload (a `GroupMessage` proto for chat). Signing is by
/// the member key, as the message path expects.
#[allow(clippy::too_many_arguments)]
pub fn encrypt_session_message(
    store: &Store,
    session_id: &[u8; SESSION_ID_SIZE],
    sender: &MemberKeystore,
    device_label: &str,
    recipient_members: &[[u8; PUBKEY_SIZE]],
    plaintext: &[u8],
    timestamp: u64,
    now: u64,
) -> Result<Message> {
    let sender_member = sender.member_public_key()?;
    let sender_device = sender
        .device_public_key(device_label)
        .ok_or_else(|| malformed(&format!("no device key labelled {device_label:?}")))?;
    let row = store
        .session_get(session_id, &sender_device)?
        .ok_or(Error::UnknownSession)?;
    if row.direction != "own" {
        return Err(malformed("session is not an own (sending) session"));
    }
    let chain_key: [u8; SYMMETRIC_KEY_SIZE] = row
        .chain_key
        .as_slice()
        .try_into()
        .map_err(|_| malformed("stored chain key is not 32 bytes"))?;
    let index = row.next_index;
    let message_key = Zeroizing::new(derive_message_key(&chain_key));
    let next_chain = advance_chain_key(&chain_key);
    store.session_update_state(session_id, &sender_device, &next_chain, index + 1, now)?;

    let nonce = message_nonce(&message_key);
    let aad = message_aad(&row.group_id, session_id, index, &sender_member);
    let ciphertext = seal_message(&*message_key, &nonce, &aad, plaintext)?;

    let mut message = Message {
        header: Some(MessageHeader {
            version: 1,
            timestamp,
            sender_pubkey: sender_member.to_vec(),
            recipients_pubkey: recipient_members.iter().map(|k| k.to_vec()).collect(),
            group_id: row.group_id.clone(),
        }),
        payload_nonce: nonce.to_vec(),
        ephemeral_pubkey: sender_device.to_vec(),
        payload_ciphertext: ciphertext,
        keywraps: Vec::new(),
        signature: Vec::new(),
        session_id: session_id.to_vec(),
        message_index: index,
    };
    let digest = validation::compute_message_signing_digest(&message)
        .ok_or_else(|| malformed("session message signing digest cannot be computed"))?;
    message.signature = sign_digest(sender.member_keystore(), &digest)?;
    Ok(message)
}

/// Decrypt one session `Message` with this device's stored
/// ratchet state (`owner_device` is our device key). Handles
/// out-of-order delivery within [`MAX_MESSAGE_GAP`] via the
/// skipped-key cache; replays and far-future indices are
/// rejected and logged. State advances are persisted before
/// the plaintext is returned.
pub fn decrypt_session_message(
    store: &Store,
    owner_device: &[u8; PUBKEY_SIZE],
    message: &Message,
    now: u64,
) -> Result<Vec<u8>> {
    match decrypt_session_message_inner(store, owner_device, message, now) {
        Ok(plaintext) => Ok(plaintext),
        Err(e) => {
            eprintln!(
                "sessions: rejected session message session={} index={} for device={}: {e}",
                hex(&message.session_id),
                message.message_index,
                hex(owner_device)
            );
            Err(e)
        }
    }
}

fn decrypt_session_message_inner(
    store: &Store,
    owner_device: &[u8; PUBKEY_SIZE],
    message: &Message,
    now: u64,
) -> Result<Vec<u8>> {
    let header = message
        .header
        .as_ref()
        .ok_or_else(|| malformed("session message has no header"))?;
    if message.session_id.len() != SESSION_ID_SIZE {
        return Err(malformed("message carries no session id (not a session message)"));
    }
    let sender_member = key_arg(&header.sender_pubkey, "sender_pubkey")?;
    let session_id = message.session_id.as_slice();
    let index = message.message_index;
    let nonce: [u8; 24] = message
        .payload_nonce
        .as_slice()
        .try_into()
        .map_err(|_| malformed("session message payload_nonce is not 24 bytes"))?;
    let aad = message_aad(&header.group_id, session_id, index, sender_member);

    // A cached skipped key means this index was jumped over
    // earlier; it is consumed exactly once.
    if let Some(cached) = store.session_skipped_key_get(session_id, owner_device, index)? {
        let message_key: [u8; SYMMETRIC_KEY_SIZE] = cached
            .as_slice()
            .try_into()
            .map_err(|_| malformed("cached skipped key is not 32 bytes"))?;
        let plaintext = open_message(&message_key, &nonce, &aad, &message.payload_ciphertext)?;
        store.session_skipped_key_remove(session_id, owner_device, index)?;
        return Ok(plaintext);
    }

    let row = store
        .session_get(session_id, owner_device)?
        .ok_or(Error::UnknownSession)?;
    if index < row.next_index {
        return Err(Error::Replay { index });
    }
    if index > row.next_index.saturating_add(MAX_MESSAGE_GAP) {
        return Err(Error::TooFarAhead {
            index,
            next_index: row.next_index,
        });
    }

    // Ratchet forward to the message's index, caching the
    // message keys of the indices we skip.
    let mut chain_key: [u8; SYMMETRIC_KEY_SIZE] = row
        .chain_key
        .as_slice()
        .try_into()
        .map_err(|_| malformed("stored chain key is not 32 bytes"))?;
    let mut cur = row.next_index;
    let message_key = loop {
        let mk = derive_message_key(&chain_key);
        if cur == index {
            break mk;
        }
        store.session_skipped_key_put(session_id, owner_device, cur, &mk)?;
        chain_key = advance_chain_key(&chain_key);
        cur += 1;
    };
    let next_chain = advance_chain_key(&chain_key);
    store.session_update_state(session_id, owner_device, &next_chain, index + 1, now)?;
    open_message(&message_key, &nonce, &aad, &message.payload_ciphertext)
}

// ---------------------------------------------------------------------------
// Conversation metadata (recipients-and-times visibility)
// ---------------------------------------------------------------------------

#[cfg(test)]
/// Build the content-free metadata envelope addressed to
/// `parent_member` for one session message: conversation id,
/// sender, the conversation's member list, the message
/// timestamp, and the session/index correlator — no text, no
/// key material. The payload is encrypted with the standard
/// envelope mechanism wrapped to the parent's member key, and
/// the envelope is signed by the sender's member key.
#[allow(clippy::too_many_arguments)]
pub fn build_metadata_envelope(
    store: &Store,
    sender: &MemberKeystore,
    group_id: &[u8],
    session_id: &[u8; SESSION_ID_SIZE],
    message_index: u64,
    message_timestamp: u64,
    parent_member: &[u8; PUBKEY_SIZE],
) -> Result<Envelope> {
    let sender_member = sender.member_public_key()?;
    let members = store.conversation_members(group_id)?;
    let metadata = ConversationMetadata {
        group_id: group_id.to_vec(),
        sender_member_pubkey: sender_member.to_vec(),
        recipient_member_pubkeys: members.iter().map(|m| m.to_vec()).collect(),
        message_timestamp,
        session_id: session_id.to_vec(),
        message_index,
    };
    let mut envelope = Envelope {
        header: Some(EnvelopeHeader {
            version: 1,
            content_type: CONTENT_CONVERSATION_METADATA,
            schema_version: 1,
            timestamp: message_timestamp,
            sender_pubkey: sender_member.to_vec(),
            recipients_pubkey: vec![parent_member.to_vec()],
            group_id: group_id.to_vec(),
        }),
        payload_nonce: Vec::new(),
        ephemeral_pubkey: Vec::new(),
        payload_ciphertext: Vec::new(),
        keywraps: Vec::new(),
        signature: Vec::new(),
    };
    crate::encryption::encrypt_envelope_payload(
        &metadata.encode_to_vec(),
        &[*parent_member],
        &mut envelope,
        sender.member_keystore(),
    )?;
    let digest = validation::compute_envelope_signing_digest(&envelope)
        .ok_or_else(|| malformed("metadata envelope signing digest cannot be computed"))?;
    envelope.signature = sign_digest(sender.member_keystore(), &digest)?;
    Ok(envelope)
}

#[cfg(test)]
/// Collected per-session skipped-key state, for tests and
/// diagnostics: how many skipped keys a device holds.
pub fn skipped_key_count(
    store: &Store,
    session_id: &[u8],
    owner_device: &[u8; PUBKEY_SIZE],
) -> Result<u64> {
    Ok(store.session_skipped_key_count(session_id, owner_device)?)
}

/// The key to a conversation, sealed to one phone or to the box's own
/// reader (`CONTENT_GROUP_KEY_SHARE`).
pub struct ShareKind;

impl ContentKind for ShareKind {
    fn rules(&self) -> &'static Rules {
        &Rules {
            content_type: CONTENT_GROUP_KEY_SHARE,
            name: "group key share",
            title: "Group key share",
            author: "Share sender",
            table: None,
            house_only: false,
            members_may_submit: true,
            guests_may_submit: true,
            guests_may_read: true,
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
        let share = verify_share_envelope(store, envelope, now).map_err(Rejection::record)?;
        Ok(Sound::by(share.sender_member_pubkey.as_slice()).then(Some(Then::LogShare(share))))
    }

    /// A share for this box's own reader is accepted on the spot, under
    /// stricter rules. Any other is checked and stored.
    fn check_submitted(
        &self,
        here: &Here,
        envelope: &Envelope,
        requester: &[u8; PUBKEY_SIZE],
        now: u64,
    ) -> std::result::Result<Sound, Refusal> {
        let Rules { title, author, .. } = self.rules();
        let share = GroupKeyShare::decode(envelope.payload_ciphertext.as_slice())
            .map_err(|_| Refusal::new(400, "Invalid share payload"))?;
        if share.sender_member_pubkey != requester {
            return Err(Refusal::new(403, format!("{author} must be the requesting member")));
        }
        if is_box_share(here.store, &share) {
            let scanner = box_reader(here).map_err(|why| box_share_refused(title, why))?;
            if share.recipient_member_pubkey == scanner.reader_pubkey() {
                accept_submitted_box_share(here.store, scanner, envelope, &share, requester, now)
                    .map_err(|why| box_share_refused(title, why))?;
                // Accepting it logged it.
                return Ok(Sound::by(requester.as_slice()));
            }
            // For another box's reader: checked like any other share.
        }
        self.check_record(here.store, envelope, now).map_err(|e| e.refusal(title))
    }
}

fn box_share_refused(title: &str, why: String) -> Refusal {
    Refusal::new(403, format!("{title} rejected: {why}"))
}

/// Addressed to a box that the founder lets hold reading keys. A box
/// reader has no separate device, so it is named as both.
fn is_box_share(store: &Store, share: &GroupKeyShare) -> bool {
    share.recipient_member_pubkey == share.recipient_device_pubkey
        && store.household_box_reader_pubkeys().is_ok_and(|readers| {
            readers.iter().any(|r| r.as_slice() == share.recipient_member_pubkey)
        })
}

/// This box's reader, if it may hold reading keys. Running light is the
/// gate, whether or not a scanner is attached.
fn box_reader<'a>(here: &Here<'a>) -> std::result::Result<&'a BoxScanner, String> {
    if here.light {
        return Err(
            "this box runs light for this dataset and does not accept box shares".to_string()
        );
    }
    here.scanner.ok_or_else(|| "no scanner available to accept box share".to_string())
}

/// The box reads a conversation only for a kid whose messages a parent
/// may read in full. A share it already holds is left alone.
fn accept_submitted_box_share(
    store: &Store,
    scanner: &BoxScanner,
    envelope: &Envelope,
    share: &GroupKeyShare,
    owner: &[u8; PUBKEY_SIZE],
    now: u64,
) -> std::result::Result<(), String> {
    if store.member_role_get(owner).map_err(|e| e.to_string())? != HouseholdMemberRole::User {
        return Err("session owner is not a kid (role user)".to_string());
    }
    if store.visibility_effective_get(owner).map_err(|e| e.to_string())? != VisibilityLevel::Full {
        return Err("session owner is not at effective Full visibility".to_string());
    }
    let held = store
        .session_get(&share.session_id, scanner.reader_pubkey())
        .map_err(|e| e.to_string())?;
    if held.is_none() {
        scanner.accept_box_share(store, envelope, now).map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Log a checked share that went out through this box.
pub fn log_share(store: &Store, share: &GroupKeyShare, envelope: &Envelope) -> Result<()> {
    store.share_record_insert(
        &share.session_id,
        &share.group_id,
        key_arg(&share.sender_member_pubkey, "sender_member_pubkey")?,
        key_arg(&share.sender_device_pubkey, "sender_device_pubkey")?,
        key_arg(&share.recipient_member_pubkey, "recipient_member_pubkey")?,
        key_arg(&share.recipient_device_pubkey, "recipient_device_pubkey")?,
        &envelope.encode_to_vec(),
    )?;
    Ok(())
}

/// Who talked to whom and when, sealed to a parent who is not in the
/// conversation (`CONTENT_CONVERSATION_METADATA`). The box cannot read
/// it, so every check is on the envelope.
pub struct MetadataKind;

impl ContentKind for MetadataKind {
    fn rules(&self) -> &'static Rules {
        &Rules {
            content_type: CONTENT_CONVERSATION_METADATA,
            name: "conversation metadata",
            title: "Conversation metadata",
            author: "Metadata sender",
            table: None,
            house_only: false,
            members_may_submit: true,
            guests_may_submit: true,
            guests_may_read: true,
            relayed: false,
            members_read_all: false,
        }
    }

    fn check_record(
        &self,
        _store: &Store,
        envelope: &Envelope,
        _now: u64,
    ) -> std::result::Result<Sound, Rejection> {
        let header = envelope
            .header
            .as_ref()
            .ok_or_else(|| Rejection::record("metadata envelope has no header"))?;
        Ok(Sound::by(header.sender_pubkey.as_slice()))
    }

    /// Sent from inside the group, to people who belong here.
    fn check_follows(&self, here: &Here, envelope: &Envelope) -> std::result::Result<(), Refusal> {
        let Some(header) = envelope.header.as_ref() else {
            return Err(Refusal::new(400, "metadata envelope has no header"));
        };
        let members = here.store.conversation_members(&header.group_id)?;
        if !members.iter().any(|m| m.as_slice() == header.sender_pubkey) {
            return Err(Refusal::new(403, "Sender is not a group member"));
        }
        let membership = here.store.membership();
        for recipient in &header.recipients_pubkey {
            let known = match <[u8; PUBKEY_SIZE]>::try_from(recipient.as_slice()) {
                Ok(key) => membership.is_member(&key)?,
                Err(_) => false,
            };
            if !known {
                return Err(Refusal::new(403, "Recipient not registered"));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Known-answer vector for the ratchet + seal construction,
    /// pinned so the client implementations (the test page's
    /// TypeScript mirror in webui/src/utils/groupSession.ts) can
    /// prove byte-compatibility against the node's own code.
    /// If these values ever change, the wire format has changed.
    #[test]
    fn ratchet_known_answer_vector() {
        let root = [0x11u8; 32];
        let mk0 = derive_message_key(&root);
        assert_eq!(
            hex(&mk0),
            "d00408aa711fd302fe2e80959c56642654223ca7058c36901a867afe92381787"
        );
        let chain1 = advance_chain_key(&root);
        assert_eq!(
            hex(&chain1),
            "3878f4eac1458397a520067d0087ba0967bd15e06d3b86b7312ef5d222fe2b31"
        );
        let mk1 = derive_message_key(&chain1);
        assert_eq!(
            hex(&mk1),
            "5f0db29d692d81264311840d4d68e37e2ebf6eee053ad432270396d996207a2a"
        );
        let nonce0 = message_nonce(&mk0);
        assert_eq!(hex(&nonce0), "3c72c3cd2c2374b4aaf2d53c4c6f654c052753766220d39f");
        let group = [0x22u8; 16];
        let session = [0x33u8; 16];
        let sender = [0x44u8; 32];
        let aad = message_aad(&group, &session, 0, &sender);
        let ct = seal_message(&mk0, &nonce0, &aad, b"tinyweb group kat").unwrap();
        assert_eq!(
            hex(&ct),
            "79689d035c8fdd061ea5f28fe42da76ff9606b049e1f7bd0c8bc2f47bab56e845e"
        );
        let wrapped_hash = sha256(b"kat wrapped key");
        let digest = group_share_digest(
            &group,
            &session,
            &sender,
            &[0x55u8; 32],
            &[0x66u8; 32],
            &[0x77u8; 32],
            1_700_000_000,
            &wrapped_hash,
        );
        assert_eq!(
            hex(&digest),
            "ebca0a43923dd18692564345fcc5f2fc8c6439e3842b7f0dca484ab36fe72340"
        );
    }
    use crate::proto::GroupMessage;

    const NOW: u64 = 1_700_000_000;
    const GROUP: [u8; GROUP_ID_SIZE] = [0x6A; GROUP_ID_SIZE];

    struct TestMember {
        ks: MemberKeystore,
        member_pk: [u8; PUBKEY_SIZE],
        device_pk: [u8; PUBKEY_SIZE],
    }

    /// A member with one device ("phone"), enrolled in the
    /// household store (certificate recorded).
    fn make_member(store: &Store, name: &str) -> TestMember {
        let mut ks = MemberKeystore::new();
        ks.generate_member_key().unwrap();
        let device_pk = ks.add_device_key("phone").unwrap();
        let cert = crate::identity::issue_device_certificate(&ks, "phone", NOW, 0).unwrap();
        store.device_add(&cert, NOW).unwrap();
        let member_pk = ks.member_public_key().unwrap();
        store.user_register(&member_pk, name).unwrap();
        TestMember {
            ks,
            member_pk,
            device_pk,
        }
    }

    fn join(store: &Store, member: &TestMember) {
        store
            .conversation_member_add(&GROUP, &member.member_pk, NOW)
            .unwrap();
    }

    fn group_plaintext(text: &str) -> Vec<u8> {
        GroupMessage {
            text: text.to_string(),
            group_id: GROUP.to_vec(),
            media_ref: Vec::new(),
            reply_to_timestamp: 0,
        }
        .encode_to_vec()
    }

    fn share_for(started: &StartedSession, member: &TestMember) -> Envelope {
        started
            .shares
            .iter()
            .find(|e| {
                e.header.as_ref().unwrap().recipients_pubkey
                    == vec![member.device_pk.to_vec()]
            })
            .unwrap_or_else(|| panic!("no share for device {}", hex(&member.device_pk)))
            .clone()
    }

    /// Sender A plus members B and C in one conversation;
    /// A has started a session and B and C have accepted
    /// their shares.
    fn trio_with_session() -> (Store, TestMember, TestMember, TestMember, StartedSession) {
        let store = Store::open_in_memory().unwrap();
        store.init_schema().unwrap();
        let a = make_member(&store, "A");
        let b = make_member(&store, "B");
        let c = make_member(&store, "C");
        join(&store, &a);
        join(&store, &b);
        join(&store, &c);
        let started = start_session(&store, &a.ks, "phone", &GROUP, NOW).unwrap();
        assert_eq!(started.shares.len(), 2, "shares for B and C only");
        accept_share(&store, &share_for(&started, &b), &b.ks, "phone", NOW).unwrap();
        accept_share(&store, &share_for(&started, &c), &c.ks, "phone", NOW).unwrap();
        (store, a, b, c, started)
    }

    #[test]
    fn ratchet_keys_differ_per_index_and_are_one_way() {
        let root = [0x42; SYMMETRIC_KEY_SIZE];
        let chain1 = advance_chain_key(&root);
        let chain2 = advance_chain_key(&chain1);
        let mk0 = derive_message_key(&root);
        let mk1 = derive_message_key(&chain1);
        let mk2 = derive_message_key(&chain2);
        assert_ne!(mk0, mk1);
        assert_ne!(mk1, mk2);
        assert_ne!(mk0, mk2);
        assert_ne!(message_nonce(&mk0), message_nonce(&mk1));

        // An old message key cannot decrypt a later message:
        // seal under mk1, opening with mk0 fails the AEAD tag.
        let aad = message_aad(&GROUP, &[0x01; 16], 1, &[0x02; 32]);
        let sealed = seal_message(&mk1, &message_nonce(&mk1), &aad, b"later message").unwrap();
        assert!(open_message(&mk0, &message_nonce(&mk0), &aad, &sealed).is_err());
        assert_eq!(
            open_message(&mk1, &message_nonce(&mk1), &aad, &sealed).unwrap(),
            b"later message".to_vec()
        );
    }

    #[test]
    fn group_message_round_trip_three_members() {
        let (store, a, b, c, started) = trio_with_session();
        let recipients = [a.member_pk, b.member_pk, c.member_pk];

        let msg = encrypt_session_message(
            &store,
            &started.session_id,
            &a.ks,
            "phone",
            &recipients,
            &group_plaintext("hello group"),
            NOW + 10,
            NOW + 10,
        )
        .unwrap();
        assert_eq!(msg.session_id, started.session_id.to_vec());
        assert_eq!(msg.message_index, 0);
        assert!(msg.keywraps.is_empty(), "session messages carry no wraps");
        // The wire message passes the legacy validation shape.
        crate::validation::message_validate_at(&msg, NOW + 10).unwrap();

        for member in [&b, &c] {
            let pt = decrypt_session_message(&store, &member.device_pk, &msg, NOW + 10).unwrap();
            let decoded = GroupMessage::decode(pt.as_slice()).unwrap();
            assert_eq!(decoded.text, "hello group");
        }

        // A second message (index 1) decrypts for both as well.
        let msg2 = encrypt_session_message(
            &store,
            &started.session_id,
            &a.ks,
            "phone",
            &recipients,
            &group_plaintext("second"),
            NOW + 20,
            NOW + 20,
        )
        .unwrap();
        assert_eq!(msg2.message_index, 1);
        for member in [&b, &c] {
            let pt = decrypt_session_message(&store, &member.device_pk, &msg2, NOW + 20).unwrap();
            assert_eq!(GroupMessage::decode(pt.as_slice()).unwrap().text, "second");
        }
    }

    #[test]
    fn non_member_device_cannot_decrypt() {
        let (store, a, b, _c, started) = trio_with_session();
        let outsider = make_member(&store, "D"); // enrolled, not in the conversation
        assert!(!started
            .distribution
            .devices
            .contains(&(outsider.member_pk, outsider.device_pk)));

        let msg = encrypt_session_message(
            &store,
            &started.session_id,
            &a.ks,
            "phone",
            &[a.member_pk, b.member_pk],
            &group_plaintext("members only"),
            NOW + 10,
            NOW + 10,
        )
        .unwrap();
        // No session state: decryption is impossible.
        assert!(matches!(
            decrypt_session_message(&store, &outsider.device_pk, &msg, NOW + 10),
            Err(Error::UnknownSession)
        ));
        // And B's share envelope is not openable by D.
        assert!(matches!(
            accept_share(&store, &share_for(&started, &b), &outsider.ks, "phone", NOW),
            Err(Error::NotRecipient)
        ));
    }

    #[test]
    fn unsigned_share_is_rejected() {
        let store = Store::open_in_memory().unwrap();
        store.init_schema().unwrap();
        let a = make_member(&store, "A");
        let b = make_member(&store, "B");
        join(&store, &a);
        join(&store, &b);
        let started = start_session(&store, &a.ks, "phone", &GROUP, NOW).unwrap();
        let envelope = share_for(&started, &b);
        verify_share_envelope(&store, &envelope, NOW).unwrap();

        // Strip the share signature, then re-sign the ENVELOPE
        // with the sender device key so only the share
        // signature is wrong.
        let mut share = GroupKeyShare::decode(envelope.payload_ciphertext.as_slice()).unwrap();
        share.signature = vec![0u8; 64];
        let mut tampered = envelope.clone();
        tampered.payload_ciphertext = share.encode_to_vec();
        let digest = validation::compute_envelope_signing_digest(&tampered).unwrap();
        tampered.signature =
            sign_digest(a.ks.device_keystore("phone").unwrap(), &digest).unwrap();
        assert!(matches!(
            verify_share_envelope(&store, &tampered, NOW),
            Err(Error::BadSignature)
        ));

        // An entirely unsigned share (empty signature) too.
        share.signature = Vec::new();
        let mut unsigned = envelope;
        unsigned.payload_ciphertext = share.encode_to_vec();
        let digest = validation::compute_envelope_signing_digest(&unsigned).unwrap();
        unsigned.signature =
            sign_digest(a.ks.device_keystore("phone").unwrap(), &digest).unwrap();
        assert!(verify_share_envelope(&store, &unsigned, NOW).is_err());
    }

    #[test]
    fn share_to_revoked_device_refused_at_distribution_and_ingest() {
        let store = Store::open_in_memory().unwrap();
        store.init_schema().unwrap();
        let a = make_member(&store, "A");
        let b = make_member(&store, "B");
        join(&store, &a);
        join(&store, &b);

        // While B's device is active it is in the distribution
        // and a share to it verifies.
        let dist = compute_distribution(&store, &GROUP, &a.member_pk, &a.device_pk, NOW).unwrap();
        assert!(dist.devices.contains(&(b.member_pk, b.device_pk)));
        let started = start_session(&store, &a.ks, "phone", &GROUP, NOW).unwrap();
        let envelope = share_for(&started, &b);
        verify_share_envelope(&store, &envelope, NOW).unwrap();

        // Revoke B's device: distribution drops it, and the
        // already-built share is refused at ingest.
        store.device_revoke(&b.member_pk, &b.device_pk, NOW + 1).unwrap();
        let dist = compute_distribution(&store, &GROUP, &a.member_pk, &a.device_pk, NOW + 1).unwrap();
        assert!(!dist.devices.contains(&(b.member_pk, b.device_pk)));
        assert!(matches!(
            verify_share_envelope(&store, &envelope, NOW + 1),
            Err(Error::RecipientNotEnrolled(_))
        ));
    }

    #[test]
    fn rotation_on_join_new_member_reads_forward_only() {
        let store = Store::open_in_memory().unwrap();
        store.init_schema().unwrap();
        let a = make_member(&store, "A");
        let b = make_member(&store, "B");
        let c = make_member(&store, "C");
        join(&store, &a);
        join(&store, &b);
        let s1 = start_session(&store, &a.ks, "phone", &GROUP, NOW).unwrap();
        accept_share(&store, &share_for(&s1, &b), &b.ks, "phone", NOW).unwrap();
        let msg1 = encrypt_session_message(
            &store,
            &s1.session_id,
            &a.ks,
            "phone",
            &[a.member_pk, b.member_pk],
            &group_plaintext("before C joined"),
            NOW + 10,
            NOW + 10,
        )
        .unwrap();
        decrypt_session_message(&store, &b.device_pk, &msg1, NOW + 10).unwrap();

        // C joins; A rotates. C is in the new distribution.
        join(&store, &c);
        let s2 = rotate_session(&store, &a.ks, "phone", &GROUP, NOW + 20).unwrap();
        assert_ne!(s1.session_id, s2.session_id);
        assert!(s2.distribution.devices.contains(&(c.member_pk, c.device_pk)));
        accept_share(&store, &share_for(&s2, &c), &c.ks, "phone", NOW + 20).unwrap();
        accept_share(&store, &share_for(&s2, &b), &b.ks, "phone", NOW + 20).unwrap();

        let msg2 = encrypt_session_message(
            &store,
            &s2.session_id,
            &a.ks,
            "phone",
            &[a.member_pk, b.member_pk, c.member_pk],
            &group_plaintext("after C joined"),
            NOW + 30,
            NOW + 30,
        )
        .unwrap();
        // C reads from its join point forward...
        let pt = decrypt_session_message(&store, &c.device_pk, &msg2, NOW + 30).unwrap();
        assert_eq!(
            GroupMessage::decode(pt.as_slice()).unwrap().text,
            "after C joined"
        );
        decrypt_session_message(&store, &b.device_pk, &msg2, NOW + 30).unwrap();
        // ...but not the pre-join history.
        assert!(matches!(
            decrypt_session_message(&store, &c.device_pk, &msg1, NOW + 30),
            Err(Error::UnknownSession)
        ));
    }

    #[test]
    fn rotation_on_revoke_revoked_device_reads_nothing_new() {
        let (store, a, b, c, s1) = trio_with_session();
        let recipients = [a.member_pk, b.member_pk, c.member_pk];
        let msg1 = encrypt_session_message(
            &store,
            &s1.session_id,
            &a.ks,
            "phone",
            &recipients,
            &group_plaintext("before revoke"),
            NOW + 10,
            NOW + 10,
        )
        .unwrap();
        decrypt_session_message(&store, &c.device_pk, &msg1, NOW + 10).unwrap();

        // C's device is revoked; A rotates. The new
        // distribution excludes the revoked device.
        store.device_revoke(&c.member_pk, &c.device_pk, NOW + 20).unwrap();
        let s2 = rotate_session(&store, &a.ks, "phone", &GROUP, NOW + 20).unwrap();
        assert!(!s2.distribution.devices.contains(&(c.member_pk, c.device_pk)));
        assert!(s2.shares.iter().all(|e| {
            e.header.as_ref().unwrap().recipients_pubkey != vec![c.device_pk.to_vec()]
        }));
        accept_share(&store, &share_for(&s2, &b), &b.ks, "phone", NOW + 20).unwrap();

        let msg2 = encrypt_session_message(
            &store,
            &s2.session_id,
            &a.ks,
            "phone",
            &recipients,
            &group_plaintext("after revoke"),
            NOW + 30,
            NOW + 30,
        )
        .unwrap();
        decrypt_session_message(&store, &b.device_pk, &msg2, NOW + 30).unwrap();
        assert!(matches!(
            decrypt_session_message(&store, &c.device_pk, &msg2, NOW + 30),
            Err(Error::UnknownSession)
        ));
    }

    /// A conversation of sender A, member B, and child K;
    /// P is K's parent and NOT a member.
    fn family_setup() -> (Store, TestMember, TestMember, TestMember, TestMember) {
        let store = Store::open_in_memory().unwrap();
        store.init_schema().unwrap();
        let a = make_member(&store, "A");
        let b = make_member(&store, "B");
        let kid = make_member(&store, "K");
        let parent = make_member(&store, "P");
        join(&store, &a);
        join(&store, &b);
        join(&store, &kid);
        store.parent_link_add(&parent.member_pk, &kid.member_pk).unwrap();
        store
            .member_role_set(
                &parent.member_pk,
                crate::family::tables::HouseholdMemberRole::SuperUser,
                None,
                NOW,
            )
            .unwrap();
        store.monitoring_set(true, &a.member_pk, NOW).unwrap();
        (store, a, b, kid, parent)
    }

    fn set_monitored_visibility(store: &Store, kid: &TestMember, level: VisibilityLevel, monitored: bool, by: &TestMember) {
        store.visibility_set(&kid.member_pk, level, monitored, &by.member_pk, NOW).unwrap();
    }

    #[test]
    fn visibility_full_parent_decrypts_childs_group_message() {
        let (store, a, b, _kid, parent) = family_setup();
        set_monitored_visibility(&store, &_kid, VisibilityLevel::Full, true, &parent);
        let started = start_session(&store, &a.ks, "phone", &GROUP, NOW).unwrap();
        assert!(started.distribution.full_parents.contains(&parent.member_pk));
        assert!(started
            .distribution
            .devices
            .contains(&(parent.member_pk, parent.device_pk)));

        accept_share(&store, &share_for(&started, &parent), &parent.ks, "phone", NOW).unwrap();
        let msg = encrypt_session_message(
            &store,
            &started.session_id,
            &a.ks,
            "phone",
            &[a.member_pk, b.member_pk, _kid.member_pk],
            &group_plaintext("kid group chat"),
            NOW + 10,
            NOW + 10,
        )
        .unwrap();
        let pt = decrypt_session_message(&store, &parent.device_pk, &msg, NOW + 10).unwrap();
        assert_eq!(
            GroupMessage::decode(pt.as_slice()).unwrap().text,
            "kid group chat"
        );
    }

    #[test]
    fn visibility_recipients_and_times_parent_gets_metadata_not_key() {
        let (store, a, b, kid, parent) = family_setup();
        set_monitored_visibility(&store, &kid, VisibilityLevel::RecipientsAndTimes, true, &parent);
        let started = start_session(&store, &a.ks, "phone", &GROUP, NOW).unwrap();
        assert!(!started
            .distribution
            .devices
            .contains(&(parent.member_pk, parent.device_pk)));
        assert!(started.distribution.metadata_parents.contains(&parent.member_pk));
        accept_share(&store, &share_for(&started, &b), &b.ks, "phone", NOW).unwrap();

        let msg = encrypt_session_message(
            &store,
            &started.session_id,
            &a.ks,
            "phone",
            &[a.member_pk, b.member_pk, kid.member_pk],
            &group_plaintext("secret words"),
            NOW + 10,
            NOW + 10,
        )
        .unwrap();

        // The metadata record opens for the parent and shows
        // who/when — and there is no content to find in it.
        let envelope = build_metadata_envelope(
            &store,
            &a.ks,
            &GROUP,
            &started.session_id,
            msg.message_index,
            NOW + 10,
            &parent.member_pk,
        )
        .unwrap();
        assert_eq!(
            envelope.header.as_ref().unwrap().content_type,
            CONTENT_CONVERSATION_METADATA
        );
        let payload =
            crate::encryption::decrypt_envelope_payload(&envelope, parent.ks.member_keystore())
                .unwrap();
        let metadata = ConversationMetadata::decode(payload.as_slice()).unwrap();
        assert_eq!(metadata.group_id, GROUP.to_vec());
        assert_eq!(metadata.sender_member_pubkey, a.member_pk.to_vec());
        assert_eq!(metadata.message_timestamp, NOW + 10);
        assert_eq!(metadata.session_id, started.session_id.to_vec());
        assert_eq!(metadata.message_index, 0);
        assert_eq!(metadata.recipient_member_pubkeys.len(), 3);

        // But the parent holds no key: the message itself
        // does not decrypt.
        assert!(matches!(
            decrypt_session_message(&store, &parent.device_pk, &msg, NOW + 10),
            Err(Error::UnknownSession)
        ));
    }

    #[test]
    fn visibility_none_parent_gets_nothing() {
        let (store, a, _b, _kid, parent) = family_setup();
        // Default is none; also set it explicitly.
        let started = start_session(&store, &a.ks, "phone", &GROUP, NOW).unwrap();
        assert!(!started
            .distribution
            .devices
            .contains(&(parent.member_pk, parent.device_pk)));
        assert!(!started.distribution.metadata_parents.contains(&parent.member_pk));
        assert!(!started.distribution.full_parents.contains(&parent.member_pk));

        store
            .visibility_set(&_kid.member_pk, VisibilityLevel::None, false, &parent.member_pk, NOW)
            .unwrap();
        let dist = compute_distribution(&store, &GROUP, &a.member_pk, &a.device_pk, NOW).unwrap();
        assert!(!dist.devices.contains(&(parent.member_pk, parent.device_pk)));
        assert!(!dist.metadata_parents.contains(&parent.member_pk));
    }

    #[test]
    fn out_of_order_delivery_and_replay_protection() {
        let (store, a, b, _c, started) = trio_with_session();
        let recipients = [a.member_pk, b.member_pk, _c.member_pk];
        let mut msgs = Vec::new();
        for i in 0..3 {
            msgs.push(
                encrypt_session_message(
                    &store,
                    &started.session_id,
                    &a.ks,
                    "phone",
                    &recipients,
                    &group_plaintext(&format!("m{i}")),
                    NOW + 10 + i,
                    NOW + 10 + i,
                )
                .unwrap(),
            );
        }
        // Deliver 2 first: 0 and 1 are cached as skipped keys.
        let pt = decrypt_session_message(&store, &b.device_pk, &msgs[2], NOW + 20).unwrap();
        assert_eq!(GroupMessage::decode(pt.as_slice()).unwrap().text, "m2");
        assert_eq!(
            skipped_key_count(&store, &started.session_id, &b.device_pk).unwrap(),
            2
        );
        // Then 0 and 1 decrypt from the cache, consuming it.
        let pt = decrypt_session_message(&store, &b.device_pk, &msgs[0], NOW + 21).unwrap();
        assert_eq!(GroupMessage::decode(pt.as_slice()).unwrap().text, "m0");
        let pt = decrypt_session_message(&store, &b.device_pk, &msgs[1], NOW + 22).unwrap();
        assert_eq!(GroupMessage::decode(pt.as_slice()).unwrap().text, "m1");
        assert_eq!(
            skipped_key_count(&store, &started.session_id, &b.device_pk).unwrap(),
            0
        );
        // A replay of an already-consumed index is rejected.
        assert!(matches!(
            decrypt_session_message(&store, &b.device_pk, &msgs[0], NOW + 23),
            Err(Error::Replay { index: 0 })
        ));
        // A far-future index is rejected, not ratcheted to.
        let mut future = msgs[2].clone();
        future.message_index = 3 + MAX_MESSAGE_GAP + 1;
        assert!(matches!(
            decrypt_session_message(&store, &b.device_pk, &future, NOW + 24),
            Err(Error::TooFarAhead { .. })
        ));
    }

    // -- Brief S2 proof tests -------------------------------------

    fn make_reader() -> (Keystore, [u8; PUBKEY_SIZE]) {
        let mut ks = Keystore::new();
        ks.generate_keypair().unwrap();
        let pk = ks.get_public_key().unwrap();
        (ks, pk)
    }

    fn hex32(pk: &[u8; PUBKEY_SIZE]) -> String {
        pk.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Sender A, member B, kid K in GROUP; admin P (super user)
    /// and founder F are NOT members; L is a parents_of-linked
    /// non-admin; two boxes (holder + unflagged) have readers.
    fn s2_setup() -> (Store, TestMember, TestMember, TestMember, TestMember, TestMember, TestMember, Keystore, [u8; PUBKEY_SIZE], Keystore, [u8; PUBKEY_SIZE]) {
        let store = Store::open_in_memory().unwrap();
        store.init_schema().unwrap();
        let a = make_member(&store, "A");
        let b = make_member(&store, "B");
        let kid = make_member(&store, "K");
        let admin = make_member(&store, "P");
        let founder = make_member(&store, "F");
        let linked = make_member(&store, "L");
        join(&store, &a);
        join(&store, &b);
        join(&store, &kid);
        store.member_role_set(&admin.member_pk, crate::family::tables::HouseholdMemberRole::SuperUser, None, NOW).unwrap();
        store.member_role_set(&founder.member_pk, crate::family::tables::HouseholdMemberRole::Founder, None, NOW).unwrap();
        store.parent_link_add(&linked.member_pk, &kid.member_pk).unwrap();
        store.monitoring_set(true, &founder.member_pk, NOW).unwrap();
        let (holder_ks, holder_pk) = make_reader();
        let (plain_ks, plain_pk) = make_reader();
        let holder_node = [0xB1u8; 32];
        let plain_node = [0xB2u8; 32];
        store.household_record_own_reader_pubkey(&holder_node, &holder_pk, NOW).unwrap();
        store.household_record_own_reader_pubkey(&plain_node, &plain_pk, NOW).unwrap();
        let mut caps = std::collections::BTreeMap::new();
        caps.insert(hex32(&holder_node), crate::household::tables::BoxCapability { key_holder: true, reader_pubkey: None });
        caps.insert(hex32(&plain_node), crate::household::tables::BoxCapability { key_holder: false, reader_pubkey: None });
        store.household_set_box_capabilities(&caps, &founder.member_pk, NOW).unwrap();
        // Founder write preserved the self-asserted readers.
        assert_eq!(store.household_box_reader_pubkeys().unwrap(), vec![holder_pk]);
        (store, a, b, kid, admin, founder, linked, holder_ks, holder_pk, plain_ks, plain_pk)
    }

    fn assert_no_admin_or_box(dist: &ShareDistribution, admin: &TestMember, founder: &TestMember, linked: &TestMember) {
        for m in [admin, founder, linked] {
            assert!(!dist.devices.contains(&(m.member_pk, m.device_pk)), "unexpected device share");
            assert!(!dist.metadata_parents.contains(&m.member_pk));
            assert!(!dist.full_parents.contains(&m.member_pk));
        }
        assert!(dist.box_reader_pubkeys.is_empty(), "unexpected box readers");
    }

    #[test]
    fn s2_gates_monitored_master_level_linked_and_unflagged() {
        let (store, a, _b, kid, admin, founder, linked, _hks, holder_pk, _pks, plain_pk) = s2_setup();
        // (a) monitored off -> nothing, even at full with master on.
        set_monitored_visibility(&store, &kid, VisibilityLevel::Full, false, &admin);
        let dist = compute_distribution(&store, &GROUP, &a.member_pk, &a.device_pk, NOW).unwrap();
        assert_no_admin_or_box(&dist, &admin, &founder, &linked);
        // (a) master off -> nothing, even monitored + full.
        set_monitored_visibility(&store, &kid, VisibilityLevel::Full, true, &admin);
        store.monitoring_set(false, &founder.member_pk, NOW).unwrap();
        let dist = compute_distribution(&store, &GROUP, &a.member_pk, &a.device_pk, NOW).unwrap();
        assert_no_admin_or_box(&dist, &admin, &founder, &linked);
        // (a) level none -> nothing.
        store.monitoring_set(true, &founder.member_pk, NOW).unwrap();
        set_monitored_visibility(&store, &kid, VisibilityLevel::None, true, &admin);
        let dist = compute_distribution(&store, &GROUP, &a.member_pk, &a.device_pk, NOW).unwrap();
        assert_no_admin_or_box(&dist, &admin, &founder, &linked);
        // (b)+(d) full: both admins as a class, linked non-admin
        // nothing, holder box present, unflagged box absent.
        set_monitored_visibility(&store, &kid, VisibilityLevel::Full, true, &admin);
        let dist = compute_distribution(&store, &GROUP, &a.member_pk, &a.device_pk, NOW).unwrap();
        assert!(dist.devices.contains(&(admin.member_pk, admin.device_pk)));
        assert!(dist.devices.contains(&(founder.member_pk, founder.device_pk)));
        assert!(dist.full_parents.contains(&admin.member_pk));
        assert!(dist.full_parents.contains(&founder.member_pk));
        assert!(!dist.devices.contains(&(linked.member_pk, linked.device_pk)));
        assert!(!dist.metadata_parents.contains(&linked.member_pk));
        assert!(!dist.full_parents.contains(&linked.member_pk));
        assert_eq!(dist.box_reader_pubkeys, vec![holder_pk]);
        assert!(!dist.box_reader_pubkeys.contains(&plain_pk));
        // RecipientsAndTimes: admins metadata only, no box.
        set_monitored_visibility(&store, &kid, VisibilityLevel::RecipientsAndTimes, true, &admin);
        let dist = compute_distribution(&store, &GROUP, &a.member_pk, &a.device_pk, NOW).unwrap();
        assert!(dist.metadata_parents.contains(&admin.member_pk));
        assert!(dist.metadata_parents.contains(&founder.member_pk));
        assert!(!dist.devices.contains(&(admin.member_pk, admin.device_pk)));
        assert!(dist.box_reader_pubkeys.is_empty());
        // (e) monitored off stops NEW shares (fresh session).
        set_monitored_visibility(&store, &kid, VisibilityLevel::Full, true, &admin);
        let started = start_session(&store, &a.ks, "phone", &GROUP, NOW).unwrap();
        assert!(!started.box_shares.is_empty());
        set_monitored_visibility(&store, &kid, VisibilityLevel::Full, false, &admin);
        let fresh = start_session(&store, &a.ks, "phone", &GROUP, NOW + 1).unwrap();
        assert_no_admin_or_box(&fresh.distribution, &admin, &founder, &linked);
        assert!(fresh.box_shares.is_empty());
    }

    #[test]
    fn s2_box_reader_unwraps_share_and_decrypts_group_and_1to1() {
        let (store, a, b, kid, admin, _founder, _linked, holder_ks, holder_pk, _pks, _ppk) = s2_setup();
        set_monitored_visibility(&store, &kid, VisibilityLevel::Full, true, &admin);
        // (c) group: box unwraps with reader private key, decrypts.
        let started = start_session(&store, &a.ks, "phone", &GROUP, NOW).unwrap();
        assert_eq!(started.box_shares.len(), 1);
        let box_env = started.box_shares[0].clone();
        let root = crate::encryption::unwrap_wrapped_key(&box_env.ephemeral_pubkey, &box_env.keywraps[0], &holder_ks).unwrap();
        assert_eq!(root.len(), 32);
        accept_box_share(&store, &box_env, &holder_ks, NOW).unwrap();
        accept_share(&store, &share_for(&started, &b), &b.ks, "phone", NOW).unwrap();
        let msg = encrypt_session_message(&store, &started.session_id, &a.ks, "phone", &[a.member_pk, b.member_pk, kid.member_pk], &group_plaintext("box can read this"), NOW + 10, NOW + 10).unwrap();
        let pt = decrypt_session_message(&store, &holder_pk, &msg, NOW + 10).unwrap();
        assert_eq!(GroupMessage::decode(pt.as_slice()).unwrap().text, "box can read this");
        // Deliverable 4: a 1:1 conversation is a 2-member
        // conversation under the same sender-session machinery.
        const DM: [u8; GROUP_ID_SIZE] = [0x6B; GROUP_ID_SIZE];
        store.conversation_member_add(&DM, &a.member_pk, NOW).unwrap();
        store.conversation_member_add(&DM, &kid.member_pk, NOW).unwrap();
        let dm = start_session(&store, &a.ks, "phone", &DM, NOW + 20).unwrap();
        assert!(dm.distribution.devices.contains(&(admin.member_pk, admin.device_pk)));
        assert_eq!(dm.distribution.box_reader_pubkeys, vec![holder_pk]);
        assert_eq!(dm.box_shares.len(), 1);
        accept_box_share(&store, &dm.box_shares[0], &holder_ks, NOW + 20).unwrap();
        let dm_pt = GroupMessage { text: "dm secret".to_string(), group_id: DM.to_vec(), media_ref: Vec::new(), reply_to_timestamp: 0 }.encode_to_vec();
        let dm_msg = encrypt_session_message(&store, &dm.session_id, &a.ks, "phone", &[a.member_pk, kid.member_pk], &dm_pt, NOW + 30, NOW + 30).unwrap();
        let pt = decrypt_session_message(&store, &holder_pk, &dm_msg, NOW + 30).unwrap();
        assert_eq!(GroupMessage::decode(pt.as_slice()).unwrap().text, "dm secret");
    }
}
