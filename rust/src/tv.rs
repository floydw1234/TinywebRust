//! Watch Together: the living-room TV (server half).
//!
//! The living room has ONE TV. Three signed record types
//! model it, all house style (events 162, reactions 163,
//! locations 164, watch 166/167, calls 168): a protobuf
//! payload in a clear envelope — signed, NOT encrypted —
//! an Ed25519 device signature over a SHA256 digest with a
//! domain prefix, submitted via `POST /content/submit`, and
//! a version clock of `updated_at` unix seconds where a
//! strictly greater clock wins and a stale version is
//! rejected.
//!
//! - [`TvState`] (169): what is on, playing/paused/off, the
//!   position, who has the remote, which viewing session it
//!   is. Single-row state: only the newest version is kept.
//!   Only the remote holder controls playback; anyone may
//!   turn an off TV on (and becomes the holder); the holder
//!   may pass the remote; a parent may take it at any time.
//! - [`CouchSeat`] (170): a member sits down / leaves while
//!   the TV is on (heartbeated by clients; stale seats vanish
//!   after 120 seconds — see `GET /watch/couch`).
//! - [`CouchChat`] (171): a short live chat line during a
//!   viewing (Twitch-style). Append-only, kept.

pub(crate) mod routes;
pub(crate) mod tables;

use std::fmt;

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
#[cfg(test)]
use ed25519_dalek::{Signer, SigningKey};
use prost::Message as _;
use sha2::{Digest, Sha256};

use crate::content::{ContentKind, Length, ReadTable, Rejection, Rules, Sound, TextLimit, TooLong};
use crate::policy::family::{self, Person, Remote};
use crate::keystore;
#[cfg(test)]
use crate::keystore::MemberKeystore;
use crate::proto::{CouchChat, CouchSeat, Envelope, TvState};
#[cfg(test)]
use crate::proto::EnvelopeHeader;
use crate::store::{Store, PUBKEY_SIZE};
use crate::tv::tables::TvStateRecord;
use crate::validation;

/// `CONTENT_TV_STATE` (`envelope.proto`). Next free after
/// `CONTENT_CALL_SIGNAL` (168); pinned by test.
pub const CONTENT_TV_STATE: u32 = 169;
/// `CONTENT_COUCH_SEAT` (`envelope.proto`). Next free after
/// `CONTENT_TV_STATE` (169); pinned by test.
pub const CONTENT_COUCH_SEAT: u32 = 170;
/// `CONTENT_COUCH_CHAT` (`envelope.proto`). Next free after
/// `CONTENT_COUCH_SEAT` (170); pinned by test.
pub const CONTENT_COUCH_CHAT: u32 = 171;

pub const TV_STATE_DOMAIN: &[u8] = b"TWTV\0";
pub const COUCH_SEAT_DOMAIN: &[u8] = b"TWSEAT\0";
pub const COUCH_CHAT_DOMAIN: &[u8] = b"TWCHAT\0";

/// `item_id` / `session_id` / `message_id` length in bytes.
pub const ID_SIZE: usize = 16;
pub const COUCH_CHAT_TEXT: TextLimit = TextLimit { what: "message", longest: Length::Characters(500) };
/// Seat freshness window in seconds (`GET /watch/couch`).
pub const COUCH_SEAT_FRESH_SECONDS: u64 = 120;
/// The TV playback statuses a client may publish.
pub const TV_STATUSES: [&str; 3] = ["playing", "paused", "off"];
/// Inclusive playback-rate bounds for [`TvState::playback_rate`].
pub const TV_PLAYBACK_RATE_MIN: f64 = 0.25;
pub const TV_PLAYBACK_RATE_MAX: f64 = 4.0;
/// Effective rate when the proto field is unset (0.0).
pub const TV_PLAYBACK_RATE_DEFAULT: f64 = 1.0;
/// The couch-chat kinds a client may send.
pub const COUCH_CHAT_KINDS: [&str; 2] = ["text", "remote_request"];

#[derive(Debug)]
pub enum Error {
    Keystore(keystore::Error),
    Store(crate::store::Error),
    Malformed(String),
    TooLong(TooLong),
    BadSignature,
    ActorNotEnrolled(String),
    NotAuthorized(String),
    /// A permission rule said no.
    Refused(crate::policy::Refusal),
    StaleVersion(String),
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
            Error::NotAuthorized(m) => write!(f, "actor not authorized: {m}"),
            Error::Refused(r) => write!(f, "{}", r.message),
            Error::StaleVersion(m) => write!(f, "stale tv version: {m}"),
        }
    }
}
impl From<crate::policy::Refusal> for Error {
    fn from(r: crate::policy::Refusal) -> Self {
        Error::Refused(r)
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
impl From<TooLong> for Error {
    fn from(e: TooLong) -> Self { Error::TooLong(e) }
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

/// TV-state digest: `SHA256("TWTV\0" || fields in order)`,
/// signature (11) excluded:
/// 1 item_id raw, 2 status lp, 3 position_seconds u64 LE,
/// 4 stamped_at u64 LE, 5 remote_member raw 32,
/// 6 remote_device raw 32, 7 session_id raw,
/// 8 updated_at u64 LE, 9 actor_member raw 32,
/// 10 actor_device raw 32, 12 playback_rate f64 LE (0/absent = 1.0).
/// (lp = u32 LE length prefix + bytes.)
pub fn tv_playback_rate_effective(rate: f64) -> f64 {
    if rate == 0.0 { TV_PLAYBACK_RATE_DEFAULT } else { rate }
}

pub fn tv_state_digest(state: &TvState) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(TV_STATE_DOMAIN);
    h.update(&state.item_id);
    put_str(&mut h, &state.status);
    h.update(state.position_seconds.to_le_bytes());
    h.update(state.stamped_at.to_le_bytes());
    h.update(&state.remote_member_pubkey);
    h.update(&state.remote_device_pubkey);
    h.update(&state.session_id);
    h.update(state.updated_at.to_le_bytes());
    h.update(&state.actor_member_pubkey);
    h.update(&state.actor_device_pubkey);
    h.update(tv_playback_rate_effective(state.playback_rate).to_le_bytes());
    h.finalize().into()
}

/// Couch-seat digest: `SHA256("TWSEAT\0" || fields in
/// order)`, signature (6) excluded:
/// 1 session_id raw, 2 seated 1 byte, 3 updated_at u64 LE,
/// 4 actor_member raw 32, 5 actor_device raw 32.
pub fn couch_seat_digest(seat: &CouchSeat) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(COUCH_SEAT_DOMAIN);
    h.update(&seat.session_id);
    h.update([seat.seated as u8]);
    h.update(seat.updated_at.to_le_bytes());
    h.update(&seat.actor_member_pubkey);
    h.update(&seat.actor_device_pubkey);
    h.finalize().into()
}

/// Couch-chat digest: `SHA256("TWCHAT\0" || fields in
/// order)`, signature (8) excluded:
/// 1 session_id raw, 2 message_id raw, 3 kind lp,
/// 4 text lp, 5 created_at u64 LE, 6 actor_member raw 32,
/// 7 actor_device raw 32.
/// (lp = u32 LE length prefix + bytes.)
pub fn couch_chat_digest(chat: &CouchChat) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(COUCH_CHAT_DOMAIN);
    h.update(&chat.session_id);
    h.update(&chat.message_id);
    put_str(&mut h, &chat.kind);
    put_str(&mut h, &chat.text);
    h.update(chat.created_at.to_le_bytes());
    h.update(&chat.actor_member_pubkey);
    h.update(&chat.actor_device_pubkey);
    h.finalize().into()
}

#[cfg(test)]
fn build_envelope(content_type: u32, timestamp: u64, device_pk: [u8; 32], signing: &SigningKey, payload: Vec<u8>) -> Result<Envelope> {
    let mut envelope = Envelope {
        header: Some(EnvelopeHeader { version: 1, content_type, schema_version: 1, timestamp, sender_pubkey: device_pk.to_vec(), recipients_pubkey: Vec::new(), group_id: Vec::new() }),
        payload_nonce: vec![0u8; 24], ephemeral_pubkey: device_pk.to_vec(), payload_ciphertext: payload, keywraps: Vec::new(), signature: Vec::new(),
    };
    let digest = validation::compute_envelope_signing_digest(&envelope).ok_or_else(|| malformed("envelope signing digest cannot be computed"))?;
    envelope.signature = sign_digest_with(signing, &digest);
    Ok(envelope)
}

#[cfg(test)]
fn device_signing(actor: &MemberKeystore, label: &str) -> Result<SigningKey> {
    let ks = actor.device_keystore(label).ok_or_else(|| malformed(&format!("no device key labelled {label:?}")))?;
    let secret = ks.get_private_key()?;
    SigningKey::from_keypair_bytes(&secret).map_err(|e| malformed(&format!("device secret invalid: {e}")))
}

#[cfg(test)]
pub fn build_tv_state_envelope(actor: &MemberKeystore, device_label: &str, state: &TvState) -> Result<Envelope> {
    let mpk = actor.member_public_key()?;
    let signing = device_signing(actor, device_label)?;
    build_tv_state_envelope_with_keys(&mpk, &signing, state)
}

#[cfg(test)]
pub fn build_tv_state_envelope_with_keys(actor_member_pubkey: &[u8; PUBKEY_SIZE], device_signing: &SigningKey, state: &TvState) -> Result<Envelope> {
    let device_pk = device_signing.verifying_key().to_bytes();
    let mut record = state.clone();
    record.actor_member_pubkey = actor_member_pubkey.to_vec();
    record.actor_device_pubkey = device_pk.to_vec();
    // A turn-on / self-hold names the actor as the remote
    // holder when the caller left the remote pair empty.
    if record.remote_member_pubkey.is_empty() { record.remote_member_pubkey = actor_member_pubkey.to_vec(); }
    if record.remote_device_pubkey.is_empty() { record.remote_device_pubkey = device_pk.to_vec(); }
    let effective = tv_playback_rate_effective(record.playback_rate);
    if effective < TV_PLAYBACK_RATE_MIN || effective > TV_PLAYBACK_RATE_MAX {
        return Err(malformed(&format!("playback_rate must be between {TV_PLAYBACK_RATE_MIN} and {TV_PLAYBACK_RATE_MAX}")));
    }
    record.playback_rate = effective;
    let digest = tv_state_digest(&record);
    record.signature = sign_digest_with(device_signing, &digest);
    build_envelope(CONTENT_TV_STATE, record.updated_at, device_pk, device_signing, record.encode_to_vec())
}

#[cfg(test)]
pub fn build_couch_seat_envelope(actor: &MemberKeystore, device_label: &str, seat: &CouchSeat) -> Result<Envelope> {
    let mpk = actor.member_public_key()?;
    let signing = device_signing(actor, device_label)?;
    build_couch_seat_envelope_with_keys(&mpk, &signing, seat)
}

#[cfg(test)]
pub fn build_couch_seat_envelope_with_keys(actor_member_pubkey: &[u8; PUBKEY_SIZE], device_signing: &SigningKey, seat: &CouchSeat) -> Result<Envelope> {
    let device_pk = device_signing.verifying_key().to_bytes();
    let mut record = seat.clone();
    record.actor_member_pubkey = actor_member_pubkey.to_vec();
    record.actor_device_pubkey = device_pk.to_vec();
    let digest = couch_seat_digest(&record);
    record.signature = sign_digest_with(device_signing, &digest);
    build_envelope(CONTENT_COUCH_SEAT, record.updated_at, device_pk, device_signing, record.encode_to_vec())
}

#[cfg(test)]
pub fn build_couch_chat_envelope(actor: &MemberKeystore, device_label: &str, chat: &CouchChat) -> Result<Envelope> {
    let mpk = actor.member_public_key()?;
    let signing = device_signing(actor, device_label)?;
    build_couch_chat_envelope_with_keys(&mpk, &signing, chat)
}

#[cfg(test)]
pub fn build_couch_chat_envelope_with_keys(actor_member_pubkey: &[u8; PUBKEY_SIZE], device_signing: &SigningKey, chat: &CouchChat) -> Result<Envelope> {
    let device_pk = device_signing.verifying_key().to_bytes();
    let mut record = chat.clone();
    record.actor_member_pubkey = actor_member_pubkey.to_vec();
    record.actor_device_pubkey = device_pk.to_vec();
    let digest = couch_chat_digest(&record);
    record.signature = sign_digest_with(device_signing, &digest);
    build_envelope(CONTENT_COUCH_CHAT, record.created_at, device_pk, device_signing, record.encode_to_vec())
}

fn check_envelope_common(envelope: &Envelope, content_type: u32, timestamp: u64, actor_device: &[u8]) -> Result<()> {
    let header = envelope.header.as_ref().ok_or_else(|| malformed("envelope has no header"))?;
    if header.content_type != content_type { return Err(malformed(&format!("content type {} is not {}", header.content_type, content_type))); }
    if header.sender_pubkey != actor_device { return Err(malformed("header sender is not the actor device")); }
    if !header.recipients_pubkey.is_empty() { return Err(malformed("tv envelope must not name recipients")); }
    if !header.group_id.is_empty() { return Err(malformed("tv envelope must not name a group")); }
    if !envelope.keywraps.is_empty() { return Err(malformed("tv envelope must not carry key wraps")); }
    if header.timestamp != timestamp { return Err(malformed("header timestamp is not the record timestamp (version clock)")); }
    if !validation::verify_envelope_signature(envelope) { return Err(Error::BadSignature); }
    Ok(())
}

fn log_reject(kind: &str, envelope: &Envelope, e: &Error) {
    let s = envelope.header.as_ref().map(|h| hex(&h.sender_pubkey)).unwrap_or_else(|| "none".into());
    eprintln!("tv: rejected {kind} sender={s}: {e}");
}

// --- TV state -------------------------------------------------

pub fn verify_tv_state_envelope(store: &Store, envelope: &Envelope, now: u64) -> Result<TvState> {
    match verify_tv_state_inner(store, envelope, now) {
        Ok(r) => Ok(r),
        Err(e) => { log_reject("tv state", envelope, &e); Err(e) }
    }
}

fn verify_tv_state_inner(store: &Store, envelope: &Envelope, now: u64) -> Result<TvState> {
    let header = envelope.header.as_ref().ok_or_else(|| malformed("tv state envelope has no header"))?;
    if header.content_type != CONTENT_TV_STATE { return Err(malformed(&format!("content type {} is not a tv state", header.content_type))); }
    let state = TvState::decode(envelope.payload_ciphertext.as_slice()).map_err(|e| malformed(&format!("tv state payload does not decode: {e}")))?;
    if !state.item_id.is_empty() && state.item_id.len() != ID_SIZE { return Err(malformed("item_id is neither empty nor 16 bytes")); }
    if !TV_STATUSES.contains(&state.status.as_str()) { return Err(malformed("status is not playing|paused|off")); }
    let effective_rate = tv_playback_rate_effective(state.playback_rate);
    if effective_rate < TV_PLAYBACK_RATE_MIN || effective_rate > TV_PLAYBACK_RATE_MAX {
        return Err(malformed(&format!("playback_rate must be between {TV_PLAYBACK_RATE_MIN} and {TV_PLAYBACK_RATE_MAX}")));
    }
    if state.status == "off" {
        if !state.item_id.is_empty() { return Err(malformed("off state must have an empty item_id")); }
    } else {
        if state.item_id.len() != ID_SIZE { return Err(malformed("on state must name a 16-byte item_id")); }
        if state.session_id.len() != ID_SIZE { return Err(malformed("session_id is not 16 bytes")); }
    }
    if !state.session_id.is_empty() && state.session_id.len() != ID_SIZE { return Err(malformed("session_id is neither empty nor 16 bytes")); }
    let remote_member = key_arg(&state.remote_member_pubkey, "remote_member_pubkey")?;
    let remote_device = key_arg(&state.remote_device_pubkey, "remote_device_pubkey")?;
    let actor_member = key_arg(&state.actor_member_pubkey, "actor_member_pubkey")?;
    let actor_device = key_arg(&state.actor_device_pubkey, "actor_device_pubkey")?;
    if state.signature.len() != 64 { return Err(malformed("signature is not 64 bytes")); }
    check_envelope_common(envelope, CONTENT_TV_STATE, state.updated_at, &state.actor_device_pubkey)?;
    let digest = tv_state_digest(&state);
    verify_digest_signature(actor_device, &digest, &state.signature)?;
    store
        .check_actor_for(actor_member, actor_device, CONTENT_TV_STATE, crate::webpass::signed_at(envelope), now)
        .map_err(|e| Error::ActorNotEnrolled(crate::store::actor_gate_message(e)))?;

    // Version rule + control authority, against the held
    // (single-row) state.
    store.tv_state_project_pending()?;
    let current = store.tv_state_get()?;
    check_fledgling_tv_state(store, actor_member, &state, &current)?;
    if let Some(current) = &current {
        if state.updated_at < current.updated_at { return Err(Error::StaleVersion(format!("tv state at {} older than held {}", state.updated_at, current.updated_at))); }
        if state.updated_at == current.updated_at && state.encode_to_vec() != current.payload { return Err(Error::StaleVersion(format!("tv state already has a different version at {}", state.updated_at))); }
    }
    let tv_on = current.as_ref().map(|c| c.status != "off" && !c.item_id.is_empty()).unwrap_or(false);
    let passes_remote = state.remote_member_pubkey != state.actor_member_pubkey;
    let actor = Person::load(store, actor_member)?;
    match &current {
        Some(current) if tv_on => {
            let mine = current.remote_member_pubkey == state.actor_member_pubkey
                && current.remote_device_pubkey == state.actor_device_pubkey;
            let remote = if mine { Remote::Mine } else { Remote::Theirs };
            family::control_tv(&actor, remote)?;
            if passes_remote {
                family::hand_over_remote(&actor, remote)?;
            }
        }
        // TV off (or none): whoever turns it on becomes the holder,
        // unless they name someone else.
        _ => {
            if state.status != "off" && passes_remote {
                family::hand_over_remote(&actor, Remote::TvOff)?;
            }
        }
    }
    // The named remote holder must be a real, enrolled pair
    // while the TV is on (a pass must land on a member's
    // actual device).
    if state.status != "off" {
        store
            .check_actor_for(remote_member, remote_device, CONTENT_TV_STATE, crate::webpass::signed_at(envelope), now)
            .map_err(|e| Error::NotAuthorized(crate::store::actor_gate_message(e)))?;
    }
    Ok(state)
}

fn tv_state_would_change_playback(state: &TvState, current: &Option<TvStateRecord>) -> bool {
    let Some(current) = current else {
        return state.status != "off";
    };
    if state.status != current.status {
        return true;
    }
    if state.position_seconds != current.position_seconds {
        return true;
    }
    if state.item_id != current.item_id {
        return true;
    }
    if state.session_id != current.session_id {
        return true;
    }
    if state.remote_member_pubkey != current.remote_member_pubkey {
        return true;
    }
    if state.remote_device_pubkey != current.remote_device_pubkey {
        return true;
    }
    tv_playback_rate_effective(state.playback_rate) != tv_playback_rate_effective(current.playback_rate)
}

fn check_fledgling_tv_state(
    store: &Store,
    actor_member: &[u8; PUBKEY_SIZE],
    state: &TvState,
    current: &Option<TvStateRecord>,
) -> Result<()> {
    // A fledgling's phone may still report a state that changes nothing.
    let actor = Person::load(store, actor_member)?;
    let takes_remote = state.remote_member_pubkey == actor_member.as_slice();
    if takes_remote || tv_state_would_change_playback(state, current) {
        family::use_remote(&actor)?;
    }
    Ok(())
}

// --- Couch seat -----------------------------------------------

pub fn verify_couch_seat_envelope(store: &Store, envelope: &Envelope, now: u64) -> Result<CouchSeat> {
    match verify_couch_seat_inner(store, envelope, now) {
        Ok(r) => Ok(r),
        Err(e) => { log_reject("couch seat", envelope, &e); Err(e) }
    }
}

fn verify_couch_seat_inner(store: &Store, envelope: &Envelope, now: u64) -> Result<CouchSeat> {
    let header = envelope.header.as_ref().ok_or_else(|| malformed("couch seat envelope has no header"))?;
    if header.content_type != CONTENT_COUCH_SEAT { return Err(malformed(&format!("content type {} is not a couch seat", header.content_type))); }
    let seat = CouchSeat::decode(envelope.payload_ciphertext.as_slice()).map_err(|e| malformed(&format!("couch seat payload does not decode: {e}")))?;
    if seat.session_id.len() != ID_SIZE { return Err(malformed("session_id is not 16 bytes")); }
    let actor_member = key_arg(&seat.actor_member_pubkey, "actor_member_pubkey")?;
    let actor_device = key_arg(&seat.actor_device_pubkey, "actor_device_pubkey")?;
    if seat.signature.len() != 64 { return Err(malformed("signature is not 64 bytes")); }
    check_envelope_common(envelope, CONTENT_COUCH_SEAT, seat.updated_at, &seat.actor_device_pubkey)?;
    let digest = couch_seat_digest(&seat);
    verify_digest_signature(actor_device, &digest, &seat.signature)?;
    store
        .check_actor_for(actor_member, actor_device, CONTENT_COUCH_SEAT, crate::webpass::signed_at(envelope), now)
        .map_err(|e| Error::ActorNotEnrolled(crate::store::actor_gate_message(e)))?;
    store.couch_seats_project_pending()?;
    if let Some(current) = store.couch_seat_get(&seat.actor_member_pubkey, &seat.session_id)? {
        if seat.updated_at < current.updated_at { return Err(Error::StaleVersion(format!("couch seat at {} older than held {}", seat.updated_at, current.updated_at))); }
        if seat.updated_at == current.updated_at && seat.encode_to_vec() != current.payload { return Err(Error::StaleVersion(format!("couch seat already has a different version at {}", seat.updated_at))); }
    }
    Ok(seat)
}

// --- Couch chat -----------------------------------------------

pub fn verify_couch_chat_envelope(store: &Store, envelope: &Envelope, now: u64) -> Result<CouchChat> {
    match verify_couch_chat_inner(store, envelope, now) {
        Ok(r) => Ok(r),
        Err(e) => { log_reject("couch chat", envelope, &e); Err(e) }
    }
}

fn verify_couch_chat_inner(store: &Store, envelope: &Envelope, now: u64) -> Result<CouchChat> {
    let header = envelope.header.as_ref().ok_or_else(|| malformed("couch chat envelope has no header"))?;
    if header.content_type != CONTENT_COUCH_CHAT { return Err(malformed(&format!("content type {} is not couch chat", header.content_type))); }
    let chat = CouchChat::decode(envelope.payload_ciphertext.as_slice()).map_err(|e| malformed(&format!("couch chat payload does not decode: {e}")))?;
    if chat.session_id.len() != ID_SIZE { return Err(malformed("session_id is not 16 bytes")); }
    if chat.message_id.len() != ID_SIZE { return Err(malformed("message_id is not 16 bytes")); }
    if !COUCH_CHAT_KINDS.contains(&chat.kind.as_str()) { return Err(malformed("kind is not text|remote_request")); }
    COUCH_CHAT_TEXT.check(&chat.text)?;
    let actor_member = key_arg(&chat.actor_member_pubkey, "actor_member_pubkey")?;
    let actor_device = key_arg(&chat.actor_device_pubkey, "actor_device_pubkey")?;
    if chat.signature.len() != 64 { return Err(malformed("signature is not 64 bytes")); }
    check_envelope_common(envelope, CONTENT_COUCH_CHAT, chat.created_at, &chat.actor_device_pubkey)?;
    let digest = couch_chat_digest(&chat);
    verify_digest_signature(actor_device, &digest, &chat.signature)?;
    store
        .check_actor_for(actor_member, actor_device, CONTENT_COUCH_CHAT, crate::webpass::signed_at(envelope), now)
        .map_err(|e| Error::ActorNotEnrolled(crate::store::actor_gate_message(e)))?;
    Ok(chat)
}

impl From<Error> for Rejection {
    fn from(e: Error) -> Self {
        match e {
            Error::Refused(refusal) => Rejection::Rule(refusal),
            Error::TooLong(e) => Rejection::TooLong(e),
            other => Rejection::record(other),
        }
    }
}

/// What the family TV is doing and who holds the remote
/// (`CONTENT_TV_STATE`).
pub struct StateKind;

impl ContentKind for StateKind {
    fn rules(&self) -> &'static Rules {
        &Rules {
            content_type: CONTENT_TV_STATE,
            name: "tv state",
            title: "TV state",
            author: "TV state actor",
            table: Some(ReadTable {
                name: "tv_state",
                project: Store::tv_state_project_pending,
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
        let record = verify_tv_state_envelope(store, envelope, now).map_err(Rejection::from)?;
        Ok(Sound::by(record.actor_member_pubkey))
    }
}

/// A member sitting down to watch, or getting up
/// (`CONTENT_COUCH_SEAT`).
pub struct SeatKind;

impl ContentKind for SeatKind {
    fn rules(&self) -> &'static Rules {
        &Rules {
            content_type: CONTENT_COUCH_SEAT,
            name: "couch seat",
            title: "Couch seat",
            author: "Couch seat actor",
            table: Some(ReadTable {
                name: "couch_seats",
                project: Store::couch_seats_project_pending,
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
        let record = verify_couch_seat_envelope(store, envelope, now).map_err(Rejection::from)?;
        Ok(Sound::by(record.actor_member_pubkey))
    }
}

/// One line of couch chat (`CONTENT_COUCH_CHAT`).
pub struct ChatKind;

impl ContentKind for ChatKind {
    fn rules(&self) -> &'static Rules {
        &Rules {
            content_type: CONTENT_COUCH_CHAT,
            name: "couch chat",
            title: "Couch chat",
            author: "Couch chat actor",
            table: Some(ReadTable {
                name: "couch_chat",
                project: Store::couch_chat_project_pending,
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
        let record = verify_couch_chat_envelope(store, envelope, now).map_err(Rejection::from)?;
        Ok(Sound::by(record.actor_member_pubkey))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_member(store: &Store, name: &str) -> MemberKeystore {
        let mut ks = MemberKeystore::new();
        ks.generate_member_key().unwrap();
        ks.add_device_key("phone").unwrap();
        let mpk = ks.member_public_key().unwrap();
        let cert = crate::identity::issue_device_certificate(&ks, "phone", 1_700_000_000, 0).unwrap();
        store.user_register(&mpk, name).unwrap();
        store.device_add(&cert, 1_700_000_000).unwrap();
        if store.member_role_founders_pubkey().unwrap().is_none() {
            store.users_member_role_migrate().unwrap();
        }
        ks
    }

    fn test_store() -> Store { let s = Store::open_in_memory().unwrap(); s.init_schema().unwrap(); s }
    fn pk(ks: &MemberKeystore) -> [u8; 32] { ks.member_public_key().unwrap() }
    fn dpk(ks: &MemberKeystore) -> [u8; 32] { ks.device_public_key("phone").unwrap() }

    fn tv(item: u8, status: &str, pos: u64, session: u8, remote: Option<&MemberKeystore>, at: u64) -> TvState {
        TvState {
            item_id: if status == "off" { Vec::new() } else { vec![item; 16] },
            status: status.into(), position_seconds: pos, stamped_at: at,
            remote_member_pubkey: remote.map(|r| pk(r).to_vec()).unwrap_or_default(),
            remote_device_pubkey: remote.map(|r| dpk(r).to_vec()).unwrap_or_default(),
            session_id: vec![session; 16], updated_at: at,
            actor_member_pubkey: Vec::new(), actor_device_pubkey: Vec::new(), signature: Vec::new(),
            playback_rate: 0.0,
        }
    }

    fn seat(session: u8, seated: bool, at: u64) -> CouchSeat {
        CouchSeat { session_id: vec![session; 16], seated, updated_at: at, actor_member_pubkey: Vec::new(), actor_device_pubkey: Vec::new(), signature: Vec::new() }
    }

    fn chat(session: u8, msg: u8, kind: &str, text: &str, at: u64) -> CouchChat {
        CouchChat { session_id: vec![session; 16], message_id: vec![msg; 16], kind: kind.into(), text: text.into(), created_at: at, actor_member_pubkey: Vec::new(), actor_device_pubkey: Vec::new(), signature: Vec::new() }
    }

    fn save(store: &Store, env: &Envelope) { store.gossip_store_save_envelope(env, u64::MAX / 2).unwrap(); }
    fn resign(ks: &MemberKeystore, env: &mut Envelope) {
        env.signature = Vec::new();
        let secret = ks.device_keystore("phone").unwrap().get_private_key().unwrap();
        let signing = SigningKey::from_keypair_bytes(&secret).unwrap();
        let d = validation::compute_envelope_signing_digest(env).unwrap();
        env.signature = signing.sign(&d).to_bytes().to_vec();
    }

    #[test]
    fn content_types_are_169_170_171() {
        assert_eq!(CONTENT_TV_STATE, 169);
        assert_eq!(CONTENT_COUCH_SEAT, 170);
        assert_eq!(CONTENT_COUCH_CHAT, 171);
    }

    #[test]
    fn turn_on_holder_control_pass_and_parent_takeover() {
        let store = test_store();
        let parent = make_member(&store, "Parent"); // first member = household parent
        let bob = make_member(&store, "Bob");
        let carol = make_member(&store, "Carol");
        let now = 1_700_001_000;

        // Turn-on by a non-holder member while off: Bob gets remote.
        let e1 = build_tv_state_envelope(&bob, "phone", &tv(7, "playing", 0, 1, None, 1_700_000_100)).unwrap();
        let v1 = verify_tv_state_envelope(&store, &e1, now).unwrap();
        assert_eq!(v1.remote_member_pubkey, pk(&bob).to_vec());
        save(&store, &e1);
        assert_eq!(store.tv_state_get().unwrap().unwrap().status, "playing");

        // Control rejected from non-holder non-parent while on.
        let e_carol = build_tv_state_envelope(&carol, "phone", &tv(7, "paused", 5, 1, Some(&carol), 1_700_000_200)).unwrap();
        assert!(matches!(verify_tv_state_envelope(&store, &e_carol, now), Err(Error::Refused(_))));

        // Holder pause/seek accepted.
        let e2 = build_tv_state_envelope(&bob, "phone", &tv(7, "paused", 42, 1, Some(&bob), 1_700_000_200)).unwrap();
        verify_tv_state_envelope(&store, &e2, now).unwrap();
        save(&store, &e2);
        let held = store.tv_state_get().unwrap().unwrap();
        assert_eq!(held.status, "paused");
        assert_eq!(held.position_seconds, 42);

        // Remote pass: holder Bob passes to Carol.
        let e3 = build_tv_state_envelope(&bob, "phone", &tv(7, "paused", 42, 1, Some(&carol), 1_700_000_300)).unwrap();
        verify_tv_state_envelope(&store, &e3, now).unwrap();
        save(&store, &e3);
        // Carol (new holder) can now control; Bob no longer can.
        let e4 = build_tv_state_envelope(&carol, "phone", &tv(7, "playing", 42, 1, Some(&carol), 1_700_000_400)).unwrap();
        verify_tv_state_envelope(&store, &e4, now).unwrap();
        save(&store, &e4);
        let e_bob = build_tv_state_envelope(&bob, "phone", &tv(7, "paused", 9, 1, Some(&bob), 1_700_000_500)).unwrap();
        assert!(matches!(verify_tv_state_envelope(&store, &e_bob, now), Err(Error::Refused(_))));

        // Parent takeover: parent takes remote and pauses.
        let e5 = build_tv_state_envelope(&parent, "phone", &tv(7, "paused", 50, 1, Some(&parent), 1_700_000_500)).unwrap();
        verify_tv_state_envelope(&store, &e5, now).unwrap();
        save(&store, &e5);
        let held = store.tv_state_get().unwrap().unwrap();
        assert_eq!(held.remote_member_pubkey, pk(&parent).to_vec());
        assert_eq!(held.status, "paused");

        // Stale version rejected (same error shape as watch progress).
        let e_stale = build_tv_state_envelope(&parent, "phone", &tv(7, "playing", 0, 1, Some(&parent), 1_700_000_400)).unwrap();
        assert!(matches!(verify_tv_state_envelope(&store, &e_stale, now), Err(Error::StaleVersion(_))));
        // Same-clock different payload also stale/conflict.
        let e_conflict = build_tv_state_envelope(&parent, "phone", &tv(7, "playing", 1, 1, Some(&parent), 1_700_000_500)).unwrap();
        assert!(matches!(verify_tv_state_envelope(&store, &e_conflict, now), Err(Error::StaleVersion(_))));
    }

    #[test]
    fn turn_off_then_anyone_can_turn_on() {
        let store = test_store();
        let _parent = make_member(&store, "Parent");
        let bob = make_member(&store, "Bob");
        let carol = make_member(&store, "Carol");
        let now = 1_700_001_000;
        let e1 = build_tv_state_envelope(&bob, "phone", &tv(7, "playing", 0, 1, None, 1_700_000_100)).unwrap();
        verify_tv_state_envelope(&store, &e1, now).unwrap(); save(&store, &e1);
        // Holder turns off.
        let mut off = tv(0, "off", 0, 1, Some(&bob), 1_700_000_200);
        off.item_id = Vec::new();
        let eoff = build_tv_state_envelope(&bob, "phone", &off).unwrap();
        verify_tv_state_envelope(&store, &eoff, now).unwrap(); save(&store, &eoff);
        // Carol (previously non-holder) turns on with a fresh session and gets remote.
        let e2 = build_tv_state_envelope(&carol, "phone", &tv(9, "playing", 0, 2, None, 1_700_000_300)).unwrap();
        let v = verify_tv_state_envelope(&store, &e2, now).unwrap();
        assert_eq!(v.remote_member_pubkey, pk(&carol).to_vec());
        assert_eq!(v.session_id, vec![2u8; 16]);
    }

    #[test]
    fn couch_seat_appears_heartbeat_expiry_and_leave() {
        let store = test_store();
        let _parent = make_member(&store, "Parent");
        let bob = make_member(&store, "Bob");
        let t0 = 1_700_000_100u64;
        let e1 = build_couch_seat_envelope(&bob, "phone", &seat(1, true, t0)).unwrap();
        verify_couch_seat_envelope(&store, &e1, t0 + 10).unwrap(); save(&store, &e1);
        // Appears for current session.
        let seats = store.couch_seats_current(&[1u8; 16], t0 + 10).unwrap();
        assert_eq!(seats.len(), 1);
        assert_eq!(seats[0].actor_member_pubkey, pk(&bob).to_vec());
        // Heartbeat expiry: stale after 120s.
        assert_eq!(store.couch_seats_current(&[1u8; 16], t0 + 121).unwrap().len(), 0);
        // Heartbeat refreshes.
        let e2 = build_couch_seat_envelope(&bob, "phone", &seat(1, true, t0 + 100)).unwrap();
        verify_couch_seat_envelope(&store, &e2, t0 + 110).unwrap(); save(&store, &e2);
        assert_eq!(store.couch_seats_current(&[1u8; 16], t0 + 200).unwrap().len(), 1);
        // Different session has no seats.
        assert_eq!(store.couch_seats_current(&[9u8; 16], t0 + 200).unwrap().len(), 0);
        // Leave tombstone removes seat.
        let e3 = build_couch_seat_envelope(&bob, "phone", &seat(1, false, t0 + 150)).unwrap();
        verify_couch_seat_envelope(&store, &e3, t0 + 160).unwrap(); save(&store, &e3);
        assert_eq!(store.couch_seats_current(&[1u8; 16], t0 + 160).unwrap().len(), 0);
        // Stale seat rejected.
        let e_old = build_couch_seat_envelope(&bob, "phone", &seat(1, true, t0 + 120)).unwrap();
        assert!(matches!(verify_couch_seat_envelope(&store, &e_old, t0 + 200), Err(Error::StaleVersion(_))));
    }

    #[test]
    fn couch_chat_ordering_cap_and_kinds() {
        let store = test_store();
        let _parent = make_member(&store, "Parent");
        let bob = make_member(&store, "Bob");
        let carol = make_member(&store, "Carol");
        let now = 1_700_001_000;
        // Post out of created_at order; fetch must order by created_at then message_id.
        for (member, msg, text, at) in [(&bob, 3u8, "third", 1_700_000_300u64), (&carol, 1, "first", 1_700_000_100), (&bob, 2, "second", 1_700_000_200)] {
            let e = build_couch_chat_envelope(member, "phone", &chat(1, msg, "text", text, at)).unwrap();
            verify_couch_chat_envelope(&store, &e, now).unwrap(); save(&store, &e);
        }
        // Same created_at: message_id breaks the tie.
        let e = build_couch_chat_envelope(&bob, "phone", &chat(1, 0, "remote_request", "", 1_700_000_100)).unwrap();
        verify_couch_chat_envelope(&store, &e, now).unwrap(); save(&store, &e);
        let lines = store.couch_chat_list(&[1u8; 16], 0).unwrap();
        let texts: Vec<&str> = lines.iter().map(|l| l.text.as_str()).collect();
        assert_eq!(texts, vec!["", "first", "second", "third"]);
        assert_eq!(lines[0].kind, "remote_request");
        // since is exclusive.
        let lines = store.couch_chat_list(&[1u8; 16], 1_700_000_100).unwrap();
        assert_eq!(lines.len(), 2);
        // 500 chars OK, 501 rejected.
        let ok = build_couch_chat_envelope(&bob, "phone", &chat(1, 9, "text", &"x".repeat(500), 1_700_000_400)).unwrap();
        verify_couch_chat_envelope(&store, &ok, now).unwrap();
        let long = build_couch_chat_envelope(&bob, "phone", &chat(1, 10, "text", &"x".repeat(501), 1_700_000_400)).unwrap();
        assert!(verify_couch_chat_envelope(&store, &long, now).is_err());
        // Unknown kind rejected.
        let bad = build_couch_chat_envelope(&bob, "phone", &chat(1, 11, "shout", "hi", 1_700_000_400)).unwrap();
        assert!(verify_couch_chat_envelope(&store, &bad, now).is_err());
    }

    #[test]
    fn fledgling_cannot_hold_or_change_tv_but_may_use_couch() {
        let store = test_store();
        let sponsor = make_member(&store, "Sponsor");
        let guest = make_member(&store, "Guest");
        let sponsor_pk = pk(&sponsor);
        store
            .member_set_fledgling(&pk(&guest), &sponsor_pk)
            .unwrap();
        assert!(store.member_is_fledgling(&pk(&guest)).unwrap());
        let now = 1_700_001_000;

        let turn_on = build_tv_state_envelope(
            &guest,
            "phone",
            &tv(7, "playing", 0, 1, None, 1_700_000_100),
        )
        .unwrap();
        let err = verify_tv_state_envelope(&store, &turn_on, now).unwrap_err();
        assert!(matches!(err, Error::Refused(_)), "got {err}");

        let seat_at = 1_700_000_150u64;
        let seat_env = build_couch_seat_envelope(&guest, "phone", &seat(1, true, seat_at)).unwrap();
        verify_couch_seat_envelope(&store, &seat_env, seat_at + 10).unwrap();
        save(&store, &seat_env);
        assert_eq!(
            store.couch_seats_current(&[1u8; 16], seat_at + 10).unwrap().len(),
            1
        );

        // Normal (non-fledgling) member unchanged.
        let e1 = build_tv_state_envelope(
            &sponsor,
            "phone",
            &tv(7, "playing", 0, 1, None, 1_700_000_200),
        )
        .unwrap();
        verify_tv_state_envelope(&store, &e1, now).unwrap();
    }

    #[test]
    fn playback_rate_validated_and_persisted() {
        let store = test_store();
        let bob = make_member(&store, "Bob");
        let now = 1_700_001_000;

        let mut fast = tv(7, "playing", 0, 1, Some(&bob), 1_700_000_100);
        fast.playback_rate = 1.5;
        let e = build_tv_state_envelope(&bob, "phone", &fast).unwrap();
        verify_tv_state_envelope(&store, &e, now).unwrap();
        save(&store, &e);
        let held = store.tv_state_get().unwrap().unwrap();
        assert!((held.playback_rate - 1.5).abs() < f64::EPSILON);

        let mut slow = tv(7, "playing", 0, 1, Some(&bob), 1_700_000_200);
        slow.playback_rate = 0.5;
        let e = build_tv_state_envelope(&bob, "phone", &slow).unwrap();
        verify_tv_state_envelope(&store, &e, now).unwrap();

        let mut bad = tv(7, "playing", 0, 1, Some(&bob), 1_700_000_300);
        bad.playback_rate = 0.1;
        assert!(matches!(build_tv_state_envelope(&bob, "phone", &bad), Err(Error::Malformed(_))));
    }

    #[test]
    fn bad_signatures_rejected_everywhere() {
        let store = test_store();
        let _parent = make_member(&store, "Parent");
        let bob = make_member(&store, "Bob");
        let now = 1_700_001_000;
        // TV: tamper record signature, re-sign envelope.
        let mut e = build_tv_state_envelope(&bob, "phone", &tv(7, "playing", 0, 1, None, 1_700_000_100)).unwrap();
        let mut rec = TvState::decode(e.payload_ciphertext.as_slice()).unwrap();
        rec.signature[0] ^= 0xFF;
        e.payload_ciphertext = rec.encode_to_vec(); resign(&bob, &mut e);
        assert!(matches!(verify_tv_state_envelope(&store, &e, now), Err(Error::BadSignature)));
        // Seat.
        let mut e = build_couch_seat_envelope(&bob, "phone", &seat(1, true, 1_700_000_100)).unwrap();
        let mut rec = CouchSeat::decode(e.payload_ciphertext.as_slice()).unwrap();
        rec.signature[0] ^= 0xFF;
        e.payload_ciphertext = rec.encode_to_vec(); resign(&bob, &mut e);
        assert!(matches!(verify_couch_seat_envelope(&store, &e, now), Err(Error::BadSignature)));
        // Chat.
        let mut e = build_couch_chat_envelope(&bob, "phone", &chat(1, 1, "text", "hi", 1_700_000_100)).unwrap();
        let mut rec = CouchChat::decode(e.payload_ciphertext.as_slice()).unwrap();
        rec.signature[0] ^= 0xFF;
        e.payload_ciphertext = rec.encode_to_vec(); resign(&bob, &mut e);
        assert!(matches!(verify_couch_chat_envelope(&store, &e, now), Err(Error::BadSignature)));
        // Tampered envelope signature also rejected.
        let mut e = build_couch_chat_envelope(&bob, "phone", &chat(1, 2, "text", "hi", 1_700_000_100)).unwrap();
        e.signature = vec![0u8; 64];
        assert!(matches!(verify_couch_chat_envelope(&store, &e, now), Err(Error::BadSignature)));
    }
}
