//! Games: the table in the game room.
//!
//! A game is a chain of signed [`GameRecord`]s carried by
//! `CONTENT_GAME_RECORD` envelopes: a "setout" record (seq 0)
//! sets the game out on the table naming the game kind and the
//! players, then "move" records chain on one sequence number
//! at a time, and a "resign" or "finish" record closes it.
//! The board state is the records replayed — any family phone
//! can rebuild or spectate a game from the same chain. Match
//! chat is a [`GameChat`] stream scoped to the game id
//! (`CONTENT_GAME_CHAT`), the couch-chat pattern. Signed, NOT
//! encrypted — exactly the events/reactions precedent: a
//! family's games are the family's business, visible inside
//! the house by design.
//!
//! This module owns both content types ([`RecordKind`],
//! [`ChatKind`]): the records themselves (structure, header
//! agreement, both signatures, enrollment) and, for a record a
//! member submits, the chain rule against the projection (one
//! setout per game, seq is the next chain position, actors are
//! players of the game). `tables` keeps them and `routes` answers the
//! phones.

pub(crate) mod routes;
mod tables;

use std::fmt;

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
#[cfg(test)]
use ed25519_dalek::{Signer, SigningKey};
use prost::Message as _;
use sha2::{Digest, Sha256};

use crate::content::{ContentKind, Here, Length, ReadTable, Refusal, Rejection, Rules, Sound, TextLimit, TooLong};
use crate::keystore;
#[cfg(test)]
use crate::keystore::MemberKeystore;
use crate::proto::{Envelope, GameChat, GameRecord};
#[cfg(test)]
use crate::proto::EnvelopeHeader;
use crate::store::{Store, PUBKEY_SIZE};
use crate::validation;

/// `CONTENT_GAME_RECORD` (`envelope.proto`). Next free after
/// `CONTENT_GROUP_CALL_NOTE` (173); pinned by test.
pub const CONTENT_GAME_RECORD: u32 = 174;
/// `CONTENT_GAME_CHAT` (`envelope.proto`). Next free after
/// `CONTENT_GAME_RECORD` (174); pinned by test.
pub const CONTENT_GAME_CHAT: u32 = 175;

/// Domain separator for the game-record signing digest.
pub const GAME_RECORD_DOMAIN: &[u8] = b"TWGAME\0";
/// Domain separator for the game-chat signing digest.
pub const GAME_CHAT_DOMAIN: &[u8] = b"TWGCHAT\0";

/// `game_id` length in bytes.
pub const GAME_ID_SIZE: usize = 16;
/// `chat_id` length in bytes.
pub const CHAT_ID_SIZE: usize = 16;
/// Most players one game may seat.
pub const MAX_PLAYERS: usize = 6;
/// Largest game-record payload (moves are a few bytes; the
/// cap leaves room for richer games like drawing telephone).
pub const MAX_PAYLOAD_BYTES: usize = 262_144;
/// A match-chat line.
pub const CHAT_TEXT: TextLimit = TextLimit { what: "message", longest: Length::Bytes(4_096) };

/// The record kinds that make up a game chain.
pub const RECORD_KINDS: [&str; 4] = ["setout", "move", "resign", "finish"];

/// Error type for game operations.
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

/// The signing digest of a [`GameRecord`]:
/// `SHA256("TWGAME\0" || fields 1-9 in order)`, signature
/// (10) excluded: 1 game_id raw, 2 seq u64 LE, 3 kind lp,
/// 4 game_kind lp, 5 actor_member raw 32, 6 actor_device raw
/// 32, 7 player count u32 LE then each player raw 32,
/// 8 payload lp, 9 created_at u64 LE.
/// (lp = u32 LE length prefix + bytes.)
pub fn game_record_digest(record: &GameRecord) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(GAME_RECORD_DOMAIN);
    h.update(&record.game_id);
    h.update(record.seq.to_le_bytes());
    put_str(&mut h, &record.kind);
    put_str(&mut h, &record.game_kind);
    h.update(&record.actor_member_pubkey);
    h.update(&record.actor_device_pubkey);
    h.update((record.players.len() as u32).to_le_bytes());
    for player in &record.players {
        h.update(player);
    }
    put_lp(&mut h, &record.payload);
    h.update(record.created_at.to_le_bytes());
    h.finalize().into()
}

/// The signing digest of a [`GameChat`] line:
/// `SHA256("TWGCHAT\0" || fields 1-6 in order)`, signature
/// (7) excluded: 1 game_id raw, 2 chat_id raw, 3 actor_member
/// raw 32, 4 actor_device raw 32, 5 created_at u64 LE,
/// 6 text lp. (lp = u32 LE length prefix + bytes.)
pub fn game_chat_digest(chat: &GameChat) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(GAME_CHAT_DOMAIN);
    h.update(&chat.game_id);
    h.update(&chat.chat_id);
    h.update(&chat.actor_member_pubkey);
    h.update(&chat.actor_device_pubkey);
    h.update(chat.created_at.to_le_bytes());
    put_str(&mut h, &chat.text);
    h.finalize().into()
}

#[cfg(test)]
fn build_envelope(
    content_type: u32,
    created_at: u64,
    device_pk: [u8; 32],
    signing: &SigningKey,
    payload: Vec<u8>,
) -> Result<Envelope> {
    let mut envelope = Envelope {
        header: Some(EnvelopeHeader {
            version: 1,
            content_type,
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
/// Build one signed game-record envelope from the device key
/// `device_label` of member `actor`. The record's actor fields
/// are filled in from the keystore and the record signature is
/// computed here. On non-setout records the players list and
/// game kind are cleared before signing — they live on the
/// setout record only, so the chain has one canonical shape.
/// The record rides in the clear as the envelope payload; the
/// header timestamp is the record's `created_at`.
pub fn build_game_record_envelope(
    actor: &MemberKeystore,
    device_label: &str,
    record: &GameRecord,
) -> Result<Envelope> {
    let actor_member_pubkey = actor.member_public_key()?;
    let device_signing = device_signing(actor, device_label)?;
    build_game_record_envelope_with_keys(&actor_member_pubkey, &device_signing, record)
}

#[cfg(test)]
/// [`build_game_record_envelope`] with the acting member's
/// pubkey and device signing key given directly.
pub fn build_game_record_envelope_with_keys(
    actor_member_pubkey: &[u8; PUBKEY_SIZE],
    device_signing: &SigningKey,
    record: &GameRecord,
) -> Result<Envelope> {
    let actor_device_pubkey = device_signing.verifying_key().to_bytes();
    let mut record = record.clone();
    record.actor_member_pubkey = actor_member_pubkey.to_vec();
    record.actor_device_pubkey = actor_device_pubkey.to_vec();
    if record.kind != "setout" {
        record.players = Vec::new();
        record.game_kind = String::new();
    }
    let digest = game_record_digest(&record);
    record.signature = sign_digest_with(device_signing, &digest);
    build_envelope(
        CONTENT_GAME_RECORD,
        record.created_at,
        actor_device_pubkey,
        device_signing,
        record.encode_to_vec(),
    )
}

#[cfg(test)]
/// Build one signed game-chat envelope from the device key
/// `device_label` of member `actor`. The chat's actor fields
/// are filled in from the keystore and the signature is
/// computed here.
pub fn build_game_chat_envelope(
    actor: &MemberKeystore,
    device_label: &str,
    chat: &GameChat,
) -> Result<Envelope> {
    let actor_member_pubkey = actor.member_public_key()?;
    let device_signing = device_signing(actor, device_label)?;
    build_game_chat_envelope_with_keys(&actor_member_pubkey, &device_signing, chat)
}

#[cfg(test)]
/// [`build_game_chat_envelope`] with the acting member's
/// pubkey and device signing key given directly.
pub fn build_game_chat_envelope_with_keys(
    actor_member_pubkey: &[u8; PUBKEY_SIZE],
    device_signing: &SigningKey,
    chat: &GameChat,
) -> Result<Envelope> {
    let actor_device_pubkey = device_signing.verifying_key().to_bytes();
    let mut chat = chat.clone();
    chat.actor_member_pubkey = actor_member_pubkey.to_vec();
    chat.actor_device_pubkey = actor_device_pubkey.to_vec();
    let digest = game_chat_digest(&chat);
    chat.signature = sign_digest_with(device_signing, &digest);
    build_envelope(
        CONTENT_GAME_CHAT,
        chat.created_at,
        actor_device_pubkey,
        device_signing,
        chat.encode_to_vec(),
    )
}

fn check_header(
    envelope: &Envelope,
    content_type: u32,
    actor_device: &[u8],
    created_at: u64,
    what: &str,
) -> Result<()> {
    let header = envelope
        .header
        .as_ref()
        .ok_or_else(|| malformed(&format!("{what} envelope has no header")))?;
    if header.content_type != content_type {
        return Err(malformed(&format!(
            "content type {} is not a {what}",
            header.content_type
        )));
    }
    if header.sender_pubkey != actor_device {
        return Err(malformed(&format!("header sender is not the {what}'s actor device")));
    }
    if !header.recipients_pubkey.is_empty() {
        return Err(malformed(&format!("{what} envelope must not name recipients")));
    }
    if !header.group_id.is_empty() {
        return Err(malformed(&format!("{what} envelope must not name a group")));
    }
    if !envelope.keywraps.is_empty() {
        return Err(malformed(&format!("{what} envelope must not carry key wraps")));
    }
    if header.timestamp != created_at {
        return Err(malformed(&format!("header timestamp is not the {what}'s created_at")));
    }
    if !validation::verify_envelope_signature(envelope) {
        return Err(Error::BadSignature);
    }
    Ok(())
}

fn check_actor_enrolled(
    store: &Store,
    member: &[u8; PUBKEY_SIZE],
    device: &[u8; PUBKEY_SIZE],
    content_type: u32,
    signed_at: u64,
    now: u64,
) -> Result<()> {
    store
        .check_actor_for(member, device, content_type, signed_at, now)
        .map(|_| ())
        .map_err(|e| Error::ActorNotEnrolled(crate::store::actor_gate_message(e)))
}

/// Verify a game-record envelope for ingest (gossip) or
/// submission (API): structure, header/payload agreement, the
/// envelope signature, the record signature, and the acting
/// device's enrollment. The chain rule (seq position, one
/// setout per game) is [`check_chain`], applied to submitted
/// records only, so records that arrive by gossip out of
/// order still verify. Every rejection is
/// logged with its reason. Returns the parsed record.
pub fn verify_game_record_envelope(
    store: &Store,
    envelope: &Envelope,
    now: u64,
) -> Result<GameRecord> {
    match verify_game_record_envelope_inner(store, envelope, now) {
        Ok(record) => Ok(record),
        Err(e) => {
            let sender = envelope
                .header
                .as_ref()
                .map(|h| hex(&h.sender_pubkey))
                .unwrap_or_else(|| "none".to_string());
            eprintln!("games: rejected record sender={sender}: {e}");
            Err(e)
        }
    }
}

fn verify_game_record_envelope_inner(
    store: &Store,
    envelope: &Envelope,
    now: u64,
) -> Result<GameRecord> {
    let record = GameRecord::decode(envelope.payload_ciphertext.as_slice())
        .map_err(|e| malformed(&format!("game record payload does not decode: {e}")))?;
    if record.game_id.len() != GAME_ID_SIZE {
        return Err(malformed("game_id is not 16 bytes"));
    }
    if !RECORD_KINDS.contains(&record.kind.as_str()) {
        return Err(malformed(&format!("unknown game record kind {:?}", record.kind)));
    }
    if record.kind == "setout" {
        if record.seq != 0 {
            return Err(malformed("setout record must have seq 0"));
        }
        if record.game_kind.is_empty() {
            return Err(malformed("setout record must name the game kind"));
        }
        if record.players.len() < 2 || record.players.len() > MAX_PLAYERS {
            return Err(malformed("setout must seat 2..=6 players"));
        }
        for player in &record.players {
            if player.len() != PUBKEY_SIZE {
                return Err(malformed("player pubkey is not 32 bytes"));
            }
        }
    } else {
        if record.seq == 0 {
            return Err(malformed("only the setout record has seq 0"));
        }
        if !record.players.is_empty() {
            return Err(malformed("players are named on the setout record only"));
        }
        if !record.game_kind.is_empty() {
            return Err(malformed("game kind is named on the setout record only"));
        }
    }
    if record.payload.len() > MAX_PAYLOAD_BYTES {
        return Err(malformed("game record payload is too large"));
    }
    let actor_member = key_arg(&record.actor_member_pubkey, "actor_member_pubkey")?;
    let actor_device = key_arg(&record.actor_device_pubkey, "actor_device_pubkey")?;
    if record.signature.len() != 64 {
        return Err(malformed("signature is not 64 bytes"));
    }
    check_header(envelope, CONTENT_GAME_RECORD, &record.actor_device_pubkey, record.created_at, "game record")?;
    let digest = game_record_digest(&record);
    verify_digest_signature(actor_device, &digest, &record.signature)?;
    check_actor_enrolled(store, actor_member, actor_device, CONTENT_GAME_RECORD, crate::webpass::signed_at(envelope), now)?;
    if record.kind == "setout" {
        if !record.players.iter().any(|p| p == &record.actor_member_pubkey) {
            return Err(malformed("the member setting out a game must be one of its players"));
        }
        for player in &record.players {
            let player_key = key_arg(player, "player pubkey")?;
            if store.check_actor_member(player_key).is_err() {
                return Err(Error::ActorNotEnrolled(format!(
                    "player member={} is not registered",
                    hex(player_key)
                )));
            }
        }
    }
    Ok(record)
}

/// Verify a game-chat envelope for ingest (gossip) or
/// submission (API): structure, header/payload agreement,
/// both signatures, and the acting device's enrollment.
/// Every rejection is logged with its reason. Returns the
/// parsed line.
pub fn verify_game_chat_envelope(
    store: &Store,
    envelope: &Envelope,
    now: u64,
) -> Result<GameChat> {
    match verify_game_chat_envelope_inner(store, envelope, now) {
        Ok(chat) => Ok(chat),
        Err(e) => {
            let sender = envelope
                .header
                .as_ref()
                .map(|h| hex(&h.sender_pubkey))
                .unwrap_or_else(|| "none".to_string());
            eprintln!("games: rejected chat sender={sender}: {e}");
            Err(e)
        }
    }
}

fn verify_game_chat_envelope_inner(
    store: &Store,
    envelope: &Envelope,
    now: u64,
) -> Result<GameChat> {
    let chat = GameChat::decode(envelope.payload_ciphertext.as_slice())
        .map_err(|e| malformed(&format!("game chat payload does not decode: {e}")))?;
    if chat.game_id.len() != GAME_ID_SIZE {
        return Err(malformed("game_id is not 16 bytes"));
    }
    if chat.chat_id.len() != CHAT_ID_SIZE {
        return Err(malformed("chat_id is not 16 bytes"));
    }
    if chat.text.is_empty() {
        return Err(malformed("chat text is empty"));
    }
    CHAT_TEXT.check(&chat.text)?;
    let actor_member = key_arg(&chat.actor_member_pubkey, "actor_member_pubkey")?;
    let actor_device = key_arg(&chat.actor_device_pubkey, "actor_device_pubkey")?;
    if chat.signature.len() != 64 {
        return Err(malformed("signature is not 64 bytes"));
    }
    check_header(envelope, CONTENT_GAME_CHAT, &chat.actor_device_pubkey, chat.created_at, "game chat")?;
    let digest = game_chat_digest(&chat);
    verify_digest_signature(actor_device, &digest, &chat.signature)?;
    check_actor_enrolled(store, actor_member, actor_device, CONTENT_GAME_CHAT, crate::webpass::signed_at(envelope), now)?;
    Ok(chat)
}

/// The chain rule, against the projection: one setout per game,
/// each later record takes the next seq, and only players act.
fn check_chain(store: &Store, record: &GameRecord) -> std::result::Result<(), Refusal> {
    let setout = store.game_setout(&record.game_id)?;
    if record.kind == "setout" {
        return match setout {
            Some(_) => Err(Refusal::new(400, "Game is already set out")),
            None => Ok(()),
        };
    }
    let Some(setout) = setout else {
        return Err(Refusal::new(400, "Unknown game"));
    };
    if !setout.players.iter().any(|p| p == &record.actor_member_pubkey) {
        return Err(Refusal::new(403, "Only the game's players may act in it"));
    }
    if record.seq != store.game_chain_len(&record.game_id)? {
        return Err(Refusal::new(400, "Record seq is not the next chain position"));
    }
    Ok(())
}

/// One entry in a game's chain (`CONTENT_GAME_RECORD`).
pub struct RecordKind;

impl ContentKind for RecordKind {
    fn rules(&self) -> &'static Rules {
        &Rules {
            content_type: CONTENT_GAME_RECORD,
            name: "game record",
            title: "Game record",
            author: "Game record actor",
            table: Some(ReadTable {
                name: "game_records",
                project: Store::game_records_project_pending,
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
        let record = verify_game_record_envelope(store, envelope, now).map_err(Rejection::from)?;
        Ok(Sound::by(record.actor_member_pubkey))
    }

    fn check_follows(&self, here: &Here, envelope: &Envelope) -> std::result::Result<(), Refusal> {
        let record = GameRecord::decode(envelope.payload_ciphertext.as_slice())
            .map_err(|e| Refusal::new(403, format!("Game record rejected: {e}")))?;
        check_chain(here.store, &record)
    }

    fn record_id(&self, envelope: &Envelope) -> String {
        GameRecord::decode(envelope.payload_ciphertext.as_slice())
            .map(|r| format!("game={} seq={}", hex(&r.game_id), r.seq))
            .unwrap_or_else(|_| "?".into())
    }
}

/// One line of match chat (`CONTENT_GAME_CHAT`). Any member may talk
/// beside a game, not only its players.
pub struct ChatKind;

impl ContentKind for ChatKind {
    fn rules(&self) -> &'static Rules {
        &Rules {
            content_type: CONTENT_GAME_CHAT,
            name: "game chat",
            title: "Game chat",
            author: "Game chat actor",
            table: Some(ReadTable {
                name: "game_chats",
                project: Store::game_chats_project_pending,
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
        let record = verify_game_chat_envelope(store, envelope, now).map_err(Rejection::from)?;
        Ok(Sound::by(record.actor_member_pubkey))
    }

    fn record_id(&self, envelope: &Envelope) -> String {
        GameChat::decode(envelope.payload_ciphertext.as_slice())
            .map(|c| format!("game={} chat={}", hex(&c.game_id), hex(&c.chat_id)))
            .unwrap_or_else(|_| "?".into())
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

    fn setout(alice: &MemberKeystore, bob: &MemberKeystore, created_at: u64) -> GameRecord {
        GameRecord {
            game_id: vec![7u8; 16],
            seq: 0,
            kind: "setout".to_string(),
            game_kind: "checkers".to_string(),
            actor_member_pubkey: Vec::new(),
            actor_device_pubkey: Vec::new(),
            players: vec![
                alice.member_public_key().unwrap().to_vec(),
                bob.member_public_key().unwrap().to_vec(),
            ],
            payload: Vec::new(),
            created_at,
            signature: Vec::new(),
        }
    }

    fn move_record(seq: u64, created_at: u64) -> GameRecord {
        GameRecord {
            game_id: vec![7u8; 16],
            seq,
            kind: "move".to_string(),
            game_kind: String::new(),
            actor_member_pubkey: Vec::new(),
            actor_device_pubkey: Vec::new(),
            players: Vec::new(),
            payload: vec![11, 15],
            created_at,
            signature: Vec::new(),
        }
    }

    #[test]
    fn content_types_are_174_and_175() {
        // Pinned: next free values after CONTENT_GROUP_CALL_NOTE
        // (173). The phone apps depend on these numbers.
        assert_eq!(CONTENT_GAME_RECORD, 174);
        assert_eq!(CONTENT_GAME_CHAT, 175);
    }

    #[test]
    fn digest_known_answers() {
        // Fixed records; digests pinned byte-for-byte so the
        // apps reproduce them exactly. Recompute by hand:
        // SHA256("TWGAME\0" || game_id || seq LE || lp(kind) ||
        // lp(game_kind) || actor_member || actor_device ||
        // player count LE || players || lp(payload) ||
        // created_at LE).
        let setout = GameRecord {
            game_id: (0u8..16).collect(),
            seq: 0,
            kind: "setout".to_string(),
            game_kind: "checkers".to_string(),
            actor_member_pubkey: vec![0x11u8; 32],
            actor_device_pubkey: vec![0x22u8; 32],
            players: vec![vec![0x11u8; 32], vec![0x33u8; 32]],
            payload: Vec::new(),
            created_at: 1_700_000_000,
            signature: vec![0u8; 64],
        };
        assert_eq!(
            hex(&game_record_digest(&setout)),
            "9c0548391fa367875aea68959d26718de431224abfb85823297ffa81d2260e1e"
        );
        let mv = GameRecord {
            game_id: (0u8..16).collect(),
            seq: 3,
            kind: "move".to_string(),
            game_kind: String::new(),
            actor_member_pubkey: vec![0x33u8; 32],
            actor_device_pubkey: vec![0x44u8; 32],
            players: Vec::new(),
            payload: vec![11, 15],
            created_at: 1_700_000_060,
            signature: vec![0u8; 64],
        };
        assert_eq!(
            hex(&game_record_digest(&mv)),
            "cdafa3cb46b158fc3b841ff0ca89030612cee8fedf777cc009116160410943ac"
        );
        // Signature field is excluded from the digest.
        let mut other_sig = setout.clone();
        other_sig.signature = vec![0xFFu8; 64];
        assert_eq!(game_record_digest(&other_sig), game_record_digest(&setout));
        // SHA256("TWGCHAT\0" || game_id || chat_id ||
        // actor_member || actor_device || created_at LE ||
        // lp(text)).
        let chat = GameChat {
            game_id: (0u8..16).collect(),
            chat_id: (16u8..32).collect(),
            actor_member_pubkey: vec![0x11u8; 32],
            actor_device_pubkey: vec![0x22u8; 32],
            created_at: 1_700_000_000,
            text: "good game".to_string(),
            signature: vec![0u8; 64],
        };
        assert_eq!(
            hex(&game_chat_digest(&chat)),
            "f8e5806040de11f45b533cfa1b43822ff7242ba83a9c1d3ec25ab4c4f9a71625"
        );
    }

    #[test]
    fn build_and_verify_round_trip() {
        let store = test_store();
        let alice = make_member(&store, "Alice");
        let bob = make_member(&store, "Bob");
        let env = build_game_record_envelope(&alice, "phone", &setout(&alice, &bob, 1_700_000_100)).unwrap();
        assert_eq!(env.header.as_ref().unwrap().content_type, CONTENT_GAME_RECORD);
        let verified = verify_game_record_envelope(&store, &env, 1_700_000_300).unwrap();
        assert_eq!(verified.kind, "setout");
        assert_eq!(verified.game_kind, "checkers");
        assert_eq!(verified.players.len(), 2);
        // Bob moves; build clears any stray players/game_kind.
        let mut mv = move_record(1, 1_700_000_200);
        mv.players = vec![vec![1u8; 32]];
        mv.game_kind = "chess".to_string();
        let env = build_game_record_envelope(&bob, "phone", &mv).unwrap();
        let verified = verify_game_record_envelope(&store, &env, 1_700_000_300).unwrap();
        assert_eq!(verified.seq, 1);
        assert!(verified.players.is_empty());
        assert!(verified.game_kind.is_empty());
        assert_eq!(verified.payload, vec![11, 15]);
        // Chat round trip.
        let chat = GameChat {
            game_id: vec![7u8; 16],
            chat_id: vec![3u8; 16],
            actor_member_pubkey: Vec::new(),
            actor_device_pubkey: Vec::new(),
            created_at: 1_700_000_250,
            text: "nice jump".to_string(),
            signature: Vec::new(),
        };
        let env = build_game_chat_envelope(&alice, "phone", &chat).unwrap();
        assert_eq!(env.header.as_ref().unwrap().content_type, CONTENT_GAME_CHAT);
        let verified = verify_game_chat_envelope(&store, &env, 1_700_000_300).unwrap();
        assert_eq!(verified.text, "nice jump");
    }

    #[test]
    fn tampered_record_signature_is_rejected() {
        let store = test_store();
        let alice = make_member(&store, "Alice");
        let bob = make_member(&store, "Bob");
        let mut envelope = build_game_record_envelope(&alice, "phone", &setout(&alice, &bob, 1_700_000_100)).unwrap();
        let mut record = GameRecord::decode(envelope.payload_ciphertext.as_slice()).unwrap();
        record.signature[0] ^= 0xFF;
        envelope.payload_ciphertext = record.encode_to_vec();
        // Re-sign the envelope itself so only the record
        // signature is wrong.
        let device_secret = alice
            .device_keystore("phone")
            .unwrap()
            .get_private_key()
            .unwrap();
        let device_signing = SigningKey::from_keypair_bytes(&device_secret).unwrap();
        let digest = validation::compute_envelope_signing_digest(&envelope).unwrap();
        envelope.signature = device_signing.sign(&digest).to_bytes().to_vec();
        let err = verify_game_record_envelope(&store, &envelope, 1_700_000_200).unwrap_err();
        assert!(matches!(err, Error::BadSignature), "got {err}");
    }

    #[test]
    fn chain_shape_rules_are_enforced() {
        let store = test_store();
        let alice = make_member(&store, "Alice");
        let bob = make_member(&store, "Bob");
        // A setout with seq 1 is not a setout.
        let mut bad = setout(&alice, &bob, 1_700_000_100);
        bad.seq = 1;
        let env = build_game_record_envelope(&alice, "phone", &bad).unwrap();
        assert!(verify_game_record_envelope(&store, &env, 1_700_000_200).is_err());
        // A one-player game is not a game.
        let mut bad = setout(&alice, &bob, 1_700_000_100);
        bad.players = vec![alice.member_public_key().unwrap().to_vec()];
        let env = build_game_record_envelope(&alice, "phone", &bad).unwrap();
        assert!(verify_game_record_envelope(&store, &env, 1_700_000_200).is_err());
        // A move with seq 0 collides with the setout slot.
        let bad = move_record(0, 1_700_000_100);
        let env = build_game_record_envelope(&bob, "phone", &bad).unwrap();
        assert!(verify_game_record_envelope(&store, &env, 1_700_000_200).is_err());
        // Empty chat text is rejected.
        let chat = GameChat {
            game_id: vec![7u8; 16],
            chat_id: vec![3u8; 16],
            actor_member_pubkey: Vec::new(),
            actor_device_pubkey: Vec::new(),
            created_at: 1_700_000_100,
            text: String::new(),
            signature: Vec::new(),
        };
        let env = build_game_chat_envelope(&alice, "phone", &chat).unwrap();
        assert!(verify_game_chat_envelope(&store, &env, 1_700_000_200).is_err());
    }

    #[test]
    fn store_fetch_round_trip() {
        let store = test_store();
        let alice = make_member(&store, "Alice");
        let bob = make_member(&store, "Bob");
        let env = build_game_record_envelope(&alice, "phone", &setout(&alice, &bob, 1_700_000_100)).unwrap();
        verify_game_record_envelope(&store, &env, 1_700_000_300).unwrap();
        store.gossip_store_save_envelope(&env, u64::MAX / 2).unwrap();
        let env = build_game_record_envelope(&bob, "phone", &move_record(1, 1_700_000_200)).unwrap();
        verify_game_record_envelope(&store, &env, 1_700_000_300).unwrap();
        store.gossip_store_save_envelope(&env, u64::MAX / 2).unwrap();
        let chat = GameChat {
            game_id: vec![7u8; 16],
            chat_id: vec![3u8; 16],
            actor_member_pubkey: Vec::new(),
            actor_device_pubkey: Vec::new(),
            created_at: 1_700_000_250,
            text: "nice jump".to_string(),
            signature: Vec::new(),
        };
        let env = build_game_chat_envelope(&alice, "phone", &chat).unwrap();
        verify_game_chat_envelope(&store, &env, 1_700_000_300).unwrap();
        store.gossip_store_save_envelope(&env, u64::MAX / 2).unwrap();

        let records = store.game_records_all().unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].kind, "setout");
        assert_eq!(records[0].players.len(), 2);
        assert_eq!(records[1].kind, "move");
        assert_eq!(records[1].seq, 1);
        assert_eq!(store.game_chain_len(&[7u8; 16]).unwrap(), 2);
        let setout_row = store.game_setout(&[7u8; 16]).unwrap().unwrap();
        assert_eq!(setout_row.game_kind, "checkers");
        assert!(store.game_setout(&[9u8; 16]).unwrap().is_none());
        let chats = store.game_chats_for_game(&[7u8; 16], 0).unwrap();
        assert_eq!(chats.len(), 1);
        assert_eq!(chats[0].text, "nice jump");
        // Re-projection does not duplicate.
        assert_eq!(store.game_records_all().unwrap().len(), 2);
        assert_eq!(store.game_chats_for_game(&[7u8; 16], 0).unwrap().len(), 1);
    }
}
