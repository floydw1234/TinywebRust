//! Game-room voice lobby: standing presence and mesh signals.
//!
//! Presence (`CONTENT_LOBBY_PRESENCE`, 177) and WebRTC mesh
//! signals (`CONTENT_LOBBY_SIGNAL`, 178) are separate from
//! one-to-one call signals (168) and group-call roster notes
//! (173). Both ride signed JSON in the clear through
//! `/content/submit`; presence folds to latest action per
//! member per room; signals are ephemeral relay traffic in
//! `lobby_signals`, pruned after ten minutes on read.

pub(crate) mod routes;
pub(crate) mod tables;

use std::fmt;

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
#[cfg(test)]
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::content::{ContentKind, Keep, ReadTable, Rejection, Rules, Sound};
use crate::keystore;
#[cfg(test)]
use crate::keystore::MemberKeystore;
use crate::proto::Envelope;
#[cfg(test)]
use crate::proto::EnvelopeHeader;
use crate::store::{Store, PUBKEY_SIZE};
use crate::validation;

pub const CONTENT_LOBBY_PRESENCE: u32 = 177;
pub const CONTENT_LOBBY_SIGNAL: u32 = 178;

pub const LOBBY_PRESENCE_DOMAIN: &[u8] = b"TWLOBBYP\0";
pub const LOBBY_SIGNAL_DOMAIN: &[u8] = b"TWLOBBYS\0";

pub const PRESENCE_ACTIONS: [&str; 3] = ["join", "leave", "heartbeat"];
pub const SIGNAL_KINDS: [&str; 3] = ["offer", "answer", "ice"];

/// A member is present when the latest action is join or
/// heartbeat and its `ts` is younger than this many seconds.
pub const LOBBY_PRESENCE_TTL_SECONDS: u64 = 60;

/// Lobby signals older than this are pruned on fetch.
pub const LOBBY_SIGNAL_RETENTION_SECONDS: u64 = 600;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LobbyPresenceRecord {
    pub room: String,
    pub action: String,
    pub ts: u64,
    pub actor_member_pubkey: [u8; PUBKEY_SIZE],
    pub actor_device_pubkey: [u8; PUBKEY_SIZE],
    pub signature: [u8; 64],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LobbySignalRecord {
    pub room: String,
    pub to_device_pubkey: [u8; PUBKEY_SIZE],
    pub to_member_pubkey: [u8; PUBKEY_SIZE],
    pub kind: String,
    pub data: String,
    pub ts: u64,
    pub from_member_pubkey: [u8; PUBKEY_SIZE],
    pub from_device_pubkey: [u8; PUBKEY_SIZE],
    pub signature: [u8; 64],
}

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

pub type Result<T> = std::result::Result<T, Error>;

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

pub fn lobby_presence_digest(record: &LobbyPresenceRecord) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(LOBBY_PRESENCE_DOMAIN);
    put_str(&mut h, &record.room);
    put_str(&mut h, &record.action);
    h.update(record.ts.to_le_bytes());
    h.update(record.actor_member_pubkey);
    h.update(record.actor_device_pubkey);
    h.finalize().into()
}

pub fn lobby_signal_digest(record: &LobbySignalRecord) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(LOBBY_SIGNAL_DOMAIN);
    put_str(&mut h, &record.room);
    h.update(record.to_device_pubkey);
    h.update(record.to_member_pubkey);
    put_str(&mut h, &record.kind);
    put_str(&mut h, &record.data);
    h.update(record.ts.to_le_bytes());
    h.update(record.from_member_pubkey);
    h.update(record.from_device_pubkey);
    h.finalize().into()
}

pub fn lobby_presence_payload_json(record: &LobbyPresenceRecord) -> Vec<u8> {
    json!({
        "room": record.room,
        "action": record.action,
        "ts": record.ts,
        "actor_member_pubkey": hex(&record.actor_member_pubkey),
        "actor_device_pubkey": hex(&record.actor_device_pubkey),
        "signature": hex(&record.signature),
    })
    .to_string()
    .into_bytes()
}

pub fn lobby_signal_payload_json(record: &LobbySignalRecord) -> Vec<u8> {
    json!({
        "room": record.room,
        "to": hex(&record.to_device_pubkey),
        "kind": record.kind,
        "data": record.data,
        "ts": record.ts,
        "from_member_pubkey": hex(&record.from_member_pubkey),
        "from_device_pubkey": hex(&record.from_device_pubkey),
        "to_member_pubkey": hex(&record.to_member_pubkey),
        "signature": hex(&record.signature),
    })
    .to_string()
    .into_bytes()
}

pub fn parse_lobby_presence_payload(payload: &[u8]) -> Result<LobbyPresenceRecord> {
    let v: Value = serde_json::from_slice(payload)
        .map_err(|e| malformed(&format!("presence payload is not JSON: {e}")))?;
    let room = v
        .get("room")
        .and_then(|x| x.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| malformed("presence missing room field"))?;
    let action = v
        .get("action")
        .and_then(|x| x.as_str())
        .ok_or_else(|| malformed("presence missing action field"))?;
    if !PRESENCE_ACTIONS.contains(&action) {
        return Err(malformed(&format!("unknown presence action {action:?}")));
    }
    let ts = v
        .get("ts")
        .and_then(|x| x.as_u64())
        .ok_or_else(|| malformed("presence missing ts field"))?;
    let member_hex = v
        .get("actor_member_pubkey")
        .and_then(|x| x.as_str())
        .ok_or_else(|| malformed("presence missing actor_member_pubkey field"))?;
    let device_hex = v
        .get("actor_device_pubkey")
        .and_then(|x| x.as_str())
        .ok_or_else(|| malformed("presence missing actor_device_pubkey field"))?;
    let sig_hex = v
        .get("signature")
        .and_then(|x| x.as_str())
        .ok_or_else(|| malformed("presence missing signature field"))?;
    Ok(LobbyPresenceRecord {
        room: room.to_string(),
        action: action.to_string(),
        ts,
        actor_member_pubkey: decode_hex32(member_hex, "actor_member_pubkey")?,
        actor_device_pubkey: decode_hex32(device_hex, "actor_device_pubkey")?,
        signature: decode_sig(sig_hex)?,
    })
}

pub fn parse_lobby_signal_payload(payload: &[u8]) -> Result<LobbySignalRecord> {
    let v: Value = serde_json::from_slice(payload)
        .map_err(|e| malformed(&format!("lobby signal payload is not JSON: {e}")))?;
    let room = v
        .get("room")
        .and_then(|x| x.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| malformed("lobby signal missing room field"))?;
    let to = v
        .get("to")
        .and_then(|x| x.as_str())
        .ok_or_else(|| malformed("lobby signal missing to field"))?;
    let kind = v
        .get("kind")
        .and_then(|x| x.as_str())
        .ok_or_else(|| malformed("lobby signal missing kind field"))?;
    if !SIGNAL_KINDS.contains(&kind) {
        return Err(malformed(&format!("unknown lobby signal kind {kind:?}")));
    }
    let data = v
        .get("data")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    let ts = v
        .get("ts")
        .and_then(|x| x.as_u64())
        .ok_or_else(|| malformed("lobby signal missing ts field"))?;
    let from_member_hex = v
        .get("from_member_pubkey")
        .and_then(|x| x.as_str())
        .ok_or_else(|| malformed("lobby signal missing from_member_pubkey field"))?;
    let from_device_hex = v
        .get("from_device_pubkey")
        .and_then(|x| x.as_str())
        .ok_or_else(|| malformed("lobby signal missing from_device_pubkey field"))?;
    let to_member_hex = v
        .get("to_member_pubkey")
        .and_then(|x| x.as_str())
        .ok_or_else(|| malformed("lobby signal missing to_member_pubkey field"))?;
    let sig_hex = v
        .get("signature")
        .and_then(|x| x.as_str())
        .ok_or_else(|| malformed("lobby signal missing signature field"))?;
    Ok(LobbySignalRecord {
        room: room.to_string(),
        to_device_pubkey: decode_hex32(to, "to")?,
        to_member_pubkey: decode_hex32(to_member_hex, "to_member_pubkey")?,
        kind: kind.to_string(),
        data,
        ts,
        from_member_pubkey: decode_hex32(from_member_hex, "from_member_pubkey")?,
        from_device_pubkey: decode_hex32(from_device_hex, "from_device_pubkey")?,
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

fn check_actor_enrolled(
    store: &Store,
    actor_member: &[u8; PUBKEY_SIZE],
    actor_device: &[u8; PUBKEY_SIZE],
    now: u64,
) -> Result<()> {
    store
        .check_actor(actor_member, actor_device, now)
        .map_err(|e| Error::ActorNotEnrolled(crate::store::actor_gate_message(e)))
}

#[cfg(test)]
fn build_envelope(
    content_type: u32,
    ts: u64,
    device_pk: [u8; PUBKEY_SIZE],
    signing: &SigningKey,
    payload: Vec<u8>,
) -> Result<Envelope> {
    let mut envelope = Envelope {
        header: Some(EnvelopeHeader {
            version: 1,
            content_type,
            schema_version: 1,
            timestamp: ts,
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
    envelope.signature = sign_digest_with(signing, &digest).to_vec();
    Ok(envelope)
}

#[cfg(test)]
pub fn build_lobby_presence_envelope(
    actor: &MemberKeystore,
    device_label: &str,
    room: &str,
    action: &str,
    ts: u64,
) -> Result<Envelope> {
    let actor_member_pubkey = actor.member_public_key()?;
    let device_signing = device_signing(actor, device_label)?;
    build_lobby_presence_envelope_with_keys(&actor_member_pubkey, &device_signing, room, action, ts)
}

#[cfg(test)]
pub fn build_lobby_presence_envelope_with_keys(
    actor_member_pubkey: &[u8; PUBKEY_SIZE],
    device_signing: &SigningKey,
    room: &str,
    action: &str,
    ts: u64,
) -> Result<Envelope> {
    if !PRESENCE_ACTIONS.contains(&action) {
        return Err(malformed(&format!("unknown presence action {action:?}")));
    }
    let actor_device_pubkey = device_signing.verifying_key().to_bytes();
    let mut record = LobbyPresenceRecord {
        room: room.to_string(),
        action: action.to_string(),
        ts,
        actor_member_pubkey: *actor_member_pubkey,
        actor_device_pubkey,
        signature: [0u8; 64],
    };
    let digest = lobby_presence_digest(&record);
    record.signature = sign_digest_with(device_signing, &digest);
    let payload = lobby_presence_payload_json(&record);
    build_envelope(
        CONTENT_LOBBY_PRESENCE,
        ts,
        actor_device_pubkey,
        device_signing,
        payload,
    )
}

pub fn verify_lobby_presence_envelope(
    store: &Store,
    envelope: &Envelope,
    now: u64,
) -> Result<LobbyPresenceRecord> {
    match verify_lobby_presence_envelope_inner(store, envelope, now) {
        Ok(record) => Ok(record),
        Err(e) => {
            let sender = envelope
                .header
                .as_ref()
                .map(|h| hex(&h.sender_pubkey))
                .unwrap_or_else(|| "none".to_string());
            eprintln!("lobby: rejected presence sender={sender}: {e}");
            Err(e)
        }
    }
}

fn verify_lobby_presence_envelope_inner(
    store: &Store,
    envelope: &Envelope,
    now: u64,
) -> Result<LobbyPresenceRecord> {
    let header = envelope
        .header
        .as_ref()
        .ok_or_else(|| malformed("presence envelope has no header"))?;
    if header.content_type != CONTENT_LOBBY_PRESENCE {
        return Err(malformed("content type is not lobby presence"));
    }
    let record = parse_lobby_presence_payload(&envelope.payload_ciphertext)?;
    if header.sender_pubkey != record.actor_device_pubkey.as_slice() {
        return Err(malformed("header sender is not the presence actor device"));
    }
    if header.timestamp != record.ts {
        return Err(malformed("header timestamp is not the presence ts"));
    }
    if !validation::verify_envelope_signature(envelope) {
        return Err(Error::BadSignature);
    }
    let digest = lobby_presence_digest(&record);
    verify_digest_signature(
        &record.actor_device_pubkey,
        &digest,
        &record.signature,
    )?;
    check_actor_enrolled(
        store,
        &record.actor_member_pubkey,
        &record.actor_device_pubkey,
        now,
    )?;
    Ok(record)
}

#[cfg(test)]
pub fn build_lobby_signal_envelope(
    actor: &MemberKeystore,
    device_label: &str,
    room: &str,
    to_device: [u8; PUBKEY_SIZE],
    to_member: [u8; PUBKEY_SIZE],
    kind: &str,
    data: &str,
    ts: u64,
) -> Result<Envelope> {
    let from_member = actor.member_public_key()?;
    let device_signing = device_signing(actor, device_label)?;
    build_lobby_signal_envelope_with_keys(
        &from_member,
        &device_signing,
        room,
        to_device,
        to_member,
        kind,
        data,
        ts,
    )
}

#[cfg(test)]
pub fn build_lobby_signal_envelope_with_keys(
    from_member_pubkey: &[u8; PUBKEY_SIZE],
    device_signing: &SigningKey,
    room: &str,
    to_device_pubkey: [u8; PUBKEY_SIZE],
    to_member_pubkey: [u8; PUBKEY_SIZE],
    kind: &str,
    data: &str,
    ts: u64,
) -> Result<Envelope> {
    if !SIGNAL_KINDS.contains(&kind) {
        return Err(malformed(&format!("unknown lobby signal kind {kind:?}")));
    }
    let from_device_pubkey = device_signing.verifying_key().to_bytes();
    let mut record = LobbySignalRecord {
        room: room.to_string(),
        to_device_pubkey,
        to_member_pubkey,
        kind: kind.to_string(),
        data: data.to_string(),
        ts,
        from_member_pubkey: *from_member_pubkey,
        from_device_pubkey,
        signature: [0u8; 64],
    };
    let digest = lobby_signal_digest(&record);
    record.signature = sign_digest_with(device_signing, &digest);
    let payload = lobby_signal_payload_json(&record);
    build_envelope(
        CONTENT_LOBBY_SIGNAL,
        ts,
        from_device_pubkey,
        device_signing,
        payload,
    )
}

pub fn verify_lobby_signal_envelope(
    store: &Store,
    envelope: &Envelope,
    now: u64,
) -> Result<LobbySignalRecord> {
    match verify_lobby_signal_envelope_inner(store, envelope, now) {
        Ok(record) => Ok(record),
        Err(e) => {
            let sender = envelope
                .header
                .as_ref()
                .map(|h| hex(&h.sender_pubkey))
                .unwrap_or_else(|| "none".to_string());
            eprintln!("lobby: rejected signal sender={sender}: {e}");
            Err(e)
        }
    }
}

fn verify_lobby_signal_envelope_inner(
    store: &Store,
    envelope: &Envelope,
    now: u64,
) -> Result<LobbySignalRecord> {
    let header = envelope
        .header
        .as_ref()
        .ok_or_else(|| malformed("lobby signal envelope has no header"))?;
    if header.content_type != CONTENT_LOBBY_SIGNAL {
        return Err(malformed("content type is not lobby signal"));
    }
    let record = parse_lobby_signal_payload(&envelope.payload_ciphertext)?;
    if header.sender_pubkey != record.from_device_pubkey.as_slice() {
        return Err(malformed("header sender is not the signal from_device"));
    }
    if header.timestamp != record.ts {
        return Err(malformed("header timestamp is not the signal ts"));
    }
    if store
        .check_actor(
            &record.to_member_pubkey,
            &record.to_device_pubkey,
            now,
        )
        .is_err()
    {
        return Err(malformed("signal to-device is not a trusted enrolled device"));
    }
    if !validation::verify_envelope_signature(envelope) {
        return Err(Error::BadSignature);
    }
    let digest = lobby_signal_digest(&record);
    verify_digest_signature(
        &record.from_device_pubkey,
        &digest,
        &record.signature,
    )?;
    check_actor_enrolled(
        store,
        &record.from_member_pubkey,
        &record.from_device_pubkey,
        now,
    )?;
    Ok(record)
}

pub fn lobby_member_present(action: &str, ts: u64, now: u64) -> bool {
  matches!(action, "join" | "heartbeat") && now.saturating_sub(ts) < LOBBY_PRESENCE_TTL_SECONDS
}

/// A member entering, staying in or leaving a room
/// (`CONTENT_LOBBY_PRESENCE`).
pub struct LobbyPresenceKind;

impl ContentKind for LobbyPresenceKind {
    fn rules(&self) -> &'static Rules {
        &Rules {
            content_type: CONTENT_LOBBY_PRESENCE,
            name: "lobby presence",
            title: "Lobby presence",
            author: "Lobby presence actor",
            table: Some(ReadTable {
                name: "lobby_presence",
                project: Store::lobby_presence_project_pending,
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
        let record = verify_lobby_presence_envelope(store, envelope, now).map_err(Rejection::record)?;
        Ok(Sound::by(record.actor_member_pubkey))
    }
}

/// One step in connecting two phones in a room
/// (`CONTENT_LOBBY_SIGNAL`). Passing traffic, so kept only briefly.
pub struct LobbySignalKind;

impl ContentKind for LobbySignalKind {
    fn rules(&self) -> &'static Rules {
        &Rules {
            content_type: CONTENT_LOBBY_SIGNAL,
            name: "lobby signal",
            title: "Lobby signal",
            author: "Lobby signal sender",
            table: Some(ReadTable {
                name: "lobby_signals",
                project: Store::lobby_signals_project_pending,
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
        let signal = verify_lobby_signal_envelope(store, envelope, now).map_err(Rejection::record)?;
        let keep = Keep::Until(signal.ts.saturating_add(LOBBY_SIGNAL_RETENTION_SECONDS));
        Ok(Sound::by(signal.from_member_pubkey).keeping(keep))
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
    fn content_types_are_177_and_178() {
        assert_eq!(CONTENT_LOBBY_PRESENCE, 177);
        assert_eq!(CONTENT_LOBBY_SIGNAL, 178);
    }

    #[test]
    fn presence_fold_join_heartbeat_leave_and_expiry() {
        let store = test_store();
        let alice = make_member(&store, "Alice");
        let now = 1_700_000_000;
        let room = "game-room";
        let save = |env: &Envelope| store.gossip_store_save_envelope(env, u64::MAX / 2).unwrap();
        save(&build_lobby_presence_envelope(&alice, "phone", room, "join", now).unwrap());
        let present = store.lobby_presence_for_room(room, now + 30).unwrap();
        assert_eq!(present.len(), 1);
        save(
            &build_lobby_presence_envelope(&alice, "phone", room, "heartbeat", now + 20).unwrap(),
        );
        let present = store.lobby_presence_for_room(room, now + 50).unwrap();
        assert_eq!(present.len(), 1);
        save(&build_lobby_presence_envelope(&alice, "phone", room, "leave", now + 40).unwrap());
        assert!(store.lobby_presence_for_room(room, now + 50).unwrap().is_empty());
        save(&build_lobby_presence_envelope(&alice, "phone", room, "join", now).unwrap());
        assert!(store.lobby_presence_for_room(room, now + LOBBY_PRESENCE_TTL_SECONDS).unwrap().is_empty());
    }

    #[test]
    fn lobby_signal_store_fetch_prune_and_not_call_signals() {
        let store = test_store();
        let alice = make_member(&store, "Alice");
        let bob = make_member(&store, "Bob");
        let bob_pk = bob.member_public_key().unwrap();
        let bob_dev = bob.device_keystore("phone").unwrap().get_public_key().unwrap();
        let mut bob_dev_pk = [0u8; 32];
        bob_dev_pk.copy_from_slice(&bob_dev);
        let at = 1_700_000_100;
        let env = build_lobby_signal_envelope(
            &alice,
            "phone",
            "game-room",
            bob_dev_pk,
            bob_pk,
            "offer",
            "sdp",
            at,
        )
        .unwrap();
        verify_lobby_signal_envelope(&store, &env, at + 100).unwrap();
        store.gossip_store_save_envelope(&env, u64::MAX / 2).unwrap();
        let rows = store
            .lobby_signals_for_device(&bob_pk, &bob_dev_pk, 0, at + 50)
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert!(store
            .call_signals_for_device(&bob_pk, &bob_dev_pk, 0)
            .unwrap()
            .is_empty());
        let old = build_lobby_signal_envelope(
            &alice,
            "phone",
            "game-room",
            bob_dev_pk,
            bob_pk,
            "ice",
            "cand",
            at - LOBBY_SIGNAL_RETENTION_SECONDS - 10,
        )
        .unwrap();
        store.gossip_store_save_envelope(&old, u64::MAX / 2).unwrap();
        let rows = store
            .lobby_signals_for_device(&bob_pk, &bob_dev_pk, 0, at + 50)
            .unwrap();
        assert_eq!(rows.len(), 1);
    }

    #[test]
    fn malformed_presence_is_rejected() {
        let store = test_store();
        let alice = make_member(&store, "Alice");
        let mut env =
            build_lobby_presence_envelope(&alice, "phone", "game-room", "join", 1_700_000_000)
                .unwrap();
        env.payload_ciphertext = br#"{"room":"game-room","action":"dance","ts":1}"#.to_vec();
        assert!(verify_lobby_presence_envelope(&store, &env, 1_700_000_100).is_err());
    }
}