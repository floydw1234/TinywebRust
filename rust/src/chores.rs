//! Household chore chart: definitions (181) and updates (182).
//!
//! A parent creates chore definitions; the assigned kid may
//! `mark_done`, and parents `confirm`, `reopen`, or `delete`.
//! State folds from the update stream in the `chores`
//! projection (`GET /chores`).

pub(crate) mod routes;
pub(crate) mod tables;

use std::fmt;

#[cfg(test)]
use ed25519_dalek::{Signer, SigningKey};
use serde_json::Value;
#[cfg(test)]
use serde_json::json;

use crate::policy::family;
use crate::content::{ContentKind, Length, ReadTable, Rejection, Rules, Sound, TextLimit, TooLong};
use crate::keystore;
#[cfg(test)]
use crate::keystore::MemberKeystore;
use crate::proto::{Envelope, EnvelopeHeader};
use crate::store::{Store, PUBKEY_SIZE};
use crate::validation;

/// Chore definition envelope. Next free after `CONTENT_HOUSE_ANNOUNCEMENT` (179).
pub const CONTENT_CHORE_DEFINITION: u32 = 181;
/// Chore update envelope.
pub const CONTENT_CHORE_UPDATE: u32 = 182;

pub const TITLE: TextLimit = TextLimit { what: "chore name", longest: Length::Bytes(512) };

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChoreRepeat {
    None,
    Daily,
    Weekly,
}

impl ChoreRepeat {
    pub fn as_str(self) -> &'static str {
        match self {
            ChoreRepeat::None => "none",
            ChoreRepeat::Daily => "daily",
            ChoreRepeat::Weekly => "weekly",
        }
    }

    fn parse(s: &str) -> Result<Self> {
        match s {
            "none" => Ok(ChoreRepeat::None),
            "daily" => Ok(ChoreRepeat::Daily),
            "weekly" => Ok(ChoreRepeat::Weekly),
            _ => Err(malformed("repeat must be none, daily, or weekly")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChoreAction {
    MarkDone,
    Confirm,
    Reopen,
    Delete,
}

impl ChoreAction {
    pub fn as_str(self) -> &'static str {
        match self {
            ChoreAction::MarkDone => "mark_done",
            ChoreAction::Confirm => "confirm",
            ChoreAction::Reopen => "reopen",
            ChoreAction::Delete => "delete",
        }
    }

    fn parse(s: &str) -> Result<Self> {
        match s {
            "mark_done" => Ok(ChoreAction::MarkDone),
            "confirm" => Ok(ChoreAction::Confirm),
            "reopen" => Ok(ChoreAction::Reopen),
            "delete" => Ok(ChoreAction::Delete),
            _ => Err(malformed("action must be mark_done, confirm, reopen, or delete")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChoreDefinitionRecord {
    pub title: String,
    pub kid_member_pubkey: [u8; PUBKEY_SIZE],
    pub repeat: ChoreRepeat,
    pub created_at: u64,
    pub actor_member_pubkey: [u8; PUBKEY_SIZE],
    pub actor_device_pubkey: [u8; PUBKEY_SIZE],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChoreUpdateRecord {
    pub chore_id: i64,
    pub action: ChoreAction,
    pub created_at: u64,
    pub actor_member_pubkey: [u8; PUBKEY_SIZE],
    pub actor_device_pubkey: [u8; PUBKEY_SIZE],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChoreViewRow {
    pub chore_id: i64,
    pub title: String,
    pub kid_member_pubkey: Vec<u8>,
    pub repeat: String,
    pub state: String,
    pub created_at: u64,
    pub creator_member_pubkey: Vec<u8>,
}

#[derive(Debug)]
pub enum Error {
    Keystore(keystore::Error),
    Store(crate::store::Error),
    Malformed(String),
    TooLong(TooLong),
    BadSignature,
    ActorNotEnrolled(String),
    /// A permission rule said no.
    Refused(crate::policy::Refusal),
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
            Error::Refused(r) => write!(f, "{}", r.message),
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

fn malformed(msg: &str) -> Error {
    Error::Malformed(msg.to_string())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn decode_hex32(field: &str, name: &str) -> Result<[u8; PUBKEY_SIZE]> {
    if field.len() != PUBKEY_SIZE * 2 || !field.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(malformed(&format!("{name} is not 32 bytes of hex")));
    }
    let mut out = [0u8; PUBKEY_SIZE];
    for i in 0..PUBKEY_SIZE {
        out[i] = u8::from_str_radix(&field[i * 2..i * 2 + 2], 16)
            .map_err(|_| malformed(&format!("{name} is not valid hex")))?;
    }
    Ok(out)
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
fn sign_digest_with(signing: &SigningKey, digest: &[u8; 32]) -> [u8; 64] {
    signing.sign(digest).to_bytes()
}

#[cfg(test)]
pub fn chore_definition_payload_json(
    title: &str,
    kid: &[u8; PUBKEY_SIZE],
    repeat: ChoreRepeat,
) -> Vec<u8> {
    json!({
        "title": title,
        "kid": hex(kid),
        "repeat": repeat.as_str(),
    })
    .to_string()
    .into_bytes()
}

pub fn parse_chore_definition_payload(payload: &[u8]) -> Result<(String, [u8; PUBKEY_SIZE], ChoreRepeat)> {
    let v: Value = serde_json::from_slice(payload)
        .map_err(|e| malformed(&format!("chore definition payload is not JSON: {e}")))?;
    let title = v
        .get("title")
        .and_then(|x| x.as_str())
        .ok_or_else(|| malformed("chore definition missing title field"))?;
    if title.is_empty() {
        return Err(malformed("chore title is empty"));
    }
    TITLE.check(title)?;
    let kid_hex = v
        .get("kid")
        .and_then(|x| x.as_str())
        .ok_or_else(|| malformed("chore definition missing kid field"))?;
    let kid = decode_hex32(kid_hex, "kid")?;
    let repeat = v
        .get("repeat")
        .and_then(|x| x.as_str())
        .ok_or_else(|| malformed("chore definition missing repeat field"))?;
    let repeat = ChoreRepeat::parse(repeat)?;
    Ok((title.to_string(), kid, repeat))
}

#[cfg(test)]
pub fn chore_update_payload_json(chore_id: i64, action: ChoreAction) -> Vec<u8> {
    json!({
        "chore": chore_id.to_string(),
        "action": action.as_str(),
    })
    .to_string()
    .into_bytes()
}

pub fn parse_chore_update_payload(payload: &[u8]) -> Result<(i64, ChoreAction)> {
    let v: Value = serde_json::from_slice(payload)
        .map_err(|e| malformed(&format!("chore update payload is not JSON: {e}")))?;
    let chore_id = if let Some(ch) = v.get("chore").and_then(|x| x.as_str()) {
        ch.parse::<i64>()
            .map_err(|_| malformed("chore id is not a valid integer"))?
    } else {
        return Err(malformed("chore update missing chore field"));
    };
    if chore_id <= 0 {
        return Err(malformed("chore id must be positive"));
    }
    if let Some(action) = v.get("action").and_then(|x| x.as_str()) {
        return Ok((chore_id, ChoreAction::parse(action)?));
    }
    if v.get("delete").and_then(|x| x.as_bool()) == Some(true) {
        return Ok((chore_id, ChoreAction::Delete));
    }
    Err(malformed("chore update missing action field"))
}

#[cfg(test)]
pub fn build_chore_definition_envelope(
    actor: &MemberKeystore,
    device_label: &str,
    title: &str,
    kid: &[u8; PUBKEY_SIZE],
    repeat: ChoreRepeat,
    created_at: u64,
) -> Result<Envelope> {
    let device_signing = device_signing(actor, device_label)?;
    build_chore_definition_envelope_with_keys(
        title,
        kid,
        repeat,
        created_at,
        &device_signing,
    )
}

#[cfg(test)]
pub fn build_chore_definition_envelope_with_keys(
    title: &str,
    kid: &[u8; PUBKEY_SIZE],
    repeat: ChoreRepeat,
    created_at: u64,
    device_signing: &SigningKey,
) -> Result<Envelope> {
    if title.is_empty() {
        return Err(malformed("chore title is empty"));
    }
    TITLE.check(title)?;
    let actor_device_pubkey = device_signing.verifying_key().to_bytes();
    let payload = chore_definition_payload_json(title, kid, repeat);
    let mut envelope = Envelope {
        header: Some(EnvelopeHeader {
            version: 1,
            content_type: CONTENT_CHORE_DEFINITION,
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

#[cfg(test)]
pub fn build_chore_update_envelope(
    actor: &MemberKeystore,
    device_label: &str,
    chore_id: i64,
    action: ChoreAction,
    created_at: u64,
) -> Result<Envelope> {
    let device_signing = device_signing(actor, device_label)?;
    build_chore_update_envelope_with_keys(chore_id, action, created_at, &device_signing)
}

#[cfg(test)]
pub fn build_chore_update_envelope_with_keys(
    chore_id: i64,
    action: ChoreAction,
    created_at: u64,
    device_signing: &SigningKey,
) -> Result<Envelope> {
    let actor_device_pubkey = device_signing.verifying_key().to_bytes();
    let payload = chore_update_payload_json(chore_id, action);
    let mut envelope = Envelope {
        header: Some(EnvelopeHeader {
            version: 1,
            content_type: CONTENT_CHORE_UPDATE,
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

fn common_broadcast_checks(envelope: &Envelope, content_type: u32) -> Result<&EnvelopeHeader> {
    let header = envelope
        .header
        .as_ref()
        .ok_or_else(|| malformed("chore envelope has no header"))?;
    if header.content_type != content_type {
        return Err(malformed("content type does not match chore envelope kind"));
    }
    if !header.recipients_pubkey.is_empty() || !header.group_id.is_empty() {
        return Err(malformed("chore envelope must not name recipients or a group"));
    }
    if !envelope.keywraps.is_empty() {
        return Err(malformed("chore envelope must not carry key wraps"));
    }
    if !validation::verify_envelope_signature(envelope) {
        return Err(Error::BadSignature);
    }
    Ok(header)
}

fn actor_from_envelope(
    store: &Store,
    header: &EnvelopeHeader,
    now: u64,
) -> Result<([u8; PUBKEY_SIZE], [u8; PUBKEY_SIZE])> {
    let actor_device = <[u8; PUBKEY_SIZE]>::try_from(header.sender_pubkey.as_slice())
        .map_err(|_| malformed("header sender is not 32 bytes"))?;
    // A trusted device's member, or the member who let in the browser
    // that signed it, for this kind of record.
    let actor_member = match store.actor_member_for_signer(&actor_device, header.content_type, header.timestamp, now) {
        Ok(Some(member)) => member,
        Ok(None) => {
            return Err(Error::ActorNotEnrolled(format!(
                "device={} is not enrolled",
                hex(&actor_device)
            )))
        }
        Err(e) => return Err(Error::ActorNotEnrolled(crate::store::actor_gate_message(e))),
    };
    Ok((actor_member, actor_device))
}

pub fn verify_chore_definition_envelope(
    store: &Store,
    envelope: &Envelope,
    now: u64,
) -> Result<ChoreDefinitionRecord> {
    match verify_chore_definition_envelope_inner(store, envelope, now) {
        Ok(record) => Ok(record),
        Err(e) => {
            let sender = envelope
                .header
                .as_ref()
                .map(|h| hex(&h.sender_pubkey))
                .unwrap_or_else(|| "none".to_string());
            eprintln!("chores: rejected definition sender={sender}: {e}");
            Err(e)
        }
    }
}

fn verify_chore_definition_envelope_inner(
    store: &Store,
    envelope: &Envelope,
    now: u64,
) -> Result<ChoreDefinitionRecord> {
    let header = common_broadcast_checks(envelope, CONTENT_CHORE_DEFINITION)?;
    let (title, kid, repeat) = parse_chore_definition_payload(&envelope.payload_ciphertext)?;
    let (actor_member, actor_device) = actor_from_envelope(store, header, now)?;
    family::manage_chores(&family::Person::load(store, &actor_member)?)?;
    if !store.user_exists(&kid)? {
        return Err(malformed("assigned kid is not a registered member"));
    }
    Ok(ChoreDefinitionRecord {
        title,
        kid_member_pubkey: kid,
        repeat,
        created_at: header.timestamp,
        actor_member_pubkey: actor_member,
        actor_device_pubkey: actor_device,
    })
}

pub fn verify_chore_update_envelope(
    store: &Store,
    envelope: &Envelope,
    now: u64,
) -> Result<ChoreUpdateRecord> {
    match verify_chore_update_envelope_inner(store, envelope, now) {
        Ok(record) => Ok(record),
        Err(e) => {
            let sender = envelope
                .header
                .as_ref()
                .map(|h| hex(&h.sender_pubkey))
                .unwrap_or_else(|| "none".to_string());
            eprintln!("chores: rejected update sender={sender}: {e}");
            Err(e)
        }
    }
}

fn verify_chore_update_envelope_inner(
    store: &Store,
    envelope: &Envelope,
    now: u64,
) -> Result<ChoreUpdateRecord> {
    let header = common_broadcast_checks(envelope, CONTENT_CHORE_UPDATE)?;
    let (chore_id, action) = parse_chore_update_payload(&envelope.payload_ciphertext)?;
    let (actor_member, actor_device) = actor_from_envelope(store, header, now)?;
    let def = store
        .chore_definition_lookup(chore_id)?
        .ok_or_else(|| malformed("chore definition does not exist"))?;
    if def.deleted {
        return Err(malformed("chore has been deleted"));
    }
    match action {
        ChoreAction::MarkDone => family::mark_chore_done(&actor_member, &def.kid_member_pubkey)?,
        ChoreAction::Confirm | ChoreAction::Reopen | ChoreAction::Delete => {
            family::manage_chores(&family::Person::load(store, &actor_member)?)?
        }
    }
    Ok(ChoreUpdateRecord {
        chore_id,
        action,
        created_at: header.timestamp,
        actor_member_pubkey: actor_member,
        actor_device_pubkey: actor_device,
    })
}

pub fn fold_chore_state(updates: &[ChoreAction]) -> String {
    let mut state = "open".to_string();
    for action in updates {
        state = match action {
            ChoreAction::MarkDone => "awaiting_confirmation".to_string(),
            ChoreAction::Confirm => "done".to_string(),
            ChoreAction::Reopen => "open".to_string(),
            ChoreAction::Delete => return String::new(),
        };
    }
    state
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

/// A chore given to someone (`CONTENT_CHORE_DEFINITION`).
pub struct DefinitionKind;

impl ContentKind for DefinitionKind {
    fn rules(&self) -> &'static Rules {
        &Rules {
            content_type: CONTENT_CHORE_DEFINITION,
            name: "chore definition",
            title: "Chore definition",
            author: "Chore definition actor",
            table: Some(ReadTable {
                name: "chore_definitions",
                project: Store::chores_definitions_project_pending,
                current_only: true,
            }),
            house_only: true,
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
        let record = verify_chore_definition_envelope(store, envelope, now).map_err(Rejection::from)?;
        Ok(Sound::by(record.actor_member_pubkey))
    }
}

/// A chore done, confirmed, reopened or deleted
/// (`CONTENT_CHORE_UPDATE`).
pub struct UpdateKind;

impl ContentKind for UpdateKind {
    fn rules(&self) -> &'static Rules {
        &Rules {
            content_type: CONTENT_CHORE_UPDATE,
            name: "chore update",
            title: "Chore update",
            author: "Chore update actor",
            table: Some(ReadTable {
                name: "chore_updates",
                project: Store::chores_updates_project_pending,
                current_only: true,
            }),
            house_only: true,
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
        let record = verify_chore_update_envelope(store, envelope, now).map_err(Rejection::from)?;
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

    fn make_parent(store: &Store, child: &[u8; PUBKEY_SIZE]) -> MemberKeystore {
        let parent = make_member(store, "Parent");
        let parent_pk = parent.member_public_key().unwrap();
        store.parent_link_add(&parent_pk, child).unwrap();
        store
            .member_role_set(
                &parent_pk,
                crate::family::tables::HouseholdMemberRole::SuperUser,
                None,
                1_700_000_000,
            )
            .unwrap();
        parent
    }

    fn test_store() -> Store {
        let store = Store::open_in_memory().unwrap();
        store.init_schema().unwrap();
        store
    }

    fn save_def(store: &Store, env: &Envelope) -> i64 {
        store.gossip_store_save_envelope(env, u64::MAX / 2).unwrap();
        store.chores_definitions_project_pending().unwrap();
        store.chores_list().unwrap()[0].chore_id
    }

    #[test]
    fn content_types_are_181_182() {
        assert_eq!(CONTENT_CHORE_DEFINITION, 181);
        assert_eq!(CONTENT_CHORE_UPDATE, 182);
    }

    #[test]
    fn lifecycle_mark_confirm_and_reopen() {
        let store = test_store();
        let kid = make_member(&store, "Kid");
        let kid_pk = kid.member_public_key().unwrap();
        let parent = make_parent(&store, &kid_pk);
        let at = 1_700_000_100u64;
        let def_env =
            build_chore_definition_envelope(&parent, "phone", "Dishes", &kid_pk, ChoreRepeat::Daily, at)
                .unwrap();
        let chore_id = save_def(&store, &def_env);
        store.chores_definitions_project_pending().unwrap();
        let mark = build_chore_update_envelope(&kid, "phone", chore_id, ChoreAction::MarkDone, at + 1)
            .unwrap();
        verify_chore_update_envelope(&store, &mark, at + 2).unwrap();
        store.gossip_store_save_envelope(&mark, u64::MAX / 2).unwrap();
        store.chores_updates_project_pending().unwrap();
        let confirm =
            build_chore_update_envelope(&parent, "phone", chore_id, ChoreAction::Confirm, at + 3)
                .unwrap();
        store.gossip_store_save_envelope(&confirm, u64::MAX / 2).unwrap();
        store.chores_updates_project_pending().unwrap();
        let rows = store.chores_list().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].state, "done");
        let reopen =
            build_chore_update_envelope(&parent, "phone", chore_id, ChoreAction::Reopen, at + 4)
                .unwrap();
        store.gossip_store_save_envelope(&reopen, u64::MAX / 2).unwrap();
        store.chores_updates_project_pending().unwrap();
        assert_eq!(store.chores_list().unwrap()[0].state, "open");
    }
}