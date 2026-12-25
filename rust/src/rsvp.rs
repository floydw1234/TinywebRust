//! Calendar event RSVPs (family-wide, no invites).
//!
//! An RSVP is a signed envelope whose clear JSON payload is
//! `{"event": "<event id hex>", "status": "yes"|"no"}`. The
//! envelope header names the responding device and carries the
//! version clock (`updated_at`); ingest folds into the
//! `event_rsvps` projection — latest RSVP per member per
//! event wins.

pub(crate) mod routes;
pub(crate) mod tables;

use std::fmt;

#[cfg(test)]
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};

use crate::events::EVENT_ID_SIZE;
use crate::content::{ContentKind, ReadTable, Rejection, Rules, Sound};
use crate::keystore;
#[cfg(test)]
use crate::keystore::MemberKeystore;
use crate::proto::Envelope;
#[cfg(test)]
use crate::proto::EnvelopeHeader;
use crate::store::{DatasetKind, Store, PUBKEY_SIZE};
use crate::validation;

/// `CONTENT_EVENT_RSVP`. Next free after `CONTENT_HOUSE_ANNOUNCEMENT` (179).
pub const CONTENT_EVENT_RSVP: u32 = 180;

pub const RSVP_STATUSES: [&str; 2] = ["yes", "no"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventRsvpRecord {
    pub event_id: [u8; EVENT_ID_SIZE],
    pub status: String,
    pub updated_at: u64,
    pub actor_member_pubkey: [u8; PUBKEY_SIZE],
    pub actor_device_pubkey: [u8; PUBKEY_SIZE],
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

fn decode_event_id(field: &str) -> Result<[u8; EVENT_ID_SIZE]> {
    if field.len() != EVENT_ID_SIZE * 2 || !field.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(malformed("event is not 16 bytes of hex"));
    }
    let mut out = [0u8; EVENT_ID_SIZE];
    for i in 0..EVENT_ID_SIZE {
        out[i] = u8::from_str_radix(&field[i * 2..i * 2 + 2], 16)
            .map_err(|_| malformed("event is not valid hex"))?;
    }
    Ok(out)
}

/// Minimal signed-record JSON body (no extra fields).
pub fn event_rsvp_payload_json(event_id: &[u8; EVENT_ID_SIZE], status: &str) -> Vec<u8> {
    json!({
        "event": hex(event_id),
        "status": status,
    })
    .to_string()
    .into_bytes()
}

pub fn parse_event_rsvp_payload(payload: &[u8]) -> Result<([u8; EVENT_ID_SIZE], String)> {
    let v: Value = serde_json::from_slice(payload)
        .map_err(|e| malformed(&format!("rsvp payload is not JSON: {e}")))?;
    let obj = v
        .as_object()
        .ok_or_else(|| malformed("rsvp payload is not a JSON object"))?;
    if obj.len() != 2 || !obj.contains_key("event") || !obj.contains_key("status") {
        return Err(malformed(
            "rsvp payload must contain only event and status",
        ));
    }
    let event_hex = v
        .get("event")
        .and_then(|x| x.as_str())
        .ok_or_else(|| malformed("rsvp missing event field"))?;
    let status = v
        .get("status")
        .and_then(|x| x.as_str())
        .ok_or_else(|| malformed("rsvp missing status field"))?;
    if !RSVP_STATUSES.contains(&status) {
        return Err(malformed("rsvp status is not yes or no"));
    }
    Ok((decode_event_id(event_hex)?, status.to_string()))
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
/// Build one signed event-RSVP envelope.
pub fn build_event_rsvp_envelope(
    actor: &MemberKeystore,
    device_label: &str,
    event_id: [u8; EVENT_ID_SIZE],
    status: &str,
    updated_at: u64,
) -> Result<Envelope> {
    let actor_member_pubkey = actor.member_public_key()?;
    let device_signing = device_signing(actor, device_label)?;
    build_event_rsvp_envelope_with_keys(
        &actor_member_pubkey,
        &device_signing,
        event_id,
        status,
        updated_at,
    )
}

#[cfg(test)]
pub fn build_event_rsvp_envelope_with_keys(
    _actor_member_pubkey: &[u8; PUBKEY_SIZE],
    device_signing: &SigningKey,
    event_id: [u8; EVENT_ID_SIZE],
    status: &str,
    updated_at: u64,
) -> Result<Envelope> {
    if !RSVP_STATUSES.contains(&status) {
        return Err(malformed("rsvp status is not yes or no"));
    }
    let actor_device_pubkey = device_signing.verifying_key().to_bytes();
    let payload = event_rsvp_payload_json(&event_id, status);
    let mut envelope = Envelope {
        header: Some(EnvelopeHeader {
            version: 1,
            content_type: CONTENT_EVENT_RSVP,
            schema_version: 1,
            timestamp: updated_at,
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

pub fn verify_event_rsvp_envelope(
    store: &Store,
    envelope: &Envelope,
    now: u64,
) -> Result<EventRsvpRecord> {
    verify_event_rsvp_envelope_bound(store, envelope, now, None)
}

/// Hood variant of [`verify_event_rsvp_envelope`]: the acting
/// member is the TWREQUEST caller authenticated by family
/// membership (the envelope carries only a device key). The
/// envelope signature check is unchanged.
pub fn verify_event_rsvp_envelope_for_member(
    store: &Store,
    envelope: &Envelope,
    now: u64,
    actor_member: &[u8; PUBKEY_SIZE],
) -> Result<EventRsvpRecord> {
    verify_event_rsvp_envelope_bound(store, envelope, now, Some(*actor_member))
}

fn verify_event_rsvp_envelope_bound(
    store: &Store,
    envelope: &Envelope,
    now: u64,
    actor_member: Option<[u8; PUBKEY_SIZE]>,
) -> Result<EventRsvpRecord> {
    match verify_event_rsvp_envelope_inner(store, envelope, now, actor_member) {
        Ok(record) => Ok(record),
        Err(e) => {
            let sender = envelope
                .header
                .as_ref()
                .map(|h| hex(&h.sender_pubkey))
                .unwrap_or_else(|| "none".to_string());
            eprintln!("rsvp: rejected rsvp sender={sender}: {e}");
            Err(e)
        }
    }
}

fn verify_event_rsvp_envelope_inner(
    store: &Store,
    envelope: &Envelope,
    now: u64,
    bound_member: Option<[u8; PUBKEY_SIZE]>,
) -> Result<EventRsvpRecord> {
    let header = envelope
        .header
        .as_ref()
        .ok_or_else(|| malformed("rsvp envelope has no header"))?;
    if header.content_type != CONTENT_EVENT_RSVP {
        return Err(malformed("content type is not an event rsvp"));
    }
    let (event_id, status) = parse_event_rsvp_payload(&envelope.payload_ciphertext)?;
    let actor_device = <[u8; PUBKEY_SIZE]>::try_from(header.sender_pubkey.as_slice())
        .map_err(|_| malformed("header sender is not 32 bytes"))?;
    if !header.recipients_pubkey.is_empty() || !header.group_id.is_empty() {
        return Err(malformed(
            "rsvp envelope must not name recipients or a group",
        ));
    }
    if !envelope.keywraps.is_empty() {
        return Err(malformed("rsvp envelope must not carry key wraps"));
    }
    if !validation::verify_envelope_signature(envelope) {
        return Err(Error::BadSignature);
    }
    // Actor resolution, owned by the store: a caller-bound member
    // (direct submit) and a held device binding (family dataset, or
    // a binding the roster/paired-family data brought to this box —
    // the evidence `roster_merge_device` writes) both go through
    // the one actor gate, which checks roster membership on a
    // neighborhood. When this box holds no such evidence for the
    // signing device, the record is refused: the device is not
    // enrolled here, and no actor is invented for it.
    let actor_member = match bound_member {
        Some(member) => {
            store
                .check_actor(&member, &actor_device, now)
                .map_err(|e| Error::ActorNotEnrolled(crate::store::actor_gate_message(e)))?;
            member
        }
        None => match store.actor_member_for_device(&actor_device, now) {
            Ok(Some(member)) => member,
            Ok(None) => {
                return Err(Error::ActorNotEnrolled(format!(
                    "device={} is not enrolled",
                    hex(&actor_device)
                )));
            }
            Err(e) => {
                return Err(Error::ActorNotEnrolled(crate::store::actor_gate_message(e)));
            }
        },
    };
    Ok(EventRsvpRecord {
        event_id,
        status,
        updated_at: header.timestamp,
        actor_member_pubkey: actor_member,
        actor_device_pubkey: actor_device,
    })
}

/// Whether someone is coming to an event (`CONTENT_EVENT_RSVP`).
pub struct RsvpKind;

impl ContentKind for RsvpKind {
    fn rules(&self) -> &'static Rules {
        &Rules {
            content_type: CONTENT_EVENT_RSVP,
            name: "event rsvp",
            title: "Event RSVP",
            author: "Event RSVP actor",
            table: Some(ReadTable {
                name: "event_rsvps",
                project: Store::event_rsvps_project_pending,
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
        let record = verify_event_rsvp_envelope(store, envelope, now).map_err(Rejection::record)?;
        Ok(Sound::by(record.actor_member_pubkey))
    }

    /// The record names only a device. A family looks its member up; a
    /// neighborhood holds no devices, so there the member is whoever
    /// submits it, and the device must be theirs.
    fn check_record_from(
        &self,
        store: &Store,
        envelope: &Envelope,
        requester: &[u8; PUBKEY_SIZE],
        now: u64,
    ) -> std::result::Result<Sound, Rejection> {
        match store.dataset_kind() {
            DatasetKind::Home => self.check_record(store, envelope, now),
            DatasetKind::Neighborhood => {
                let record = verify_event_rsvp_envelope_for_member(store, envelope, now, requester)
                    .map_err(Rejection::record)?;
                Ok(Sound::by(record.actor_member_pubkey))
            }
        }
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

    fn sample_event_id(byte: u8) -> [u8; EVENT_ID_SIZE] {
        [byte; EVENT_ID_SIZE]
    }

    #[test]
    fn content_type_is_180() {
        assert_eq!(CONTENT_EVENT_RSVP, 180);
    }

    #[test]
    fn yes_then_no_flips_answer() {
        let store = test_store();
        let alice = make_member(&store, "Alice");
        let event = sample_event_id(0xE1);
        let save = |env: &Envelope| store.gossip_store_save_envelope(env, u64::MAX / 2).unwrap();
        save(
            &build_event_rsvp_envelope(&alice, "phone", event, "yes", 1_700_000_100).unwrap(),
        );
        store.event_rsvps_project_pending().unwrap();
        let rows = store.event_rsvps_for_event(&event).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].status, "yes");
        save(
            &build_event_rsvp_envelope(&alice, "phone", event, "no", 1_700_000_200).unwrap(),
        );
        store.event_rsvps_project_pending().unwrap();
        let rows = store.event_rsvps_for_event(&event).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].status, "no");
    }

    #[test]
    fn two_members_independent() {
        let store = test_store();
        let alice = make_member(&store, "Alice");
        let bob = make_member(&store, "Bob");
        let event = sample_event_id(0xE2);
        let save = |env: &Envelope| store.gossip_store_save_envelope(env, u64::MAX / 2).unwrap();
        save(
            &build_event_rsvp_envelope(&alice, "phone", event, "yes", 1_700_000_100).unwrap(),
        );
        save(
            &build_event_rsvp_envelope(&bob, "phone", event, "no", 1_700_000_150).unwrap(),
        );
        store.event_rsvps_project_pending().unwrap();
        let rows = store.event_rsvps_for_event(&event).unwrap();
        assert_eq!(rows.len(), 2);
        let alice_pk = alice.member_public_key().unwrap();
        let bob_pk = bob.member_public_key().unwrap();
        let by_member: std::collections::HashMap<_, _> = rows
            .iter()
            .map(|r| {
                let mut pk = [0u8; PUBKEY_SIZE];
                pk.copy_from_slice(&r.actor_member_pubkey);
                (pk, r.status.as_str())
            })
            .collect();
        assert_eq!(by_member.get(&alice_pk), Some(&"yes"));
        assert_eq!(by_member.get(&bob_pk), Some(&"no"));
    }

    #[test]
    fn fold_via_gossip_ingest_projection() {
        let store = test_store();
        let alice = make_member(&store, "Alice");
        let event = sample_event_id(0xE3);
        let env =
            build_event_rsvp_envelope(&alice, "phone", event, "yes", 1_700_000_300).unwrap();
        verify_event_rsvp_envelope(&store, &env, 1_700_000_400).unwrap();
        store.gossip_store_save_envelope(&env, u64::MAX / 2).unwrap();
        store
            .gossip_ingest_fold_projections(CONTENT_EVENT_RSVP)
            .unwrap();
        let rows = store.event_rsvps_for_event(&event).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].status, "yes");
    }

    /// A hood store whose roster names `members` under one active
    /// family. No users or devices rows are seeded here: a roster
    /// member's device exists only in their home family.
    fn hood_store(members: &[[u8; PUBKEY_SIZE]]) -> Store {
        let mut hood = test_store();
        hood.set_dataset_kind(DatasetKind::Neighborhood);
        let founder = [0xF0u8; PUBKEY_SIZE];
        let neighborhood_founder = [0x1Fu8; PUBKEY_SIZE];
        hood.seed_active_member(&founder, "Fam", &neighborhood_founder, 100);
        let mut roster = vec![founder];
        roster.extend_from_slice(members);
        hood.neighborhood_family_roster_set(
            &crate::neighborhood::tables::NeighborhoodFamilyRoster {
                household_founder_pubkey: founder,
                member_pubkeys: roster,
                updated_at: 100,
                signature: Vec::new(),
            },
        )
        .unwrap();
        hood
    }

    #[test]
    fn passed_on_rsvp_for_roster_member_with_home_only_device_is_accepted_and_stored() {
        use crate::content::ContentKind as _;
        // The member and her device exist only in her home family.
        let home = test_store();
        let alice = make_member(&home, "Alice");
        let alice_pk = alice.member_public_key().unwrap();
        let device_pk = alice.device_public_key("phone").unwrap();
        // The receiving box's hood dataset holds the roster, plus
        // the roster-replicated device binding for Alice (the
        // evidence a roster leg brings to this box). Without that
        // binding the same record is refused — see the
        // unknown-device regression test below.
        let hood = hood_store(&[alice_pk]);
        merge_home_device(&hood, &home, &alice_pk);
        let event = sample_event_id(0xE9);
        let env =
            build_event_rsvp_envelope(&alice, "phone", event, "yes", 1_700_000_100).unwrap();
        // The shared pass-on gate accepts it, resolving the signing
        // device to Alice's member key through the held binding.
        let sound = RsvpKind.check_record(&hood, &env, 1_700_000_200).unwrap();
        assert_eq!(sound.owner, alice_pk.to_vec());
        let record = verify_event_rsvp_envelope(&hood, &env, 1_700_000_200).unwrap();
        assert_eq!(record.actor_member_pubkey, alice_pk);
        assert_eq!(record.actor_device_pubkey, device_pk);
        assert_eq!(record.status, "yes");
        // And it is stored and projected for readers, under the
        // member key (never the device key).
        hood.gossip_store_save_envelope(&env, u64::MAX / 2).unwrap();
        let rows = hood.event_rsvps_for_event(&event).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].status, "yes");
        assert_eq!(rows[0].actor_member_pubkey, alice_pk.to_vec());
        assert_eq!(rows[0].actor_device_pubkey, device_pk.to_vec());
    }

    #[test]
    fn passed_on_rsvp_from_member_not_in_neighborhood_is_refused() {
        use crate::content::ContentKind as _;
        let home = test_store();
        let alice = make_member(&home, "Alice");
        let alice_pk = alice.member_public_key().unwrap();
        let stranger_home = test_store();
        let mallory = make_member(&stranger_home, "Mallory");
        let mallory_pk = mallory.member_public_key().unwrap();
        // The hood roster names Alice only. The box holds a device
        // binding for Mallory (roster-merged paired-family data),
        // so her member is resolvable — and she is not in the
        // neighborhood, so the record is refused as not enrolled.
        let hood = hood_store(&[alice_pk]);
        let entry = stranger_home
            .device_list(&mallory_pk)
            .unwrap()
            .into_iter()
            .next()
            .unwrap();
        hood.roster_merge_device(&entry, 1_700_000_200).unwrap();
        let env = build_event_rsvp_envelope(
            &mallory,
            "phone",
            sample_event_id(0xEA),
            "yes",
            1_700_000_100,
        )
        .unwrap();
        match RsvpKind.check_record(&hood, &env, 1_700_000_200) {
            Err(crate::content::Rejection::Record(reason)) => {
                assert!(reason.contains("is not registered"), "{reason}");
            }
            other => panic!("passed-on rsvp from a non-member must be refused, got {other:?}"),
        }
        assert!(matches!(
            verify_event_rsvp_envelope(&hood, &env, 1_700_000_200),
            Err(Error::ActorNotEnrolled(_))
        ));
    }

    /// Seed the roster-replicated device binding this hood box
    /// holds for `member_pk` (the evidence `roster_merge_device`
    /// writes when a roster leg has run) from their home store.
    fn merge_home_device(hood: &Store, home: &Store, member_pk: &[u8; PUBKEY_SIZE]) {
        let entry = home
            .device_list(member_pk)
            .unwrap()
            .into_iter()
            .next()
            .unwrap();
        hood.roster_merge_device(&entry, 1_700_000_200).unwrap();
    }

    #[test]
    fn passed_on_rsvp_from_unknown_device_on_active_hood_is_refused() {
        use crate::content::ContentKind as _;
        let home = test_store();
        let alice = make_member(&home, "Alice");
        let alice_pk = alice.member_public_key().unwrap();
        // A signer whose device and member are nowhere on this hood:
        // no binding held, not on the roster.
        let stranger_home = test_store();
        let mallory = make_member(&stranger_home, "Mallory");
        let hood = hood_store(&[alice_pk]);
        let env = build_event_rsvp_envelope(
            &mallory,
            "phone",
            sample_event_id(0xEB),
            "yes",
            1_700_000_100,
        )
        .unwrap();
        match RsvpKind.check_record(&hood, &env, 1_700_000_200) {
            Err(crate::content::Rejection::Record(reason)) => {
                assert!(reason.contains("is not enrolled"), "{reason}");
            }
            other => panic!("unknown-device rsvp on an active hood must be refused, got {other:?}"),
        }
        assert!(matches!(
            verify_event_rsvp_envelope(&hood, &env, 1_700_000_200),
            Err(Error::ActorNotEnrolled(_))
        ));
    }

    #[test]
    fn passed_on_rsvp_after_roster_removal_is_refused() {
        use crate::content::ContentKind as _;
        let home = test_store();
        let alice = make_member(&home, "Alice");
        let alice_pk = alice.member_public_key().unwrap();
        let hood = hood_store(&[alice_pk]);
        merge_home_device(&hood, &home, &alice_pk);
        let env =
            build_event_rsvp_envelope(&alice, "phone", sample_event_id(0xEC), "yes", 1_700_000_100)
                .unwrap();
        // Accepted while Alice is on the roster with a held binding.
        let record = verify_event_rsvp_envelope(&hood, &env, 1_700_000_200).unwrap();
        assert_eq!(record.actor_member_pubkey, alice_pk);
        RsvpKind.check_record(&hood, &env, 1_700_000_200).unwrap();
        // Alice is removed from the family roster this hood holds.
        let founder = [0xF0u8; PUBKEY_SIZE];
        hood.neighborhood_family_roster_set(
            &crate::neighborhood::tables::NeighborhoodFamilyRoster {
                household_founder_pubkey: founder,
                member_pubkeys: vec![founder],
                updated_at: 200,
                signature: Vec::new(),
            },
        )
        .unwrap();
        match RsvpKind.check_record(&hood, &env, 1_700_000_200) {
            Err(crate::content::Rejection::Record(reason)) => {
                assert!(reason.contains("is not registered"), "{reason}");
            }
            other => panic!("rsvp from a roster-removed author must be refused, got {other:?}"),
        }
        assert!(matches!(
            verify_event_rsvp_envelope(&hood, &env, 1_700_000_200),
            Err(Error::ActorNotEnrolled(_))
        ));
    }

    #[test]
    fn malformed_refused() {
        let store = test_store();
        let alice = make_member(&store, "Alice");
        let event = sample_event_id(0xE4);
        let mut env =
            build_event_rsvp_envelope(&alice, "phone", event, "yes", 1_700_000_400).unwrap();
        env.payload_ciphertext = br#"{"event":"not-hex","status":"yes"}"#.to_vec();
        assert!(verify_event_rsvp_envelope(&store, &env, 1_700_000_500).is_err());
        env = build_event_rsvp_envelope(&alice, "phone", event, "yes", 1_700_000_400).unwrap();
        env.payload_ciphertext = br#"{"event":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","status":"maybe"}"#.to_vec();
        assert!(verify_event_rsvp_envelope(&store, &env, 1_700_000_500).is_err());
        env = build_event_rsvp_envelope(&alice, "phone", event, "yes", 1_700_000_400).unwrap();
        env.payload_ciphertext =
            br#"{"event":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","status":"yes","extra":1}"#.to_vec();
        assert!(verify_event_rsvp_envelope(&store, &env, 1_700_000_500).is_err());
    }
}