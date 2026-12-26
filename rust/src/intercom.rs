//! House intercom: parent-only household announcements.
//!
//! A [`HouseAnnouncementRecord`] is signed JSON in the clear as
//! the payload of a `CONTENT_HOUSE_ANNOUNCEMENT` envelope (179).
//! The envelope header names the authoring device and carries
//! `created_at`; the JSON body is `{"text": "..."}` or
//! `{"text": "...", "show_for_seconds": N}`, N one of
//! [`SHOW_FOR_CHOICES`] (4 hours, 1 day, 1 week). Left out, it
//! shows for [`DEFAULT_SHOW_FOR_SECONDS`] (1 day). Append-only —
//! every box converges on the same announcement stream via the
//! `house_announcements` projection. When its time is up a message
//! is hidden from `GET /announcements` and `/content/recent`, never
//! deleted: box-to-box sync still carries it.

pub(crate) mod routes;
pub(crate) mod tables;

use std::fmt;

#[cfg(test)]
use ed25519_dalek::{Signer, SigningKey};
use serde_json::Value;
#[cfg(test)]
use serde_json::json;

use crate::content::{ContentKind, Length, ReadTable, Rejection, Rules, Sound, TextLimit, TooLong};
use crate::keystore;
#[cfg(test)]
use crate::keystore::MemberKeystore;
use crate::proto::Envelope;
#[cfg(test)]
use crate::proto::EnvelopeHeader;
use crate::store::{DatasetKind, Store, PUBKEY_SIZE};
use crate::validation;

/// `CONTENT_HOUSE_ANNOUNCEMENT`. Next free after `CONTENT_LOBBY_SIGNAL` (178).
pub const CONTENT_HOUSE_ANNOUNCEMENT: u32 = 179;

pub const TEXT: TextLimit = TextLimit { what: "announcement", longest: Length::Characters(500) };
pub const ANNOUNCEMENTS_LIST_CAP: usize = 20;

/// How long a poster may ask a message to show: 4 hours, 1 day, 1 week.
pub const SHOW_FOR_CHOICES: [u64; 3] = [4 * 3600, 24 * 3600, 7 * 24 * 3600];
/// A message that names no time (every one before Dec 26, and the
/// Dec 20 iPhone app's) shows for 1 day.
pub const DEFAULT_SHOW_FOR_SECONDS: u64 = 24 * 3600;
/// The longest any message shows; nothing older can still show.
pub const LONGEST_SHOW_FOR_SECONDS: u64 = 7 * 24 * 3600;

/// The payload of one announcement, as signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnnouncementPayload {
    pub text: String,
    pub show_for_seconds: u64,
}

/// The Unix second a message posted at `created_at` stops showing.
pub fn show_until(created_at: u64, show_for_seconds: u64) -> u64 {
    created_at.saturating_add(show_for_seconds)
}

/// Whether a message still shows at `now`.
pub fn still_shows(created_at: u64, show_for_seconds: u64, now: u64) -> bool {
    now < show_until(created_at, show_for_seconds)
}

/// Whether a stored announcement envelope still shows at `now`. One
/// whose payload cannot be read never shows (none is ever stored).
pub fn envelope_still_shows(envelope: &Envelope, now: u64) -> bool {
    let Some(header) = envelope.header.as_ref() else { return false };
    match parse_house_announcement_payload(&envelope.payload_ciphertext) {
        Ok(p) => still_shows(header.timestamp, p.show_for_seconds, now),
        Err(_) => false,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HouseAnnouncementRecord {
    pub text: String,
    pub created_at: u64,
    pub show_for_seconds: u64,
    pub actor_member_pubkey: [u8; PUBKEY_SIZE],
    pub actor_device_pubkey: [u8; PUBKEY_SIZE],
}

#[derive(Debug)]
pub enum Error {
    Keystore(keystore::Error),
    Store(crate::store::Error),
    Malformed(String),
    TooLong(TooLong),
    BadSignature,
    ActorNotEnrolled(String),
    NotAuthorized(String),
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
            Error::NotAuthorized(m) => write!(f, "not authorized: {m}"),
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

fn malformed(msg: &str) -> Error {
    Error::Malformed(msg.to_string())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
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
pub fn house_announcement_payload_json(text: &str, show_for_seconds: Option<u64>) -> Vec<u8> {
    match show_for_seconds {
        None => json!({ "text": text }),
        Some(n) => json!({ "text": text, "show_for_seconds": n }),
    }
    .to_string()
    .into_bytes()
}

pub fn parse_house_announcement_payload(payload: &[u8]) -> Result<AnnouncementPayload> {
    let v: Value = serde_json::from_slice(payload)
        .map_err(|e| malformed(&format!("announcement payload is not JSON: {e}")))?;
    let object = v
        .as_object()
        .ok_or_else(|| malformed("announcement payload is not an object"))?;
    if object.keys().any(|k| k != "text" && k != "show_for_seconds") {
        return Err(malformed("announcement payload may hold only text and show_for_seconds"));
    }
    let show_for_seconds = match object.get("show_for_seconds") {
        None => DEFAULT_SHOW_FOR_SECONDS,
        Some(n) => match n.as_u64() {
            Some(n) if SHOW_FOR_CHOICES.contains(&n) => n,
            _ => {
                return Err(malformed(
                    "show_for_seconds must be 14400, 86400 or 604800",
                ))
            }
        },
    };
    let text = v
        .get("text")
        .and_then(|x| x.as_str())
        .ok_or_else(|| malformed("announcement missing text field"))?;
    if text.is_empty() {
        return Err(malformed("announcement text is empty"));
    }
    TEXT.check(text)?;
    Ok(AnnouncementPayload { text: text.to_string(), show_for_seconds })
}

#[cfg(test)]
/// Build one signed house-announcement envelope.
pub fn build_house_announcement_envelope(
    actor: &MemberKeystore,
    device_label: &str,
    text: &str,
    created_at: u64,
) -> Result<Envelope> {
    build_house_announcement_envelope_showing(actor, device_label, text, created_at, None)
}

#[cfg(test)]
/// [`build_house_announcement_envelope`], naming how long it shows
/// (`None` leaves the field out, as the Dec 20 iPhone app does).
pub fn build_house_announcement_envelope_showing(
    actor: &MemberKeystore,
    device_label: &str,
    text: &str,
    created_at: u64,
    show_for_seconds: Option<u64>,
) -> Result<Envelope> {
    let actor_member_pubkey = actor.member_public_key()?;
    let device_signing = device_signing(actor, device_label)?;
    build_house_announcement_envelope_with_payload(
        &actor_member_pubkey,
        &device_signing,
        house_announcement_payload_json(text, show_for_seconds),
        created_at,
    )
}

#[cfg(test)]
pub fn build_house_announcement_envelope_with_keys(
    _actor_member_pubkey: &[u8; PUBKEY_SIZE],
    device_signing: &SigningKey,
    text: &str,
    created_at: u64,
) -> Result<Envelope> {
    if text.is_empty() {
        return Err(malformed("announcement text is empty"));
    }
    TEXT.check(text)?;
    build_house_announcement_envelope_with_payload(
        _actor_member_pubkey,
        device_signing,
        house_announcement_payload_json(text, None),
        created_at,
    )
}

#[cfg(test)]
/// Signs any payload bytes as an announcement, so tests can send ones
/// the box must refuse.
pub fn build_house_announcement_envelope_with_payload(
    _actor_member_pubkey: &[u8; PUBKEY_SIZE],
    device_signing: &SigningKey,
    payload: Vec<u8>,
    created_at: u64,
) -> Result<Envelope> {
    let actor_device_pubkey = device_signing.verifying_key().to_bytes();
    let mut envelope = Envelope {
        header: Some(EnvelopeHeader {
            version: 1,
            content_type: CONTENT_HOUSE_ANNOUNCEMENT,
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

pub fn verify_house_announcement_envelope(
    store: &Store,
    envelope: &Envelope,
    now: u64,
) -> Result<HouseAnnouncementRecord> {
    verify_house_announcement_envelope_bound(store, envelope, now, None)
}

/// Like [`verify_house_announcement_envelope`], but for a hood
/// dataset, where the envelope carries only a device key and no
/// device rows exist: the acting member is the TWREQUEST caller
/// the API layer authenticated by family membership, and the
/// parent gate resolves through the member's hood role. The
/// envelope signature check is unchanged.
pub fn verify_house_announcement_envelope_for_member(
    store: &Store,
    envelope: &Envelope,
    now: u64,
    actor_member: &[u8; PUBKEY_SIZE],
) -> Result<HouseAnnouncementRecord> {
    verify_house_announcement_envelope_bound(store, envelope, now, Some(*actor_member))
}

fn verify_house_announcement_envelope_bound(
    store: &Store,
    envelope: &Envelope,
    now: u64,
    actor_member: Option<[u8; PUBKEY_SIZE]>,
) -> Result<HouseAnnouncementRecord> {
    match verify_house_announcement_envelope_inner(store, envelope, now, actor_member) {
        Ok(record) => Ok(record),
        Err(e) => {
            let sender = envelope
                .header
                .as_ref()
                .map(|h| hex(&h.sender_pubkey))
                .unwrap_or_else(|| "none".to_string());
            eprintln!("intercom: rejected announcement sender={sender}: {e}");
            Err(e)
        }
    }
}

fn verify_house_announcement_envelope_inner(
    store: &Store,
    envelope: &Envelope,
    now: u64,
    bound_member: Option<[u8; PUBKEY_SIZE]>,
) -> Result<HouseAnnouncementRecord> {
    let header = envelope
        .header
        .as_ref()
        .ok_or_else(|| malformed("announcement envelope has no header"))?;
    if header.content_type != CONTENT_HOUSE_ANNOUNCEMENT {
        return Err(malformed("content type is not a house announcement"));
    }
    let payload = parse_house_announcement_payload(&envelope.payload_ciphertext)?;
    let actor_device = <[u8; PUBKEY_SIZE]>::try_from(header.sender_pubkey.as_slice())
        .map_err(|_| malformed("header sender is not 32 bytes"))?;
    if !header.recipients_pubkey.is_empty() || !header.group_id.is_empty() {
        return Err(malformed(
            "announcement envelope must not name recipients or a group",
        ));
    }
    if !envelope.keywraps.is_empty() {
        return Err(malformed("announcement envelope must not carry key wraps"));
    }
    if !validation::verify_envelope_signature(envelope) {
        return Err(Error::BadSignature);
    }
    // Actor resolution, owned by the store: a caller-bound member
    // (direct submit) and the member the signing device belongs to
    // (in a neighborhood, as that member's family says) both go
    // through the one actor gate. A device nobody names is refused:
    // no actor is invented for it.
    let actor_member = match bound_member {
        Some(member) => {
            store
                .check_actor_for(&member, &actor_device, CONTENT_HOUSE_ANNOUNCEMENT, header.timestamp, now)
                .map_err(|e| Error::ActorNotEnrolled(crate::store::actor_gate_message(e)))?;
            member
        }
        None => match store.actor_member_for_signer(&actor_device, CONTENT_HOUSE_ANNOUNCEMENT, header.timestamp, now) {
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
    // The posting rule is asked on every arrival path, passed-on
    // records included: there is no arrival that skips it.
    if let Err(refusal) = store.may_post_announcement(&actor_member)? {
        return Err(Error::NotAuthorized(format!(
            "member={}: {}",
            hex(&actor_member),
            refusal.message
        )));
    }
    Ok(HouseAnnouncementRecord {
        text: payload.text,
        created_at: header.timestamp,
        show_for_seconds: payload.show_for_seconds,
        actor_member_pubkey: actor_member,
        actor_device_pubkey: actor_device,
    })
}

/// An announcement to the house, or from a family's founder to the
/// neighborhood (`CONTENT_HOUSE_ANNOUNCEMENT`). Guests may only read
/// them.
pub struct AnnouncementKind;

impl ContentKind for AnnouncementKind {
    fn rules(&self) -> &'static Rules {
        &Rules {
            content_type: CONTENT_HOUSE_ANNOUNCEMENT,
            name: "house announcement",
            title: "House announcement",
            author: "House announcement actor",
            table: Some(ReadTable {
                name: "house_announcements",
                project: Store::house_announcements_project_pending,
                current_only: true,
            }),
            house_only: false,
            members_may_submit: true,
            guests_may_submit: false,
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
        let record = verify_house_announcement_envelope(store, envelope, now).map_err(Rejection::from)?;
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
                let record = verify_house_announcement_envelope_for_member(store, envelope, now, requester)
                    .map_err(Rejection::from)?;
                Ok(Sound::by(record.actor_member_pubkey))
            }
        }
    }

    fn may_submit(
        &self,
        store: &Store,
        requester: &[u8; PUBKEY_SIZE],
    ) -> crate::store::Result<crate::policy::Verdict> {
        store.may_post_announcement(requester)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keystore::MemberKeystore;

    #[test]
    fn a_payload_names_how_long_it_shows_or_shows_for_a_day() {
        let p = |b: &str| parse_house_announcement_payload(b.as_bytes());
        assert_eq!(p(r#"{"text":"hi"}"#).unwrap(), AnnouncementPayload { text: "hi".into(), show_for_seconds: 86400 });
        for n in [14400u64, 86400, 604800] {
            assert_eq!(p(&format!(r#"{{"text":"hi","show_for_seconds":{n}}}"#)).unwrap().show_for_seconds, n);
            // Key order does not matter.
            assert_eq!(p(&format!(r#"{{"show_for_seconds":{n},"text":"hi"}}"#)).unwrap().show_for_seconds, n);
        }
        for bad in [
            r#"{"text":"hi","show_for_seconds":3600}"#,
            r#"{"text":"hi","show_for_seconds":0}"#,
            r#"{"text":"hi","show_for_seconds":-86400}"#,
            r#"{"text":"hi","show_for_seconds":86400.5}"#,
            r#"{"text":"hi","show_for_seconds":"86400"}"#,
            r#"{"text":"hi","show_for_seconds":null}"#,
            r#"{"text":"hi","show_for_seconds":1209600}"#,
            r#"{"text":"hi","until":1}"#,
            r#"{"show_for_seconds":86400}"#,
            r#"{"text":"","show_for_seconds":86400}"#,
            r#"["hi"]"#,
        ] {
            assert!(p(bad).is_err(), "must refuse {bad}");
        }
    }

    #[test]
    fn a_message_shows_until_its_time_is_up() {
        assert!(still_shows(1000, 14400, 1000));
        assert!(still_shows(1000, 14400, 1000 + 14399));
        assert!(!still_shows(1000, 14400, 1000 + 14400));
        assert_eq!(show_until(u64::MAX - 1, 604800), u64::MAX);
    }

    fn make_parent(store: &Store, name: &str) -> MemberKeystore {
        let mut ks = MemberKeystore::new();
        ks.generate_member_key().unwrap();
        ks.add_device_key("phone").unwrap();
        let member_pk = ks.member_public_key().unwrap();
        let now = 1_700_000_000;
        let cert = crate::identity::issue_device_certificate(&ks, "phone", now, 0).unwrap();
        store.user_register(&member_pk, name).unwrap();
        store.device_add(&cert, now).unwrap();
        if store.member_role_founders_pubkey().unwrap().is_none() {
            store.users_member_role_migrate().unwrap();
        }
        ks
    }

    fn test_store() -> Store {
        let store = Store::open_in_memory().unwrap();
        store.init_schema().unwrap();
        store
    }

    /// A neighborhood of one family, founded by `founder`, which says
    /// `people` live there.
    fn hood_store(founder: &[u8; PUBKEY_SIZE], said: crate::family::tables::FamilyAnswer) -> Store {
        let mut hood = test_store();
        hood.set_dataset_kind(DatasetKind::Neighborhood);
        hood.seed_active_member(founder, &[0x1Fu8; PUBKEY_SIZE], 100);
        hood.family_answered(founder, said);
        hood
    }

    #[test]
    fn passed_on_announcement_from_a_neighbor_known_only_at_home_is_accepted_and_stored() {
        // The member and her device exist only in her home family.
        let home = test_store();
        let alice = make_parent(&home, "Alice");
        let alice_pk = alice.member_public_key().unwrap();
        let device_pk = alice.device_public_key("phone").unwrap();
        // Her family, which she founded so she may post, says she is there.
        let hood = hood_store(&alice_pk, home.family_answer().unwrap());
        let env = build_house_announcement_envelope(&alice, "phone", "BBQ Sunday", 1_700_000_100)
            .unwrap();
        // The shared pass-on gate accepts it, resolving the signing
        // device to Alice's member key through the held binding.
        AnnouncementKind
            .check_record(&hood, &env, 1_700_000_200)
            .unwrap();
        let record = verify_house_announcement_envelope(&hood, &env, 1_700_000_200).unwrap();
        assert_eq!(record.text, "BBQ Sunday");
        assert_eq!(record.actor_member_pubkey, alice_pk);
        assert_eq!(record.actor_device_pubkey, device_pk);
        // And it is stored and projected for readers, under the
        // member key (never the device key).
        hood.gossip_store_save_envelope(&env, 1_700_000_300).unwrap();
        let rows = hood
            .house_announcements_list(ANNOUNCEMENTS_LIST_CAP, 1_700_000_300)
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].text, "BBQ Sunday");
        assert_eq!(rows[0].actor_member_pubkey, alice_pk.to_vec());
        assert_eq!(rows[0].actor_device_pubkey, device_pk.to_vec());
    }

    #[test]
    fn passed_on_announcement_from_unknown_device_on_active_hood_is_refused() {
        let home = test_store();
        make_parent(&home, "Alice");
        // A signer no member family knows.
        let stranger_home = test_store();
        let mallory = make_parent(&stranger_home, "Mallory");
        let hood = hood_store(&[0xF0; PUBKEY_SIZE], home.family_answer().unwrap());
        let env =
            build_house_announcement_envelope(&mallory, "phone", "Stranger", 1_700_000_100)
                .unwrap();
        match AnnouncementKind.check_record(&hood, &env, 1_700_000_200) {
            Err(Rejection::Record(reason)) => {
                assert!(reason.contains("is not enrolled"), "{reason}");
            }
            other => panic!(
                "unknown-device announcement on an active hood must be refused, got {other:?}"
            ),
        }
        assert!(matches!(
            verify_house_announcement_envelope(&hood, &env, 1_700_000_200),
            Err(Error::ActorNotEnrolled(_))
        ));
    }

    #[test]
    fn passed_on_announcement_from_non_parent_is_refused() {
        let home = test_store();
        let alice = make_parent(&home, "Alice");
        // Alice is an ordinary member of a family someone else founded.
        let mut said = home.family_answer().unwrap();
        said.people[0].role = crate::family::tables::HouseholdMemberRole::User;
        let hood = hood_store(&[0xF0; PUBKEY_SIZE], said);
        let env =
            build_house_announcement_envelope(&alice, "phone", "Not a parent", 1_700_000_100)
                .unwrap();
        match AnnouncementKind.check_record(&hood, &env, 1_700_000_200) {
            Err(Rejection::Record(reason)) => {
                assert!(reason.contains("founder"), "{reason}");
            }
            other => panic!("non-parent passed-on announcement must be refused, got {other:?}"),
        }
        assert!(matches!(
            verify_house_announcement_envelope(&hood, &env, 1_700_000_200),
            Err(Error::NotAuthorized(_))
        ));
    }

    #[test]
    fn passed_on_announcement_after_removal_is_refused() {
        let home = test_store();
        let alice = make_parent(&home, "Alice");
        let alice_pk = alice.member_public_key().unwrap();
        let hood = hood_store(&alice_pk, home.family_answer().unwrap());
        let env =
            build_house_announcement_envelope(&alice, "phone", "BBQ Sunday", 1_700_000_100)
                .unwrap();
        let record = verify_house_announcement_envelope(&hood, &env, 1_700_000_200).unwrap();
        assert_eq!(record.actor_member_pubkey, alice_pk);
        AnnouncementKind.check_record(&hood, &env, 1_700_000_200).unwrap();
        // Her household is removed from the neighborhood, and the same
        // record is refused.
        let tomb = crate::neighborhood::tables::NeighborhoodMember {
            household_founder_pubkey: alice_pk,
            family_id: crate::neighborhood::tables::test_family_id(&alice_pk),
            neighborhood_founder_pubkey: [0x1Fu8; PUBKEY_SIZE],
            status: "removed".to_string(),
            admitted_at: 100,
            admit_signature: b"sig".to_vec(),
            accepted_at: Some(100),
            accept_signature: b"sig".to_vec(),
            box_node_pubkey: None,
            removed_at: Some(200),
            removed_signature: Vec::new(),
        };
        hood.neighborhood_household_remove_safe(&tomb).unwrap();
        match AnnouncementKind.check_record(&hood, &env, 1_700_000_200) {
            Err(Rejection::Record(reason)) => {
                assert!(reason.contains("is not enrolled"), "{reason}");
            }
            other => panic!(
                "announcement from a removed author must be refused, got {other:?}"
            ),
        }
        assert!(matches!(
            verify_house_announcement_envelope(&hood, &env, 1_700_000_200),
            Err(Error::ActorNotEnrolled(_))
        ));
    }

    #[test]
    fn parent_announcement_verifies_and_folds() {
        let store = test_store();
        let parent = make_parent(&store, "Parent");
        let env = build_house_announcement_envelope(&parent, "phone", "Quiet hour", 1_700_000_100).unwrap();
        let record = verify_house_announcement_envelope(&store, &env, 1_700_000_200).unwrap();
        assert_eq!(record.text, "Quiet hour");
        store.gossip_store_save_envelope(&env, 1_700_000_300).unwrap();
        let applied = store.house_announcements_project_pending().unwrap();
        assert_eq!(applied, 1);
        let rows = store
            .house_announcements_list(ANNOUNCEMENTS_LIST_CAP, 1_700_000_300)
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].text, "Quiet hour");
    }
}