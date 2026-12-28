//! Member locations.
//!
//! A member location is a first-class content type: one
//! versioned [`MemberLocation`] record per member, carried in
//! the clear as the payload of a `CONTENT_MEMBER_LOCATION`
//! envelope and signed by the publishing member's device key.
//! Publish and stop-sharing are the same record re-issued with
//! a later `updated_at`; the store projection
//! (`Store::locations_list` and friends) keeps ONLY the newest
//! version per member — never an append-only trail — and a
//! version with `sharing_off = true` is the tombstone: the
//! member shares nothing and the projection holds no location
//! for them. So every box that holds the envelopes converges
//! on the same current locations (the envelope store is the
//! source of truth, the locations table is a rebuildable
//! projection of it, as with reactions/events). V1 is current
//! location + freshness only; there is no history.
//!
//! Locations live only on the family box. Nothing about this
//! feature phones home anywhere else. Per-person opt-in lives
//! on the member's phone; the box simply stores the newest
//! signed update per member.
//!
//! Payload encryption: deliberately NONE. Locations sit in
//! the identity/control class — like calendar events and
//! reactions, the record is signed but readable by the family
//! box that hosts them. This is a reversible choice: wrapping
//! location payloads under group sessions later changes the
//! transport, not this record.
//!
//! Authorization: the actor issuing a version must be the
//! member themselves (a member publishes only their own
//! location), signing with an enrolled, currently trusted
//! device of that member. Every rejection is logged with its
//! reason, here and at the API layer — nothing fails silently.

pub mod routes;
pub mod tables;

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
use crate::proto::{Envelope, MemberLocation};
#[cfg(test)]
use crate::proto::EnvelopeHeader;
use crate::store::{Store, PUBKEY_SIZE};
use crate::validation;

/// `CONTENT_MEMBER_LOCATION` (`envelope.proto`). The next
/// free content type after `CONTENT_MESSAGE_REACTION` (163);
/// pinned by `content_type_is_164` below because the phone
/// apps depend on this exact number.
pub const CONTENT_MEMBER_LOCATION: u32 = 164;

/// Domain separator for the location signing digest.
pub const LOCATION_DOMAIN: &[u8] = b"TWLOC\0";

/// Error type for location operations.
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
    /// Policy refusal (e.g. fledgling members).
    NotAuthorized(String),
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
            Error::StaleVersion(m) => write!(f, "stale location version: {m}"),
            Error::NotAuthorized(m) => write!(f, "actor not authorized: {m}"),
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

/// Location result alias.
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

/// The signing digest of a [`MemberLocation`] record:
/// `SHA256("TWLOC\0" || fields in the order below)`. The
/// signature field itself is excluded. The phone apps must
/// reproduce this byte for byte:
///
/// 1. `latitude` — f64 little-endian (8 bytes)
/// 2. `longitude` — f64 little-endian (8 bytes)
/// 3. `accuracy` — f64 little-endian (8 bytes)
/// 4. `updated_at` — u64 little-endian (8 bytes)
/// 5. `actor_member_pubkey` — raw 32 bytes
/// 6. `actor_device_pubkey` — raw 32 bytes
/// 7. `sharing_off` — one byte, 0 or 1
///
/// Every field is fixed-size, so — exactly as `reaction_digest`
/// hashes its fixed-size fields raw and length-prefixes only
/// its strings — no length prefixes appear here; field
/// boundaries cannot blur because every field's size is fixed
/// by the schema. This holds for tombstones too: the (meaningless)
/// coordinate values a tombstone carries are still hashed.
pub fn location_digest(location: &MemberLocation) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(LOCATION_DOMAIN);
    hasher.update(location.latitude.to_le_bytes());
    hasher.update(location.longitude.to_le_bytes());
    hasher.update(location.accuracy.to_le_bytes());
    hasher.update(location.updated_at.to_le_bytes());
    hasher.update(&location.actor_member_pubkey);
    hasher.update(&location.actor_device_pubkey);
    hasher.update([location.sharing_off as u8]);
    hasher.finalize().into()
}

#[cfg(test)]
/// Build one signed location envelope issuing `location` as a
/// new version, signed by the device key `device_label` of
/// member `actor`. The record's `actor_member_pubkey` and
/// `actor_device_pubkey` fields are filled in from the
/// keystore (any values the caller put there are replaced)
/// and the record signature is computed here. The record
/// rides in the clear as the envelope payload — no key wraps,
/// a zero-filled payload nonce, and the device key as the
/// ephemeral key, exactly like a reaction envelope. The
/// envelope's header timestamp is the record's `updated_at`
/// (its version clock).
pub fn build_location_envelope(
    actor: &MemberKeystore,
    device_label: &str,
    location: &MemberLocation,
) -> Result<Envelope> {
    let actor_member_pubkey = actor.member_public_key()?;
    let device_keystore = actor
        .device_keystore(device_label)
        .ok_or_else(|| malformed(&format!("no device key labelled {device_label:?}")))?;
    let secret = device_keystore.get_private_key()?;
    let device_signing = SigningKey::from_keypair_bytes(&secret)
        .map_err(|e| malformed(&format!("device secret is not a valid keypair: {e}")))?;
    build_location_envelope_with_keys(&actor_member_pubkey, &device_signing, location)
}

#[cfg(test)]
/// [`build_location_envelope`] with the acting member's
/// pubkey and device signing key given directly.
pub fn build_location_envelope_with_keys(
    actor_member_pubkey: &[u8; PUBKEY_SIZE],
    device_signing: &SigningKey,
    location: &MemberLocation,
) -> Result<Envelope> {
    let actor_device_pubkey = device_signing.verifying_key().to_bytes();

    let mut record = location.clone();
    record.actor_member_pubkey = actor_member_pubkey.to_vec();
    record.actor_device_pubkey = actor_device_pubkey.to_vec();
    let digest = location_digest(&record);
    record.signature = sign_digest_with(device_signing, &digest);

    let mut envelope = Envelope {
        header: Some(EnvelopeHeader {
            version: 1,
            content_type: CONTENT_MEMBER_LOCATION,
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
        .ok_or_else(|| malformed("location envelope signing digest cannot be computed"))?;
    envelope.signature = sign_digest_with(device_signing, &envelope_digest);
    Ok(envelope)
}

/// Verify a location envelope for ingest (gossip) or
/// submission (API): structure, header/payload agreement, the
/// envelope signature, the record signature, the acting
/// device's enrollment, and the version rule against what the
/// store already holds. Every rejection is logged with its
/// reason before the error is returned. Returns the parsed
/// record on success.
pub fn verify_location_envelope(
    store: &Store,
    envelope: &Envelope,
    now: u64,
) -> Result<MemberLocation> {
    match verify_location_envelope_inner(store, envelope, now) {
        Ok(location) => Ok(location),
        Err(e) => {
            let sender = envelope
                .header
                .as_ref()
                .map(|h| hex(&h.sender_pubkey))
                .unwrap_or_else(|| "none".to_string());
            eprintln!("locations: rejected location sender={sender}: {e}");
            Err(e)
        }
    }
}

fn verify_location_envelope_inner(
    store: &Store,
    envelope: &Envelope,
    now: u64,
) -> Result<MemberLocation> {
    let header = envelope
        .header
        .as_ref()
        .ok_or_else(|| malformed("location envelope has no header"))?;
    if header.content_type != CONTENT_MEMBER_LOCATION {
        return Err(malformed(&format!(
            "content type {} is not a member location",
            header.content_type
        )));
    }
    let location = MemberLocation::decode(envelope.payload_ciphertext.as_slice())
        .map_err(|e| malformed(&format!("location payload does not decode: {e}")))?;
    // Coordinates are meaningless on a tombstone and are not
    // validated there; on a live update they must be a real
    // fix: finite, in range, with a non-negative accuracy.
    if !location.sharing_off {
        if !location.latitude.is_finite() || !(-90.0..=90.0).contains(&location.latitude) {
            return Err(malformed("latitude is not in -90..=90"));
        }
        if !location.longitude.is_finite() || !(-180.0..=180.0).contains(&location.longitude) {
            return Err(malformed("longitude is not in -180..=180"));
        }
        if !location.accuracy.is_finite() || location.accuracy < 0.0 {
            return Err(malformed("accuracy is negative or not finite"));
        }
    }
    let actor_member = key_arg(&location.actor_member_pubkey, "actor_member_pubkey")?;
    let actor_device = key_arg(&location.actor_device_pubkey, "actor_device_pubkey")?;
    if location.signature.len() != 64 {
        return Err(malformed("location signature is not 64 bytes"));
    }

    // Header and payload must agree about who issued this
    // version; a location envelope carries no wraps, no
    // recipients and no group — it is household content
    // addressed to the node, not to a key.
    if header.sender_pubkey != location.actor_device_pubkey {
        return Err(malformed("header sender is not the location's actor device"));
    }
    if !header.recipients_pubkey.is_empty() {
        return Err(malformed("location envelope must not name recipients"));
    }
    if !header.group_id.is_empty() {
        return Err(malformed("location envelope must not name a group"));
    }
    if !envelope.keywraps.is_empty() {
        return Err(malformed("location envelope must not carry key wraps"));
    }
    if header.timestamp != location.updated_at {
        return Err(malformed(
            "header timestamp is not the location's updated_at (its version clock)",
        ));
    }

    // Both signatures must verify: the envelope signature and
    // the record signature, both by the actor device.
    if !validation::verify_envelope_signature(envelope) {
        return Err(Error::BadSignature);
    }
    let digest = location_digest(&location);
    verify_digest_signature(actor_device, &digest, &location.signature)?;

    // The publishing member must be registered and the acting
    // device must be an enrolled, currently trusted device
    // of that member. This is what makes publishing for
    // another member impossible: a device is only ever
    // trusted for its own member, so a record naming someone
    // else as the actor fails here even when every signature
    // on it verifies.
    store
        .check_actor(actor_member, actor_device, now)
        .map_err(|e| Error::ActorNotEnrolled(crate::store::actor_gate_message(e)))?;
    if store.member_is_fledgling(actor_member)? {
        return Err(Error::NotAuthorized(
            "fledgling members may not publish location".into(),
        ));
    }

    // Version rule, against the projection of what this node
    // already holds: per member the greatest updated_at wins.
    // The same clock value is accepted only for the identical
    // payload (a re-arrival); a different payload at the same
    // clock is a conflict. Tombstones take part in the rule
    // like any other version, so a fix older than a tombstone
    // can never resurrect a member who stopped sharing.
    store.locations_project_pending()?;
    if let Some(current) = store.location_get(actor_member)? {
        if location.updated_at < current.updated_at {
            return Err(Error::StaleVersion(format!(
                "location of member={} at {} is older than the held version at {}",
                hex(actor_member),
                location.updated_at,
                current.updated_at
            )));
        }
        if location.updated_at == current.updated_at
            && location.encode_to_vec() != current.payload
        {
            return Err(Error::StaleVersion(format!(
                "member={} already has a different location version at {}",
                hex(actor_member),
                location.updated_at
            )));
        }
    }
    Ok(location)
}

/// Where a member is (`CONTENT_MEMBER_LOCATION`). Never leaves the
/// family.
pub struct LocationKind;

impl ContentKind for LocationKind {
    fn rules(&self) -> &'static Rules {
        &Rules {
            content_type: CONTENT_MEMBER_LOCATION,
            name: "member location",
            title: "Member location",
            author: "Location actor",
            table: Some(ReadTable {
                name: "member_locations",
                project: Store::locations_project_pending,
                current_only: true,
            }),
            house_only: true,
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
        let record = verify_location_envelope(store, envelope, now).map_err(Rejection::record)?;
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

    fn base_location(
        latitude: f64,
        longitude: f64,
        accuracy: f64,
        sharing_off: bool,
        updated_at: u64,
    ) -> MemberLocation {
        MemberLocation {
            latitude,
            longitude,
            accuracy,
            updated_at,
            actor_member_pubkey: Vec::new(),
            actor_device_pubkey: Vec::new(),
            signature: Vec::new(),
            sharing_off,
        }
    }

    fn test_store() -> Store {
        let store = Store::open_in_memory().unwrap();
        store.init_schema().unwrap();
        store
    }

    fn resign_envelope(member: &MemberKeystore, envelope: &mut Envelope) {
        envelope.signature = Vec::new();
        let device_secret = member
            .device_keystore("phone")
            .unwrap()
            .get_private_key()
            .unwrap();
        let device_signing = SigningKey::from_keypair_bytes(&device_secret).unwrap();
        let digest = validation::compute_envelope_signing_digest(envelope).unwrap();
        envelope.signature = device_signing.sign(&digest).to_bytes().to_vec();
    }

    #[test]
    fn content_type_is_164() {
        // Pinned: next free value after CONTENT_MESSAGE_REACTION
        // (163). The phone apps depend on this number.
        assert_eq!(CONTENT_MEMBER_LOCATION, 164);
    }

    #[test]
    fn fledgling_location_is_refused() {
        let store = test_store();
        let sponsor = make_member(&store, "Sponsor");
        let guest = make_member(&store, "Guest");
        store
            .member_set_fledgling(
                &guest.member_public_key().unwrap(),
                &sponsor.member_public_key().unwrap(),
            )
            .unwrap();
        let location = base_location(39.7392, -104.9903, 12.5, false, 1_700_000_100);
        let envelope = build_location_envelope(&guest, "phone", &location).unwrap();
        let err = verify_location_envelope(&store, &envelope, 1_700_000_200).unwrap_err();
        assert!(matches!(err, Error::NotAuthorized(_)), "got {err}");
    }

    #[test]
    fn build_and_verify_round_trip() {
        let store = test_store();
        let alice = make_member(&store, "Alice");
        let location = base_location(39.7392, -104.9903, 12.5, false, 1_700_000_100);
        let envelope = build_location_envelope(&alice, "phone", &location).unwrap();
        let header = envelope.header.as_ref().unwrap();
        assert_eq!(header.content_type, CONTENT_MEMBER_LOCATION);
        assert_eq!(header.timestamp, 1_700_000_100);
        let verified = verify_location_envelope(&store, &envelope, 1_700_000_200).unwrap();
        assert_eq!(verified.latitude, 39.7392);
        assert_eq!(verified.longitude, -104.9903);
        assert_eq!(verified.accuracy, 12.5);
        assert!(!verified.sharing_off);
        assert_eq!(
            verified.actor_member_pubkey,
            alice.member_public_key().unwrap().to_vec()
        );
        // After storage + projection, the same version
        // re-verifies (a re-arrival, not a conflict).
        store.gossip_store_save_envelope(&envelope, u64::MAX / 2).unwrap();
        let again = verify_location_envelope(&store, &envelope, 1_700_000_300).unwrap();
        assert_eq!(again, verified);
    }

    #[test]
    fn tampered_record_signature_is_rejected() {
        let store = test_store();
        let alice = make_member(&store, "Alice");
        let location = base_location(39.7392, -104.9903, 12.5, false, 1_700_000_100);
        let mut envelope = build_location_envelope(&alice, "phone", &location).unwrap();
        let mut record =
            MemberLocation::decode(envelope.payload_ciphertext.as_slice()).unwrap();
        record.signature[0] ^= 0xFF;
        envelope.payload_ciphertext = record.encode_to_vec();
        resign_envelope(&alice, &mut envelope);
        let err = verify_location_envelope(&store, &envelope, 1_700_000_200).unwrap_err();
        assert!(matches!(err, Error::BadSignature), "got {err}");
    }

    #[test]
    fn tampered_envelope_signature_is_rejected() {
        let store = test_store();
        let alice = make_member(&store, "Alice");
        let location = base_location(39.7392, -104.9903, 12.5, false, 1_700_000_100);
        let mut envelope = build_location_envelope(&alice, "phone", &location).unwrap();
        envelope.signature = vec![0u8; 64];
        let err = verify_location_envelope(&store, &envelope, 1_700_000_200).unwrap_err();
        assert!(matches!(err, Error::BadSignature), "got {err}");
    }

    #[test]
    fn member_cannot_publish_for_another_member() {
        let store = test_store();
        let alice = make_member(&store, "Alice");
        let bob = make_member(&store, "Bob");
        let bob_pk = bob.member_public_key().unwrap();
        // Alice's device signs a record claiming Bob is the
        // publishing member. Both signatures verify, but
        // Alice's device is not an enrolled device of Bob's.
        let alice_secret = alice
            .device_keystore("phone")
            .unwrap()
            .get_private_key()
            .unwrap();
        let alice_device = SigningKey::from_keypair_bytes(&alice_secret).unwrap();
        let location = base_location(39.7392, -104.9903, 12.5, false, 1_700_000_100);
        let envelope =
            build_location_envelope_with_keys(&bob_pk, &alice_device, &location).unwrap();
        let err = verify_location_envelope(&store, &envelope, 1_700_000_200).unwrap_err();
        assert!(matches!(err, Error::ActorNotEnrolled(_)), "got {err}");
    }

    #[test]
    fn projection_latest_wins_tombstone_and_rebuild() {
        let store = test_store();
        let alice = make_member(&store, "Alice");
        let bob = make_member(&store, "Bob");
        let alice_pk = alice.member_public_key().unwrap();
        for (ks, lat, lon, at) in [
            (&alice, 39.0, -104.0, 1_700_000_100u64),
            (&bob, 40.0, -105.0, 1_700_000_100u64),
            (&alice, 39.5, -104.5, 1_700_000_200u64),
        ] {
            let env = build_location_envelope(
                ks,
                "phone",
                &base_location(lat, lon, 10.0, false, at),
            )
            .unwrap();
            store.gossip_store_save_envelope(&env, u64::MAX / 2).unwrap();
        }
        let current = store.locations_list().unwrap();
        assert_eq!(current.len(), 2);
        let alice_row = current
            .iter()
            .find(|r| r.actor_member_pubkey == alice_pk)
            .unwrap();
        assert_eq!(alice_row.latitude, 39.5);
        assert_eq!(alice_row.longitude, -104.5);
        assert_eq!(alice_row.updated_at, 1_700_000_200);
        assert!(store.location_get(&alice_pk).unwrap().is_some());

        // A newer tombstone removes Alice from the read list;
        // the held version is the tombstone itself.
        let off_env = build_location_envelope(
            &alice,
            "phone",
            &base_location(0.0, 0.0, 0.0, true, 1_700_000_300),
        )
        .unwrap();
        store.gossip_store_save_envelope(&off_env, u64::MAX / 2).unwrap();
        let current = store.locations_list().unwrap();
        assert_eq!(current.len(), 1);
        assert_eq!(current[0].latitude, 40.0);
        let held = store.location_get(&alice_pk).unwrap().unwrap();
        assert!(held.sharing_off);
        assert_eq!(held.updated_at, 1_700_000_300);

        // Rebuild from the envelope store alone reproduces it.
        store
            .connection()
            .execute_batch("DELETE FROM member_locations; DELETE FROM member_locations_meta;")
            .unwrap();
        let rebuilt = store.locations_list().unwrap();
        assert_eq!(rebuilt.len(), 1);
        assert_eq!(rebuilt[0].latitude, 40.0);
        let held = store.location_get(&alice_pk).unwrap().unwrap();
        assert!(held.sharing_off);
    }

    #[test]
    fn supersede_stale_and_tombstone_version_rule() {
        let store = test_store();
        let alice = make_member(&store, "Alice");
        let first = build_location_envelope(
            &alice,
            "phone",
            &base_location(39.0, -104.0, 10.0, false, 1_700_000_100),
        )
        .unwrap();
        verify_location_envelope(&store, &first, 1_700_000_200).unwrap();
        store.gossip_store_save_envelope(&first, u64::MAX / 2).unwrap();

        // An older version is stale.
        let stale = build_location_envelope(
            &alice,
            "phone",
            &base_location(38.0, -103.0, 10.0, false, 1_700_000_050),
        )
        .unwrap();
        let err = verify_location_envelope(&store, &stale, 1_700_000_300).unwrap_err();
        assert!(matches!(err, Error::StaleVersion(_)), "got {err}");

        // A newer fix supersedes; a still newer tombstone
        // (sharing off) verifies too.
        let newer = build_location_envelope(
            &alice,
            "phone",
            &base_location(39.5, -104.5, 8.0, false, 1_700_000_400),
        )
        .unwrap();
        verify_location_envelope(&store, &newer, 1_700_000_500).unwrap();
        store.gossip_store_save_envelope(&newer, u64::MAX / 2).unwrap();
        let off = build_location_envelope(
            &alice,
            "phone",
            &base_location(0.0, 0.0, 0.0, true, 1_700_000_600),
        )
        .unwrap();
        let verified = verify_location_envelope(&store, &off, 1_700_000_700).unwrap();
        assert!(verified.sharing_off);
        store.gossip_store_save_envelope(&off, u64::MAX / 2).unwrap();

        // A fix older than the tombstone cannot resurrect the
        // member: it is stale against the tombstone's clock.
        let resurrect = build_location_envelope(
            &alice,
            "phone",
            &base_location(39.9, -104.9, 5.0, false, 1_700_000_550),
        )
        .unwrap();
        let err = verify_location_envelope(&store, &resurrect, 1_700_000_800).unwrap_err();
        assert!(matches!(err, Error::StaleVersion(_)), "got {err}");
    }
}

