use super::*;
use crate::store::{Error};
use crate::visits::tables::NeighborhoodGuestVisit;
use crate::neighborhood::tables::NeighborhoodFamilyRoster;
use ed25519_dalek::{Signer as _, SigningKey};

const NOW: u64 = 1_000;

fn pk(key: &SigningKey) -> MemberKey {
    key.verifying_key().to_bytes()
}

fn store(kind: DatasetKind) -> Store {
    let mut store = Store::open_in_memory().unwrap();
    store.init_schema().unwrap();
    store.set_dataset_kind(kind);
    store
}

struct Hood {
    store: Store,
    neighborhood_founder: MemberKey,
    family_founder: MemberKey,
    roster_member: MemberKey,
}

/// One active member family with a signed two-person roster.
fn hood() -> Hood {
    let store = store(DatasetKind::Neighborhood);
    let neighborhood_founder = pk(&SigningKey::from_bytes(&[1; 32]));
    let family_key = SigningKey::from_bytes(&[2; 32]);
    let family_founder = pk(&family_key);
    let roster_member = pk(&SigningKey::from_bytes(&[3; 32]));
    store
        .neighborhood_member_admit(&family_founder, "Family", &neighborhood_founder, 100, b"sig")
        .unwrap();
    assert!(store.neighborhood_member_accept(&family_founder, 101, b"sig").unwrap());
    let members = vec![family_founder, roster_member];
    let signature = family_key
        .sign(&crate::identity::neighborhood_roster_digest(&family_founder, &members, 102))
        .to_bytes()
        .to_vec();
    store
        .neighborhood_family_roster_set(&NeighborhoodFamilyRoster {
            household_founder_pubkey: family_founder,
            member_pubkeys: members,
            updated_at: 102,
            signature,
        })
        .unwrap();
    Hood { store, neighborhood_founder, family_founder, roster_member }
}

#[test]
fn neighborhood_answers_from_the_roster_and_never_from_users() {
    let hood = hood();
    // A stray users row must grant nothing here.
    let stray = [0x55; PUBKEY_SIZE];
    hood.store
        .user_register_with_role(&stray, "stray", HouseholdMemberRole::Founder)
        .unwrap();
    let m = hood.store.membership();
    assert!(!m.is_member(&stray).unwrap());
    assert!(!m.is_enrolled(&stray, NOW).unwrap());
    assert!(!m.is_parent_class(&stray).unwrap());
    assert_eq!(m.role(&stray).unwrap(), None);

    assert!(m.is_enrolled(&hood.roster_member, NOW).unwrap());
    assert_eq!(m.role(&hood.roster_member).unwrap(), Some(HouseholdMemberRole::User));
    assert_eq!(m.role(&hood.family_founder).unwrap(), Some(HouseholdMemberRole::Founder));
    assert_eq!(m.founder().unwrap(), Some(hood.neighborhood_founder));

    let mut want = vec![hood.neighborhood_founder, hood.family_founder, hood.roster_member];
    want.sort();
    assert_eq!(m.enrolled_members(NOW).unwrap(), want);
}

#[test]
fn a_guest_is_only_ever_a_guest() {
    let hood = hood();
    let guest = [0x66; PUBKEY_SIZE];
    hood.store
        .neighborhood_guest_visit_knock(&NeighborhoodGuestVisit {
            visit_id: "visit".into(),
            visitor_member_pubkey: guest,
            visitor_household_founder_pubkey: hood.family_founder,
            host_household_founder_pubkey: hood.family_founder,
            status: "pending".into(),
            knocked_at: 900,
            admitted_at: None,
            expires_at: None,
            closed_at: None,
            knock_signature: vec![1; 64],
            admit_signature: Vec::new(),
            closed_by: None,
            close_reason: None,
        })
        .unwrap();
    // A knock alone admits nobody.
    assert!(!hood.store.membership().is_member_or_guest(&guest, NOW).unwrap());
    assert!(hood
        .store
        .neighborhood_guest_visit_admit("visit", 950, Some(2_000), &[2; 64])
        .unwrap());
    let m = hood.store.membership();
    assert!(m.is_active_guest(&guest, NOW).unwrap());
    assert!(m.is_guest_only(&guest, NOW).unwrap());
    assert!(m.is_member_or_guest(&guest, NOW).unwrap());
    assert!(!m.is_member(&guest).unwrap());
    assert!(!m.is_enrolled(&guest, NOW).unwrap());
    assert!(!m.enrolled_members(NOW).unwrap().contains(&guest));
    // Over once the visit expires; a member is never guest-only.
    assert!(!m.is_member_or_guest(&guest, 2_001).unwrap());
    assert!(!m.is_guest_only(&hood.roster_member, NOW).unwrap());
}

#[test]
fn family_answers_from_users_and_has_no_guests() {
    let store = store(DatasetKind::Home);
    let founder = [0x11; PUBKEY_SIZE];
    let helper = [0x12; PUBKEY_SIZE];
    let stranger = [0x13; PUBKEY_SIZE];
    store
        .user_register_with_role(&founder, "founder", HouseholdMemberRole::Founder)
        .unwrap();
    store
        .user_register_with_role(&helper, "helper", HouseholdMemberRole::User)
        .unwrap();
    store
        .connection()
        .execute(
            "UPDATE users SET membership_kind = 'helper' WHERE username = 'helper'",
            [],
        )
        .unwrap();
    let m = store.membership();
    assert_eq!(m.founder().unwrap(), Some(founder));
    // A helper runs the house like a parent.
    assert!(m.is_parent_class(&helper).unwrap());
    // An unknown key has no role, rather than defaulting to User.
    assert_eq!(m.role(&stranger).unwrap(), None);
    // Registered but no trusted device: a member, not enrolled.
    assert!(m.is_member(&founder).unwrap());
    assert!(!m.is_enrolled(&founder, NOW).unwrap());
    assert!(!m.is_active_guest(&stranger, NOW).unwrap());
    assert!(!m.is_member_or_guest(&stranger, NOW).unwrap());
}

#[test]
fn a_storage_failure_is_an_error_not_a_non_member() {
    let hood = hood();
    hood.store
        .connection()
        .execute_batch(
            // A view, so the table's self-healing init can't recreate it.
            "DROP TABLE neighborhood_members;\
             CREATE VIEW neighborhood_members AS SELECT 1 AS x;",
        )
        .unwrap();
    assert!(matches!(
        hood.store.membership().is_member(&[0x77; PUBKEY_SIZE]),
        Err(Error::Sqlite(_))
    ));
    let home = store(DatasetKind::Home);
    home.connection().execute_batch("DROP TABLE users").unwrap();
    assert!(matches!(
        home.membership().is_member(&[0x77; PUBKEY_SIZE]),
        Err(Error::Sqlite(_))
    ));
}
