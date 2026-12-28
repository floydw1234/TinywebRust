//! Which phone a request came from (`devices::proof`): what taking a phone
//! off ends, and which apps from before the proof keep working.

use super::*;

use crate::family::tables::HouseholdMemberRole;

/// A second phone of `who`, signed for with their own key.
fn second_phone(state: &ApiState, who: &GroupTestMember, seed: u8) -> SigningKey {
    let phone = SigningKey::from_bytes(&[seed; 32]);
    let cert = crate::identity::create_device_certificate(
        who.ks.member_keystore(),
        &phone.verifying_key().to_bytes(),
        "second phone",
        now_epoch(),
        0,
    )
    .unwrap();
    state.store.lock().unwrap().device_add(&cert, now_epoch()).unwrap();
    phone
}

fn family() -> (ApiState, GroupTestMember, GroupTestMember) {
    let state = empty_state();
    let founder = group_test_member(&state, "Founder");
    let child = group_test_member(&state, "Child");
    state
        .store
        .lock()
        .unwrap()
        .member_role_set(&founder.member_pk, HouseholdMemberRole::Founder, None, now_epoch())
        .unwrap();
    (state, founder, child)
}

/// What an app from before the proof sends.
fn old_app(state: &ApiState, who: &GroupTestMember) -> Response {
    handle_request(state, &signed_get(who, "/groups", ""))
}

fn new_app(state: &ApiState, who: &GroupTestMember, phone: &SigningKey) -> Response {
    handle_request(state, &from_phone(signed_get(who, "/groups", ""), &who.member_pk, phone, ""))
}

fn revoke(state: &ApiState, founder: &GroupTestMember, member: &[u8; 32], phone: &[u8; 32]) -> Response {
    let ts = now_epoch();
    let digest = crate::identity::device_revocation_digest(member, phone, ts, "");
    let mut request = bare_request("POST", "/devices/revoke");
    request.body = json!({
        "member_pubkey": hex_encode(member),
        "device_pubkey": hex_encode(phone),
        "reason": "",
        "founder_member_pubkey": hex_encode(&founder.member_pk),
        "founder_device_pubkey": hex_encode(&founder.device_pk),
        "timestamp": ts,
        "signature": hex_encode(&device_signing(founder).sign(&digest).to_bytes()),
    })
    .to_string()
    .into_bytes();
    handle_request(state, &request)
}

fn error_of(response: &Response) -> String {
    let body: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
    body["error"].as_str().unwrap().to_string()
}

const TAKEN_AWAY: &str = "This phone's access was taken away";
const UPDATE: &str = "Update Tinyweb on this phone to keep using it";

/// Revoke access on someone's only phone: it is out at once, whether its
/// app proves itself or not.
#[test]
fn a_revoked_phone_gets_nothing_with_any_app() {
    let (state, founder, child) = family();
    let phone = device_signing(&child);
    assert_eq!(old_app(&state, &child).status, 200);
    assert_eq!(new_app(&state, &child, &phone).status, 200);

    assert_eq!(revoke(&state, &founder, &child.member_pk, &child.device_pk).status, 200);
    let refused = new_app(&state, &child, &phone);
    assert_eq!((refused.status, error_of(&refused).as_str()), (401, TAKEN_AWAY));
    let refused = old_app(&state, &child);
    assert_eq!((refused.status, error_of(&refused).as_str()), (401, UPDATE));
    assert_eq!(old_app(&state, &founder).status, 200, "nobody else is touched");
}

/// The hole this closes: the person has another phone, so the family still
/// knows them, and the lost phone holds the same person's key.
#[test]
fn a_revoked_phone_cannot_hide_behind_the_persons_other_phone() {
    let (state, founder, child) = family();
    let (lost, kept) = (device_signing(&child), second_phone(&state, &child, 90));
    assert_eq!(new_app(&state, &child, &kept).status, 200);
    assert_eq!(revoke(&state, &founder, &child.member_pk, &child.device_pk).status, 200);

    assert_eq!(new_app(&state, &child, &kept).status, 200);
    assert_eq!(new_app(&state, &child, &lost).status, 401);
    // Leaving the proof out, or proving a phone nobody knows, is no way
    // round it, on a route of any kind.
    let stranger = SigningKey::from_bytes(&[91; 32]);
    for path in ["/locations", "/users", "/groups", "/devices", "/members/backup-key"] {
        assert_eq!(handle_request(&state, &signed_get(&child, path, "")).status, 401, "{path}");
        let request = from_phone(signed_get(&child, path, ""), &child.member_pk, &stranger, "");
        assert_eq!(handle_request(&state, &request).status, 401, "{path}");
    }
    // Nor is making a backup key with the person's key and coming back.
    let backup = SigningKey::from_bytes(&[92; 32]);
    assert_eq!(backup_register(&state, &child, &backup).status, 401);
    assert!(state.store.lock().unwrap().backup_key_get(&child.member_pk).unwrap().is_none());
}

/// Someone who holds the person's key but none of their phones (an old
/// backup file) is out once every phone of theirs proves itself.
#[test]
fn the_persons_key_alone_stops_working_once_all_their_phones_prove_themselves() {
    let (state, _founder, child) = family();
    let (first, second) = (device_signing(&child), second_phone(&state, &child, 90));
    assert_eq!(new_app(&state, &child, &first).status, 200);
    assert_eq!(old_app(&state, &child).status, 200, "the second phone may have the older app");
    assert_eq!(new_app(&state, &child, &second).status, 200);
    assert_eq!(old_app(&state, &child).status, 401, "no phone of theirs leaves it out any more");
}

/// A family that updates its box with phones still on older apps goes on as
/// before, also when a phone was taken off before the update.
#[test]
fn older_apps_keep_working_after_the_box_updates() {
    let (state, founder, child) = family();
    let _kept = second_phone(&state, &child, 90);
    {
        let store = state.store.lock().unwrap();
        store.device_revoke(&child.member_pk, &child.device_pk, now_epoch() - 1000).unwrap();
    }
    for who in [&founder, &child] {
        for _ in 0..3 {
            assert_eq!(old_app(&state, who).status, 200);
        }
    }
}

/// A proof is held to: a wrong or partial one is refused, never treated as
/// an older app, and one made for another dataset is no good here.
#[test]
fn a_proof_that_does_not_hold_is_refused() {
    let (state, _founder, child) = family();
    let phone = device_signing(&child);
    let get = || signed_get(&child, "/groups", "");
    let send = |request: &Request| handle_request(&state, request).status;
    assert_eq!(send(&from_phone(get(), &child.member_pk, &phone, "")), 200);
    // A neighborhood's box passes on what it was sent.
    let mut passed_on = from_phone(get(), &child.member_pk, &phone, "/d/hood");
    assert_eq!(send(&passed_on), 401, "meant for a neighborhood");
    for header in ["x-device-pubkey", "x-device-signature"] {
        passed_on.headers.remove(header);
    }
    assert_eq!(send(&passed_on), 401, "nor with the proof taken out");
    assert_eq!(send(&from_phone(get(), &child.member_pk, &phone, "")), 200);

    let mut other_phone = from_phone(get(), &child.member_pk, &phone, "");
    other_phone.headers.insert("x-device-pubkey".to_string(), hex_encode(&[6; 32]));
    assert_eq!(send(&other_phone), 401);
    for missing in ["x-device-pubkey", "x-device-signature"] {
        let mut partial = from_phone(get(), &child.member_pk, &phone, "");
        partial.headers.remove(missing);
        assert_eq!(send(&partial), 401, "{missing}");
    }
    let mut moved = from_phone(get(), &child.member_pk, &phone, "");
    let another = from_phone(signed_get(&child, "/devices", ""), &child.member_pk, &phone, "");
    moved.headers.insert("x-device-signature".to_string(), another.header("X-Device-Signature").unwrap().to_string());
    assert_eq!(send(&moved), 401, "a proof belongs to one request");
}

/// Will's own lost phone: the founder takes it off from another of theirs,
/// never the one in their hand, and nobody else can.
#[test]
fn the_founder_takes_a_lost_phone_of_their_own_off() {
    let (state, founder, child) = family();
    let lost = second_phone(&state, &founder, 90);
    let lost_pk = lost.verifying_key().to_bytes();
    assert_eq!(new_app(&state, &founder, &lost).status, 200);

    assert_eq!(revoke(&state, &child, &founder.member_pk, &lost_pk).status, 403);
    let refused = revoke(&state, &founder, &founder.member_pk, &founder.device_pk);
    assert_eq!(refused.status, 403);
    assert!(error_of(&refused).contains("the phone you are using"));

    assert_eq!(revoke(&state, &founder, &founder.member_pk, &lost_pk).status, 200);
    assert_eq!(new_app(&state, &founder, &lost).status, 401);
    assert_eq!(new_app(&state, &founder, &device_signing(&founder)).status, 200);
}

/// What the phone left behind goes too: its notices, the films it could
/// play and the computers signed in as that person. The answer says when
/// the last backup was made, which can still bring them back.
#[test]
fn taking_a_phone_off_ends_what_it_started() {
    let (state, founder, child) = family();
    let phone = device_signing(&child);
    assert_eq!(backup_register(&state, &child, &SigningKey::from_bytes(&[92; 32])).status, 200);
    let browser = SigningKey::from_bytes(&[93; 32]).verifying_key().to_bytes();
    {
        let store = state.store.lock().unwrap();
        let now = now_epoch();
        store.push_token_upsert(&child.member_pk, &child.device_pk, "apns", "token", "production", now).unwrap();
        store.stream_token_create(&[1; 32], &child.member_pk, &[2; 32], now, now + 600).unwrap();
        store
            .connection()
            .execute(
                "INSERT INTO web_passes (browser_pubkey, member_pubkey, scope, label, issued_at, expires_at, signature) VALUES (?, ?, 'household', 'Computer', ?, ?, X'00')",
                rusqlite::params![&browser[..], &child.member_pk[..], now as i64, now as i64 + 600],
            )
            .unwrap();
        assert_eq!(store.web_passes_of(&child.member_pk, now).unwrap().len(), 1);
    }
    let made_at = state.store.lock().unwrap().backup_key_get(&child.member_pk).unwrap().unwrap().updated_at;
    let resp = revoke(&state, &founder, &child.member_pk, &phone.verifying_key().to_bytes());
    let said: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!((said["status"].as_str(), said["backup_key_updated_at"].as_u64()), (Some("revoked"), Some(made_at)));
    let store = state.store.lock().unwrap();
    assert!(store.push_tokens_for_member(&child.member_pk).unwrap().is_empty());
    assert!(store.stream_token_get(&[1; 32]).unwrap().is_none());
    assert!(store.web_passes_of(&child.member_pk, now_epoch()).unwrap().is_empty());
}

/// A neighborhood asks the family, so a phone taken off at home is out
/// there too, even when it was the person's only one.
#[test]
fn a_phone_taken_off_at_home_is_out_of_the_neighborhood() {
    let (home, founder, child) = family();
    let mut hood = Store::open_in_memory().unwrap();
    hood.init_schema().unwrap();
    hood.set_dataset_kind(crate::store::DatasetKind::Neighborhood);
    hood.seed_active_member(&founder.member_pk, &founder.member_pk, now_epoch());
    let says = |hood: &Store| {
        let said = home.store.lock().unwrap().family_answer().unwrap();
        hood.family_answered(&founder.member_pk, said);
    };
    says(&hood);
    use crate::devices::proof::PhoneStanding::{Accepted, ProofNeeded, Revoked};
    let now = now_epoch();
    let standing = |hood: &Store, phone| hood.phone_standing(&child.member_pk, phone, now).unwrap();
    assert_eq!([standing(&hood, None), standing(&hood, Some(&child.device_pk))], [Accepted, Accepted]);
    assert_eq!(standing(&hood, None), ProofNeeded, "their one phone proves itself now");

    assert_eq!(revoke(&home, &founder, &child.member_pk, &child.device_pk).status, 200);
    says(&hood);
    assert_eq!([standing(&hood, None), standing(&hood, Some(&child.device_pk))], [ProofNeeded, Revoked]);
}

/// The bytes every app has to sign, so all of them can check theirs.
#[test]
fn phone_proof_digest_known_answers() {
    let digest = compute_request_digest_with_nonce(
        "POST",
        "/messages/submit",
        "",
        "1798490000",
        &[0x11; 32],
        Some(&std::array::from_fn(|i| i as u8)),
        b"hello",
    );
    assert_eq!(hex_encode(&digest), "b22655e8fd17198772d19831182704ade095c2dc0d398c6f56f518efc4ad211e");
    let proof = |dataset: &str| hex_encode(&crate::devices::proof::phone_proof_digest(&digest, &[0x22; 32], dataset));
    assert_eq!(proof(""), "8853845e447237e4c6e7bbac674440eec6c99bfa47a49109440ced5c277c36d9");
    assert_eq!(proof("/d/hood"), "f5ef2a44eea2ed98c65b937c04d9eb85ba6cc9bfaca6eecb0e15b439a84a2da4");
}
