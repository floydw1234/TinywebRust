//! Where a box says it is, and who may change that.

use super::*;

use crate::boxaddress::{BoxAddress, Places, BOX_HEADER};
use crate::family::tables::HouseholdMemberRole;

const LOCAL: &str = "https://tinyweb-1a2b3c4d5e6f.local:8000";

struct Home {
    router: DatasetRouter,
    state: ApiState,
    key: SigningKey,
}

impl Home {
    fn new() -> Self {
        let key = test_box_key();
        let state = empty_state();
        let address = BoxAddress::load(state.store.clone(), Some(LOCAL.to_string())).unwrap();
        let on_box = |state: ApiState| {
            state
                .with_box_address(address.clone())
                .with_tls_cert_sha256(Some("9".repeat(64)))
                .with_node_identity("node_01".to_string(), 8000, 9000, Some(key.verifying_key().to_bytes()))
                .with_node_signing_key(Some(key.clone()))
        };
        let state = on_box(state);
        let router = DatasetRouter::new(state.clone())
            .with_dataset("hood", on_box(empty_state()).with_neighborhood(true))
            .with_dataset("guests", on_box(empty_state()));
        Home { router, state, key }
    }

    fn said(&self) -> serde_json::Value {
        let resp = self.router.handle(&bare_request("GET", "/box/address"));
        assert_eq!(resp.status, 200);
        serde_json::from_slice(&resp.body).unwrap()
    }

    fn set(&self, who: &GroupTestMember, prefix: &str, body: serde_json::Value) -> (u16, serde_json::Value) {
        let req = signed_request_with_body(
            &who.signing, &who.member_pk, "POST", "/box/address", "", now_epoch(), body.to_string().as_bytes());
        let resp = self.router.handle(&prefixed(req, prefix));
        (resp.status, serde_json::from_slice(&resp.body).unwrap())
    }
}

/// What a phone checks before it believes an answer.
fn proven(said: &serde_json::Value, box_key: &[u8; 32]) -> bool {
    let text = |key: &str| said[key].as_str().map(str::to_string);
    let places = Places {
        box_key: *box_key,
        address: text("address"),
        local: text("local"),
        tls_cert_sha256: hex_decode_32(&text("tls_cert_sha256").unwrap()).unwrap(),
        updated_at: said["updated_at"].as_u64().unwrap(),
    };
    let signature = hex_decode(&text("signature").unwrap()).unwrap();
    let key = ed25519_dalek::VerifyingKey::from_bytes(box_key).unwrap();
    key.verify_strict(&places.digest(), &ed25519_dalek::Signature::from_slice(&signature).unwrap()).is_ok()
}

#[test]
fn anyone_can_ask_a_box_where_it_is_and_check_that_it_said_so() {
    let home = Home::new();
    let mut said = home.said();
    let key = home.key.verifying_key().to_bytes();
    assert_eq!(said["box_key"], hex_encode(&key));
    assert_eq!(said["address"], serde_json::Value::Null);
    assert_eq!(said["local"], LOCAL);
    assert!(proven(&said, &key));
    said["local"] = json!("https://tinyweb-1a2b3c4d5e6f.local:8001");
    assert!(!proven(&said, &key), "a changed answer must not pass");
}

#[test]
fn every_answer_names_the_box() {
    let home = Home::new();
    let key = hex_encode(&home.key.verifying_key().to_bytes());
    for (method, path) in [
        ("GET", "/box/address"), ("GET", "/health"), ("GET", "/no/such/thing"), ("GET", "/messages/recent"),
        ("GET", "/d/hood/health"), ("GET", "/d/nowhere/health"), ("OPTIONS", "/health"), ("GET", "/join"),
    ] {
        let resp = home.router.handle(&bare_request(method, path));
        let named: Vec<_> = resp.extra_headers.iter().filter(|(name, _)| name == BOX_HEADER).collect();
        assert_eq!(named.len(), 1, "{method} {path}");
        assert_eq!(named[0].1, key, "{method} {path}");
    }
}

#[test]
fn only_the_founder_moves_the_family() {
    let home = Home::new();
    let founder = p5_member(&home.state, "Founder", HouseholdMemberRole::Founder);
    let parent = p5_member(&home.state, "Parent", HouseholdMemberRole::SuperUser);
    let kid = p5_member(&home.state, "Kid", HouseholdMemberRole::User);
    let there = json!({ "address": "https://Johnsons.example/" });

    for who in [&parent, &kid] {
        let (status, body) = home.set(who, "", there.clone());
        assert_eq!((status, body["code"].as_str()), (403, Some("founder_only")));
    }
    let mut unsigned = bare_request("POST", "/box/address");
    unsigned.body = there.to_string().into_bytes();
    assert_eq!(home.router.handle(&unsigned).status, 401);
    assert_eq!(home.said()["address"], serde_json::Value::Null);

    let before = home.said()["updated_at"].as_u64().unwrap();
    let (status, body) = home.set(&founder, "", there);
    assert_eq!((status, body["address"].as_str()), (200, Some("https://johnsons.example")));
    assert!(proven(&body, &home.key.verifying_key().to_bytes()));
    assert!(body["updated_at"].as_u64().unwrap() > before);
    assert_eq!(home.said(), body, "every phone reads the same");

    for bad in [json!({}), json!({ "address": 7 }), json!({ "address": "http://johnsons.example" }), json!({ "address": "" })] {
        assert_eq!(home.set(&founder, "", bad).0, 400);
    }
    assert_eq!(home.said(), body);
    assert_eq!(home.set(&founder, "", json!({ "address": null })).1["address"], serde_json::Value::Null);
}

#[test]
fn a_neighborhood_or_a_guest_family_has_no_say_in_it() {
    let home = Home::new();
    let guests = home.router.dataset_state("guests").unwrap();
    let guest = p5_member(&guests, "Guest", HouseholdMemberRole::Founder);
    let there = json!({ "address": "https://elsewhere.example" });
    assert_eq!(home.set(&guest, "/d/guests", there.clone()).0, 403);
    assert_eq!(home.set(&guest, "/d/hood", there).0, 404);
    assert_eq!(home.router.handle(&bare_request("GET", "/d/hood/box/address")).status, 404);
    assert_eq!(home.said()["address"], serde_json::Value::Null);
}

#[test]
fn the_neighbors_hear_of_a_familys_new_address() {
    let now = now_epoch();
    let (a, b, _c) = street("address", now);
    let address = BoxAddress::load(b.router.primary().store.clone(), None).unwrap();
    let hood = b.hood().with_box_address(address.clone());
    b.router.unregister_dataset("hood");
    assert!(b.router.register_dataset("hood", hood));

    crate::neighborhood::boxes::tell_neighbors(&b.hood());
    assert_eq!(a.knows(&b).as_deref(), Some(b.address.as_str()), "nothing set, nothing changes");

    address.set(Some("https://bakers.example".into())).unwrap();
    crate::neighborhood::boxes::tell_neighbors(&b.hood());
    let known = a.hood().store.lock().unwrap().neighborhood_box_get(&b.node()).unwrap().unwrap();
    assert_eq!((known.at.address.as_str(), known.at.api_port), ("bakers.example", 443));
    assert_eq!(known.at.tls_cert_sha256, None, "a public name has a certificate of its own");
    // And it stays so.
    crate::neighborhood::boxes::tell_neighbors(&b.hood());
    let still = a.hood().store.lock().unwrap().neighborhood_box_get(&b.node()).unwrap().unwrap();
    assert_eq!(still, known);
}
