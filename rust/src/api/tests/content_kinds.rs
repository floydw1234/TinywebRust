//! What each content type may do, pinned from the outside: the gates
//! as number lists, and the game rules as the answers a phone gets.
//! These were written against the per-type matches and must not change
//! as types move into `crate::content`.

use super::*;
use crate::proto::{GameChat, GameRecord};
use crate::store::HouseholdMemberRole;

fn types_where(gate: impl Fn(u32) -> bool) -> Vec<u32> {
    (0..=400).filter(|ct| gate(*ct)).collect()
}

#[test]
fn every_gate_admits_the_same_types() {
    assert_eq!(types_where(house_only_content_type), [164, 181, 182]);
    assert_eq!(
        types_where(guest_shared_submit_content_type),
        [25, 35, 162, 163, 165, 176, 180, 184]
    );
    assert_eq!(
        types_where(guest_shared_read_content_type),
        [25, 35, 162, 163, 165, 176, 179, 180, 184]
    );
    assert_eq!(types_where(relay_allows_content_type), [25, 165, 168]);
    assert_eq!(
        types_where(is_broadcast_content_type),
        [
            162, 163, 164, 165, 166, 167, 169, 170, 171, 172, 173, 174, 175, 176, 179, 180, 181,
            182, 184
        ]
    );
    let synced = [
        162, 163, 164, 165, 166, 167, 168, 169, 170, 171, 172, 174, 175, 176, 177, 178, 179, 180,
        181, 182, 184,
    ];
    assert_eq!(types_where(Store::gossip_store_uses_projection_for_sync), synced);

    let store = Store::open_in_memory().unwrap();
    store.init_schema().unwrap();
    let folded = types_where(|ct| store.gossip_ingest_fold_projections_reporting(ct).unwrap());
    let mut expected = synced.to_vec();
    expected.push(183);
    expected.sort();
    assert_eq!(folded, expected);
}

const GAME: [u8; 16] = [0x47; 16];

fn random_bytes<const N: usize>() -> Vec<u8> {
    let mut bytes = [0u8; N];
    getrandom::getrandom(&mut bytes).unwrap();
    bytes.to_vec()
}

fn record(actor: &GroupTestMember, seq: u64, kind: &str, players: &[&GroupTestMember]) -> Envelope {
    let record = GameRecord {
        game_id: GAME.to_vec(),
        seq,
        kind: kind.to_string(),
        game_kind: if kind == "setout" { "checkers".to_string() } else { String::new() },
        actor_member_pubkey: Vec::new(),
        actor_device_pubkey: Vec::new(),
        players: players.iter().map(|p| p.member_pk.to_vec()).collect(),
        // Distinct per call, so no submit is answered as a duplicate.
        payload: random_bytes::<8>(),
        created_at: now_epoch(),
        signature: Vec::new(),
    };
    crate::games::build_game_record_envelope(&actor.ks, "phone", &record).unwrap()
}

fn chat(actor: &GroupTestMember, text: &str) -> Envelope {
    let chat = GameChat {
        game_id: GAME.to_vec(),
        chat_id: random_bytes::<16>(),
        actor_member_pubkey: Vec::new(),
        actor_device_pubkey: Vec::new(),
        created_at: now_epoch(),
        text: text.to_string(),
        signature: Vec::new(),
    };
    crate::games::build_game_chat_envelope(&actor.ks, "phone", &chat).unwrap()
}

/// The status and the sentence the phone shows (empty when accepted).
fn answer(state: &ApiState, sender: &GroupTestMember, envelope: &Envelope) -> (u16, String) {
    let resp = submit_content(state, sender, envelope);
    let body: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    (resp.status, body["error"].as_str().unwrap_or_default().to_string())
}

fn refused(status: u16, message: &str) -> (u16, String) {
    (status, message.to_string())
}

fn stored_envelopes(state: &ApiState) -> usize {
    state.store.lock().unwrap().gossip_store_envelopes_with_digests().unwrap().len()
}

fn game_rules_hold(state: &ApiState, alice: &GroupTestMember, bob: &GroupTestMember, carol: &GroupTestMember) {
    let accepted = refused(202, "");
    assert_eq!(answer(state, alice, &record(alice, 1, "move", &[])), refused(400, "Unknown game"));
    assert_eq!(
        answer(state, alice, &record(bob, 0, "setout", &[alice, bob])),
        refused(403, "Game record actor must be the requesting member")
    );
    assert_eq!(
        answer(state, carol, &record(carol, 0, "setout", &[alice, bob])),
        refused(
            403,
            "Game record rejected: malformed: the member setting out a game must be one of its players"
        )
    );
    assert_eq!(stored_envelopes(state), 0, "a refused record is not stored");

    let setout = record(alice, 0, "setout", &[alice, bob]);
    assert_eq!(answer(state, alice, &setout), accepted);
    assert_eq!(
        answer(state, bob, &record(bob, 0, "setout", &[alice, bob])),
        refused(400, "Game is already set out")
    );
    assert_eq!(
        answer(state, carol, &record(carol, 1, "move", &[])),
        refused(403, "Only the game's players may act in it")
    );
    let wrong_seq = refused(400, "Record seq is not the next chain position");
    assert_eq!(answer(state, bob, &record(bob, 2, "move", &[])), wrong_seq);
    assert_eq!(answer(state, bob, &record(bob, 1, "move", &[])), accepted);
    assert_eq!(answer(state, alice, &record(alice, 1, "move", &[])), wrong_seq);
    assert_eq!(answer(state, alice, &record(alice, 2, "resign", &[])), accepted);

    assert_eq!(
        answer(state, alice, &chat(bob, "hi")),
        refused(403, "Game chat actor must be the requesting member")
    );
    assert_eq!(
        answer(state, alice, &chat(alice, "")),
        refused(403, "Game chat rejected: malformed: chat text is empty or too long")
    );
    // Watching is allowed, so anyone here may talk beside the game.
    assert_eq!(answer(state, carol, &chat(carol, "nice move")), accepted);

    assert_eq!(stored_envelopes(state), 4);
    let store = state.store.lock().unwrap();
    assert_eq!(store.game_chain_len(&GAME).unwrap(), 3);
    assert_eq!(store.game_chats_for_game(&GAME, 0).unwrap().len(), 1);
}

#[test]
fn game_rules_in_a_family() {
    let home = empty_state();
    let alice = group_test_member(&home, "Alice");
    let bob = group_test_member(&home, "Bob");
    let carol = group_test_member(&home, "Carol");
    game_rules_hold(&home, &alice, &bob, &carol);
}

#[test]
fn game_rules_in_a_neighborhood() {
    let hood = empty_state().with_neighborhood(true);
    let alice = p5_member(&hood, "Alice", HouseholdMemberRole::User);
    let bob = p5_member(&hood, "Bob", HouseholdMemberRole::User);
    let carol = p5_member(&hood, "Carol", HouseholdMemberRole::User);
    for member in [&alice, &bob, &carol] {
        seed_hood_family(&hood, &alice.member_pk, &member.member_pk, &[member.member_pk]);
    }
    game_rules_hold(&hood, &alice, &bob, &carol);
}

#[test]
fn games_are_closed_to_guests_and_the_relay() {
    let sc = guest_scenario();
    let (s, knock) = guest_knock(
        &sc.hood,
        &sc.guest,
        &sc.visitor_founder,
        &sc.visitor_founder.member_pk,
        &sc.host_founder.member_pk,
    );
    assert_eq!(s, 200, "knock: {knock}");
    let visit_id = knock["visit_id"].as_str().unwrap().to_string();
    let (s, admitted) = guest_admit(&sc.hood, &sc.host_founder, &sc.guest, &visit_id, None);
    assert_eq!(s, 200, "admit: {admitted}");
    let guests = refused(403, "Guests may only use shared spaces");
    let setout = record(&sc.guest, 0, "setout", &[&sc.guest, &sc.host_founder]);
    assert_eq!(answer(&sc.hood, &sc.guest, &setout), guests);
    assert_eq!(answer(&sc.hood, &sc.guest, &chat(&sc.guest, "hi")), guests);

    let relay = empty_state().with_dataset_light(true).with_relay_mode(true);
    let alice = group_test_member(&relay, "Alice");
    let bob = group_test_member(&relay, "Bob");
    let sealed_only = refused(403, "relay serves encrypted traffic only");
    assert_eq!(answer(&relay, &alice, &record(&alice, 0, "setout", &[&alice, &bob])), sealed_only);
    assert_eq!(answer(&relay, &alice, &chat(&alice, "hi")), sealed_only);
}

/// Records passed on by another box may arrive in any order, so only
/// the record itself is checked: a forged one is refused unstored.
#[test]
fn game_records_passed_on_by_a_box_are_checked_but_not_for_order() {
    let home = empty_state();
    let alice = group_test_member(&home, "Alice");
    let bob = group_test_member(&home, "Bob");
    let mut service = crate::gossip::GossipService::new(0, None, None);
    let pipeline = service.attach_ingest(home.store.clone(), home.validation_config.clone(), None);

    let mut forged = record(&alice, 0, "setout", &[&alice, &bob]);
    forged.payload_ciphertext = record(&bob, 0, "setout", &[&alice, &bob]).payload_ciphertext;
    assert!(pipeline.ingest_envelope(&forged, None).is_err());
    let empty = pipeline.ingest_envelope(&chat(&alice, ""), None).unwrap_err().to_string();
    assert!(empty.contains("game chat rejected: malformed: chat text is empty"), "{empty}");
    let no_players = pipeline
        .ingest_envelope(&record(&alice, 0, "setout", &[]), None)
        .unwrap_err()
        .to_string();
    assert!(no_players.contains("game record rejected: malformed: setout must seat"), "{no_players}");
    assert_eq!(stored_envelopes(&home), 0);

    pipeline.ingest_envelope(&record(&bob, 1, "move", &[]), None).unwrap();
    pipeline.ingest_envelope(&record(&alice, 0, "setout", &[&alice, &bob]), None).unwrap();
    pipeline.ingest_envelope(&chat(&bob, "hi"), None).unwrap();
    let store = home.store.lock().unwrap();
    assert_eq!(store.game_chain_len(&GAME).unwrap(), 2);
    assert_eq!(store.game_chats_for_game(&GAME, 0).unwrap().len(), 1);
}
