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

/// One content type whose only submit rules are "the record is sound"
/// and "it is your own", with the sentences for breaking each.
struct Simple {
    name: &'static str,
    /// A sound record by this member; each call makes a new one.
    good: Box<dyn Fn(&GroupTestMember) -> Envelope>,
    /// A signed record that breaks one of the type's rules.
    bad: Box<dyn Fn(&GroupTestMember) -> Envelope>,
    bad_answer: String,
    passed_on_error: String,
    not_yours: &'static str,
    held: Box<dyn Fn(&Store) -> usize>,
}

/// `envelope` with another payload, signed again by its device.
fn with_payload(member: &GroupTestMember, mut envelope: Envelope, payload: Vec<u8>) -> Envelope {
    let secret = member.ks.device_keystore("phone").unwrap().get_private_key().unwrap();
    let device = SigningKey::from_keypair_bytes(&secret).unwrap();
    envelope.payload_ciphertext = payload;
    let digest = crate::validation::compute_envelope_signing_digest(&envelope).unwrap();
    envelope.signature = device.sign(&digest).to_bytes().to_vec();
    envelope
}

const SESSION: [u8; 16] = [0x53; 16];
const PHOTO: [u8; 32] = [0x50; 32];

fn tv(member: &GroupTestMember, status: &str, at: u64) -> Envelope {
    let state = crate::proto::TvState {
        item_id: vec![7; 16],
        status: status.to_string(),
        position_seconds: 0,
        stamped_at: at,
        remote_member_pubkey: Vec::new(),
        remote_device_pubkey: Vec::new(),
        session_id: SESSION.to_vec(),
        updated_at: at,
        actor_member_pubkey: Vec::new(),
        actor_device_pubkey: Vec::new(),
        signature: Vec::new(),
        playback_rate: 1.0,
    };
    crate::tv::build_tv_state_envelope(&member.ks, "phone", &state).unwrap()
}

fn seat(member: &GroupTestMember, session: &[u8]) -> Envelope {
    let seat = crate::proto::CouchSeat {
        session_id: session.to_vec(),
        seated: true,
        updated_at: now_epoch(),
        actor_member_pubkey: Vec::new(),
        actor_device_pubkey: Vec::new(),
        signature: Vec::new(),
    };
    crate::tv::build_couch_seat_envelope(&member.ks, "phone", &seat).unwrap()
}

fn couch_line(member: &GroupTestMember, kind: &str) -> Envelope {
    let line = crate::proto::CouchChat {
        session_id: SESSION.to_vec(),
        message_id: random_bytes::<16>(),
        kind: kind.to_string(),
        text: "hello".to_string(),
        created_at: now_epoch(),
        actor_member_pubkey: Vec::new(),
        actor_device_pubkey: Vec::new(),
        signature: Vec::new(),
    };
    crate::tv::build_couch_chat_envelope(&member.ks, "phone", &line).unwrap()
}

fn missed_call(member: &GroupTestMember, callee: &[u8; 32], call_id: Vec<u8>) -> Envelope {
    let note = crate::proto::MissedCallNote {
        call_id,
        caller_member_pubkey: Vec::new(),
        caller_device_pubkey: Vec::new(),
        callee_member_pubkey: callee.to_vec(),
        created_at: now_epoch(),
        voice_blob_id: Vec::new(),
        voice_duration_seconds: 0,
        voice_format: String::new(),
        signature: Vec::new(),
    };
    crate::missed::build_missed_note_envelope(&member.ks, "phone", &note).unwrap()
}

fn comment(member: &GroupTestMember) -> Envelope {
    let id = random_bytes::<16>().try_into().unwrap();
    crate::photocomments::build_photo_comment_envelope(&member.ks, "phone", PHOTO, id, "nice", now_epoch())
        .unwrap()
}

fn photo_post(member: &GroupTestMember, photo: [u8; 32]) -> Envelope {
    crate::photoposts::build_photo_post_envelope(&member.ks, "phone", photo, "us", now_epoch()).unwrap()
}

/// Alice's photo, on the box and not yet on the wall.
fn add_photo(state: &ApiState, owner: &GroupTestMember) {
    let photo = crate::proto::BlobAnnouncement {
        blob_id: PHOTO.to_vec(),
        size: 10,
        kind: "photo".to_string(),
        filename: "us.jpg".to_string(),
        sender_member_pubkey: owner.member_pk.to_vec(),
        sender_device_pubkey: owner.device_pk.to_vec(),
        created_at: now_epoch(),
        updated_at: now_epoch(),
        deleted: false,
        group_id: Vec::new(),
        session_id: Vec::new(),
        key_wraps: vec![crate::proto::BlobKeyWrap {
            recipient_member_pubkey: owner.member_pk.to_vec(),
            recipient_device_pubkey: owner.device_pk.to_vec(),
            ephemeral_pubkey: owner.device_pk.to_vec(),
            key_nonce: vec![7; 24],
            wrapped_key: vec![6; 48],
        }],
        signature: Vec::new(),
        actor_member_pubkey: Vec::new(),
        actor_device_pubkey: Vec::new(),
        library: false,
    };
    let envelope = crate::blobs::build_blob_envelope(&owner.ks, "phone", &photo).unwrap();
    assert_eq!(submit_content(state, owner, &envelope).status, 202);
}

fn simple_types(alice: &GroupTestMember, bob: &GroupTestMember) -> Vec<Simple> {
    let callee = bob.member_pk;
    let alice_pk = alice.member_pk;
    let broken = |title: &str, name: &str, why: &str| {
        (format!("{title} rejected: malformed: {why}"), format!("{name} rejected: malformed: {why}"))
    };
    let mut types = Vec::new();
    let mut add = |name, good, bad, broken: (String, String), not_yours, held| {
        types.push(Simple {
            name,
            good,
            bad,
            bad_answer: broken.0,
            passed_on_error: broken.1,
            not_yours,
            held,
        })
    };
    add(
        "tv state",
        Box::new(|m: &GroupTestMember| tv(m, "playing", now_epoch())) as Box<dyn Fn(&GroupTestMember) -> Envelope>,
        Box::new(|m: &GroupTestMember| tv(m, "loud", now_epoch())) as Box<dyn Fn(&GroupTestMember) -> Envelope>,
        broken("TV state", "tv state", "status is not playing|paused|off"),
        "TV state actor must be the requesting member",
        Box::new(|s: &Store| s.tv_state_get().unwrap().iter().count()) as Box<dyn Fn(&Store) -> usize>,
    );
    add(
        "couch seat",
        Box::new(|m| seat(m, &SESSION)),
        Box::new(|m| seat(m, b"short")),
        broken("Couch seat", "couch seat", "session_id is not 16 bytes"),
        "Couch seat actor must be the requesting member",
        Box::new(|s| s.couch_seats_current(&SESSION, now_epoch()).unwrap().len()),
    );
    add(
        "couch chat",
        Box::new(|m| couch_line(m, "text")),
        Box::new(|m| couch_line(m, "shout")),
        broken("Couch chat", "couch chat", "kind is not text|remote_request"),
        "Couch chat actor must be the requesting member",
        Box::new(|s| s.couch_chat_list(&SESSION, 0).unwrap().len()),
    );
    add(
        "missed-call note",
        Box::new(move |m| missed_call(m, &callee, random_bytes::<16>())),
        Box::new(move |m| missed_call(m, &callee, vec![1])),
        broken("Missed-call note", "missed-call note", "call_id is not 16 bytes"),
        "Missed-call note caller must be the requesting member",
        Box::new(move |s| s.missed_notes_for_callee(&callee, 0).unwrap().len()),
    );
    add(
        "photo comment",
        Box::new(comment),
        Box::new(|m| with_payload(m, comment(m), b"{}".to_vec())),
        broken("Photo comment", "photo comment", "comment missing photo field"),
        "Photo comment actor must be the requesting member",
        Box::new(|s| s.photo_comments_for_blob(&PHOTO, 0).unwrap().len()),
    );
    add(
        "photo post",
        // Only a photo's owner may put it on the wall.
        Box::new(move |m| {
            assert_eq!(m.member_pk, alice_pk);
            photo_post(m, PHOTO)
        }),
        Box::new(|m| photo_post(m, [9; 32])),
        broken("Photo post", "photo post", &format!("blob {} not found", hex_encode(&[9; 32]))),
        "Photo post poster must be the requesting member",
        Box::new(|s| s.photo_posts_list().unwrap().len()),
    );
    types
}

#[test]
fn simple_types_refuse_broken_and_borrowed_records() {
    let home = empty_state();
    let alice = group_test_member(&home, "Alice");
    let bob = group_test_member(&home, "Bob");
    add_photo(&home, &alice);
    for ty in simple_types(&alice, &bob) {
        let before = stored_envelopes(&home);
        assert_eq!(answer(&home, &alice, &(ty.bad)(&alice)), refused(403, &ty.bad_answer), "{}", ty.name);
        assert_eq!(answer(&home, &bob, &(ty.good)(&alice)), refused(403, ty.not_yours), "{}", ty.name);
        assert_eq!(stored_envelopes(&home), before, "{}: a refused record is not stored", ty.name);
        assert_eq!(answer(&home, &alice, &(ty.good)(&alice)), refused(202, ""), "{}", ty.name);
        assert_eq!(stored_envelopes(&home), before + 1, "{}", ty.name);
        assert_eq!((ty.held)(&home.store.lock().unwrap()), 1, "{}", ty.name);
    }
}

#[test]
fn simple_types_are_checked_when_passed_on_by_a_box() {
    let home = empty_state();
    let alice = group_test_member(&home, "Alice");
    let bob = group_test_member(&home, "Bob");
    add_photo(&home, &alice);
    let mut service = crate::gossip::GossipService::new(0, None, None);
    let pipeline = service.attach_ingest(home.store.clone(), home.validation_config.clone(), None);
    for ty in simple_types(&alice, &bob) {
        let before = stored_envelopes(&home);
        let error = pipeline.ingest_envelope(&(ty.bad)(&alice), None).unwrap_err().to_string();
        assert!(error.ends_with(&ty.passed_on_error), "{}: {error}", ty.name);
        assert_eq!(stored_envelopes(&home), before, "{}: a refused record is not stored", ty.name);
        pipeline.ingest_envelope(&(ty.good)(&alice), None).unwrap();
        assert_eq!((ty.held)(&home.store.lock().unwrap()), 1, "{}", ty.name);
    }
}

/// A refusal that comes from a permission rule keeps its code, so the
/// phone can explain it in place.
#[test]
fn taking_the_remote_without_leave_is_refused_with_its_code() {
    let home = empty_state();
    let alice = group_test_member(&home, "Alice");
    let bob = group_test_member(&home, "Bob");
    let now = now_epoch();
    assert_eq!(answer(&home, &alice, &tv(&alice, "playing", now)), refused(202, ""));
    let resp = submit_content(&home, &bob, &tv(&bob, "paused", now + 1));
    let body: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!((resp.status, body), (403, json!({
        "error": "Only the remote holder or a parent may control the TV while it is on",
        "code": "parent_only",
    })));
}
