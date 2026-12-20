//! What each content type may do, pinned from the outside: the gates
//! as number lists, and the game rules as the answers a phone gets.
//! These were written against the per-type matches and must not change
//! as types move into `crate::content`.

use super::*;
use crate::proto::{CalendarEvent, Envelope, GameChat, GameRecord};
use crate::family::tables::HouseholdMemberRole;
use crate::content::routes::{
    guest_shared_read_content_type, guest_shared_submit_content_type, house_only_content_type,
    is_broadcast_content_type,
};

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
        refused(403, "Game chat rejected: malformed: chat text is empty")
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
    /// A sound record by this member, given what the box holds; each
    /// call makes a new one.
    good: Box<dyn Fn(&GroupTestMember, &Store) -> Envelope>,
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
const EVENT: [u8; 16] = [0x45; 16];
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

fn reaction(member: &GroupTestMember, target: &str) -> Envelope {
    let reaction = MessageReaction {
        target_id: target.to_string(),
        context: "group-1".to_string(),
        emoji: "👍".to_string(),
        removed: false,
        updated_at: now_epoch(),
        actor_member_pubkey: Vec::new(),
        actor_device_pubkey: Vec::new(),
        signature: Vec::new(),
    };
    crate::reactions::build_reaction_envelope(&member.ks, "phone", &reaction).unwrap()
}

fn location(member: &GroupTestMember, latitude: f64) -> Envelope {
    let location = MemberLocation {
        latitude,
        longitude: 2.0,
        accuracy: 5.0,
        updated_at: now_epoch(),
        actor_member_pubkey: Vec::new(),
        actor_device_pubkey: Vec::new(),
        signature: Vec::new(),
        sharing_off: false,
    };
    crate::locations::build_location_envelope(&member.ks, "phone", &location).unwrap()
}

fn progress(member: &GroupTestMember, item: &[u8]) -> Envelope {
    let progress = crate::proto::WatchProgress {
        item_id: item.to_vec(),
        position_seconds: 5,
        watched: false,
        updated_at: now_epoch(),
        actor_member_pubkey: Vec::new(),
        actor_device_pubkey: Vec::new(),
        signature: Vec::new(),
    };
    crate::watch::build_watch_progress_envelope(&member.ks, "phone", &progress).unwrap()
}

fn group_call_note(member: &GroupTestMember, call_id: &[u8]) -> Envelope {
    let note = crate::proto::GroupCallNote {
        group_id: vec![7; 16],
        group_call_id: call_id.to_vec(),
        kind: "started".to_string(),
        actor_member_pubkey: Vec::new(),
        actor_device_pubkey: Vec::new(),
        created_at: now_epoch(),
        participant_count: 0,
        duration_seconds: 0,
        signature: Vec::new(),
    };
    crate::groupcalls::build_group_call_note_envelope(&member.ks, "phone", &note).unwrap()
}

fn chore(member: &GroupTestMember, kid: &[u8; 32]) -> Envelope {
    let repeat = crate::chores::ChoreRepeat::None;
    crate::chores::build_chore_definition_envelope(&member.ks, "phone", "Dishes", kid, repeat, now_epoch())
        .unwrap()
}

fn chore_delete(member: &GroupTestMember, chore_id: i64) -> Envelope {
    let action = crate::chores::ChoreAction::Delete;
    crate::chores::build_chore_update_envelope(&member.ks, "phone", chore_id, action, now_epoch()).unwrap()
}

fn event(member: &GroupTestMember, title: &str, end: i64) -> Envelope {
    let event = CalendarEvent {
        event_id: EVENT.to_vec(),
        title: title.to_string(),
        notes: String::new(),
        location: String::new(),
        start_unix: end - 60,
        end_unix: end,
        timezone: "UTC".to_string(),
        all_day: false,
        rrule: String::new(),
        created_by: Vec::new(),
        actor_member_pubkey: Vec::new(),
        actor_device_pubkey: Vec::new(),
        created_at: now_epoch(),
        updated_at: now_epoch(),
        deleted: false,
        signature: Vec::new(),
    };
    crate::events::build_event_envelope(&member.ks, "phone", &event).unwrap()
}

fn rsvp(member: &GroupTestMember) -> Envelope {
    crate::rsvp::build_event_rsvp_envelope(&member.ks, "phone", EVENT, "yes", now_epoch()).unwrap()
}

fn announcement(member: &GroupTestMember) -> Envelope {
    crate::intercom::build_house_announcement_envelope(&member.ks, "phone", "Dinner", now_epoch()).unwrap()
}

fn lobby_presence(member: &GroupTestMember) -> Envelope {
    crate::lobby::build_lobby_presence_envelope(&member.ks, "phone", "den", "join", now_epoch()).unwrap()
}

fn lobby_signal(member: &GroupTestMember, to: &([u8; 32], [u8; 32])) -> Envelope {
    let (to_member, to_device) = *to;
    crate::lobby::build_lobby_signal_envelope(
        &member.ks, "phone", "den", to_device, to_member, "offer", "sdp", now_epoch(),
    )
    .unwrap()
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

fn make_parent(state: &ApiState, member: &GroupTestMember) {
    let store = state.store.lock().unwrap();
    store.member_role_set(&member.member_pk, HouseholdMemberRole::SuperUser, None, now_epoch()).unwrap();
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
        Box::new(|m: &GroupTestMember, _: &Store| tv(m, "playing", now_epoch())) as Box<dyn Fn(&GroupTestMember, &Store) -> Envelope>,
        Box::new(|m: &GroupTestMember| tv(m, "loud", now_epoch())) as Box<dyn Fn(&GroupTestMember) -> Envelope>,
        broken("TV state", "tv state", "status is not playing|paused|off"),
        "TV state actor must be the requesting member",
        Box::new(|s: &Store| s.tv_state_get().unwrap().iter().count()) as Box<dyn Fn(&Store) -> usize>,
    );
    add(
        "couch seat",
        Box::new(|m, _| seat(m, &SESSION)),
        Box::new(|m| seat(m, b"short")),
        broken("Couch seat", "couch seat", "session_id is not 16 bytes"),
        "Couch seat actor must be the requesting member",
        Box::new(|s| s.couch_seats_current(&SESSION, now_epoch()).unwrap().len()),
    );
    add(
        "couch chat",
        Box::new(|m, _| couch_line(m, "text")),
        Box::new(|m| couch_line(m, "shout")),
        broken("Couch chat", "couch chat", "kind is not text|remote_request"),
        "Couch chat actor must be the requesting member",
        Box::new(|s| s.couch_chat_list(&SESSION, 0).unwrap().len()),
    );
    add(
        "missed-call note",
        Box::new(move |m, _| missed_call(m, &callee, random_bytes::<16>())),
        Box::new(move |m| missed_call(m, &callee, vec![1])),
        broken("Missed-call note", "missed-call note", "call_id is not 16 bytes"),
        "Missed-call note caller must be the requesting member",
        Box::new(move |s| s.missed_notes_for_callee(&callee, 0).unwrap().len()),
    );
    add(
        "photo comment",
        Box::new(|m, _| comment(m)),
        Box::new(|m| with_payload(m, comment(m), b"{}".to_vec())),
        broken("Photo comment", "photo comment", "comment missing photo field"),
        "Photo comment actor must be the requesting member",
        Box::new(|s| s.photo_comments_for_blob(&PHOTO, 0).unwrap().len()),
    );
    add(
        "photo post",
        // Only a photo's owner may put it on the wall.
        Box::new(move |m, _| {
            assert_eq!(m.member_pk, alice_pk);
            photo_post(m, PHOTO)
        }),
        Box::new(|m| photo_post(m, [9; 32])),
        broken("Photo post", "photo post", &format!("blob {} not found", hex_encode(&[9; 32]))),
        "Photo post poster must be the requesting member",
        Box::new(|s| s.photo_posts_list().unwrap().len()),
    );
    add(
        "message reaction",
        Box::new(|m, _| reaction(m, "msg-1")),
        Box::new(|m| reaction(m, "")),
        broken("Message reaction", "message reaction", "reaction target_id is empty"),
        "Reaction actor must be the requesting member",
        Box::new(|s| s.reactions_for_context("group-1", false).unwrap().len()),
    );
    add(
        "member location",
        Box::new(|m, _| location(m, 1.0)),
        Box::new(|m| location(m, 91.0)),
        broken("Member location", "member location", "latitude is not in -90..=90"),
        "Location actor must be the requesting member",
        Box::new(|s| s.locations_list().unwrap().len()),
    );
    add(
        "watch progress",
        Box::new(|m, _| progress(m, &[7; 16])),
        Box::new(|m| progress(m, b"short")),
        broken("Watch progress", "watch progress", "item_id is not 16 bytes"),
        "Watch progress actor must be the requesting member",
        Box::new(move |s| s.watch_progress_for_member(&alice_pk).unwrap().len()),
    );
    add(
        "group call note",
        Box::new(|m, _| group_call_note(m, &[9; 16])),
        Box::new(|m| group_call_note(m, b"short")),
        broken("Group call note", "group call note", "group_call_id is not 16 bytes"),
        "Group call note actor must be the requesting member",
        // Has no read table: phones read the stored envelopes.
        Box::new(|s| {
            let stored = s.gossip_store_envelopes_with_digests().unwrap();
            stored.iter().filter(|(ct, _, _)| *ct == crate::groupcalls::CONTENT_GROUP_CALL_NOTE).count()
        }),
    );
    add(
        "chore definition",
        Box::new(move |m, _| chore(m, &callee)),
        Box::new(|m| chore(m, &[1; 32])),
        broken("Chore definition", "chore definition", "assigned kid is not a registered member"),
        "Chore definition actor must be the requesting member",
        Box::new(|s| s.chores_list().unwrap().len()),
    );
    // Deletes the chore above, so it leaves none.
    add(
        "chore update",
        Box::new(|m, s| chore_delete(m, s.chores_list().unwrap()[0].chore_id)),
        Box::new(|m| chore_delete(m, 999)),
        broken("Chore update", "chore update", "chore definition does not exist"),
        "Chore update actor must be the requesting member",
        Box::new(|s| s.chores_list().unwrap().is_empty() as usize),
    );
    add(
        "calendar event",
        Box::new(|m, _| event(m, "Picnic", now_epoch() as i64 + 3600)),
        Box::new(|m| event(m, "", now_epoch() as i64 + 3600)),
        broken("Calendar event", "calendar event", "event title is empty"),
        "Event actor must be the requesting member",
        Box::new(|s| s.events_list_range(0, i64::MAX, false).unwrap().len()),
    );
    add(
        "event rsvp",
        Box::new(|m, _| rsvp(m)),
        Box::new(|m| with_payload(m, rsvp(m), b"{}".to_vec())),
        broken("Event RSVP", "event rsvp", "rsvp payload must contain only event and status"),
        "Event RSVP actor must be the requesting member",
        Box::new(|s| s.event_rsvps_for_event(&EVENT).unwrap().len()),
    );
    add(
        "house announcement",
        Box::new(|m, _| announcement(m)),
        Box::new(|m| with_payload(m, announcement(m), b"{}".to_vec())),
        broken("House announcement", "house announcement", "announcement missing text field"),
        "House announcement actor must be the requesting member",
        Box::new(|s| s.house_announcements_list(10).unwrap().len()),
    );
    let bob_phone = (bob.member_pk, bob.device_pk);
    let to_bob = move |kind: &str| crate::proto::CallSignal {
        call_id: vec![3; 16],
        kind: kind.to_string(),
        to_member_pubkey: bob_phone.0.to_vec(),
        to_device_pubkey: bob_phone.1.to_vec(),
        from_member_pubkey: Vec::new(),
        from_device_pubkey: Vec::new(),
        media_fingerprint: "fp".to_string(),
        payload: "sdp".to_string(),
        created_at: now_epoch(),
        signature: Vec::new(),
    };
    add(
        "call signal",
        Box::new(move |m, _| build_call_for(m, &to_bob("invite"))),
        Box::new(move |m| build_call_for(m, &to_bob("shout"))),
        broken("Call signal", "call signal", "kind \"shout\" is not a call signal kind"),
        "Call signal sender must be the requesting member",
        Box::new(move |s| s.call_signals_for_device(&bob_phone.0, &bob_phone.1, 0).unwrap().len()),
    );
    add(
        "lobby presence",
        Box::new(|m, _| lobby_presence(m)),
        Box::new(|m| with_payload(m, lobby_presence(m), b"{}".to_vec())),
        broken("Lobby presence", "lobby presence", "presence missing room field"),
        "Lobby presence actor must be the requesting member",
        Box::new(|s| s.lobby_presence_for_room("den", now_epoch()).unwrap().len()),
    );
    add(
        "lobby signal",
        Box::new(move |m, _| lobby_signal(m, &bob_phone)),
        Box::new(move |m| with_payload(m, lobby_signal(m, &bob_phone), b"{}".to_vec())),
        broken("Lobby signal", "lobby signal", "lobby signal missing room field"),
        "Lobby signal sender must be the requesting member",
        Box::new(move |s| {
            s.lobby_signals_for_device(&bob_phone.0, &bob_phone.1, 0, now_epoch()).unwrap().len()
        }),
    );
    types
}

#[test]
fn simple_types_refuse_broken_and_borrowed_records() {
    let home = empty_state();
    let alice = group_test_member(&home, "Alice");
    let bob = group_test_member(&home, "Bob");
    add_photo(&home, &alice);
    make_parent(&home, &alice);
    make_parent(&home, &bob);
    for ty in simple_types(&alice, &bob) {
        let good = || (ty.good)(&alice, &home.store.lock().unwrap());
        let before = stored_envelopes(&home);
        assert_eq!(answer(&home, &alice, &(ty.bad)(&alice)), refused(403, &ty.bad_answer), "{}", ty.name);
        assert_eq!(answer(&home, &bob, &good()), refused(403, ty.not_yours), "{}", ty.name);
        assert_eq!(stored_envelopes(&home), before, "{}: a refused record is not stored", ty.name);
        assert_eq!(answer(&home, &alice, &good()), refused(202, ""), "{}", ty.name);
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
    make_parent(&home, &alice);
    make_parent(&home, &bob);
    let mut service = crate::gossip::GossipService::new(0, None, None);
    let pipeline = service.attach_ingest(home.store.clone(), home.validation_config.clone(), None);
    for ty in simple_types(&alice, &bob) {
        let good = || (ty.good)(&alice, &home.store.lock().unwrap());
        let before = stored_envelopes(&home);
        let error = pipeline.ingest_envelope(&(ty.bad)(&alice), None).unwrap_err().to_string();
        assert!(error.ends_with(&ty.passed_on_error), "{}: {error}", ty.name);
        assert_eq!(stored_envelopes(&home), before, "{}: a refused record is not stored", ty.name);
        pipeline.ingest_envelope(&good(), None).unwrap();
        assert_eq!((ty.held)(&home.store.lock().unwrap()), 1, "{}", ty.name);
    }
}

/// A refusal that comes from a permission rule keeps its code, so the
/// phone can explain it in place.
#[test]
fn a_permission_refusal_carries_its_code() {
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

    home.store
        .lock()
        .unwrap()
        .parent_link_add(&alice.member_pk, &bob.member_pk)
        .unwrap();
    let parent_only = json!({"error": "Only a parent may manage chores", "code": "parent_only"});
    assert_eq!(submit_chore(&home, &bob, &chore(&bob, &bob.member_pk)), (403, parent_only.clone()));
    assert_eq!(submit_chore(&home, &alice, &chore(&alice, &bob.member_pk)).0, 202);
    let id = home.store.lock().unwrap().chores_list().unwrap()[0].chore_id;
    assert_eq!(submit_chore(&home, &bob, &chore_delete(&bob, id)), (403, parent_only));
}

fn submit_chore(state: &ApiState, sender: &GroupTestMember, envelope: &Envelope) -> (u16, serde_json::Value) {
    let resp = submit_content(state, sender, envelope);
    (resp.status, serde_json::from_slice(&resp.body).unwrap())
}

/// Chores and locations stay in the family.
#[test]
fn house_only_types_are_absent_from_a_neighborhood() {
    let hood = empty_state().with_neighborhood(true);
    let alice = p5_member(&hood, "Alice", HouseholdMemberRole::SuperUser);
    seed_hood_family(&hood, &alice.member_pk, &alice.member_pk, &[alice.member_pk]);
    let absent = refused(404, "Not Found in the neighborhood");
    assert_eq!(answer(&hood, &alice, &location(&alice, 1.0)), absent);
    assert_eq!(answer(&hood, &alice, &chore(&alice, &alice.member_pk)), absent);
    assert_eq!(answer(&hood, &alice, &chore_delete(&alice, 1)), absent);
    assert_eq!(stored_envelopes(&hood), 0);
}

/// Submits `envelope` to a fresh family as Alice, and checks the box
/// keeps it until `until` and no longer.
fn kept_until(build: impl Fn(&GroupTestMember, &GroupTestMember) -> Envelope, until: impl Fn(u64) -> u64) {
    let home = empty_state();
    let alice = group_test_member(&home, "Alice");
    let bob = group_test_member(&home, "Bob");
    let envelope = build(&alice, &bob);
    let made = envelope.header.as_ref().unwrap().timestamp;
    assert_eq!(answer(&home, &alice, &envelope), refused(202, ""));
    home.store.lock().unwrap().gossip_store_cleanup(until(made) - 1).unwrap();
    assert_eq!(stored_envelopes(&home), 1, "kept until then");
    home.store.lock().unwrap().gossip_store_cleanup(until(made)).unwrap();
    assert_eq!(stored_envelopes(&home), 0, "and no longer");
}

#[test]
fn each_type_is_kept_for_its_own_time() {
    const DAY: u64 = 24 * 60 * 60;
    // Most records: the box's message time, 30 days in `empty_state`.
    kept_until(|a, _| reaction(a, "msg-1"), |made| made + 30 * DAY);
    kept_until(|a, b| build_call_for(a, &sample_call_signal(b, "invite", "sdp", now_epoch())), |made| made + 3600);
    kept_until(|a, b| lobby_signal(a, &(b.member_pk, b.device_pk)), |made| made + 600);
    // An event: 30 days after it ends, when that is later.
    let end = now_epoch() + 90 * DAY;
    kept_until(|a, _| event(a, "Trip", end as i64), |_| end + 30 * DAY);
    kept_until(|a, _| event(a, "Past", 1_700_000_000), |made| made + 30 * DAY);
}

#[test]
fn announcements_are_for_parents_at_home_and_founders_in_the_neighborhood() {
    let post = |state: &ApiState, sender: &GroupTestMember, envelope: &Envelope| {
        let resp = submit_content(state, sender, envelope);
        (resp.status, serde_json::from_slice::<serde_json::Value>(&resp.body).unwrap())
    };
    let home = empty_state();
    let alice = group_test_member(&home, "Alice");
    let kid = group_test_member(&home, "Kid");
    home.store.lock().unwrap().parent_link_add(&alice.member_pk, &kid.member_pk).unwrap();
    let parent_only =
        json!({"error": "Only a parent may post a house announcement", "code": "parent_only"});
    assert_eq!(post(&home, &kid, &announcement(&kid)), (403, parent_only.clone()));
    // Standing is asked first, so a broken one gets the same answer.
    let broken = with_payload(&kid, announcement(&kid), b"{}".to_vec());
    assert_eq!(post(&home, &kid, &broken), (403, parent_only));

    let hood = empty_state().with_neighborhood(true);
    let founder = p5_member(&hood, "Founder", HouseholdMemberRole::User);
    let child = p5_member(&hood, "Child", HouseholdMemberRole::User);
    let other = p5_member(&hood, "Other", HouseholdMemberRole::User);
    seed_hood_family(&hood, &founder.member_pk, &founder.member_pk, &[founder.member_pk, child.member_pk]);
    seed_hood_family(&hood, &founder.member_pk, &other.member_pk, &[other.member_pk]);
    let refusal = json!({
        "error": "Only a family's founder can post announcements in the neighborhood",
        "code": "family_founder_only",
    });
    assert_eq!(post(&hood, &child, &announcement(&child)), (403, refusal));
    assert_eq!(post(&hood, &founder, &announcement(&founder)).0, 202);
    // A neighborhood holds no devices to look a sender up by, so a
    // record is taken as the requester's and must be from their phone.
    for borrowed in [announcement(&founder), rsvp(&founder)] {
        let (status, body) = post(&hood, &other, &borrowed);
        let error = body["error"].as_str().unwrap();
        assert_eq!(status, 403);
        assert!(error.contains("rejected: acting device not enrolled/trusted: member="), "{error}");
    }
    assert_eq!(answer(&hood, &child, &rsvp(&child)), refused(202, ""));
}

fn blob(sender: &GroupTestMember, record: &BlobAnnouncement) -> Envelope {
    crate::blobs::build_blob_envelope(&sender.ks, "phone", record).unwrap()
}

#[test]
fn blob_announcements_and_their_files() {
    let (home, alice, bob) = blob_state("kinds-blob");
    let file = b"a photo".to_vec();
    let now = now_epoch();
    let photo = blob_announcement(&alice, &file, now, false);
    let id = hex_encode(&photo.blob_id);

    let mut broken = photo.clone();
    broken.kind = String::new();
    assert_eq!(
        answer(&home, &alice, &blob(&alice, &broken)),
        refused(403, "Blob announcement rejected: malformed: blob kind is empty")
    );
    assert_eq!(
        answer(&home, &bob, &blob(&alice, &photo)),
        refused(403, "Blob actor must be the requesting member")
    );
    assert_eq!(stored_envelopes(&home), 0);
    assert_eq!(answer(&home, &alice, &blob(&alice, &photo)), refused(202, ""));
    assert_eq!(put_blob(&home, &alice, &id, &file).status, 200);

    // Announcing it again keeps the file; deleting it frees the file.
    let mut renamed = blob_announcement(&alice, &file, now + 1, false);
    renamed.filename = "dog.jpg".to_string();
    assert_eq!(answer(&home, &alice, &blob(&alice, &renamed)), refused(202, ""));
    assert!(crate::blobs::blob_has_bytes(&home.blob_dir, &photo.blob_id));
    let gone = blob_announcement(&alice, &file, now + 2, true);
    assert_eq!(answer(&home, &alice, &blob(&alice, &gone)), refused(202, ""));
    assert!(!crate::blobs::blob_has_bytes(&home.blob_dir, &photo.blob_id));
    let _ = std::fs::remove_dir_all(&home.blob_dir);
}

#[test]
fn a_watch_item_needs_its_film_on_the_box() {
    let (home, alice, bob) = blob_state("kinds-watch");
    let file = b"a film".to_vec();
    let now = now_epoch();
    let film = library_announcement(&alice, &file, now);
    let item = |title: &str| {
        let mut item = sample_watch_item(film.blob_id.clone(), now);
        item.title = title.to_string();
        crate::watch::build_watch_item_envelope(&alice.ks, "phone", &item).unwrap()
    };
    assert_eq!(answer(&home, &alice, &blob(&alice, &film)), refused(202, ""));
    let before = stored_envelopes(&home);
    assert_eq!(
        answer(&home, &alice, &item("")),
        refused(403, "Watch item rejected: malformed: title is empty")
    );
    assert_eq!(
        answer(&home, &bob, &item("Film")),
        refused(403, "Watch item actor must be the requesting member")
    );
    assert_eq!(
        answer(&home, &alice, &item("Film")),
        refused(400, "Media blob is not held by this node")
    );
    assert_eq!(stored_envelopes(&home), before);

    // Passed on by another box, it may arrive before its film.
    let mut service = crate::gossip::GossipService::new(0, None, None);
    let pipeline = service.attach_ingest(home.store.clone(), home.validation_config.clone(), None);
    let error = pipeline.ingest_envelope(&item(""), None).unwrap_err().to_string();
    assert!(error.ends_with("watch item rejected: malformed: title is empty"), "{error}");
    let mut broken = film.clone();
    broken.kind = String::new();
    let error = pipeline.ingest_envelope(&blob(&alice, &broken), None).unwrap_err().to_string();
    assert!(error.ends_with("blob announcement rejected: malformed: blob kind is empty"), "{error}");
    pipeline.ingest_envelope(&item("Film"), None).unwrap();
    assert!(home.store.lock().unwrap().watch_item_get(&[7; 16]).unwrap().is_some());

    assert_eq!(put_blob(&home, &alice, &hex_encode(&film.blob_id), &file).status, 200);
    let mut other = sample_watch_item(film.blob_id.clone(), now);
    other.item_id = vec![8; 16];
    let other = crate::watch::build_watch_item_envelope(&alice.ks, "phone", &other).unwrap();
    assert_eq!(answer(&home, &alice, &other), refused(202, ""));
    let _ = std::fs::remove_dir_all(&home.blob_dir);
}

/// The box cannot read metadata, so it checks who sends it and to whom.
#[test]
fn conversation_metadata_comes_from_a_member_of_the_group() {
    let home = empty_state();
    let alice = group_test_member(&home, "Alice");
    let bob = group_test_member(&home, "Bob");
    let carol = group_test_member(&home, "Carol");
    let (status, created) = create_group(&home, &alice, "Us", &[&bob]);
    assert_eq!(status, 200);
    let (group, _) = group_id_of(&created);
    let metadata = |sender: &GroupTestMember, to: &[u8; 32]| {
        let store = home.store.lock().unwrap();
        crate::sessions::build_metadata_envelope(&store, &sender.ks, &group, &[0x31; 16], 0, now_epoch(), to)
            .unwrap()
    };
    let before = stored_envelopes(&home);
    let to_stranger = metadata(&alice, &make_identity(91, 92, "phone", now_epoch()).member_pk);
    assert_eq!(answer(&home, &alice, &to_stranger), refused(403, "Recipient not registered"));
    let outsider = metadata(&carol, &bob.member_pk);
    assert_eq!(answer(&home, &carol, &outsider), refused(403, "Sender is not a group member"));
    let sound = metadata(&alice, &bob.member_pk);
    assert_eq!(
        answer(&home, &bob, &sound),
        refused(403, "Metadata sender must be the requesting member")
    );
    assert_eq!(stored_envelopes(&home), before);
    assert_eq!(answer(&home, &alice, &sound), refused(202, ""));
    assert_eq!(stored_envelopes(&home), before + 1);
}

/// How many shares the box has logged for a session.
fn logged_shares(state: &ApiState, session: &[u8; 16]) -> usize {
    state.store.lock().unwrap().shares_for_session(session).unwrap().len()
}

fn share(sender: &GroupTestMember, to: &GroupTestMember, session: &[u8; 16]) -> Envelope {
    crate::sessions::build_share_envelope(
        &sender.ks, "phone", &to.member_pk, &to.device_pk, &[0x6A; 16], session, &[0x42; 32], now_epoch(),
    )
    .unwrap()
}

#[test]
fn key_shares_between_members() {
    let home = empty_state();
    let alice = group_test_member(&home, "Alice");
    let bob = group_test_member(&home, "Bob");
    let mut stranger = group_test_member(&empty_state(), "Stranger");
    let sound = share(&alice, &bob, &SESSION);
    let garbled = with_payload(&alice, sound.clone(), vec![0xFF; 5]);
    assert_eq!(answer(&home, &alice, &garbled), refused(400, "Invalid share payload"));
    assert_eq!(answer(&home, &bob, &sound), refused(403, "Share sender must be the requesting member"));
    stranger.member_pk = bob.member_pk;
    let (status, why) = answer(&home, &alice, &share(&alice, &stranger, &SESSION));
    assert_eq!(status, 403);
    assert!(why.starts_with("Group key share rejected: "), "{why}");
    assert_eq!(stored_envelopes(&home), 0);
    assert_eq!(logged_shares(&home, &SESSION), 0);

    assert_eq!(answer(&home, &alice, &sound), refused(202, ""));
    assert_eq!(logged_shares(&home, &SESSION), 1);

    // Passed on by another box: checked the same, not logged.
    let mut service = crate::gossip::GossipService::new(0, None, None);
    let pipeline = service.attach_ingest(home.store.clone(), home.validation_config.clone(), None);
    let error = pipeline.ingest_envelope(&garbled, None).unwrap_err().to_string();
    assert!(error.contains("group key share rejected: "), "{error}");
    pipeline.ingest_envelope(&share(&alice, &bob, &[0x54; 16]), None).unwrap();
    assert_eq!(logged_shares(&home, &[0x54; 16]), 0);
    assert_eq!(stored_envelopes(&home), 2);
}

#[test]
fn key_shares_for_the_box_itself() {
    let (armed, founder, kid, reader, _) = box_share_state(Some(true));
    let for_box = |state: &ApiState, sender: &GroupTestMember, session: &[u8; 16]| {
        box_share_for(state, sender, &reader, &[0x6A; 16], session, &[0x42; 32])
    };
    // Accepting one logs it once, and again changes nothing.
    assert_eq!(answer(&armed, &kid, &for_box(&armed, &kid, &SESSION)), refused(202, ""));
    assert_eq!(logged_shares(&armed, &SESSION), 1);
    assert_eq!(answer(&armed, &kid, &for_box(&armed, &kid, &SESSION)), refused(202, ""));
    assert_eq!(logged_shares(&armed, &SESSION), 1);

    assert_eq!(
        answer(&armed, &founder, &for_box(&armed, &founder, &[0x55; 16])),
        refused(403, "Group key share rejected: session owner is not a kid (role user)")
    );
    let level = crate::visibility::tables::VisibilityLevel::RecipientsAndTimes;
    armed
        .store
        .lock()
        .unwrap()
        .visibility_set(&kid.member_pk, level, true, &founder.member_pk, now_epoch())
        .unwrap();
    assert_eq!(
        answer(&armed, &kid, &for_box(&armed, &kid, &[0x56; 16])),
        refused(403, "Group key share rejected: session owner is not at effective Full visibility")
    );

    let mut blind = armed;
    blind.scanner = None;
    assert_eq!(
        answer(&blind, &kid, &for_box(&blind, &kid, &[0x57; 16])),
        refused(403, "Group key share rejected: no scanner available to accept box share")
    );
    let light = blind.with_dataset_light(true);
    assert_eq!(
        answer(&light, &kid, &for_box(&light, &kid, &[0x58; 16])),
        refused(
            403,
            "Group key share rejected: this box runs light for this dataset and does not accept box shares"
        )
    );
    for session in [[0x55; 16], [0x56; 16], [0x57; 16], [0x58; 16]] {
        assert_eq!(logged_shares(&light, &session), 0);
    }
}

/// Flags are made by boxes: one arrives from another box, never from a
/// member.
#[test]
fn monitoring_flags_come_from_boxes_only() {
    let home = empty_state();
    let alice = group_test_member(&home, "Alice");
    let now = now_epoch();
    let mut flag = crate::scanner::FlagRecord {
        flag_id: String::new(),
        child_member: alice.member_pk,
        group_id: Vec::new(),
        sender_member: alice.member_pk,
        message_id: [0xAB; 32],
        category: "bullying".to_string(),
        score: 0.9,
        created_at: now,
    };
    flag.flag_id = crate::scanner::flag_id_for(&flag.message_id, &flag.child_member, &flag.category);
    let secret = alice.ks.device_keystore("phone").unwrap().get_private_key().unwrap();
    let node = SigningKey::from_keypair_bytes(&secret).unwrap();
    let sound = crate::scanner::build_flag_envelope(&node, &flag).unwrap();
    assert_eq!(answer(&home, &alice, &sound), refused(400, "Content type 183 is not accepted here"));
    assert_eq!(stored_envelopes(&home), 0);

    let mut service = crate::gossip::GossipService::new(0, None, None);
    let pipeline = service.attach_ingest(home.store.clone(), home.validation_config.clone(), None);
    let broken = with_payload(&alice, sound.clone(), b"{}".to_vec());
    let error = pipeline.ingest_envelope(&broken, None).unwrap_err().to_string();
    assert!(error.contains("monitoring flag rejected: "), "{error}");
    pipeline.ingest_envelope(&sound, None).unwrap();
    let store = home.store.lock().unwrap();
    assert_eq!(store.monitoring_flags_project_pending().unwrap(), 0, "already folded");
    assert_eq!(store.gossip_store_envelope_digests().unwrap().len(), 1, "and offered to other boxes");
}

#[test]
fn an_unknown_type_is_not_accepted() {
    let home = empty_state();
    let alice = group_test_member(&home, "Alice");
    let mut envelope = reaction(&alice, "msg-1");
    envelope.header.as_mut().unwrap().content_type = 40;
    let payload = envelope.payload_ciphertext.clone();
    let envelope = with_payload(&alice, envelope, payload);
    assert_eq!(answer(&home, &alice, &envelope), refused(400, "Content type 40 is not accepted here"));
}

/// The box alone says how long a text may be, and says so in words the
/// phones show as they are.
#[test]
fn text_over_its_limit_is_refused_in_plain_words() {
    let home = empty_state();
    let alice = group_test_member(&home, "Alice");
    make_parent(&home, &alice);
    add_photo(&home, &alice);
    let json_with = |envelope: Envelope, field: &str, text: &str| {
        let mut payload: serde_json::Value = serde_json::from_slice(&envelope.payload_ciphertext).unwrap();
        payload[field] = json!(text);
        with_payload(&alice, envelope, payload.to_string().into_bytes())
    };
    let couch = |text: &str| {
        let line = crate::proto::CouchChat {
            session_id: SESSION.to_vec(),
            message_id: random_bytes::<16>(),
            kind: "text".to_string(),
            text: text.to_string(),
            created_at: now_epoch(),
            actor_member_pubkey: Vec::new(),
            actor_device_pubkey: Vec::new(),
            signature: Vec::new(),
        };
        crate::tv::build_couch_chat_envelope(&alice.ks, "phone", &line).unwrap()
    };
    type Build<'a> = Box<dyn Fn(&str) -> Envelope + 'a>;
    // What it is called, a text just short enough, and how to send one.
    let texts: [(&str, String, Build); 6] = [
        ("announcement", "é".repeat(500), Box::new(|t| json_with(announcement(&alice), "text", t))),
        ("message", "é".repeat(500), Box::new(couch)),
        ("message", "x".repeat(4_096), Box::new(|t| chat(&alice, t))),
        ("caption", "x".repeat(2_000), Box::new(|t| json_with(photo_post(&alice, PHOTO), "caption", t))),
        ("comment", "x".repeat(4_096), Box::new(|t| json_with(comment(&alice), "text", t))),
        ("chore name", "x".repeat(512), Box::new(|t| json_with(chore(&alice, &alice.member_pk), "title", t))),
    ];
    let mut service = crate::gossip::GossipService::new(0, None, None);
    let pipeline = service.attach_ingest(home.store.clone(), home.validation_config.clone(), None);
    for (what, fits, build) in &texts {
        let sentence = format!("That {what} is too long.");
        let long = build(&format!("{fits}x"));
        let resp = submit_content(&home, &alice, &long);
        let body: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!((resp.status, body), (400, json!({"error": sentence, "code": "too_long"})));
        let passed_on = pipeline.ingest_envelope(&long, None).unwrap_err().to_string();
        assert!(passed_on.ends_with(&sentence), "{what}: {passed_on}");
        // Only the length was wrong: whatever else is said of the
        // shorter one, it is not that.
        let (_, error) = answer(&home, &alice, &build(fits));
        assert_ne!(error, sentence, "{what}");
    }
    assert_eq!(answer(&home, &alice, &texts[0].2(&texts[0].1)), refused(202, ""));
}
