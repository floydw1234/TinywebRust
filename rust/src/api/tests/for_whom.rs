//! Records that name who they are for, or that later ones replace, are not
//! handed to the whole family by the general listing.

use super::*;
use crate::proto::MissedCallNote;

fn listed(state: &ApiState, member: &GroupTestMember, content_type: u32) -> usize {
    let query = format!("for={}&content_type={content_type}&limit=200", hex_encode(&member.member_pk));
    let resp = handle_request(state, &signed_get(member, "/content/recent", &query));
    assert_eq!(resp.status, 200);
    serde_json::from_slice::<serde_json::Value>(&resp.body).unwrap()["count"].as_u64().unwrap() as usize
}

fn leave_note(state: &ApiState, caller: &GroupTestMember, callee: &GroupTestMember, voice: &[u8]) {
    let note = MissedCallNote {
        call_id: Sha256::digest(voice)[..16].to_vec(),
        callee_member_pubkey: callee.member_pk.to_vec(),
        created_at: now_epoch(),
        voice_blob_id: Sha256::digest(voice).to_vec(),
        voice_duration_seconds: 4,
        voice_format: "m4a".to_string(),
        ..Default::default()
    };
    let envelope = crate::missed::build_missed_note_envelope(&caller.ks, "phone", &note).unwrap();
    assert_eq!(submit_content(state, caller, &envelope).status, 202);
}

#[test]
fn a_voice_message_is_for_the_two_people_of_the_call() {
    let (state, mom, kid) = blob_state("voice-for-one");
    let friend = group_test_member(&state, "Friend");
    let fetch = |who: &GroupTestMember, bytes: &[u8]| {
        get_blob(&state, who, &hex_encode(&<[u8; 32]>::from(Sha256::digest(bytes)))).status
    };
    let share = |who: &GroupTestMember, bytes: &[u8]| {
        assert_eq!(submit_blob(&state, who, &blob_announcement(who, bytes, now_epoch(), false)).status, 202);
        assert_eq!(put_blob(&state, who, &hex_encode(&<[u8; 32]>::from(Sha256::digest(bytes))), bytes).status, 200);
    };
    share(&mom, b"call me back");
    leave_note(&state, &mom, &kid, b"call me back");
    assert_eq!([&mom, &kid, &friend].map(|who| fetch(who, b"call me back")), [200, 200, 404]);
    let who_called = crate::missed::CONTENT_MISSED_CALL_NOTE;
    assert_eq!(listed(&state, &friend, who_called), 0);
    let mine = handle_request(&state, &signed_get(&kid, "/missed-notes", ""));
    assert_eq!(serde_json::from_slice::<serde_json::Value>(&mine.body).unwrap()["count"], 1);

    // Naming someone else's picture in a note does not hide it.
    share(&mom, b"a picture on the wall");
    leave_note(&state, &friend, &friend, b"a picture on the wall");
    assert_eq!([&mom, &kid, &friend].map(|who| fetch(who, b"a picture on the wall")), [200, 200, 200]);
}

#[test]
fn where_someone_was_is_not_kept_for_the_others_to_read() {
    let state = empty_state();
    let kid = group_test_member(&state, "Kid");
    let friend = group_test_member(&state, "Friend");
    let now = now_epoch();
    for (at, off) in [(now - 20, false), (now - 10, false), (now, true)] {
        let place = sample_location(1.0, 2.0, 5.0, off, at);
        assert_eq!(submit_content(&state, &kid, &build_location_for(&kid, &place)).status, 202);
    }
    assert_eq!(listed(&state, &friend, crate::locations::CONTENT_MEMBER_LOCATION), 0);
    assert_eq!(list_locations(&state, &friend).1["count"], 0, "sharing is off");
}
