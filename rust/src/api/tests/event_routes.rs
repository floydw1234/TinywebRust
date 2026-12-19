//! What a phone gets when it sends an event, pinned before `/events`
//! stopped keeping its own copy of the checks. The same envelope sent to
//! `/content/submit` is judged the same way.

use super::*;

use crate::proto::Envelope;

const MOVIE_NIGHT: i64 = 4_000_000_000;

fn text(resp: &Response) -> String {
    String::from_utf8(resp.body.clone()).unwrap()
}

/// Both ways in refuse this envelope with these words, and keep nothing.
fn refused_both_ways(state: &ApiState, who: &GroupTestMember, envelope: &Envelope, status: u16, words: &str) {
    let before = held(state);
    for resp in [
        send_event(state, who, "POST", "/events", envelope),
        submit_content(state, who, envelope),
    ] {
        let error = serde_json::from_str::<serde_json::Value>(&text(&resp)).unwrap()["error"].clone();
        assert_eq!((resp.status, error.as_str().unwrap()), (status, words));
    }
    assert_eq!(held(state), before);
}

/// The expiry of every envelope held, oldest first, and of every digest
/// remembered.
fn held(state: &ApiState) -> (Vec<u64>, Vec<u64>) {
    let store = crate::store::lock_store(&state.store);
    let all = |sql: &str| -> Vec<u64> {
        let mut stmt = store.conn.prepare(sql).unwrap();
        let rows = stmt.query_map([], |r| r.get::<_, i64>(0)).unwrap();
        rows.map(|r| r.unwrap() as u64).collect()
    };
    (
        all("SELECT expires_at FROM gossip_envelopes ORDER BY id"),
        all("SELECT expires_at FROM gossip_seen ORDER BY expires_at"),
    )
}

#[test]
fn an_event_is_answered_with_its_record_and_again_as_a_duplicate() {
    let state = empty_state();
    let a = group_test_member(&state, "A");
    let envelope = build_event_for(&a, &sample_event(0xC1, "Movie night", MOVIE_NIGHT, now_epoch()));

    for status in ["accepted", "duplicate"] {
        let resp = send_event(&state, &a, "POST", "/events", &envelope);
        let v: serde_json::Value = serde_json::from_str(&text(&resp)).unwrap();
        assert_eq!((resp.status, v["status"].as_str()), (202, Some(status)));
        assert_eq!(v["event"]["title"], "Movie night");
        assert_eq!(v.as_object().unwrap().len(), 2, "{v}");
    }
    // The other way in knows it too.
    let resp = submit_content(&state, &a, &envelope);
    assert_eq!((resp.status, text(&resp).as_str()), (202, "{\"status\":\"duplicate\"}"));
    assert_eq!(held(&state).0.len(), 1);
}

#[test]
fn an_event_is_kept_until_well_after_it_ends_whichever_way_it_came() {
    let state = empty_state();
    let a = group_test_member(&state, "A");
    let now = now_epoch();
    let far = sample_event(0xC2, "Far off", MOVIE_NIGHT, now);
    let far_2 = sample_event(0xC3, "Far off too", MOVIE_NIGHT, now);
    assert_eq!(send_event(&state, &a, "POST", "/events", &build_event_for(&a, &far)).status, 202);
    assert_eq!(submit_content(&state, &a, &build_event_for(&a, &far_2)).status, 202);

    let until = far.end_unix as u64 + crate::events::EVENT_RETENTION_GRACE_SECONDS;
    assert_eq!(held(&state), (vec![until; 2], vec![until; 2]));
}

#[test]
fn the_same_envelope_is_refused_the_same_way_by_both() {
    let state = empty_state();
    let a = group_test_member(&state, "A");
    let b = group_test_member(&state, "B");
    let now = now_epoch();
    let event = sample_event(0xC4, "Dentist", MOVIE_NIGHT, now);
    let envelope = build_event_for(&a, &event);

    // Somebody else's event.
    refused_both_ways(&state, &b, &envelope, 403, "Event actor must be the requesting member");

    // The envelope's own signature is wrong.
    let mut unsigned = envelope.clone();
    unsigned.signature = vec![0u8; 64];
    refused_both_ways(&state, &a, &unsigned, 400, "invalid signature");

    // Made too long ago.
    let old = build_event_for(&a, &sample_event(0xC5, "Old", MOVIE_NIGHT, 1_000));
    refused_both_ways(&state, &a, &old, 400, "timestamp outside allowed range");

    // Not the creator's to change.
    assert_eq!(send_event(&state, &a, "POST", "/events", &envelope).status, 202);
    let mut change = sample_event(0xC4, "Mine now", MOVIE_NIGHT, now + 5);
    change.created_at = now;
    change.created_by = a.member_pk.to_vec();
    let words = format!(
        "Calendar event rejected: actor not authorized: member={} is neither the creator of event {} nor a recorded parent of member={}",
        hex_encode(&b.member_pk),
        hex_encode(&[0xC4; 16]),
        hex_encode(&a.member_pk),
    );
    refused_both_ways(&state, &b, &build_event_for(&b, &change), 403, &words);

    // Older than what is held.
    let stale = build_event_for(&a, &sample_event(0xC4, "Dentist", MOVIE_NIGHT, now - 5));
    let words = format!(
        "Calendar event rejected: stale event version: event {} version at {} is older than the held version at {now}",
        hex_encode(&[0xC4; 16]),
        now - 5,
    );
    refused_both_ways(&state, &a, &stale, 403, &words);
}

#[test]
fn the_events_route_takes_only_events() {
    let state = empty_state();
    let a = group_test_member(&state, "A");
    let mut other = build_event_for(&a, &sample_event(0xC6, "Lunch", MOVIE_NIGHT, now_epoch()));
    other.header.as_mut().unwrap().content_type = 1;
    let resp = send_event(&state, &a, "POST", "/events", &other);
    assert_eq!((resp.status, text(&resp).as_str()), (400, "{\"error\":\"Not a calendar event envelope\"}"));

    other.header = None;
    let resp = send_event(&state, &a, "POST", "/events", &other);
    assert_eq!((resp.status, text(&resp).as_str()), (400, "{\"error\":\"Invalid envelope\"}"));
    assert!(held(&state).0.is_empty());
}

#[test]
fn a_change_or_deletion_must_name_the_event_in_the_path() {
    let state = empty_state();
    let a = group_test_member(&state, "A");
    let now = now_epoch();
    let envelope = build_event_for(&a, &sample_event(0xC7, "Swim", MOVIE_NIGHT, now));
    let other = format!("/events/{}", hex_encode(&[0xC8; 16]));
    let own = format!("/events/{}", hex_encode(&[0xC7; 16]));
    for (method, path, words) in [
        ("PUT", &other, "Event id mismatch"),
        ("DELETE", &other, "Event id mismatch"),
        ("DELETE", &own, "Not a tombstone version"),
    ] {
        let resp = send_event(&state, &a, method, path, &envelope);
        assert_eq!((resp.status, text(&resp)), (400, format!("{{\"error\":\"{words}\"}}")), "{method} {path}");
    }
    assert!(held(&state).0.is_empty());
}

/// The phone is told when the box could not write its calendar.
#[test]
fn a_calendar_that_cannot_be_written_is_an_error() {
    let state = empty_state();
    let a = group_test_member(&state, "A");
    let now = now_epoch();
    {
        let store = crate::store::lock_store(&state.store);
        store
            .conn
            .execute_batch(
                "CREATE TRIGGER no_events BEFORE INSERT ON events BEGIN SELECT RAISE(ABORT, 'broken'); END;",
            )
            .unwrap();
    }
    let one = build_event_for(&a, &sample_event(0xC9, "One", MOVIE_NIGHT, now));
    let resp = send_event(&state, &a, "POST", "/events", &one);
    assert_eq!((resp.status, text(&resp).as_str()), (500, "{\"error\":\"Projection failed\"}"));
}
