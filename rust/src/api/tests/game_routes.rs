//! What a phone gets from `/games` and `/game-chat`, pinned before the
//! game code left `api.rs` and `store.rs`.

use super::*;
use crate::proto::{Envelope, GameChat, GameRecord};

fn body(resp: &Response) -> serde_json::Value {
    serde_json::from_slice(&resp.body).unwrap()
}

fn get(state: &ApiState, who: &GroupTestMember, path: &str, query: &str) -> (u16, serde_json::Value) {
    let resp = handle_request(state, &signed_get(who, path, query));
    (resp.status, body(&resp))
}

fn record(actor: &GroupTestMember, game: u8, seq: u64, players: &[&GroupTestMember], payload: &[u8]) -> Envelope {
    let record = GameRecord {
        game_id: vec![game; 16],
        seq,
        kind: if seq == 0 { "setout" } else { "move" }.to_string(),
        game_kind: if seq == 0 { "checkers" } else { "" }.to_string(),
        actor_member_pubkey: Vec::new(),
        actor_device_pubkey: Vec::new(),
        players: players.iter().map(|p| p.member_pk.to_vec()).collect(),
        payload: payload.to_vec(),
        created_at: now_epoch() + seq,
        signature: Vec::new(),
    };
    crate::games::build_game_record_envelope(&actor.ks, "phone", &record).unwrap()
}

fn line(actor: &GroupTestMember, game: u8, id: u8, created_at: u64, text: &str) -> Envelope {
    let chat = GameChat {
        game_id: vec![game; 16],
        chat_id: vec![id; 16],
        actor_member_pubkey: Vec::new(),
        actor_device_pubkey: Vec::new(),
        created_at,
        text: text.to_string(),
        signature: Vec::new(),
    };
    crate::games::build_game_chat_envelope(&actor.ks, "phone", &chat).unwrap()
}

/// Two games set out, the later id first, and one move in the first.
fn table(home: &ApiState, alice: &GroupTestMember, bob: &GroupTestMember) {
    for envelope in [
        record(alice, 2, 0, &[alice, bob], b""),
        record(bob, 1, 0, &[bob, alice], b"\x01\xff"),
        record(alice, 1, 1, &[], b"\x0a"),
    ] {
        let resp = submit_content(home, alice_or_bob(&envelope, alice, bob), &envelope);
        assert_eq!(resp.status, 202, "{}", String::from_utf8_lossy(&resp.body));
    }
}

fn alice_or_bob<'a>(envelope: &Envelope, alice: &'a GroupTestMember, bob: &'a GroupTestMember) -> &'a GroupTestMember {
    let record = GameRecord::decode(envelope.payload_ciphertext.as_slice()).unwrap();
    if record.actor_member_pubkey == alice.member_pk { alice } else { bob }
}

#[test]
fn every_game_record_by_game_then_seq() {
    let home = empty_state();
    let alice = group_test_member(&home, "Alice");
    let bob = group_test_member(&home, "Bob");
    assert_eq!(get(&home, &alice, "/games", ""), (200, json!({ "records": [], "count": 0 })));
    table(&home, &alice, &bob);

    let (status, got) = get(&home, &bob, "/games", "");
    assert_eq!((status, &got["count"]), (200, &json!(3)));
    let stored = home.store.lock().unwrap().game_records_all().unwrap();
    let expected = |i: usize, game: u8, seq: u64, actor: &GroupTestMember, players: &[&GroupTestMember], payload: &str| {
        json!({
            "game_id": hex_encode(&[game; 16]),
            "seq": seq,
            "kind": if seq == 0 { "setout" } else { "move" },
            "game_kind": if seq == 0 { "checkers" } else { "" },
            "actor_member_pubkey": hex_encode(&actor.member_pk),
            "actor_device_pubkey": hex_encode(&stored[i].actor_device_pubkey),
            "players": players.iter().map(|p| hex_encode(&p.member_pk)).collect::<Vec<_>>(),
            "payload": payload,
            "created_at": stored[i].created_at,
        })
    };
    assert_eq!(
        got["records"],
        json!([
            expected(0, 1, 0, &bob, &[&bob, &alice], "01ff"),
            expected(1, 1, 1, &alice, &[], "0a"),
            expected(2, 2, 0, &alice, &[&alice, &bob], ""),
        ])
    );
}

#[test]
fn the_chat_beside_one_game_oldest_first() {
    let home = empty_state();
    let alice = group_test_member(&home, "Alice");
    let bob = group_test_member(&home, "Bob");
    let now = now_epoch();
    for (who, envelope) in [
        (&alice, line(&alice, 1, 9, now - 5, "second")),
        (&bob, line(&bob, 1, 3, now - 9, "first")),
        (&bob, line(&bob, 2, 4, now - 7, "other game")),
    ] {
        assert_eq!(submit_content(&home, who, &envelope).status, 202);
    }
    let said = |who: &GroupTestMember, id: u8, at: u64, text: &str| {
        json!({
            "chat_id": hex_encode(&[id; 16]),
            "member_pubkey": hex_encode(&who.member_pk),
            "text": text,
            "created_at": at,
        })
    };
    let (first, second) = (said(&bob, 3, now - 9, "first"), said(&alice, 9, now - 5, "second"));
    let game = format!("game={}", hex_encode(&[1; 16]));
    assert_eq!(
        get(&home, &bob, "/game-chat", &game),
        (200, json!({ "lines": [first, second], "count": 2 }))
    );
    assert_eq!(
        get(&home, &bob, "/game-chat", &format!("{game}&since={}", now - 9)),
        (200, json!({ "lines": [second], "count": 1 }))
    );
    for (query, why) in [
        ("", "Missing or invalid game"),
        ("game=zz", "Missing or invalid game"),
        ("game=0101", "Missing or invalid game"),
        (&format!("{game}&since=soon"), "Invalid since"),
    ] {
        let (status, got) = get(&home, &bob, "/game-chat", query);
        assert_eq!((status, got["error"].as_str()), (400, Some(why)), "{query}");
    }
}

#[test]
fn only_enrolled_members_read_games_and_only_with_get() {
    let home = empty_state();
    let alice = group_test_member(&home, "Alice");
    let elsewhere = empty_state();
    let stranger = group_test_member(&elsewhere, "Stranger");
    for path in ["/games", "/game-chat"] {
        let (status, _) = get(&home, &stranger, path, "");
        assert_eq!(status, 401, "{path}");
        let mut post = signed_get(&alice, path, "");
        post.method = "POST".to_string();
        assert_eq!(handle_request(&home, &post).status, 405, "{path}");
    }
}

/// Regression (submit-chain-double-lock): chain-check + save must be
/// atomic under the one store lock. Two (here: eight, over four games)
/// concurrent submits carrying the same next seq must not both land:
/// exactly one is accepted, the rest get the chain refusal, and the
/// chain afterwards holds setout + exactly one move. On the old split
/// (check under one lock acquisition, save under a second) every
/// thread could pass `check_chain` before any of them saved, so this
/// failed with several accepted.
#[test]
fn concurrent_submits_with_the_same_seq_only_one_lands() {
    use crate::content::routes::{Submitted, submit_envelope};
    let home = empty_state();
    let alice = group_test_member(&home, "Alice");
    let bob = group_test_member(&home, "Bob");
    for game in [21u8, 22, 23, 24] {
        let setout = record(&alice, game, 0, &[&alice, &bob], b"");
        assert!(
            matches!(submit_envelope(&home, &alice.member_pk, &setout), Ok(Submitted::Accepted)),
            "game {game} setout"
        );
        // Eight distinct envelopes (distinct payloads, alternating the
        // two players as actor), all claiming seq 1.
        let moves: Vec<([u8; 32], Envelope)> = (0..8u8)
            .map(|i| {
                let actor = if i % 2 == 0 { &alice } else { &bob };
                (actor.member_pk, record(actor, game, 1, &[], &[i]))
            })
            .collect();
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(moves.len()));
        let results: Vec<(u16, String)> = std::thread::scope(|scope| {
            let handles: Vec<_> = moves
                .iter()
                .map(|(requester, envelope)| {
                    let barrier = barrier.clone();
                    let state = home.clone();
                    scope.spawn(move || {
                        barrier.wait();
                        match submit_envelope(&state, requester, envelope) {
                            Ok(Submitted::Accepted) => (202, "accepted".to_string()),
                            Ok(Submitted::Duplicate) => (202, "duplicate".to_string()),
                            Err(resp) => (
                                resp.status,
                                String::from_utf8_lossy(&resp.body).into_owned(),
                            ),
                        }
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let accepted = results.iter().filter(|(_, s)| s == "accepted").count();
        assert_eq!(accepted, 1, "game {game}: only one seq-1 move may land, got {results:?}");
        for (status, text) in results.iter().filter(|(_, s)| s != "accepted") {
            assert_eq!(*status, 400, "game {game}: loser must be the chain refusal, got {text}");
            assert!(
                text.contains("Record seq is not the next chain position"),
                "game {game}: loser must keep the identical chain refusal, got {text}"
            );
        }
        let store = home.store.lock().unwrap();
        assert_eq!(store.game_chain_len(&[game; 16]).unwrap(), 2, "game {game}");
        assert_eq!(
            store.game_records_all().unwrap().iter().filter(|r| r.game_id == vec![game; 16]).count(),
            2,
            "game {game}: setout + exactly one move stored"
        );
    }
}

/// A broken table is an error, never an empty game room.
#[test]
fn a_store_failure_is_not_an_empty_list() {
    let home = empty_state();
    let alice = group_test_member(&home, "Alice");
    home.store
        .lock()
        .unwrap()
        .connection()
        .execute_batch("DROP TABLE game_records; DROP TABLE game_chats;")
        .unwrap();
    let game = format!("game={}", hex_encode(&[1; 16]));
    for (path, query) in [("/games", ""), ("/game-chat", game.as_str())] {
        let (status, got) = get(&home, &alice, path, query);
        assert_eq!((status, got["error"].as_str()), (500, Some("Store error")), "{path}");
    }
}
