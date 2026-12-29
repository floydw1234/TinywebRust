//! Chats that are kept for good: read a page at a time, back to the
//! first message, with the keys of groups kept as long, on an old phone,
//! one that restarted and one that is new.

use super::*;
use crate::proto::{MessageHeader, MessageRecipientKeyWrap, SavedGroupKey};
use crate::sessions::build_share_envelope;
use crate::sessions::saved::CONTENT_SAVED_GROUP_KEY;
use crate::sync::hex_decode;
use crate::validation::sha256;
use std::collections::BTreeSet;

const DAY: u64 = 86_400;
const GROUP: [u8; 16] = [0x6A; 16];
const SESSION: [u8; 16] = [0x51; 16];

/// Puts a message in the store as it lay there since `timestamp`.
fn put(state: &ApiState, from: &GroupTestMember, to: &[&GroupTestMember], group: Option<&[u8; 16]>, timestamp: u64, text: &str) {
    let msg = Message {
        header: Some(MessageHeader {
            version: 1,
            timestamp,
            sender_pubkey: from.member_pk.to_vec(),
            recipients_pubkey: to.iter().map(|m| m.member_pk.to_vec()).collect(),
            group_id: group.map(|g| g.to_vec()).unwrap_or_default(),
        }),
        payload_nonce: vec![9; 24],
        ephemeral_pubkey: vec![if group.is_none() { 8 } else { 0 }; 32],
        payload_ciphertext: text.as_bytes().to_vec(),
        keywraps: if group.is_some() { Vec::new() } else {
            to.iter().map(|m| MessageRecipientKeyWrap { recipient_pubkey: m.member_pk.to_vec(), key_nonce: vec![7; 24], wrapped_key: vec![6; 48] }).collect()
        },
        signature: sha256(text.as_bytes()).repeat(2),
        session_id: group.map(|_| SESSION.to_vec()).unwrap_or_default(),
        ..Default::default()
    };
    state.store.lock().unwrap().message_store_save(&msg, timestamp + 7 * DAY).unwrap();
}

fn texts(list: &MessageList) -> Vec<String> {
    list.messages.iter().map(|m| String::from_utf8(m.payload_ciphertext.clone()).unwrap()).collect()
}

fn get(state: &ApiState, who: &GroupTestMember, path: &str, query: &str) -> Response {
    handle_request(state, &signed_get(who, path, query))
}

fn list(state: &ApiState, who: &GroupTestMember, path: &str, query: &str) -> MessageList {
    let resp = get(state, who, path, query);
    assert_eq!(resp.status, 200, "{path}?{query}: {}", String::from_utf8_lossy(&resp.body));
    MessageList::decode(resp.body.as_slice()).unwrap()
}

/// Scrolls up from the newest message to the first: every page.
fn whole_chat(state: &ApiState, who: &GroupTestMember, path: &str, query: &str, limit: u32) -> Vec<Vec<String>> {
    let mut pages = Vec::new();
    let mut before = String::new();
    loop {
        let page = list(state, who, path, &format!("{query}&limit={limit}&before={before}"));
        pages.push(texts(&page));
        if page.older.is_empty() {
            return pages;
        }
        before = page.older;
        assert!(pages.len() < 1000, "never reaches the beginning");
    }
}

fn direct(a: &GroupTestMember, b: &GroupTestMember) -> String {
    format!("user={}&with={}", hex_encode(&a.member_pk), hex_encode(&b.member_pk))
}

fn in_group(a: &GroupTestMember) -> String {
    format!("user={}&group={}", hex_encode(&a.member_pk), hex_encode(&GROUP))
}

#[test]
fn a_chat_of_years_is_read_page_by_page_to_its_first_message() {
    let state = empty_state();
    let (a, b, c) = (group_test_member(&state, "A"), group_test_member(&state, "B"), group_test_member(&state, "C"));
    let start = now_epoch() - 3 * 365 * DAY;
    let mut said = Vec::new();
    for i in 0..95u64 {
        // Many in one second, as when a phone sends what it had queued.
        let (from, to) = if i % 3 == 0 { (&b, &a) } else { (&a, &b) };
        put(&state, from, &[to, from], None, start + (i / 20) * 200 * DAY, &format!("m{i}"));
        said.push(format!("m{i}"));
        put(&state, &c, &[&a, &c], None, start + i * DAY, &format!("other chat {i}"));
        put(&state, &b, &[&a, &b, &c], Some(&GROUP), start + i * DAY, &format!("group {i}"));
    }
    said.reverse();
    for limit in [7, 20, 94, 95, 200] {
        let pages = whole_chat(&state, &a, "/messages/conversation", &direct(&a, &b), limit);
        assert!(pages.iter().rev().skip(1).all(|p| p.len() == limit as usize), "only the last page is short");
        assert!(!pages.last().unwrap().is_empty(), "never an empty page at the end");
        assert_eq!(pages.concat(), said, "pages of {limit}");
    }
    assert_eq!(whole_chat(&state, &b, "/messages/conversation", &direct(&b, &a), 30).concat(), said, "the other one has the same chat");
}

#[test]
fn a_message_that_comes_in_while_scrolling_moves_nothing() {
    let state = empty_state();
    let (a, b) = (group_test_member(&state, "A"), group_test_member(&state, "B"));
    let then = now_epoch() - 400 * DAY;
    for i in 0..10u64 {
        put(&state, &a, &[&b, &a], None, then + i, &format!("m{i}"));
    }
    let first = list(&state, &a, "/messages/conversation", &format!("{}&limit=4", direct(&a, &b)));
    assert_eq!(texts(&first), ["m9", "m8", "m7", "m6"]);
    put(&state, &b, &[&a, &b], None, now_epoch(), "just now");
    let second = list(&state, &a, "/messages/conversation", &format!("{}&limit=4&before={}", direct(&a, &b), first.older));
    assert_eq!(texts(&second), ["m5", "m4", "m3", "m2"]);
}

#[test]
fn a_page_that_is_asked_for_wrongly_is_refused() {
    let state = empty_state();
    let (a, b) = (group_test_member(&state, "A"), group_test_member(&state, "B"));
    for bad in ["12", "x.y", "5.-1", "-5.1", "99999999999999999999.1"] {
        let resp = get(&state, &a, "/messages/conversation", &format!("{}&before={bad}", direct(&a, &b)));
        assert_eq!(resp.status, 400, "before={bad}");
        let resp = get(&state, &a, "/messages/group", &format!("{}&before={bad}", in_group(&a)));
        assert_eq!(resp.status, 400, "before={bad}");
    }
    for bad in ["", "abcd", "zz"] {
        let resp = get(&state, &a, "/messages/group", &format!("user={}&group={bad}", hex_encode(&a.member_pk)));
        assert_eq!(resp.status, 400, "group={bad}");
    }
}

/// An app that knows nothing of pages gets what it always got: the
/// newest of the chat, and one field more, which it does not read.
#[test]
fn an_older_app_reads_a_chat_as_before() {
    let state = empty_state();
    let (a, b) = (group_test_member(&state, "A"), group_test_member(&state, "B"));
    for i in 0..130u64 {
        put(&state, &a, &[&b, &a], None, now_epoch() - 1000 + i, &format!("m{i}"));
    }
    let newest = |n: usize| (130 - n..130).rev().map(|i| format!("m{i}")).collect::<Vec<_>>();
    let all = list(&state, &a, "/messages/conversation", &direct(&a, &b));
    assert_eq!(texts(&all), newest(100));
    assert_eq!(all.total_count, 100);
    let user = hex_encode(&a.member_pk);
    assert_eq!(texts(&list(&state, &a, "/messages/recent", &format!("user={user}&limit=20"))), newest(20));
    assert_eq!(texts(&list(&state, &a, "/messages/recent", &format!("user={user}&limit=1000"))), newest(130));
}

#[test]
fn a_group_is_read_to_its_beginning_however_much_is_said_elsewhere() {
    let state = empty_state();
    let (a, b, c) = (group_test_member(&state, "A"), group_test_member(&state, "B"), group_test_member(&state, "C"));
    let start = now_epoch() - 700 * DAY;
    let mut said = Vec::new();
    for i in 0..40u64 {
        let from = [&a, &b, &c][i as usize % 3];
        put(&state, from, &[&a, &b, &c], Some(&GROUP), start + i * DAY, &format!("g{i}"));
        said.push(format!("g{i}"));
    }
    for i in 0..300u64 {
        put(&state, &b, &[&a, &b], None, now_epoch() - 300 + i, &format!("chatter {i}"));
        put(&state, &b, &[&a, &b, &c], Some(&[0x6B; 16]), now_epoch() - 300 + i, &format!("another group {i}"));
    }
    said.reverse();
    for reader in [&a, &b, &c] {
        assert_eq!(whole_chat(&state, reader, "/messages/group", &in_group(reader), 9).concat(), said);
    }
}

/// As since the first group: someone who joins later is not given what
/// was said before, and nobody reads a group they are not in.
#[test]
fn a_group_page_holds_only_what_was_said_to_the_one_who_asks() {
    let state = empty_state();
    let (a, b, late, never) = (group_test_member(&state, "A"), group_test_member(&state, "B"), group_test_member(&state, "Late"), group_test_member(&state, "Never"));
    let start = now_epoch() - 100 * DAY;
    for i in 0..10u64 {
        put(&state, &a, &[&a, &b], Some(&GROUP), start + i, &format!("before {i}"));
    }
    for i in 0..5u64 {
        put(&state, &b, &[&a, &b, &late], Some(&GROUP), start + DAY + i, &format!("after {i}"));
    }
    let seen = whole_chat(&state, &late, "/messages/group", &in_group(&late), 3).concat();
    assert_eq!(seen, ["after 4", "after 3", "after 2", "after 1", "after 0"]);
    assert_eq!(whole_chat(&state, &never, "/messages/group", &in_group(&never), 3).concat(), Vec::<String>::new());
    let resp = get(&state, &never, "/messages/group", &in_group(&a));
    assert_eq!(resp.status, 403, "in someone else's name");
}

#[test]
fn a_quiet_chat_stays_on_the_list_and_shows_its_last_message() {
    let state = empty_state();
    let (a, busy, quiet) = (group_test_member(&state, "A"), group_test_member(&state, "Busy"), group_test_member(&state, "Quiet"));
    let long_ago = now_epoch() - 500 * DAY;
    put(&state, &quiet, &[&a, &quiet], None, long_ago - 5, "older");
    put(&state, &a, &[&quiet, &a], None, long_ago, "last to quiet");
    let group = group_id_of(&create_group(&state, &a, "Trip", &[&quiet, &busy]).1).0;
    put(&state, &quiet, &[&a, &quiet, &busy], Some(&group), long_ago, "last in the group");
    for i in 0..1200u64 {
        put(&state, &busy, &[&a, &busy], None, now_epoch() - 1200 + i, &format!("b{i}"));
    }
    let user = hex_encode(&a.member_pk);
    let resp = get(&state, &a, "/messages/conversations", &format!("user={user}"));
    assert_eq!(resp.status, 200);
    let chats = crate::proto::ConversationList::decode(resp.body.as_slice()).unwrap();
    let with: Vec<_> = chats.conversations.iter().map(|c| c.partner_pubkey.clone()).collect();
    assert_eq!(with, [busy.member_pk.to_vec(), quiet.member_pk.to_vec()]);

    let newest = texts(&list(&state, &a, "/messages/recent", &format!("user={user}&limit=3&each_chat=1")));
    let newest: BTreeSet<&str> = newest.iter().map(String::as_str).collect();
    assert_eq!(newest, BTreeSet::from(["b1199", "b1198", "b1197", "last to quiet", "last in the group"]));
}

fn share_at(from: &GroupTestMember, to: &GroupTestMember, session: &[u8; 16], at: u64) -> Envelope {
    build_share_envelope(&from.ks, "phone", &to.member_pk, &to.device_pk, &GROUP, session, &[0x42; 32], at).unwrap()
}

fn shares(state: &ApiState, phone: &GroupTestMember, more: &str) -> Vec<Envelope> {
    let resp = get(state, phone, "/content/recent", &format!("for={}&content_type=25{more}", hex_encode(&phone.device_pk)));
    assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
    let body: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    body["envelopes"].as_array().unwrap().iter().map(|e| Envelope::decode(hex_decode(e["envelope"].as_str().unwrap()).unwrap().as_slice()).unwrap()).collect()
}

/// A key of a year ago is there for the phone it was given to, though
/// the envelope it came in is long gone.
#[test]
fn group_keys_are_given_out_as_long_as_there_are_messages() {
    let state = empty_state();
    let (a, b, c) = (group_test_member(&state, "A"), group_test_member(&state, "B"), group_test_member(&state, "C"));
    let store = state.store.lock().unwrap();
    for i in 0..120u8 {
        store.conn.execute(
            "INSERT INTO group_key_shares (session_id, group_id, sender_member_pubkey, sender_device_pubkey, recipient_member_pubkey, recipient_device_pubkey, envelope, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            rusqlite::params![&[i; 16][..], &GROUP[..], &a.member_pk[..], &a.device_pk[..], &b.member_pk[..], &b.device_pk[..], share_at(&a, &b, &[i; 16], now_epoch() - 400 * DAY + u64::from(i)).encode_to_vec(), 0],
        ).unwrap();
    }
    let sessions = |found: Vec<Envelope>| -> Vec<u8> {
        found.iter().map(|e| crate::proto::GroupKeyShare::decode(e.payload_ciphertext.as_slice()).unwrap().session_id[0]).collect()
    };
    assert_eq!(sessions(store.shares_for_phone(&b.device_pk, None, 3).unwrap()), [119, 118, 117], "the newest first");
    let two = [vec![4u8; 16], vec![77u8; 16], vec![200u8; 16]];
    assert_eq!(sessions(store.shares_for_phone(&b.device_pk, Some(&two), 100).unwrap()), [77, 4], "just what was asked for");
    assert!(store.shares_for_phone(&c.device_pk, None, 100).unwrap().is_empty(), "nobody else's phone");
}

/// What a phone saves of a key it holds from message `start` on.
fn saved(owner: &GroupTestMember, sender: &GroupTestMember, session: &[u8; 16], start: u64) -> Envelope {
    let (ephemeral, wrap) = crate::encryption::wrap_key_for_recipient(&owner.member_pk, &[0x42; 32]).unwrap();
    let record = SavedGroupKey {
        group_id: GROUP.to_vec(),
        session_id: session.to_vec(),
        sender_member_pubkey: sender.member_pk.to_vec(),
        sender_device_pubkey: sender.device_pk.to_vec(),
        start_index: start,
        wrapped_key_hash: sha256(&wrap.wrapped_key).to_vec(),
        earlier: if start == 0 { Vec::new() } else { vec![1; 40 + 32 * start as usize] },
    };
    signed_by(owner, Envelope {
        header: Some(crate::proto::EnvelopeHeader {
            version: 1,
            content_type: CONTENT_SAVED_GROUP_KEY,
            timestamp: now_epoch(),
            sender_pubkey: owner.member_pk.to_vec(),
            recipients_pubkey: vec![owner.member_pk.to_vec()],
            group_id: GROUP.to_vec(),
            ..Default::default()
        }),
        payload_nonce: vec![0; 24],
        payload_ciphertext: record.encode_to_vec(),
        ephemeral_pubkey: ephemeral,
        keywraps: vec![wrap],
        ..Default::default()
    })
}

fn signed_by(owner: &GroupTestMember, mut envelope: Envelope) -> Envelope {
    let digest = crate::validation::compute_envelope_signing_digest(&envelope).unwrap();
    envelope.signature = owner.signing.sign(&digest).to_bytes().to_vec();
    envelope
}

fn keys_of(state: &ApiState, who: &GroupTestMember, sessions: &str) -> Vec<Envelope> {
    let resp = get(state, who, "/groups/keys", &format!("sessions={sessions}"));
    assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
    let body: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    body["keys"].as_array().unwrap().iter().map(|k| Envelope::decode(hex_decode(k["envelope"].as_str().unwrap()).unwrap().as_slice()).unwrap()).collect()
}

#[test]
fn a_new_phone_opens_the_groups_its_person_was_in() {
    let state = empty_state();
    let (a, b, c) = (group_test_member(&state, "A"), group_test_member(&state, "B"), group_test_member(&state, "C"));
    assert_eq!(submit_content(&state, &a, &share_at(&a, &b, &SESSION, now_epoch())).status, 202);

    // B's phone was given it, and A's phone made it: both may save it.
    assert_eq!(submit_content(&state, &b, &saved(&b, &a, &SESSION, 0)).status, 202);
    assert_eq!(submit_content(&state, &a, &saved(&a, &a, &SESSION, 0)).status, 202);
    let named = format!("{},{}", hex_encode(&SESSION), hex_encode(&[0x99; 16]));
    for owner in [&a, &b] {
        let [kept] = keys_of(&state, owner, &named).try_into().unwrap();
        let key = crate::encryption::unwrap_wrapped_key(&kept.ephemeral_pubkey, &kept.keywraps[0], owner.ks.member_keystore()).unwrap();
        assert_eq!(key, [0x42; 32]);
    }
    assert!(keys_of(&state, &c, &named).is_empty(), "nobody is told of another's keys");
    assert_eq!(get(&state, &b, "/groups/keys", "").status, 400);
    assert_eq!(get(&state, &b, "/groups/keys", "sessions=abcd").status, 400);
}

#[test]
fn a_saved_key_is_the_persons_own_and_only_grows() {
    let state = empty_state();
    let (a, b, c) = (group_test_member(&state, "A"), group_test_member(&state, "B"), group_test_member(&state, "C"));
    assert_eq!(submit_content(&state, &a, &share_at(&a, &b, &SESSION, now_epoch())).status, 202);
    let start = |state: &ApiState| {
        let [kept] = keys_of(state, &b, &hex_encode(&SESSION)).try_into().unwrap();
        SavedGroupKey::decode(kept.payload_ciphertext.as_slice()).unwrap().start_index
    };

    assert_eq!(submit_content(&state, &c, &saved(&c, &a, &SESSION, 0)).status, 403, "never given to C");
    assert_eq!(submit_content(&state, &b, &saved(&b, &a, &SESSION, 4)).status, 202);
    assert_eq!(start(&state), 4);
    assert_eq!(submit_content(&state, &b, &saved(&b, &a, &SESSION, 4)).status, 409, "saved already");
    assert_eq!(submit_content(&state, &b, &saved(&b, &a, &SESSION, 9)).status, 409, "opens less");
    assert_eq!(submit_content(&state, &b, &saved(&b, &a, &SESSION, 2)).status, 202, "opens more");
    assert_eq!(start(&state), 2);

    // The key wrap is outside the envelope's own signature; the record
    // names it, so it cannot be swapped on the way.
    let mut swapped = saved(&b, &a, &SESSION, 0);
    swapped.keywraps[0].wrapped_key[0] ^= 1;
    assert_eq!(submit_content(&state, &b, &swapped).status, 403);
    let mut for_another = saved(&b, &a, &SESSION, 0);
    for_another.header.as_mut().unwrap().recipients_pubkey = vec![c.member_pk.to_vec()];
    assert_eq!(submit_content(&state, &b, &signed_by(&b, for_another)).status, 403);
    let mut short = saved(&b, &a, &SESSION, 1);
    let mut record = SavedGroupKey::decode(short.payload_ciphertext.as_slice()).unwrap();
    record.earlier.pop();
    short.payload_ciphertext = record.encode_to_vec();
    assert_eq!(submit_content(&state, &b, &signed_by(&b, short)).status, 403);
    assert_eq!(start(&state), 2);
}

/// The phones ask for keys the way they always did.
#[test]
fn an_older_app_still_gets_its_group_keys() {
    let state = empty_state();
    let (a, b) = (group_test_member(&state, "A"), group_test_member(&state, "B"));
    assert_eq!(submit_content(&state, &a, &share_at(&a, &b, &SESSION, now_epoch())).status, 202);
    assert_eq!(shares(&state, &b, "").len(), 1);
    assert_eq!(shares(&state, &b, &format!("&sessions={}", hex_encode(&SESSION))).len(), 1);
    assert_eq!(shares(&state, &b, &format!("&sessions={}", hex_encode(&[1; 16]))).len(), 0);
}

#[test]
fn nothing_that_was_said_is_cleaned_up() {
    let state = empty_state();
    let (a, b) = (group_test_member(&state, "A"), group_test_member(&state, "B"));
    put(&state, &a, &[&b, &a], None, now_epoch() - 900 * DAY, "long ago");
    put(&state, &a, &[&b, &a], Some(&GROUP), now_epoch() - 900 * DAY, "long ago in the group");
    let store = state.store.lock().unwrap();
    store.gossip_store_cleanup(now_epoch()).unwrap();
    store.gossip_store_cleanup(now_epoch() + 5000 * DAY).unwrap();
    assert_eq!(store.message_store_all_digests().unwrap().len(), 2);
}
