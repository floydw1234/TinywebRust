//! A parent reads a monitored kid's one-on-one chats: who gets a copy,
//! who is told, and that a changed setting holds from the next message.

use super::*;
use crate::family::tables::HouseholdMemberRole;
use crate::proto::{ChatReaders, OversightCopies};
use crate::visibility::tables::VisibilityLevel;

struct Family {
    state: ApiState,
    dad: GroupTestMember,
    mom: GroupTestMember,
    emma: GroupTestMember,
    leo: GroupTestMember,
    aunt: GroupTestMember,
}

/// Dad founded it, Mom is a super user, the others have role `user`.
/// The household switch is on and nobody is monitored yet.
fn family() -> Family {
    let state = empty_state();
    let dad = group_test_member(&state, "Dad");
    let mom = group_test_member(&state, "Mom");
    let emma = group_test_member(&state, "Emma");
    let leo = group_test_member(&state, "Leo");
    let aunt = group_test_member(&state, "Aunt");
    let store = state.store.lock().unwrap();
    store.member_role_set(&mom.member_pk, HouseholdMemberRole::SuperUser, None, now_epoch()).unwrap();
    store.monitoring_set(true, &dad.member_pk, now_epoch()).unwrap();
    drop(store);
    Family { state, dad, mom, emma, leo, aunt }
}

impl Family {
    fn monitor(&self, kid: &GroupTestMember, level: VisibilityLevel, on: bool) {
        let store = self.state.store.lock().unwrap();
        store.visibility_set(&kid.member_pk, level, on, &self.dad.member_pk, now_epoch()).unwrap();
    }

    /// Who reads the chat, as the box tells `asking`.
    fn readers(&self, asking: &GroupTestMember, with: &GroupTestMember) -> ChatReaders {
        self.chat(asking, with).readers.expect("the box says who reads the chat")
    }

    fn chat(&self, asking: &GroupTestMember, with: &GroupTestMember) -> MessageList {
        let query = format!("user={}&with={}", hex_encode(&asking.member_pk), hex_encode(&with.member_pk));
        let resp = handle_request(&self.state, &signed_get(asking, "/messages/conversation", &query));
        assert_eq!(resp.status, 200);
        MessageList::decode(resp.body.as_slice()).unwrap()
    }

    /// Seal and send the way the apps do: for the readers just asked for.
    fn write(&self, from: &GroupTestMember, to: &GroupTestMember, text: &str) -> Message {
        let msg = sealed(from, to, text, Some(&self.readers(from, to)));
        let resp = submit(&self.state, from, &msg);
        assert_eq!(resp.status, 202, "{}", String::from_utf8_lossy(&resp.body));
        msg
    }

    fn monitoring(&self, parent: &GroupTestMember, path: &str, query: &str) -> (u16, serde_json::Value) {
        let resp = handle_request(&self.state, &signed_get(parent, path, query));
        (resp.status, serde_json::from_slice(&resp.body).unwrap())
    }

    /// What a parent's app shows of the kid's chat with `with`: the text,
    /// or `None` for a message they have no copy of.
    fn reads(&self, parent: &GroupTestMember, kid: &GroupTestMember, with: &GroupTestMember) -> Vec<Option<String>> {
        let query = format!("member={}&with={}", hex_encode(&kid.member_pk), hex_encode(&with.member_pk));
        let (status, v) = self.monitoring(parent, "/monitoring/thread", &query);
        assert_eq!(status, 200, "{v}");
        v["messages"].as_array().unwrap().iter().map(|record| open_copy(parent, record)).collect()
    }
}

fn sealed(from: &GroupTestMember, to: &GroupTestMember, text: &str, readers: Option<&ChatReaders>) -> Message {
    let recipients = vec![to.member_pk, from.member_pk];
    let mut for_keys = recipients.clone();
    for reader in readers.iter().flat_map(|r| &r.readers) {
        for_keys.push(reader.pubkey.as_slice().try_into().unwrap());
    }
    let mut msg = Message {
        header: Some(crate::proto::MessageHeader {
            version: 1,
            timestamp: now_epoch(),
            sender_pubkey: from.member_pk.to_vec(),
            recipients_pubkey: recipients.iter().map(|k| k.to_vec()).collect(),
            group_id: Vec::new(),
        }),
        ..Default::default()
    };
    crate::encryption::encrypt_message_payload(text.as_bytes(), &for_keys, &mut msg, from.ks.member_keystore()).unwrap();
    let copies = msg.keywraps.split_off(recipients.len());
    msg.oversight = readers.map(|_| OversightCopies { keywraps: copies });
    let digest = crate::validation::compute_message_signing_digest(&msg).unwrap();
    msg.signature = from.signing.sign(&digest).to_bytes().to_vec();
    msg
}

fn open_copy(parent: &GroupTestMember, record: &serde_json::Value) -> Option<String> {
    let bytes = |v: &serde_json::Value| crate::sync::hex_decode(v.as_str().unwrap()).unwrap();
    let copy = record["reader_copy"].as_object()?;
    let envelope = &record["envelope"];
    let msg = Message {
        payload_nonce: bytes(&envelope["payload_nonce"]),
        ephemeral_pubkey: bytes(&envelope["ephemeral_pubkey"]),
        payload_ciphertext: bytes(&envelope["payload_ciphertext"]),
        keywraps: vec![crate::proto::MessageRecipientKeyWrap {
            recipient_pubkey: parent.member_pk.to_vec(),
            key_nonce: bytes(&copy["key_nonce"]),
            wrapped_key: bytes(&copy["wrapped_key"]),
        }],
        ..Default::default()
    };
    let plain = crate::encryption::decrypt_message_payload(&msg, parent.ks.member_keystore()).unwrap();
    Some(String::from_utf8(plain).unwrap())
}

fn keys(readers: &ChatReaders) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = readers.readers.iter().map(|r| r.pubkey.clone()).collect();
    out.sort();
    out
}

fn sorted(members: &[&GroupTestMember]) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = members.iter().map(|m| m.member_pk.to_vec()).collect();
    out.sort();
    out
}

fn said(texts: &[&str]) -> Vec<Option<String>> {
    texts.iter().map(|t| Some(t.to_string())).collect()
}

#[test]
fn both_parents_read_both_sides_of_a_monitored_kids_chat() {
    let f = family();
    f.monitor(&f.emma, VisibilityLevel::Full, true);
    f.write(&f.emma, &f.aunt, "hi auntie");
    f.write(&f.aunt, &f.emma, "hi Emma");
    for parent in [&f.dad, &f.mom] {
        assert_eq!(f.reads(parent, &f.emma, &f.aunt), said(&["hi auntie", "hi Emma"]));
    }
    let query = format!("member={}", hex_encode(&f.emma.member_pk));
    let (_, v) = f.monitoring(&f.dad, "/monitoring/conversations", &query);
    assert_eq!(v["direct"][0]["with"], hex_encode(&f.aunt.member_pk));
    assert_eq!(v["direct"][0]["message_count"], 2);
    // The feed that search and previews are built from has them too.
    let (_, v) = f.monitoring(&f.mom, "/monitoring/messages", &query);
    let feed = v["messages"].as_array().unwrap();
    assert_eq!(feed.len(), 2);
    assert!(feed.iter().all(|r| r["with"] == hex_encode(&f.aunt.member_pk) && open_copy(&f.mom, r).is_some()));
}

#[test]
fn both_people_in_the_chat_are_told_who_reads_it() {
    let f = family();
    assert!(f.readers(&f.emma, &f.aunt).readers.is_empty(), "nobody, until it is switched on");
    f.monitor(&f.emma, VisibilityLevel::Full, true);
    for (asking, with) in [(&f.emma, &f.aunt), (&f.aunt, &f.emma)] {
        let told = f.readers(asking, with);
        assert_eq!(keys(&told), sorted(&[&f.dad, &f.mom]));
        assert_eq!(told.monitored, vec![f.emma.member_pk.to_vec()]);
        assert!(told.readers.iter().all(|r| !r.is_box));
    }
    // A chat without a monitored kid stays between its two people.
    assert!(f.readers(&f.leo, &f.aunt).readers.is_empty());
    assert!(f.readers(&f.dad, &f.mom).readers.is_empty());
}

#[test]
fn a_chat_with_a_parent_is_read_by_the_other_parent() {
    let f = family();
    f.monitor(&f.emma, VisibilityLevel::Full, true);
    assert_eq!(keys(&f.readers(&f.emma, &f.mom)), sorted(&[&f.dad]));
    f.write(&f.emma, &f.mom, "can I stay up?");
    assert_eq!(f.reads(&f.dad, &f.emma, &f.mom), said(&["can I stay up?"]));
}

#[test]
fn a_chat_between_two_kids_is_read_when_either_is_monitored() {
    let f = family();
    f.monitor(&f.leo, VisibilityLevel::Full, true);
    f.write(&f.emma, &f.leo, "psst");
    assert_eq!(f.reads(&f.mom, &f.leo, &f.emma), said(&["psst"]));
    // Emma herself is not monitored, so her own page stays closed.
    let query = format!("member={}&with={}", hex_encode(&f.emma.member_pk), hex_encode(&f.leo.member_pk));
    assert_eq!(f.monitoring(&f.mom, "/monitoring/thread", &query).0, 403);
}

#[test]
fn switching_on_or_off_holds_from_the_next_message() {
    let f = family();
    f.write(&f.emma, &f.aunt, "before");
    let sealed_before = sealed(&f.emma, &f.aunt, "typed before the switch", Some(&f.readers(&f.emma, &f.aunt)));
    f.monitor(&f.emma, VisibilityLevel::Full, true);
    let resp = submit(&f.state, &f.emma, &sealed_before);
    assert_eq!(resp.status, 409, "sealed for nobody else, but parents read it now");
    assert!(String::from_utf8_lossy(&resp.body).contains("Who can read this chat has changed"));
    f.write(&f.emma, &f.aunt, "during");
    // What was said before stays closed: no copy of it was ever made.
    assert_eq!(f.reads(&f.dad, &f.emma, &f.aunt), vec![None, Some("during".to_string())]);

    let sealed_during = sealed(&f.emma, &f.aunt, "typed while on", Some(&f.readers(&f.emma, &f.aunt)));
    for off in [
        (VisibilityLevel::Full, false),
        (VisibilityLevel::RecipientsAndTimes, true),
        (VisibilityLevel::None, true),
    ] {
        f.monitor(&f.emma, off.0, off.1);
        assert!(f.readers(&f.emma, &f.aunt).readers.is_empty());
        assert_eq!(submit(&f.state, &f.emma, &sealed_during).status, 409, "{off:?}");
    }
    let query = format!("member={}&with={}", hex_encode(&f.emma.member_pk), hex_encode(&f.aunt.member_pk));
    assert_eq!(f.monitoring(&f.dad, "/monitoring/thread", &query).0, 403);
    f.write(&f.emma, &f.aunt, "after");
    f.monitor(&f.emma, VisibilityLevel::Full, true);
    assert_eq!(f.reads(&f.dad, &f.emma, &f.aunt), vec![None, Some("during".to_string()), None]);

    // The founder's switch for the whole family does the same.
    f.state.store.lock().unwrap().monitoring_set(false, &f.dad.member_pk, now_epoch()).unwrap();
    assert!(f.readers(&f.emma, &f.aunt).readers.is_empty());
}

#[test]
fn copies_go_to_exactly_the_parents() {
    let f = family();
    f.monitor(&f.emma, VisibilityLevel::Full, true);
    let real = f.readers(&f.emma, &f.aunt);
    let mut left_out = real.clone();
    left_out.readers.pop();
    let mut extra = real.clone();
    extra.readers.push(crate::proto::ChatReader { pubkey: f.leo.member_pk.to_vec(), is_box: false });
    let mut twice = real.clone();
    twice.readers.push(real.readers[0].clone());
    for wrong in [&left_out, &extra, &twice] {
        assert_eq!(submit(&f.state, &f.emma, &sealed(&f.emma, &f.aunt, "x", Some(wrong))).status, 409);
    }
    let mut torn = sealed(&f.emma, &f.aunt, "x", Some(&real));
    torn.oversight.as_mut().unwrap().keywraps[0].wrapped_key.pop();
    assert_eq!(submit(&f.state, &f.emma, &torn).status, 409);
    assert!(f.chat(&f.emma, &f.aunt).messages.is_empty(), "nothing refused was kept");
}

/// The app from before this still sends; the parent sees that there is a
/// message, not what it says.
#[test]
fn an_older_app_still_sends() {
    let f = family();
    f.monitor(&f.emma, VisibilityLevel::Full, true);
    let msg = sealed(&f.emma, &f.aunt, "from an old app", None);
    assert_eq!(submit(&f.state, &f.emma, &msg).status, 202);
    assert_eq!(f.reads(&f.dad, &f.emma, &f.aunt), vec![None]);
}

/// The two in the chat, and an app of any age, get the message exactly as
/// it would be without monitoring: no trace of the copies, same bytes to
/// verify and to know it by.
#[test]
fn the_chat_itself_carries_no_copies() {
    let f = family();
    f.monitor(&f.emma, VisibilityLevel::Full, true);
    let sent = f.write(&f.emma, &f.aunt, "hello");
    let got = f.chat(&f.aunt, &f.emma).messages.remove(0);
    assert_eq!(got, Message { oversight: None, ..sent.clone() });
    assert_eq!(
        crate::messages::tables::message_store_compute_digest(&got),
        crate::messages::tables::message_store_compute_digest(&sent),
    );
    crate::validation::message_validate(&got).unwrap();
    assert!(fetch_recent(&f.state, &f.dad).is_empty(), "it is not in a parent's own chats");
    // Sent again after its answer was lost, it is known, even once the
    // settings have changed.
    f.monitor(&f.emma, VisibilityLevel::None, false);
    assert_eq!(submit(&f.state, &f.emma, &sent).status, 202);
    assert_eq!(f.chat(&f.aunt, &f.emma).messages.len(), 1);
}

#[test]
fn another_family_box_keeps_the_copies() {
    let f = family();
    f.monitor(&f.emma, VisibilityLevel::Full, true);
    let sent = f.write(&f.emma, &f.aunt, "hello");
    let digest = crate::messages::tables::message_store_compute_digest(&sent);
    let store = f.state.store.lock().unwrap();
    assert_eq!(store.message_store_all_digests().unwrap(), vec![digest]);
    let mut pulled = store.message_store_fetch_by_digests(&[digest]).unwrap().remove(0);
    let by_key = |copies: &mut OversightCopies| copies.keywraps.sort_by(|a, b| a.recipient_pubkey.cmp(&b.recipient_pubkey));
    by_key(pulled.oversight.as_mut().unwrap());
    let mut expected = sent.oversight.unwrap();
    by_key(&mut expected);
    assert_eq!(pulled.oversight.unwrap(), expected);
}

/// Audit problem 10: a sender key made before monitoring changed is
/// retired by the change, whichever way it went.
#[test]
fn a_group_key_is_retired_when_monitoring_changes() {
    let f = family();
    let (_, created) = create_group(&f.state, &f.aunt, "Cousins", &[&f.emma, &f.leo]);
    let (group_id, _) = group_id_of(&created);
    let people = [&f.aunt, &f.emma, &f.leo];
    let start = || {
        let store = f.state.store.lock().unwrap();
        let started = crate::sessions::start_session(&store, &f.aunt.ks, "phone", &group_id, now_epoch()).unwrap();
        started.session_id
    };
    let try_with = |session: &[u8; 16], text: &str| {
        submit(&f.state, &f.aunt, &encrypt_group_msg(&f.state, &f.aunt, session, &group_id, &people, text))
    };
    let assert_retired = |resp: Response| {
        assert_eq!(resp.status, 403);
        assert!(String::from_utf8_lossy(&resp.body).to_lowercase().contains("retired"));
    };
    let unwatched = start();
    assert_eq!(try_with(&unwatched, "1").status, 202);

    f.monitor(&f.emma, VisibilityLevel::Full, true);
    assert_retired(try_with(&unwatched, "2"));
    let watched = start();
    assert_eq!(try_with(&watched, "3").status, 202);

    f.monitor(&f.emma, VisibilityLevel::RecipientsAndTimes, true);
    assert_retired(try_with(&watched, "4"));
    let unwatched = start();
    assert_eq!(try_with(&unwatched, "5").status, 202);

    // A parent who is one no more loses the next message as well.
    f.monitor(&f.emma, VisibilityLevel::Full, true);
    let watched = start();
    assert_eq!(try_with(&watched, "6").status, 202);
    f.state.store.lock().unwrap().member_role_set(&f.mom.member_pk, HouseholdMemberRole::User, None, now_epoch()).unwrap();
    assert_retired(try_with(&watched, "7"));
    assert_eq!(try_with(&start(), "8").status, 202);
}

/// A kid's friend who joins as a fledgling is told that parents can read
/// chats, by either way in, and only while one does (Will, Dec 28).
#[test]
fn a_fledgling_is_told_on_joining_that_parents_can_read_chats() {
    let (state, founder, _recovery) = founder_and_state();
    assert_eq!(remote_switch(&state, &founder, true).status, 200);
    let kid = group_test_member(&state, "Emma");
    let monitor = |level, on, household| {
        let store = state.store.lock().unwrap();
        store.monitoring_set(household, &founder.member_pk, now_epoch()).unwrap();
        store.visibility_set(&kid.member_pk, level, on, &founder.member_pk, now_epoch()).unwrap();
    };
    // Let in by a parent nearby.
    let nearby = |seed: u8, role: &str| {
        let friend = make_identity(seed, seed + 1, "phone", now_epoch());
        let (_, begin) = enroll_begin(&state, &friend, "Friend");
        let code = begin["code"].as_str().unwrap().to_string();
        let ask = || {
            let mut req = bare_request("GET", "/enroll/status");
            req.query = format!("code={code}");
            serde_json::from_slice::<serde_json::Value>(&handle_request(&state, &req).body).unwrap()
        };
        assert!(ask().get("parents_read_chats").is_none(), "nothing before they are let in");
        let sponsor = (role == "fledgling").then_some(&founder.member_pk);
        assert_eq!(approve_v2_as_parent(&state, &code, &founder, &friend, now_epoch(), role, sponsor).status, 200);
        ask()["parents_read_chats"].clone()
    };
    // Let in by a link and three words.
    let by_link = |seed: u8, role: &str| {
        let (status, invite) = issue_invite_as(
            &state, &founder, seed, now_epoch() + REMOTE_INVITE_TTL_SECONDS, role, (role == "fledgling").then_some(&founder));
        assert_eq!(status, 200, "{invite}");
        let friend = make_identity(seed, seed + 1, "phone", now_epoch());
        let id = invite["invite_id"].as_str().unwrap().to_string();
        let (status, joined) = redeem_remote(&state, &friend, "Friend", &id, &test_word_key(seed, TEST_WORDS));
        assert_eq!(status, 200, "{joined}");
        joined["parents_read_chats"].clone()
    };

    monitor(VisibilityLevel::Full, true, true);
    assert_eq!(nearby(0x21, "fledgling"), true);
    assert_eq!(by_link(0x31, "fledgling"), true);
    assert_eq!(nearby(0x23, "user"), false, "only a fledgling is told");
    assert_eq!(by_link(0x33, "user"), false);

    // Any of the switches off, or less than full access: nobody reads.
    monitor(VisibilityLevel::Full, true, false);
    assert_eq!(nearby(0x25, "fledgling"), false);
    monitor(VisibilityLevel::Full, false, true);
    assert_eq!(by_link(0x35, "fledgling"), false);
    monitor(VisibilityLevel::RecipientsAndTimes, true, true);
    assert_eq!(nearby(0x27, "fledgling"), false);
}

/// A fledgling is not monitored, but what they write to a monitored kid
/// is read, and the chat tells them so. Between themselves it is not.
#[test]
fn a_fledglings_chat_with_a_monitored_kid_is_read_and_says_so() {
    let f = family();
    for friend in [&f.leo, &f.aunt] {
        f.state.store.lock().unwrap()
            .member_role_set(&friend.member_pk, HouseholdMemberRole::Fledgling, Some(f.dad.member_pk), now_epoch()).unwrap();
    }
    f.write(&f.leo, &f.emma, "before");
    assert!(f.readers(&f.leo, &f.emma).readers.is_empty());

    // Switched on after the friend joined: the chat says it from now on,
    // and a message sealed without knowing is not taken.
    f.monitor(&f.emma, VisibilityLevel::Full, true);
    let stale = sealed(&f.leo, &f.emma, "unaware", Some(&ChatReaders::default()));
    assert_eq!(submit(&f.state, &f.leo, &stale).status, 409);
    assert_eq!(f.readers(&f.leo, &f.emma).readers.len(), 2);
    f.write(&f.leo, &f.emma, "from Leo");
    f.write(&f.emma, &f.leo, "from Emma");
    for parent in [&f.dad, &f.mom] {
        let read: Vec<_> = f.reads(parent, &f.emma, &f.leo).into_iter().flatten().collect();
        assert_eq!(read.len(), 2, "{read:?}");
        assert!(read.contains(&"from Leo".to_string()) && read.contains(&"from Emma".to_string()));
    }
    assert!(f.readers(&f.leo, &f.aunt).readers.is_empty(), "no kid in it");
}
