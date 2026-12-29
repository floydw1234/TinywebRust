//! `/messages/*` and `/users`.

use serde_json::json;
use prost::Message as _;

use crate::api::{ApiState, query_limit, query_pubkey};
use crate::proto::{ConversationList, Message, MessageList};
use crate::store::{now_epoch, PUBKEY_SIZE};
use crate::messages::history::{Page, Place};
use crate::sync::hex_decode;
use crate::{hex_encode, validation};
use crate::api::http::{MAX_BODY_BYTES, Request, Response};
use crate::api::auth::authenticate;
use crate::groups::routes::reconcile_if_bulletin;
use crate::visibility::oversight::{people_in, Oversight};

/// P5 carry-over: copy a neighborhood group message into the kid's
/// HOME store (and scan it there) only when the sender is a kid of
/// that home at effective Full there — exactly the home conditions
/// (master ON + monitored ON + level full, via
/// `visibility_effective_get`). Otherwise nothing is copied, so the
/// home box holds no readable copy. Best-effort, logged, never
/// fails the neighborhood submit.
pub(crate) fn carry_neighborhood_message_to_home(state: &ApiState, msg: &Message) {
    if !state.is_neighborhood {
        return;
    }
    let Some(header) = &msg.header else { return };
    let Ok(sender) = <[u8; PUBKEY_SIZE]>::try_from(header.sender_pubkey.as_slice()) else { return };
    let household_founder = {
        let hood = crate::store::lock_store(&state.store);
        match hood.hood_household_founder_for_member(&sender) {
            Ok(v) => v,
            Err(e) => {
                eprintln!(
                    "neighborhood carry: membership read failed for sender {}; skipping home copy: {e}",
                    hex_encode(&sender)
                );
                return;
            }
        }
    };
    let Some(household_founder) = household_founder else { return };
    let Some((home_store, home_scanner)) = state.hood_homes.get(&household_founder) else {
        return;
    };
    let expires_at = validation::message_validation_get_expiration(msg);
    let digest = crate::messages::tables::message_store_compute_digest(msg);
    {
        let mut home = crate::store::lock_store(&home_store);
        // Storage failures are logged as storage failures (the
        // hood-side read above does the same), never collapsed
        // into the genuine-skip outcomes below.
        let effective = match home.visibility_effective_get(&sender) {
            Ok(v) => v,
            Err(e) => {
                eprintln!(
                    "neighborhood carry: visibility read failed for sender {}; skipping home copy: {e}",
                    hex_encode(&sender)
                );
                return;
            }
        };
        if effective != crate::visibility::tables::VisibilityLevel::Full {
            return;
        }
        match home.member_role_get(&sender) {
            Ok(crate::family::tables::HouseholdMemberRole::User) => {}
            Ok(_) => return,
            Err(e) => {
                eprintln!(
                    "neighborhood carry: member role read failed for sender {}; skipping home copy: {e}",
                    hex_encode(&sender)
                );
                return;
            }
        }
        match home.message_store_has_seen(&digest) {
            Ok(true) => return,
            Ok(false) => {}
            Err(e) => {
                eprintln!(
                    "neighborhood carry: seen check failed for sender {}; skipping home copy: {e}",
                    hex_encode(&sender)
                );
                return;
            }
        }
        if let Err(e) = home.message_store_save(msg, expires_at) {
            eprintln!("api neighborhood carry-over: home save failed: {e}");
            return;
        }
        let _ = home.message_store_mark_seen(&digest, expires_at);
    }
    if let Some(scanner) = home_scanner {
        let home = crate::store::lock_store(&home_store);
        if let Err(e) = scanner.scan_message(&home, msg, now_epoch()) {
            eprintln!("api neighborhood carry-over: home scan failed: {e}");
        }
    }
}

/// Notify a just-stored message's recipients through the push
/// module's one decision point: a direct message is aimed at
/// its recipient personally; a group message is ambient (the
/// box holds only ciphertext, so a mention inside a group
/// message cannot be told apart here — group mentions ride the
/// group category). The sender is never a target.
fn notify_message_recipients(state: &ApiState, msg: &Message) {
    let Some(header) = &msg.header else { return };
    let Ok(sender) =
        <[u8; PUBKEY_SIZE]>::try_from(header.sender_pubkey.as_slice())
    else {
        return;
    };
    let mut targets: Vec<[u8; PUBKEY_SIZE]> = Vec::new();
    for recipient in &header.recipients_pubkey {
        if let Ok(key) = <[u8; PUBKEY_SIZE]>::try_from(recipient.as_slice()) {
            if !targets.contains(&key) {
                targets.push(key);
            }
        }
    }
    if targets.is_empty() {
        return;
    }
    let (category, personal) = if header.group_id.is_empty() {
        (crate::push::Category::DirectMessage, true)
    } else {
        (crate::push::Category::GroupMessage, false)
    };
    crate::push::notify(state, category, &sender, &targets, personal);
}

/// Box auto-scan (Brief S3) for one just-stored message: mint
/// flags for monitored kids and gossip them. Best-effort — a
/// scan failure is logged (ids only, never content) and never
/// fails the message request that stored it.
fn scan_stored_message(state: &ApiState, msg: &Message) {
    let Some(scanner) = &state.scanner else {
        return;
    };
    let created = {
        let store = crate::store::lock_store(&state.store);
        scanner.scan_message(&store, msg, now_epoch())
    };
    match created {
        Ok(_) => {}
        Err(e) => {
            eprintln!("api: box scan failed for stored message: {e}");
        }
    }
}

/// What an app is told when it sealed a one-on-one message for other
/// readers than the chat has now. It reads the chat again, tells the
/// person who reads it, and seals the message for them.
const CHAT_READERS_CHANGED: &str = "Who can read this chat has changed";

/// Whether a one-on-one message is sealed for exactly the people who may
/// read it besides the two in it. An app from before chats had other
/// readers does not say; its message is taken, and the parent sees that
/// there is a message they can't open.
fn check_chat_readers(store: &crate::store::Store, msg: &Message) -> Result<(), Response> {
    let oversight = Oversight::of(store, &people_in(msg))
        .map_err(|_| Response::json_error(500, "Store error"))?;
    match &msg.oversight {
        Some(copies) if !oversight.matches(copies) => {
            eprintln!(
                "api messages: refused a one-on-one message: sealed for {} reader(s), the chat has {}",
                copies.keywraps.len(),
                oversight.chat_readers().readers.len()
            );
            Err(Response::json_error(409, CHAT_READERS_CHANGED))
        }
        Some(_) => Ok(()),
        None => {
            if !oversight.chat_readers().readers.is_empty() {
                eprintln!("api messages: a one-on-one message came without copies for the chat's readers: its app is older");
            }
            Ok(())
        }
    }
}

/// `POST /messages/submit`: signed `Message` protobuf, requester
/// must be the sender, sender/recipients must be registered.
pub(crate) fn handle_submit_message(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate(state, request) {
        Ok(k) => k,
        Err(r) => return r,
    };
    if request.body.is_empty() {
        return Response::json_error(400, "Empty body");
    }
    if request.body.len() > MAX_BODY_BYTES {
        return Response::json_error(413, "Payload too large");
    }
    let msg = match Message::decode(request.body.as_slice()) {
        Ok(m) => m,
        Err(_) => return Response::json_error(400, "Invalid protobuf"),
    };
    if let Err(e) = validation::message_validate(&msg) {
        let result = Err(e);
        return Response::json_error(
            400,
            validation::message_validation_result_to_string(&result),
        );
    }
    let header = msg.header.as_ref().expect("validated message has header");
    let sender: [u8; PUBKEY_SIZE] =
        match header.sender_pubkey.as_slice().try_into() {
            Ok(k) => k,
            Err(_) => return Response::json_error(400, "Invalid message format"),
        };
    if requester != sender {
        return Response::json_error(403, "Requester must match message sender");
    }
    {
        let store = crate::store::lock_store(&state.store);
        match store.membership().is_member_or_guest(&sender, now_epoch()) {
            Ok(true) => {}
            Ok(false) => return Response::json_error(403, "Sender not registered"),
            Err(_) => return Response::json_error(500, "Store error"),
        }
        for recipient in &header.recipients_pubkey {
            let Ok(recipient_key) =
                <[u8; PUBKEY_SIZE]>::try_from(recipient.as_slice())
            else {
                return Response::json_error(403, "Recipient not registered");
            };
            match store.membership().is_member_or_guest(&recipient_key, now_epoch()) {
                Ok(true) => {}
                Ok(false) => return Response::json_error(403, "Recipient not registered"),
                Err(_) => return Response::json_error(500, "Store error"),
            }
        }
    }
    // Group gates (Phase C1). A message carrying a group id is
    // a group message: the sender and every header recipient
    // must be current members of the conversation — so a
    // removed member is not even addressed by later messages —
    // and a sender-session message must not ride a session a
    // membership change has retired: the sender rotates first
    // (Phase B4), which is what keeps a removed member's
    // devices from ever receiving the new session's shares and
    // gets a new member included. Every refusal is logged.
    if !header.group_id.is_empty() {
        if state.relay_mode {
            if msg.session_id.is_empty() {
                eprintln!(
                    "relay: refused group message without a session from {}",
                    hex_encode(&sender)
                );
                return Response::json_error(400, "relay: group message without a session");
            }
            let exists = {
                let store = crate::store::lock_store(&state.store);
                store.session_exists(&msg.session_id)
            };
            match exists {
                Ok(true) => {
                    // The relay holds no group definitions; sender + recipients were already verified registered above.
                }
                Ok(false) => {
                    eprintln!(
                        "relay: refused group message with unknown session {} from {}",
                        hex_encode(&msg.session_id),
                        hex_encode(&sender)
                    );
                    return Response::json_error(
                        403,
                        "relay: unknown group session (group definitions live on the family box)",
                    );
                }
                Err(_) => return Response::json_error(500, "Store error"),
            }
        } else {
        let store = crate::store::lock_store(&state.store);
        if reconcile_if_bulletin(&store, &header.group_id, now_epoch()).is_err() {
            return Response::json_error(500, "Store error");
        }
        let members = match store.conversation_members(&header.group_id) {
            Ok(m) => m,
            Err(_) => return Response::json_error(500, "Store error"),
        };
        if members.is_empty() {
            eprintln!(
                "api groups: rejected group message from {}: unknown group {}",
                hex_encode(&sender),
                hex_encode(&header.group_id)
            );
            return Response::json_error(403, "Unknown group");
        }
        if !members.contains(&sender) {
            eprintln!(
                "api groups: rejected group message from {}: sender is not a member of group {}",
                hex_encode(&sender),
                hex_encode(&header.group_id)
            );
            return Response::json_error(403, "Sender is not a group member");
        }
        for recipient in &header.recipients_pubkey {
            let Ok(recipient_key) =
                <[u8; PUBKEY_SIZE]>::try_from(recipient.as_slice())
            else {
                return Response::json_error(403, "Recipient is not a group member");
            };
            if !members.contains(&recipient_key) {
                eprintln!(
                    "api groups: rejected group message from {}: recipient {} is not a member of group {}",
                    hex_encode(&sender),
                    hex_encode(&recipient_key),
                    hex_encode(&header.group_id)
                );
                return Response::json_error(403, "Recipient is not a group member");
            }
        }
        if !msg.session_id.is_empty() {
            match store.group_session_is_retired(&msg.session_id) {
                Ok(true) => {
                    eprintln!(
                        "api groups: rejected group message from {}: session {} was retired by a membership change in group {}",
                        hex_encode(&sender),
                        hex_encode(&msg.session_id),
                        hex_encode(&header.group_id)
                    );
                    return Response::json_error(
                        403,
                        "Session retired by a membership change; rotate the session",
                    );
                }
                Ok(false) => {}
                Err(_) => return Response::json_error(500, "Store error"),
            }
            match crate::sessions::session_misses_devices(&store, &header.group_id, &sender, &msg.session_id, now_epoch()) {
                Ok(missed) if missed.is_empty() => {}
                Ok(missed) => {
                    eprintln!(
                        "api groups: rejected group message from {}: session {} does not reach {} device(s) of group {} (first {} of member {}); the sender must rotate",
                        hex_encode(&sender),
                        hex_encode(&msg.session_id),
                        missed.len(),
                        hex_encode(&header.group_id),
                        hex_encode(&missed[0].1[..4]),
                        hex_encode(&missed[0].0[..4]),
                    );
                    return Response::json_error(
                        403,
                        "Session retired: it does not reach every device in the group; rotate the session",
                    );
                }
                Err(_) => return Response::json_error(500, "Store error"),
            }
            // Someone who may no longer read the group still holds this
            // key: monitoring was switched off or down.
            match crate::sessions::session_reaches_outsiders(&store, &header.group_id, &sender, &msg.session_id, now_epoch()) {
                Ok(outside) if outside.is_empty() => {}
                Ok(outside) => {
                    eprintln!(
                        "api groups: rejected group message from {}: session {} is held by {} device(s) that may not read group {} (first {} of member {}); the sender must rotate",
                        hex_encode(&sender),
                        hex_encode(&msg.session_id),
                        outside.len(),
                        hex_encode(&header.group_id),
                        hex_encode(&outside[0].1[..4]),
                        hex_encode(&outside[0].0[..4]),
                    );
                    return Response::json_error(
                        403,
                        "Session retired: who may read the group has changed; rotate the session",
                    );
                }
                Err(_) => return Response::json_error(500, "Store error"),
            }
        }
        }
    } else if !msg.session_id.is_empty() {
        eprintln!(
            "api groups: rejected session message from {}: session id without a group id",
            hex_encode(&sender)
        );
        return Response::json_error(400, "Session message without a group id");
    }
    if msg.oversight.is_some() && !header.group_id.is_empty() {
        eprintln!(
            "api messages: rejected message from {}: oversight copies on a group message",
            hex_encode(&sender)
        );
        return Response::json_error(400, "Only a one-on-one message carries copies");
    }
    // C `message_permissions_check` currently allows all messaging
    // between registered users (checked above), so no further gate.
    let digest = crate::messages::tables::message_store_compute_digest(&msg);
    let expires_at = validation::message_validation_get_expiration(&msg);
    {
        let mut store = crate::store::lock_store(&state.store);
        match store.message_store_has_seen(&digest) {
            Ok(true) => return Response::json(202, "{\"status\":\"duplicate\"}"),
            Ok(false) => {}
            Err(_) => return Response::json_error(500, "Internal error"),
        }
        // After the duplicate check: a message this box already took
        // stays taken, whatever the settings say by now.
        if header.group_id.is_empty() {
            if let Err(refusal) = check_chat_readers(&store, &msg) {
                return refusal;
            }
        }
        if store.message_store_save(&msg, expires_at).is_err() {
            return Response::json_error(500, "Storage failed");
        }
        let _ = store.message_store_mark_seen(&digest, expires_at);
    }
    scan_stored_message(state, &msg);
    carry_neighborhood_message_to_home(state, &msg);
    notify_message_recipients(state, &msg);
    Response::json(202, "{\"status\":\"accepted\"}")
}

/// The most messages one page holds.
const MOST_ON_A_PAGE: u32 = 200;

/// Which page of a chat a request asks for: where it ends, `None` for
/// the newest, and how many messages.
fn asked_page(request: &Request) -> Result<(Option<Place>, u32), Response> {
    let before = match request.query_var("before").filter(|b| !b.is_empty()) {
        Some(text) => Some(Place::parse(&text).ok_or_else(|| Response::json_error(400, "Invalid before"))?),
        None => None,
    };
    Ok((before, query_limit(request, 100).min(MOST_ON_A_PAGE)))
}

fn page_response(page: Page, readers: Option<crate::proto::ChatReaders>) -> Response {
    let list = MessageList {
        total_count: page.messages.len() as u32,
        messages: page.messages,
        readers,
        older: page.older.map(|place| place.to_string()).unwrap_or_default(),
    };
    Response::protobuf(200, list.encode_to_vec())
}

/// `GET /messages/group?user=&group=[&before=][&limit=]`: a page of one
/// group's messages, newest first, as this person may have them.
pub(crate) fn handle_get_group(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate(state, request) {
        Ok(k) => k,
        Err(r) => return r,
    };
    let Some(user) = query_pubkey(request, "user") else {
        return Response::json_error(400, "Missing user");
    };
    let Some(group) = request.query_var("group").and_then(|g| hex_decode(&g)).filter(|g| g.len() == crate::sessions::GROUP_ID_SIZE) else {
        return Response::json_error(400, "Invalid group");
    };
    if requester != user {
        return Response::json_error(403, "Unauthorized: can only access own messages");
    }
    let (before, limit) = match asked_page(request) {
        Ok(asked) => asked,
        Err(refused) => return refused,
    };
    let page = crate::store::lock_store(&state.store).group_page(&user, &group, before, limit);
    match page {
        Ok(page) => page_response(page, None),
        Err(_) => Response::json_error(500, "Store error"),
    }
}

/// `GET /messages/recent?user=&limit=[&each_chat=1]`: the newest messages
/// over all chats. With `each_chat`, also the newest of every chat that
/// has none among them.
pub(crate) fn handle_get_recent(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate(state, request) {
        Ok(k) => k,
        Err(r) => return r,
    };
    let Some(user) = query_pubkey(request, "user") else {
        return Response::json_error(400, "Missing user");
    };
    let limit = query_limit(request, 50);
    if requester != user {
        return Response::json_error(
            403,
            "Unauthorized: can only access own messages",
        );
    }
    let messages = {
        let store = crate::store::lock_store(&state.store);
        let each_chat = request.query_var("each_chat").as_deref() == Some("1");
        store.message_store_fetch_recent(&user, limit).and_then(|mut messages| {
            if each_chat {
                let there: std::collections::BTreeSet<Vec<u8>> = messages.iter().map(|m| m.signature.clone()).collect();
                messages.extend(store.newest_of_each_chat(&user)?.into_iter().filter(|m| !there.contains(&m.signature)));
            }
            Ok(messages)
        })
    };
    let messages = match messages {
        Ok(m) => m,
        Err(_) => return Response::json_error(500, "Store error"),
    };
    let total_count = messages.len() as u32;
    let list = MessageList {
        messages,
        total_count,
        readers: None,
        older: String::new(),
    };
    Response::protobuf(200, list.encode_to_vec())
}

/// `GET /messages/conversation`: the messages between two people, and who
/// reads them besides those two, for the app to show and to seal for.
pub(crate) fn handle_get_conversation(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate(state, request) {
        Ok(k) => k,
        Err(r) => return r,
    };
    let (Some(user), Some(with)) = (
        query_pubkey(request, "user"),
        query_pubkey(request, "with"),
    ) else {
        return Response::json_error(400, "Missing params");
    };
    let (before, limit) = match asked_page(request) {
        Ok(asked) => asked,
        Err(refused) => return refused,
    };
    if requester != user && requester != with {
        return Response::json_error(
            403,
            "Unauthorized: must be conversation participant",
        );
    }
    {
        let store = crate::store::lock_store(&state.store);
        let membership = store.membership();
        let now = now_epoch();
        match membership.is_member_or_guest(&user, now) {
            Ok(true) => {}
            Ok(false) => return Response::json_error(403, "User not registered"),
            Err(_) => return Response::json_error(500, "Store error"),
        }
        match membership.is_member_or_guest(&with, now) {
            Ok(true) => {}
            Ok(false) => {
                return Response::json_error(403, "Conversation partner not registered")
            }
            Err(_) => return Response::json_error(500, "Store error"),
        }
    }
    let (page, oversight) = {
        let store = crate::store::lock_store(&state.store);
        (
            store.direct_page(&user, &with, before, limit),
            Oversight::of(&store, &[user, with]),
        )
    };
    let (Ok(page), Ok(oversight)) = (page, oversight) else {
        return Response::json_error(500, "Store error");
    };
    page_response(page, Some(oversight.chat_readers()))
}

pub(crate) fn handle_get_conversations(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate(state, request) {
        Ok(k) => k,
        Err(r) => return r,
    };
    let Some(user) = query_pubkey(request, "user") else {
        return Response::json_error(400, "Missing user");
    };
    // C fixes this endpoint's limit at 100 (never parses `limit`).
    let limit = 100;
    if requester != user {
        return Response::json_error(
            403,
            "Unauthorized: can only access own conversations",
        );
    }
    let list: ConversationList = {
        let store = crate::store::lock_store(&state.store);
        match store.message_store_fetch_conversations(&user, limit) {
            Ok(l) => l,
            Err(_) => return Response::json_error(500, "Store error"),
        }
    };
    Response::protobuf(200, list.encode_to_vec())
}

pub(crate) fn handle_get_users(state: &ApiState, request: &Request) -> Response {
    if let Err(r) = authenticate(state, request) {
        return r;
    }
    let store = crate::store::lock_store(&state.store);
    if state.is_neighborhood {
        // The families say who lives in them and what they are called.
        let Ok(neighbors) = store.neighbors() else {
            return Response::json_error(500, "Store error");
        };
        let users: Vec<serde_json::Value> = neighbors
            .iter()
            .map(|(pubkey, name)| json!({ "pubkey": hex_encode(pubkey), "username": name }))
            .collect();
        return Response::json(200, json!({ "users": users }).to_string());
    }
    // Resident list: helpers administer the house but do not live
    // there, so they are excluded from `/users`.
    let rows = match store.active_users_list(false) {
        Ok(r) => r,
        Err(_) => return Response::json_error(500, "Store error"),
    };
    let users: Vec<serde_json::Value> = rows
        .iter()
        .map(|u| {
            let mut obj = json!({});
            obj["pubkey"] = json!(hex_encode(&u.pubkey));
            obj["username"] = json!(u.username);
            if let Some(age) = u.age {
                obj["age"] = json!(age);
            }
            obj
        })
        .collect();
    Response::json(200, json!({ "users": users }).to_string())
}
