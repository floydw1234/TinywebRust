//! `/monitoring/*` and `/family/monitoring`.

use serde_json::json;

use crate::api::{ApiState, json_body, query_limit, query_pubkey};
use crate::api::http::{Request, Response};
use crate::api::auth::{authenticate_enrolled, enforce, load_person};
use crate::store::{now_epoch, PUBKEY_SIZE};
use crate::hex_encode;
use crate::sync::hex_decode;

fn monitoring_json(s: &crate::monitoring::tables::MonitoringSetting) -> serde_json::Value {
    json!({
        "enabled": s.enabled,
        "set_by": s.set_by.map(|k| hex_encode(&k)),
        "updated_at": s.updated_at,
    })
}

/// `PUT /family/monitoring` — founder exactly (not super_user) flips the switch.
pub(crate) fn handle_family_monitoring_put(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate_enrolled(state, request, "monitoring put") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let store = crate::store::lock_store(&state.store);
    let verdict = match load_person(&store, &requester) {
        Ok(actor) => crate::policy::family::change_monitoring(&actor),
        Err(r) => return r,
    };
    if let Err(r) = enforce("monitoring switch", &requester, verdict) {
        return r;
    }
    let Some(body) = json_body(request) else {
        return Response::json_error(400, "Invalid JSON body");
    };
    let Some(enabled) = body.get("enabled").and_then(|v| v.as_bool()) else {
        return Response::json_error(400, "Missing or invalid enabled");
    };
    let now = now_epoch();
    if store.monitoring_set(enabled, &requester, now).is_err() {
        return Response::json_error(500, "Store error");
    }
    Response::json(200, monitoring_json(&crate::monitoring::tables::MonitoringSetting {
        enabled, set_by: Some(requester), updated_at: now,
    }).to_string())
}

/// `GET /family/monitoring` — any enrolled member reads the switch.
pub(crate) fn handle_family_monitoring_get(state: &ApiState, request: &Request) -> Response {
    use crate::policy::{allowed, family};
    let requester = match authenticate_enrolled(state, request, "monitoring get") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let store = crate::store::lock_store(&state.store);
    let viewer = match load_person(&store, &requester) {
        Ok(p) => p,
        Err(r) => return r,
    };
    match store.monitoring_get() {
        Ok(s) => {
            let mut body = monitoring_json(&s);
            body["capabilities"] = json!({ "can_change": allowed(family::change_monitoring(&viewer)), "can_use": allowed(family::use_monitoring(&viewer)) });
            Response::json(200, body.to_string())
        }
        Err(_) => Response::json_error(500, "Store error"),
    }
}

fn monitoring_reject(endpoint: &str, reason: &str) {
    // Reason only: never a member key, flag, or message content.
    eprintln!("api monitoring: rejected {endpoint}: {reason}");
}

/// What the gate below let through.
struct Granted {
    /// The parent asking.
    reader: [u8; PUBKEY_SIZE],
    kid: [u8; PUBKEY_SIZE],
    level: crate::visibility::tables::VisibilityLevel,
}

/// Shared Brief S4 gate, fails closed: TWREQUEST-enrolled
/// admin caller (founder or super user), target enrolled with
/// role `user` (kid), and effective visibility (master ON +
/// kid's monitored ON + level) at or above the endpoint's
/// need. Every failure is 403 except a malformed `member`.
fn monitoring_authorize(
    state: &ApiState,
    request: &Request,
    endpoint: &str,
    need_full: bool,
) -> Result<Granted, Response> {
    use crate::visibility::tables::VisibilityLevel;
    let requester = authenticate_enrolled(state, request, "monitoring")?;
    let store = crate::store::lock_store(&state.store);
    let actor = load_person(&store, &requester)?;
    enforce(endpoint, &requester, crate::policy::family::use_monitoring(&actor))?;
    let Some(target) = query_pubkey(request, "member") else {
        monitoring_reject(endpoint, "missing or invalid member query");
        return Err(Response::json_error(400, "Missing or invalid member"));
    };
    match store.user_exists(&target) {
        Ok(true) => {}
        Ok(false) => {
            monitoring_reject(endpoint, "target is not enrolled");
            return Err(Response::json_error(403, "Member not enrolled"));
        }
        Err(e) => {
            monitoring_reject(endpoint, &format!("store error reading target: {e}"));
            return Err(Response::json_error(500, "Store error"));
        }
    }
    let person = load_person(&store, &target)?;
    enforce(endpoint, &requester, crate::policy::family::monitor(&actor, &person))?;
    let effective = match store.visibility_effective_get(&target) {
        Ok(level) => level,
        Err(_) => {
            monitoring_reject(endpoint, "visibility lookup failed");
            return Err(Response::json_error(403, "Monitoring is not available"));
        }
    };
    if effective == VisibilityLevel::None {
        monitoring_reject(endpoint, "effective visibility is none");
        return Err(Response::json_error(403, "Monitoring is not available for this member"));
    }
    if need_full && effective != VisibilityLevel::Full {
        monitoring_reject(endpoint, "endpoint requires full visibility");
        return Err(Response::json_error(403, "Full visibility is required"));
    }
    Ok(Granted { reader: requester, kid: target, level: effective })
}

/// One stored message record as JSON (Brief S4): the envelope
/// is ciphertext + keywraps exactly as stored — the server
/// never decrypts it. `sender_device_pubkey` is the session
/// sender's device (the stored ephemeral field of a session
/// message); `null` for legacy keywrap messages. `with` is the other
/// person when the kid's message is one on one, and `reader_copy` the
/// message key sealed for the parent asking: `null` when there is none
/// for them (a group message, a message of their own, one from before
/// monitoring was on, or one from an app too old to seal copies).
fn monitoring_message_json(
    record: &crate::monitoring::tables::MonitoringMessageRecord,
    kid: &[u8; PUBKEY_SIZE],
    reader: &[u8; PUBKEY_SIZE],
) -> serde_json::Value {
    let msg = &record.message;
    let header = msg.header.as_ref();
    let sender_member: Vec<u8> = header.map(|h| h.sender_pubkey.clone()).unwrap_or_default();
    let recipients: Vec<String> = header
        .map(|h| h.recipients_pubkey.iter().map(|r| hex_encode(r)).collect())
        .unwrap_or_default();
    let group_id: Vec<u8> = header.map(|h| h.group_id.clone()).unwrap_or_default();
    let timestamp = header.map(|h| h.timestamp).unwrap_or(0);
    let version = header.map(|h| h.version).unwrap_or(0);
    let message_id = crate::messages::tables::message_store_compute_digest(msg);
    let with = (group_id.is_empty() && msg.session_id.is_empty())
        .then(|| crate::visibility::oversight::people_in(msg).into_iter().find(|key| key != kid))
        .flatten();
    let reader_copy = record.copies.iter().find(|copy| copy.recipient_pubkey == reader).map(|copy| {
        json!({ "key_nonce": hex_encode(&copy.key_nonce), "wrapped_key": hex_encode(&copy.wrapped_key) })
    });
    json!({
        "id": record.id,
        "with": with.map(|key| hex_encode(&key)),
        "reader_copy": reader_copy,
        "message_id": hex_encode(&message_id),
        "group_id": if group_id.is_empty() { serde_json::Value::Null } else { json!(hex_encode(&group_id)) },
        "sender_member_pubkey": hex_encode(&sender_member),
        "sender_device_pubkey": if msg.session_id.is_empty() { serde_json::Value::Null } else { json!(hex_encode(&msg.ephemeral_pubkey)) },
        "timestamp": timestamp,
        "envelope": {
            "version": version,
            "timestamp": timestamp,
            "sender_pubkey": hex_encode(&sender_member),
            "recipients_pubkey": recipients,
            "group_id": if group_id.is_empty() { serde_json::Value::Null } else { json!(hex_encode(&group_id)) },
            "payload_nonce": hex_encode(&msg.payload_nonce),
            "ephemeral_pubkey": hex_encode(&msg.ephemeral_pubkey),
            "payload_ciphertext": hex_encode(&msg.payload_ciphertext),
            "keywraps": msg.keywraps.iter().map(|w| json!({
                "recipient_pubkey": hex_encode(&w.recipient_pubkey),
                "key_nonce": hex_encode(&w.key_nonce),
                "wrapped_key": hex_encode(&w.wrapped_key),
            })).collect::<Vec<_>>(),
            "signature": hex_encode(&msg.signature),
            "session_id": if msg.session_id.is_empty() { serde_json::Value::Null } else { json!(hex_encode(&msg.session_id)) },
            "message_index": msg.message_index,
        },
    })
}

fn monitoring_flag_ref_json(value: &Option<crate::monitoring::tables::MonitoringFlagRef>) -> serde_json::Value {
    use crate::monitoring::tables::MonitoringFlagRef;
    match value {
        None => serde_json::Value::Null,
        Some(MonitoringFlagRef::Integer(i)) => json!(*i),
        Some(MonitoringFlagRef::Bytes(b)) => json!(hex_encode(b)),
        Some(MonitoringFlagRef::Text(t)) => json!(t),
    }
}

/// `GET /monitoring/conversations?member=<kid hex>` — metadata level and up.
pub(crate) fn handle_monitoring_conversations(state: &ApiState, request: &Request) -> Response {
    let Granted { kid: target, level, .. } = match monitoring_authorize(state, request, "conversations", false) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let store = crate::store::lock_store(&state.store);
    let conversations = match store.monitoring_conversations(&target) {
        Ok(v) => v,
        Err(_) => return Response::json_error(500, "Store error"),
    };
    let direct = match store.monitoring_direct_chats(&target) {
        Ok(v) => v,
        Err(_) => return Response::json_error(500, "Store error"),
    };
    let list: Vec<serde_json::Value> = conversations
        .iter()
        .map(|c| {
            json!({
                "group_id": hex_encode(&c.group_id),
                "kind": c.kind,
                "counterparties": c.counterparties.iter().map(|m| hex_encode(m)).collect::<Vec<_>>(),
                "last_activity": c.last_activity,
                "message_count": c.message_count,
            })
        })
        .collect();
    Response::json(
        200,
        json!({
            "member_pubkey": hex_encode(&target),
            "level": level.as_str(),
            "conversations": list,
            // Apart from the list above: a one-on-one chat has no group
            // id, and apps from before it was shown expect one.
            "direct": direct.iter().map(|c| json!({
                "with": hex_encode(&c.with),
                "last_activity": c.last_activity,
                "message_count": c.message_count,
            })).collect::<Vec<_>>(),
        })
        .to_string(),
    )
}

/// `GET /monitoring/thread?member=<kid hex>&group=<hex>&limit=<n>&before=<id>` — Full only.
/// `with=<member hex>` in place of `group` is the kid's one-on-one chat with them.
pub(crate) fn handle_monitoring_thread(state: &ApiState, request: &Request) -> Response {
    let Granted { reader, kid: target, level } = match monitoring_authorize(state, request, "thread", true) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let with = match request.query_var("with") {
        None => None,
        Some(_) => match query_pubkey(request, "with") {
            Some(key) => Some(key),
            None => {
                monitoring_reject("thread", "invalid with query");
                return Response::json_error(400, "Invalid with");
            }
        },
    };
    let group_id = request.query_var("group").and_then(|v| hex_decode(&v)).unwrap_or_default();
    if with.is_some() != group_id.is_empty() {
        monitoring_reject("thread", "needs either a group or a person");
        return Response::json_error(400, "Missing or invalid group");
    }
    let before: Option<i64> = match request.query_var("before") {
        None => None,
        Some(v) => match v.parse::<i64>() {
            Ok(n) if n > 0 => Some(n),
            _ => {
                monitoring_reject("thread", "invalid before query");
                return Response::json_error(400, "Invalid before");
            }
        },
    };
    let limit = query_limit(request, 100);
    let store = crate::store::lock_store(&state.store);
    let records = if let Some(with) = &with {
        store.monitoring_direct_thread(&target, with, limit, before)
    } else {
        match store.monitoring_child_in_conversation(&target, &group_id) {
            Ok(true) => {}
            Ok(false) => {
                monitoring_reject("thread", "member is not in that conversation");
                return Response::json_error(403, "Member is not in that conversation");
            }
            Err(_) => return Response::json_error(500, "Store error"),
        }
        store.monitoring_thread(&group_id, limit, before)
    };
    let records = match records {
        Ok(v) => v,
        Err(_) => return Response::json_error(500, "Store error"),
    };
    Response::json(
        200,
        json!({
            "member_pubkey": hex_encode(&target),
            "group_id": with.is_none().then(|| hex_encode(&group_id)),
            "with": with.map(|key| hex_encode(&key)),
            "level": level.as_str(),
            "messages": records.iter().map(|r| monitoring_message_json(r, &target, &reader)).collect::<Vec<_>>(),
        })
        .to_string(),
    )
}

/// `GET /monitoring/messages?member=<kid hex>&limit=<n>` — Full only.
/// Recent records across all the kid's conversations; the app
/// builds its search index client-side (the box holds no plaintext).
pub(crate) fn handle_monitoring_messages(state: &ApiState, request: &Request) -> Response {
    let Granted { reader, kid: target, level } = match monitoring_authorize(state, request, "messages", true) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let limit = query_limit(request, 100);
    let store = crate::store::lock_store(&state.store);
    let records = match store.monitoring_recent_messages(&target, limit) {
        Ok(v) => v,
        Err(_) => return Response::json_error(500, "Store error"),
    };
    Response::json(
        200,
        json!({
            "member_pubkey": hex_encode(&target),
            "level": level.as_str(),
            "messages": records.iter().map(|r| monitoring_message_json(r, &target, &reader)).collect::<Vec<_>>(),
        })
        .to_string(),
    )
}

/// `GET /monitoring/flags?member=<kid hex>` — metadata level and up.
pub(crate) fn handle_monitoring_flags(state: &ApiState, request: &Request) -> Response {
    let Granted { kid: target, level, .. } = match monitoring_authorize(state, request, "flags", false) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let store = crate::store::lock_store(&state.store);
    let flags = match store.monitoring_flags_for_child(&target) {
        Ok(v) => v,
        Err(_) => return Response::json_error(500, "Store error"),
    };
    let list: Vec<serde_json::Value> = flags
        .iter()
        .map(|f| {
            json!({
                "flag_id": monitoring_flag_ref_json(&f.flag_id),
                "child_member": hex_encode(&f.child_member),
                // A flag on a one-on-one message has no group.
                "group_id": f.group_id.as_ref().filter(|g| !g.is_empty()).map(|g| hex_encode(g)),
                "message_id": monitoring_flag_ref_json(&f.message_id),
                "sender_member": f.sender_member.as_ref().map(|s| hex_encode(s)),
                "category": f.category,
                "score": f.score,
                "created_at": f.created_at,
            })
        })
        .collect();
    Response::json(
        200,
        json!({
            "member_pubkey": hex_encode(&target),
            "level": level.as_str(),
            "flags": list,
        })
        .to_string(),
    )
}
