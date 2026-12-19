//! `/watch/tv`, `/watch/couch` and `/watch/chat`.

use serde_json::json;

use crate::api::{ApiState, Request, Response};
use crate::api::auth::load_person;
use crate::api::auth::authenticate_enrolled;
use crate::store::now_epoch;
use crate::sync::hex_decode;
use crate::hex_encode;

fn tv_reject(context: &str, reason: &str) {
    eprintln!("api tv: rejected {context}: {reason}");
}

/// `GET /watch/tv` — the current TV state, or an off state
/// if none has ever been published. Any enrolled member.
pub(crate) fn handle_watch_tv(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate_enrolled(state, request, "watch tv") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let (record, viewer) = {
        let store = crate::store::lock_store(&state.store);
        match load_person(&store, &requester) {
            Ok(viewer) => (store.tv_state_get(), viewer),
            Err(r) => return r,
        }
    };
    // Who may take the remote from whoever holds it; the phone knows
    // whether it is the holder and whether the TV is on.
    let may_take = crate::policy::family::control_tv(&viewer, crate::policy::family::Remote::Theirs);
    let capabilities = json!({ "can_take_remote": crate::policy::allowed(may_take) });
    match record {
        Ok(Some(s)) => Response::json(200, json!({
            "capabilities": capabilities,
            "item_id": hex_encode(&s.item_id),
            "status": s.status,
            "position_seconds": s.position_seconds,
            "playback_rate": crate::tv::tv_playback_rate_effective(s.playback_rate),
            "stamped_at": s.stamped_at,
            "remote_member_pubkey": hex_encode(&s.remote_member_pubkey),
            "remote_device_pubkey": hex_encode(&s.remote_device_pubkey),
            "session_id": hex_encode(&s.session_id),
            "updated_at": s.updated_at,
            "actor_member_pubkey": hex_encode(&s.actor_member_pubkey),
            "actor_device_pubkey": hex_encode(&s.actor_device_pubkey),
        }).to_string()),
        Ok(None) => Response::json(200, json!({
            "capabilities": capabilities,
            "item_id": "",
            "status": "off",
            "position_seconds": 0,
            "playback_rate": crate::tv::TV_PLAYBACK_RATE_DEFAULT,
            "stamped_at": 0,
            "remote_member_pubkey": "",
            "remote_device_pubkey": "",
            "session_id": "",
            "updated_at": 0,
            "actor_member_pubkey": "",
            "actor_device_pubkey": "",
        }).to_string()),
        Err(_) => { tv_reject("tv", "store error"); Response::json_error(500, "Store error") }
    }
}

/// `GET /watch/couch` — currently seated members for the
/// CURRENT TV session: newest record per member, only
/// seated=true, only within the last 120 seconds.
pub(crate) fn handle_watch_couch(state: &ApiState, request: &Request) -> Response {
    if let Err(r) = authenticate_enrolled(state, request, "watch couch") { return r; }
    let now = now_epoch();
    let result = {
        let store = crate::store::lock_store(&state.store);
        match store.tv_state_get() {
            Ok(Some(s)) if s.status != "off" && !s.item_id.is_empty() => store.couch_seats_current(&s.session_id, now),
            Ok(_) => Ok(Vec::new()),
            Err(e) => Err(e),
        }
    };
    match result {
        Ok(records) => {
            let seats: Vec<serde_json::Value> = records.iter().map(|s| json!({
                "member_pubkey": hex_encode(&s.actor_member_pubkey),
                "updated_at": s.updated_at,
            })).collect();
            let count = seats.len();
            Response::json(200, json!({ "seats": seats, "count": count }).to_string())
        }
        Err(_) => { tv_reject("couch", "store error"); Response::json_error(500, "Store error") }
    }
}

/// `GET /watch/chat?session=<hex>&since=<unix>` — lines for
/// that session with created_at > since, ordered by
/// created_at then message_id. Any enrolled member.
pub(crate) fn handle_watch_chat(state: &ApiState, request: &Request) -> Response {
    if let Err(r) = authenticate_enrolled(state, request, "watch chat") { return r; }
    let Some(session) = request.query_var("session").and_then(|v| hex_decode(&v)).filter(|b| b.len() == crate::tv::ID_SIZE) else {
        tv_reject("chat", "missing or invalid session query variable");
        return Response::json_error(400, "Missing or invalid session");
    };
    let since: u64 = match request.query_var("since") {
        Some(v) => match v.parse::<u64>() {
            Ok(n) => n,
            Err(_) => { tv_reject("chat", "invalid since query variable"); return Response::json_error(400, "Invalid since"); }
        },
        None => 0,
    };
    let records = { let store = crate::store::lock_store(&state.store); store.couch_chat_list(&session, since) };
    match records {
        Ok(records) => {
            let lines: Vec<serde_json::Value> = records.iter().map(|l| json!({
                "message_id": hex_encode(&l.message_id),
                "member_pubkey": hex_encode(&l.actor_member_pubkey),
                "kind": l.kind,
                "text": l.text,
                "created_at": l.created_at,
            })).collect();
            let count = lines.len();
            Response::json(200, json!({ "lines": lines, "count": count }).to_string())
        }
        Err(_) => { tv_reject("chat", "store error"); Response::json_error(500, "Store error") }
    }
}
