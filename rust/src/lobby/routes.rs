//! `/lobby/presence` and `/lobby/signals`.

use serde_json::json;

use crate::api::{ApiState, Request, Response};
use crate::api::auth::authenticate_enrolled;
use crate::store::now_epoch;
use crate::hex_encode;

fn lobby_reject(context: &str, reason: &str) {
    eprintln!("api lobby: rejected {context}: {reason}");
}

/// `GET /lobby/presence?room=<name>` — members currently
/// present in the standing voice lobby for `room`.
pub(crate) fn handle_lobby_presence(state: &ApiState, request: &Request) -> Response {
    if let Err(r) = authenticate_enrolled(state, request, "lobby presence") {
        return r;
    }
    let Some(room) = request.query_var("room").filter(|r| !r.is_empty()) else {
        lobby_reject("presence", "missing room query variable");
        return Response::json_error(400, "Missing room");
    };
    let now = now_epoch();
    match crate::store::lock_store(&state.store).lobby_presence_for_room(&room, now) {
        Ok(rows) => {
            let members: Vec<serde_json::Value> = rows
                .iter()
                .map(|p| {
                    json!({
                        "member_pubkey": hex_encode(&p.actor_member_pubkey),
                        "device_pubkey": hex_encode(&p.actor_device_pubkey),
                        "action": p.action,
                        "ts": p.ts,
                    })
                })
                .collect();
            let count = members.len();
            Response::json(
                200,
                json!({ "room": room, "members": members, "count": count }).to_string(),
            )
        }
        Err(_) => Response::json_error(500, "Store error"),
    }
}

/// `GET /lobby/signals?since=<unix seconds>` — pending lobby
/// mesh signals for the caller's devices (not call signals).
pub(crate) fn handle_lobby_signals(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate_enrolled(state, request, "lobby signals") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let since: u64 = match request.query_var("since") {
        Some(v) => match v.parse::<u64>() {
            Ok(n) => n,
            Err(_) => {
                lobby_reject("signals", "invalid since query variable");
                return Response::json_error(400, "Invalid since");
            }
        },
        None => 0,
    };
    let now = now_epoch();
    let mut records = Vec::new();
    if state.is_neighborhood {
        // Hood datasets hold no device rows by design, so the
        // per-device enumeration below never runs there and
        // accepted 178 signals were never delivered. Signals
        // are addressed to member+device; a hood member
        // authenticated by family roster polls by member key.
        let store = crate::store::lock_store(&state.store);
        match store.lobby_signals_for_member(&requester, since, now) {
            Ok(rows) => records = rows,
            Err(_) => return Response::json_error(500, "Store error"),
        }
    } else {
        let devices = {
            let store = crate::store::lock_store(&state.store);
            match store.device_list(&requester) {
                Ok(d) => d,
                Err(_) => return Response::json_error(500, "Store error"),
            }
        };
        let store = crate::store::lock_store(&state.store);
        for device in &devices {
            match store.lobby_signals_for_device(
                &requester,
                &device.device_pubkey,
                since,
                now,
            ) {
                Ok(mut rows) => records.append(&mut rows),
                Err(_) => return Response::json_error(500, "Store error"),
            }
        }
    }
    records.sort_by(|a, b| a.ts.cmp(&b.ts).then_with(|| a.envelope_digest.cmp(&b.envelope_digest)));
    let signals: Vec<serde_json::Value> = records
        .iter()
        .map(|s| {
            json!({
                "room": s.room,
                "kind": s.kind,
                "to": hex_encode(&s.to_device_pubkey),
                "from_member_pubkey": hex_encode(&s.from_member_pubkey),
                "from_device_pubkey": hex_encode(&s.from_device_pubkey),
                "data": s.data,
                "ts": s.ts,
            })
        })
        .collect();
    let count = signals.len();
    Response::json(200, json!({ "signals": signals, "count": count }).to_string())
}
