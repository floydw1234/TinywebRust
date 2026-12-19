//! `/family/visibility`.

use serde_json::json;

use crate::api::{ApiState, json_body, json_hex_32};
use crate::api::http::{Request, Response};
use crate::api::auth::{authenticate_enrolled, enforce, load_person};
use crate::store::{now_epoch, PUBKEY_SIZE};
use crate::sync::hex_decode;
use crate::hex_encode;

fn family_visibility_reject(context: &str, reason: &str) {
    eprintln!("api family-visibility: rejected {context}: {reason}");
}

fn parse_visibility_level(body: &serde_json::Value) -> Option<crate::visibility::tables::VisibilityLevel> {
    let text = body.get("level")?.as_str()?;
    Some(match text {
        "none" => crate::visibility::tables::VisibilityLevel::None,
        "recipients_and_times" => crate::visibility::tables::VisibilityLevel::RecipientsAndTimes,
        "full" => crate::visibility::tables::VisibilityLevel::Full,
        _ => return None,
    })
}

/// `PUT /family/visibility` — set a child's visibility level.
/// Admins only; target must be `user` (kid) — fledgling
/// (guest) targets are rejected. Body may carry an optional
/// `monitored` bool alongside `level`: absent keeps the
/// stored value (no row yet reads as `false`).
pub(crate) fn handle_family_visibility_put(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate_enrolled(state, request, "visibility put") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let actor = match load_person(&crate::store::lock_store(&state.store), &requester) {
        Ok(p) => p,
        Err(r) => return r,
    };
    if let Err(r) = enforce("visibility change", &requester, crate::policy::family::use_monitoring(&actor)) {
        return r;
    }
    let Some(body) = json_body(request) else {
        family_visibility_reject("put", "body is not valid JSON");
        return Response::json_error(400, "Invalid JSON body");
    };
    let Some(target) = json_hex_32(&body, "member_pubkey") else {
        family_visibility_reject("put", "missing or invalid member_pubkey");
        return Response::json_error(400, "Missing or invalid member_pubkey");
    };
    let Some(level) = parse_visibility_level(&body) else {
        family_visibility_reject("put", "missing or invalid level");
        return Response::json_error(400, "Missing or invalid level");
    };
    let monitored_arg: Option<bool> = match body.get("monitored") {
        None => None,
        Some(value) => match value.as_bool() {
            Some(flag) => Some(flag),
            None => {
                family_visibility_reject("put", "monitored is not a bool");
                return Response::json_error(400, "monitored must be a bool");
            }
        },
    };
    let store = crate::store::lock_store(&state.store);
    if level != crate::visibility::tables::VisibilityLevel::None || monitored_arg == Some(true) {
        match store.monitoring_enabled() {
            Ok(true) => {}
            Ok(false) => {
                family_visibility_reject("put", "monitoring is disabled");
                return Response::json_error(403, "Monitoring is disabled");
            }
            Err(e) => {
                family_visibility_reject("put", &format!("store error reading monitoring switch: {e}"));
                return Response::json_error(500, "Store error");
            }
        }
    }
    let verdict = match load_person(&store, &target) {
        Ok(person) => crate::policy::family::monitor(&actor, &person),
        Err(r) => return r,
    };
    if let Err(r) = enforce("visibility change", &requester, verdict) {
        return r;
    }
    match store.user_exists(&target) {
        Ok(true) => {}
        Ok(false) => {
            family_visibility_reject("put", "target is not enrolled");
            return Response::json_error(403, "Member not enrolled");
        }
        Err(e) => {
            family_visibility_reject("put", &format!("store error reading target: {e}"));
            return Response::json_error(500, "Store error");
        }
    }
    let monitored = match monitored_arg {
        Some(flag) => flag,
        None => match store.visibility_monitored_get(&target) {
            Ok(v) => v,
            Err(_) => return Response::json_error(500, "Store error"),
        },
    };
    let now = now_epoch();
    if store.visibility_set(&target, level, monitored, &requester, now).is_err() {
        return Response::json_error(500, "Store error");
    }
    Response::json(
        200,
        json!({
            "member_pubkey": hex_encode(&target),
            "level": level.as_str(),
            "monitored": monitored,
        })
        .to_string(),
    )
}

/// `GET /family/visibility` — admins read all; a member may read
/// their own row via `?member=<hex>`.
pub(crate) fn handle_family_visibility_get(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate_enrolled(state, request, "visibility get") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let store = crate::store::lock_store(&state.store);
    let may_list = match load_person(&store, &requester) {
        Ok(actor) => crate::policy::family::use_monitoring(&actor),
        Err(r) => return r,
    };
    if let Some(hex) = request.query_var("member") {
        let Some(target) = hex_decode(&hex)
            .filter(|b| b.len() == PUBKEY_SIZE)
            .and_then(|b| <[u8; PUBKEY_SIZE]>::try_from(b.as_slice()).ok())
        else {
            family_visibility_reject("get", "invalid member query");
            return Response::json_error(400, "Invalid member");
        };
        if target != requester {
            if let Err(r) = enforce("visibility read", &requester, may_list) {
                return r;
            }
        }
        let level = match store.visibility_get(&target) {
            Ok(l) => l,
            Err(_) => return Response::json_error(500, "Store error"),
        };
        let monitored = match store.visibility_monitored_get(&target) {
            Ok(m) => m,
            Err(_) => return Response::json_error(500, "Store error"),
        };
        let monitoring = match store.monitoring_enabled() {
            Ok(m) => m,
            Err(_) => return Response::json_error(500, "Store error"),
        };
        let effective = if monitoring { level } else { crate::visibility::tables::VisibilityLevel::None };
        return Response::json(
            200,
            json!({
                "member_pubkey": hex_encode(&target),
                "level": level.as_str(),
                "monitored": monitored,
                "effective_level": effective.as_str(),
                "monitoring_enabled": monitoring,
            })
            .to_string(),
        );
    }
    if let Err(r) = enforce("visibility list", &requester, may_list) {
        return r;
    }
    let rows = match store.visibility_settings_list() {
        Ok(v) => v,
        Err(_) => return Response::json_error(500, "Store error"),
    };
    let monitoring = match store.monitoring_enabled() {
        Ok(m) => m,
        Err(_) => return Response::json_error(500, "Store error"),
    };
    let settings: Vec<serde_json::Value> = rows
        .iter()
        .map(|row| {
            let effective = if monitoring { row.level } else { crate::visibility::tables::VisibilityLevel::None };
            json!({
                "member_pubkey": hex_encode(&row.child_member_pubkey),
                "level": row.level.as_str(),
                "monitored": row.monitored,
                "effective_level": effective.as_str(),
                "set_by": hex_encode(&row.set_by),
                "updated_at": row.updated_at,
            })
        })
        .collect();
    Response::json(200, json!({ "visibility": settings, "monitoring_enabled": monitoring }).to_string())
}
