//! `/household/config` and `/family/box-capabilities`.

use serde_json::json;

use crate::sync::hex_decode_32;
use crate::hex_encode;
use crate::api::{ApiState, json_body};
use crate::api::http::{Request, Response};
use crate::api::auth::{authenticate_enrolled, enforce, load_person};
use crate::store::now_epoch;
use crate::household::tables::DEFAULT_ENABLED_APPS;
use crate::content::{Length, TextLimit};

fn household_reject(context: &str, reason: &str) {
    eprintln!("api household: rejected {context}: {reason}");
}

fn box_capabilities_reject(context: &str, reason: &str) {
    eprintln!("api box-capabilities: rejected {context}: {reason}");
}

fn box_capabilities_json(
    caps: &std::collections::BTreeMap<String, crate::household::tables::BoxCapability>,
) -> serde_json::Value {
    let mut object = serde_json::Map::new();
    for (key, cap) in caps {
        let mut entry = json!({ "key_holder": cap.key_holder });
        if let Some(reader) = cap.reader_pubkey {
            entry["reader_pubkey"] = json!(hex_encode(&reader));
        }
        object.insert(key.clone(), entry);
    }
    serde_json::Value::Object(object)
}

/// Validate a box-capabilities map body: a JSON object mapping
/// 64-char hex pubkeys to `{"key_holder": bool}`. A wrapped
/// `{"box_capabilities": {...}}` body is also accepted. Returns the
/// normalized (lowercase-hex) map, or a clear error string.
fn parse_box_capabilities_body(
    body: &serde_json::Value,
) -> std::result::Result<std::collections::BTreeMap<String, crate::household::tables::BoxCapability>, String> {
    let map_value = match body.get("box_capabilities") {
        Some(inner) => inner,
        None => body,
    };
    let Some(object) = map_value.as_object() else {
        return Err(
            "Invalid box capabilities: body must be a JSON object mapping node pubkey hex to {\"key_holder\": bool}"
                .to_string(),
        );
    };
    let mut out = std::collections::BTreeMap::new();
    for (key, entry) in object {
        let Some(pubkey) = hex_decode_32(key) else {
            return Err(format!(
                "Invalid box capabilities: key {key:?} is not a 64-character hex pubkey"
            ));
        };
        let Some(entry_object) = entry.as_object() else {
            return Err(format!(
                "Invalid box capabilities: value for {key} must be an object with a bool key_holder"
            ));
        };
        let Some(key_holder) = entry_object.get("key_holder").and_then(|v| v.as_bool()) else {
            return Err(format!(
                "Invalid box capabilities: key_holder for {key} must be a bool"
            ));
        };
        // `reader_pubkey` is never accepted from the caller: the
        // store layer preserves the self-asserted stored value.
        out.insert(
            hex_encode(&pubkey),
            crate::household::tables::BoxCapability { key_holder, reader_pubkey: None },
        );
    }
    Ok(out)
}

/// `GET /family/box-capabilities` — any enrolled member reads the
/// map (phones need this to decide key distribution). Returns the
/// full JSON map: node pubkey hex -> `{"key_holder": bool}`.
pub(crate) fn handle_family_box_capabilities_get(state: &ApiState, request: &Request) -> Response {
    if let Err(r) = authenticate_enrolled(state, request, "box-capabilities get") {
        return r;
    }
    let caps = {
        let store = crate::store::lock_store(&state.store);
        store.household_box_capabilities()
    };
    match caps {
        Ok(caps) => Response::json(200, box_capabilities_json(&caps).to_string()),
        Err(e) => {
            box_capabilities_reject("get", &format!("store error: {e}"));
            Response::json_error(500, "Store error")
        }
    }
}

/// `PUT /family/box-capabilities` — founder exactly (not
/// super_user) replaces the map, mirroring
/// `PUT /family/monitoring`. Body is the full JSON map; malformed
/// bodies are refused with a clear error and logged.
pub(crate) fn handle_family_box_capabilities_put(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate_enrolled(state, request, "box-capabilities put") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let verdict = match load_person(&crate::store::lock_store(&state.store), &requester) {
        Ok(actor) => crate::policy::family::change_box_capabilities(&actor),
        Err(r) => return r,
    };
    if let Err(r) = enforce("box capabilities", &requester, verdict) {
        return r;
    }
    let Some(body) = json_body(request) else {
        box_capabilities_reject("put", "body is not valid JSON");
        return Response::json_error(400, "Invalid JSON body");
    };
    let caps = match parse_box_capabilities_body(&body) {
        Ok(c) => c,
        Err(e) => {
            box_capabilities_reject("put", &e);
            return Response::json_error(400, &e);
        }
    };
    let now = now_epoch();
    let result = {
        let store = crate::store::lock_store(&state.store);
        store.household_set_box_capabilities(&caps, &requester, now)
    };
    match result {
        Ok(()) => {
            // Reply with the stored map so preserved reader pubkeys show.
            let stored = {
                let store = crate::store::lock_store(&state.store);
                store.household_box_capabilities().unwrap_or(caps)
            };
            Response::json(200, box_capabilities_json(&stored).to_string())
        }
        Err(e) => {
            box_capabilities_reject("put", &format!("store error: {e}"));
            Response::json_error(500, "Store error")
        }
    }
}

/// A family's display name (P4).
pub(crate) const HOUSEHOLD_NAME: TextLimit = TextLimit { what: "family name", longest: Length::Characters(80) };

/// `GET /household/config` — `{"enabled_apps": [...],
/// "household_name": "..."}`: the family's enabled Apps and
/// its display name (P4; empty string until an admin sets
/// one). Any enrolled member may read it. The phone apps
/// treat a failure/404 as "show all Apps with a visible
/// warning", so this must be a correct 200.
pub(crate) fn handle_household_config_get(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate_enrolled(state, request, "config get") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let viewer = match load_person(&crate::store::lock_store(&state.store), &requester) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let (apps, name) = {
        let store = crate::store::lock_store(&state.store);
        (store.household_enabled_apps(), store.household_name())
    };
    match (apps, name) {
        (Ok(apps), Ok(name)) => {
            Response::json(200, json!({ "enabled_apps": apps, "household_name": name, "dataset_kind": if state.is_neighborhood { "neighborhood" } else { "home" }, "capabilities": { "can_edit": crate::policy::allowed(crate::policy::family::edit_house_config(&viewer)), "can_represent_family": !state.is_neighborhood && crate::policy::allowed(crate::policy::family::represent_in_neighborhoods(&viewer)) } }).to_string())
        }
        _ => Response::json_error(500, "Store error"),
    }
}

/// `POST /household/config` — replace the enabled-Apps
/// list and/or set the household display name (P4).
/// Admin-only: the requester must be a household admin —
/// founder or super_user role, or a P3 helper
/// (`member_is_admin` covers all three). A non-admin
/// attempt is logged and refused 403, never silent.
/// Body (JSON): `{"enabled_apps": ["messages", ...]}` and/or
/// `{"household_name": "..."}`; at least one field is
/// required. The answer carries both current values.
pub(crate) fn handle_household_config_set(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate_enrolled(state, request, "config set") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let verdict = match load_person(&crate::store::lock_store(&state.store), &requester) {
        Ok(actor) => crate::policy::family::edit_house_config(&actor),
        Err(r) => return r,
    };
    if let Err(r) = enforce("house config", &requester, verdict) {
        return r;
    }
    let Some(body) = json_body(request) else {
        household_reject("config set", "body is not valid JSON");
        return Response::json_error(400, "Invalid JSON body");
    };
    let has_name = body.get("household_name").is_some();
    let new_name: Option<String> = if has_name {
        let Some(name) = body
            .get("household_name")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
        else {
            household_reject("config set", "missing or invalid household_name");
            return Response::json_error(400, "Missing or invalid household_name");
        };
        if let Err(e) = HOUSEHOLD_NAME.check(&name) {
            household_reject("config set", "household_name is too long");
            return Response::content_refused(&e.into());
        }
        Some(name)
    } else {
        None
    };
    if !has_name && body.get("enabled_apps").is_none() {
        household_reject("config set", "no household_name or enabled_apps field");
        return Response::json_error(400, "Missing household_name or enabled_apps");
    }
    if body.get("enabled_apps").is_none() {
        // Name-only update: store the name, echo both values.
        let now = now_epoch();
        let result = {
            let store = crate::store::lock_store(&state.store);
            match new_name.as_deref() {
                Some(name) => store.household_set_name(name, &requester, now).and_then(|()| {
                    Ok((store.household_enabled_apps()?, store.household_name()?))
                }),
                None => Err(crate::store::Error::InvalidArgument("no update".into())),
            }
        };
        return match result {
            Ok((apps, name)) => {
                Response::json(200, json!({ "enabled_apps": apps, "household_name": name, "dataset_kind": if state.is_neighborhood { "neighborhood" } else { "home" } }).to_string())
            }
            Err(_) => Response::json_error(500, "Store error"),
        };
    }
    let Some(apps_value) = body.get("enabled_apps").and_then(|v| v.as_array()) else {
        household_reject("config set", "missing or invalid enabled_apps");
        return Response::json_error(400, "Missing or invalid enabled_apps");
    };
    if apps_value.is_empty() {
        household_reject("config set", "enabled_apps is empty");
        return Response::json_error(400, "enabled_apps must not be empty");
    }
    let mut apps: Vec<String> = Vec::new();
    for value in apps_value {
        let Some(app) = value.as_str().filter(|s| !s.is_empty()) else {
            household_reject("config set", "enabled_apps holds a non-string or empty entry");
            return Response::json_error(400, "Invalid enabled_apps entry");
        };
        if !DEFAULT_ENABLED_APPS.contains(&app) {
            household_reject("config set", &format!("unknown app id {app}"));
            return Response::json_error(400, &format!("Unknown app id: {app}"));
        }
        if !apps.iter().any(|a| a == app) {
            apps.push(app.to_string());
        }
    }
    if apps.is_empty() {
        household_reject("config set", "enabled_apps is empty after validation");
        return Response::json_error(400, "enabled_apps must not be empty");
    }
    let now = now_epoch();
    let result = {
        let store = crate::store::lock_store(&state.store);
        store.household_set_enabled_apps(&apps, &requester, now).and_then(|()| {
            if let Some(name) = new_name.as_deref() {
                store.household_set_name(name, &requester, now)?;
            }
            Ok((store.household_enabled_apps()?, store.household_name()?))
        })
    };
    match result {
        Ok((apps, name)) => {
            Response::json(200, json!({ "enabled_apps": apps, "household_name": name, "dataset_kind": if state.is_neighborhood { "neighborhood" } else { "home" } }).to_string())
        }
        Err(_) => Response::json_error(500, "Store error"),
    }
}
