//! `/household/config`.

use serde_json::json;

use crate::api::{ApiState, json_body};
use crate::api::http::{Request, Response};
use crate::api::auth::{authenticate_enrolled, enforce, load_person};
use crate::store::now_epoch;
use crate::household::tables::DEFAULT_ENABLED_APPS;
use crate::content::{Length, TextLimit};

fn household_reject(context: &str, reason: &str) {
    eprintln!("api household: rejected {context}: {reason}");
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
