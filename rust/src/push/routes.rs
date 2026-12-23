//! `/push/register`, `/push/unregister`, `/push/controls` and
//! `/push/notices`.

use serde_json::json;

use crate::api::{ApiState, json_body, Request, Response};
use crate::enroll::routes::enroll_key_prefix;
use crate::api::auth::authenticate_enrolled;
use crate::family::tables::HouseholdMemberRole;
use crate::store::{now_epoch, PUBKEY_SIZE};
use crate::sync::hex_decode_32;
use crate::hex_encode;

fn push_reject(context: &str, reason: &str) {
    eprintln!("push: rejected {context}: {reason}");
}

/// Resolve which of the caller's devices a push register /
/// unregister acts on. The body may name `device_pubkey` (hex);
/// it must be an enrolled, currently trusted device of the
/// caller. Without one, the caller's sole trusted device is
/// used; several trusted devices with none named is a 400 (the
/// caller must say which device the token belongs to), and no
/// trusted device is a 403.
fn resolve_push_device(
    state: &ApiState,
    requester: &[u8; PUBKEY_SIZE],
    body: &serde_json::Value,
    context: &str,
) -> Result<[u8; PUBKEY_SIZE], Response> {
    let now = now_epoch();
    let store = crate::store::lock_store(&state.store);
    if let Some(value) = body.get("device_pubkey") {
        if !value.is_null() {
            let Some(device) = value.as_str().and_then(hex_decode_32) else {
                push_reject(context, "invalid device_pubkey");
                return Err(Response::json_error(400, "Invalid device_pubkey"));
            };
            return match store.device_is_trusted(requester, &device, now) {
                Ok(true) => Ok(device),
                Ok(false) => {
                    push_reject(
                        context,
                        &format!(
                            "device {} is not an enrolled device of the caller",
                            enroll_key_prefix(&device)
                        ),
                    );
                    Err(Response::json_error(403, "Device not enrolled"))
                }
                Err(_) => Err(Response::json_error(500, "Store error")),
            };
        }
    }
    let devices = match store.device_list(requester) {
        Ok(d) => d,
        Err(_) => return Err(Response::json_error(500, "Store error")),
    };
    let mut trusted = Vec::new();
    for device in &devices {
        match store.device_is_trusted(requester, &device.device_pubkey, now) {
            Ok(true) => trusted.push(device.device_pubkey),
            Ok(false) => {}
            Err(_) => return Err(Response::json_error(500, "Store error")),
        }
    }
    match trusted.as_slice() {
        [only] => Ok(*only),
        [] => {
            push_reject(context, "caller has no enrolled device");
            Err(Response::json_error(403, "Not enrolled"))
        }
        _ => {
            push_reject(context, "device_pubkey required: caller has several devices");
            Err(Response::json_error(
                400,
                "device_pubkey required: caller has several enrolled devices",
            ))
        }
    }
}

/// The validated platform from a push body
/// ([`crate::push::PUSH_PLATFORMS`]), a 400 otherwise.
fn push_platform(body: &serde_json::Value, context: &str) -> Result<String, Response> {
    match body.get("platform").and_then(|v| v.as_str()) {
        Some(p) if crate::push::is_valid_platform(p) => Ok(p.to_string()),
        _ => {
            push_reject(context, "missing or invalid platform");
            Err(Response::json_error(400, "Missing or invalid platform"))
        }
    }
}

/// `POST /push/register` — an enrolled device registers its
/// own push token. Authenticated like the
/// other member endpoints (TWREQUEST, member key) and gated on
/// enrollment: unenrolled callers are refused. Body (JSON):
/// `{"platform": "apns"|"apns-alert"|"fcm", "token": "<string>",
/// "environment": "sandbox"|"production"}` (environment
/// optional, default `sandbox`; `device_pubkey` optional hex,
/// see [`resolve_push_device`]). Upserts on (device, platform).
/// Only the token's 8-char prefix is ever logged.
pub(crate) fn handle_push_register(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate_enrolled(state, request, "push register") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let Some(body) = json_body(request) else {
        push_reject("register", "invalid JSON body");
        return Response::json_error(400, "Invalid JSON body");
    };
    let platform = match push_platform(&body, "register") {
        Ok(p) => p,
        Err(r) => return r,
    };
    let token = match body.get("token").and_then(|v| v.as_str()) {
        Some(t) if !t.trim().is_empty() => t.to_string(),
        _ => {
            push_reject("register", "missing or empty token");
            return Response::json_error(400, "Missing or empty token");
        }
    };
    let environment = match body.get("environment") {
        None | Some(serde_json::Value::Null) => crate::push::DEFAULT_PUSH_ENVIRONMENT.to_string(),
        Some(v) => match v.as_str() {
            Some(e) if crate::push::is_valid_environment(e) => e.to_string(),
            _ => {
                push_reject("register", "invalid environment");
                return Response::json_error(400, "Invalid environment");
            }
        },
    };
    let device = match resolve_push_device(state, &requester, &body, "register") {
        Ok(d) => d,
        Err(r) => return r,
    };
    {
        let store = crate::store::lock_store(&state.store);
        if store
            .push_token_upsert(&requester, &device, &platform, &token, &environment, now_epoch())
            .is_err()
        {
            return Response::json_error(500, "Store error");
        }
    }
    eprintln!(
        "push: registered platform={platform} environment={environment} token={} member={} device={}",
        crate::push::token_prefix(&token),
        enroll_key_prefix(&requester),
        enroll_key_prefix(&device)
    );
    Response::json(
        200,
        json!({
            "status": "registered",
            "platform": platform,
            "environment": environment,
            "device_pubkey": hex_encode(&device),
        })
        .to_string(),
    )
}

/// Parse `"HH:MM"` to minutes of day.
fn parse_hhmm(text: &str) -> Option<u32> {
    let (h, m) = text.split_once(':')?;
    let h: u32 = h.parse().ok()?;
    let m: u32 = m.parse().ok()?;
    if h > 23 || m > 59 {
        return None;
    }
    Some(h * 60 + m)
}

fn format_hhmm(minutes: u32) -> String {
    format!("{:02}:{:02}", minutes / 60, minutes % 60)
}

/// The effective control record for `member` of this family,
/// as the Settings client reads it: every category with its
/// effective level (stored choice, else the module default),
/// which categories were set explicitly, mutes, quiet hours,
/// and the content-preview opt-in.
fn controls_json(
    store: &crate::store::Store,
    member: &[u8; PUBKEY_SIZE],
) -> Result<serde_json::Value, Response> {
    let record = store
        .notification_control_get(member)
        .map_err(|_| Response::json_error(500, "Store error"))?;
    let role = store.member_role_get(member).unwrap_or(HouseholdMemberRole::User);
    let mut categories = serde_json::Map::new();
    let mut explicit = Vec::new();
    for category in crate::push::CATEGORIES {
        let stored = record
            .as_ref()
            .and_then(|r| r.categories.get(category.as_str()))
            .and_then(|v| crate::push::Decision::from_str(v));
        let effective = stored.unwrap_or_else(|| {
            crate::push::default_decision(*category, false, role)
        });
        if stored.is_some() {
            explicit.push(json!(category.as_str()));
        }
        categories.insert(category.as_str().to_string(), json!(effective.as_str()));
    }
    let quiet_hours = match record.as_ref().map(|r| (r.quiet_start, r.quiet_end)) {
        Some((Some(start), Some(end))) => json!({
            "start": format_hhmm(start),
            "end": format_hhmm(end),
        }),
        _ => serde_json::Value::Null,
    };
    Ok(json!({
        "member_pubkey": hex_encode(member),
        "role": role.as_str(),
        "categories": categories,
        "explicit": explicit,
        "muted_senders": record
            .as_ref()
            .map(|r| r.muted_senders.iter().map(|k| hex_encode(k)).collect::<Vec<_>>())
            .unwrap_or_default(),
        "quiet_hours": quiet_hours,
        "content_preview": record.as_ref().map(|r| r.content_preview).unwrap_or(false),
        "updated_at": record.as_ref().map(|r| r.updated_at).unwrap_or(0),
        "updated_by": record
            .as_ref()
            .and_then(|r| r.updated_by)
            .map(|k| hex_encode(&k)),
    }))
}

/// Who may touch `target`'s record: the user themself, or a
/// founder/super user writing a kid's (`user`/`fledgling`)
/// record. Anything else is a 403 — never another adult's.
fn controls_write_allowed(
    writer: &[u8; PUBKEY_SIZE],
    writer_admin: bool,
    target: &[u8; PUBKEY_SIZE],
    target_role: HouseholdMemberRole,
) -> bool {
    writer == target
        || (writer_admin
            && matches!(
                target_role,
                HouseholdMemberRole::User
                    | HouseholdMemberRole::Fledgling
            ))
}

/// `GET /push/controls?member=<hex>` — the caller's effective
/// notification controls in this family (own record, or a
/// kid's record for a founder/super user). A missing `member`
/// means the caller. Missing record = defaults, still a 200.
pub(crate) fn handle_push_controls_get(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate_enrolled(state, request, "push controls get") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let target = match request.query_var("member") {
        Some(hex) => match crate::sync::hex_decode_32(&hex) {
            Some(k) => k,
            None => return Response::json_error(400, "Invalid member"),
        },
        None => requester,
    };
    let store = crate::store::lock_store(&state.store);
    let writer_admin = store.member_role_get(&requester).unwrap_or(HouseholdMemberRole::User).is_admin();
    let target_role = store.member_role_get(&target).unwrap_or(HouseholdMemberRole::User);
    if !controls_write_allowed(&requester, writer_admin, &target, target_role) {
        push_reject("controls get", "caller may not read this record");
        return Response::json_error(403, "Not your notification controls");
    }
    match controls_json(&store, &target) {
        Ok(body) => Response::json(200, body.to_string()),
        Err(r) => r,
    }
}

/// `PUT /push/controls` — write (merge) one control record in
/// this family. Body (JSON, all fields optional):
/// `{"member_pubkey": "<hex, default caller>",
///   "categories": {"direct_message": "instant"|"digest"|"off", ...},
///   "muted_senders": ["<hex>", ...],
///   "quiet_hours": {"start": "HH:MM", "end": "HH:MM"} | null,
///   "content_preview": bool}`.
/// Enforced here, at the write (never by convention): only the
/// record's own user, or a founder/super user for a kid's
/// record; a non-admin writer may only quiet a kid-role record,
/// never loosen it; the content-preview opt-in changes only
/// for a founder/super user.
pub(crate) fn handle_push_controls_put(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate_enrolled(state, request, "push controls put") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let Some(body) = json_body(request) else {
        push_reject("controls put", "invalid JSON body");
        return Response::json_error(400, "Invalid JSON body");
    };
    let target = match body.get("member_pubkey") {
        None | Some(serde_json::Value::Null) => requester,
        Some(_) => match crate::api::json_hex_32(&body, "member_pubkey") {
            Some(k) => k,
            None => return Response::json_error(400, "Invalid member_pubkey"),
        },
    };
    let store = crate::store::lock_store(&state.store);
    let writer_role = store.member_role_get(&requester).unwrap_or(HouseholdMemberRole::User);
    let target_role = store.member_role_get(&target).unwrap_or(HouseholdMemberRole::User);
    if !controls_write_allowed(&requester, writer_role.is_admin(), &target, target_role) {
        push_reject("controls put", "caller may not write this record");
        return Response::json_error(403, "Not your notification controls");
    }
    let stored = match store.notification_control_get(&target) {
        Ok(r) => r,
        Err(_) => return Response::json_error(500, "Store error"),
    };
    let mut merged = stored.clone().unwrap_or(
        crate::push::tables::NotificationControlRecord {
            member_pubkey: target,
            categories: std::collections::BTreeMap::new(),
            muted_senders: Vec::new(),
            quiet_start: None,
            quiet_end: None,
            content_preview: false,
            updated_at: 0,
            updated_by: None,
        },
    );
    // Categories: merge per key; unknown names/levels are 400.
    if let Some(cats) = body.get("categories") {
        let Some(obj) = cats.as_object() else {
            push_reject("controls put", "categories is not an object");
            return Response::json_error(400, "Invalid categories");
        };
        for (name, level) in obj {
            let (Some(_), Some(level)) = (
                crate::push::Category::from_str(name),
                level.as_str().and_then(crate::push::Decision::from_str),
            ) else {
                push_reject("controls put", "unknown category or level");
                return Response::json_error(400, "Unknown category or level");
            };
            merged.categories.insert(name.clone(), level.as_str().to_string());
        }
    }
    if let Some(muted) = body.get("muted_senders") {
        let Some(list) = muted.as_array() else {
            push_reject("controls put", "muted_senders is not a list");
            return Response::json_error(400, "Invalid muted_senders");
        };
        let mut keys = Vec::new();
        for item in list {
            let Some(key) = item.as_str().and_then(crate::sync::hex_decode_32) else {
                push_reject("controls put", "invalid muted sender");
                return Response::json_error(400, "Invalid muted_senders");
            };
            keys.push(key);
        }
        merged.muted_senders = keys;
    }
    let mut clears_quiet_hours = false;
    if let Some(quiet) = body.get("quiet_hours") {
        if quiet.is_null() {
            clears_quiet_hours = merged.quiet_start.is_some();
            merged.quiet_start = None;
            merged.quiet_end = None;
        } else {
            let (Some(start), Some(end)) = (
                quiet.get("start").and_then(|v| v.as_str()).and_then(parse_hhmm),
                quiet.get("end").and_then(|v| v.as_str()).and_then(parse_hhmm),
            ) else {
                push_reject("controls put", "invalid quiet_hours");
                return Response::json_error(400, "Invalid quiet_hours");
            };
            merged.quiet_start = Some(start);
            merged.quiet_end = Some(end);
        }
    }
    if let Some(preview) = body.get("content_preview") {
        let Some(preview) = preview.as_bool() else {
            push_reject("controls put", "invalid content_preview");
            return Response::json_error(400, "Invalid content_preview");
        };
        // Founder-controlled opt-in: only an admin writer may
        // change it, in either direction.
        if preview != merged.content_preview && !writer_role.is_admin() {
            push_reject("controls put", "content preview is founder-controlled");
            return Response::json_error(403, "Content preview is founder-controlled");
        }
        merged.content_preview = preview;
    }
    // Kid loosening is a founder/super decision: a non-admin
    // writer of a kid-role record may only keep or quiet each
    // category, and may not clear quiet hours.
    if !writer_role.is_admin()
        && matches!(
            target_role,
            HouseholdMemberRole::User
                | HouseholdMemberRole::Fledgling
        )
    {
        let effective = |record: &Option<crate::push::tables::NotificationControlRecord>,
                         category: crate::push::Category| {
            record
                .as_ref()
                .and_then(|r| r.categories.get(category.as_str()))
                .and_then(|v| crate::push::Decision::from_str(v))
                .unwrap_or_else(|| {
                    crate::push::default_decision(category, false, target_role)
                })
        };
        for category in crate::push::CATEGORIES {
            if effective(&Some(merged.clone()), *category) > effective(&stored, *category) {
                push_reject("controls put", "loosening a kid record needs a founder");
                return Response::json_error(
                    403,
                    "Loosening a kid's notifications is a founder decision",
                );
            }
        }
        if clears_quiet_hours {
            push_reject("controls put", "clearing quiet hours needs a founder");
            return Response::json_error(
                403,
                "Loosening a kid's notifications is a founder decision",
            );
        }
    }
    merged.updated_at = now_epoch();
    merged.updated_by = Some(requester);
    if store.notification_control_put(&merged).is_err() {
        return Response::json_error(500, "Store error");
    }
    eprintln!(
        "push: controls written member={} by={}",
        enroll_key_prefix(&target),
        enroll_key_prefix(&requester)
    );
    match controls_json(&store, &target) {
        Ok(body) => Response::json(200, body.to_string()),
        Err(r) => r,
    }
}

/// `POST /push/notices` — what happened for the caller, in the
/// words their phone shows. Body (JSON): `{"after": <id>}`, the
/// `latest` of the phone's previous answer, or `{}` the first time
/// ([`crate::push::notices_for`]). A POST, because what is told
/// here is not pushed again.
pub(crate) fn handle_push_notices(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate_enrolled(state, request, "push notices") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let after = match json_body(request).as_ref().map(|body| body.get("after")) {
        Some(None | Some(serde_json::Value::Null)) => None,
        Some(Some(id)) if id.is_i64() => id.as_i64(),
        _ => {
            push_reject("notices", "invalid body");
            return Response::json_error(400, "Invalid after");
        }
    };
    let store = crate::store::lock_store(&state.store);
    match crate::push::notices_for(&store, &requester, after, now_epoch()) {
        Ok((notices, latest)) => {
            let notices: Vec<_> = notices
                .iter()
                .map(|n| json!({ "id": n.id, "title": n.title, "text": n.text, "created_at": n.created_at }))
                .collect();
            Response::json(200, json!({ "notices": notices, "latest": latest }).to_string())
        }
        Err(e) => {
            eprintln!("push: reading notices failed: {e}");
            Response::json_error(500, "Store error")
        }
    }
}

/// `POST /push/unregister` — delete the caller's push token
/// row for one platform. Body (JSON): `{"platform": ...}`
/// (`device_pubkey` optional, as in register). Deleting a row
/// that does not exist is still a 200.
pub(crate) fn handle_push_unregister(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate_enrolled(state, request, "push unregister") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let Some(body) = json_body(request) else {
        push_reject("unregister", "invalid JSON body");
        return Response::json_error(400, "Invalid JSON body");
    };
    let platform = match push_platform(&body, "unregister") {
        Ok(p) => p,
        Err(r) => return r,
    };
    let device = match resolve_push_device(state, &requester, &body, "unregister") {
        Ok(d) => d,
        Err(r) => return r,
    };
    let deleted = {
        let store = crate::store::lock_store(&state.store);
        match store.push_token_delete(&device, &platform) {
            Ok(d) => d,
            Err(_) => return Response::json_error(500, "Store error"),
        }
    };
    eprintln!(
        "push: unregistered platform={platform} deleted={deleted} member={} device={}",
        enroll_key_prefix(&requester),
        enroll_key_prefix(&device)
    );
    Response::json(
        200,
        json!({
            "status": "unregistered",
            "platform": platform,
            "deleted": deleted,
        })
        .to_string(),
    )
}
