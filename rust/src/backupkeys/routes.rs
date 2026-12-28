//! `/members/backup-key` and `/enroll/backup-approve`.

use serde_json::json;

use crate::api::auth::{
    authenticate_enrolled, enforce, load_person, REQUEST_FUTURE_SKEW, REQUEST_TIMESTAMP_WINDOW,
};
use crate::api::{ApiState, json_body, json_hex_32};
use crate::api::http::{Request, Response};
use crate::store::{now_epoch, PUBKEY_SIZE};
use crate::sync::{hex_decode, hex_decode_32};
use crate::enroll::routes::enroll_key_prefix;
use crate::hex_encode;

fn backup_key_reject(context: &str, reason: &str) {
    eprintln!("api backup-key: rejected {context}: {reason}");
}

fn backup_key_json(row: &crate::backupkeys::tables::BackupKeyRow) -> serde_json::Value {
    json!({
        "member_pubkey": hex_encode(&row.member_pubkey),
        "backup_pubkey": row.backup_pubkey.map(|k| hex_encode(&k)),
        "set_by": hex_encode(&row.set_by),
        "updated_at": row.updated_at,
    })
}

fn backup_timestamp_in_window(timestamp: u64, now: u64) -> bool {
    timestamp <= now.saturating_add(REQUEST_FUTURE_SKEW)
        && timestamp >= now.saturating_sub(REQUEST_TIMESTAMP_WINDOW)
}

/// `POST /members/backup-key` — register or replace the
/// caller's backup key (Brief BK1). Authorized by the caller's
/// own TWREQUEST (member key) plus a member-key signature over
/// `backup_registration_digest(member, backup, timestamp)`.
/// Body (JSON): `backup_pubkey`, `timestamp`, `signature` (hex);
/// `member_pubkey` is optional and must name the caller. The
/// backup key itself can never authorize a (re)registration.
pub(crate) fn handle_backup_key_register(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate_enrolled(state, request, "backup-key register") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let Some(body) = json_body(request) else {
        backup_key_reject("register", "body is not valid JSON");
        return Response::json_error(400, "Invalid JSON body");
    };
    if let Some(claimed) = body.get("member_pubkey") {
        if !claimed.is_null() && json_hex_32(&body, "member_pubkey") != Some(requester) {
            backup_key_reject("register", "member_pubkey does not name the caller");
            return Response::json_error(403, "member_pubkey must name the caller");
        }
    }
    let Some(backup_pubkey) = json_hex_32(&body, "backup_pubkey") else {
        backup_key_reject("register", "missing or invalid backup_pubkey");
        return Response::json_error(400, "Missing or invalid backup_pubkey");
    };
    if backup_pubkey == requester || backup_pubkey == [0u8; PUBKEY_SIZE] {
        backup_key_reject("register", "backup_pubkey must be a separate key");
        return Response::json_error(400, "backup_pubkey must be a separate key");
    }
    let Some(timestamp) = body.get("timestamp").and_then(|v| v.as_u64()) else {
        backup_key_reject("register", "missing or invalid timestamp");
        return Response::json_error(400, "Missing or invalid timestamp");
    };
    let Some(signature) = body
        .get("signature")
        .and_then(|v| v.as_str())
        .and_then(hex_decode)
        .filter(|s| s.len() == 64)
    else {
        backup_key_reject("register", "missing or invalid signature");
        return Response::json_error(400, "Missing or invalid signature");
    };
    let now = now_epoch();
    if !backup_timestamp_in_window(timestamp, now) {
        backup_key_reject("register", "registration timestamp outside window");
        return Response::json_error(400, "Registration timestamp outside window");
    }
    if crate::identity::verify_backup_registration(
        &requester,
        &backup_pubkey,
        timestamp,
        &signature,
    )
    .is_err()
    {
        backup_key_reject("register", "registration signature rejected");
        return Response::json_error(401, "Invalid registration signature");
    }
    let store = crate::store::lock_store(&state.store);
    if store
        .backup_key_set(&requester, &backup_pubkey, &requester, timestamp, &signature)
        .is_err()
    {
        backup_key_reject("register", "store error");
        return Response::json_error(500, "Store error");
    }
    Response::json(
        200,
        json!({
            "member_pubkey": hex_encode(&requester),
            "backup_pubkey": hex_encode(&backup_pubkey),
            "set_by": hex_encode(&requester),
            "updated_at": timestamp,
        })
        .to_string(),
    )
}

/// `DELETE /members/backup-key` — clear a backup key (Brief
/// BK1): the member themself, or the founder for any member
/// (leaked-backup kill switch). A non-founder admin may not
/// clear another member's. Target: JSON body `member_pubkey`
/// or `?member=<hex>`; absent means the caller.
pub(crate) fn handle_backup_key_delete(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate_enrolled(state, request, "backup-key delete") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let mut target = requester;
    if let Some(hex) = request.query_var("member") {
        let Some(parsed) = hex_decode_32(&hex) else {
            backup_key_reject("delete", "invalid member query");
            return Response::json_error(400, "Invalid member");
        };
        target = parsed;
    } else if !request.body.is_empty() {
        let Some(body) = json_body(request) else {
            backup_key_reject("delete", "body is not valid JSON");
            return Response::json_error(400, "Invalid JSON body");
        };
        if let Some(parsed) = json_hex_32(&body, "member_pubkey") {
            target = parsed;
        } else if body.get("member_pubkey").is_some_and(|v| !v.is_null()) {
            backup_key_reject("delete", "missing or invalid member_pubkey");
            return Response::json_error(400, "Missing or invalid member_pubkey");
        }
    }
    let store = crate::store::lock_store(&state.store);
    let verdict = match load_person(&store, &requester) {
        Ok(actor) => crate::policy::family::clear_backup_key(&actor, &target),
        Err(r) => return r,
    };
    if let Err(r) = enforce("backup key clear", &requester, verdict) {
        return r;
    }
    let now = now_epoch();
    match store.backup_key_clear(&target, &requester, now) {
        Ok(true) => Response::json(
            200,
            json!({
                "status": "cleared",
                "member_pubkey": hex_encode(&target),
                "updated_at": now,
            })
            .to_string(),
        ),
        Ok(false) => {
            backup_key_reject("delete", "no backup key registered for member");
            Response::json_error(404, "No backup key registered")
        }
        Err(_) => Response::json_error(500, "Store error"),
    }
}

/// `GET /members/backup-key?member=<hex>` — any enrolled
/// member may check whether a member has a backup key. Replies
/// `backup_pubkey` + `updated_at`, or both `null` when none.
pub(crate) fn handle_backup_key_get(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate_enrolled(state, request, "backup-key get") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let viewer = match load_person(&crate::store::lock_store(&state.store), &requester) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let Some(hex) = request.query_var("member") else {
        backup_key_reject("get", "missing member query");
        return Response::json_error(400, "Missing member");
    };
    let Some(target) = hex_decode_32(&hex) else {
        backup_key_reject("get", "invalid member query");
        return Response::json_error(400, "Invalid member");
    };
    let store = crate::store::lock_store(&state.store);
    let mut body = match store.backup_key_get(&target) {
        Ok(Some(row)) => backup_key_json(&row),
        Ok(None) => json!({
            "member_pubkey": hex_encode(&target),
            "backup_pubkey": serde_json::Value::Null,
            "set_by": serde_json::Value::Null,
            "updated_at": serde_json::Value::Null,
        }),
        Err(_) => return Response::json_error(500, "Store error"),
    };
    body["capabilities"] = json!({
        "can_clear": crate::policy::allowed(crate::policy::family::clear_backup_key(&viewer, &target)),
    });
    Response::json(200, body.to_string())
}

/// `POST /enroll/backup-approve` — the backup blessing (Brief
/// BK1). Unauthenticated like `/enroll/approve`: the new device
/// has no credentials yet and the backup key is the authority.
/// Body (JSON): `member_pubkey`, `device_pubkey`,
/// `device_label`, `timestamp`, `signature` (hex; the backup
/// key over `backup_device_blessing_digest`). On success the
/// device is enrolled exactly as an approver-approved device
/// (same `devices` row and `device_is_trusted` distribution
/// check), the member's existing role/standing is untouched,
/// and old devices are NOT auto-revoked.
pub(crate) fn handle_enroll_backup_approve(state: &ApiState, request: &Request) -> Response {
    if let Err(r) = state.open_doors.enter(crate::api::intake::OpenDoor::Backup, request, now_epoch()) {
        return r;
    }
    let now = now_epoch();
    let Some(body) = json_body(request) else {
        backup_key_reject("backup-approve", "body is not valid JSON");
        return Response::json_error(400, "Invalid JSON body");
    };
    let Some(member_pubkey) = json_hex_32(&body, "member_pubkey") else {
        backup_key_reject("backup-approve", "missing or invalid member_pubkey");
        return Response::json_error(400, "Missing or invalid member_pubkey");
    };
    let context = format!("backup-approve member={}", enroll_key_prefix(&member_pubkey));
    let Some(device_pubkey) = json_hex_32(&body, "device_pubkey") else {
        backup_key_reject(&context, "missing or invalid device_pubkey");
        return Response::json_error(400, "Missing or invalid device_pubkey");
    };
    let Some(label) = body
        .get("device_label")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && s.chars().count() <= 128)
    else {
        backup_key_reject(&context, "missing or invalid device_label");
        return Response::json_error(400, "Missing or invalid device_label");
    };
    let Some(timestamp) = body.get("timestamp").and_then(|v| v.as_u64()) else {
        backup_key_reject(&context, "missing or invalid timestamp");
        return Response::json_error(400, "Missing or invalid timestamp");
    };
    let Some(signature) = body
        .get("signature")
        .and_then(|v| v.as_str())
        .and_then(hex_decode)
        .filter(|s| s.len() == 64)
    else {
        backup_key_reject(&context, "missing or invalid signature");
        return Response::json_error(400, "Missing or invalid signature");
    };
    if !backup_timestamp_in_window(timestamp, now) {
        backup_key_reject(&context, "blessing timestamp outside window");
        return Response::json_error(400, "Blessing timestamp outside window");
    }
    let store = crate::store::lock_store(&state.store);
    match store.user_exists(&member_pubkey) {
        Ok(true) => {}
        Ok(false) => {
            backup_key_reject(&context, "member is not an enrolled member");
            return Response::json_error(403, "Member is not enrolled");
        }
        Err(e) => {
            backup_key_reject(&context, &format!("store error reading member: {e}"));
            return Response::json_error(500, "Store error");
        }
    }
    match store.member_is_removed(&member_pubkey) {
        Ok(false) => {}
        Ok(true) => {
            backup_key_reject(&context, "member is not an enrolled member");
            return Response::json_error(403, "Member is not enrolled");
        }
        Err(e) => {
            backup_key_reject(&context, &format!("store error reading member removal: {e}"));
            return Response::json_error(500, "Store error");
        }
    }
    let Some(registration) = (match store.backup_key_get(&member_pubkey) {
        Ok(r) => r,
        Err(_) => return Response::json_error(500, "Store error"),
    }) else {
        backup_key_reject(&context, "no backup key registered for member");
        return Response::json_error(403, "No backup key registered");
    };
    let backup_pubkey = registration.backup_pubkey.expect("active row has a backup key");
    if crate::identity::verify_backup_blessing(
        &backup_pubkey,
        &member_pubkey,
        &device_pubkey,
        &label,
        timestamp,
        &signature,
    )
    .is_err()
    {
        backup_key_reject(&context, "blessing signature rejected");
        return Response::json_error(401, "Invalid blessing signature");
    }
    match store.device_get(&member_pubkey, &device_pubkey) {
        Ok(Some(existing)) => {
            backup_key_reject(
                &context,
                &format!("device already recorded with status {:?}", existing.status),
            );
            return Response::json_error(400, "Device already enrolled or revoked");
        }
        Ok(None) => {}
        Err(_) => return Response::json_error(500, "Store error"),
    }
    if let Ok(Some(owner)) = store.member_for_device_pubkey(&device_pubkey) {
        if owner != member_pubkey {
            backup_key_reject(&context, "device already enrolled for another member");
            return Response::json_error(400, "Device already enrolled or revoked");
        }
    }
    match store.device_enroll_backup_blessed(
        &member_pubkey,
        &device_pubkey,
        &label,
        timestamp,
        &signature,
        now,
    ) {
        Ok(()) => Response::json(
            200,
            json!({
                "status": "approved",
                "member_pubkey": hex_encode(&member_pubkey),
                "device_pubkey": hex_encode(&device_pubkey),
                "approver": "backup",
            })
            .to_string(),
        ),
        Err(e) => {
            backup_key_reject(&context, &format!("blessing enrollment failed: {e}"));
            Response::json_error(400, "Enrollment could not be completed")
        }
    }
}
