//! `/push/register`, `/push/unregister`, `/push/controls` and
//! `/push/notices`.

use serde_json::json;

use crate::api::{ApiState, json_body, Request, Response};
use crate::enroll::routes::enroll_key_prefix;
use crate::api::auth::authenticate_enrolled;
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
