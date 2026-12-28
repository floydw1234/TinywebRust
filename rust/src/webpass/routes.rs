//! `/web/*`: a browser asks to be let in, the member's phone answers, and
//! the browser acts for the member within its pass.

use serde_json::json;

use crate::api::auth::{
    authenticate_enrolled, authenticate_web_pass, REQUEST_FUTURE_SKEW, REQUEST_TIMESTAMP_WINDOW,
};
use crate::api::http::{Request, Response};
use crate::api::{json_body, json_hex_32, ApiState};
use crate::hex_encode;
use crate::store::now_epoch;
use crate::sync::hex_decode;
use crate::webpass::tables::{Begun, SigninState};
use crate::webpass::{Scope, WebPass, MAX_LABEL_BYTES, MAX_PASS_SECONDS};

fn reject(context: &str, reason: &str) {
    eprintln!("api web pass: rejected {context}: {reason}");
}

fn hex16(text: &str) -> Option<[u8; 16]> {
    hex_decode(text).and_then(|b| <[u8; 16]>::try_from(b.as_slice()).ok())
}

fn body_request_id(body: &serde_json::Value) -> Option<[u8; 16]> {
    body.get("request_id").and_then(|v| v.as_str()).and_then(hex16)
}

fn in_window(timestamp: u64, now: u64) -> bool {
    timestamp <= now.saturating_add(REQUEST_FUTURE_SKEW)
        && timestamp >= now.saturating_sub(REQUEST_TIMESTAMP_WINDOW)
}

/// What a browser calls itself, as it arrives: trimmed, at most
/// [`MAX_LABEL_BYTES`], no control characters.
fn clean_label(raw: &str) -> Option<String> {
    let label = raw.trim();
    (label.len() <= MAX_LABEL_BYTES && !label.chars().any(char::is_control)).then(|| label.to_string())
}

/// `POST /web/signin/begin` — a browser shows its key and a fresh request
/// id in a QR code and registers them here, proving it holds the key
/// (`identity::web_signin_digest`). Nothing is granted: the request waits
/// five minutes for the member's phone, then is gone.
pub(crate) fn handle_signin_begin(state: &ApiState, request: &Request) -> Response {
    if let Err(r) = state.open_doors.enter(crate::api::intake::OpenDoor::ComputerSignin, request, now_epoch()) {
        return r;
    }
    let Some(body) = json_body(request) else {
        reject("begin", "body is not valid JSON");
        return Response::json_error(400, "Invalid JSON body");
    };
    let (Some(request_id), Some(browser)) = (body_request_id(&body), json_hex_32(&body, "browser_pubkey")) else {
        reject("begin", "missing or invalid request_id / browser_pubkey");
        return Response::json_error(400, "Missing or invalid request_id or browser_pubkey");
    };
    let Some(label) = body.get("label").and_then(|v| v.as_str()).and_then(clean_label) else {
        reject("begin", "label missing, too long or not printable");
        return Response::json_error(400, "Invalid label");
    };
    let Some(timestamp) = body.get("timestamp").and_then(|v| v.as_u64()) else {
        reject("begin", "missing timestamp");
        return Response::json_error(400, "Missing timestamp");
    };
    let now = now_epoch();
    if !in_window(timestamp, now) {
        reject("begin", "timestamp out of window");
        return Response::json_error(403, "This computer's clock is off; set it and try again");
    }
    let Some(signature) = body.get("signature").and_then(|v| v.as_str()).and_then(hex_decode) else {
        reject("begin", "missing signature");
        return Response::json_error(400, "Missing signature");
    };
    if crate::identity::verify_web_signin(&browser, &request_id, timestamp, &label, &signature).is_err() {
        reject("begin", "browser signature does not verify");
        return Response::json_error(403, "Invalid signature");
    }
    let store = crate::store::lock_store(&state.store);
    match store.web_signin_begin(&request_id, &browser, &label, now) {
        Ok(Begun::Waiting { expires_at }) => {
            Response::json(200, json!({ "status": "waiting", "expires_at": expires_at }).to_string())
        }
        Ok(Begun::Busy) => {
            reject("begin", "too many sign-ins already waiting");
            Response::json_error(429, "Too many sign-ins are waiting. Try again in a few minutes.")
        }
        Ok(Begun::Taken) => {
            reject("begin", "request id already used");
            Response::json_error(409, "That sign-in code is already used")
        }
        Err(e) => {
            reject("begin", &format!("store error: {e}"));
            Response::json_error(500, "Store error")
        }
    }
}

/// `GET /web/signin/status?request=<id>` — the browser asks whether its
/// request was answered. The request id is the browser's own secret
/// handle; the answer names only what the browser needs.
pub(crate) fn handle_signin_status(state: &ApiState, request: &Request) -> Response {
    let Some(request_id) = request.query_var("request").as_deref().and_then(hex16) else {
        return Response::json_error(400, "Missing or invalid request");
    };
    let now = now_epoch();
    let store = crate::store::lock_store(&state.store);
    let answer = match store.web_signin_state(&request_id, now) {
        Ok(SigninState::Waiting { expires_at, .. }) => json!({ "status": "waiting", "expires_at": expires_at }),
        Ok(SigninState::Approved { browser_pubkey }) => match store.web_pass_in_force(&browser_pubkey, now) {
            Ok(Some(pass)) => json!({
                "status": "approved",
                "member_pubkey": hex_encode(&pass.member_pubkey),
                "expires_at": pass.expires_at,
            }),
            // Approved, then revoked before the browser looked.
            Ok(None) => json!({ "status": "gone" }),
            Err(_) => return Response::json_error(500, "Store error"),
        },
        Ok(SigninState::Gone) => json!({ "status": "gone" }),
        Err(_) => return Response::json_error(500, "Store error"),
    };
    Response::json(200, answer.to_string())
}

/// Whether `member` may hold a pass for `browser`: no other member's
/// pass ever named that key, and it is no one's device or member key.
fn browser_key_is_free_for(store: &crate::store::Store, browser: &[u8; 32], member: &[u8; 32]) -> crate::store::Result<bool> {
    if store.member_for_device_pubkey(browser)?.is_some() || store.membership().is_member(browser)? {
        return Ok(false);
    }
    Ok(store.web_pass_get(browser)?.is_none_or(|held| held.member_pubkey == *member))
}

/// `POST /web/signin/approve` — the member's phone, having shown the
/// person what is asking, answers a waiting request with a pass it signed
/// with the member key: for exactly the key and label the browser
/// registered, for a scope this box knows, issued now and for at most
/// [`MAX_PASS_SECONDS`]. A request is answered once.
pub(crate) fn handle_signin_approve(state: &ApiState, request: &Request) -> Response {
    let member = match authenticate_enrolled(state, request, "web sign-in approve") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let Some(body) = json_body(request) else {
        reject("approve", "body is not valid JSON");
        return Response::json_error(400, "Invalid JSON body");
    };
    let (Some(request_id), Some(browser)) = (body_request_id(&body), json_hex_32(&body, "browser_pubkey")) else {
        reject("approve", "missing or invalid request_id / browser_pubkey");
        return Response::json_error(400, "Missing or invalid request_id or browser_pubkey");
    };
    let Some(scope) = body.get("scope").and_then(|v| v.as_str()).and_then(Scope::parse) else {
        reject("approve", "unknown scope");
        return Response::json_error(400, "Unknown scope");
    };
    let label = body.get("label").and_then(|v| v.as_str()).unwrap_or_default().to_string();
    let (Some(issued_at), Some(expires_at)) = (
        body.get("issued_at").and_then(|v| v.as_u64()),
        body.get("expires_at").and_then(|v| v.as_u64()),
    ) else {
        reject("approve", "missing issued_at / expires_at");
        return Response::json_error(400, "Missing issued_at or expires_at");
    };
    let Some(signature) = body.get("signature").and_then(|v| v.as_str()).and_then(hex_decode) else {
        reject("approve", "missing signature");
        return Response::json_error(400, "Missing signature");
    };
    let now = now_epoch();
    if !in_window(issued_at, now) {
        reject("approve", "issued_at out of window");
        return Response::json_error(403, "This phone's clock is off; set it and try again");
    }
    if expires_at <= issued_at || expires_at - issued_at > MAX_PASS_SECONDS {
        reject("approve", &format!("pass would last {}s", expires_at.saturating_sub(issued_at)));
        return Response::json_error(400, "A web sign-in lasts at most 30 days");
    }
    let pass = WebPass {
        browser_pubkey: browser,
        member_pubkey: member,
        scope,
        label,
        issued_at,
        expires_at,
        signature,
        revoked_at: None,
    };
    if !pass.in_force(now) {
        reject("approve", "member signature over the pass does not verify");
        return Response::json_error(403, "Invalid signature");
    }
    let store = crate::store::lock_store(&state.store);
    match store.web_signin_state(&request_id, now) {
        Ok(SigninState::Waiting { browser_pubkey, label, .. }) => {
            if browser_pubkey != browser || label != pass.label {
                reject("approve", "pass names another key or label than the request");
                return Response::json_error(409, "This code does not match the sign-in on the computer");
            }
        }
        Ok(SigninState::Approved { .. }) | Ok(SigninState::Gone) => {
            reject("approve", "request is not waiting");
            return Response::json_error(404, "This sign-in has expired or was already used. Start again on the computer.");
        }
        Err(e) => {
            reject("approve", &format!("store error: {e}"));
            return Response::json_error(500, "Store error");
        }
    }
    // A browser key is one member's for good, and never anyone's
    // device or member key: a record it signed must always name the
    // member who let it in.
    match browser_key_is_free_for(&store, &browser, &member) {
        Ok(true) => {}
        Ok(false) => {
            reject("approve", "browser key is already someone else's, or a device or member key");
            return Response::json_error(409, "This computer was signed in by someone else. Start again on the computer.");
        }
        Err(e) => {
            reject("approve", &format!("store error: {e}"));
            return Response::json_error(500, "Store error");
        }
    }
    match store.web_signin_approve(&request_id, &pass, now) {
        Ok(true) => {
            eprintln!(
                "api web pass: {} let browser {} in until {}",
                crate::enroll::routes::enroll_key_prefix(&member),
                crate::enroll::routes::enroll_key_prefix(&browser),
                expires_at
            );
            Response::json(200, json!({ "status": "approved", "expires_at": expires_at }).to_string())
        }
        Ok(false) => {
            reject("approve", "request stopped waiting meanwhile");
            Response::json_error(404, "This sign-in has expired or was already used. Start again on the computer.")
        }
        Err(e) => {
            reject("approve", &format!("store error: {e}"));
            Response::json_error(500, "Store error")
        }
    }
}

fn pass_json(pass: &WebPass) -> serde_json::Value {
    json!({
        "browser_pubkey": hex_encode(&pass.browser_pubkey),
        "label": pass.label,
        "scope": pass.scope.as_str(),
        "issued_at": pass.issued_at,
        "expires_at": pass.expires_at,
    })
}

/// `GET /web/passes` — the browsers the requesting member has let in and
/// not taken back.
pub(crate) fn handle_list_passes(state: &ApiState, request: &Request) -> Response {
    let member = match authenticate_enrolled(state, request, "web passes") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let store = crate::store::lock_store(&state.store);
    match store.web_passes_of(&member, now_epoch()) {
        Ok(passes) => Response::json(
            200,
            json!({ "passes": passes.iter().map(pass_json).collect::<Vec<_>>() }).to_string(),
        ),
        Err(_) => Response::json_error(500, "Store error"),
    }
}

/// `POST /web/passes/revoke` — the member takes back one browser's pass.
/// Only their own.
pub(crate) fn handle_revoke_pass(state: &ApiState, request: &Request) -> Response {
    let member = match authenticate_enrolled(state, request, "web pass revoke") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let Some(browser) = json_body(request).as_ref().and_then(|b| json_hex_32(b, "browser_pubkey")) else {
        reject("revoke", "missing or invalid browser_pubkey");
        return Response::json_error(400, "Missing or invalid browser_pubkey");
    };
    let store = crate::store::lock_store(&state.store);
    match store.web_pass_revoke(&member, &browser, now_epoch()) {
        Ok(true) => Response::json(200, json!({ "status": "revoked" }).to_string()),
        Ok(false) => {
            reject("revoke", "no live pass of this member for that browser");
            Response::json_error(404, "No such sign-in")
        }
        Err(_) => Response::json_error(500, "Store error"),
    }
}

/// `GET /web/me` — a signed-in browser asks who it acts for and until when.
pub(crate) fn handle_web_me(state: &ApiState, request: &Request) -> Response {
    let pass = match authenticate_web_pass(state, request, Scope::LivingRoomUploads, "me") {
        Ok(p) => p,
        Err(r) => return r,
    };
    let store = crate::store::lock_store(&state.store);
    let username = match store.active_users_list(true) {
        Ok(rows) => rows.into_iter().find(|r| r.pubkey == pass.member_pubkey).map(|r| r.username),
        Err(_) => return Response::json_error(500, "Store error"),
    };
    Response::json(
        200,
        json!({
            "member_pubkey": hex_encode(&pass.member_pubkey),
            "username": username.unwrap_or_default(),
            "scope": pass.scope.as_str(),
            "expires_at": pass.expires_at,
        })
        .to_string(),
    )
}

/// `POST /web/signout` — a signed-in browser ends its own pass.
pub(crate) fn handle_web_signout(state: &ApiState, request: &Request) -> Response {
    let pass = match authenticate_web_pass(state, request, Scope::LivingRoomUploads, "sign out") {
        Ok(p) => p,
        Err(r) => return r,
    };
    let store = crate::store::lock_store(&state.store);
    match store.web_pass_revoke(&pass.member_pubkey, &pass.browser_pubkey, now_epoch()) {
        Ok(_) => Response::json(200, json!({ "status": "signed_out" }).to_string()),
        Err(_) => Response::json_error(500, "Store error"),
    }
}
