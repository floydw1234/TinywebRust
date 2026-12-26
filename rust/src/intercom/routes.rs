//! `/announcements`.

use serde_json::json;

use crate::api::{ApiState, Request, Response};
use crate::api::auth::authenticate_enrolled;
use crate::hex_encode;

fn intercom_reject(context: &str, reason: &str) {
    eprintln!("api announcements: rejected {context}: {reason}");
}

/// `GET /announcements` — house intercom lines, newest first
/// (cap 20), leaving out any whose time is up; each row says
/// `show_until` (Unix seconds). Any enrolled member may read.
pub(crate) fn handle_announcements(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate_enrolled(state, request, "announcements") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let loaded = {
        let store = crate::store::lock_store(&state.store);
        store
            .house_announcements_list(crate::intercom::ANNOUNCEMENTS_LIST_CAP, crate::store::now_epoch())
            .and_then(|rows| Ok((rows, store.may_post_announcement(&requester)?)))
    };
    match loaded {
        Ok((rows, may_post)) => {
            let announcements: Vec<serde_json::Value> = rows
                .iter()
                .map(|a| {
                    json!({
                        "text": a.text,
                        "created_at": a.created_at,
                        "show_until": a.show_until(),
                        "member_pubkey": hex_encode(&a.actor_member_pubkey),
                        "device_pubkey": hex_encode(&a.actor_device_pubkey),
                    })
                })
                .collect();
            let count = announcements.len();
            Response::json(
                200,
                json!({
                    "announcements": announcements,
                    "count": count,
                    "capabilities": { "can_post": crate::policy::allowed(may_post) },
                })
                .to_string(),
            )
        }
        Err(_) => {
            intercom_reject("list", "store error");
            Response::json_error(500, "Store error")
        }
    }
}
