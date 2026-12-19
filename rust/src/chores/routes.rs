//! `/chores`.

use serde_json::json;

use crate::api::{ApiState, Request, Response};
use crate::api::auth::load_person;
use crate::api::auth::authenticate_enrolled;
use crate::hex_encode;

fn chores_reject(context: &str, reason: &str) {
    eprintln!("api chores: rejected {context}: {reason}");
}

/// `GET /chores` — chore definitions with folded state. Any
/// enrolled member may read (device-auth).
pub(crate) fn handle_chores(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate_enrolled(state, request, "chores") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let viewer = match load_person(&crate::store::lock_store(&state.store), &requester) {
        Ok(p) => p,
        Err(r) => return r,
    };
    match crate::store::lock_store(&state.store).chores_list() {
        Ok(rows) => {
            let chores: Vec<serde_json::Value> = rows
                .iter()
                .map(|c| {
                    json!({
                        "chore_id": c.chore_id.to_string(),
                        "title": c.title,
                        "kid_pubkey": hex_encode(&c.kid_member_pubkey),
                        "repeat": c.repeat,
                        "state": c.state,
                        "created_at": c.created_at,
                        "creator_pubkey": hex_encode(&c.creator_member_pubkey),
                        "capabilities": {
                            "can_mark_done": crate::policy::allowed(crate::policy::family::mark_chore_done(
                                &requester, &c.kid_member_pubkey,
                            )),
                        },
                    })
                })
                .collect();
            let count = chores.len();
            Response::json(200, json!({
                "chores": chores,
                "count": count,
                "capabilities": { "can_manage": crate::policy::allowed(crate::policy::family::manage_chores(&viewer)) },
            }).to_string())
        }
        Err(_) => {
            chores_reject("list", "store error");
            Response::json_error(500, "Store error")
        }
    }
}
