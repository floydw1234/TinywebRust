//! `/photo-comments`.

use serde_json::json;

use crate::api::{ApiState, Request, Response};
use crate::api::auth::authenticate_enrolled;
use crate::sync::hex_decode;
use crate::hex_encode;

fn photowall_reject(context: &str, reason: &str) {
    eprintln!("api photo-comments: rejected {context}: {reason}");
}

/// `GET /photo-comments?photo=<hex>&since=<unix seconds>` —
/// comments on one photo blob, posting order (envelope ingest
/// order). Any enrolled member may read.
pub(crate) fn handle_photo_comments(state: &ApiState, request: &Request) -> Response {
    if let Err(r) = authenticate_enrolled(state, request, "photo comments") {
        return r;
    }
    let Some(photo_id) = request
        .query_var("photo")
        .and_then(|v| hex_decode(&v))
        .filter(|b| b.len() == 32)
    else {
        photowall_reject("comments", "missing or invalid photo query variable");
        return Response::json_error(400, "Missing or invalid photo");
    };
    let since: u64 = match request.query_var("since") {
        Some(v) => match v.parse::<u64>() {
            Ok(n) => n,
            Err(_) => {
                photowall_reject("comments", "invalid since query variable");
                return Response::json_error(400, "Invalid since");
            }
        },
        None => 0,
    };
    let mut photo = [0u8; 32];
    photo.copy_from_slice(&photo_id);
    match crate::store::lock_store(&state.store).photo_comments_for_blob(&photo, since) {
        Ok(rows) => {
            let comments: Vec<serde_json::Value> = rows
                .iter()
                .map(|c| {
                    json!({
                        "photo": hex_encode(&c.photo_blob_id),
                        "text": c.text,
                        "comment_id": hex_encode(&c.comment_id),
                        "member_pubkey": hex_encode(&c.actor_member_pubkey),
                        "device_pubkey": hex_encode(&c.actor_device_pubkey),
                        "created_at": c.created_at,
                    })
                })
                .collect();
            let count = comments.len();
            Response::json(
                200,
                json!({ "comments": comments, "count": count }).to_string(),
            )
        }
        Err(_) => Response::json_error(500, "Store error"),
    }
}
