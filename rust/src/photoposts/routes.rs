//! `/photo-posts`.

use serde_json::json;

use crate::api::{ApiState, Request, Response};
use crate::api::auth::authenticate_enrolled;
use crate::hex_encode;

/// `GET /photo-posts` — every live photo blob left-joined
/// with its post (if any), newest first. Any enrolled
/// member may read.
pub(crate) fn handle_photo_posts(state: &ApiState, request: &Request) -> Response {
    if let Err(r) = authenticate_enrolled(state, request, "photo posts") {
        return r;
    }
    match crate::store::lock_store(&state.store).photo_wall_posts() {
        Ok(rows) => {
            let posts: Vec<serde_json::Value> = rows
                .iter()
                .map(|p| {
                    json!({
                        "post_id": p.post_id.as_ref().map(|id| hex_encode(id)),
                        "blob_id": hex_encode(&p.blob_id),
                        "caption": p.caption,
                        "poster_member_pubkey": hex_encode(&p.poster_member_pubkey),
                        "poster_device_pubkey": hex_encode(&p.poster_device_pubkey),
                        "created_at": p.created_at,
                        "blob_created_at": p.blob_created_at,
                        "size": p.size,
                        "kind": p.kind,
                        "filename": p.filename,
                        "comment_count": p.comment_count,
                    })
                })
                .collect();
            let count = posts.len();
            Response::json(
                200,
                json!({ "posts": posts, "count": count }).to_string(),
            )
        }
        Err(_) => Response::json_error(500, "Store error"),
    }
}
