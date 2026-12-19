//! `/events/rsvps`.

use serde_json::json;

use crate::api::{ApiState, Request, Response};
use crate::api::auth::authenticate_enrolled;
use crate::hex_encode;

fn rsvp_reject(context: &str, reason: &str) {
    eprintln!("api events/rsvps: rejected {context}: {reason}");
}

/// `GET /events/rsvps?event=<hex>` — latest RSVP per member for
/// one calendar event. Any enrolled member may read; members
/// with no RSVP are omitted.
pub(crate) fn handle_event_rsvps(state: &ApiState, request: &Request) -> Response {
    if let Err(r) = authenticate_enrolled(state, request, "event rsvps") {
        return r;
    }
    let Some(event_hex) = request.query_var("event") else {
        rsvp_reject("list", "missing event query variable");
        return Response::json_error(400, "Missing event");
    };
    if event_hex.len() != crate::events::EVENT_ID_SIZE * 2
        || !event_hex.chars().all(|c| c.is_ascii_hexdigit())
    {
        rsvp_reject("list", "invalid event query variable");
        return Response::json_error(400, "Invalid event");
    }
    let mut event_id = [0u8; crate::events::EVENT_ID_SIZE];
    for i in 0..crate::events::EVENT_ID_SIZE {
        event_id[i] = u8::from_str_radix(&event_hex[i * 2..i * 2 + 2], 16).unwrap_or(0);
    }
    match crate::store::lock_store(&state.store).event_rsvps_for_event(&event_id) {
        Ok(rows) => {
            let rsvps: Vec<serde_json::Value> = rows
                .iter()
                .map(|r| {
                    json!({
                        "event": hex_encode(&r.event_id),
                        "status": r.status,
                        "member_pubkey": hex_encode(&r.actor_member_pubkey),
                        "device_pubkey": hex_encode(&r.actor_device_pubkey),
                        "updated_at": r.updated_at,
                    })
                })
                .collect();
            let count = rsvps.len();
            Response::json(
                200,
                json!({ "rsvps": rsvps, "count": count }).to_string(),
            )
        }
        Err(_) => {
            rsvp_reject("list", "store error");
            Response::json_error(500, "Store error")
        }
    }
}
