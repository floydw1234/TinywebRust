//! `/events` and `/events/:id`.

use serde_json::json;
use prost::Message as _;

use crate::events::tables::EventRecord;
use crate::api::{ApiState, authenticate, authenticate_enrolled, MAX_BODY_BYTES, Request, Response};
use crate::sync::hex_decode;
use crate::store::{now_epoch, PUBKEY_SIZE};
use crate::{hex_encode, validation};
use crate::proto::{CalendarEvent, Envelope};

fn events_reject(context: &str, reason: &str) {
    eprintln!("api events: rejected {context}: {reason}");
}

fn event_json(event: &EventRecord) -> serde_json::Value {
    json!({
        "event_id": hex_encode(&event.event_id),
        "title": event.title,
        "notes": event.notes,
        "location": event.location,
        "start_unix": event.start_unix,
        "end_unix": event.end_unix,
        "timezone": event.timezone,
        "all_day": event.all_day,
        "rrule": event.rrule,
        "recurring": !event.rrule.is_empty(),
        "created_by": hex_encode(&event.created_by),
        "created_at": event.created_at,
        "updated_at": event.updated_at,
        "deleted": event.deleted,
    })
}

fn parse_event_id(context: &str, event_id_hex: &str) -> Result<Vec<u8>, Response> {
    match hex_decode(event_id_hex) {
        Some(id) if id.len() == crate::events::EVENT_ID_SIZE => Ok(id),
        _ => {
            events_reject(context, &format!("invalid event id {event_id_hex}"));
            Err(Response::json_error(400, "Invalid event id"))
        }
    }
}

fn decode_event_envelope(context: &str, request: &Request) -> Result<Envelope, Response> {
    if request.body.is_empty() {
        events_reject(context, "empty body");
        return Err(Response::json_error(400, "Empty body"));
    }
    if request.body.len() > MAX_BODY_BYTES {
        events_reject(context, "body too large");
        return Err(Response::json_error(413, "Payload too large"));
    }
    let envelope = match Envelope::decode(request.body.as_slice()) {
        Ok(e) => e,
        Err(_) => {
            events_reject(context, "body is not a valid Envelope protobuf");
            return Err(Response::json_error(400, "Invalid protobuf"));
        }
    };
    match envelope.header.as_ref() {
        Some(h) if h.content_type == crate::events::CONTENT_CALENDAR_EVENT => Ok(envelope),
        Some(h) => {
            events_reject(
                context,
                &format!("content type {} is not a calendar event", h.content_type),
            );
            Err(Response::json_error(400, "Not a calendar event envelope"))
        }
        None => {
            events_reject(context, "envelope has no header");
            Err(Response::json_error(400, "Invalid envelope"))
        }
    }
}

/// The shared event submission core behind `POST /events`,
/// `PUT|POST /events/:id`, `DELETE /events/:id` (and, in its
/// own flow, `/content/submit`): envelope validation, full
/// event verification (signatures, actor enrollment,
/// creator/parent authorization, version rule), dedup,
/// storage with event retention, projection, broadcast.
/// Returns the verified record and whether the envelope was
/// already held (a duplicate, not an error).
fn submit_event_envelope(
    state: &ApiState,
    requester: &[u8; PUBKEY_SIZE],
    envelope: &Envelope,
) -> Result<(CalendarEvent, bool), Response> {
    if let Err(e) = validation::gossip_validate_envelope(
        envelope,
        &state.validation_config,
        now_epoch(),
    ) {
        events_reject("submit", &format!("envelope validation failed: {e}"));
        return Err(Response::json_error(400, &e.to_string()));
    }
    let event = {
        let store = crate::store::lock_store(&state.store);
        match crate::events::verify_event_envelope(&store, envelope, now_epoch()) {
            Ok(event) => event,
            Err(e) => {
                events_reject("submit", &format!("event rejected: {e}"));
                return Err(Response::json_error(
                    403,
                    &format!("Calendar event rejected: {e}"),
                ));
            }
        }
    };
    if event.actor_member_pubkey != requester.as_slice() {
        events_reject(
            "submit",
            &format!(
                "event actor member {} is not the requester {}",
                hex_encode(&event.actor_member_pubkey),
                hex_encode(requester)
            ),
        );
        return Err(Response::json_error(
            403,
            "Event actor must be the requesting member",
        ));
    }
    let digest = crate::store::location_store_compute_digest_envelope(envelope);
    let expires_at = crate::events::event_expires_at(
        &event,
        validation::gossip_validation_expiration(envelope, &state.validation_config),
    );
    let duplicate = {
        let store = crate::store::lock_store(&state.store);
        match store.gossip_store_has_seen(&digest) {
            Ok(true) => true,
            Ok(false) => {
                if store.gossip_store_save_envelope(envelope, expires_at).is_err() {
                    return Err(Response::json_error(500, "Storage failed"));
                }
                if let Err(e) = store.gossip_store_mark_seen(&digest, expires_at) {
                    events_reject("submit", &format!("mark_seen failed: {e}"));
                    return Err(Response::json_error(500, "Store error"));
                }
                if let Err(e) = store.events_project_pending() {
                    events_reject("submit", &format!("events projection failed: {e}"));
                    return Err(Response::json_error(500, "Projection failed"));
                }
                false
            }
            Err(_) => return Err(Response::json_error(500, "Internal error")),
        }
    };
    if !duplicate {
        if let Some(gossip) = &state.gossip {
            let service = gossip.lock().unwrap();
            let _ = service.broadcast_envelope(envelope);
        }
    }
    Ok((event, duplicate))
}

fn event_submit_response(state: &ApiState, event: &CalendarEvent, duplicate: bool) -> Response {
    let record = {
        let store = crate::store::lock_store(&state.store);
        store.event_get(&event.event_id)
    };
    let status = if duplicate { "duplicate" } else { "accepted" };
    match record {
        Ok(Some(rec)) => Response::json(
            202,
            json!({ "status": status, "event": event_json(&rec) }).to_string(),
        ),
        _ => Response::json(202, json!({ "status": status }).to_string()),
    }
}

/// `POST /events` — create an event (or issue any version of
/// it): the body is one signed `CONTENT_CALENDAR_EVENT`
/// envelope, exactly as on the generalized `/content/submit`
/// path. Replies 202 with the projected record.
pub(crate) fn handle_create_event(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate(state, request) {
        Ok(k) => k,
        Err(r) => return r,
    };
    let envelope = match decode_event_envelope("create", request) {
        Ok(e) => e,
        Err(r) => return r,
    };
    match submit_event_envelope(state, &requester, &envelope) {
        Ok((event, duplicate)) => event_submit_response(state, &event, duplicate),
        Err(r) => r,
    }
}

/// `PUT|POST /events/:id` — issue a new version of one event;
/// the envelope in the body must name the same event id as
/// the path.
pub(crate) fn handle_update_event(state: &ApiState, request: &Request, event_id_hex: &str) -> Response {
    let requester = match authenticate(state, request) {
        Ok(k) => k,
        Err(r) => return r,
    };
    let event_id = match parse_event_id("update", event_id_hex) {
        Ok(id) => id,
        Err(r) => return r,
    };
    let envelope = match decode_event_envelope("update", request) {
        Ok(e) => e,
        Err(r) => return r,
    };
    match CalendarEvent::decode(envelope.payload_ciphertext.as_slice()) {
        Ok(event) if event.event_id == event_id => {}
        Ok(event) => {
            events_reject(
                "update",
                &format!(
                    "path event id {} does not match envelope event id {}",
                    event_id_hex,
                    hex_encode(&event.event_id)
                ),
            );
            return Response::json_error(400, "Event id mismatch");
        }
        Err(_) => {
            events_reject("update", "payload does not decode as CalendarEvent");
            return Response::json_error(400, "Invalid event payload");
        }
    }
    match submit_event_envelope(state, &requester, &envelope) {
        Ok((event, duplicate)) => event_submit_response(state, &event, duplicate),
        Err(r) => r,
    }
}

/// `DELETE /events/:id` — delete an event by issuing its
/// tombstone version. A deletion is a family fact, so it is
/// content, not a bare API call (DESIGN.md §5): the body must
/// carry the signed tombstone envelope (`deleted = true`) for
/// the event named in the path, signed by the creator's — or
/// a recorded parent of the creator's — device.
pub(crate) fn handle_delete_event(state: &ApiState, request: &Request, event_id_hex: &str) -> Response {
    let requester = match authenticate(state, request) {
        Ok(k) => k,
        Err(r) => return r,
    };
    let event_id = match parse_event_id("delete", event_id_hex) {
        Ok(id) => id,
        Err(r) => return r,
    };
    if request.body.is_empty() {
        events_reject(
            "delete",
            "DELETE requires the signed tombstone envelope in the body",
        );
        return Response::json_error(
            400,
            "DELETE requires the signed tombstone envelope in the body",
        );
    }
    let envelope = match decode_event_envelope("delete", request) {
        Ok(e) => e,
        Err(r) => return r,
    };
    match CalendarEvent::decode(envelope.payload_ciphertext.as_slice()) {
        Ok(event) if event.event_id == event_id && event.deleted => {}
        Ok(event) if event.event_id == event_id => {
            events_reject("delete", "envelope is not a tombstone version (deleted = false)");
            return Response::json_error(400, "Not a tombstone version");
        }
        Ok(event) => {
            events_reject(
                "delete",
                &format!(
                    "path event id {} does not match envelope event id {}",
                    event_id_hex,
                    hex_encode(&event.event_id)
                ),
            );
            return Response::json_error(400, "Event id mismatch");
        }
        Err(_) => {
            events_reject("delete", "payload does not decode as CalendarEvent");
            return Response::json_error(400, "Invalid event payload");
        }
    }
    match submit_event_envelope(state, &requester, &envelope) {
        Ok((event, duplicate)) => event_submit_response(state, &event, duplicate),
        Err(r) => r,
    }
}

/// `GET /events/:id` — one event's currently held version
/// (including a tombstone; the record says `deleted`).
pub(crate) fn handle_get_event(state: &ApiState, request: &Request, event_id_hex: &str) -> Response {
    if let Err(r) = authenticate_enrolled(state, request, "event get") {
        return r;
    }
    let event_id = match parse_event_id("get", event_id_hex) {
        Ok(id) => id,
        Err(r) => return r,
    };
    let record = {
        let store = crate::store::lock_store(&state.store);
        store.event_get(&event_id)
    };
    match record {
        Ok(Some(rec)) => Response::json(200, json!({ "event": event_json(&rec) }).to_string()),
        Ok(None) => Response::json_error(404, "Event not found"),
        Err(_) => Response::json_error(500, "Store error"),
    }
}

fn query_i64(request: &Request, name: &str, default: i64) -> Result<i64, Response> {
    match request.query_var(name) {
        Some(v) => match v.parse::<i64>() {
            Ok(n) => Ok(n),
            Err(_) => {
                events_reject("list", &format!("invalid {name} query variable"));
                Err(Response::json_error(400, &format!("Invalid {name}")))
            }
        },
        None => Ok(default),
    }
}

/// `GET /events?from=<unix>&to=<unix>&include_deleted=1` —
/// the household calendar in a range: the newest version of
/// every event whose start falls in `[from, to)`, plus every
/// recurring series that started before `to` (occurrences are
/// not expanded in this phase; the RRULE rides along).
/// Tombstones are hidden unless `include_deleted=1`.
/// Defaults: from = 0, to = 2100-01-01 UTC.
pub(crate) fn handle_list_events(state: &ApiState, request: &Request) -> Response {
    if let Err(r) = authenticate_enrolled(state, request, "events") {
        return r;
    }
    let from = match query_i64(request, "from", 0) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let to = match query_i64(request, "to", 4_102_444_800) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let include_deleted = matches!(
        request.query_var("include_deleted").as_deref(),
        Some("1") | Some("true")
    );
    let records = {
        let store = crate::store::lock_store(&state.store);
        store.events_list_range(from, to, include_deleted)
    };
    match records {
        Ok(records) => {
            let events: Vec<serde_json::Value> = records.iter().map(event_json).collect();
            let count = events.len();
            Response::json(
                200,
                json!({ "events": events, "count": count }).to_string(),
            )
        }
        Err(_) => Response::json_error(500, "Store error"),
    }
}
