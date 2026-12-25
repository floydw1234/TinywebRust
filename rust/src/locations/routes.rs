//! `/locations` and `/location/*`.

use serde_json::json;

use crate::locations::tables::LocationRecord;
use crate::api::{ApiState, query_limit, Request, Response};
use crate::api::auth::{authenticate, authenticate_enrolled};
use crate::hex_encode;
use crate::proto::{ClientRequest, Envelope};
use crate::store::{PUBKEY_SIZE, Store};
use crate::store::permissions::PermissionScope;
use crate::store::permissions::PERMISSION_VIEW_LOCATION;
use crate::sync::hex_decode_32;

fn locations_reject(context: &str, reason: &str) {
    eprintln!("api locations: rejected {context}: {reason}");
}

fn location_json(location: &LocationRecord) -> serde_json::Value {
    json!({
        "member_pubkey": hex_encode(&location.actor_member_pubkey),
        "latitude": location.latitude,
        "longitude": location.longitude,
        "accuracy": location.accuracy,
        "updated_at": location.updated_at,
    })
}

/// `GET /locations` — the current location per member: the
/// newest location version held for each member who is
/// sharing. Members with no record, and members whose newest
/// version is a `sharing_off` tombstone, are absent.
///
/// Why a dedicated endpoint: submission reuses the generic
/// `POST /content/submit` (content type 164), but the generic
/// `GET /content/recent` fetch is keyed by envelope
/// sender/recipient and location envelopes are addressed to
/// no key (like events/reactions), so it cannot serve every
/// member's current location; this projection-backed
/// endpoint can. Only enrolled members may read it, and only
/// locations they may view (self + permitted members) are returned.
pub(crate) fn handle_list_locations(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate_enrolled(state, request, "locations") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let records = {
        let store = crate::store::lock_store(&state.store);
        match store.locations_list() {
            Ok(records) => {
                let mut kept = Vec::new();
                let mut failure = None;
                for record in records {
                    // Helpers do not live in the house: their
                    // location is never a resident location.
                    match store.member_is_helper(&record.actor_member_pubkey) {
                        Ok(true) => continue,
                        Ok(false) => {
                            if location_can_view(&store, &requester, &record.actor_member_pubkey) {
                                kept.push(record);
                            }
                        }
                        Err(e) => {
                            failure = Some(e);
                            break;
                        }
                    }
                }
                match failure {
                    Some(e) => Err(e),
                    None => Ok(kept),
                }
            }
            Err(e) => Err(e),
        }
    };
    match records {
        Ok(records) => {
            let locations: Vec<serde_json::Value> =
                records.iter().map(location_json).collect();
            let count = locations.len();
            Response::json(
                200,
                json!({ "locations": locations, "count": count }).to_string(),
            )
        }
        Err(_) => {
            locations_reject("list", "store error");
            Response::json_error(500, "Store error")
        }
    }
}

/// Port of `client_request_to_envelope`: field-for-field mapping
/// of a C client request onto an envelope (header fields,
/// payload nonce/ciphertext, ephemeral key, keywraps and the
/// signature are copied verbatim). Returns `None` exactly where
/// the C function returns NULL (missing header, a key field of
/// the wrong length, or an empty ciphertext/wrapped key).
pub fn client_request_to_envelope(request: &ClientRequest) -> Option<Envelope> {
    let req_hdr = request.header.as_ref()?;
    if req_hdr.sender_pubkey.len() != 32 {
        return None;
    }
    for recipient in &req_hdr.recipients_pubkey {
        if recipient.len() != 32 {
            return None;
        }
    }
    if request.payload_nonce.len() != 24
        || request.ephemeral_pubkey.len() != 32
        || request.payload_ciphertext.is_empty()
        || request.signature.len() != 64
    {
        return None;
    }
    let mut keywraps = Vec::with_capacity(request.keywraps.len());
    for wrap in &request.keywraps {
        if wrap.recipient_pubkey.len() != 32
            || wrap.key_nonce.len() != 24
            || wrap.wrapped_key.is_empty()
        {
            return None;
        }
        keywraps.push(crate::proto::RecipientKeyWrap {
            recipient_pubkey: wrap.recipient_pubkey.clone(),
            key_nonce: wrap.key_nonce.clone(),
            wrapped_key: wrap.wrapped_key.clone(),
        });
    }
    Some(Envelope {
        header: Some(crate::proto::EnvelopeHeader {
            version: req_hdr.version,
            content_type: req_hdr.content_type,
            schema_version: req_hdr.schema_version,
            timestamp: req_hdr.timestamp,
            sender_pubkey: req_hdr.sender_pubkey.clone(),
            recipients_pubkey: req_hdr.recipients_pubkey.clone(),
            group_id: req_hdr.group_id.clone(),
        }),
        payload_nonce: request.payload_nonce.clone(),
        ephemeral_pubkey: request.ephemeral_pubkey.clone(),
        payload_ciphertext: request.payload_ciphertext.clone(),
        keywraps,
        signature: request.signature.clone(),
    })
}

/// C `location_permissions_check_view`: self always, otherwise a
/// VIEW_LOCATION grant in a supervised/global/direct scope.
pub(crate) fn location_can_view(
    store: &Store,
    requester: &[u8; PUBKEY_SIZE],
    user: &[u8; PUBKEY_SIZE],
) -> bool {
    if requester == user {
        return true;
    }
    store.check_user_permission(
        requester,
        PERMISSION_VIEW_LOCATION,
        PermissionScope::SupervisedUsers,
    ) || store.check_user_permission(
        requester,
        PERMISSION_VIEW_LOCATION,
        PermissionScope::Global,
    ) || store.check_user_permission(
        requester,
        PERMISSION_VIEW_LOCATION,
        PermissionScope::Direct,
    )
}

fn path_user_pubkey(request: &Request) -> Option<[u8; PUBKEY_SIZE]> {
    let segment = request.path.rsplit('/').next()?;
    hex_decode_32(segment)
}

pub(crate) fn handle_get_location(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate(state, request) {
        Ok(k) => k,
        Err(r) => return r,
    };
    let Some(user) = path_user_pubkey(request) else {
        return Response::json_error(400, "Invalid user_id format");
    };
    let latest = {
        let store = crate::store::lock_store(&state.store);
        if !location_can_view(&store, &requester, &user) {
            return Response::json_error(403, "Forbidden");
        }
        store.location_store_get_latest(&user)
    };
    let latest = match latest {
        Ok(Some(d)) => d,
        Ok(None) => return Response::json_error(404, "Location not found"),
        Err(_) => return Response::json_error(500, "Store error"),
    };
    let body = json!({
        "is_envelope": latest.is_envelope,
        "data_hex": hex_encode(&latest.data),
    });
    Response::json(200, body.to_string())
}

pub(crate) fn handle_get_location_history(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate(state, request) {
        Ok(k) => k,
        Err(r) => return r,
    };
    let Some(user) = path_user_pubkey(request) else {
        return Response::json_error(400, "Invalid user_id format");
    };
    let limit = query_limit(request, 50);
    let offset: u32 = match request.query_var("offset") {
        Some(v) => match v.parse::<i64>() {
            Ok(parsed) if parsed >= 0 => parsed as u32,
            _ => 0,
        },
        None => 0,
    };
    let history = {
        let store = crate::store::lock_store(&state.store);
        if !location_can_view(&store, &requester, &user) {
            return Response::json_error(403, "Forbidden");
        }
        store.location_store_get_history(&user, limit, offset)
    };
    let history = match history {
        Ok(h) => h,
        Err(_) => return Response::json_error(500, "Failed to query history"),
    };
    let updates: Vec<_> = history
        .iter()
        .filter(|d| !d.data.is_empty())
        .map(|d| json!({ "is_envelope": d.is_envelope, "data_hex": hex_encode(&d.data) }))
        .collect();
    let count = updates.len();
    Response::json(
        200,
        json!({ "updates": updates, "count": count }).to_string(),
    )
}
