//! `/locations`, and the older `/location/*`.

use serde_json::json;
use prost::Message as _;

use crate::locations::tables::LocationRecord;
use crate::api::{ApiState, query_limit, Request, Response};
use crate::api::auth::{authenticate, authenticate_enrolled};
use crate::{hex_encode, validation};
use crate::proto::{ClientRequest, Envelope};
use crate::api::http::MAX_BODY_BYTES;
use crate::store::{now_epoch, PUBKEY_SIZE, Store};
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

/// Every header recipient must have exactly one matching keywrap
/// (the envelope analogue of C `client_request_validate_recipients`,
/// applied to a converted submission).
pub(crate) fn envelope_recipients_have_keywraps(envelope: &Envelope) -> bool {
    let Some(header) = envelope.header.as_ref() else {
        return false;
    };
    if header.recipients_pubkey.is_empty()
        || envelope.keywraps.len() != header.recipients_pubkey.len()
    {
        return false;
    }
    header.recipients_pubkey.iter().all(|recipient| {
        envelope
            .keywraps
            .iter()
            .any(|w| w.recipient_pubkey.len() == 32 && &w.recipient_pubkey == recipient)
    })
}

/// `POST /location/update`. DESIGN.md 2.1: the submission is a
/// signed `Envelope` (what [`client_request_to_envelope`] would
/// have produced from a C `ClientRequest`); it is validated as an
/// envelope, stored via the envelope location store and the
/// envelope itself is broadcast — no `ClientRequest` on the wire
/// and no legacy `gossip_messages` write.
pub(crate) fn handle_submit_location_update(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate(state, request) {
        Ok(k) => k,
        Err(r) => return r,
    };
    if request.body.is_empty() {
        return Response::json_error(400, "Empty body");
    }
    if request.body.len() > MAX_BODY_BYTES {
        return Response::json_error(413, "Payload too large");
    }
    let envelope = match Envelope::decode(request.body.as_slice()) {
        Ok(e) => e,
        Err(_) => return Response::json_error(400, "Invalid protobuf"),
    };
    if let Err(e) = validation::gossip_validate_envelope(
        &envelope,
        &state.validation_config,
        now_epoch(),
    ) {
        let result = Err(e);
        return Response::json_error(
            400,
            validation::gossip_validation_error_string(&result),
        );
    }
    if !envelope_recipients_have_keywraps(&envelope) {
        return Response::json_error(400, "Invalid recipients (missing keywraps)");
    }
    let header = envelope.header.as_ref().expect("validated envelope has header");
    let sender: [u8; PUBKEY_SIZE] =
        match header.sender_pubkey.as_slice().try_into() {
            Ok(k) => k,
            Err(_) => return Response::json_error(400, "Invalid message format"),
        };
    if requester != sender {
        return Response::json_error(403, "Requester must match request sender");
    }
    {
        let store = crate::store::lock_store(&state.store);
        // C `location_permissions_check_submit`: a registered user
        // may submit their own location updates.
        match store.user_exists(&sender) {
            Ok(true) => {}
            Ok(false) => return Response::json_error(403, "Sender not registered"),
            Err(_) => return Response::json_error(500, "Store error"),
        }
        for recipient in &header.recipients_pubkey {
            let Ok(recipient_key) =
                <[u8; PUBKEY_SIZE]>::try_from(recipient.as_slice())
            else {
                return Response::json_error(403, "Recipient not registered");
            };
            match store.user_exists(&recipient_key) {
                Ok(true) => {}
                Ok(false) => return Response::json_error(403, "Recipient not registered"),
                Err(_) => return Response::json_error(500, "Store error"),
            }
        }
    }
    let digest = crate::store::location_store_compute_digest_envelope(&envelope);
    // C `client_request_get_expiration`: header timestamp + 7 days.
    let expires_at = header
        .timestamp
        .wrapping_add(validation::CLIENT_REQUEST_TTL_SECONDS);
    {
        let mut store = crate::store::lock_store(&state.store);
        match store.location_store_has_seen(&digest) {
            Ok(true) => return Response::json(202, "{\"status\":\"duplicate\"}"),
            Ok(false) => {}
            Err(_) => return Response::json_error(500, "Internal error"),
        }
        if store
            .location_store_save_envelope(&envelope, expires_at)
            .is_err()
        {
            return Response::json_error(500, "Storage failed");
        }
        let _ = store.location_store_mark_seen(&digest, expires_at);
    }
    if let Some(gossip) = &state.gossip {
        let service = gossip.lock().unwrap();
        let _ = service.broadcast_envelope(&envelope);
    }
    Response::json(202, "{\"status\":\"accepted\"}")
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
