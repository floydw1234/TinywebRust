//! `/locations`.

use serde_json::json;

use crate::locations::tables::LocationRecord;
use crate::api::{ApiState, Request, Response};
use crate::api::auth::authenticate_enrolled;
use crate::hex_encode;
use crate::store::{PUBKEY_SIZE, Store};
use crate::store::permissions::PermissionScope;
use crate::store::permissions::PERMISSION_VIEW_LOCATION;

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
