//! `/devices/*` and `/household/devices`.

use serde_json::json;

use crate::api::{ApiState, json_body, json_hex_32, query_pubkey};
use crate::api::http::{Request, Response};
use crate::api::auth::{
    authenticate, load_person, REQUEST_FUTURE_SKEW, REQUEST_TIMESTAMP_WINDOW, RequestAuthResult,
    validate_request_auth_at,
};
use crate::{hex_encode, validation};
use crate::store::now_epoch;
use crate::sync::hex_decode;
use crate::devices::tables::DeviceStatus;

fn devices_reject(context: &str, reason: &str) {
    eprintln!("api devices: rejected {context}: {reason}");
}

/// The JSON shape one device is reported in — shared by the
/// C1 per-member list and the C4 household overview.
fn device_json(d: &crate::devices::tables::DeviceEntry) -> serde_json::Value {
    json!({
        "device_pubkey": hex_encode(&d.device_pubkey),
        "label": d.label,
        "status": match d.status {
            DeviceStatus::Active => "active",
            DeviceStatus::Revoked => "revoked",
        },
        "issued_at": d.issued_at,
        "expires_at": d.expires_at,
        "revoked_at": d.revoked_at,
    })
}

/// `GET /devices?member=<pubkey>` — one member's devices
/// (label, status, issued/expires). The caller must be that
/// member or a recorded parent of them; anyone else is refused
/// and logged.
pub(crate) fn handle_list_devices(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate(state, request) {
        Ok(k) => k,
        Err(r) => return r,
    };
    let Some(member) = query_pubkey(request, "member") else {
        devices_reject("list", "missing or invalid member query variable");
        return Response::json_error(400, "Missing member");
    };
    let store = crate::store::lock_store(&state.store);
    let allowed = if requester == member {
        true
    } else {
        match store.parents_of(&member) {
            Ok(parents) => parents.contains(&requester),
            Err(e) => {
                devices_reject("list", &format!("store error reading parents: {e}"));
                return Response::json_error(500, "Store error");
            }
        }
    };
    if !allowed {
        devices_reject(
            "list",
            &format!(
                "{} may not list devices of {} (not the member or a recorded parent)",
                hex_encode(&requester),
                hex_encode(&member)
            ),
        );
        return Response::json_error(403, "Forbidden");
    }
    let devices = match store.device_list(&member) {
        Ok(d) => d,
        Err(_) => return Response::json_error(500, "Store error"),
    };
    let list: Vec<serde_json::Value> = devices.iter().map(device_json).collect();
    Response::json(
        200,
        json!({ "member": hex_encode(&member), "devices": list }).to_string(),
    )
}

/// `GET /household/devices` — the whole household's members
/// with their devices (Phase C4). Unlike `GET /devices`, which
/// answers only for the member or a recorded parent, this
/// overview answers for ANY enrolled member: device pubkeys,
/// labels and statuses are household directory data — the
/// member list is already visible to every member via
/// `GET /users`, and device certificates are gossiped signed
/// records. No key material or private data is exposed, and
/// revocation permissions are unchanged (member themselves, or
/// the household founder via `POST /devices/revoke`). The
/// household founder's member pubkey rides along as a top-level
/// `founder_member_pubkey` so a client can offer a founder revoke
/// action exactly where the node will allow one, instead of
/// guessing. Unauthenticated and not-enrolled requesters are
/// refused and logged.
pub(crate) fn handle_household_devices(state: &ApiState, request: &Request) -> Response {
    let now = now_epoch();
    let store = crate::store::lock_store(&state.store);
    let requester = match validate_request_auth_at(
        request,
        &store,
        &state.request_replay_cache,
        now,
    ) {
        Ok(k) => k,
        Err(e) => {
            devices_reject(
                "household",
                &format!("unauthenticated overview request: {}", e.error_string()),
            );
            if matches!(e, RequestAuthResult::Error) {
                return Response::json_error(500, "Store error");
            }
            return Response::json_error(401, e.error_string());
        }
    };
    match store.membership().is_enrolled(&requester, now_epoch()) {
        Ok(true) => {}
        Ok(false) => {
            devices_reject(
                "household",
                &format!(
                    "{} is registered but not enrolled (no device on record)",
                    hex_encode(&requester)
                ),
            );
            return Response::json_error(403, "Not enrolled");
        }
        Err(e) => {
            devices_reject("household", &format!("store error reading enrollment: {e}"));
            return Response::json_error(500, "Store error");
        }
    }
    // The whole-household member listing (helpers included):
    // the one Store listing shared with `GET /users`.
    let rows = match store.active_users_list(true) {
        Ok(r) => r,
        Err(_) => return Response::json_error(500, "Store error"),
    };
    let founder_member_pubkey = store
        .member_role_founders_pubkey()
        .map(|f| f.map(|pk| hex_encode(&pk)))
        .unwrap_or_default();
    let mut members = Vec::new();
    for row in &rows {
        let member = row.pubkey;
        let devices = match store.device_list(&member) {
            Ok(d) => d.iter().map(device_json).collect::<Vec<_>>(),
            Err(_) => return Response::json_error(500, "Store error"),
        };
        members.push(json!({
            "member": hex_encode(&member),
            "username": row.username,
            // Compat stopgap: the parent-links model is gone and
            // `parents` is always empty, but shipped app decoders
            // (iOS HouseholdMember) still require the key - an
            // absent key makes the whole member list fail to load.
            "parents": [],
            "devices": devices,
        }));
    }
    Response::json(
        200,
        json!({ "founder_member_pubkey": founder_member_pubkey, "members": members }).to_string(),
    )
}

/// `POST /devices/revoke` — revoke one device. The household
/// founder (the member whose role is `founder`) is the only
/// revoker, signing with a trusted *device key* over the B2
/// revocation digest — body fields `founder_member_pubkey`,
/// `founder_device_pubkey`, `timestamp` and `signature` (the
/// founder's device key is not a `users` key, so, exactly as in
/// `/enroll/approve`, the authorization rides in the body rather
/// than the request headers). There is no self-revocation: a
/// request without valid founder authorization is refused 403,
/// including a member revoking their own device. The founder is
/// never a valid target and is refused 403 before other checks.
/// A `parent_links` row grants nothing: a non-founder signer is
/// refused even if recorded as a parent. The founder may target
/// any non-founder member's device. The revocation itself is the
/// B2 store operation; revoked devices are excluded from future
/// B4 distributions by the distribution machinery's trust check.
pub(crate) fn handle_revoke_device(state: &ApiState, request: &Request) -> Response {
    let Some(body) = json_body(request) else {
        devices_reject("revoke", "body is not valid JSON");
        return Response::json_error(400, "Invalid JSON body");
    };
    let Some(member) = json_hex_32(&body, "member_pubkey") else {
        devices_reject("revoke", "missing or invalid member_pubkey");
        return Response::json_error(400, "Missing or invalid member_pubkey");
    };
    let Some(device) = json_hex_32(&body, "device_pubkey") else {
        devices_reject("revoke", "missing or invalid device_pubkey");
        return Response::json_error(400, "Missing or invalid device_pubkey");
    };
    let reason = body
        .get("reason")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let now = now_epoch();

    // The founder is never a valid target, refused before any
    // authorization or device-existence check.
    {
        let store = crate::store::lock_store(&state.store);
        let verdict = match load_person(&store, &member) {
            Ok(target) => crate::policy::family::devices_can_be_revoked(&target),
            Err(r) => return r,
        };
        if let Err(refusal) = verdict {
            devices_reject("revoke", &format!("target member {}: {}", hex_encode(&member), refusal.message));
            return Response::refused(&refusal);
        }
    }

    // Founder mode is the only authorization: the household
    // founder's trusted device key signs the revocation digest
    // for the target device. A request without valid founder
    // authorization — including a member's TWREQUEST-signed
    // attempt to revoke their own device — is refused 403.
    {
        let (Some(founder_member), Some(founder_device)) = (
            json_hex_32(&body, "founder_member_pubkey"),
            json_hex_32(&body, "founder_device_pubkey"),
        ) else {
            devices_reject("revoke", "missing or incomplete founder authorization");
            return Response::json_error(403, "Founder authorization required");
        };
        let Some(timestamp) = body.get("timestamp").and_then(|v| v.as_u64()) else {
            devices_reject("revoke", "founder authorization has no timestamp");
            return Response::json_error(403, "Missing timestamp");
        };
        let Some(signature) = body
            .get("signature")
            .and_then(|v| v.as_str())
            .and_then(hex_decode)
            .filter(|s| s.len() == 64)
        else {
            devices_reject("revoke", "founder authorization has no valid signature");
            return Response::json_error(403, "Missing or invalid signature");
        };
        let store = crate::store::lock_store(&state.store);
        let verdict = match (load_person(&store, &founder_member), load_person(&store, &member)) {
            (Ok(actor), Ok(target)) => crate::policy::family::revoke_devices(&actor, &target),
            (Err(r), _) | (_, Err(r)) => return r,
        };
        if let Err(refusal) = verdict {
            devices_reject(
                "revoke",
                &format!(
                    "{} revoking member {} device {}: {}",
                    hex_encode(&founder_member),
                    hex_encode(&member),
                    hex_encode(&device),
                    refusal.message
                ),
            );
            return Response::refused(&refusal);
        }
        match store.device_is_trusted(&founder_member, &founder_device, now) {
            Ok(true) => {}
            Ok(false) => {
                devices_reject(
                    "revoke",
                    &format!(
                        "founder device {} of {} is not trusted",
                        hex_encode(&founder_device),
                        hex_encode(&founder_member)
                    ),
                );
                return Response::json_error(403, "Founder device not trusted");
            }
            Err(e) => {
                devices_reject("revoke", &format!("store error checking founder device: {e}"));
                return Response::json_error(500, "Store error");
            }
        }
        if timestamp > now.saturating_add(REQUEST_FUTURE_SKEW)
            || timestamp < now.saturating_sub(REQUEST_TIMESTAMP_WINDOW)
        {
            devices_reject("revoke", "founder authorization timestamp out of window");
            return Response::json_error(403, "Authorization timestamp out of window");
        }
        let digest = crate::identity::device_revocation_digest(
            &member, &device, timestamp, &reason,
        );
        if !validation::verify_signature(&signature, &digest, &founder_device) {
            devices_reject(
                "revoke",
                &format!(
                    "founder device signature does not verify for member {} device {}",
                    hex_encode(&member),
                    hex_encode(&device)
                ),
            );
            return Response::json_error(403, "Invalid founder device signature");
        }
    }

    let store = crate::store::lock_store(&state.store);
    match store.device_get(&member, &device) {
        Ok(Some(_)) => {}
        Ok(None) => {
            devices_reject(
                "revoke",
                &format!(
                    "unknown device {} for member {}",
                    hex_encode(&device),
                    hex_encode(&member)
                ),
            );
            return Response::json_error(404, "Device not found");
        }
        Err(_) => return Response::json_error(500, "Store error"),
    }
    let changed = match store.device_revoke(&member, &device, now) {
        Ok(c) => c,
        Err(_) => return Response::json_error(500, "Store error"),
    };
    Response::json(
        200,
        json!({
            "status": if changed { "revoked" } else { "already_revoked" },
            "member_pubkey": hex_encode(&member),
            "device_pubkey": hex_encode(&device),
        })
        .to_string(),
    )
}
