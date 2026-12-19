//! `/setup/*`: the first founder of a new box.

use serde_json::json;
use sha2::{Digest, Sha256};
use prost::Message as _;

use crate::api::{ApiState, json_body, json_hex_32, tls_pin_field};
use crate::api::http::{Request, Response};
use crate::store::now_epoch;
use crate::sync::{hex_decode, hex_decode_32};
use crate::hex_encode;
use crate::proto::DeviceCertificate;

fn setup_reject(reason: &str) {
    eprintln!("api setup: rejected founder: {reason}");
}

/// `GET /setup/status` — unauthenticated first-run probe.
/// Replies `{"fresh": bool, "member_count": number}`; `fresh`
/// is true iff the household has zero members.
pub(crate) fn handle_setup_status(state: &ApiState) -> Response {
    let store = crate::store::lock_store(&state.store);
    match store.user_count() {
        Ok(count) => Response::json(
            200,
            json!({
                "fresh": count == 0,
                "member_count": count,
                "tls_cert_sha256": tls_pin_field(state),
            })
            .to_string(),
        ),
        Err(e) => {
            setup_reject(&format!("store error counting members: {e}"));
            Response::json_error(500, "Internal error")
        }
    }
}

/// `POST /setup/founder` — phone-driven first-run setup, the
/// HTTP counterpart of the `bootstrap-founder` CLI. Unauthenticated:
/// it only runs while the household has no member at all, and
/// refuses with 409 once any member exists. Body (JSON):
/// `display_name`, `device_label`, `member_pubkey` (hex),
/// `device_pubkey` (hex), `device_cert` (hex of the serialized
/// member-signed `DeviceCertificate`, exactly the bytes the node
/// stores for enrolled devices), and optionally `recovery_pubkey`
/// (hex). On success it writes exactly the records
/// `bootstrap_founder_in_store` writes: an active founder user row,
/// the first device active with its certificate stored, and when
/// `recovery_pubkey` is supplied, that key recorded as a `backup card`
/// record, and a
/// `founder` enrollment audit record with an empty approval
/// signature. Replies `{"member_pubkey": hex, "device_pubkey": hex}`.
pub(crate) fn handle_setup_founder(state: &ApiState, request: &Request) -> Response {
    if state.is_neighborhood {
        setup_reject("founder setup refused on a neighborhood dataset");
        return Response::json_error(
            409,
            "Founder setup is not available on a neighborhood dataset",
        );
    }
    let now = now_epoch();
    let Some(body) = json_body(request) else {
        setup_reject("body is not valid JSON");
        return Response::json_error(400, "Invalid JSON body");
    };
    let store = crate::store::lock_store(&state.store);
    let Some(display_name) = body.get("display_name").and_then(|v| v.as_str()) else {
        setup_reject("missing or invalid display_name");
        return Response::json_error(400, "Missing or invalid display_name");
    };
    let display_name = display_name.trim().to_string();
    if display_name.is_empty() {
        setup_reject("display_name is empty");
        return Response::json_error(400, "Missing or invalid display_name");
    }
    let Some(device_label) = body.get("device_label").and_then(|v| v.as_str()) else {
        setup_reject("missing or invalid device_label");
        return Response::json_error(400, "Missing or invalid device_label");
    };
    if let Err(e) = crate::keystore::validate_device_label(device_label) {
        setup_reject(&format!("invalid device_label: {e}"));
        return Response::json_error(400, "Invalid device label");
    }
    let Some(member_pubkey) = json_hex_32(&body, "member_pubkey") else {
        setup_reject("missing or invalid member_pubkey");
        return Response::json_error(400, "Missing or invalid member_pubkey");
    };
    let Some(device_pubkey) = json_hex_32(&body, "device_pubkey") else {
        setup_reject("missing or invalid device_pubkey");
        return Response::json_error(400, "Missing or invalid device_pubkey");
    };
    let recovery_pubkey = match body.get("recovery_pubkey") {
        None => None,
        Some(value) => {
            let Some(hex) = value.as_str() else {
                setup_reject("missing or invalid recovery_pubkey");
                return Response::json_error(400, "Missing or invalid recovery_pubkey");
            };
            let Some(pk) = hex_decode_32(hex) else {
                setup_reject("missing or invalid recovery_pubkey");
                return Response::json_error(400, "Missing or invalid recovery_pubkey");
            };
            Some(pk)
        }
    };
    let context = format!(
        "member={} device={}",
        hex_encode(&member_pubkey),
        hex_encode(&device_pubkey)
    );
    let Some(cert_hex) = body.get("device_cert").and_then(|v| v.as_str()) else {
        setup_reject(&format!("{context}: missing device_cert"));
        return Response::json_error(400, "Missing device_cert");
    };
    let Some(cert_bytes) = hex_decode(cert_hex) else {
        setup_reject(&format!("{context}: device_cert is not hex"));
        return Response::json_error(400, "Invalid device_cert");
    };
    let cert = match DeviceCertificate::decode(cert_bytes.as_slice()) {
        Ok(c) => c,
        Err(_) => {
            setup_reject(&format!("{context}: device_cert does not decode"));
            return Response::json_error(400, "Invalid device certificate");
        }
    };
    if cert.member_pubkey != member_pubkey[..] || cert.device_pubkey != device_pubkey[..] {
        setup_reject(&format!(
            "{context}: device certificate names different keys than the request"
        ));
        return Response::json_error(
            400,
            "Device certificate does not match member/device pubkey",
        );
    }
    if cert.label != device_label {
        setup_reject(&format!(
            "{context}: device_label does not match the device certificate label"
        ));
        return Response::json_error(
            400,
            "Device label does not match device certificate",
        );
    }
    if let Err(e) = crate::identity::verify_device_certificate(&cert, now) {
        setup_reject(&format!("{context}: device certificate rejected: {e}"));
        return Response::json_error(400, "Device certificate rejected");
    }
    // All validation is done before any write; the four bootstrap
    // records commit in one store transaction (Store::founder_setup
    // owns the empty-household guard, mapped to 409 here).
    let cert_hash: [u8; 32] = Sha256::digest(cert_bytes.as_slice()).into();
    if let Err(e) = store.founder_setup(
        &member_pubkey,
        &display_name,
        &cert,
        &cert_bytes,
        &cert_hash,
        recovery_pubkey.as_ref(),
        now,
    ) {
        if matches!(e, crate::store::Error::FounderHouseholdNotEmpty { .. }) {
            setup_reject(&format!("{context}: {e}; setup only runs on an empty node"));
            return Response::json_error(
                409,
                "Household already has a member; founder setup is only available on a fresh node",
            );
        }
        setup_reject(&format!("{context}: founder setup failed: {e}"));
        return Response::json_error(500, "Internal error");
    }
    Response::json(
        200,
        json!({
            "member_pubkey": hex_encode(&member_pubkey),
            "device_pubkey": hex_encode(&device_pubkey),
        })
        .to_string(),
    )
}
