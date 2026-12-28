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

/// The family id a founding phone sent with the founder, if it sent
/// one: all three fields or none, signed by the founder's member key.
fn founding_family_id(
    body: &serde_json::Value,
    member_pubkey: &[u8; 32],
) -> Result<Option<crate::family::tables::FamilyId>, &'static str> {
    let fields = ["family_id", "family_id_created_at", "family_id_signature"];
    let sent = fields.iter().filter(|f| body.get(**f).is_some_and(|v| !v.is_null())).count();
    if sent == 0 {
        return Ok(None);
    }
    if sent != fields.len() {
        return Err("family id sent without all of family_id, family_id_created_at and family_id_signature");
    }
    let record = json!({
        "family_id": body["family_id"],
        "household_founder_pubkey": hex_encode(member_pubkey),
        "created_at": body["family_id_created_at"],
        "signature": body["family_id_signature"],
    });
    crate::family::tables::FamilyId::from_json(&record)
        .map(Some)
        .ok_or("family id is malformed or not signed by the founder's member key")
}

/// `GET /setup/status` — unauthenticated first-run probe.
/// Replies `{"fresh": bool, "member_count": 0|1,
/// "needs_setup_code": bool}`; `fresh` is true iff the household has
/// zero members, and only then is a code needed. How many there are is
/// nobody else's business: `member_count` says none or some, for the
/// apps that read it.
pub(crate) fn handle_setup_status(state: &ApiState) -> Response {
    let store = crate::store::lock_store(&state.store);
    match store.user_count() {
        Ok(count) => Response::json(
            200,
            json!({
                "fresh": count == 0,
                "member_count": count.min(1),
                "needs_setup_code": count == 0 && state.setup_code.is_some(),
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

/// Whether whoever is founding the box may: they have the code it
/// showed when it started ([`crate::enroll::setup_code`]).
fn enforce_setup_code(state: &ApiState, body: &serde_json::Value) -> Result<(), Response> {
    let Some(code) = &state.setup_code else {
        return Ok(());
    };
    let why = match body.get("setup_code").and_then(|v| v.as_str()) {
        Some(typed) if code.is(typed) => return Ok(()),
        Some(_) => "That is not this box's setup code. The box shows it when it starts.",
        None => "This box needs its setup code, which it shows when it starts. Update Tinyweb if it does not ask for one.",
    };
    setup_reject("no or wrong setup code");
    Err(Response::json(403, json!({ "error": why, "code": "setup_code_needed" }).to_string()))
}

/// `POST /setup/founder` — phone-driven first-run setup, the
/// HTTP counterpart of the `bootstrap-founder` CLI. Unauthenticated:
/// it only runs while the household has no member at all, and
/// refuses with 409 once any member exists; until then the box's
/// `setup_code` is what lets a phone in. Body (JSON): that,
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
/// signature. A phone also sends the family's id, made and signed
/// by the new founder's member key as `POST /family/id` takes it:
/// `family_id` (hex), `family_id_created_at` and
/// `family_id_signature` (hex). It is written with the founder, so
/// the family has its id from the start. They are optional, for
/// phones from before family ids: such a family is given its id by
/// the founder's phone when it next connects.
/// Replies `{"member_pubkey": hex, "device_pubkey": hex}`.
pub(crate) fn handle_setup_founder(state: &ApiState, request: &Request) -> Response {
    if state.is_neighborhood {
        setup_reject("founder setup refused on a neighborhood dataset");
        return Response::json_error(
            409,
            "Founder setup is not available on a neighborhood dataset",
        );
    }
    if let Err(r) = state.open_doors.enter(crate::api::intake::OpenDoor::Setup, request, now_epoch()) {
        return r;
    }
    let now = now_epoch();
    let Some(body) = json_body(request) else {
        setup_reject("body is not valid JSON");
        return Response::json_error(400, "Invalid JSON body");
    };
    let store = crate::store::lock_store(&state.store);
    // A box that has its founder says so (409, from the store), code or not.
    if store.user_count().is_ok_and(|count| count == 0) {
        if let Err(r) = enforce_setup_code(state, &body) {
            return r;
        }
    }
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
    let family_id = match founding_family_id(&body, &member_pubkey) {
        Ok(record) => record,
        Err(reason) => {
            setup_reject(&format!("{context}: {reason}"));
            return Response::json_error(400, "Missing or invalid family_id, family_id_created_at or family_id_signature");
        }
    };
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
        family_id.as_ref(),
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
    if let Some(code) = &state.setup_code {
        code.used();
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
