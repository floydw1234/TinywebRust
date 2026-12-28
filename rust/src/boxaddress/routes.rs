//! `/box/address`.

use crate::api::auth::{authenticate_enrolled, enforce, load_person};
use crate::api::http::{Request, Response};
use crate::api::{hex_decode_32, json_body, ApiState};

/// `GET /box/address`: where this box is, signed by it. Open to anyone who
/// reaches it, since a phone must check the box before it signs anything.
pub(crate) fn handle_box_address_get(state: &ApiState) -> Response {
    let (Some((box_key, signing_key)), Some(cert)) =
        (state.node_key(), state.tls_cert_sha256.as_deref().and_then(hex_decode_32))
    else {
        return Response::json_error(503, "This box has no key yet");
    };
    match state.box_address.places(box_key, cert, crate::store::now_epoch()) {
        Ok(Some(places)) => Response::json(200, places.signed_json(&signing_key).to_string()),
        Ok(None) => Response::json_error(404, "Not Found"),
        Err(e) => {
            eprintln!("api box address: {e}");
            Response::json_error(500, "Store error")
        }
    }
}

/// `POST /box/address`: `{"address": "https://..."}`, or null for none. The
/// founder of the box's own family only; a family that is a guest on this
/// box has no say in where it is. Answers as `GET` does.
pub(crate) fn handle_box_address_set(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate_enrolled(state, request, "box address") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let verdict = match load_person(&crate::store::lock_store(&state.store), &requester) {
        Ok(actor) => crate::policy::family::change_address(&actor),
        Err(r) => return r,
    };
    if let Err(r) = enforce("box address", &requester, verdict) {
        return r;
    }
    if !state.box_address.belongs_to(&state.store) {
        return Response::json_error(403, "This family lives on another family's box, which keeps its own address");
    }
    let address = match json_body(request).as_ref().and_then(|body| body.get("address")) {
        Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(text)) => match super::family_address(text) {
            Some(address) => Some(address),
            None => return Response::json_error(400, "That isn't an address phones can use. It should look like https://family.example.com"),
        },
        _ => return Response::json_error(400, "Missing address"),
    };
    if let Err(e) = state.box_address.set(address) {
        eprintln!("api box address: {e}");
        return Response::json_error(500, "Store error");
    }
    handle_box_address_get(state)
}
