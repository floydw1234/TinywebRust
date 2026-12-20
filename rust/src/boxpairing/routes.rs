//! `/sync/pair/*`.

use serde_json::json;

use crate::api::http::{Request, Response};
use crate::store::PUBKEY_SIZE;
use crate::sync::{hex_decode, hex_decode_32};
use crate::api::{ApiState, json_body, json_hex_32, tls_pin_field};
use crate::enroll::routes::enroll_key_prefix;
use crate::api::auth::{authenticate, authenticate_enrolled, enforce, hood_pair_bootstrap_open};
use crate::api::datasets::hood_home_founder_authorized;
use crate::boxpairing::tables::FamilyBox;
use crate::hex_encode;

fn sync_pair_reject(context: &str, reason: &str) {
    eprintln!("api sync pair: rejected {context}: {reason}");
}

fn sync_pair_info(message: &str) {
    eprintln!("api sync pair: {message}");
}

/// Node-auth for pairing endpoints: verify signature against the
/// claimed pubkey only (the key is not trusted yet).
fn authenticate_untrusted_node(request: &Request, context: &str) -> Result<[u8; PUBKEY_SIZE], Response> {
    let reject = |reason: &str| {
        sync_pair_reject(context, reason);
        Response::json_error(401, "Invalid node signature")
    };
    let Some(pubkey_hex) = request.header("X-Node-Pubkey") else {
        return Err(reject("missing node pubkey header"));
    };
    let Some(node_pubkey) = hex_decode_32(pubkey_hex) else {
        return Err(reject("malformed node pubkey header"));
    };
    let Some(signature) = request
        .header("X-Node-Signature")
        .and_then(|h| hex_decode(h))
        .and_then(|b| <[u8; 64]>::try_from(b.as_slice()).ok())
    else {
        return Err(reject("missing or malformed node signature header"));
    };
    let Some(timestamp) = request
        .header("X-Node-Timestamp")
        .and_then(|h| h.parse::<u64>().ok())
    else {
        return Err(reject("missing or malformed node timestamp header"));
    };
    let now = crate::sync::now_unix();
    if !crate::sync::node_auth_verify(
        &node_pubkey,
        &signature,
        &request.method,
        &request.path,
        &request.query,
        timestamp,
        &request.body,
        now,
    ) {
        return Err(reject("signature does not verify"));
    }
    Ok(node_pubkey)
}

/// How this box introduces itself to another family's.
pub(crate) fn own_box_json(state: &ApiState, address: &str, api_port: u16) -> serde_json::Value {
    json!({
        "node_pubkey": state.node_pubkey.map(|k| hex_encode(&k)),
        // As pair status says it; the other box prefers the address the
        // invite went through.
        "address": if address.is_empty() { "unknown" } else { address },
        "api_port": api_port,
        "gossip_port": state.node_gossip_port,
        // The certificate belongs to this box's own port; a proxy in
        // front of it has another.
        "tls_cert_sha256": (api_port == state.node_api_port).then(|| state.tls_cert_sha256.clone()).flatten(),
    })
}

/// Read what [`own_box_json`] wrote.
pub(crate) fn family_box_from_json(v: &serde_json::Value) -> Option<FamilyBox> {
    let port = |key: &str| v.get(key).and_then(|p| p.as_u64()).and_then(|p| u16::try_from(p).ok());
    let tls_cert_sha256 = match v.get("tls_cert_sha256") {
        None | Some(serde_json::Value::Null) => None,
        Some(pin) => Some(pin.as_str().filter(|p| crate::tls::is_tls_pin_hex(p))?.to_string()),
    };
    Some(FamilyBox {
        node_pubkey: json_hex_32(v, "node_pubkey")?,
        address: v
            .get("address")
            .and_then(|a| a.as_str())
            .filter(|a| !a.is_empty() && !a.contains(['/', '@', ' ']))?
            .to_string(),
        api_port: port("api_port").filter(|p| *p != 0)?,
        gossip_port: port("gossip_port")?,
        tls_cert_sha256,
    })
}

/// The box that forwarded a family's acceptance, proven by its node key.
/// `None` when the acceptance did not come through a box.
pub(crate) fn introduced_box(
    request: &Request,
    body: &serde_json::Value,
) -> Result<Option<FamilyBox>, Response> {
    let Some(described) = body.get("box") else {
        return Ok(None);
    };
    let signer = authenticate_untrusted_node(request, "neighborhood accept")?;
    let Some(joining) = family_box_from_json(described) else {
        sync_pair_reject("neighborhood accept", "malformed box");
        return Err(Response::json_error(400, "Missing or invalid box"));
    };
    if joining.node_pubkey != signer {
        sync_pair_reject("neighborhood accept", "box node_pubkey does not match the signer");
        return Err(Response::json_error(400, "node_pubkey mismatch"));
    }
    Ok(Some(joining))
}

fn box_pair_request_json(row: &crate::boxpairing::tables::BoxPairRequest) -> serde_json::Value {
    let mut out = json!({
        "id": row.id,
        "node_pubkey": hex_encode(&row.node_pubkey),
        "address": row.address,
        "gossip_port": row.gossip_port,
        "api_port": row.api_port,
        "requested_at": row.requested_at,
    });
    if let Some(pin) = &row.tls_cert_sha256 {
        out["tls_cert_sha256"] = json!(pin);
    }
    out
}

fn valid_box_port(port: u64) -> bool {
    (1024..=65535).contains(&port)
}

/// `POST /sync/pair/request` — a new box introduces itself with
/// node-signed auth (key not trusted yet). Body: node_pubkey,
/// address, api_port, gossip_port.
pub(crate) fn handle_sync_pair_request(state: &ApiState, request: &Request) -> Response {
    let header_pubkey = match authenticate_untrusted_node(request, "request") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let Some(body) = json_body(request) else {
        sync_pair_reject("request", "body is not valid JSON");
        return Response::json_error(400, "Invalid JSON body");
    };
    let Some(body_pubkey) = json_hex_32(&body, "node_pubkey") else {
        sync_pair_reject("request", "missing or invalid node_pubkey");
        return Response::json_error(400, "Missing or invalid node_pubkey");
    };
    if body_pubkey != header_pubkey {
        sync_pair_reject("request", "body node_pubkey does not match header");
        return Response::json_error(400, "node_pubkey mismatch");
    }
    let Some(address) = body.get("address").and_then(|v| v.as_str()).filter(|s| !s.is_empty())
    else {
        sync_pair_reject("request", "missing or empty address");
        return Response::json_error(400, "Missing or invalid address");
    };
    let Some(api_port) = body.get("api_port").and_then(|v| v.as_u64()) else {
        sync_pair_reject("request", "missing or invalid api_port");
        return Response::json_error(400, "Missing or invalid api_port");
    };
    let Some(gossip_port) = body.get("gossip_port").and_then(|v| v.as_u64()) else {
        sync_pair_reject("request", "missing or invalid gossip_port");
        return Response::json_error(400, "Missing or invalid gossip_port");
    };
    if !valid_box_port(api_port) || !valid_box_port(gossip_port) {
        sync_pair_reject("request", "port out of range");
        return Response::json_error(400, "Invalid port");
    }
    let tls_pin = match body.get("tls_cert_sha256") {
        None | Some(serde_json::Value::Null) => None,
        Some(v) => {
            let Some(pin) = v.as_str() else {
                sync_pair_reject("request", "invalid tls_cert_sha256");
                return Response::json_error(400, "Invalid tls_cert_sha256");
            };
            if !crate::tls::is_tls_pin_hex(pin) {
                sync_pair_reject("request", "invalid tls_cert_sha256");
                return Response::json_error(400, "Invalid tls_cert_sha256");
            }
            Some(pin)
        }
    };
    let now = crate::sync::now_unix();
    let result = {
        let store = crate::store::lock_store(&state.store);
        store.box_pair_upsert_request(
            &body_pubkey,
            address,
            gossip_port as u16,
            api_port as u16,
            tls_pin,
            now,
        )
    };
    match result {
        Ok(id) => {
            let status = {
                let store = crate::store::lock_store(&state.store);
                store
                    .box_pair_get_by_id(id)
                    .ok()
                    .flatten()
                    .map(|r| r.status)
                    .unwrap_or_else(|| "pending".to_string())
            };
            sync_pair_info(&format!(
                "request id={id} node={} address={address} status={status}",
                enroll_key_prefix(&body_pubkey)
            ));
            Response::json(
                200,
                json!({
                    "request_id": id,
                    "status": status,
                    "tls_cert_sha256": tls_pin_field(state),
                })
                .to_string(),
            )
        }
        Err(_) => Response::json_error(500, "Store error"),
    }
}

/// `GET /sync/pair/pending` — enrolled members list pending box
/// pair requests for the parent app.
pub(crate) fn handle_sync_pair_pending(state: &ApiState, request: &Request) -> Response {
    if let Err(r) = authenticate_enrolled(state, request, "pair pending") {
        return r;
    }
    let pending = {
        let store = crate::store::lock_store(&state.store);
        store.box_pair_list_pending()
    };
    match pending {
        Ok(rows) => {
            let requests: Vec<serde_json::Value> = rows
                .iter()
                .map(box_pair_request_json)
                .collect();
            let count = requests.len();
            Response::json(200, json!({ "requests": requests, "count": count }).to_string())
        }
        Err(_) => Response::json_error(500, "Store error"),
    }
}

/// Who decides a pending pair request, to approve or to deny it.
///
/// Pairing bootstrap: while a neighborhood dataset's store is still
/// empty (`hood_pair_bootstrap_open`), step 6 is exempt for this route
/// and the enrolled/parent gates are replaced by the box-local home
/// founder check — the same principal `founding_founder_authorized`
/// resolves through the hood-homes carry on a fresh box. No hood
/// membership is created or consulted there; pair trust is still
/// written only below, into this dataset's own pair table. A caller
/// who is not that local founder gets the gate's own answer (401
/// `User not registered`). Once the store holds a clan, member row, or
/// roster the bootstrap closes and the enrolled hood-founder path
/// below is the only way in.
fn authorize_pair_decision(
    state: &ApiState,
    request: &Request,
    action: &str,
) -> Result<[u8; PUBKEY_SIZE], Response> {
    let bootstrap_open = state.is_neighborhood && {
        let store = crate::store::lock_store(&state.store);
        hood_pair_bootstrap_open(&store).map_err(|e| {
            sync_pair_reject(action, &format!("store error reading hood state: {e}"));
            Response::json_error(500, "Store error")
        })?
    };
    if bootstrap_open {
        let requester = authenticate(state, request)?;
        return match hood_home_founder_authorized(state, &requester) {
            Ok(true) => Ok(requester),
            Ok(false) => {
                sync_pair_reject(
                    action,
                    &format!(
                        "{} is not a box-local home founder (hood pair bootstrap)",
                        hex_encode(&requester)
                    ),
                );
                Err(Response::json_error(401, "User not registered"))
            }
            Err(e) => {
                sync_pair_reject(action, &format!("store error reading home founder standing: {e}"));
                Err(Response::json_error(500, "Store error"))
            }
        };
    }
    let requester = authenticate_enrolled(state, request, &format!("pair {action}"))?;
    let verdict = crate::store::lock_store(&state.store)
        .may_decide_box_pairing(&requester)
        .map_err(|e| {
            sync_pair_reject(action, &format!("store error reading standing: {e}"));
            Response::json_error(500, "Store error")
        })?;
    enforce(&format!("pair {action}"), &requester, verdict)?;
    Ok(requester)
}

/// `POST /sync/pair/approve` — approve a pending request
/// ([`authorize_pair_decision`]).
pub(crate) fn handle_sync_pair_approve(state: &ApiState, request: &Request) -> Response {
    let requester = match authorize_pair_decision(state, request, "approve") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let Some(body) = json_body(request) else {
        sync_pair_reject("approve", "body is not valid JSON");
        return Response::json_error(400, "Invalid JSON body");
    };
    let Some(request_id) = body.get("request_id").and_then(|v| v.as_i64()) else {
        sync_pair_reject("approve", "missing or invalid request_id");
        return Response::json_error(400, "Missing or invalid request_id");
    };
    let now = crate::sync::now_unix();
    let approved = {
        let store = crate::store::lock_store(&state.store);
        store.box_pair_approve(request_id, now)
    };
    match approved {
        Ok(true) => {
            sync_pair_info(&format!(
                "approved id={request_id} by parent={}",
                enroll_key_prefix(&requester)
            ));
            Response::json(200, json!({ "status": "approved" }).to_string())
        }
        Ok(false) => {
            sync_pair_reject("approve", &format!("unknown or non-pending id={request_id}"));
            Response::json_error(404, "Unknown or non-pending request")
        }
        Err(_) => Response::json_error(500, "Store error"),
    }
}

/// `POST /sync/pair/deny` — deny a pending request, under the same
/// rule as approving one.
pub(crate) fn handle_sync_pair_deny(state: &ApiState, request: &Request) -> Response {
    let requester = match authorize_pair_decision(state, request, "deny") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let Some(body) = json_body(request) else {
        sync_pair_reject("deny", "body is not valid JSON");
        return Response::json_error(400, "Invalid JSON body");
    };
    let Some(request_id) = body.get("request_id").and_then(|v| v.as_i64()) else {
        sync_pair_reject("deny", "missing or invalid request_id");
        return Response::json_error(400, "Missing or invalid request_id");
    };
    let now = crate::sync::now_unix();
    let denied = {
        let store = crate::store::lock_store(&state.store);
        store.box_pair_deny(request_id, now)
    };
    match denied {
        Ok(true) => {
            sync_pair_info(&format!(
                "denied id={request_id} by parent={}",
                enroll_key_prefix(&requester)
            ));
            Response::json(200, json!({ "status": "denied" }).to_string())
        }
        Ok(false) => {
            sync_pair_reject("deny", &format!("unknown or non-pending id={request_id}"));
            Response::json_error(404, "Unknown or non-pending request")
        }
        Err(_) => Response::json_error(500, "Store error"),
    }
}

/// `GET /sync/pair/status` — the requesting box polls with node auth.
pub(crate) fn handle_sync_pair_status(state: &ApiState, request: &Request) -> Response {
    let node_pubkey = match authenticate_untrusted_node(request, "status") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let record = {
        let store = crate::store::lock_store(&state.store);
        store.box_pair_get_by_pubkey(&node_pubkey)
    };
    match record {
        Ok(Some(row)) => {
            let status = row.status.as_str();
            let mut out = json!({ "status": status });
            if status == "approved" {
                let Some(home_pubkey) = state.node_pubkey else {
                    sync_pair_reject("status", "node identity not configured");
                    return Response::json_error(500, "Node key unavailable");
                };
                let address = if state.node_address.is_empty() {
                    "unknown".to_string()
                } else {
                    state.node_address.clone()
                };
                out["peer"] = json!({
                    "node_pubkey": hex_encode(&home_pubkey),
                    "address": address,
                    "api_port": state.node_api_port,
                    "gossip_port": state.node_gossip_port,
                    "tls_cert_sha256": tls_pin_field(state),
                });
            }
            Response::json(200, out.to_string())
        }
        Ok(None) => Response::json(200, json!({ "status": "unknown" }).to_string()),
        Err(_) => Response::json_error(500, "Store error"),
    }
}
