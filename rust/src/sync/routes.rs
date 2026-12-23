//! `/sync/*` except pairing, and `/gossip/peers`.

use serde_json::json;

use crate::api::ApiState;
use crate::api::http::{MAX_BODY_BYTES, Request, Response};
use crate::api::auth::authenticate_enrolled;
use crate::sync::{hex_decode, hex_decode_32, hex_encode};
use crate::blobs::routes::blob_bytes_response;

fn gossip_peers_json_response(state: &ApiState) -> Response {
    let peers = {
        let store = crate::store::lock_store(&state.store);
        store.gossip_peers_fetch_all()
    };
    let peers = match peers {
        Ok(p) => p,
        Err(_) => return Response::json_error(500, "Failed to fetch peers"),
    };
    let mut peer_objs = Vec::new();
    for peer in &peers {
        let mut obj = json!({
            "hostname": peer.hostname,
            "gossip_port": peer.gossip_port,
            "api_port": peer.api_port,
            "first_seen": peer.first_seen,
            "last_seen": peer.last_seen,
        });
        if !peer.tags.is_empty() {
            obj["tags"] = json!(peer.tags);
        }
        // C adds the hex pubkey when any of its 32 bytes is set.
        if peer.node_pubkey.iter().any(|b| *b != 0) {
            obj["node_pubkey"] = json!(hex_encode(&peer.node_pubkey));
        }
        peer_objs.push(obj);
    }
    let body = json!({ "peers": peer_objs, "count": peers.len() });
    Response::json(200, body.to_string())
}

pub(crate) fn handle_get_peers(state: &ApiState) -> Response {
    gossip_peers_json_response(state)
}

/// `GET /sync/peers` — gossip peer address book for the app;
/// enrolled devices only (same gate as `GET /sync/status`).
pub(crate) fn handle_sync_peers(state: &ApiState, request: &Request) -> Response {
    if let Err(r) = authenticate_enrolled(state, request, "sync peers") {
        return r;
    }
    gossip_peers_json_response(state)
}

fn sync_reject(context: &str, reason: &str) {
    eprintln!("api sync: rejected {context}: {reason}");
}

/// Auth for the box-to-box sync data endpoints: node auth
/// only. A peer BOX must present its node key — the key must
/// be in node_trust (pairing put it there) and the request must
/// carry a fresh signature from it (crate::sync node auth).
/// Member/enrolled-device auth does not suffice for these
/// endpoints, which expose the whole household store.
pub(crate) fn authenticate_sync(state: &ApiState, request: &Request) -> Result<(), Response> {
    // Pairing-grade only: roster-imported trust must not satisfy node
    // auth (roster merge is a pairing bypass otherwise).
    authenticate_node(state, request, |store, node| store.node_trust_is_pairing_trusted(node)).map(|_| ())
}

/// A request from the box of a family that is in this neighborhood now:
/// signed with that box's key, which both founders' signatures lead to.
/// Being paired is not enough, and not needed. Returns the box's key.
pub(crate) fn authenticate_member_box(
    state: &ApiState,
    request: &Request,
) -> Result<[u8; crate::store::PUBKEY_SIZE], Response> {
    authenticate_node(state, request, |store, node| store.neighborhood_box_is_member(node))
}

fn authenticate_node(
    state: &ApiState,
    request: &Request,
    may_ask: impl Fn(&crate::store::Store, &[u8; crate::store::PUBKEY_SIZE]) -> crate::store::Result<bool>,
) -> Result<[u8; crate::store::PUBKEY_SIZE], Response> {
    if let Some(pubkey_hex) = request.header("X-Node-Pubkey") {
        let reject = |reason: &str| {
            sync_reject("node auth", reason);
            Response::json_error(401, "Invalid node signature")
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
        let trusted = {
            let store = crate::store::lock_store(&state.store);
            may_ask(&store, &node_pubkey).unwrap_or(false)
        };
        if !trusted {
            return Err(reject("node key is not trusted"));
        }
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
        if state
            .node_auth_replay_cache
            .note_success(&node_pubkey, timestamp, &signature, now)
        {
            sync_reject("node auth", "replayed node-authenticated request");
            return Err(Response::json_error(401, "Invalid node signature"));
        }
        return Ok(node_pubkey);
    }
    sync_reject("node auth", "missing node pubkey header");
    Err(Response::json_error(401, "Invalid node signature"))
}

/// `GET /sync/fingerprint` — this box's household fingerprint:
/// per content type, how many signed records the box holds
/// and a hash of their signing digests. A peer box compares
/// it against its own to learn whether the two boxes hold
/// the same household (see crate::sync). Enrolled auth for
/// now; box-to-box pairing takes over when the second-box
/// rig lands (sync-plan.md).
/// `GET /sync/roster` — this box's signed household roster
/// (users, devices, sender-trust keys) for peer failover sync.
pub(crate) fn handle_sync_roster(state: &ApiState, request: &Request) -> Response {
    if let Err(r) = authenticate_sync(state, request) {
        return r;
    }
    let Ok(pubkey) = crate::keystore::keystore_get_public_key() else {
        return Response::json_error(500, "Node key unavailable");
    };
    let Ok(secret) = crate::keystore::keystore_get_private_key() else {
        return Response::json_error(500, "Node key unavailable");
    };
    let Ok(signing_key) = ed25519_dalek::SigningKey::from_keypair_bytes(&secret) else {
        return Response::json_error(500, "Node key invalid");
    };
    let issued_at = crate::sync::now_unix();
    let snapshot = {
        let store = crate::store::lock_store(&state.store);
        crate::sync::roster_snapshot_response_json(&store, &pubkey, &signing_key, issued_at)
    };
    match snapshot {
        Ok(body) => match serde_json::to_vec(&body) {
            Ok(wire) => Response::json(
                200,
                String::from_utf8(wire).unwrap_or_else(|_| body.to_string()),
            ),
            Err(_) => Response::json_error(500, "Store error"),
        },
        Err(_) => Response::json_error(500, "Store error"),
    }
}

pub(crate) fn handle_sync_fingerprint(state: &ApiState, request: &Request) -> Response {
    if let Err(r) = authenticate_sync(state, request) {
        return r;
    }
    let fingerprint = {
        let store = crate::store::lock_store(&state.store);
        crate::sync::household_fingerprint(&store)
    };
    match fingerprint {
        Ok(types) => Response::json(
            200,
            crate::sync::fingerprint_response_json(&types).to_string(),
        ),
        Err(_) => Response::json_error(500, "Store error"),
    }
}

/// `POST /sync/checkin` — the body is a peer box's
/// fingerprint (the shape `GET /sync/fingerprint` returns);
/// the reply says, per content type, whether the two boxes
/// agree and which side is ahead when they don't. No records
/// move; this is the cheap drift check before any catch-up.
pub(crate) fn handle_sync_checkin(state: &ApiState, request: &Request) -> Response {
    if let Err(r) = authenticate_sync(state, request) {
        return r;
    }
    let Some(remote) = parse_sync_fingerprint(&request.body) else {
        sync_reject("checkin", "body is not a valid fingerprint");
        return Response::json_error(400, "Invalid fingerprint");
    };
    let local = {
        let store = crate::store::lock_store(&state.store);
        crate::sync::household_fingerprint(&store)
    };
    match local {
        Ok(local) => {
            let comparison = crate::sync::compare(&local, &remote);
            let types: Vec<serde_json::Value> = comparison
                .iter()
                .map(|c| {
                    json!({
                        "content_type": c.content_type,
                        "local_count": c.local_count,
                        "remote_count": c.remote_count,
                        "state": c.state.as_str(),
                    })
                })
                .collect();
            Response::json(
                200,
                json!({ "in_sync": crate::sync::all_in_sync(&comparison), "types": types })
                    .to_string(),
            )
        }
        Err(_) => Response::json_error(500, "Store error"),
    }
}

/// `GET /sync/digests` — every envelope signing digest this
/// box holds, with content types: the digest-level exchange
/// a peer uses to compute exactly which records it lacks
/// (crate::sync::missing). Small by design — a digest per
/// record, no content.
/// `GET /sync/blob-fingerprint` — this box's blob-set
/// fingerprint (count + hash of the content-hash ids its
/// blob directory holds).
pub(crate) fn handle_sync_blob_fingerprint(state: &ApiState, request: &Request) -> Response {
    if let Err(r) = authenticate_sync(state, request) {
        return r;
    }
    let blobs = crate::sync::DirBlobStore {
        dir: state.blob_dir.clone(),
    };
    let ids = {
        let store = crate::store::lock_store(&state.store);
        crate::sync::servable_blob_ids(&store, &blobs)
    };
    match ids {
        Ok(ids) => Response::json(
            200,
            crate::sync::blob_fingerprint_response_json(&crate::sync::blob_fingerprint(&ids))
                .to_string(),
        ),
        Err(_) => Response::json_error(500, "Store error"),
    }
}

/// `GET /sync/blob-ids` — every blob id this box holds.
pub(crate) fn handle_sync_blob_ids(state: &ApiState, request: &Request) -> Response {
    if let Err(r) = authenticate_sync(state, request) {
        return r;
    }
    let blobs = crate::sync::DirBlobStore {
        dir: state.blob_dir.clone(),
    };
    let ids = {
        let store = crate::store::lock_store(&state.store);
        crate::sync::servable_blob_ids(&store, &blobs)
    };
    match ids {
        Ok(ids) => Response::json(
            200,
            crate::sync::blob_ids_response_json(&ids).to_string(),
        ),
        Err(_) => Response::json_error(500, "Store error"),
    }
}

/// `GET /sync/blob?id=<hex>` — one blob's ciphertext, raw.
/// The id is the SHA-256 of the bytes, so the receiving box
/// verifies the transfer by hashing what arrived. Any blob
/// whose bytes this box holds is served: household state
/// (announcements, tombstones) travels as records, and the
/// receiving box's own sweep applies it there.
pub(crate) fn handle_sync_blob(state: &ApiState, request: &Request) -> Response {
    if let Err(r) = authenticate_sync(state, request) {
        return r;
    }
    let Some(blob_id) = request.query_var("id").and_then(|v| hex_decode_32(&v)) else {
        return Response::json_error(400, "Missing or invalid id");
    };
    let announced_size = {
        let store = crate::store::lock_store(&state.store);
        match store.blob_get(&blob_id) {
            Ok(Some(row)) if !row.deleted => row.size,
            Ok(Some(_)) | Ok(None) => return Response::json_error(404, "Blob not found"),
            Err(_) => return Response::json_error(500, "Store error"),
        }
    };
    match crate::blobs::blob_read_bytes_capped(&state.blob_dir, &blob_id, announced_size) {
        Ok(Some(bytes)) => blob_bytes_response(bytes, "application/octet-stream", None),
        Ok(None) => Response::json_error(404, "Blob not found"),
        Err(_) => Response::json_error(500, "Blob storage failed"),
    }
}

/// `GET /sync/status` — what this box holds and, per known
/// peer box, whether it is paired and what the last sync
/// round with it did. For the app's Settings display
/// (utility room); enrolled devices only.
pub(crate) fn handle_sync_status(state: &ApiState, request: &Request) -> Response {
    if let Err(r) = authenticate_enrolled(state, request, "sync status") {
        return r;
    }
    let (peers, own_records) = {
        let store = crate::store::lock_store(&state.store);
        let own_records = match store.gossip_store_envelope_digests() {
            Ok(d) => d.len() as u64,
            Err(_) => return Response::json_error(500, "Store error"),
        };
        let peers = match store.gossip_peers_fetch_all() {
            Ok(peers) => peers
                .iter()
                .map(|p| {
                    let trusted = if p.node_pubkey.iter().all(|b| *b == 0) {
                        false
                    } else {
                        store.node_trust_is_trusted(&p.node_pubkey).unwrap_or(false)
                    };
                    (p.hostname.clone(), p.api_port, trusted)
                })
                .collect::<Vec<_>>(),
            Err(_) => return Response::json_error(500, "Store error"),
        };
        (peers, own_records)
    };
    let blobs = crate::sync::DirBlobStore {
        dir: state.blob_dir.clone(),
    };
    let own_blobs = match blobs.ids() {
        Ok(ids) => ids.len() as u64,
        Err(_) => return Response::json_error(500, "Store error"),
    };
    Response::json(
        200,
        crate::sync::sync_status_response_json(
            &peers,
            &crate::sync::peer_sync_statuses(),
            own_records,
            own_blobs,
        )
        .to_string(),
    )
}

pub(crate) fn handle_sync_digests(state: &ApiState, request: &Request) -> Response {
    if let Err(r) = authenticate_sync(state, request) {
        return r;
    }
    let digests = {
        let store = crate::store::lock_store(&state.store);
        store.gossip_store_envelope_digests()
    };
    match digests {
        Ok(mut digests) => {
            if digests.len() > crate::sync::SYNC_DIGESTS_MAX {
                eprintln!(
                    "sync digests: capping response at {} (store holds {})",
                    crate::sync::SYNC_DIGESTS_MAX,
                    digests.len()
                );
                digests.truncate(crate::sync::SYNC_DIGESTS_MAX);
            }
            Response::json(
                200,
                crate::sync::digests_response_json(&digests).to_string(),
            )
        }
        Err(_) => Response::json_error(500, "Store error"),
    }
}

/// `POST /sync/pull` — the body names the records a peer
/// computed it lacks (`{"digests":["<64 hex>", ...]}`); the
/// reply carries the full envelopes held (hex prost bytes,
/// the /content/recent shape) plus the digests this box does
/// NOT hold, so the peer knows its pull came back short.
/// Batches are capped (crate::sync::PULL_BATCH): a box far
/// behind pulls batch after batch, and an interrupted pull
/// loses nothing — the next check-in re-computes the rest.
pub(crate) fn handle_sync_pull(state: &ApiState, request: &Request) -> Response {
    if let Err(r) = authenticate_sync(state, request) {
        return r;
    }
    if request.body.len() > MAX_BODY_BYTES {
        sync_reject("pull", "body too large");
        return Response::json_error(413, "Body too large");
    }
    let Some(wanted) = parse_sync_pull_body(&request.body) else {
        sync_reject("pull", "body is not a valid digest list");
        return Response::json_error(400, "Invalid digest list");
    };
    if wanted.len() > crate::sync::PULL_BATCH {
        sync_reject("pull", "batch too large");
        return Response::json_error(400, "Batch too large");
    }
    let found = {
        let store = crate::store::lock_store(&state.store);
        crate::sync::pull_response_json(&store, &wanted)
    };
    match found {
        Ok(value) => Response::json(200, value.to_string()),
        Err(_) => Response::json_error(500, "Store error"),
    }
}

/// `GET /sync/message-digests` — every chat message digest
/// this box holds (the message catch-up exchange).
pub(crate) fn handle_sync_message_digests(state: &ApiState, request: &Request) -> Response {
    if let Err(r) = authenticate_sync(state, request) {
        return r;
    }
    let digests = {
        let store = crate::store::lock_store(&state.store);
        store.message_store_all_digests()
    };
    match digests {
        Ok(mut digests) => {
            if digests.len() > crate::sync::SYNC_DIGESTS_MAX {
                eprintln!(
                    "sync message digests: capping response at {} (store holds {})",
                    crate::sync::SYNC_DIGESTS_MAX,
                    digests.len()
                );
                digests.truncate(crate::sync::SYNC_DIGESTS_MAX);
            }
            Response::json(
                200,
                crate::sync::message_digests_response_json(&digests).to_string(),
            )
        }
        Err(_) => Response::json_error(500, "Store error"),
    }
}

/// `POST /sync/message-pull` — serve the chat messages a peer
/// lacks, by digest (batches capped at PULL_BATCH).
pub(crate) fn handle_sync_message_pull(state: &ApiState, request: &Request) -> Response {
    if let Err(r) = authenticate_sync(state, request) {
        return r;
    }
    if request.body.len() > MAX_BODY_BYTES {
        sync_reject("message pull", "body too large");
        return Response::json_error(413, "Body too large");
    }
    let Some(wanted) = parse_sync_pull_body(&request.body) else {
        sync_reject("message pull", "body is not a valid digest list");
        return Response::json_error(400, "Invalid digest list");
    };
    if wanted.len() > crate::sync::PULL_BATCH {
        sync_reject("message pull", "batch too large");
        return Response::json_error(400, "Batch too large");
    }
    let found = {
        let store = crate::store::lock_store(&state.store);
        crate::sync::message_pull_response_json(&store, &wanted)
    };
    match found {
        Ok(value) => Response::json(200, value.to_string()),
        Err(_) => Response::json_error(500, "Store error"),
    }
}

/// Parse a pull body of the shape `{"digests":["<64 hex>", ...]}`.
fn parse_sync_pull_body(body: &[u8]) -> Option<Vec<[u8; 32]>> {
    let value: serde_json::Value = serde_json::from_slice(body).ok()?;
    let entries = value.get("digests")?.as_array()?;
    let mut out = Vec::new();
    for entry in entries {
        out.push(entry.as_str().and_then(hex_decode_32)?);
    }
    Some(out)
}

/// Parse a fingerprint body of the shape
/// `{"types":[{"content_type":162,"count":3,"hash":"<64 hex>"}]}`.
fn parse_sync_fingerprint(body: &[u8]) -> Option<Vec<crate::sync::TypeFingerprint>> {
    let value: serde_json::Value = serde_json::from_slice(body).ok()?;
    crate::sync::parse_fingerprint_response(&value)
}
