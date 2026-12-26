//! `/watch/items`, `/watch/progress` and `/watch/stream-token`.

use serde_json::json;
use sha2::{Digest, Sha256};
use prost::Message as _;

use crate::api::{ApiState, json_body, json_hex_32, MAX_BODY_BYTES, Request, Response};
use crate::content::routes::submit_envelope;
use crate::api::auth::load_person;
use crate::api::auth::enforce;
use crate::api::auth::authenticate_enrolled;
use crate::store::{now_epoch, PUBKEY_SIZE, Store};
use crate::sync::hex_decode;
use crate::membership::{FamilyMembership, Membership};
use crate::hex_encode;
use crate::proto::{Envelope, WatchLibraryItem};

/// Stream token lifetime: 6 hours from issue.
pub const STREAM_TOKEN_TTL_SECONDS: u64 = 6 * 60 * 60;

/// Stream token entropy: 32 random bytes, hex-encoded for
/// transport (64 hex chars). Only SHA-256 of the raw bytes
/// is stored.
pub const STREAM_TOKEN_BYTES: usize = 32;

/// Validate a `?stream_token=` playback token for one blob
/// as of `now`. On success returns the issuing member.
/// Any mismatch, expiry, or unknown token is `None` (the
/// caller replies 401); an expired token is swept lazily.
pub(crate) fn stream_token_member(
    state: &ApiState,
    request: &Request,
    blob_id: &[u8; 32],
    now: u64,
) -> crate::store::Result<Option<[u8; PUBKEY_SIZE]>> {
    let Some(token_str) = request.query_var("stream_token") else {
        return Ok(None);
    };
    let Some(raw) = hex_decode(&token_str) else {
        return Ok(None);
    };
    if raw.len() != STREAM_TOKEN_BYTES {
        return Ok(None);
    }
    let token_hash: [u8; 32] = Sha256::digest(&raw).into();
    let store = crate::store::lock_store(&state.store);
    let Some(record) = store.stream_token_get(&token_hash)? else {
        return Ok(None);
    };
    if now >= record.expires_at {
        let _ = store.stream_token_delete(&token_hash);
        return Ok(None);
    }
    if record.blob_id != blob_id[..] {
        return Ok(None);
    }
    // Family only: a neighborhood stream token has never resolved
    // (it needed a `users` row), and this keeps it that way.
    if !FamilyMembership::new(&store).is_enrolled(&record.member_pubkey, now)? {
        return Ok(None);
    }
    Ok(Some(record.member_pubkey))
}

/// `POST /watch/stream-token` — issue a short-lived playback
/// token for one streamable blob. Authenticated like other
/// member endpoints (enrolled members). Body:
/// `{"blob_id": "<hex>"}`. The blob must exist, be uploaded,
/// and have a live (non-tombstoned) announcement, else 404.
/// Success: `200 {"stream_token": "<hex>", "expires_at": n}`
/// with a 6-hour TTL. Only SHA-256 of the token is stored.
pub(crate) fn handle_watch_stream_token(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate_enrolled(state, request, "stream-token") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let Some(body) = json_body(request) else {
        return Response::json_error(400, "Invalid JSON body");
    };
    let Some(blob_id) = json_hex_32(&body, "blob_id") else {
        return Response::json_error(400, "Missing or invalid blob_id");
    };
    let announced = {
        let store = crate::store::lock_store(&state.store);
        match store.blob_get(&blob_id) {
            Ok(row) => row,
            Err(_) => return Response::json_error(500, "Store error"),
        }
    };
    match announced {
        Some(row) if !row.deleted => {}
        _ => return Response::json_error(404, "Blob not found"),
    }
    if !crate::blobs::blob_has_bytes(&state.blob_dir, &blob_id) {
        return Response::json_error(404, "Blob not found");
    }
    let mut raw = [0u8; STREAM_TOKEN_BYTES];
    if getrandom::getrandom(&mut raw).is_err() {
        return Response::json_error(500, "Internal error");
    }
    let now = now_epoch();
    let expires_at = now + STREAM_TOKEN_TTL_SECONDS;
    let token_hash: [u8; 32] = Sha256::digest(raw).into();
    {
        let store = crate::store::lock_store(&state.store);
        if store
            .stream_token_create(&token_hash, &requester, &blob_id, now, expires_at)
            .is_err()
        {
            return Response::json_error(500, "Store error");
        }
    }
    Response::json(
        200,
        json!({
            "stream_token": hex_encode(&raw),
            "expires_at": expires_at,
        })
        .to_string(),
    )
}

fn watch_reject(context: &str, reason: &str) {
    eprintln!("api watch: rejected {context}: {reason}");
}

/// `GET /watch/items` — current (non-tombstoned) library
/// items with all metadata, for any enrolled member.
pub(crate) fn handle_watch_items(state: &ApiState, request: &Request) -> Response {
    let requester = match crate::api::auth::authenticate_enrolled_or_web_pass(
        state,
        request,
        crate::webpass::Scope::LivingRoomUploads,
        "watch items",
    ) {
        Ok(k) => k,
        Err(r) => return r,
    };
    let viewer = match load_person(&crate::store::lock_store(&state.store), &requester) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let records = { let store = crate::store::lock_store(&state.store); store.watch_items_list(false) };
    match records {
        Ok(records) => {
            let items: Vec<serde_json::Value> = records.iter().map(|i| json!({
                "item_id": hex_encode(&i.item_id),
                "title": i.title,
                "kind": i.kind,
                "show_title": i.show_title,
                "season": i.season,
                "episode": i.episode,
                "runtime_seconds": i.runtime_seconds,
                "media_blob_id": hex_encode(&i.media_blob_id),
                "poster_blob_id": hex_encode(&i.poster_blob_id),
                "format": i.format,
                "added_by_member_pubkey": hex_encode(&i.added_by_member_pubkey),
                "added_by_device_pubkey": hex_encode(&i.added_by_device_pubkey),
                "created_at": i.created_at,
                "updated_at": i.updated_at,
                "capabilities": {
                    "can_delete": crate::policy::allowed(crate::policy::family::delete_watch_item(
                        &viewer, &i.added_by_member_pubkey,
                    )),
                },
            })).collect();
            let count = items.len();
            Response::json(200, json!({ "items": items, "count": count }).to_string())
        }
        Err(_) => { watch_reject("items", "store error"); Response::json_error(500, "Store error") }
    }
}

/// Whether `blob_id` is still referenced by a live record
/// other than watch item `exclude_item_id`: another live watch
/// item, a photo with comments, a missed-note voice blob, or a
/// live non-library blob announcement (photo/voice/file whose
/// bytes are its own content). Errors read as referenced
/// (fail closed: keep the bytes).
fn blob_still_referenced(store: &Store, blob_id: &[u8; 32], exclude_item_id: &[u8]) -> bool {
    match store.watch_items_list(false) {
        Ok(items) => {
            if items.iter().any(|i| {
                i.item_id != exclude_item_id
                    && (i.media_blob_id == blob_id[..] || i.poster_blob_id == blob_id[..])
            }) {
                return true;
            }
        }
        Err(_) => return true,
    }
    match store.photo_comments_for_blob(blob_id, 0) {
        Ok(rows) if !rows.is_empty() => return true,
        Ok(_) => {}
        Err(_) => return true,
    }
    match store.missed_notes_any_voice_blob(blob_id) {
        Ok(true) => return true,
        Ok(false) => {}
        Err(_) => return true,
    }
    match store.blob_get(blob_id) {
        Ok(Some(rec)) if !rec.deleted && !rec.library => return true,
        _ => {}
    }
    false
}

/// `DELETE /watch/items/:id` — remove a library item by item id
/// or media/poster blob id (hex). Parent-only. Like event
/// deletion, a deletion is a family fact, so it is content, not
/// a bare API call: the body must carry the signed tombstone
/// envelope (`deleted = true`, newer `updated_at`, signed by
/// the item adder's device) for the item named in the path.
/// The tombstone is submitted as `POST /content/submit` would, so peers fold
/// it and stop serving the item. Blob bytes are reclaimed
/// locally only when no other live record references them;
/// byte-delete failures are logged, never silent.
pub(crate) fn handle_watch_item_delete(state: &ApiState, request: &Request, id_hex: &str) -> Response {
    let requester = match authenticate_enrolled(state, request, "watch delete") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let Some(id_bytes) = hex_decode(id_hex).filter(|b| b.len() == 16 || b.len() == 32) else {
        watch_reject("delete", "id is not 16 or 32 bytes of hex");
        return Response::json_error(400, "Invalid watch item id");
    };
    let item = {
        let store = crate::store::lock_store(&state.store);
        match store.watch_item_resolve(&id_bytes) {
            Ok(v) => v,
            Err(_) => {
                watch_reject("delete", "store error");
                return Response::json_error(500, "Store error");
            }
        }
    };
    let Some(item) = item else {
        watch_reject(
            "delete",
            &format!("no live watch item for id {}", id_hex),
        );
        return Response::json_error(404, "Watch item not found");
    };
    let verdict = match load_person(&crate::store::lock_store(&state.store), &requester) {
        Ok(actor) => crate::policy::family::delete_watch_item(&actor, &item.added_by_member_pubkey),
        Err(r) => return r,
    };
    if let Err(r) = enforce("watch item delete", &requester, verdict) {
        return r;
    }
    if request.body.is_empty() {
        watch_reject(
            "delete",
            "DELETE requires the signed tombstone envelope in the body",
        );
        return Response::json_error(
            400,
            "DELETE requires the signed tombstone envelope in the body",
        );
    }
    if request.body.len() > MAX_BODY_BYTES {
        return Response::json_error(413, "Payload too large");
    }
    let envelope = match Envelope::decode(request.body.as_slice()) {
        Ok(e) => e,
        Err(_) => {
            watch_reject("delete", "body is not a valid Envelope protobuf");
            return Response::json_error(400, "Invalid protobuf");
        }
    };
    if envelope.header.as_ref().is_some_and(|h| h.content_type != crate::watch::CONTENT_WATCH_LIBRARY_ITEM) {
        watch_reject("delete", "envelope is not a watch library item");
        return Response::json_error(400, "Invalid content type");
    }
    // One that does not decode is refused below, with the other checks.
    if let Ok(tombstone) = WatchLibraryItem::decode(envelope.payload_ciphertext.as_slice()) {
        if !tombstone.deleted {
            watch_reject("delete", "envelope is not a tombstone version (deleted = false)");
            return Response::json_error(400, "Not a tombstone version");
        }
        if tombstone.item_id != item.item_id {
            watch_reject("delete", "tombstone item id does not match path id");
            return Response::json_error(400, "Watch item id mismatch");
        }
    }
    if let Err(refused) = submit_envelope(state, &requester, &envelope) {
        return refused;
    }
    let item_id = item.item_id.clone();
    let media = item.media_blob_id.clone();
    let poster = item.poster_blob_id.clone();
    {
        // Confirm the tombstone folded: the item must no longer be live.
        let store = crate::store::lock_store(&state.store);
        match store.watch_item_resolve(&item_id) {
            Ok(None) => {}
            Ok(Some(_)) => {
                watch_reject("delete", "tombstone did not fold (item still live)");
                return Response::json_error(500, "Store error");
            }
            Err(_) => return Response::json_error(500, "Store error"),
        }
    }
    // Local blob-byte cleanup, reference-checked.
    for (label, blob) in [("media", &media), ("poster", &poster)] {
        if blob.len() == 32 {
            let mut blob_id = [0u8; 32];
            blob_id.copy_from_slice(blob);
            let referenced = {
                let store = crate::store::lock_store(&state.store);
                blob_still_referenced(&store, &blob_id, &item_id)
            };
            if referenced {
                watch_reject(
                    "delete",
                    &format!("{label} blob {} still referenced; keeping bytes", hex_encode(&blob_id)),
                );
                continue;
            }
            if let Err(e) = crate::blobs::blob_delete_bytes(&state.blob_dir, &blob_id) {
                watch_reject(
                    "delete",
                    &format!("failed to delete {label} blob {} bytes: {e}", hex_encode(&blob_id)),
                );
            }
        }
    }
    Response::json(
        200,
        json!({
            "deleted": true,
            "item_id": hex_encode(&item_id),
        })
        .to_string(),
    )
}

/// `GET /watch/progress` — ONLY the authenticated member's
/// own progress rows.
pub(crate) fn handle_watch_progress(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate_enrolled(state, request, "watch progress") { Ok(k) => k, Err(r) => return r };
    let records = { let store = crate::store::lock_store(&state.store); store.watch_progress_for_member(&requester) };
    match records {
        Ok(records) => {
            let progress: Vec<serde_json::Value> = records.iter().map(|p| json!({
                "item_id": hex_encode(&p.item_id),
                "member_pubkey": hex_encode(&p.actor_member_pubkey),
                "position_seconds": p.position_seconds,
                "watched": p.watched,
                "updated_at": p.updated_at,
            })).collect();
            let count = progress.len();
            Response::json(200, json!({ "progress": progress, "count": count }).to_string())
        }
        Err(_) => { watch_reject("progress", "store error"); Response::json_error(500, "Store error") }
    }
}
