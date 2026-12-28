//! `/blobs/:id`.

use serde_json::json;
use sha2::{Digest, Sha256};

use crate::api::{ApiState, Request, Response};
use crate::api::auth::has_auth_headers;
use crate::api::auth::authenticate_enrolled;
use crate::sync::hex_decode_32;
use crate::hex_encode;
use crate::watch::routes::stream_token_member;
use crate::store::now_epoch;

pub(crate) fn blobs_reject(context: &str, reason: &str) {
    eprintln!("api blobs: rejected {context}: {reason}");
}

fn parse_blob_id(context: &str, blob_id_hex: &str) -> Result<[u8; 32], Response> {
    match hex_decode_32(blob_id_hex) {
        Some(id) => Ok(id),
        None => {
            blobs_reject(context, &format!("invalid blob id {blob_id_hex}"));
            Err(Response::json_error(400, "Invalid blob id"))
        }
    }
}

/// `PUT /blobs/:id` — upload one blob's ciphertext. The id
/// is the SHA-256 of the ciphertext: the node recomputes it,
/// checks the length against the signed announcement, and
/// refuses (logged) a hash mismatch, a size mismatch, an
/// oversize body, an unknown/tombstoned announcement, or a
/// collision with different existing bytes. Re-uploading
/// identical bytes is idempotent. The node never inspects
/// the bytes beyond hashing them.
pub(crate) fn handle_blob_put(state: &ApiState, request: &Request, blob_id_hex: &str) -> Response {
    // A browser let in from a phone uploads Living Room files; the
    // announcement it must match is held to that by the actor gate.
    let _requester = match crate::api::auth::authenticate_enrolled_or_web_pass(
        state,
        request,
        crate::webpass::Scope::LivingRoomUploads,
        "put",
    ) {
        Ok(k) => k,
        Err(r) => return r,
    };
    let blob_id = match parse_blob_id("put", blob_id_hex) {
        Ok(id) => id,
        Err(r) => return r,
    };
    if let Some(offset) = request.query_var("offset") {
        return put_piece(state, request, &blob_id, blob_id_hex, &offset);
    }
    // Oversize: the declared length (when sent) and the received length
    // are both checked against the one-request cap. A bigger blob (up to
    // MAX_BLOB_BYTES) goes up in pieces instead.
    let too_big = || {
        Response::json_error(
            413,
            "Blob too large for one request; send it in pieces (PUT ?offset=N)",
        )
    };
    if let Some(declared) = request
        .header("Content-Length")
        .and_then(|v| v.parse::<u64>().ok())
    {
        if let Err(e) =
            crate::blobs::check_blob_len(declared, crate::blobs::MAX_ONE_REQUEST_BLOB_BYTES)
        {
            blobs_reject("put", &format!("blob {}: {e}", blob_id_hex));
            return too_big();
        }
    }
    if let Err(e) = crate::blobs::check_blob_len(
        request.body.len() as u64,
        crate::blobs::MAX_ONE_REQUEST_BLOB_BYTES,
    ) {
        blobs_reject("put", &format!("blob {}: {e}", blob_id_hex));
        return too_big();
    }
    let announced = {
        let store = crate::store::lock_store(&state.store);
        // A gossip-arrived tombstone is swept lazily here too.
        let _ = crate::blobs::sweep_tombstoned_blobs(&store, &state.blob_dir);
        match store.blob_get(&blob_id) {
            Ok(row) => row,
            Err(_) => return Response::json_error(500, "Store error"),
        }
    };
    let Some(announced) = announced else {
        blobs_reject("put", &format!("blob {blob_id_hex} has no announcement"));
        return Response::json_error(404, "Blob not announced");
    };
    if announced.deleted {
        blobs_reject("put", &format!("blob {blob_id_hex} is tombstoned"));
        return Response::json_error(404, "Blob not found");
    }
    if request.body.len() as u64 != announced.size {
        blobs_reject(
            "put",
            &format!(
                "blob {blob_id_hex} size mismatch: announced {} bytes, received {}",
                announced.size,
                request.body.len()
            ),
        );
        return Response::json_error(400, "Blob size does not match announcement");
    }
    let digest: [u8; 32] = Sha256::digest(&request.body).into();
    if digest != blob_id {
        blobs_reject(
            "put",
            &format!(
                "blob {blob_id_hex} hash mismatch: received bytes hash to {}",
                hex_encode(&digest)
            ),
        );
        return Response::json_error(400, "Blob hash does not match id");
    }
    match crate::blobs::blob_store_bytes(&state.blob_dir, &blob_id, &request.body) {
        Ok(()) => Response::json(
            200,
            json!({
                "status": "stored",
                "blob_id": blob_id_hex.to_ascii_lowercase(),
                "size": announced.size,
            })
            .to_string(),
        ),
        Err(e) if matches!(e, crate::blobs::Error::Malformed(_)) => {
            blobs_reject("put", &format!("blob {blob_id_hex}: {e}"));
            Response::json_error(409, "Blob id collides with different existing bytes")
        }
        Err(e) => {
            blobs_reject("put", &format!("blob {blob_id_hex}: {e}"));
            Response::json_error(500, "Blob storage failed")
        }
    }
}

/// `PUT /blobs/:id?offset=N` — one piece of a big upload (a request through
/// Cloudflare carries at most 100 MB). The offset is in the signed query. A
/// piece must start where the upload stands; any other offset is answered 409
/// with `received`, which is also how a page finds where to carry on after a
/// dropped connection (an empty piece at offset 0 asks). When the last byte
/// arrives the whole file is hashed against the id, exactly as a one-shot
/// upload is, and only then counts as the blob.
fn put_piece(
    state: &ApiState,
    request: &Request,
    blob_id: &[u8; 32],
    blob_id_hex: &str,
    offset: &str,
) -> Response {
    let Ok(offset) = offset.parse::<u64>() else {
        blobs_reject("put piece", &format!("blob {blob_id_hex}: bad offset {offset}"));
        return Response::json_error(400, "Invalid offset");
    };
    let announced = {
        let store = crate::store::lock_store(&state.store);
        let _ = crate::blobs::sweep_tombstoned_blobs(&store, &state.blob_dir);
        match store.blob_get(blob_id) {
            Ok(row) => row,
            Err(_) => return Response::json_error(500, "Store error"),
        }
    };
    let Some(announced) = announced else {
        blobs_reject("put piece", &format!("blob {blob_id_hex} has no announcement"));
        return Response::json_error(404, "Blob not announced");
    };
    if announced.deleted {
        blobs_reject("put piece", &format!("blob {blob_id_hex} is tombstoned"));
        return Response::json_error(404, "Blob not found");
    }
    crate::blobs::sweep_stale_partials(
        &state.blob_dir,
        crate::blobs::PARTIAL_UPLOAD_MAX_IDLE_SECS,
    );
    let stored = |size: u64| {
        Response::json(
            200,
            json!({
                "status": "stored",
                "blob_id": blob_id_hex.to_ascii_lowercase(),
                "size": size,
                "received": size,
            })
            .to_string(),
        )
    };
    if crate::blobs::blob_has_bytes(&state.blob_dir, blob_id) {
        // Already whole (an earlier upload, or a retried last piece).
        crate::blobs::blob_drop_partial(&state.blob_dir, blob_id);
        return stored(announced.size);
    }
    let end = offset.saturating_add(request.body.len() as u64);
    if end > announced.size {
        blobs_reject(
            "put piece",
            &format!(
                "blob {blob_id_hex}: piece {offset}..{end} runs past the announced {} bytes",
                announced.size
            ),
        );
        return Response::json_error(400, "Blob size does not match announcement");
    }
    match crate::blobs::blob_append_piece(
        &state.blob_dir,
        blob_id,
        announced.size,
        offset,
        &request.body,
    ) {
        Ok(crate::blobs::PieceOutcome::Partial { received }) => Response::json(
            200,
            json!({
                "status": "partial",
                "blob_id": blob_id_hex.to_ascii_lowercase(),
                "size": announced.size,
                "received": received,
            })
            .to_string(),
        ),
        Ok(crate::blobs::PieceOutcome::WrongOffset { received }) => Response::json(
            409,
            json!({
                "error": "Upload continues from another offset",
                "blob_id": blob_id_hex.to_ascii_lowercase(),
                "size": announced.size,
                "received": received,
            })
            .to_string(),
        ),
        Ok(crate::blobs::PieceOutcome::Stored) => stored(announced.size),
        Ok(crate::blobs::PieceOutcome::HashMismatch { got }) => {
            blobs_reject(
                "put piece",
                &format!(
                    "blob {blob_id_hex} hash mismatch: received bytes hash to {}; upload dropped",
                    hex_encode(&got)
                ),
            );
            Response::json_error(400, "Blob hash does not match id")
        }
        Err(e) => {
            blobs_reject("put piece", &format!("blob {blob_id_hex}: {e}"));
            Response::json_error(500, "Blob storage failed")
        }
    }
}

/// `GET /blobs/:id` — download one blob's ciphertext.
/// Enrolled members only; an unknown (or tombstoned, or
/// announced-but-never-uploaded) id is a 404. Possession of
/// a key wrap is the decryption gate, exactly as with
/// messages: the node cannot tell whether the caller can
/// decrypt, and does not try.
pub(crate) fn handle_blob_get(state: &ApiState, request: &Request, blob_id_hex: &str) -> Response {
    // Playback token: only when no signed-auth headers are
    // present, `?stream_token=` authenticates as the issuing
    // member for this blob only. Any token failure is 401.
    // A token never authorizes any other endpoint or blob.
    let (requester, blob_id) = if !has_auth_headers(request)
        && request.query_var("stream_token").is_some()
    {
        let blob_id = match parse_blob_id("get", blob_id_hex) {
            Ok(id) => id,
            Err(_) => return Response::json_error(401, "Invalid stream token"),
        };
        match stream_token_member(state, request, &blob_id, now_epoch()) {
            Ok(Some(k)) => (k, blob_id),
            Ok(None) => return Response::json_error(401, "Invalid stream token"),
            Err(_) => return Response::json_error(500, "Store error"),
        }
    } else {
        let requester = match authenticate_enrolled(state, request, "get") {
            Ok(k) => k,
            Err(r) => return r,
        };
        let blob_id = match parse_blob_id("get", blob_id_hex) {
            Ok(id) => id,
            Err(r) => return r,
        };
        (requester, blob_id)
    };
    let (announced, theirs) = {
        let store = crate::store::lock_store(&state.store);
        let _ = crate::blobs::sweep_tombstoned_blobs(&store, &state.blob_dir);
        let row = match store.blob_get(&blob_id) {
            Ok(row) => row,
            Err(_) => return Response::json_error(500, "Store error"),
        };
        let theirs = row.as_ref().map_or(Ok(true), |row| {
            store.may_hear(&blob_id, &row.sender_member_pubkey, &requester)
        });
        match theirs {
            Ok(theirs) => (row, theirs),
            Err(_) => return Response::json_error(500, "Store error"),
        }
    };
    if !theirs {
        blobs_reject("get", &format!("blob {blob_id_hex} is a voice message for someone else"));
        return Response::json_error(404, "Blob not found");
    }
    let announced_size = match announced {
        Some(row) if !row.deleted => row.size,
        Some(_) => {
            blobs_reject("get", &format!("blob {blob_id_hex} is tombstoned"));
            return Response::json_error(404, "Blob not found");
        }
        None => {
            blobs_reject("get", &format!("unknown blob {blob_id_hex}"));
            return Response::json_error(404, "Blob not found");
        }
    };
    // Library media gets its declared format's Content-Type;
    // everything else stays application/octet-stream.
    let content_type = {
        let store = crate::store::lock_store(&state.store);
        match store.watch_item_by_blob(&blob_id) {
            Ok(Some(item)) if item.media_blob_id == blob_id => {
                crate::watch::format_content_type(&item.format).to_string()
            }
            _ => "application/octet-stream".to_string(),
        }
    };
    match crate::blobs::blob_file_capped(&state.blob_dir, &blob_id, announced_size) {
        Ok(Some((path, len))) => {
            blob_file_response(path, len, &content_type, request.header("Range"))
        }
        Ok(None) => {
            blobs_reject(
                "get",
                &format!("blob {blob_id_hex} is announced but its bytes are not held"),
            );
            Response::json_error(404, "Blob not found")
        }
        Err(e) => {
            blobs_reject("get", &format!("blob {blob_id_hex}: {e}"));
            Response::json_error(500, "Blob storage failed")
        }
    }
}

/// Parsed single-range outcome against a body length.
#[derive(Debug, PartialEq, Eq)]
enum RangeOutcome {
    /// No/invalid Range header: serve the full body (RFC 9110
    /// allows ignoring an invalid range).
    Full,
    Partial(u64, u64),
    Unsatisfiable,
}

fn parse_range(header: Option<&str>, len: u64) -> RangeOutcome {
    let Some(header) = header else { return RangeOutcome::Full };
    let Some(spec) = header.trim().strip_prefix("bytes=") else { return RangeOutcome::Full };
    if spec.contains(',') { return RangeOutcome::Full; }
    let Some((start_s, end_s)) = spec.split_once('-') else { return RangeOutcome::Full };
    if start_s.is_empty() {
        // Suffix form: last N bytes.
        let Ok(n) = end_s.parse::<u64>() else { return RangeOutcome::Full };
        if n == 0 || len == 0 { return RangeOutcome::Unsatisfiable; }
        if n >= len { return RangeOutcome::Partial(0, len - 1); }
        return RangeOutcome::Partial(len - n, len - 1);
    }
    let Ok(start) = start_s.parse::<u64>() else { return RangeOutcome::Full };
    if start >= len { return RangeOutcome::Unsatisfiable; }
    if end_s.is_empty() { return RangeOutcome::Partial(start, len - 1); }
    let Ok(end) = end_s.parse::<u64>() else { return RangeOutcome::Full };
    if end < start { return RangeOutcome::Full; }
    RangeOutcome::Partial(start, end.min(len - 1))
}

/// A blob's answer, read from its file as it goes out: `len` is how many of
/// the file's bytes count (the announced size). A Range asks for a slice,
/// which is all a player seeking into a long movie fetches.
pub(crate) fn blob_file_response(
    path: std::path::PathBuf,
    len: u64,
    content_type: &str,
    range: Option<&str>,
) -> Response {
    let file = |offset: u64, n: u64| Some(crate::api::FileBody { path: path.clone(), offset, len: n });
    match parse_range(range, len) {
        RangeOutcome::Partial(s, e) => Response {
            status: 206,
            content_type: Some(content_type.to_string()),
            body: Vec::new(),
            extra_headers: vec![
                ("Accept-Ranges".to_string(), "bytes".to_string()),
                ("Content-Range".to_string(), format!("bytes {s}-{e}/{len}")),
            ],
            suppress_body: false,
            file_body: file(s, e - s + 1),
        },
        RangeOutcome::Unsatisfiable => Response {
            status: 416,
            content_type: None,
            body: Vec::new(),
            extra_headers: vec![
                ("Accept-Ranges".to_string(), "bytes".to_string()),
                ("Content-Range".to_string(), format!("bytes */{len}")),
            ],
            suppress_body: false,
            file_body: None,
        },
        RangeOutcome::Full => Response {
            status: 200,
            content_type: Some(content_type.to_string()),
            body: Vec::new(),
            extra_headers: vec![("Accept-Ranges".to_string(), "bytes".to_string())],
            suppress_body: false,
            file_body: file(0, len),
        },
    }
}
