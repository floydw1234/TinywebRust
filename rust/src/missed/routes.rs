//! `/missed-notes`.

use serde_json::json;

use crate::api::{ApiState, Request, Response};
use crate::api::auth::authenticate_enrolled;
use crate::hex_encode;

fn missed_reject(context: &str, reason: &str) {
    eprintln!("api missed: rejected {context}: {reason}");
}

fn missed_note_json(note: &crate::missed::tables::MissedNoteRecord) -> serde_json::Value {
    json!({
        "call_id": hex_encode(&note.call_id),
        "caller_member_pubkey": hex_encode(&note.caller_member_pubkey),
        "caller_device_pubkey": hex_encode(&note.caller_device_pubkey),
        "callee_member_pubkey": hex_encode(&note.callee_member_pubkey),
        "created_at": note.created_at,
        "voice_blob_id": if note.voice_blob_id.is_empty() { String::new() } else { hex_encode(&note.voice_blob_id) },
        "voice_duration_seconds": note.voice_duration_seconds,
        "voice_format": note.voice_format,
    })
}

/// `GET /missed-notes?since=<unix seconds>` — missed-call
/// notes addressed TO the caller (as callee) with
/// `created_at > since`, newest first. Authenticated: the
/// caller is an enrolled member (TWREQUEST); a member can
/// only ever receive their own notes, so the result is
/// exactly the notes whose `callee_member_pubkey` is the
/// authenticated member. Submission reuses
/// `POST /content/submit` (content type 172).
pub(crate) fn handle_missed_notes(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate_enrolled(state, request, "missed notes") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let since: u64 = match request.query_var("since") {
        Some(v) => match v.parse::<u64>() {
            Ok(n) => n,
            Err(_) => {
                missed_reject("notes", "invalid since query variable");
                return Response::json_error(400, "Invalid since");
            }
        },
        None => 0,
    };
    let records = {
        let store = crate::store::lock_store(&state.store);
        store.missed_notes_for_callee(&requester, since)
    };
    match records {
        Ok(records) => {
            let notes: Vec<serde_json::Value> = records.iter().map(missed_note_json).collect();
            let count = notes.len();
            Response::json(200, json!({ "notes": notes, "count": count }).to_string())
        }
        Err(_) => Response::json_error(500, "Store error"),
    }
}
