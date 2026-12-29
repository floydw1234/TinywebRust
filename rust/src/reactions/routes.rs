//! `/reactions`.

use serde_json::json;

use crate::reactions::tables::ReactionRecord;
use crate::api::{ApiState, Request, Response};
use crate::api::auth::authenticate_enrolled;
use crate::hex_encode;

fn reactions_reject(context: &str, reason: &str) {
    eprintln!("api reactions: rejected {context}: {reason}");
}

fn reaction_json(reaction: &ReactionRecord) -> serde_json::Value {
    json!({
        "target_id": reaction.target_id,
        "context": reaction.context,
        "emoji": reaction.emoji,
        "removed": reaction.removed,
        "actor_member_pubkey": hex_encode(&reaction.actor_member_pubkey),
        "updated_at": reaction.updated_at,
    })
}

/// `GET /reactions?context=<id>[&target_id=<id>][&include_removed=1][&since=<seconds>]`
/// — the current reactions for one thread: the newest version
/// per (target_id, reacting member) in `context` (a DM partner
/// member id or a group id). Removed reactions are hidden
/// unless `include_removed=1`. `since` leaves out what has not changed
/// from then on, so a chat of many years does not send them all.
///
/// Why a dedicated endpoint: submission reuses the generic
/// `POST /content/submit` (content type 163), but the generic
/// `GET /content/recent` fetch is keyed by envelope
/// sender/recipient — it can only return envelopes a key sent
/// or was addressed to, and reaction envelopes are addressed
/// to no key (like events). It therefore cannot serve a
/// thread's reactions, from all members, to a thread reader;
/// this projection-backed endpoint can. Any enrolled
/// household member may read a context's reactions (the same
/// household visibility events have).
pub(crate) fn handle_list_reactions(state: &ApiState, request: &Request) -> Response {
    if let Err(r) = authenticate_enrolled(state, request, "reactions") {
        return r;
    }
    let Some(context) = request.query_var("context").filter(|c| !c.is_empty()) else {
        reactions_reject("list", "missing or empty context query variable");
        return Response::json_error(400, "Missing or invalid context");
    };
    let target_id = request.query_var("target_id").filter(|t| !t.is_empty());
    let include_removed = matches!(
        request.query_var("include_removed").as_deref(),
        Some("1") | Some("true")
    );
    let since = match request.query_var("since").map(|s| s.parse::<u64>()) {
        Some(Ok(since)) => since.min(i64::MAX as u64),
        None => 0,
        Some(Err(_)) => return Response::json_error(400, "Invalid since"),
    };
    let records = {
        let store = crate::store::lock_store(&state.store);
        store.reactions_for_context(&context, include_removed, since)
    };
    match records {
        Ok(records) => {
            let reactions: Vec<serde_json::Value> = records
                .iter()
                .filter(|r| target_id.as_deref().map_or(true, |t| r.target_id == t))
                .map(reaction_json)
                .collect();
            let count = reactions.len();
            Response::json(
                200,
                json!({ "context": context, "reactions": reactions, "count": count })
                    .to_string(),
            )
        }
        Err(_) => Response::json_error(500, "Store error"),
    }
}
