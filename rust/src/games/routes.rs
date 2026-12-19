//! `/games` and `/game-chat`.

use serde_json::json;

use super::tables::GameRecordRow;
use super::GAME_ID_SIZE;
use crate::api::{hex_decode, hex_encode, ApiState, Request, Response};
use crate::api::auth::authenticate_enrolled;
use crate::store::lock_store;

fn reject(context: &str, reason: &str) {
    eprintln!("api games: rejected {context}: {reason}");
}

fn record_json(row: &GameRecordRow) -> serde_json::Value {
    json!({
        "game_id": hex_encode(&row.game_id),
        "seq": row.seq,
        "kind": row.kind,
        "game_kind": row.game_kind,
        "actor_member_pubkey": hex_encode(&row.actor_member_pubkey),
        "actor_device_pubkey": hex_encode(&row.actor_device_pubkey),
        "players": row.players.iter().map(|p| hex_encode(p)).collect::<Vec<_>>(),
        "payload": if row.payload.is_empty() { String::new() } else { hex_encode(&row.payload) },
        "created_at": row.created_at,
    })
}

/// `GET /games` — every game record held, grouped by game
/// and ordered by seq: the tables in the game room. Games
/// are the family's business, visible inside the house, so
/// any enrolled member reads the whole set and replays the
/// chains locally. Submission is `POST /content/submit`
/// (content type 174).
pub(crate) fn list(state: &ApiState, request: &Request) -> Response {
    if let Err(r) = authenticate_enrolled(state, request, "games") {
        return r;
    }
    let records = {
        let store = lock_store(&state.store);
        store.game_records_all()
    };
    match records {
        Ok(records) => {
            let out: Vec<serde_json::Value> = records.iter().map(record_json).collect();
            let count = out.len();
            Response::json(200, json!({ "records": out, "count": count }).to_string())
        }
        Err(_) => Response::json_error(500, "Store error"),
    }
}

/// `GET /game-chat?game=<hex>&since=<unix seconds>` —
/// match-chat lines for one game with `created_at > since`,
/// oldest first. Any enrolled member may read a game's chat
/// (spectating from the doorway is part of the house).
/// Submission is `POST /content/submit` (content type 175).
pub(crate) fn chat(state: &ApiState, request: &Request) -> Response {
    if let Err(r) = authenticate_enrolled(state, request, "game chat") {
        return r;
    }
    let Some(game_id) = request.query_var("game").and_then(|v| hex_decode(&v)).filter(|b| b.len() == GAME_ID_SIZE) else {
        reject("chat", "missing or invalid game query variable");
        return Response::json_error(400, "Missing or invalid game");
    };
    let since: u64 = match request.query_var("since") {
        Some(v) => match v.parse::<u64>() {
            Ok(n) => n,
            Err(_) => {
                reject("chat", "invalid since query variable");
                return Response::json_error(400, "Invalid since");
            }
        },
        None => 0,
    };
    let records = {
        let store = lock_store(&state.store);
        store.game_chats_for_game(&game_id, since)
    };
    match records {
        Ok(records) => {
            let lines: Vec<serde_json::Value> = records.iter().map(|l| json!({
                "chat_id": hex_encode(&l.chat_id),
                "member_pubkey": hex_encode(&l.actor_member_pubkey),
                "text": l.text,
                "created_at": l.created_at,
            })).collect();
            let count = lines.len();
            Response::json(200, json!({ "lines": lines, "count": count }).to_string())
        }
        Err(_) => Response::json_error(500, "Store error"),
    }
}
