//! `/calls/signals`, `/calls/turn-credentials` and `/calls/stats`.

use serde_json::json;

use crate::api::{ApiState, json_body, Request, Response};
use crate::api::auth::authenticate_enrolled;
use crate::store::{now_epoch, PUBKEY_SIZE};
use crate::sync::hex_decode_32;
use crate::hex_encode;

fn calls_reject(context: &str, reason: &str) {
    eprintln!("api calls: rejected {context}: {reason}");
}

/// `GET /calls/signals?since=<unix seconds>` — signals
/// addressed TO the caller's device(s) with
/// `created_at > since`, oldest first. Authenticated: the
/// caller is a member (TWREQUEST), and the node's device
/// registry maps that member to their device(s) — a member
/// can only ever receive their own signals, so the result
/// is exactly the signals whose `to_device` is one of the
/// caller's enrolled devices and whose `to_member` is the
/// caller. Signals are transient relay traffic, never
/// content: they appear in no content listing.
pub(crate) fn handle_call_signals(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate_enrolled(state, request, "call signals") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let since: u64 = match request.query_var("since") {
        Some(v) => match v.parse::<u64>() {
            Ok(n) => n,
            Err(_) => {
                calls_reject("signals", "invalid since query variable");
                return Response::json_error(400, "Invalid since");
            }
        },
        None => 0,
    };
    let devices = {
        let store = crate::store::lock_store(&state.store);
        match store.device_list(&requester) {
            Ok(d) => d,
            Err(_) => return Response::json_error(500, "Store error"),
        }
    };
    let mut records = Vec::new();
    {
        let store = crate::store::lock_store(&state.store);
        for device in &devices {
            match store.call_signals_for_device(
                &requester,
                &device.device_pubkey,
                since,
            ) {
                Ok(mut rows) => records.append(&mut rows),
                Err(_) => return Response::json_error(500, "Store error"),
            }
        }
    }
    let mut vouchers = std::collections::HashMap::new();
    {
        let store = crate::store::lock_store(&state.store);
        for s in &records {
            let (Ok(member), Ok(device)) = (
                <[u8; PUBKEY_SIZE]>::try_from(s.from_member_pubkey.as_slice()),
                <[u8; PUBKEY_SIZE]>::try_from(s.from_device_pubkey.as_slice()),
            ) else {
                continue;
            };
            if let std::collections::hash_map::Entry::Vacant(slot) = vouchers.entry((member.to_vec(), device.to_vec())) {
                match store.device_voucher(&member, &device) {
                    Ok(voucher) => slot.insert(voucher),
                    Err(_) => return Response::json_error(500, "Store error"),
                };
            }
        }
    }
    records.sort_by(|a, b| {
        a.created_at
            .cmp(&b.created_at)
            .then_with(|| a.envelope_digest.cmp(&b.envelope_digest))
    });
    let signals: Vec<serde_json::Value> = records
        .iter()
        .map(|s| {
            json!({
                "call_id": hex_encode(&s.call_id),
                "kind": s.kind,
                "from_member_pubkey": hex_encode(&s.from_member_pubkey),
                "from_device_pubkey": hex_encode(&s.from_device_pubkey),
                "media_fingerprint": s.media_fingerprint,
                "payload": s.payload,
                "created_at": s.created_at,
                // The CallSignal as the caller's phone signed it, and what
                // shows that phone is the caller's.
                "record": hex_encode(&s.payload_bytes),
                "from_voucher": vouchers.get(&(s.from_member_pubkey.clone(), s.from_device_pubkey.clone())),
            })
        })
        .collect();
    let count = signals.len();
    Response::json(200, json!({ "signals": signals, "count": count }).to_string())
}

/// `GET /calls/turn-credentials` — fresh Cloudflare TURN
/// iceServers for the app, in `{"ice_servers": [...],
/// "fetched_at": <unix>, "stun_url": "stun:…"}`. Enrolled members only (signed
/// member auth; unauthenticated is 401). Fetched from the
/// control plane with the wake secret and cached for up to
/// an hour by the turn service. When TURN is not configured
/// or the control plane is unreachable / replies 503, this
/// is a plain 503. Only outcomes are logged (`turn:`).
pub(crate) fn handle_turn_credentials(state: &ApiState, request: &Request) -> Response {
    if let Err(r) = authenticate_enrolled(state, request, "turn credentials") {
        return r;
    }
    let Some(service) = &state.turn_service else {
        eprintln!("turn: unavailable outcome=not_configured");
        return Response::plain(503, "TURN credentials unavailable");
    };
    match service.credentials(now_epoch()) {
        Ok((ice_servers, fetched_at, cached)) => {
            let host = crate::stun::stun_advertised_host(
                request.header("host"),
                &state.node_address,
            );
            let stun_url = crate::stun::format_stun_url(&host, crate::stun::DEFAULT_STUN_PORT);
            eprintln!("turn: served outcome=ok cached={cached} count={}", ice_servers.len());
            Response::json(
                200,
                json!({
                    "ice_servers": ice_servers,
                    "fetched_at": fetched_at,
                    "stun_url": stun_url,
                })
                .to_string(),
            )
        }
        Err(e) => {
            eprintln!("turn: failed outcome=upstream_error detail={e}");
            Response::plain(503, "TURN credentials unavailable")
        }
    }
}

fn callstats_reject(reason: &str) {
    eprintln!("callstats: rejected {reason}");
}

fn stats_str(body: &serde_json::Value, field: &str) -> Option<String> {
    body.get(field)?.as_str().map(|s| s.to_string())
}

fn stats_num(body: &serde_json::Value, field: &str) -> Option<f64> {
    let v = body.get(field)?.as_f64()?;
    if v.is_finite() { Some(v) } else { None }
}

/// `POST /calls/stats` — one finished-call summary from a
/// phone. Signed member auth (enrolled members). Body:
/// `{"call_id": string, "role": "caller"|"callee",
/// "duration_seconds": number, "path":
/// "direct"|"relayed"|"unknown", "packets_lost_pct": number,
/// "jitter_ms": number, "rtt_ms": number, "ended_reason":
/// string}`. Junk is a 400; accepted rows land in
/// `call_stats` with the caller's member/device pubkeys and
/// `received_at`, and log one `callstats:` line.
pub(crate) fn handle_call_stats(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate_enrolled(state, request, "call stats") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let Some(body) = json_body(request) else {
        callstats_reject("invalid JSON body");
        return Response::json_error(400, "Invalid JSON body");
    };
    if !body.is_object() {
        callstats_reject("body is not an object");
        return Response::json_error(400, "Invalid call stats");
    }
    let call_id = match stats_str(&body, "call_id") {
        Some(s) if !s.trim().is_empty() && s.len() <= 128 => s,
        _ => {
            callstats_reject("missing or invalid call_id");
            return Response::json_error(400, "Missing or invalid call_id");
        }
    };
    let role = match stats_str(&body, "role") {
        Some(s) if s == "caller" || s == "callee" => s,
        _ => {
            callstats_reject("missing or invalid role");
            return Response::json_error(400, "Missing or invalid role");
        }
    };
    let path = match stats_str(&body, "path") {
        Some(s) if s == "direct" || s == "relayed" || s == "unknown" => s,
        _ => {
            callstats_reject("missing or invalid path");
            return Response::json_error(400, "Missing or invalid path");
        }
    };
    let ended_reason = match stats_str(&body, "ended_reason") {
        Some(s) if s.len() <= 256 => s,
        _ => {
            callstats_reject("missing or invalid ended_reason");
            return Response::json_error(400, "Missing or invalid ended_reason");
        }
    };
    let duration_seconds = match stats_num(&body, "duration_seconds") {
        Some(n) if n >= 0.0 => n,
        _ => {
            callstats_reject("missing or invalid duration_seconds");
            return Response::json_error(400, "Missing or invalid duration_seconds");
        }
    };
    let packets_lost_pct = match stats_num(&body, "packets_lost_pct") {
        Some(n) if (0.0..=100.0).contains(&n) => n,
        _ => {
            callstats_reject("missing or invalid packets_lost_pct");
            return Response::json_error(400, "Missing or invalid packets_lost_pct");
        }
    };
    let jitter_ms = match stats_num(&body, "jitter_ms") {
        Some(n) if n >= 0.0 => n,
        _ => {
            callstats_reject("missing or invalid jitter_ms");
            return Response::json_error(400, "Missing or invalid jitter_ms");
        }
    };
    let rtt_ms = match stats_num(&body, "rtt_ms") {
        Some(n) if n >= 0.0 => n,
        _ => {
            callstats_reject("missing or invalid rtt_ms");
            return Response::json_error(400, "Missing or invalid rtt_ms");
        }
    };
    // Device: an optional named device must be trusted; else
    // the caller's sole trusted device, else the oldest one.
    let now = now_epoch();
    let device = {
        let store = crate::store::lock_store(&state.store);
        let named = body.get("device_pubkey").and_then(|v| v.as_str());
        let resolved: Result<[u8; PUBKEY_SIZE], Response> = (|| {
            if let Some(hex) = named {
                let Some(d) = hex_decode_32(hex) else {
                    return Err(Response::json_error(400, "Invalid device_pubkey"));
                };
                return match store.device_is_trusted(&requester, &d, now) {
                    Ok(true) => Ok(d),
                    Ok(false) => Err(Response::json_error(403, "Device not enrolled")),
                    Err(_) => Err(Response::json_error(500, "Store error")),
                };
            }
            let devices = match store.device_list(&requester) {
                Ok(d) => d,
                Err(_) => return Err(Response::json_error(500, "Store error")),
            };
            let mut trusted = Vec::new();
            for d in &devices {
                match store.device_is_trusted(&requester, &d.device_pubkey, now) {
                    Ok(true) => trusted.push(d.device_pubkey),
                    Ok(false) => {}
                    Err(_) => return Err(Response::json_error(500, "Store error")),
                }
            }
            match trusted.as_slice() {
                [only] => Ok(*only),
                [] => Err(Response::json_error(403, "Not enrolled")),
                _ => {
                    callstats_reject("device_pubkey required: caller has several devices");
                    Err(Response::json_error(
                        400,
                        "device_pubkey required: caller has several enrolled devices",
                    ))
                }
            }
        })();
        match resolved {
            Ok(d) => d,
            Err(r) => return r,
        }
    };
    let record = crate::calls::tables::CallStatsRecord {
        id: 0,
        call_id: call_id.clone(),
        role,
        duration_seconds,
        path: path.clone(),
        packets_lost_pct,
        jitter_ms,
        rtt_ms,
        ended_reason,
        member_pubkey: requester,
        device_pubkey: device,
        received_at: now,
    };
    {
        let store = crate::store::lock_store(&state.store);
        if store.call_stats_insert(&record).is_err() {
            return Response::json_error(500, "Store error");
        }
    }
    let prefix: String = call_id.chars().take(8).collect();
    eprintln!("callstats: call={prefix} path={path} loss={packets_lost_pct}");
    Response::json(200, "{\"status\":\"recorded\"}")
}
