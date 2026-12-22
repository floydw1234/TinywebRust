//! `/neighborhood/visit/*` and `/neighborhood/visits`.

use serde_json::json;

use crate::api::{ApiState, json_body, json_hex_32, query_pubkey};
use crate::store::{now_epoch, PUBKEY_SIZE, Store};
use crate::api::http::{Request, Response};
use crate::neighborhood::routes::neighborhood_reject;
use crate::api::auth::{authenticate, enforce};
use crate::sync::hex_decode;
use crate::hex_encode;

/// One visit as `viewer` sees it, with what they may do about it.
fn neighborhood_guest_visit_json(
    state: &ApiState,
    store: &Store,
    v: &crate::visits::tables::NeighborhoodGuestVisit,
    viewer: &[u8; PUBKEY_SIZE],
    now: u64,
) -> crate::store::Result<serde_json::Value> {
    use crate::policy::{allowed, neighborhood};
    let host_role = host_family_role(state, store, &v.host_household_founder_pubkey, viewer)?;
    Ok(json!({
        "capabilities": {
            "can_decide": allowed(neighborhood::decide_visit(host_role)),
            "can_end": allowed(may_end_visit(store, v, viewer)?),
        },
        "visit_id": v.visit_id,
        "visitor_member_pubkey": hex_encode(&v.visitor_member_pubkey),
        "visitor_household_founder_pubkey": hex_encode(&v.visitor_household_founder_pubkey),
        "host_household_founder_pubkey": hex_encode(&v.host_household_founder_pubkey),
        "status": v.effective_status(now),
        "knocked_at": v.knocked_at,
        "admitted_at": v.admitted_at,
        "expires_at": v.expires_at,
        "closed_at": v.closed_at,
        "knock_signature": hex_encode(&v.knock_signature),
        "admit_signature": if v.admit_signature.is_empty() { serde_json::Value::Null } else { json!(hex_encode(&v.admit_signature)) },
        "closed_by": v.closed_by.map(|k| hex_encode(&k)),
        "close_reason": v.close_reason,
    }))
}

/// Whether `founder` heads an `active` member household here.
fn hood_active_family(
    store: &Store,
    founder: &[u8; PUBKEY_SIZE],
) -> crate::store::Result<bool> {
    Ok(matches!(store.neighborhood_member_get(founder)?, Some(row) if row.status == "active"))
}

/// Whether `key` belongs to `founder`'s family on the hood:
/// the founder key itself or a key in its stored roster.
fn hood_family_key(
    store: &Store,
    founder: &[u8; PUBKEY_SIZE],
    key: &[u8; PUBKEY_SIZE],
) -> crate::store::Result<bool> {
    if *founder == *key {
        return Ok(true);
    }
    Ok(matches!(store.neighborhood_family_roster_get(founder)?, Some(r) if r.member_pubkeys.contains(key)))
}

/// `key`'s role in the host family, for deciding a guest visit. Read
/// from the neighborhood's roster, or, on the host family's own box,
/// from that family's home store, where home roles live.
fn host_family_role(
    state: &ApiState,
    store: &Store,
    host_founder: &[u8; PUBKEY_SIZE],
    key: &[u8; PUBKEY_SIZE],
) -> crate::store::Result<Option<crate::family::tables::HouseholdMemberRole>> {
    let here = store.hood_family_role(host_founder, key)?;
    if matches!(here, Some(role) if role.is_admin()) {
        return Ok(here);
    }
    match state.hood_homes.get(host_founder) {
        Some((home_store, _)) => {
            Ok(Some(crate::store::lock_store(&home_store).member_role_get(key)?))
        }
        None => Ok(here),
    }
}

fn may_end_visit(
    store: &Store,
    visit: &crate::visits::tables::NeighborhoodGuestVisit,
    key: &[u8; PUBKEY_SIZE],
) -> crate::store::Result<crate::policy::Verdict> {
    let in_family = hood_family_key(store, &visit.visitor_household_founder_pubkey, key)?
        && store.membership().is_member(key)?;
    Ok(crate::policy::neighborhood::end_visit(key, &visit.visitor_member_pubkey, in_family))
}

fn require_host_approver(
    state: &ApiState,
    store: &Store,
    visit: &crate::visits::tables::NeighborhoodGuestVisit,
    requester: &[u8; PUBKEY_SIZE],
) -> Result<(), Response> {
    let role = host_family_role(state, store, &visit.host_household_founder_pubkey, requester)
        .map_err(|e| {
            neighborhood_reject(&format!("visit: store error reading host standing: {e}"));
            Response::json_error(500, "Store error")
        })?;
    enforce("guest visit", requester, crate::policy::neighborhood::decide_visit(role))
}

fn visit_row_response(
    state: &ApiState,
    store: &Store,
    visit_id: &str,
    viewer: &[u8; PUBKEY_SIZE],
) -> Response {
    let row = store.neighborhood_guest_visit_get(visit_id).and_then(|v| {
        v.map(|v| neighborhood_guest_visit_json(state, store, &v, viewer, now_epoch())).transpose()
    });
    match row {
        Ok(Some(v)) => Response::json(200, v.to_string()),
        other => {
            neighborhood_reject(&format!("visit read-back failed: {other:?}"));
            Response::json_error(500, "Internal error")
        }
    }
}

/// `POST /neighborhood/visit/knock` — a visitor (or, for a kid,
/// their sponsoring parent) knocks on a host family's home.
/// FINAL knock model: a knock is a REQUEST only. Both families
/// must be active members of this same neighborhood. The
/// pending visit is routed to all host approvers (host founder
/// plus every host super user; `GET /neighborhood/visits` by
/// host), who may approve remotely. Self-verifying signed body,
/// like admit/accept: the visitor is not yet a guest in the
/// host home. Creates a `pending` visit on the hood dataset
/// only; grants nothing by itself.
pub(crate) fn handle_neighborhood_visit_knock(state: &ApiState, request: &Request) -> Response {
    if !state.is_neighborhood {
        return Response::json_error(404, "Not Found in the neighborhood");
    }
    let Some(body) = json_body(request) else {
        neighborhood_reject("visit knock body is not valid JSON");
        return Response::json_error(400, "Invalid JSON body");
    };
    let Some(visitor) = json_hex_32(&body, "visitor_member_pubkey") else {
        neighborhood_reject("visit knock missing visitor_member_pubkey");
        return Response::json_error(400, "Missing or invalid visitor_member_pubkey");
    };
    let Some(visitor_founder) = json_hex_32(&body, "visitor_household_founder_pubkey") else {
        neighborhood_reject("visit knock missing visitor_household_founder_pubkey");
        return Response::json_error(400, "Missing or invalid visitor_household_founder_pubkey");
    };
    let Some(host_founder) = json_hex_32(&body, "host_household_founder_pubkey") else {
        neighborhood_reject("visit knock missing host_household_founder_pubkey");
        return Response::json_error(400, "Missing or invalid host_household_founder_pubkey");
    };
    let Some(knocked_at) = body.get("knocked_at").and_then(|v| v.as_u64()) else {
        neighborhood_reject("visit knock missing knocked_at");
        return Response::json_error(400, "Missing or invalid knocked_at");
    };
    let Some(knock_signature) = body
        .get("knock_signature")
        .and_then(|v| v.as_str())
        .and_then(hex_decode)
        .filter(|b| b.len() == 64)
    else {
        neighborhood_reject("visit knock missing knock_signature");
        return Response::json_error(400, "Missing or invalid knock_signature");
    };
    let signer = match body.get("knock_signer_pubkey") {
        None | Some(serde_json::Value::Null) => visitor,
        Some(_) => match json_hex_32(&body, "knock_signer_pubkey") {
            Some(k) => k,
            None => return Response::json_error(400, "Missing or invalid knock_signer_pubkey"),
        },
    };
    if visitor_founder == host_founder {
        neighborhood_reject("visit knock on the visitor's own home");
        return Response::json_error(400, "Visitor and host families must differ");
    }
    let store = crate::store::lock_store(&state.store);
    let visitor_active = match hood_active_family(&store, &visitor_founder) {
        Ok(v) => v,
        Err(e) => {
            neighborhood_reject(&format!("visit knock: store error reading visitor family: {e}"));
            return Response::json_error(500, "Internal error");
        }
    };
    let host_active = match hood_active_family(&store, &host_founder) {
        Ok(v) => v,
        Err(e) => {
            neighborhood_reject(&format!("visit knock: store error reading host family: {e}"));
            return Response::json_error(500, "Internal error");
        }
    };
    if !visitor_active || !host_active {
        neighborhood_reject("visit knock naming a non-member or non-active family");
        return Response::json_error(
            403,
            "Both visitor and host families must be active members of this neighborhood",
        );
    }
    // The signer is the visitor, or a sponsoring parent in the
    // visitor family's stored hood roster (kid/fledgling knock).
    let signer_key = if signer == visitor { &visitor } else { &signer };
    let signer_ok = match hood_family_key(&store, &visitor_founder, signer_key) {
        Ok(v) => v,
        Err(e) => {
            neighborhood_reject(&format!("visit knock: store error reading signer family: {e}"));
            return Response::json_error(500, "Internal error");
        }
    };
    if let Err(r) = enforce(
        "visit knock",
        &signer,
        crate::policy::neighborhood::ask_to_visit(signer_ok),
    ) {
        return r;
    }
    if crate::identity::verify_neighborhood_visit_knock(
        &signer,
        &visitor,
        &visitor_founder,
        &host_founder,
        knocked_at,
        &knock_signature,
    )
    .is_err()
    {
        neighborhood_reject("visit knock signature rejected");
        return Response::json_error(401, "Invalid knock signature");
    }
    let now = now_epoch();
    if let Ok(Some(live)) =
        store.neighborhood_guest_visit_live_for(&visitor, &host_founder, now)
    {
        // One live visit per visitor per host: a second knock
        // returns the live (pending or active) visit.
        return visit_row_response(state, &store, &live.visit_id, &signer);
    }
    let mut id_bytes = [0u8; 16];
    if getrandom::getrandom(&mut id_bytes).is_err() {
        return Response::json_error(500, "Internal error");
    }
    let visit = crate::visits::tables::NeighborhoodGuestVisit {
        visit_id: hex_encode(&id_bytes),
        visitor_member_pubkey: visitor,
        visitor_household_founder_pubkey: visitor_founder,
        host_household_founder_pubkey: host_founder,
        status: "pending".to_string(),
        knocked_at,
        admitted_at: None,
        // Expiry is set at admission (day boundary); a pending
        // knock carries none and grants nothing.
        expires_at: None,
        closed_at: None,
        knock_signature,
        admit_signature: Vec::new(),
        closed_by: None,
        close_reason: None,
    };
    match store.neighborhood_guest_visit_knock(&visit) {
        Ok(()) => {
            // A knock waits on a person: tell the host family's
            // approvers (founder + super users) through the push
            // decision point before answering.
            let mut candidates = vec![host_founder];
            if let Ok(Some(roster)) = store.neighborhood_family_roster_get(&host_founder) {
                candidates.extend(roster.member_pubkeys.iter().copied());
            }
            if let Some((home_store, _)) = state.hood_homes.get(&host_founder) {
                let home = crate::store::lock_store(&home_store);
                if let Ok(users) = home.active_users_list(true) {
                    candidates.extend(users.iter().map(|u| u.pubkey));
                }
            }
            let mut unique: Vec<[u8; PUBKEY_SIZE]> = Vec::new();
            for key in candidates {
                if !unique.contains(&key) {
                    unique.push(key);
                }
            }
            let approvers: Vec<[u8; PUBKEY_SIZE]> = unique
                .into_iter()
                .filter(|key| {
                    matches!(
                        host_family_role(state, &store, &host_founder, key),
                        Ok(Some(role)) if role.is_admin()
                    )
                })
                .collect();
            let visit_id = visit.visit_id.clone();
            drop(store);
            crate::push::notify_members(
                state.wake_service.as_ref(),
                &state.store,
                Some(&state.hood_homes),
                true,
                crate::push::Category::NeighborhoodKnock,
                &visitor,
                &approvers,
                true,
                crate::push::local_minute_of_day(),
            );
            let store = crate::store::lock_store(&state.store);
            visit_row_response(state, &store, &visit_id, &signer)
        }
        Err(e) => {
            neighborhood_reject(&format!("visit knock store error: {e}"));
            Response::json_error(500, "Internal error")
        }
    }
}

fn visit_lookup_for_host_action(
    state: &ApiState,
    request: &Request,
) -> Result<(crate::visits::tables::NeighborhoodGuestVisit, [u8; PUBKEY_SIZE], serde_json::Value), Response> {
    let requester = authenticate(state, request)?;
    let Some(body) = json_body(request) else {
        return Err(Response::json_error(400, "Invalid JSON body"));
    };
    let Some(visit_id) = body.get("visit_id").and_then(|v| v.as_str()) else {
        return Err(Response::json_error(400, "Missing or invalid visit_id"));
    };
    let store = crate::store::lock_store(&state.store);
    let visit = match store.neighborhood_guest_visit_get(visit_id) {
        Ok(Some(v)) => v,
        Ok(None) => return Err(Response::json_error(404, "No guest visit with that id")),
        Err(_) => return Err(Response::json_error(500, "Internal error")),
    };
    drop(store);
    Ok((visit, requester, body))
}

/// `POST /neighborhood/visit/admit` — a host approver (host
/// founder or any host super user) admits a pending knock as a
/// guest for the day. Remote approval: TWREQUEST on the hood
/// dataset plus the approver's own signature over
/// `identity::neighborhood_visit_admit_digest`; no presence is
/// required or checked. The stored `admitted_at` and the day
/// boundary (next ~02:00 local, `guest_visit_day_expiry`) are
/// computed from the server's `now_epoch()` at admission,
/// never from the client-supplied `admitted_at`: a
/// future-dated client time cannot stretch the day past the
/// next 02:00. The client `admitted_at` is still required and
/// binds the admit signature (verified over the client-sent
/// values, before the server time is substituted); a
/// client-sent earlier `expires_at` is honored, a later one
/// is capped at the server-computed boundary.
pub(crate) fn handle_neighborhood_visit_admit(state: &ApiState, request: &Request) -> Response {
    if !state.is_neighborhood {
        return Response::json_error(404, "Not Found in the neighborhood");
    }
    let (visit, requester, body) = match visit_lookup_for_host_action(state, request) {
        Ok(v) => v,
        Err(r) => return r,
    };
    {
        let store = crate::store::lock_store(&state.store);
        if let Err(r) = require_host_approver(state, &store, &visit, &requester) {
            return r;
        }
    }
    if visit.status != "pending" {
        return Response::json_error(409, "Guest visit is not pending");
    }
    // Client-sent time binds the signature only; the stored
    // admission time and day boundary use the server clock.
    let Some(client_admitted_at) = body.get("admitted_at").and_then(|v| v.as_u64()) else {
        return Response::json_error(400, "Missing or invalid admitted_at");
    };
    let expires_at = body.get("expires_at").and_then(|v| v.as_u64());
    let Some(admit_signature) = body
        .get("admit_signature")
        .and_then(|v| v.as_str())
        .and_then(hex_decode)
        .filter(|b| b.len() == 64)
    else {
        return Response::json_error(400, "Missing or invalid admit_signature");
    };
    if crate::identity::verify_neighborhood_visit_admit(
        &requester,
        &visit.visit_id,
        &visit.visitor_member_pubkey,
        &visit.host_household_founder_pubkey,
        client_admitted_at,
        expires_at,
        &admit_signature,
    )
    .is_err()
    {
        neighborhood_reject("visit admit signature rejected");
        return Response::json_error(401, "Invalid admit signature");
    }
    let server_admitted_at = now_epoch();
    let day_expiry = crate::visits::tables::guest_visit_day_expiry(server_admitted_at);
    let effective_expires_at = expires_at.map(|e| e.min(day_expiry)).or(Some(day_expiry));
    let store = crate::store::lock_store(&state.store);
    match store.neighborhood_guest_visit_admit(
        &visit.visit_id,
        server_admitted_at,
        effective_expires_at,
        &admit_signature,
    ) {
        Ok(true) => visit_row_response(state, &store, &visit.visit_id, &requester),
        Ok(false) => Response::json_error(409, "Guest visit is not pending"),
        Err(_) => Response::json_error(500, "Internal error"),
    }
}

fn handle_neighborhood_visit_close_as(
    state: &ApiState,
    request: &Request,
    status: &str,
) -> Response {
    if !state.is_neighborhood {
        return Response::json_error(404, "Not Found in the neighborhood");
    }
    let (visit, requester, body) = match visit_lookup_for_host_action(state, request) {
        Ok(v) => v,
        Err(r) => return r,
    };
    {
        let store = crate::store::lock_store(&state.store);
        if let Err(r) = require_host_approver(state, &store, &visit, &requester) {
            return r;
        }
    }
    let closed_at = body
        .get("closed_at")
        .and_then(|v| v.as_u64())
        .unwrap_or_else(now_epoch);
    let store = crate::store::lock_store(&state.store);
    match store.neighborhood_guest_visit_close(
        &visit.visit_id,
        status,
        closed_at,
        Some(&requester),
        Some(status),
    ) {
        Ok(true) => visit_row_response(state, &store, &visit.visit_id, &requester),
        Ok(false) => Response::json_error(409, "Guest visit is not live"),
        Err(_) => Response::json_error(500, "Internal error"),
    }
}

/// `POST /neighborhood/visit/deny` — a host approver (host
/// founder or any host super user) denies a knock, remotely.
pub(crate) fn handle_neighborhood_visit_deny(state: &ApiState, request: &Request) -> Response {
    handle_neighborhood_visit_close_as(state, request, "denied")
}

/// `POST /neighborhood/visit/revoke` — a host approver revokes
/// a visit; the next guest request fails at once.
pub(crate) fn handle_neighborhood_visit_revoke(state: &ApiState, request: &Request) -> Response {
    handle_neighborhood_visit_close_as(state, request, "revoked")
}

/// `POST /neighborhood/visit/leave` — the guest (or their
/// sponsoring parent in the visitor family's roster) leaves.
pub(crate) fn handle_neighborhood_visit_leave(state: &ApiState, request: &Request) -> Response {
    if !state.is_neighborhood {
        return Response::json_error(404, "Not Found in the neighborhood");
    }
    let requester = match authenticate(state, request) {
        Ok(k) => k,
        Err(r) => return r,
    };
    let Some(body) = json_body(request) else {
        return Response::json_error(400, "Invalid JSON body");
    };
    let Some(visit_id) = body.get("visit_id").and_then(|v| v.as_str()) else {
        return Response::json_error(400, "Missing or invalid visit_id");
    };
    let closed_at = body
        .get("closed_at")
        .and_then(|v| v.as_u64())
        .unwrap_or_else(now_epoch);
    let store = crate::store::lock_store(&state.store);
    let visit = match store.neighborhood_guest_visit_get(visit_id) {
        Ok(Some(v)) => v,
        Ok(None) => return Response::json_error(404, "No guest visit with that id"),
        Err(_) => return Response::json_error(500, "Internal error"),
    };
    let verdict = match may_end_visit(&store, &visit, &requester) {
        Ok(v) => v,
        Err(e) => {
            neighborhood_reject(&format!("visit leave: store error reading family: {e}"));
            return Response::json_error(500, "Internal error");
        }
    };
    if let Err(r) = enforce("visit leave", &requester, verdict) {
        return r;
    }
    match store.neighborhood_guest_visit_close(
        &visit.visit_id,
        "ended",
        closed_at,
        Some(&requester),
        Some("guest_left"),
    ) {
        Ok(true) => visit_row_response(state, &store, &visit.visit_id, &requester),
        Ok(false) => Response::json_error(409, "Guest visit is not live"),
        Err(_) => Response::json_error(500, "Internal error"),
    }
}

/// `GET /neighborhood/visits` — visits for one host family
/// (`host_household_founder_pubkey`) or one visitor
/// (`visitor_member_pubkey`), exactly one query key. A guest
/// may read only their own visits.
pub(crate) fn handle_neighborhood_visits(state: &ApiState, request: &Request) -> Response {
    if !state.is_neighborhood {
        return Response::json_error(404, "Not Found in the neighborhood");
    }
    let requester = match authenticate(state, request) {
        Ok(k) => k,
        Err(r) => return r,
    };
    let host = query_pubkey(request, "host_household_founder_pubkey");
    let visitor = query_pubkey(request, "visitor_member_pubkey");
    let store = crate::store::lock_store(&state.store);
    let now = now_epoch();
    let guest_only = match store.membership().is_guest_only(&requester, now) {
        Ok(v) => v,
        Err(e) => {
            neighborhood_reject(&format!("visits: store error reading guest standing: {e}"));
            return Response::json_error(500, "Internal error");
        }
    };
    if host.is_some() == visitor.is_some() {
        return Response::json_error(
            400,
            "Give exactly one of host_household_founder_pubkey or visitor_member_pubkey",
        );
    }
    if let Err(r) = enforce(
        "visits read",
        &requester,
        crate::policy::neighborhood::read_visits(&requester, guest_only, visitor.as_ref()),
    ) {
        return r;
    }
    let rows = match (host, visitor) {
        (Some(h), _) => store.neighborhood_guest_visits_by_host(&h),
        (_, Some(v)) => store.neighborhood_guest_visits_by_visitor(&v),
        _ => Ok(Vec::new()),
    };
    let visits: crate::store::Result<Vec<serde_json::Value>> = rows.and_then(|rows| {
        rows.iter()
            .map(|v| neighborhood_guest_visit_json(state, &store, v, &requester, now))
            .collect()
    });
    match visits {
        Ok(visits) => {
            let count = visits.len();
            Response::json(200, json!({ "visits": visits, "count": count }).to_string())
        }
        Err(e) => {
            neighborhood_reject(&format!("visits: store error: {e}"));
            Response::json_error(500, "Internal error")
        }
    }
}
