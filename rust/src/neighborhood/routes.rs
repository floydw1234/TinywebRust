//! `/neighborhood/*`, except visits and invites.

use serde_json::json;

use crate::api::{ApiState, json_body, json_hex_32};
use crate::store::{now_epoch, PUBKEY_SIZE, Store};
use crate::api::http::{Request, Response};
use crate::api::auth::{authenticate, enforce, has_auth_headers};
use crate::sync::{hex_decode, hex_decode_32};
use crate::sync::routes::authenticate_member_box;
use crate::api::datasets::{
    may_found_neighborhood, DatasetRouter,
};
use crate::boxpairing::routes::introduced_box;
use crate::neighborhood::boxes::{keep_own_box, signed_answer, BoxRecord};
use crate::frontdoor::routes::{box_url_endpoint, founding_post_json, notify_frontdoor_arrival};
use crate::neighborhood::tables::{JoinProgress, NeighborhoodAcceptance};
use crate::hex_encode;
use crate::enroll::routes::is_valid_invite_id;

/// Whether this hood dataset copy must retire on this box.
/// The rule itself is the store-owned
/// [`crate::store::Store::hood_purge_due`] predicate (local
/// household `removed`, or founding household tombstoned on a
/// non-founder box); this router reads it through the store
/// with the box-local households from `hood_homes`. A local
/// household that withdrew ITSELF keeps its flagged copy and
/// never retires here. Returns the tombstone time when
/// retirement is due.
pub(crate) fn hood_retirement_due(state: &ApiState, _primary: Option<&ApiState>) -> Option<u64> {
    if !state.is_neighborhood {
        return None;
    }
    let store = crate::store::lock_store(&state.store);
    match store.hood_purge_due(&state.hood_homes.local_household_founders()) {
        Ok(due) => due,
        Err(e) => {
            eprintln!("api neighborhoods: hood purge check failed: {e}");
            None
        }
    }
}

pub(crate) fn neighborhood_reject(reason: &str) {
    eprintln!("api neighborhood: rejected: {reason}");
}

/// One member family as `viewer` sees it. `founder` is the
/// neighborhood's. The flags say who may, not whether the row is
/// still live; `status` says that. `household_name` is what the family
/// calls itself, empty when it has not been heard from.
pub(crate) fn neighborhood_member_json(
    store: &Store,
    m: &crate::neighborhood::tables::NeighborhoodMember,
    viewer: &[u8; PUBKEY_SIZE],
    founder: Option<&[u8; PUBKEY_SIZE]>,
) -> serde_json::Value {
    use crate::policy::{allowed, neighborhood};
    json!({
        "capabilities": {
            "can_remove": allowed(neighborhood::remove_family(viewer, founder)),
            "can_withdraw": allowed(neighborhood::act_as_family(viewer, &m.household_founder_pubkey)),
        },
        "household_founder_pubkey": hex_encode(&m.household_founder_pubkey),
        "household_name": store.family_name(&m.household_founder_pubkey).unwrap_or_default(),
        "neighborhood_founder_pubkey": hex_encode(&m.neighborhood_founder_pubkey),
        "status": m.status,
        "admitted_at": m.admitted_at,
        "admit_signature": hex_encode(&m.admit_signature),
        "accepted_at": m.accepted_at,
        "accept_signature": hex_encode(&m.accept_signature),
        "removed_at": m.removed_at,
        "removed_signature": hex_encode(&m.removed_signature),
    })
}

/// The stored row for one family, as the reply to `viewer` changing it.
fn member_row_response(
    store: &Store,
    household_founder: &[u8; PUBKEY_SIZE],
    viewer: &[u8; PUBKEY_SIZE],
) -> Response {
    match (store.neighborhood_member_get(household_founder), store.membership().founder()) {
        (Ok(Some(row)), Ok(founder)) => Response::json(
            200,
            neighborhood_member_json(store, &row, viewer, founder.as_ref()).to_string(),
        ),
        (row, founder) => {
            neighborhood_reject(&format!("member row read-back failed: {row:?} / {founder:?}"));
            Response::json_error(500, "Internal error")
        }
    }
}

pub(crate) fn founding_reject(reason: &str) {
    eprintln!("api founding: rejected: {reason}");
}

/// `GET /neighborhood/members` — family-authorized callers list
/// this dataset's member households (both approvals per row).
/// Hood membership is family-level (William, Dec 14, 2026): the
/// caller is a member household's founder or someone a member
/// family says lives with it; there are no hood users.
pub(crate) fn handle_neighborhood_members(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate(state, request) {
        Ok(k) => k,
        Err(r) => return r,
    };
    let store = crate::store::lock_store(&state.store);
    match neighborhood_members_json(state, &store, &requester) {
        Ok(body) => Response::json(200, body.to_string()),
        Err(e) => {
            neighborhood_reject(&format!("store error listing members: {e}"));
            Response::json_error(500, "Internal error")
        }
    }
}

/// What the founder's invite calls a family that is not in yet. Its box
/// has nothing to say here before it joins.
fn invited_name(state: &ApiState, m: &crate::neighborhood::tables::NeighborhoodMember) -> Option<String> {
    let (home, _) = state.hood_homes.get(&m.neighborhood_founder_pubkey)?;
    let invites = crate::store::lock_store(&home).founding_invites_list().ok()?;
    invites
        .into_iter()
        .rev()
        .filter(|i| i.direction == "outgoing")
        .find(|i| i.invited_household_founder_pubkey == Some(m.household_founder_pubkey) && !i.invited_household_name.is_empty())
        .map(|i| i.invited_household_name)
}

/// The member families, and what `viewer` may do here.
fn neighborhood_members_json(
    state: &ApiState,
    store: &Store,
    viewer: &[u8; PUBKEY_SIZE],
) -> crate::store::Result<serde_json::Value> {
    let founder = store.membership().founder()?;
    let members: Vec<serde_json::Value> = store
        .neighborhood_members_list()?
        .iter()
        .map(|m| {
            let mut row = neighborhood_member_json(store, m, viewer, founder.as_ref());
            if m.status == "pending" && row["household_name"] == "" {
                row["household_name"] = json!(invited_name(state, m).unwrap_or_default());
            }
            row
        })
        .collect();
    let may_approve = crate::policy::neighborhood::approve_family(viewer, founder.as_ref());
    Ok(json!({
        "count": members.len(),
        "members": members,
        "capabilities": { "can_approve_families": crate::policy::allowed(may_approve) },
    }))
}

/// The family founded by `founder`, if it lives on this box and holds a
/// reference to the neighborhood of `state`.
pub(crate) fn family_here(
    state: &ApiState,
    on_box: Option<&DatasetRouter>,
    founder: &[u8; PUBKEY_SIZE],
) -> crate::store::Result<Option<(crate::neighborhood::tables::NeighborhoodIdentity, ApiState)>> {
    let Some(neighborhood) = crate::store::lock_store(&state.store).neighborhood_identity()? else {
        return Ok(None);
    };
    for family in on_box.map(DatasetRouter::home_dataset_states).unwrap_or_default() {
        let is_member = {
            let home = crate::store::lock_store(&family.store);
            if home.member_role_founders_pubkey()? != Some(*founder) {
                continue;
            }
            home.family_neighborhoods_list()?.contains(&neighborhood)
        };
        return Ok(is_member.then_some((neighborhood, family)));
    }
    Ok(None)
}

/// `GET /neighborhood/family?household_founder_pubkey=&nonce=` — another box of
/// this neighborhood asks what a family on this one is called and who lives
/// in it. The answer is
/// the family's own record at this moment; the asker keeps none of it.
///
/// Only the box of a family in this neighborhood may ask
/// ([`authenticate_member_box`]), and only about a family that lives here
/// and holds a reference to this neighborhood, so a family that left is no
/// longer spoken for. Helpers do not live there and are not named. It never
/// says where anyone is.
///
/// The asker adds a `nonce` of its own, and the answer is signed with it, so
/// neither can be used twice.
pub(crate) fn handle_neighborhood_family(
    state: &ApiState,
    request: &Request,
    on_box: Option<&DatasetRouter>,
) -> Response {
    if !state.is_neighborhood {
        return Response::json_error(404, "Not Found");
    }
    if let Err(r) = authenticate_member_box(state, request) {
        return r;
    }
    let Some(nonce) = request.query_var("nonce").filter(|n| !n.is_empty() && n.len() <= 64) else {
        return Response::json_error(400, "Missing or invalid nonce");
    };
    let Some(founder) = request.query_var("household_founder_pubkey").and_then(|v| hex_decode_32(&v)) else {
        return Response::json_error(400, "Missing or invalid household_founder_pubkey");
    };
    let answer = family_here(state, on_box, &founder).and_then(|here| {
        let Some((neighborhood, family)) = here else { return Ok(None) };
        let said = crate::store::lock_store(&family.store).family_answer()?;
        Ok(Some((neighborhood, said)))
    });
    match answer {
        Ok(Some((neighborhood, said))) => match state.node_key() {
            Some((_, key)) => Response::json(
                200,
                signed_answer(&key, &neighborhood, &founder, &nonce, &said).to_string(),
            ),
            None => Response::json_error(500, "Node key unavailable"),
        },
        Ok(None) => Response::json_error(404, "That family is not in this neighborhood on this box"),
        Err(e) => {
            neighborhood_reject(&format!("family: store error: {e}"));
            Response::json_error(500, "Store error")
        }
    }
}

/// `POST /neighborhood/admit` — the neighborhood founder admits
/// a household. Body: `neighborhood_founder_pubkey`,
/// `household_founder_pubkey`, `admitted_at`,
/// `admit_signature` (all pubkeys/signatures hex). The signature
/// is the neighborhood founder member key over
/// `identity::neighborhood_admit_digest`; the signer must be
/// this dataset's founder. No TWREQUEST auth: the household
/// founder is not yet a member of this dataset, so both join
/// approvals travel as self-verifying member signatures.
pub(crate) fn handle_neighborhood_admit(state: &ApiState, request: &Request) -> Response {
    let Some(body) = json_body(request) else {
        neighborhood_reject("admit body is not valid JSON");
        return Response::json_error(400, "Invalid JSON body");
    };
    let Some(neighborhood_founder) = json_hex_32(&body, "neighborhood_founder_pubkey") else {
        neighborhood_reject("admit missing neighborhood_founder_pubkey");
        return Response::json_error(400, "Missing or invalid neighborhood_founder_pubkey");
    };
    let Some(household_founder) = json_hex_32(&body, "household_founder_pubkey") else {
        neighborhood_reject("admit missing household_founder_pubkey");
        return Response::json_error(400, "Missing or invalid household_founder_pubkey");
    };
    let Some(admitted_at) = body.get("admitted_at").and_then(|v| v.as_u64()) else {
        neighborhood_reject("admit missing admitted_at");
        return Response::json_error(400, "Missing or invalid admitted_at");
    };
    let Some(admit_signature) = body.get("admit_signature").and_then(|v| v.as_str()).and_then(hex_decode).filter(|b| b.len() == 64) else {
        neighborhood_reject("admit missing admit_signature");
        return Response::json_error(400, "Missing or invalid admit_signature");
    };
    let dataset_founder = match crate::store::lock_store(&state.store).membership().founder() {
        Ok(f) => f,
        Err(e) => {
            neighborhood_reject(&format!("admit: store error reading the founder: {e}"));
            return Response::json_error(500, "Store error");
        }
    };
    let Some(dataset_founder) = dataset_founder else {
        neighborhood_reject("admit on unfounded dataset");
        return Response::json_error(409, "Dataset has no founder yet");
    };
    if let Err(r) = enforce(
        "neighborhood admit",
        &neighborhood_founder,
        crate::policy::neighborhood::approve_family(&neighborhood_founder, Some(&dataset_founder)),
    ) {
        return r;
    }
    let store = crate::store::lock_store(&state.store);
    let held = match store.neighborhood_identity() {
        Ok(Some(held)) => held,
        Ok(None) => return Response::json_error(409, "Dataset has no founder yet"),
        Err(e) => {
            neighborhood_reject(&format!("admit store error: {e}"));
            return Response::json_error(500, "Internal error");
        }
    };
    if let Err(e) = crate::identity::verify_neighborhood_admit(&neighborhood_founder, &held.id, &household_founder, admitted_at, &admit_signature) {
        neighborhood_reject(&format!("admit signature rejected: {e}"));
        return Response::json_error(401, "Invalid admit signature");
    }
    match store.neighborhood_member_admit(&household_founder, &neighborhood_founder, admitted_at, &admit_signature) {
        Ok(()) => {}
        Err(e) => {
            neighborhood_reject(&format!("admit store error: {e}"));
            return Response::json_error(500, "Internal error");
        }
    }
    if let Err(e) = finish_join(state, &store, &household_founder) {
        neighborhood_reject(&format!("admit store error: {e}"));
        return Response::json_error(500, "Internal error");
    }
    member_row_response(&store, &household_founder, &neighborhood_founder)
}

/// Complete `household_founder`'s join if both approvals are here, and
/// act on what came with the acceptance: the box to pair for this
/// neighborhood. Every path that adds an approval
/// ends here, so the two may come in either order. The acceptance is
/// let go last: a completion cut short is finished by the next call.
fn finish_join(
    state: &ApiState,
    store: &Store,
    household_founder: &[u8; PUBKEY_SIZE],
) -> crate::store::Result<JoinProgress> {
    let progress = store.neighborhood_member_try_complete(household_founder)?;
    if !matches!(progress, JoinProgress::Completed | JoinProgress::Active) {
        return Ok(progress);
    }
    let Some(acceptance) = store.neighborhood_acceptance_get(household_founder)? else {
        return Ok(progress);
    };
    let details: serde_json::Value = serde_json::from_str(&acceptance.details).unwrap_or_default();
    // A family hosted on this very box has nothing to pair.
    let own = state.node_key().map(|(node, _)| node);
    if own == Some(acceptance.box_node_pubkey) {
        keep_own_box(state, store, None)?;
    } else if let Some(joining) = details.get("box").and_then(BoxRecord::from_json) {
        if joining.at.node_pubkey == acceptance.box_node_pubkey {
            store.neighborhood_box_learn(&joining, now_epoch())?;
            store.box_pair_for_family(household_founder, &joining.at, now_epoch())?;
            // Once the other box has recorded this one.
            state.request_sync(5);
        }
    }
    let answered = details.get("invite_id").and_then(|v| v.as_str());
    mark_invites_joined(state, store, household_founder, answered, acceptance.accepted_at)?;
    store.neighborhood_acceptance_delete(household_founder, acceptance.accepted_at)?;
    Ok(progress)
}

/// Carry on with every join this box has something left to do for: an
/// approval that arrived by sync, a completion cut short, or an invite an
/// earlier build never settled. Run when a neighborhood starts being
/// served and after each sync; does nothing when there is nothing to do.
pub(crate) fn resume_joins(state: &ApiState) {
    if !state.is_neighborhood {
        return;
    }
    let store = crate::store::lock_store(&state.store);
    let acceptances = store.neighborhood_acceptances_list().unwrap_or_else(|e| {
        neighborhood_reject(&format!("resuming joins: {e}"));
        Vec::new()
    });
    for acceptance in acceptances {
        if let Err(e) = finish_join(state, &store, &acceptance.household_founder_pubkey) {
            neighborhood_reject(&format!("resuming a join: {e}"));
        }
    }
    let settled = store.neighborhood_members_list().and_then(|members| {
        members
            .iter()
            .filter(|m| m.status == "active")
            .filter_map(|m| Some((m.household_founder_pubkey, m.accepted_at?)))
            .try_for_each(|(family, at)| mark_invites_joined(state, &store, &family, None, at))
    });
    if let Err(e) = settled {
        neighborhood_reject(&format!("settling sent invites: {e}"));
    }
}

/// Show the neighborhood's founder that the family they invited joined.
/// Only the invites the family answered are settled.
/// The invites are in the founder's own dataset, when it is on this box.
fn mark_invites_joined(
    state: &ApiState,
    store: &Store,
    household_founder: &[u8; PUBKEY_SIZE],
    answered: Option<&str>,
    joined_at: u64,
) -> crate::store::Result<()> {
    let Some(clan) = store.clan_config_get() else {
        return Ok(());
    };
    let founder = &clan.neighborhood_founder_pubkey;
    if let Some((home, _)) = state.hood_homes.get(founder) {
        let home = crate::store::lock_store(&home);
        let name = &clan.neighborhood_name;
        for invite in home.founding_invites_answered(founder, name, household_founder, answered, joined_at)? {
            if home.founding_invite_set_status(&invite, "accepted", Some(joined_at))? {
                // A link did not say who was invited.
                home.founding_invite_record_household_name(&invite, None, Some(household_founder))?;
            }
        }
    }
    Ok(())
}

/// The invite an acceptance answers, when this neighborhood's founder
/// sent it to this household and it still stands. It lives in the
/// founder's own dataset. An invite that does not say who was invited
/// answers to whoever holds its id.
fn invite_for_acceptance(
    state: &ApiState,
    neighborhood: &crate::neighborhood::tables::ClanConfig,
    household_founder: &[u8; PUBKEY_SIZE],
    invite_id: &str,
) -> Option<crate::frontdoor::tables::FoundingInvite> {
    let (home, _) = state.hood_homes.get(&neighborhood.neighborhood_founder_pubkey)?;
    let invite = crate::store::lock_store(&home).founding_invite_get(invite_id).ok().flatten()?;
    let stands = invite.direction == "outgoing"
        && invite.is_unresolved()
        && !invite.is_expired(now_epoch())
        && invite.neighborhood_founder_pubkey == neighborhood.neighborhood_founder_pubkey
        && invite.neighborhood_name == neighborhood.neighborhood_name
        && invite.invited_household_founder_pubkey.is_none_or(|invited| invited == *household_founder);
    stands.then_some(invite)
}

/// Tell the neighborhood's founder that a family accepted and waits for
/// them, and put the family that answered on the invite. The founder's
/// app admits a family whose own box took delivery (`direct`), as it does
/// when the invite is sent. A link may have reached anyone, so there the
/// founder is shown the name and decides.
fn ask_founder_to_admit(
    state: &ApiState,
    invite: &crate::frontdoor::tables::FoundingInvite,
    acceptance: &NeighborhoodAcceptance,
    household_name: &str,
) {
    let founder = &invite.neighborhood_founder_pubkey;
    let Some((home, _)) = state.hood_homes.get(founder) else {
        return;
    };
    {
        let store = crate::store::lock_store(&home);
        let named = store.founding_invite_record_household_name(
            &invite.invite_id,
            Some(household_name),
            Some(&acceptance.household_founder_pubkey),
        );
        let marked = store.founding_invite_set_status(&invite.invite_id, "awaiting_founder", None);
        if let Err(e) = named.and(marked) {
            neighborhood_reject(&format!("accept: marking the invite failed: {e}"));
        }
    }
    notify_frontdoor_arrival(
        &home,
        state.wake_service.as_ref(),
        &acceptance.household_founder_pubkey,
    );
}

/// `POST /neighborhood/accept` — the household founder accepts
/// an admission, or an invite whose admission has not come yet.
/// Body: `neighborhood_founder_pubkey`,
/// `household_founder_pubkey`, `household_name`, `accepted_at`,
/// `accept_signature` (hex), and optionally `invite_id` and
/// `box`. The name is an introduction: it goes on the founder's
/// invite and is not kept here. The signature is the household founder
/// member key over `identity::neighborhood_accept_digest`.
/// `accepted_at` must be current when it arrives; it is not
/// checked again if it then waits (William, Dec 22, 2026).
/// Answers the active member row, or status `awaiting_founder`
/// when the join completes only once the founder admits the family.
pub(crate) fn handle_neighborhood_accept(state: &ApiState, request: &Request) -> Response {
    let Some(body) = json_body(request) else {
        neighborhood_reject("accept body is not valid JSON");
        return Response::json_error(400, "Invalid JSON body");
    };
    let Some(neighborhood_founder) = json_hex_32(&body, "neighborhood_founder_pubkey") else {
        neighborhood_reject("accept missing neighborhood_founder_pubkey");
        return Response::json_error(400, "Missing or invalid neighborhood_founder_pubkey");
    };
    let Some(household_founder) = json_hex_32(&body, "household_founder_pubkey") else {
        neighborhood_reject("accept missing household_founder_pubkey");
        return Response::json_error(400, "Missing or invalid household_founder_pubkey");
    };
    let Some(household_name) = body.get("household_name").and_then(|v| v.as_str()).map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) else {
        neighborhood_reject("accept missing household_name");
        return Response::json_error(400, "Missing or invalid household_name");
    };
    let Some(accepted_at) = body.get("accepted_at").and_then(|v| v.as_u64()) else {
        neighborhood_reject("accept missing accepted_at");
        return Response::json_error(400, "Missing or invalid accepted_at");
    };
    let Some(accept_signature) = body.get("accept_signature").and_then(|v| v.as_str()).and_then(hex_decode).filter(|b| b.len() == 64) else {
        neighborhood_reject("accept missing accept_signature");
        return Response::json_error(400, "Missing or invalid accept_signature");
    };
    // The family's own box, when it forwards this: accepting also pairs
    // the two boxes for this neighborhood (William, Dec 20, 2026).
    let joining_box = match introduced_box(request, &body) {
        Ok(joining) => joining,
        Err(r) => return r,
    };
    let Some((own, _)) = state.node_key() else {
        neighborhood_reject("accept: this box has no node key to pair with");
        return Response::json_error(500, "Node key unavailable");
    };
    // A family that accepts here without a box of its own lives on this one.
    let family_box = joining_box.as_ref().map_or(own, |joining| joining.at.node_pubkey);
    // Every box in the neighborhood can read an old acceptance, so only
    // a fresh one may bring a family or its box in.
    if now_epoch().abs_diff(accepted_at) > crate::sync::NODE_AUTH_WINDOW_SECONDS {
        neighborhood_reject("accept: accepted_at is not current");
        return Response::json_error(400, "accepted_at is not current; check the date and time on both boxes");
    }
    // Bootstrap TWREQUEST (optional): box-to-box forwarding sends
    // no TWREQUEST headers and is authorized by the body signatures
    // below; when a caller does present TWREQUEST headers, the
    // `user_exists` step is exempt for this route and the signed
    // caller must be the household founder named in the body.
    if has_auth_headers(request) {
        let caller = match authenticate(state, request) {
            Ok(k) => k,
            Err(r) => return r,
        };
        if let Err(r) = enforce(
            "neighborhood accept",
            &caller,
            crate::policy::neighborhood::act_as_family(&caller, &household_founder),
        ) {
            return r;
        }
    }
    let store = crate::store::lock_store(&state.store);
    let acceptance = NeighborhoodAcceptance {
        household_founder_pubkey: household_founder,
        neighborhood_founder_pubkey: neighborhood_founder,
        accepted_at,
        accept_signature,
        box_node_pubkey: family_box,
        // Checked above; read again by the same rules at completion.
        details: json!({
            "invite_id": body.get("invite_id"),
            "box": body.get("box"),
        })
        .to_string(),
    };
    match store.neighborhood_accept_valid(&acceptance) {
        Ok(true) => {}
        Ok(false) => {
            neighborhood_reject("accept signature rejected");
            return Response::json_error(401, "Invalid accept signature");
        }
        Err(e) => {
            neighborhood_reject(&format!("accept: store error reading the neighborhood: {e}"));
            return Response::json_error(500, "Store error");
        }
    }
    // Only the neighborhood's founder approves a new family (William,
    // Dec 18, 2026).
    let founder = match store.membership().founder() {
        Ok(f) => f,
        Err(e) => {
            neighborhood_reject(&format!("accept: store error reading the founder: {e}"));
            return Response::json_error(500, "Store error");
        }
    };
    if let Err(r) = enforce(
        "neighborhood accept",
        &neighborhood_founder,
        crate::policy::neighborhood::approve_family(&neighborhood_founder, founder.as_ref()),
    ) {
        return r;
    }
    let row = match store.neighborhood_member_get(&household_founder) {
        Ok(row) => row,
        Err(e) => {
            neighborhood_reject(&format!("accept store error: {e}"));
            return Response::json_error(500, "Internal error");
        }
    };
    let invite = body
        .get("invite_id")
        .and_then(|v| v.as_str())
        .filter(|id| is_valid_invite_id(id))
        .zip(store.clan_config_get())
        .and_then(|(id, clan)| invite_for_acceptance(state, &clan, &household_founder, id));
    match &row {
        Some(row) if row.status == "pending" => {}
        // Accepted already, but the family's box never heard back and
        // asks again with a newer signature: pair it all the same.
        Some(row) if row.status == "active" => {
            let again = joining_box.is_some()
                && row.accepted_at.is_some_and(|before| accepted_at > before);
            if !again {
                neighborhood_reject("accept by a household that is already a member");
                return Response::json_error(409, "Household admission is not pending");
            }
        }
        // Not admitted, or not since they left. Only an invite lets an
        // acceptance wait here: without one anybody could ask to join.
        ended => {
            if ended.as_ref().and_then(|row| row.removed_at).is_some_and(|ended| accepted_at <= ended) {
                neighborhood_reject("accept from before the household's membership ended");
                return Response::json_error(409, "This acceptance is from before the household left");
            }
            if invite.is_none() {
                neighborhood_reject("accept without an admission or an invite");
                return Response::json_error(404, "No pending admission for this household");
            }
        }
    }
    // The address on the invite brought this acceptance here, so it is one
    // the other boxes can use too.
    let reached_at = invite.as_ref().filter(|_| joining_box.is_some()).and_then(|invite| box_url_endpoint(&invite.founding_box_url));
    let own_record = match keep_own_box(state, &store, reached_at) {
        Ok(record) => record,
        Err(e) => {
            neighborhood_reject(&format!("accept: store error keeping this box's address: {e}"));
            return Response::json_error(500, "Store error");
        }
    };
    let waiting_before = store.neighborhood_acceptance_get(&household_founder);
    let progress = store
        .neighborhood_member_accept(&acceptance)
        .and_then(|()| finish_join(state, &store, &household_founder));
    let mut response = match (progress, invite) {
        (Ok(JoinProgress::Completed | JoinProgress::Active), _) => {
            member_row_response(&store, &household_founder, &household_founder)
        }
        (Ok(JoinProgress::Waiting(_)), Some(invite)) => {
            drop(store);
            if matches!(waiting_before, Ok(None)) {
                ask_founder_to_admit(state, &invite, &acceptance, &household_name);
            }
            Response::json(
                200,
                json!({
                    "status": "awaiting_founder",
                    "household_founder_pubkey": hex_encode(&household_founder),
                    "household_name": household_name,
                    "accepted_at": accepted_at,
                })
                .to_string(),
            )
        }
        (Ok(progress), _) => {
            neighborhood_reject(&format!("accept did not complete the join: {progress:?}"));
            return Response::json_error(409, "Household admission is not pending");
        }
        (Err(e), _) => {
            neighborhood_reject(&format!("accept store error: {e}"));
            return Response::json_error(500, "Internal error");
        }
    };
    // Say how to reach this box, to a family that came through its own.
    if joining_box.is_some() && response.status == 200 {
        let Ok(mut body) = serde_json::from_slice::<serde_json::Value>(&response.body) else {
            return Response::json_error(500, "Internal error");
        };
        body["box"] = own_record.map(|own| own.to_json()).unwrap_or_default();
        response.body = body.to_string().into_bytes();
    }
    response
}

/// `POST /neighborhood/found` — an authenticated household
/// founder founds the neighborhood on this (neighborhood)
/// dataset: writes the signed clan-config and the founding
/// household's own active member row. Body:
/// `neighborhood_name`, `neighborhood_id` (32 random bytes, hex),
/// `founded_at`, `signature` (over
/// `identity::clan_founding_digest`), `admit_signature`,
/// `accept_signature` (the P2 self-admission pair at
/// `founded_at`). Founding bootstrap: TWREQUEST signature only
/// (no `user_exists`/enrollment gate — the hood store starts
/// empty); the requester must be the hood dataset's founder, or
/// the primary dataset's founder on a fresh hood store.
pub(crate) fn handle_neighborhood_found(state: &ApiState, request: &Request) -> Response {
    if !state.is_neighborhood {
        return Response::json_error(404, "Not Found in the neighborhood");
    }
    // Bootstrap auth: TWREQUEST signature/digest/replay only (the
    // `user_exists` step is exempt for this route — the hood store
    // is empty on a fresh box). No enrolled-device gate here: the
    // caller's devices live in the primary dataset, and the handler
    // proofs below are the authorization.
    let requester = match authenticate(state, request) {
        Ok(k) => k,
        Err(r) => return r,
    };
    let Some(body) = json_body(request) else {
        founding_reject("found body is not valid JSON");
        return Response::json_error(400, "Invalid JSON body");
    };
    let Some(neighborhood_name) = body
        .get("neighborhood_name")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && s.len() <= 80)
    else {
        founding_reject("found missing neighborhood_name");
        return Response::json_error(400, "Missing or invalid neighborhood_name");
    };
    let Some(neighborhood_id) = json_hex_32(&body, "neighborhood_id") else {
        founding_reject("found missing neighborhood_id");
        return Response::json_error(400, "Missing or invalid neighborhood_id");
    };
    let founded_at = body
        .get("founded_at")
        .and_then(|v| v.as_u64())
        .unwrap_or_else(now_epoch);
    let Some(signature) = body
        .get("signature")
        .and_then(|v| v.as_str())
        .and_then(hex_decode)
        .filter(|b| b.len() == 64)
    else {
        founding_reject("found missing signature");
        return Response::json_error(400, "Missing or invalid signature");
    };
    let Some(admit_signature) = body
        .get("admit_signature")
        .and_then(|v| v.as_str())
        .and_then(hex_decode)
        .filter(|b| b.len() == 64)
    else {
        founding_reject("found missing admit_signature");
        return Response::json_error(400, "Missing or invalid admit_signature");
    };
    let Some(accept_signature) = body
        .get("accept_signature")
        .and_then(|v| v.as_str())
        .and_then(hex_decode)
        .filter(|b| b.len() == 64)
    else {
        founding_reject("found missing accept_signature");
        return Response::json_error(400, "Missing or invalid accept_signature");
    };
    let verdict = match may_found_neighborhood(state, &requester) {
        Ok(v) => v,
        Err(e) => {
            founding_reject(&format!("found founder authorization store error: {e}"));
            return Response::json_error(500, "Store error");
        }
    };
    if let Err(r) = enforce("neighborhood found", &requester, verdict) {
        return r;
    }
    // The typed founding record; verified through the one
    // Store-owned signature mapping.
    let config = crate::neighborhood::tables::ClanConfig {
        neighborhood_name: neighborhood_name.clone(),
        neighborhood_founder_pubkey: requester,
        neighborhood_id,
        founded_at,
        signature,
    };
    if !config.signature_valid() {
        founding_reject("founding signature rejected");
        return Response::json_error(401, "Invalid founding signature");
    }
    if crate::identity::verify_neighborhood_admit(&requester, &neighborhood_id, &requester, founded_at, &admit_signature).is_err() {
        founding_reject("found admit signature rejected");
        return Response::json_error(401, "Invalid admit signature");
    }
    let Some((own, _)) = state.node_key() else {
        founding_reject("found: this box has no node key");
        return Response::json_error(500, "Node key unavailable");
    };
    if crate::identity::verify_neighborhood_accept(&requester, &neighborhood_id, &requester, &own, founded_at, &accept_signature).is_err() {
        founding_reject("found accept signature rejected");
        return Response::json_error(401, "Invalid accept signature");
    }
    let mut store = crate::store::lock_store(&state.store);
    match store.neighborhood_join_get() {
        Ok(None) => {}
        Ok(Some(_)) => {
            founding_reject("found in a dataset that holds a joined neighborhood");
            return Response::json_error(409, "Neighborhood is already founded");
        }
        Err(_) => return Response::json_error(500, "Store error"),
    }
    if let Some(existing) = store.clan_config_get() {
        if existing.neighborhood_founder_pubkey == requester
            && existing.neighborhood_name == neighborhood_name
        {
            if state.hood_homes.record_founded(&requester, &store).is_err() {
                return Response::json_error(500, "Store error");
            }
            return match store.neighborhood_member_get(&requester) {
                Ok(Some(row)) => Response::json(
                    200,
                    json!({ "clan_config": existing.to_json_value(), "member": neighborhood_member_json(&store, &row, &requester, Some(&requester)) }).to_string(),
                ),
                _ => Response::json_error(500, "Internal error"),
            };
        }
        founding_reject("found on an already-founded neighborhood");
        return Response::json_error(409, "Neighborhood is already founded");
    }
    if store.clan_config_set(&config).is_err() {
        return Response::json_error(500, "Store error");
    }
    if store
        .neighborhood_member_admit(&requester, &requester, founded_at, &admit_signature)
        .is_err()
        || store
            .neighborhood_member_accept(&NeighborhoodAcceptance::new(&requester, &requester, &own, founded_at, &accept_signature))
            .is_err()
        || !matches!(store.neighborhood_member_try_complete(&requester), Ok(JoinProgress::Completed))
        || store.neighborhood_acceptance_delete(&requester, founded_at).is_err()
        || keep_own_box(state, &store, None).is_err()
    {
        return Response::json_error(500, "Store error");
    }
    if state.hood_homes.record_founded(&requester, &store).is_err() {
        return Response::json_error(500, "Store error");
    }
    drop(store);
    state.ask_families();
    store = crate::store::lock_store(&state.store);
    match store.neighborhood_member_get(&requester) {
        Ok(Some(row)) => Response::json(
            200,
            json!({ "clan_config": config.to_json_value(), "member": neighborhood_member_json(&store, &row, &requester, Some(&requester)) }).to_string(),
        ),
        _ => Response::json_error(500, "Internal error"),
    }
}

/// `GET /neighborhood/clan` — clan-config + member households
/// of this neighborhood dataset (family-authorized callers; see
/// `handle_neighborhood_members` for the gate).
pub(crate) fn handle_neighborhood_clan(state: &ApiState, request: &Request) -> Response {
    if !state.is_neighborhood {
        return Response::json_error(404, "Not Found in the neighborhood");
    }
    let requester = match authenticate(state, request) {
        Ok(k) => k,
        Err(r) => return r,
    };
    let store = crate::store::lock_store(&state.store);
    match neighborhood_members_json(state, &store, &requester) {
        Ok(mut body) => {
            body["clan_config"] = json!(store.clan_config_get().map(|c| c.to_json_value()));
            Response::json(200, body.to_string())
        }
        Err(e) => {
            neighborhood_reject(&format!("store error reading the clan: {e}"));
            Response::json_error(500, "Internal error")
        }
    }
}

/// Shared tail of remove/withdraw: verify the tombstone
/// signature, then tombstone the row.
fn neighborhood_remove_common(
    state: &ApiState,
    neighborhood_founder: [u8; PUBKEY_SIZE],
    household_founder: [u8; PUBKEY_SIZE],
    removed_at: u64,
    signature: &[u8],
    withdrawn: bool,
    peer_node_pubkey: Option<[u8; PUBKEY_SIZE]>,
) -> Response {
    let store = crate::store::lock_store(&state.store);
    let row = match store.neighborhood_member_get(&household_founder) {
        Ok(Some(row)) => row,
        Ok(None) => {
            founding_reject("remove/withdraw without a member row");
            return Response::json_error(404, "No member household with that founder");
        }
        Err(_) => return Response::json_error(500, "Internal error"),
    };
    if row.neighborhood_founder_pubkey != neighborhood_founder {
        founding_reject("remove/withdraw neighborhood founder mismatch");
        return Response::json_error(400, "neighborhood_founder_pubkey does not match the member row");
    }
    let held = match store.neighborhood_identity() {
        Ok(Some(held)) => held,
        Ok(None) => return Response::json_error(409, "Dataset has no founder yet"),
        Err(_) => return Response::json_error(500, "Internal error"),
    };
    // No already-tombstoned fast path: every call is
    // signature-verified first, then routed through the store
    // gate, whose idempotent arm completes any leftover
    // cleanup on a duplicate remove.
    let verified = if withdrawn {
        crate::identity::verify_neighborhood_withdraw(&neighborhood_founder, &held.id, &household_founder, removed_at, signature)
    } else {
        crate::identity::verify_neighborhood_remove(&neighborhood_founder, &held.id, &household_founder, removed_at, signature)
    };
    if verified.is_err() {
        founding_reject("remove/withdraw signature rejected");
        return Response::json_error(401, "Invalid signature");
    }
    let status = if withdrawn { "withdrawn" } else { "removed" };
    let mut tomb = row.clone();
    tomb.status = status.to_string();
    tomb.removed_at = Some(removed_at);
    tomb.removed_signature = signature.to_vec();
    match store.neighborhood_household_remove_safe(&tomb) {
        Ok(_report) => {
            // Hood-removal purge, read through the one
            // store-owned predicate: a `removed` tombstone for
            // a household this box hosts (or the founding
            // household on a non-founder box) retires this
            // copy — the router unregisters + moves files
            // aside; flagging the state here also stops a
            // directly held state serving. A self-withdrawal
            // (`withdrawn`) of a local household is never
            // purge-due: the copy stays, flagged withdrawn on
            // its member row, mesh peers kept so rejoin
            // approval can still land by replication.
            let purge_due = match store
                .hood_purge_due(&state.hood_homes.local_household_founders())
            {
                Ok(Some(_)) => true,
                Ok(None) => false,
                Err(e) => {
                    eprintln!("api neighborhood remove: hood purge check failed: {e}");
                    return Response::json_error(500, "Internal error");
                }
            };
            if purge_due {
                if let Err(e) = store.neighborhood_drop_mesh_peers() {
                    eprintln!(
                        "api neighborhood remove: mesh peer drop failed for local household: {e}"
                    );
                    return Response::json_error(500, "Internal error");
                }
                state.mark_retired();
            }
            // Unpair the removed household's box on founder-initiated
            // removal only (withdrawal may be followed by rejoin),
            // through the store's single per-peer drop owner;
            // failures surface as 500, never swallowed.
            if !withdrawn {
                // The box the family joined with, known here without
                // the app naming it.
                match store.box_pair_drop_family(&household_founder, now_epoch()) {
                    Ok(Some(paired)) => tell_removed_family(
                        &store,
                        paired,
                        json!({
                            "neighborhood_founder_pubkey": hex_encode(&neighborhood_founder),
                            "household_founder_pubkey": hex_encode(&household_founder),
                            "removed_at": removed_at,
                            "signature": hex_encode(signature),
                        }),
                    ),
                    Ok(None) => {}
                    Err(e) => {
                        eprintln!("api neighborhood remove: peer unpair failed: {e}");
                        return Response::json_error(500, "Internal error");
                    }
                }
                if let Some(peer_key) = peer_node_pubkey {
                    if let Err(e) = store.neighborhood_drop_mesh_peer(&peer_key) {
                        eprintln!(
                            "api neighborhood remove: peer unpair failed: {e}"
                        );
                        return Response::json_error(500, "Internal error");
                    }
                }
            }
            let signer = if withdrawn { household_founder } else { neighborhood_founder };
            member_row_response(&store, &household_founder, &signer)
        }
        // Typed store errors only — never match message text:
        // precedence/not-live refusals are conflicts, malformed
        // end requests are client errors, the rest are 500s.
        Err(crate::store::Error::NeighborhoodStaleTombstone)
        | Err(crate::store::Error::NeighborhoodHouseholdNotLive) => {
            Response::json_error(409, "Household membership is not live")
        }
        Err(crate::store::Error::NeighborhoodInvalidEndStatus)
        | Err(crate::store::Error::InvalidArgument(_)) => {
            Response::json_error(400, "Invalid neighborhood membership end")
        }
        Err(_) => Response::json_error(500, "Internal error"),
    }
}

/// Hand the signed removal to the box just dropped. It can no longer
/// sync it from here, and would go on showing the neighborhood. Best
/// effort: a box that is off misses it, and the log says so.
fn tell_removed_family(
    store: &crate::store::Store,
    paired: crate::boxpairing::tables::BoxPairRequest,
    removal: serde_json::Value,
) {
    let dataset = match crate::sync::dataset_sync_prefix(store, crate::STRUCTURAL_HOOD_DATASET) {
        Ok(prefix) => prefix,
        Err(e) => {
            eprintln!("api neighborhood remove: the removed family's box was not told: {e}");
            return;
        }
    };
    let url = format!(
        "https://{}:{}{dataset}/neighborhood/remove",
        paired.address, paired.api_port
    );
    std::thread::spawn(move || {
        match founding_post_json(&url, &removal, paired.tls_cert_sha256.as_deref()) {
            Ok((200, _)) => {}
            Ok((code, body)) => {
                eprintln!("api neighborhood remove: the removed family's box answered {code}: {body}")
            }
            Err(e) => eprintln!("api neighborhood remove: the removed family's box was not told: {e}"),
        }
    });
}

fn neighborhood_remove_body(
    request: &Request,
) -> Option<([u8; PUBKEY_SIZE], [u8; PUBKEY_SIZE], u64, Vec<u8>, serde_json::Value)> {
    let body = json_body(request)?;
    let neighborhood_founder = json_hex_32(&body, "neighborhood_founder_pubkey")?;
    let household_founder = json_hex_32(&body, "household_founder_pubkey")?;
    let removed_at = body.get("removed_at").and_then(|v| v.as_u64())?;
    let signature = body
        .get("signature")
        .and_then(|v| v.as_str())
        .and_then(hex_decode)
        .filter(|b| b.len() == 64)?;
    Some((neighborhood_founder, household_founder, removed_at, signature, body))
}

/// `POST /neighborhood/remove` — the neighborhood founder
/// removes a member household. Body:
/// `neighborhood_founder_pubkey`, `household_founder_pubkey`,
/// `removed_at`, `signature` (neighborhood founder over
/// `identity::neighborhood_remove_digest`). Signature-verified,
/// no TWREQUEST (same pattern as admit/accept).
pub(crate) fn handle_neighborhood_remove(state: &ApiState, request: &Request) -> Response {
    if !state.is_neighborhood {
        return Response::json_error(404, "Not Found in the neighborhood");
    }
    let Some((neighborhood_founder, household_founder, removed_at, signature, body)) =
        neighborhood_remove_body(request)
    else {
        founding_reject("remove body malformed");
        return Response::json_error(400, "Invalid remove body");
    };
    let founder = match crate::store::lock_store(&state.store).membership().founder() {
        Ok(f) => f,
        Err(e) => {
            founding_reject(&format!("remove: store error reading the founder: {e}"));
            return Response::json_error(500, "Store error");
        }
    };
    if let Err(r) = enforce(
        "neighborhood remove",
        &neighborhood_founder,
        crate::policy::neighborhood::remove_family(&neighborhood_founder, founder.as_ref()),
    ) {
        return r;
    }
    neighborhood_remove_common(state, neighborhood_founder, household_founder, removed_at, &signature, false, json_hex_32(&body, "peer_node_pubkey"))
}

/// `POST /neighborhood/withdraw` — a household founder
/// withdraws their own household. Body:
/// `neighborhood_founder_pubkey`, `household_founder_pubkey`,
/// `removed_at`, `signature` (household founder over
/// `identity::neighborhood_withdraw_digest`).
pub(crate) fn handle_neighborhood_withdraw(state: &ApiState, request: &Request) -> Response {
    if !state.is_neighborhood {
        return Response::json_error(404, "Not Found in the neighborhood");
    }
    let Some((neighborhood_founder, household_founder, removed_at, signature, body)) =
        neighborhood_remove_body(request)
    else {
        founding_reject("withdraw body malformed");
        return Response::json_error(400, "Invalid withdraw body");
    };
    neighborhood_remove_common(state, neighborhood_founder, household_founder, removed_at, &signature, true, json_hex_32(&body, "peer_node_pubkey"))
}

/// `POST /neighborhood/decline` — decline cleanup on the
/// founding hood: deletes the still-`pending` admission, and any
/// waiting acceptance, of a household whose founder declined, so nothing about that
/// family persists in the clan. Body: `invite_id`,
/// `neighborhood_founder_pubkey`, `household_founder_pubkey`,
/// `declined_at`, `signature` (household founder over
/// `identity::neighborhood_decline_digest`).
pub(crate) fn handle_neighborhood_decline(state: &ApiState, request: &Request) -> Response {
    if !state.is_neighborhood {
        return Response::json_error(404, "Not Found in the neighborhood");
    }
    let Some(body) = json_body(request) else {
        founding_reject("decline body is not valid JSON");
        return Response::json_error(400, "Invalid JSON body");
    };
    let Some(invite_id) = body
        .get("invite_id")
        .and_then(|v| v.as_str())
        .filter(|s| is_valid_invite_id(s))
    else {
        founding_reject("decline missing invite_id");
        return Response::json_error(400, "Missing or invalid invite_id");
    };
    let invite_id = invite_id.to_string();
    let Some(neighborhood_founder) = json_hex_32(&body, "neighborhood_founder_pubkey") else {
        founding_reject("decline missing neighborhood_founder_pubkey");
        return Response::json_error(400, "Missing or invalid neighborhood_founder_pubkey");
    };
    let Some(household_founder) = json_hex_32(&body, "household_founder_pubkey") else {
        founding_reject("decline missing household_founder_pubkey");
        return Response::json_error(400, "Missing or invalid household_founder_pubkey");
    };
    let Some(declined_at) = body.get("declined_at").and_then(|v| v.as_u64()) else {
        founding_reject("decline missing declined_at");
        return Response::json_error(400, "Missing or invalid declined_at");
    };
    let Some(signature) = body
        .get("signature")
        .and_then(|v| v.as_str())
        .and_then(hex_decode)
        .filter(|b| b.len() == 64)
    else {
        founding_reject("decline missing signature");
        return Response::json_error(400, "Missing or invalid signature");
    };
    if crate::identity::verify_neighborhood_decline(&neighborhood_founder, &household_founder, &invite_id, declined_at, &signature).is_err() {
        founding_reject("decline signature rejected");
        return Response::json_error(401, "Invalid decline signature");
    }
    let store = crate::store::lock_store(&state.store);
    match store.neighborhood_member_get(&household_founder) {
        Ok(Some(row)) if row.status == "active" => {
            founding_reject("decline cleanup on a member");
            Response::json_error(409, "Household admission is not pending")
        }
        Ok(_) => match store
            .neighborhood_member_delete_pending(&household_founder)
            .and_then(|row| Ok(store.neighborhood_acceptance_delete(&household_founder, u64::MAX)? || row))
        {
            Ok(cleaned) => Response::json(
                200,
                json!({ "status": "declined", "cleaned": cleaned, "invite_id": invite_id }).to_string(),
            ),
            Err(_) => Response::json_error(500, "Internal error"),
        },
        Err(_) => Response::json_error(500, "Internal error"),
    }
}
