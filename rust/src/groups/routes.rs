//! `/groups/*` and who a group's keys go to.

use serde_json::json;
use sha2::{Digest, Sha256};

use crate::store::{DatasetKind, now_epoch, PUBKEY_SIZE, Store};
use crate::groups::tables::GroupRecord;
use crate::hex_encode;
use crate::api::http::{Request, Response};
use crate::api::{ApiState, json_body, json_hex_32};
use crate::api::auth::authenticate;
use crate::sync::{hex_decode, hex_decode_32};

fn groups_reject(context: &str, reason: &str) {
    eprintln!("api groups: rejected {context}: {reason}");
}

/// The JSON shape one group is reported in (create/list and the
/// membership-change replies): the record plus its current
/// member list from `conversation_members`.
fn group_json(store: &Store, record: &GroupRecord) -> serde_json::Value {
    let members = store
        .conversation_members(&record.group_id)
        .unwrap_or_default();
    json!({
        "group_id": hex_encode(&record.group_id),
        "name": record.name,
        "creator": hex_encode(&record.creator_pubkey),
        "created_at": record.created_at,
        "archived": record.archived_at.is_some(),
        "archived_at": record.archived_at,
        "bulletin": record.is_bulletin,
        "members": members.iter().map(|m| hex_encode(m)).collect::<Vec<_>>(),
    })
}

/// Fire the Phase B4 rotation trigger for one group after a
/// membership change. Retiring is the store half (see
/// [`Store::group_retire_sessions`]): every session the store
/// knows for the group is registered as retired — the submit
/// path refuses further messages under it — and senders' local
/// "own" rows are dropped, so each existing sender must call
/// the B4 `start_session`/`rotate_session` before sending
/// again. That fresh session's distribution is computed from
/// the *new* membership by the B4 machinery itself; here we run
/// [`crate::sessions::compute_distribution`] for each affected
/// sender so the change (and the device set it now covers) is
/// on the log. Returns how many sessions were retired.
pub(crate) fn trigger_group_rotation(store: &Store, group_id: &[u8], now: u64) -> usize {
    let senders = store.group_own_senders(group_id).unwrap_or_default();
    let members = store.conversation_members(group_id).unwrap_or_default();
    let retired = store
        .group_retire_sessions(group_id, now)
        .unwrap_or_default();
    if !retired.is_empty() {
        eprintln!(
            "api groups: membership change in group {} retired {} session(s); senders must rotate",
            hex_encode(group_id),
            retired.len()
        );
    }
    for (member, device) in &senders {
        if !members.contains(member) {
            continue; // a removed sender does not rotate back in
        }
        match crate::sessions::compute_distribution(store, group_id, member, device, now) {
            Ok(dist) => eprintln!(
                "api groups: rotation for group {}: sender {} starts a fresh session covering {} device(s), {} metadata parent(s)",
                hex_encode(group_id),
                hex_encode(member),
                dist.devices.len(),
                dist.metadata_parents.len()
            ),
            Err(e) => eprintln!(
                "api groups: rotation for group {}: distribution for sender {} failed: {e}",
                hex_encode(group_id),
                hex_encode(member)
            ),
        }
    }
    retired.len()
}

/// Display names the box gives the dataset bulletin. Phones
/// title the screen themselves (Living Room / Bulletin Board);
/// the name is what a plain group list shows. In a neighborhood
/// the Bulletin Board is the room and this is the chat in it, so
/// it is the Group Chat (William, Dec 26); boxes that named it
/// "Bulletin Board" before rename it in place.
pub(crate) const FAMILY_BULLETIN_NAME: &str = "Living Room";

pub(crate) const NEIGHBORHOOD_BULLETIN_NAME: &str = "Group Chat";

fn bulletin_name(kind: DatasetKind) -> &'static str {
    match kind {
        DatasetKind::Home => FAMILY_BULLETIN_NAME,
        DatasetKind::Neighborhood => NEIGHBORHOOD_BULLETIN_NAME,
    }
}

/// The bulletin's conversation id, derived from the dataset's
/// founder so every box holding the dataset names the same
/// conversation (groups are box-local records; a random id
/// would split a replicated neighborhood's board in two).
pub(crate) fn bulletin_group_id(founder: &[u8; PUBKEY_SIZE]) -> [u8; crate::sessions::GROUP_ID_SIZE] {
    let digest: [u8; 32] = Sha256::new()
        .chain_update(b"tinyweb-dataset-bulletin-v1")
        .chain_update(founder)
        .finalize()
        .into();
    let mut id = [0u8; crate::sessions::GROUP_ID_SIZE];
    id.copy_from_slice(&digest[..crate::sessions::GROUP_ID_SIZE]);
    id
}

/// Bring the dataset bulletin in line with the dataset's
/// membership: create it once the dataset has a founder, then
/// add members who joined and drop members who left, firing the
/// usual rotation trigger on any change (so a newcomer gets
/// shares for the next session and a leaver gets none). The box
/// is the bulletin's only membership writer — phones cannot add
/// or remove bulletin members (`handle_add_group_member` /
/// `handle_remove_group_member` refuse) — and the membership is
/// derived, at the moment it is read or written to, from the
/// dataset's membership owner ([`Store::membership`]): helpers are
/// in the family chat, visiting guests are not on the board
/// (William, Dec 18).
/// Returns the bulletin, or `None` while the dataset has no
/// founder (nothing to name it after, nobody to hold it).
pub(crate) fn reconcile_dataset_bulletin(
    store: &Store,
    now: u64,
) -> crate::store::Result<Option<crate::groups::tables::GroupRecord>> {
    let name = bulletin_name(store.dataset_kind());
    let record = match store.group_bulletin_get()? {
        Some(r) if r.name == name => r,
        Some(r) => {
            store.group_bulletin_rename(name)?;
            eprintln!(
                "api groups: renamed dataset bulletin {} from {:?} to {name:?}",
                hex_encode(&r.group_id),
                r.name
            );
            crate::groups::tables::GroupRecord { name: name.to_string(), ..r }
        }
        None => {
            let Some(founder) = store.membership().founder()? else { return Ok(None) };
            store.group_create_bulletin(&bulletin_group_id(&founder), name, &founder, now)?;
            eprintln!(
                "api groups: created dataset bulletin {} ({name})",
                hex_encode(&bulletin_group_id(&founder))
            );
            match store.group_bulletin_get()? {
                Some(r) => r,
                None => return Ok(None),
            }
        }
    };
    let want = store.membership().enrolled_members(now)?;
    let have = store.conversation_members(&record.group_id)?;
    let mut changed = false;
    for pk in &want {
        if !have.contains(pk) {
            store.conversation_member_add(&record.group_id, pk, now)?;
            changed = true;
        }
    }
    for pk in &have {
        // Someone whose family cannot be reached has not left.
        if !want.contains(pk) && !store.may_be_out_of_reach(pk)? {
            store.conversation_member_remove(&record.group_id, pk)?;
            changed = true;
        }
    }
    if changed {
        trigger_group_rotation(store, &record.group_id, now);
    }
    Ok(Some(record))
}

/// Reconcile the bulletin when `group_id` names it; any other
/// group is left alone. Used by the group-message paths so a
/// post to the bulletin always checks the current membership.
pub(crate) fn reconcile_if_bulletin(
    store: &Store,
    group_id: &[u8],
    now: u64,
) -> crate::store::Result<()> {
    if let Some(b) = store.group_bulletin_get()? {
        if b.group_id == group_id {
            reconcile_dataset_bulletin(store, now)?;
        }
    }
    Ok(())
}

/// Phones never write bulletin membership: it follows the
/// family (or neighborhood roster). The refusal both member
/// routes share.
fn refuse_bulletin_membership_write(context: &str, record: &crate::groups::tables::GroupRecord) -> Option<Response> {
    if !record.is_bulletin {
        return None;
    }
    groups_reject(
        context,
        &format!(
            "group {} is the dataset bulletin; its members follow the dataset's membership",
            hex_encode(&record.group_id)
        ),
    );
    Some(Response::json_error(
        403,
        "The bulletin's members follow the family or neighborhood; they cannot be changed by hand",
    ))
}

/// `POST /groups` — create a group conversation. Body (JSON):
/// `name` (optional) and `members` (optional array of member
/// pubkey hex). The creator is always a member. Only enrolled
/// members may be added; anyone else is refused and logged.
pub(crate) fn handle_create_group(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate(state, request) {
        Ok(k) => k,
        Err(r) => return r,
    };
    let Some(body) = json_body(request) else {
        groups_reject("create", "body is not valid JSON");
        return Response::json_error(400, "Invalid JSON body");
    };
    let name = body
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let mut members: Vec<[u8; PUBKEY_SIZE]> = vec![requester];
    if let Some(raw_members) = body.get("members") {
        let Some(raw_members) = raw_members.as_array() else {
            groups_reject("create", "members is not an array");
            return Response::json_error(400, "members must be an array");
        };
        for item in raw_members {
            let Some(hex) = item.as_str() else {
                groups_reject("create", "member entry is not a string");
                return Response::json_error(400, "Invalid member pubkey");
            };
            let Some(pk) = hex_decode_32(hex) else {
                groups_reject("create", &format!("invalid member pubkey {hex}"));
                return Response::json_error(400, "Invalid member pubkey");
            };
            if !members.contains(&pk) {
                members.push(pk);
            }
        }
    }
    let mut group_id = [0u8; crate::sessions::GROUP_ID_SIZE];
    if getrandom::getrandom(&mut group_id).is_err() {
        return Response::json_error(500, "Internal error");
    }
    let now = now_epoch();
    let store = crate::store::lock_store(&state.store);
    for pk in &members {
        if *pk != requester {
            match store.membership().is_enrolled(pk, now_epoch()) {
                Ok(true) => {}
                Ok(false) => {
                    groups_reject(
                        "create",
                        &format!("member {} is not enrolled", hex_encode(pk)),
                    );
                    return Response::json_error(
                        403,
                        &format!("Member not enrolled: {}", hex_encode(pk)),
                    );
                }
                Err(e) => {
                    groups_reject("create", &format!("store error reading member: {e}"));
                    return Response::json_error(500, "Store error");
                }
            }
        }
    }
    if store
        .group_create(&group_id, &name, &requester, now)
        .is_err()
    {
        return Response::json_error(500, "Store error");
    }
    for pk in &members {
        if store.conversation_member_add(&group_id, pk, now).is_err() {
            return Response::json_error(500, "Store error");
        }
    }
    let record = match store.group_get(&group_id) {
        Ok(Some(record)) => record,
        _ => return Response::json_error(500, "Store error"),
    };
    Response::json(200, group_json(&store, &record).to_string())
}

/// `GET /groups` — the caller's groups, with member lists.
pub(crate) fn handle_list_groups(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate(state, request) {
        Ok(k) => k,
        Err(r) => return r,
    };
    let store = crate::store::lock_store(&state.store);
    if let Err(e) = reconcile_dataset_bulletin(&store, now_epoch()) {
        groups_reject("list", &format!("bulletin reconcile failed: {e}"));
        return Response::json_error(500, "Store error");
    }
    let groups = match store.groups_for_member(&requester) {
        Ok(g) => g,
        Err(_) => return Response::json_error(500, "Store error"),
    };
    let list: Vec<serde_json::Value> =
        groups.iter().map(|g| group_json(&store, g)).collect();
    let count = list.len();
    Response::json(200, json!({ "groups": list, "count": count }).to_string())
}

fn parse_group_id(context: &str, group_id_hex: &str) -> Result<Vec<u8>, Response> {
    match hex_decode(group_id_hex) {
        Some(id) if id.len() == crate::sessions::GROUP_ID_SIZE => Ok(id),
        _ => {
            groups_reject(context, &format!("invalid group id {group_id_hex}"));
            Err(Response::json_error(400, "Invalid group id"))
        }
    }
}

/// `POST /groups/:id/members` — add a member. The caller must
/// already be a member; the target must be enrolled. Adding
/// fires the rotation trigger: existing senders start fresh
/// sessions whose shares cover the new full device set, and
/// the new member receives no shares for earlier sessions (so
/// pre-join messages stay unreadable to them).
pub(crate) fn handle_add_group_member(
    state: &ApiState,
    request: &Request,
    group_id_hex: &str,
) -> Response {
    let requester = match authenticate(state, request) {
        Ok(k) => k,
        Err(r) => return r,
    };
    let group_id = match parse_group_id("add member", group_id_hex) {
        Ok(id) => id,
        Err(r) => return r,
    };
    let Some(body) = json_body(request) else {
        groups_reject("add member", "body is not valid JSON");
        return Response::json_error(400, "Invalid JSON body");
    };
    let Some(target) = json_hex_32(&body, "member_pubkey") else {
        groups_reject("add member", "missing or invalid member_pubkey");
        return Response::json_error(400, "Missing or invalid member_pubkey");
    };
    let now = now_epoch();
    let store = crate::store::lock_store(&state.store);
    let Some(record) = (match store.group_get(&group_id) {
        Ok(r) => r,
        Err(_) => return Response::json_error(500, "Store error"),
    }) else {
        groups_reject(
            "add member",
            &format!("unknown group {}", hex_encode(&group_id)),
        );
        return Response::json_error(404, "Group not found");
    };
    if let Some(r) = refuse_bulletin_membership_write("add member", &record) {
        return r;
    }
    let members = match store.conversation_members(&group_id) {
        Ok(m) => m,
        Err(_) => return Response::json_error(500, "Store error"),
    };
    if !members.contains(&requester) {
        groups_reject(
            "add member",
            &format!(
                "caller {} is not a member of group {}",
                hex_encode(&requester),
                hex_encode(&group_id)
            ),
        );
        return Response::json_error(403, "Caller is not a group member");
    }
    if members.contains(&target) {
        let mut out = group_json(&store, &record);
        out["status"] = json!("already_member");
        return Response::json(200, out.to_string());
    }
    match store.membership().is_enrolled(&target, now_epoch()) {
        Ok(true) => {}
        Ok(false) => {
            groups_reject(
                "add member",
                &format!("member {} is not enrolled", hex_encode(&target)),
            );
            return Response::json_error(
                403,
                &format!("Member not enrolled: {}", hex_encode(&target)),
            );
        }
        Err(e) => {
            groups_reject("add member", &format!("store error reading member: {e}"));
            return Response::json_error(500, "Store error");
        }
    }
    if store
        .conversation_member_add(&group_id, &target, now)
        .is_err()
    {
        return Response::json_error(500, "Store error");
    }
    let retired = trigger_group_rotation(&store, &group_id, now);
    let mut out = group_json(&store, &record);
    out["status"] = json!("added");
    out["retired_sessions"] = json!(retired);
    Response::json(200, out.to_string())
}

/// `DELETE /groups/:id/members/:pubkey` — remove a member
/// (the caller must be a member; a member may remove
/// themselves). Removal fires the same rotation trigger, so
/// the removed member's devices receive no shares for later
/// sessions and cannot read later messages.
pub(crate) fn handle_remove_group_member(
    state: &ApiState,
    request: &Request,
    group_id_hex: &str,
    member_hex: &str,
) -> Response {
    let requester = match authenticate(state, request) {
        Ok(k) => k,
        Err(r) => return r,
    };
    let group_id = match parse_group_id("remove member", group_id_hex) {
        Ok(id) => id,
        Err(r) => return r,
    };
    let Some(target) = hex_decode_32(member_hex) else {
        groups_reject(
            "remove member",
            &format!("invalid member pubkey {member_hex}"),
        );
        return Response::json_error(400, "Invalid member pubkey");
    };
    let now = now_epoch();
    let store = crate::store::lock_store(&state.store);
    let Some(record) = (match store.group_get(&group_id) {
        Ok(r) => r,
        Err(_) => return Response::json_error(500, "Store error"),
    }) else {
        groups_reject(
            "remove member",
            &format!("unknown group {}", hex_encode(&group_id)),
        );
        return Response::json_error(404, "Group not found");
    };
    if let Some(r) = refuse_bulletin_membership_write("remove member", &record) {
        return r;
    }
    let members = match store.conversation_members(&group_id) {
        Ok(m) => m,
        Err(_) => return Response::json_error(500, "Store error"),
    };
    if !members.contains(&requester) {
        groups_reject(
            "remove member",
            &format!(
                "caller {} is not a member of group {}",
                hex_encode(&requester),
                hex_encode(&group_id)
            ),
        );
        return Response::json_error(403, "Caller is not a group member");
    }
    if !members.contains(&target) {
        groups_reject(
            "remove member",
            &format!(
                "member {} is not in group {}",
                hex_encode(&target),
                hex_encode(&group_id)
            ),
        );
        return Response::json_error(404, "Member not in group");
    }
    if store
        .conversation_member_remove(&group_id, &target)
        .is_err()
    {
        return Response::json_error(500, "Store error");
    }
    let retired = trigger_group_rotation(&store, &group_id, now);
    let mut out = group_json(&store, &record);
    out["status"] = json!("removed");
    out["retired_sessions"] = json!(retired);
    Response::json(200, out.to_string())
}

/// `GET /groups/:id/share-recipients?sender_device=<hex>` —
/// the B4 share distribution for one group, computed by the
/// node's own machinery ([`crate::sessions::compute_distribution`])
/// for the requesting member as sender: every trusted device of
/// every member (except the sender's own sending device), plus
/// the non-member parents the visibility rule treats as `full`
/// (their devices are in the list) and as `recipients_and_times`
/// (member keys only — they receive metadata records, never a
/// share). `GET /devices` deliberately answers only for the
/// caller or their children, so a group member had no way to
/// learn the other members' device keys; this endpoint answers
/// exactly the distribution question, and only for a member of
/// the group. Every refusal is logged.
pub(crate) fn handle_group_share_recipients(
    state: &ApiState,
    request: &Request,
    group_id_hex: &str,
) -> Response {
    let requester = match authenticate(state, request) {
        Ok(k) => k,
        Err(r) => return r,
    };
    let Some(group_id) = hex_decode(group_id_hex).filter(|g| g.len() == crate::sessions::GROUP_ID_SIZE)
    else {
        groups_reject("share-recipients", &format!("invalid group id {group_id_hex}"));
        return Response::json_error(400, "Invalid group id");
    };
    let sender_device: [u8; PUBKEY_SIZE] = match request.query_var("sender_device") {
        Some(v) => match hex_decode_32(&v) {
            Some(d) => d,
            None => {
                groups_reject("share-recipients", "invalid sender_device query variable");
                return Response::json_error(400, "Invalid sender_device");
            }
        },
        None => [0u8; PUBKEY_SIZE],
    };
    let now = now_epoch();
    let store = crate::store::lock_store(&state.store);
    match store.group_get(&group_id) {
        Ok(Some(_)) => {}
        Ok(None) => {
            groups_reject(
                "share-recipients",
                &format!("unknown group {}", hex_encode(&group_id)),
            );
            return Response::json_error(404, "Group not found");
        }
        Err(_) => return Response::json_error(500, "Store error"),
    }
    let members = match store.conversation_members(&group_id) {
        Ok(m) => m,
        Err(_) => return Response::json_error(500, "Store error"),
    };
    if !members.contains(&requester) {
        groups_reject(
            "share-recipients",
            &format!(
                "requester {} is not a member of group {}",
                hex_encode(&requester),
                hex_encode(&group_id)
            ),
        );
        return Response::json_error(403, "Not a group member");
    }
    if sender_device != [0u8; PUBKEY_SIZE] {
        let owns = match store.device_list(&requester) {
            Ok(devices) => devices.iter().any(|d| d.device_pubkey == sender_device),
            Err(e) => {
                groups_reject("share-recipients", &format!("store error listing devices: {e}"));
                return Response::json_error(500, "Store error");
            }
        };
        if !owns {
            groups_reject(
                "share-recipients",
                &format!(
                    "sender_device {} is not a device of requester {}",
                    hex_encode(&sender_device),
                    hex_encode(&requester)
                ),
            );
            return Response::json_error(403, "sender_device is not the requester's device");
        }
    }
    let distribution = match crate::sessions::compute_distribution(
        &store,
        &group_id,
        &requester,
        &sender_device,
        now,
    ) {
        Ok(d) => d,
        Err(e) => {
            groups_reject(
                "share-recipients",
                &format!("distribution failed for group {}: {e}", hex_encode(&group_id)),
            );
            return Response::json_error(500, "Distribution failed");
        }
    };
    let devices = distribution
        .devices
        .iter()
        .map(|(member, device)| {
            Ok(json!({
                "member_pubkey": hex_encode(member),
                "device_pubkey": hex_encode(device),
                "voucher": store.device_voucher(member, device)?,
            }))
        })
        .collect::<crate::store::Result<Vec<_>>>();
    let Ok(devices) = devices else {
        return Response::json_error(500, "Store error");
    };
    Response::json(
        200,
        json!({
            "group_id": hex_encode(&group_id),
            "devices": devices,
            "metadata_parents": distribution
                .metadata_parents
                .iter()
                .map(|p| hex_encode(p))
                .collect::<Vec<_>>(),
            "full_parents": distribution
                .full_parents
                .iter()
                .map(|p| hex_encode(p))
                .collect::<Vec<_>>(),
            "box_reader_pubkeys": distribution
                .box_reader_pubkeys
                .iter()
                .map(|p| hex_encode(p))
                .collect::<Vec<_>>(),
        })
        .to_string(),
    )
}
