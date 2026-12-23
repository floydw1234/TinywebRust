//! `/family/parent-links`, `/family/roles`, `/family/remove` and
//! `/family/neighborhoods`.

use serde_json::json;

use crate::store::{now_epoch, PUBKEY_SIZE};
use crate::api::{ApiState, json_body, json_hex_32};
use crate::api::datasets::DatasetRouter;
use crate::api::http::{Request, Response};
use crate::api::auth::{authenticate_enrolled, enforce, load_person};
use crate::hex_encode;
use crate::enroll::routes::parse_membership_kind;
use crate::groups::routes::trigger_group_rotation;

fn parent_links_reject(context: &str, reason: &str) {
    eprintln!("api parent-links: rejected {context}: {reason}");
}

fn parse_parent_link_pubkeys(body: &serde_json::Value) -> Option<([u8; PUBKEY_SIZE], [u8; PUBKEY_SIZE])> {
    let parent = json_hex_32(body, "parent_member_pubkey").or_else(|| json_hex_32(body, "parent"))?;
    let child = json_hex_32(body, "child_member_pubkey").or_else(|| json_hex_32(body, "child"))?;
    Some((parent, child))
}

/// `GET /family/parent-links` — every `{parent, child}` hex pair.
/// Any enrolled member may read (household structure is visible
/// inside the house, like the roster).
pub(crate) fn handle_family_parent_links_get(state: &ApiState, request: &Request) -> Response {
    if let Err(r) = authenticate_enrolled(state, request, "parent-links get") {
        return r;
    }
    let links = {
        let store = crate::store::lock_store(&state.store);
        store.parent_links_list()
    };
    match links {
        Ok(rows) => {
            let items: Vec<serde_json::Value> = rows
                .iter()
                .map(|row| {
                    json!({
                        "parent_member_pubkey": hex_encode(&row.parent_member_pubkey),
                        "child_member_pubkey": hex_encode(&row.child_member_pubkey),
                    })
                })
                .collect();
            Response::json(200, json!({ "parent_links": items }).to_string())
        }
        Err(_) => Response::json_error(500, "Store error"),
    }
}

/// `POST /family/parent-links` — link an enrolled parent to an
/// enrolled child. Parent-only writes; idempotent when the link
/// already exists. Body: `parent_member_pubkey`, `child_member_pubkey`
/// (hex).
pub(crate) fn handle_family_parent_links_add(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate_enrolled(state, request, "parent-links add") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let verdict = match load_person(&crate::store::lock_store(&state.store), &requester) {
        Ok(actor) => crate::policy::family::manage_parent_links(&actor),
        Err(r) => return r,
    };
    if let Err(r) = enforce("parent link", &requester, verdict) {
        return r;
    }
    let Some(body) = json_body(request) else {
        parent_links_reject("add", "body is not valid JSON");
        return Response::json_error(400, "Invalid JSON body");
    };
    let Some((parent, child)) = parse_parent_link_pubkeys(&body) else {
        parent_links_reject("add", "missing or invalid parent/child pubkeys");
        return Response::json_error(400, "Missing or invalid parent_member_pubkey or child_member_pubkey");
    };
    if parent == child {
        parent_links_reject("add", "parent and child are the same member");
        return Response::json_error(400, "Parent and child must not be the same member");
    }
    let store = crate::store::lock_store(&state.store);
    match store.user_exists(&parent) {
        Ok(true) => {}
        Ok(false) => {
            parent_links_reject(
                "add",
                &format!("parent {} is not enrolled", hex_encode(&parent)),
            );
            return Response::json_error(403, &format!("Member not enrolled: {}", hex_encode(&parent)));
        }
        Err(e) => {
            parent_links_reject("add", &format!("store error reading parent: {e}"));
            return Response::json_error(500, "Store error");
        }
    }
    match store.user_exists(&child) {
        Ok(true) => {}
        Ok(false) => {
            parent_links_reject(
                "add",
                &format!("child {} is not enrolled", hex_encode(&child)),
            );
            return Response::json_error(403, &format!("Member not enrolled: {}", hex_encode(&child)));
        }
        Err(e) => {
            parent_links_reject("add", &format!("store error reading child: {e}"));
            return Response::json_error(500, "Store error");
        }
    }
    match store.member_is_helper(&child) {
        Ok(true) => {
            parent_links_reject("add", "child is a helper; helpers are admins, not kids");
            return Response::json_error(403, "Helper members cannot be linked as children");
        }
        Ok(false) => {}
        Err(e) => {
            parent_links_reject("add", &format!("store error reading child kind: {e}"));
            return Response::json_error(500, "Store error");
        }
    }
    if store.parent_link_add(&parent, &child).is_err() {
        return Response::json_error(500, "Store error");
    }
    Response::json(
        200,
        json!({
            "status": "linked",
            "parent_member_pubkey": hex_encode(&parent),
            "child_member_pubkey": hex_encode(&child),
        })
        .to_string(),
    )
}

/// `DELETE /family/parent-links` — remove one link. Parent-only;
/// deleting a missing link is still success. Same JSON body as POST.
pub(crate) fn handle_family_parent_links_remove(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate_enrolled(state, request, "parent-links remove") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let verdict = match load_person(&crate::store::lock_store(&state.store), &requester) {
        Ok(actor) => crate::policy::family::manage_parent_links(&actor),
        Err(r) => return r,
    };
    if let Err(r) = enforce("parent link", &requester, verdict) {
        return r;
    }
    let Some(body) = json_body(request) else {
        parent_links_reject("remove", "body is not valid JSON");
        return Response::json_error(400, "Invalid JSON body");
    };
    let Some((parent, child)) = parse_parent_link_pubkeys(&body) else {
        parent_links_reject("remove", "missing or invalid parent/child pubkeys");
        return Response::json_error(400, "Missing or invalid parent_member_pubkey or child_member_pubkey");
    };
    if parent == child {
        parent_links_reject("remove", "parent and child are the same member");
        return Response::json_error(400, "Parent and child must not be the same member");
    }
    let store = crate::store::lock_store(&state.store);
    match store.user_exists(&parent) {
        Ok(true) => {}
        Ok(false) => {
            parent_links_reject(
                "remove",
                &format!("parent {} is not enrolled", hex_encode(&parent)),
            );
            return Response::json_error(403, &format!("Member not enrolled: {}", hex_encode(&parent)));
        }
        Err(e) => {
            parent_links_reject("remove", &format!("store error reading parent: {e}"));
            return Response::json_error(500, "Store error");
        }
    }
    match store.user_exists(&child) {
        Ok(true) => {}
        Ok(false) => {
            parent_links_reject(
                "remove",
                &format!("child {} is not enrolled", hex_encode(&child)),
            );
            return Response::json_error(403, &format!("Member not enrolled: {}", hex_encode(&child)));
        }
        Err(e) => {
            parent_links_reject("remove", &format!("store error reading child: {e}"));
            return Response::json_error(500, "Store error");
        }
    }
    if store.parent_link_remove(&parent, &child).is_err() {
        return Response::json_error(500, "Store error");
    }
    Response::json(
        200,
        json!({
            "status": "unlinked",
            "parent_member_pubkey": hex_encode(&parent),
            "child_member_pubkey": hex_encode(&child),
        })
        .to_string(),
    )
}

fn family_roles_reject(context: &str, reason: &str) {
    eprintln!("api family-roles: rejected {context}: {reason}");
}

/// `GET /family/roles` — every active member's assigned role.
/// Any enrolled member may read. Removed members disappear
/// from this active roster (their tombstone still replicates).
pub(crate) fn handle_family_roles_get(state: &ApiState, request: &Request) -> Response {
    use crate::policy::family::Person;
    let requester = match authenticate_enrolled(state, request, "roles get") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let (viewer, roles) = {
        let store = crate::store::lock_store(&state.store);
        let viewer = match load_person(&store, &requester) {
            Ok(p) => p,
            Err(r) => return r,
        };
        let roles = match store.member_roles_list() {
            Ok(rows) => {
                let mut kept = Vec::new();
                let mut failure = None;
                for row in rows {
                    match store.user_exists(&row.0) {
                        Ok(true) => kept.push(row),
                        Ok(false) => {}
                        Err(e) => {
                            failure = Some(e);
                            break;
                        }
                    }
                }
                match failure {
                    Some(e) => Err(e),
                    None => Ok(kept),
                }
            }
            Err(e) => Err(e),
        };
        (viewer, roles)
    };
    match roles {
        Ok(rows) => {
            let row_json = |row: &(_, _, _, _, bool, Option<u64>)| {
                let (pk, role, sponsor, kind, remote_added, remote_cleared_at) = row;
                let mut v = family_role_member_json_with_kind(pk, role, Option::as_ref(sponsor), *kind);
                v["remote_added"] = json!(*remote_added);
                v["remote_cleared_at"] = json!(remote_cleared_at);
                v["capabilities"] =
                    member_capabilities_json(&viewer, &Person { key: *pk, role: *role, kind: *kind });
                v
            };
            let members: Vec<serde_json::Value> = rows.iter().map(row_json).collect();
            // Resident roster for apps: helpers are excluded, they
            // appear only in `members` above marked as helpers.
            let residents: Vec<serde_json::Value> = rows
                .iter()
                .filter(|(_, _, _, kind, _, _)| !kind.is_helper())
                .map(row_json)
                .collect();
            Response::json(
                200,
                json!({ "members": members, "residents": residents }).to_string(),
            )
        }
        Err(_) => Response::json_error(500, "Store error"),
    }
}

/// What the viewer may do about one member: the same rules the
/// actions enforce, answered ahead of time for the screen.
fn member_capabilities_json(
    viewer: &crate::policy::family::Person,
    target: &crate::policy::family::Person,
) -> serde_json::Value {
    use crate::policy::{allowed, family};
    let roles: Vec<&str> =
        family::assignable_roles(viewer, target).iter().map(|r| r.as_str()).collect();
    json!({
        "assignable_roles": roles,
        "can_remove": allowed(family::remove(viewer, target)),
        "can_revoke_devices": allowed(family::revoke_devices(viewer, target)),
        "can_monitor": allowed(family::monitor(viewer, target)),
    })
}

fn family_role_member_json_with_kind(
    pk: &[u8; PUBKEY_SIZE],
    role: &crate::family::tables::HouseholdMemberRole,
    sponsor: Option<&[u8; PUBKEY_SIZE]>,
    kind: crate::family::tables::MembershipKind,
) -> serde_json::Value {
    let mut obj = json!({
        "member_pubkey": hex_encode(pk),
        "role": role.as_str(),
        "membership_kind": kind.as_str(),
    });
    if *role == crate::family::tables::HouseholdMemberRole::Fledgling {
        obj["fledgling_sponsor_member_pubkey"] = match sponsor {
            Some(s) => json!(hex_encode(s)),
            None => serde_json::Value::Null,
        };
    }
    obj
}

/// `POST /family/roles` — change a member's role (device-signed).
/// Body: `member_pubkey`, `role` (`super_user`|`user`|`fledgling`),
/// plus `fledgling_sponsor_member_pubkey` when role is `fledgling`.
/// Optional `membership_kind` (`resident`|`helper`) in the same
/// body changes the kind in the same call; granting or revoking
/// helper standing requires the founder, as it is admin standing.
pub(crate) fn handle_family_roles_set(state: &ApiState, request: &Request) -> Response {
    use crate::family::tables::MembershipKind;
    use crate::family::tables::HouseholdMemberRole;
    let requester = match authenticate_enrolled(state, request, "roles set") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let Some(body) = json_body(request) else {
        family_roles_reject("set", "body is not valid JSON");
        return Response::json_error(400, "Invalid JSON body");
    };
    let Some(target) = json_hex_32(&body, "member_pubkey") else {
        family_roles_reject("set", "missing or invalid member_pubkey");
        return Response::json_error(400, "Missing or invalid member_pubkey");
    };
    let Some(role_text) = body.get("role").and_then(|v| v.as_str()) else {
        family_roles_reject("set", "missing or invalid role");
        return Response::json_error(400, "Missing or invalid role");
    };
    let Some(new_role) = HouseholdMemberRole::from_db(role_text) else {
        family_roles_reject("set", "invalid role value");
        return Response::json_error(400, "Invalid role");
    };
    let sponsor = json_hex_32(&body, "fledgling_sponsor_member_pubkey");
    if new_role == HouseholdMemberRole::Fledgling && sponsor.is_none() {
        family_roles_reject("set", "fledgling requires fledgling_sponsor_member_pubkey");
        return Response::json_error(400, "Missing fledgling_sponsor_member_pubkey");
    }
    if new_role != HouseholdMemberRole::Fledgling && sponsor.is_some() {
        family_roles_reject("set", "sponsor only valid for fledgling role");
        return Response::json_error(400, "Sponsor only allowed for fledgling");
    }
    let new_kind: Option<MembershipKind> = if body.get("membership_kind").is_some() {
        match parse_membership_kind(&body) {
            Ok(k) => Some(k),
            Err(reason) => {
                family_roles_reject("set", reason);
                return Response::json_error(400, reason);
            }
        }
    } else {
        None
    };
    let store = crate::store::lock_store(&state.store);
    match store.user_exists(&target) {
        Ok(true) => {}
        Ok(false) => {
            family_roles_reject("set", "target is not enrolled");
            return Response::json_error(403, "Member not enrolled");
        }
        Err(e) => {
            family_roles_reject("set", &format!("store error reading target: {e}"));
            return Response::json_error(500, "Store error");
        }
    }
    let (actor, person) = match (load_person(&store, &requester), load_person(&store, &target)) {
        (Ok(a), Ok(t)) => (a, t),
        (Err(r), _) | (_, Err(r)) => return r,
    };
    let target_kind = person.kind;
    let verdict = crate::policy::family::set_role(
        &actor,
        &person,
        new_role,
        new_kind.unwrap_or(target_kind),
    );
    if let Err(r) = enforce("role change", &requester, verdict) {
        return r;
    }
    if new_role == HouseholdMemberRole::Fledgling {
        let Some(sponsor) = sponsor else {
            return Response::json_error(400, "Missing fledgling_sponsor_member_pubkey");
        };
        match store.user_exists(&sponsor) {
            Ok(true) => {}
            Ok(false) => {
                family_roles_reject("set", "sponsor is not enrolled");
                return Response::json_error(400, "Sponsor is not enrolled");
            }
            Err(e) => {
                family_roles_reject("set", &format!("store error reading sponsor: {e}"));
                return Response::json_error(500, "Store error");
            }
        }
    }
    let now = now_epoch();
    if let Err(e) = store.member_role_set(&target, new_role, sponsor, now) {
        family_roles_reject("set", &format!("store error: {e}"));
        return Response::json_error(500, "Store error");
    }
    if let Some(kind) = new_kind {
        if kind != target_kind {
            if let Err(e) = store.member_membership_kind_set(&target, kind, now) {
                family_roles_reject("set", &format!("store error changing membership_kind: {e}"));
                return Response::json_error(400, "Could not change membership kind");
            }
        }
    }
    let final_kind = match store.member_kind_get(&target) {
        Ok(v) => v,
        Err(_) => return Response::json_error(500, "Store error"),
    };
    let sponsor_out = if new_role == HouseholdMemberRole::Fledgling {
        sponsor
    } else {
        None
    };
    Response::json(
        200,
        family_role_member_json_with_kind(&target, &new_role, sponsor_out.as_ref(), final_kind)
            .to_string(),
    )
}

fn family_remove_reject(reason: &str) {
    eprintln!("api family-remove: rejected: {reason}");
}

/// `POST /family/remove` — remove a household member
/// (device-signed). Body: `member_pubkey` (hex). The founder
/// removes anyone except themselves; a `super_user` removes
/// fledglings only; `user`/`fledgling` remove nobody. The
/// member is tombstoned (`is_active = 0`, `removed_at/by`),
/// their devices are revoked, groups they created are
/// archived, and their earlier records stay readable. A
/// fledgling's sponsor being removed does not remove them.
pub(crate) fn handle_family_remove(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate_enrolled(state, request, "family remove") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let Some(body) = json_body(request) else {
        family_remove_reject("body is not valid JSON");
        return Response::json_error(400, "Invalid JSON body");
    };
    let Some(target) = json_hex_32(&body, "member_pubkey") else {
        family_remove_reject("missing or invalid member_pubkey");
        return Response::json_error(400, "Missing or invalid member_pubkey");
    };
    // Groups the target belongs to, for session rotation after
    // their membership is dropped by the store write.
    let affected_groups: Vec<Vec<u8>> = {
        let store = crate::store::lock_store(&state.store);
        match store.groups_for_member(&target) {
            Ok(gs) => gs.iter().map(|g| g.group_id.clone()).collect(),
            Err(e) => {
                family_remove_reject(&format!("store error listing target groups: {e}"));
                return Response::json_error(500, "Store error");
            }
        }
    };
    let now = now_epoch();
    let removal = {
        let store = crate::store::lock_store(&state.store);
        match store.member_is_registered(&target) {
            Ok(true) => {}
            Ok(false) => {
                family_remove_reject("target is not enrolled");
                return Response::json_error(403, "Member not enrolled");
            }
            Err(e) => {
                family_remove_reject(&format!("store error reading target: {e}"));
                return Response::json_error(500, "Store error");
            }
        }
        if let Ok(Some(existing)) = store.member_removal_get(&target) {
            return Response::json(
                200,
                json!({
                    "status": "already_removed",
                    "member_pubkey": hex_encode(&target),
                    "removed_at": existing.removed_at,
                    "removed_by": hex_encode(&existing.removed_by),
                })
                .to_string(),
            );
        }
        let verdict = match (load_person(&store, &requester), load_person(&store, &target)) {
            (Ok(actor), Ok(person)) => crate::policy::family::remove(&actor, &person),
            (Err(r), _) | (_, Err(r)) => return r,
        };
        if let Err(r) = enforce("member removal", &requester, verdict) {
            return r;
        }
        match store.member_remove(&target, &requester, now) {
            Ok(r) => r,
            Err(e) => {
                family_remove_reject(&format!("store error: {e}"));
                return Response::json_error(500, "Store error");
            }
        }
    };
    // Membership is already dropped; retiring each affected
    // group's sessions keeps the removed member's devices out
    // of every later distribution.
    {
        let store = crate::store::lock_store(&state.store);
        for group_id in &affected_groups {
            trigger_group_rotation(&store, group_id, now);
        }
    }
    Response::json(
        200,
        json!({
            "status": "removed",
            "member_pubkey": hex_encode(&target),
            "removed_at": removal.removed_at,
            "removed_by": hex_encode(&removal.removed_by),
        })
        .to_string(),
    )
}

/// `GET /family/neighborhoods` — the neighborhoods the caller is in
/// through this family: `dataset` is each one's name on this box.
/// Families join neighborhoods and people belong to families, so a
/// phone asks its family's box here and keeps no list of its own.
///
/// The family holds the references; the neighborhood each one names
/// says whether the family is in it. It is listed for everyone who lives
/// in the family (`status` `active`). One the family accepted
/// that has not opened yet is `waiting`, and only the founder, who
/// accepted, sees it.
pub(crate) fn handle_family_neighborhoods(
    state: &ApiState,
    request: &Request,
    on_box: Option<&DatasetRouter>,
) -> Response {
    let requester = match authenticate_enrolled(state, request, "family neighborhoods") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let here = on_box.map(DatasetRouter::current_neighborhoods).unwrap_or_default();
    let own = {
        let store = crate::store::lock_store(&state.store);
        store
            .member_role_founders_pubkey()
            .and_then(|founder| {
                // Helpers have no place in the neighborhoods.
                let lives_here = store.family_people()?.iter().any(|p| p.member_pubkey == requester);
                Ok((founder, store.family_neighborhoods_list()?, lives_here))
            })
    };
    let (founder, joined, lives_here) = match own {
        Ok((Some(founder), joined, lives_here)) => (founder, joined, lives_here),
        Ok((None, ..)) => return Response::json(200, json!({ "neighborhoods": [] }).to_string()),
        Err(e) => return family_neighborhoods_store_error(e),
    };
    let mut neighborhoods = Vec::new();
    for (dataset, hood) in here {
        let read = {
            let store = crate::store::lock_store(&hood.store);
            store.neighborhood_identity().and_then(|held| {
                let family = store.neighborhood_member_get(&founder)?;
                Ok((held, family))
            })
        };
        let (held, family) = match read {
            Ok((Some(held), family)) => (held, family),
            Ok((None, _)) => continue,
            Err(e) => return family_neighborhoods_store_error(e),
        };
        if !joined.contains(&held) {
            continue;
        }
        let status = match family.as_ref().map(|row| row.status.as_str()) {
            Some("active") if lives_here => "active",
            None | Some("pending") if requester == founder => "waiting",
            _ => continue,
        };
        neighborhoods.push(json!({ "dataset": dataset, "name": held.name, "status": status }));
    }
    Response::json(200, json!({ "neighborhoods": neighborhoods }).to_string())
}

/// Never answered as an empty list: a phone would forget them all.
fn family_neighborhoods_store_error(e: crate::store::Error) -> Response {
    eprintln!("api family-neighborhoods: store error: {e}");
    Response::json_error(500, "Store error")
}
