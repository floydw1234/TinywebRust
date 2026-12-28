//! `/family/remote-add` and `/enroll/remote-*`.

use serde_json::json;
use prost::Message as _;

use crate::api::{ApiState, json_body, json_hex_32};
use crate::api::datasets::dataset_founder_pubkey;
use crate::api::http::{Request, Response};
use crate::api::auth::{authenticate_enrolled, enforce, load_person};
use crate::store::now_epoch;
use crate::enroll::routes::{
    ENROLL_BEGIN_DISPLAY_NAME_MAX_LEN, enroll_info, enroll_key_prefix, enroll_kind_byte,
    enroll_prefix, enroll_role_byte, generate_pairing_code, is_valid_invite_id,
    PAIRING_CODE_TTL_SECONDS, parse_enroll_member_role,
};
use crate::sync::hex_decode;
use crate::proto::DeviceCertificate;
use crate::hex_encode;

pub const REMOTE_INVITE_TTL_SECONDS: u64 = 24 * 60 * 60;

pub const REMOTE_ENROLLMENTS_PER_DAY_MAX: usize = 3;

/// Wrong-words redemption attempts that burn an invite.
pub const REMOTE_INVITE_MAX_FAILED_ATTEMPTS: u32 = 5;

fn remote_reject(context: &str, reason: &str) {
    eprintln!("remote: rejected {context}: {reason}");
}

/// Household (dataset) id bound into remote invites: this
/// dataset's founder member pubkey hex (unique per household,
/// served by `GET /datasets`), or `"unfounded"` before setup.
fn remote_household_id(state: &ApiState) -> String {
    dataset_founder_pubkey(state).unwrap_or_else(|| "unfounded".to_string())
}

fn remote_invite_json(invite: &crate::remoteinvites::tables::RemoteInvite) -> serde_json::Value {
    json!({
        "invite_id": invite.invite_id,
        "issuer": hex_encode(&invite.issuer),
        "role": invite.role.as_str(),
        "sponsor": hex_encode(&invite.sponsor),
        "membership_kind": invite.membership_kind.as_str(),
        "household_id": invite.household_id,
        "expires_at": invite.expires_at,
        "created_at": invite.created_at,
        "signature": hex_encode(&invite.signature),
        "sealed_payload": invite.sealed_payload,
        "failed_attempts": invite.failed_attempts,
        "failed_attempts_max": REMOTE_INVITE_MAX_FAILED_ATTEMPTS,
        "status": invite.status,
        "used_at": invite.used_at,
    })
}

fn remote_add_json(s: &crate::monitoring::tables::MonitoringSetting) -> serde_json::Value {
    json!({
        "enabled": s.enabled,
        "set_by": s.set_by.map(|k| hex_encode(&k)),
        "updated_at": s.updated_at,
    })
}

/// `PUT /family/remote-add` — founder exactly (not super_user)
/// flips the remote-add switch, mirroring `PUT /family/monitoring`.
pub(crate) fn handle_family_remote_add_put(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate_enrolled(state, request, "remote-add put") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let store = crate::store::lock_store(&state.store);
    let verdict = match load_person(&store, &requester) {
        Ok(actor) => crate::policy::family::change_remote_add(&actor),
        Err(r) => return r,
    };
    if let Err(r) = enforce("remote-add switch", &requester, verdict) {
        return r;
    }
    let Some(body) = json_body(request) else {
        remote_reject("switch", "body is not valid JSON");
        return Response::json_error(400, "Invalid JSON body");
    };
    let Some(enabled) = body.get("enabled").and_then(|v| v.as_bool()) else {
        remote_reject("switch", "missing or invalid enabled");
        return Response::json_error(400, "Missing or invalid enabled");
    };
    let now = now_epoch();
    if store.remote_add_set(enabled, &requester, now).is_err() {
        return Response::json_error(500, "Store error");
    }
    Response::json(200, remote_add_json(&crate::monitoring::tables::MonitoringSetting {
        enabled, set_by: Some(requester), updated_at: now,
    }).to_string())
}

/// `GET /family/remote-add` — any enrolled member reads the switch.
pub(crate) fn handle_family_remote_add_get(state: &ApiState, request: &Request) -> Response {
    use crate::policy::{allowed, family};
    let requester = match authenticate_enrolled(state, request, "remote-add get") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let store = crate::store::lock_store(&state.store);
    let viewer = match load_person(&store, &requester) {
        Ok(p) => p,
        Err(r) => return r,
    };
    match store.remote_add_get() {
        Ok(s) => {
            let mut body = remote_add_json(&s);
            body["capabilities"] = json!({ "can_change": allowed(family::change_remote_add(&viewer)), "can_invite": allowed(family::issue_remote_invite(&viewer)) });
            Response::json(200, body.to_string())
        }
        Err(_) => Response::json_error(500, "Store error"),
    }
}

/// `POST /enroll/remote-invite` — the founder issues a single-use
/// remote invite (UX revision 2). Signed TWREQUEST by the founder;
/// the body also carries the founder member signature over
/// `identity::remote_invite_digest`. Body: `invite_id` (32 hex),
/// `role` (default `user`), `membership_kind` (default
/// `resident`), `fledgling_sponsor_member_pubkey` (only for a
/// fledgling invite; other roles are sponsored by the founder),
/// `expires_at` (within 24 hours), `verifier_hash` (64 hex, hash
/// of the word key — never the words), `sealed_payload` (the
/// ciphertext carried in the invite link), `signature` (hex),
/// optional `household_id` (must match). No joiner key is bound;
/// the joiner's key is bound at redemption.
pub(crate) fn handle_remote_invite_issue(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate_enrolled(state, request, "remote-invite issue") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let Some(body) = json_body(request) else {
        remote_reject("invite issue", "body is not valid JSON");
        return Response::json_error(400, "Invalid JSON body");
    };
    let now = now_epoch();
    let household_id = remote_household_id(state);
    let store = crate::store::lock_store(&state.store);
    let verdict = match load_person(&store, &requester) {
        Ok(actor) => crate::policy::family::issue_remote_invite(&actor),
        Err(r) => return r,
    };
    if let Err(r) = enforce("remote invite issue", &requester, verdict) {
        return r;
    }
    match store.remote_add_enabled() {
        Ok(true) => {}
        Ok(false) => {
            remote_reject("invite issue", "remote-add switch is OFF");
            return Response::json_error(403, "Remote add is disabled");
        }
        Err(e) => {
            remote_reject("invite issue", &format!("store error reading remote-add switch: {e}"));
            return Response::json_error(500, "Store error");
        }
    }
    let Some(invite_id) = body.get("invite_id").and_then(|v| v.as_str()).filter(|s| is_valid_invite_id(s)) else {
        remote_reject("invite issue", "missing or invalid invite_id");
        return Response::json_error(400, "Missing or invalid invite_id");
    };
    let invite_id = invite_id.to_string();
    if let Some(claimed) = body.get("household_id").and_then(|v| v.as_str()) {
        if claimed != household_id {
            remote_reject("invite issue", "household_id does not match this household");
            return Response::json_error(400, "household_id does not match this household");
        }
    }
    let enroll_role = match parse_enroll_member_role(&body) {
        Ok(v) => v,
        Err(reason) => {
            remote_reject("invite issue", reason);
            return Response::json_error(400, reason);
        }
    };
    if enroll_role.role == crate::family::tables::HouseholdMemberRole::Founder {
        remote_reject("invite issue", "founder cannot be invited");
        return Response::json_error(400, "Invalid role");
    }
    let Some(expires_at) = body.get("expires_at").and_then(|v| v.as_u64()) else {
        remote_reject("invite issue", "missing or invalid expires_at");
        return Response::json_error(400, "Missing or invalid expires_at");
    };
    if expires_at <= now || expires_at > now + REMOTE_INVITE_TTL_SECONDS + 60 {
        remote_reject("invite issue", "expires_at outside the 24 hour invite lifetime");
        return Response::json_error(400, "Invite expiry must be within 24 hours");
    }
    let Some(verifier_hash) = body
        .get("verifier_hash")
        .and_then(|v| v.as_str())
        .and_then(hex_decode)
        .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
    else {
        remote_reject("invite issue", "missing or invalid verifier_hash");
        return Response::json_error(400, "Missing or invalid verifier_hash");
    };
    let Some(sealed_payload) = body
        .get("sealed_payload")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty() && s.len() <= 8192)
    else {
        remote_reject("invite issue", "missing or invalid sealed_payload");
        return Response::json_error(400, "Missing or invalid sealed_payload");
    };
    let sealed_payload = sealed_payload.to_string();
    let Some(signature) = body.get("signature").and_then(|v| v.as_str()).and_then(hex_decode).filter(|s| s.len() == 64) else {
        remote_reject("invite issue", "missing or invalid signature");
        return Response::json_error(400, "Missing or invalid signature");
    };
    match store.remote_invite_outstanding(now) {
        Ok(Some(_)) => {
            remote_reject("invite issue", "an invite is already outstanding");
            return Response::json_error(409, "A remote invite is already outstanding");
        }
        Ok(None) => {}
        Err(_) => return Response::json_error(500, "Store error"),
    }
    if store.remote_invite_get(&invite_id).ok().flatten().is_some() {
        remote_reject("invite issue", "invite_id already exists");
        return Response::json_error(409, "Invite already exists");
    }
    match store.remote_invite_used_count_since(now.saturating_sub(24 * 60 * 60)) {
        Ok(n) if n >= REMOTE_ENROLLMENTS_PER_DAY_MAX => {
            remote_reject("invite issue", "daily remote enrollment cap reached");
            return Response::json_error(429, "Daily remote enrollment cap reached");
        }
        Ok(_) => {}
        Err(_) => return Response::json_error(500, "Store error"),
    }
    let Some(invite_bytes) = hex_decode(&invite_id).and_then(|b| <[u8; 16]>::try_from(b.as_slice()).ok()) else {
        remote_reject("invite issue", "invite_id is not 16 bytes");
        return Response::json_error(400, "Missing or invalid invite_id");
    };
    // Sponsor: the fledgling sponsor the founder picked (must be
    // enrolled), or the issuing founder for other roles.
    let sponsor = match enroll_role.fledgling_sponsor_member_pubkey {
        Some(s) => {
            match store.user_exists(&s) {
                Ok(true) => {}
                Ok(false) => {
                    remote_reject("invite issue", "fledgling sponsor is not enrolled");
                    return Response::json_error(400, "Fledgling sponsor is not an enrolled member");
                }
                Err(e) => {
                    remote_reject("invite issue", &format!("store error reading sponsor: {e}"));
                    return Response::json_error(500, "Store error");
                }
            }
            s
        }
        None => requester,
    };
    if crate::identity::verify_remote_invite(
        &requester, &invite_bytes, enroll_role_byte(enroll_role.role),
        &sponsor, enroll_kind_byte(enroll_role.membership_kind), &household_id, expires_at, &verifier_hash, &signature,
    ).is_err() {
        remote_reject("invite issue", "invite signature rejected");
        return Response::json_error(401, "Invalid invite signature");
    }
    let invite = crate::remoteinvites::tables::RemoteInvite {
        invite_id: invite_id.clone(),
        issuer: requester,
        role: enroll_role.role,
        sponsor,
        membership_kind: enroll_role.membership_kind,
        household_id: household_id.clone(),
        expires_at,
        created_at: now,
        signature,
        verifier_hash,
        sealed_payload,
        failed_attempts: 0,
        status: "pending".to_string(),
        used_at: None,
    };
    if store.remote_invite_create(&invite).is_err() {
        return Response::json_error(500, "Store error");
    }
    enroll_info(&format!("remote invite issued founder={} sponsor={} invite={} expires_at={expires_at}", enroll_key_prefix(&requester), enroll_key_prefix(&sponsor), enroll_prefix(&invite_id)));
    Response::json(200, remote_invite_json(&invite).to_string())
}

/// `POST /enroll/remote-invite/cancel` — the founder cancels the
/// outstanding invite. Body: `invite_id` (32 hex).
pub(crate) fn handle_remote_invite_cancel(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate_enrolled(state, request, "remote-invite cancel") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let Some(body) = json_body(request) else {
        remote_reject("invite cancel", "body is not valid JSON");
        return Response::json_error(400, "Invalid JSON body");
    };
    let store = crate::store::lock_store(&state.store);
    let verdict = match load_person(&store, &requester) {
        Ok(actor) => crate::policy::family::cancel_remote_invite(&actor),
        Err(r) => return r,
    };
    if let Err(r) = enforce("remote invite cancel", &requester, verdict) {
        return r;
    }
    let Some(invite_id) = body.get("invite_id").and_then(|v| v.as_str()).filter(|s| is_valid_invite_id(s)) else {
        remote_reject("invite cancel", "missing or invalid invite_id");
        return Response::json_error(400, "Missing or invalid invite_id");
    };
    match store.remote_invite_get(invite_id) {
        Ok(Some(_)) => {}
        Ok(None) => {
            remote_reject("invite cancel", "unknown remote invite");
            return Response::json_error(404, "Unknown remote invite");
        }
        Err(_) => return Response::json_error(500, "Store error"),
    }
    match store.remote_invite_cancel(invite_id) {
        Ok(true) => {
            enroll_info(&format!("remote invite cancelled founder={} invite={}", enroll_key_prefix(&requester), enroll_prefix(invite_id)));
            Response::json(200, json!({"status": "cancelled", "invite_id": invite_id}).to_string())
        }
        Ok(false) => {
            remote_reject("invite cancel", "remote invite is not pending");
            Response::json_error(400, "Remote invite is not pending")
        }
        Err(_) => Response::json_error(500, "Store error"),
    }
}

/// `POST /enroll/remote-redeem` — the joiner redeems a remote
/// invite with the word key derived from the 3 invite words and
/// is enrolled automatically (no founder approval step). Body:
/// `invite_id`, `word_key` (64 hex), `member_pubkey`,
/// `device_pubkey`, `display_name`, `device_cert` (as in
/// `/enroll/begin`). The joiner's key is bound here, at
/// redemption. Refusals are logged and returned plainly; a wrong
/// word key counts toward burning the invite after
/// [`REMOTE_INVITE_MAX_FAILED_ATTEMPTS`] failures.
pub(crate) fn handle_remote_redeem(state: &ApiState, request: &Request) -> Response {
    if let Err(r) = state.open_doors.enter(crate::api::intake::OpenDoor::InviteWords, request, now_epoch()) {
        return r;
    }
    let now = now_epoch();
    let Some(body) = json_body(request) else {
        remote_reject("redeem", "body is not valid JSON");
        return Response::json_error(400, "Invalid JSON body");
    };
    let Some(invite_id) = body.get("invite_id").and_then(|v| v.as_str()).filter(|s| is_valid_invite_id(s)) else {
        remote_reject("redeem", "missing or invalid invite_id");
        return Response::json_error(400, "Missing or invalid invite_id");
    };
    let invite_id = invite_id.to_string();
    let context = format!("redeem invite={}", enroll_prefix(&invite_id));
    let Some(word_key) = body
        .get("word_key")
        .and_then(|v| v.as_str())
        .and_then(hex_decode)
        .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
    else {
        remote_reject(&context, "missing or invalid word_key");
        return Response::json_error(400, "Missing or invalid word_key");
    };
    let Some(member_pubkey) = json_hex_32(&body, "member_pubkey") else {
        remote_reject(&context, "missing or invalid member_pubkey");
        return Response::json_error(400, "Missing or invalid member_pubkey");
    };
    let Some(device_pubkey) = json_hex_32(&body, "device_pubkey") else {
        remote_reject(&context, "missing or invalid device_pubkey");
        return Response::json_error(400, "Missing or invalid device_pubkey");
    };
    let display_name = body
        .get("display_name")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let display_name = if display_name.is_empty() { "Member".to_string() } else { display_name };
    if display_name.chars().count() > ENROLL_BEGIN_DISPLAY_NAME_MAX_LEN {
        remote_reject(&context, "display_name is too long");
        return Response::json_error(400, "display_name is too long");
    }
    let Some(cert_hex) = body.get("device_cert").and_then(|v| v.as_str()) else {
        remote_reject(&context, "missing device_cert");
        return Response::json_error(400, "Missing device_cert");
    };
    let Some(cert_bytes) = hex_decode(cert_hex) else {
        remote_reject(&context, "device_cert is not hex");
        return Response::json_error(400, "Invalid device_cert");
    };
    let cert = match DeviceCertificate::decode(cert_bytes.as_slice()) {
        Ok(c) => c,
        Err(_) => {
            remote_reject(&context, "device_cert does not decode");
            return Response::json_error(400, "Invalid device certificate");
        }
    };
    if cert.member_pubkey != member_pubkey[..] || cert.device_pubkey != device_pubkey[..] {
        remote_reject(&context, "device certificate names different keys than the request");
        return Response::json_error(400, "Device certificate does not match member/device pubkey");
    }
    // Compute before locking the store: the helper locks it itself.
    let household_id = remote_household_id(state);
    let store = crate::store::lock_store(&state.store);
    match store.remote_add_enabled() {
        Ok(true) => {}
        Ok(false) => {
            remote_reject(&context, "remote enrollment refused: remote-add switch is OFF");
            return Response::json_error(403, "Remote add is disabled");
        }
        Err(e) => {
            remote_reject(&context, &format!("store error reading remote-add switch: {e}"));
            return Response::json_error(500, "Store error");
        }
    }
    let invite = match store.remote_invite_get(&invite_id) {
        Ok(Some(inv)) => inv,
        Ok(None) => {
            remote_reject(&context, "unknown remote invite");
            return Response::json_error(404, "Unknown remote invite");
        }
        Err(_) => return Response::json_error(500, "Internal error"),
    };
    match invite.status.as_str() {
        "used" => {
            remote_reject(&context, "remote invite already used");
            return Response::json_error(400, "Remote invite already used");
        }
        "cancelled" => {
            remote_reject(&context, "remote invite cancelled");
            return Response::json_error(400, "Remote invite cancelled");
        }
        "burned" => {
            remote_reject(&context, "remote invite burned after failed attempts");
            return Response::json_error(400, "Remote invite burned after too many failed attempts; ask the founder to reissue");
        }
        _ => {}
    }
    if invite.status == "expired" || now >= invite.expires_at {
        let _ = store.remote_invite_mark_expired(&invite_id);
        remote_reject(&context, "remote invite expired");
        return Response::json_error(400, "Remote invite expired");
    }
    if crate::identity::remote_invite_verifier_hash(&word_key) != invite.verifier_hash {
        match store.remote_invite_record_failed_attempt(&invite_id, REMOTE_INVITE_MAX_FAILED_ATTEMPTS) {
            Ok((count, burned)) => {
                if burned {
                    remote_reject(&context, "wrong invite words: invite burned after 5 failed attempts");
                    return Response::json_error(401, "Wrong invite words. This invite has been burned after 5 failed attempts; ask the founder to reissue.");
                }
                remote_reject(&context, &format!("wrong invite words (failed attempt {count} of {REMOTE_INVITE_MAX_FAILED_ATTEMPTS})"));
                return Response::json_error(401, &format!("Wrong invite words (failed attempt {count} of {REMOTE_INVITE_MAX_FAILED_ATTEMPTS})."));
            }
            Err(_) => return Response::json_error(500, "Internal error"),
        }
    }
    if invite.household_id != household_id {
        remote_reject(&context, "remote invite household does not match");
        return Response::json_error(403, "Remote invite is for a different household");
    }
    match store.remote_invite_used_count_since(now.saturating_sub(24 * 60 * 60)) {
        Ok(n) if n >= REMOTE_ENROLLMENTS_PER_DAY_MAX => {
            remote_reject(&context, "daily remote enrollment cap reached");
            return Response::json_error(429, "Daily remote enrollment cap reached");
        }
        Ok(_) => {}
        Err(_) => return Response::json_error(500, "Internal error"),
    }
    let Some(invite_bytes) = hex_decode(&invite_id).and_then(|b| <[u8; 16]>::try_from(b.as_slice()).ok()) else {
        return Response::json_error(400, "Missing or invalid invite_id");
    };
    if crate::identity::verify_remote_invite(
        &invite.issuer, &invite_bytes, enroll_role_byte(invite.role),
        &invite.sponsor, enroll_kind_byte(invite.membership_kind), &invite.household_id, invite.expires_at, &invite.verifier_hash, &invite.signature,
    ).is_err() {
        remote_reject(&context, "remote invite signature rejected at redemption");
        return Response::json_error(401, "Invalid remote invite signature");
    }
    if invite.role == crate::family::tables::HouseholdMemberRole::Fledgling {
        match store.user_exists(&invite.sponsor) {
            Ok(true) => {}
            Ok(false) => {
                remote_reject(&context, "remote invite fledgling sponsor is not enrolled");
                return Response::json_error(400, "Fledgling sponsor is not an enrolled member");
            }
            Err(e) => {
                remote_reject(&context, &format!("store error reading sponsor: {e}"));
                return Response::json_error(500, "Store error");
            }
        }
    }
    match store.device_is_trusted(&member_pubkey, &device_pubkey, now) {
        Ok(true) => {
            remote_reject(&context, "device is already enrolled");
            return Response::json_error(400, "Device already enrolled");
        }
        Ok(false) => {}
        Err(_) => return Response::json_error(500, "Internal error"),
    }
    // Bind the joiner's key now: open a pairing for this joiner and
    // complete it in the same request, consuming the invite and
    // marking the member remote-added atomically.
    let Some((code, code_hash)) = generate_pairing_code() else {
        remote_reject(&context, "failed to generate pairing code");
        return Response::json_error(500, "Internal error");
    };
    let _ = code;
    let is_fledgling = invite.role == crate::family::tables::HouseholdMemberRole::Fledgling;
    if let Err(e) = store.pairing_create(
        &code_hash,
        &cert,
        &display_name,
        now,
        now + PAIRING_CODE_TTL_SECONDS,
        None,
        is_fledgling,
        if is_fledgling { Some(&invite.sponsor) } else { None },
    ) {
        remote_reject(&context, &format!("pairing not created: {e}"));
        return Response::json_error(400, "Device certificate rejected");
    }
    let enroll_role = crate::enroll::tables::EnrollMemberRole {
        role: invite.role,
        membership_kind: invite.membership_kind,
        fledgling_sponsor_member_pubkey: if is_fledgling { Some(invite.sponsor) } else { None },
    };
    let approval = crate::enroll::tables::PairingApproval {
        approver_kind: "remote_invite".to_string(),
        approver_member_pubkey: Some(invite.issuer),
        approver_device_pubkey: None,
        approval_signature: invite.signature.clone(),
        approval_timestamp: invite.created_at,
    };
    match store.pairing_complete_remote(&code_hash, &approval, enroll_role, now, &invite.invite_id) {
        Ok(crate::enroll::tables::PairingCompleteOutcome::Completed) => {
            enroll_info(&format!("remote redeem enrolled member={} device={} invite={} role={}", enroll_key_prefix(&member_pubkey), enroll_key_prefix(&device_pubkey), enroll_prefix(&invite_id), invite.role.as_str()));
            // They are in, whatever this read answers: a failure here must
            // not make the used-up invite look refused.
            let parents_read_chats = match crate::visibility::oversight::newcomer_is_told(&store, &member_pubkey) {
                Ok(told) => json!(told),
                Err(e) => {
                    enroll_info(&format!("remote redeem could not read monitoring: {e}"));
                    serde_json::Value::Null
                }
            };
            Response::json(200, json!({
                "parents_read_chats": parents_read_chats,
                "status": "enrolled",
                "member_pubkey": hex_encode(&member_pubkey),
                "device_pubkey": hex_encode(&device_pubkey),
                "role": invite.role.as_str(),
                "membership_kind": invite.membership_kind.as_str(),
                "sponsor": hex_encode(&invite.sponsor),
                "household_id": invite.household_id,
                "remote": true,
                "remote_added": true,
            }).to_string())
        }
        Ok(crate::enroll::tables::PairingCompleteOutcome::AlreadyUsed) => {
            remote_reject(&context, "remote invite already used");
            Response::json_error(400, "Remote invite already used")
        }
        Ok(crate::enroll::tables::PairingCompleteOutcome::Expired) => {
            remote_reject(&context, "remote invite expired");
            Response::json_error(400, "Remote invite expired")
        }
        Ok(crate::enroll::tables::PairingCompleteOutcome::UnknownCode) => {
            remote_reject(&context, "pairing vanished before completion");
            Response::json_error(404, "Unknown pairing code")
        }
        Err(e) => {
            remote_reject(&context, &format!("remote enrollment completion failed: {e}"));
            Response::json_error(400, "Enrollment could not be completed")
        }
    }
}

/// `GET /enroll/remote-invite` — admins see the outstanding invite
/// and the remote-add state (bench founder view).
pub(crate) fn handle_remote_invite_get(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate_enrolled(state, request, "remote-invite get") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let now = now_epoch();
    let store = crate::store::lock_store(&state.store);
    let verdict = match load_person(&store, &requester) {
        Ok(actor) => crate::policy::family::view_remote_invites(&actor),
        Err(r) => return r,
    };
    if let Err(r) = enforce("remote invite view", &requester, verdict) {
        return r;
    }
    let outstanding = store.remote_invite_outstanding(now).ok().flatten();
    let used_today = store.remote_invite_used_count_since(now.saturating_sub(24 * 60 * 60)).unwrap_or(0);
    let enabled = match store.remote_add_enabled() {
        Ok(v) => v,
        Err(e) => {
            remote_reject("invite get", &format!("store error reading remote-add switch: {e}"));
            return Response::json_error(500, "Store error");
        }
    };
    let household_id = match store.member_role_founders_pubkey() {
        Ok(Some(pk)) => hex_encode(&pk),
        Ok(None) => "unfounded".to_string(),
        Err(e) => {
            remote_reject("invite get", &format!("store error reading household founder: {e}"));
            return Response::json_error(500, "Store error");
        }
    };
    Response::json(200, json!({
        "invite": outstanding.as_ref().map(remote_invite_json),
        "remote_add_enabled": enabled,
        "remote_used_last_24h": used_today,
        "remote_per_day_max": REMOTE_ENROLLMENTS_PER_DAY_MAX,
        "household_id": household_id,
    }).to_string())
}
