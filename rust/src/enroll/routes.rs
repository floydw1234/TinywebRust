//! `/enroll/*`.

use serde_json::json;
use std::sync::Mutex;
use sha2::{Digest, Sha256};
use prost::Message as _;

use crate::store::{now_epoch, PUBKEY_SIZE, Store};
use crate::hex_encode;
use crate::sync::{hex_decode, hex_decode_32};
use crate::api::http::{Request, Response};
use crate::api::{ApiState, json_body, json_hex_32, tls_pin_field};
use crate::proto::DeviceCertificate;
use crate::api::auth::{
    enforce, load_person, REQUEST_FUTURE_SKEW, REQUEST_TIMESTAMP_WINDOW, RequestAuthResult,
    validate_request_auth_at,
};
use crate::enroll::tables::PairingRecord;

/// Maximum `display_name` length on unauthenticated `/enroll/begin`.
pub const ENROLL_BEGIN_DISPLAY_NAME_MAX_LEN: usize = 128;

/// Global cap on still-pending pairing rows.
pub const ENROLL_BEGIN_PENDING_GLOBAL_MAX: usize = 500;

/// Per-joining-member cap on concurrent pending pairings.
pub const ENROLL_BEGIN_PENDING_PER_MEMBER_MAX: usize = 8;

/// Minimum seconds between `/enroll/begin` for the same member+device.
pub const ENROLL_BEGIN_MIN_INTERVAL_SECONDS: u64 = 10;

/// Throttles repeated unauthenticated enrollment begins from one pair.
#[derive(Debug)]
pub struct EnrollBeginThrottle {
    last_begin: Mutex<std::collections::HashMap<([u8; PUBKEY_SIZE], [u8; PUBKEY_SIZE]), u64>>,
}

impl EnrollBeginThrottle {
    pub fn new() -> Self {
        EnrollBeginThrottle {
            last_begin: Mutex::new(std::collections::HashMap::new()),
        }
    }

    /// Returns `false` when the pair began too recently.
    pub fn allow(&self, member: &[u8; PUBKEY_SIZE], device: &[u8; PUBKEY_SIZE], now: u64) -> bool {
        let key = (*member, *device);
        let mut guard = self.last_begin.lock().unwrap();
        guard.retain(|_, ts| now.saturating_sub(*ts) <= ENROLL_BEGIN_MIN_INTERVAL_SECONDS * 10);
        if let Some(prev) = guard.get(&key) {
            if now.saturating_sub(*prev) < ENROLL_BEGIN_MIN_INTERVAL_SECONDS {
                return false;
            }
        }
        guard.insert(key, now);
        true
    }
}

/// Pairing code lifetime: single-use, ~10 minutes (DESIGN.md
/// §3.2, the same TTL tinywebStack chose for its app codes).
pub const PAIRING_CODE_TTL_SECONDS: u64 = 600;

/// Pairing code entropy: 128 random bits, hex-encoded for the
/// link/QR the joining device shows the parent.
pub const PAIRING_CODE_BYTES: usize = 16;

/// Presence challenge lifetime: single-use, 2 minutes.
pub const PRESENCE_CHALLENGE_TTL_SECONDS: u64 = 120;

/// Presence nonce entropy: 32 random bytes.
pub const PRESENCE_NONCE_BYTES: usize = 32;

/// A fresh pairing code and the hash the store keys it by. The
/// code itself is returned to the joining device exactly once
/// (in the begin response) and never stored or logged.
pub(crate) fn generate_pairing_code() -> Option<(String, [u8; PUBKEY_SIZE])> {
    let mut raw = [0u8; PAIRING_CODE_BYTES];
    getrandom::getrandom(&mut raw).ok()?;
    let code = hex_encode(&raw);
    let hash: [u8; PUBKEY_SIZE] = Sha256::digest(code.as_bytes()).into();
    Some((code, hash))
}

/// The store lookup hash for a presented code. Codes are
/// case-insensitive hex; surrounding whitespace is ignored.
pub(crate) fn pairing_code_hash(code: &str) -> [u8; PUBKEY_SIZE] {
    let normalized = code.trim().to_ascii_lowercase();
    Sha256::digest(normalized.as_bytes()).into()
}

fn enroll_reject(context: &str, reason: &str) {
    eprintln!("enroll: rejected {context}: {reason}");
}

pub(crate) fn enroll_info(message: &str) {
    eprintln!("enroll: {message}");
}

/// Parse a `code_hash` identifier: exactly 64 lowercase hex
/// chars (32 bytes). Uppercase, wrong length, or non-hex is
/// malformed.
fn parse_code_hash(value: &serde_json::Value) -> Option<[u8; PUBKEY_SIZE]> {
    let s = value.as_str()?;
    if s.len() != 64
        || !s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    hex_decode_32(s)
}

/// Resolve which pending enrollment a request body identifies:
/// exactly one of `code` (the raw pairing code; `pairing_code`
/// accepted as an alias when `allow_alias`) or `code_hash`
/// (64 lowercase hex of the stored pairing code hash). Returns
/// the lookup hash and the identifying form (`by-code` /
/// `by-code_hash`) for logging. Both or neither, and a malformed
/// `code_hash`, are a 400 in the endpoint's usual style.
fn resolve_pending_code_hash(
    body: &serde_json::Value,
    context: &str,
    allow_alias: bool,
) -> Result<([u8; PUBKEY_SIZE], &'static str), Response> {
    let code_value = body.get("code").or_else(|| {
        if allow_alias {
            body.get("pairing_code")
        } else {
            None
        }
    });
    let hash_value = body.get("code_hash");
    let has_code = matches!(code_value, Some(v) if !v.is_null());
    let has_hash = matches!(hash_value, Some(v) if !v.is_null());
    if has_code == has_hash {
        enroll_reject(context, "provide exactly one of code or code_hash");
        return Err(Response::json_error(
            400,
            "Provide exactly one of code or code_hash",
        ));
    }
    if has_hash {
        let Some(code_hash) = hash_value.and_then(parse_code_hash) else {
            enroll_reject(context, "missing or invalid code_hash");
            return Err(Response::json_error(400, "Missing or invalid code_hash"));
        };
        Ok((code_hash, "by-code_hash"))
    } else {
        let Some(code) = code_value.and_then(|v| v.as_str()) else {
            enroll_reject(context, "missing pairing code");
            return Err(Response::json_error(400, "Missing pairing code"));
        };
        Ok((pairing_code_hash(code), "by-code"))
    }
}

/// First 8 hex chars of a code hash, for logs.
fn enroll_hash_prefix(code_hash: &[u8; PUBKEY_SIZE]) -> String {
    hex_encode(&code_hash[..4])
}

fn enroll_debug(message: &str) {
    static DEBUG: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    let enabled = *DEBUG.get_or_init(|| {
        std::env::var("TINYWEB_DEBUG")
            .map(|v| v.parse::<i64>().map(|n| n != 0).unwrap_or(false))
            .unwrap_or(false)
    });
    if enabled {
        eprintln!("enroll: debug {message}");
    }
}

/// First 8 hex chars of a member/device pubkey, for logs.
pub(crate) fn enroll_key_prefix(key: &[u8; PUBKEY_SIZE]) -> String {
    hex_encode(&key[..4])
}

/// First 8 chars of an identifier or code, for logs.
pub(crate) fn enroll_prefix(value: &str) -> String {
    value.trim().chars().take(8).collect()
}

/// Whether `s` is a valid invite id: 32 lowercase hex chars
/// (16 bytes).
/// Optional fledgling enrollment markers on begin/approve JSON.
/// When `is_fledgling` is true, `fledgling_sponsor_member_pubkey` is required.
fn parse_fledgling_marker(
    body: &serde_json::Value,
) -> std::result::Result<Option<(bool, Option<[u8; 32]>)>, &'static str> {
    match body.get("is_fledgling") {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::Bool(false)) => Ok(Some((false, None))),
        Some(serde_json::Value::Bool(true)) => {
            let sponsor = json_hex_32(body, "fledgling_sponsor_member_pubkey").ok_or(
                "missing or invalid fledgling_sponsor_member_pubkey",
            )?;
            Ok(Some((true, Some(sponsor))))
        }
        _ => Err("invalid is_fledgling"),
    }
}

pub(crate) fn parse_membership_kind(
    body: &serde_json::Value,
) -> std::result::Result<crate::family::tables::MembershipKind, &'static str> {
    use crate::family::tables::MembershipKind;
    match body.get("membership_kind") {
        None | Some(serde_json::Value::Null) => Ok(MembershipKind::Resident),
        Some(v) => match v.as_str() {
            Some("resident") => Ok(MembershipKind::Resident),
            Some("helper") => Ok(MembershipKind::Helper),
            _ => Err("invalid membership_kind"),
        },
    }
}

/// Optional role on enroll approve: `super_user`, `user`, or
/// `fledgling` (default `user`), plus `membership_kind`
/// (`resident` default, or `helper`). Legacy `is_fledgling` is
/// still accepted. Helper+fledgling is refused: helpers are
/// admins, fledglings are monitored kids.
pub(crate) fn parse_enroll_member_role(
    body: &serde_json::Value,
) -> std::result::Result<crate::enroll::tables::EnrollMemberRole, &'static str> {
    use crate::family::tables::MembershipKind;
    use crate::family::tables::HouseholdMemberRole;
    use crate::enroll::tables::EnrollMemberRole;
    let membership_kind = parse_membership_kind(body)?;
    let parsed = if let Some(text) = body.get("role").and_then(|v| v.as_str()) {
        match text {
            "super_user" => EnrollMemberRole {
                role: HouseholdMemberRole::SuperUser,
                membership_kind,
                fledgling_sponsor_member_pubkey: None,
            },
            "user" => EnrollMemberRole {
                role: HouseholdMemberRole::User,
                membership_kind,
                fledgling_sponsor_member_pubkey: None,
            },
            "fledgling" => {
                let sponsor = json_hex_32(body, "fledgling_sponsor_member_pubkey").ok_or(
                    "missing or invalid fledgling_sponsor_member_pubkey",
                )?;
                EnrollMemberRole {
                    role: HouseholdMemberRole::Fledgling,
                    membership_kind,
                    fledgling_sponsor_member_pubkey: Some(sponsor),
                }
            }
            _ => return Err("invalid role"),
        }
    } else {
        let fledgling_marker = parse_fledgling_marker(body)?;
        match fledgling_marker {
            None | Some((false, _)) => EnrollMemberRole {
                role: HouseholdMemberRole::User,
                membership_kind,
                fledgling_sponsor_member_pubkey: None,
            },
            Some((true, sponsor)) => {
                let sponsor =
                    sponsor.ok_or("missing or invalid fledgling_sponsor_member_pubkey")?;
                EnrollMemberRole {
                    role: HouseholdMemberRole::Fledgling,
                    membership_kind,
                    fledgling_sponsor_member_pubkey: Some(sponsor),
                }
            }
        }
    };
    if parsed.role == HouseholdMemberRole::Fledgling && parsed.membership_kind == MembershipKind::Helper {
        return Err("helper members cannot be fledglings");
    }
    Ok(parsed)
}

/// `approval_version` on an approve body: absent/`null`/`1` is the
/// legacy v1 digest, `2` binds role+sponsor, `3` also binds
/// `membership_kind`. Helper standing requires v3, because v1/v2
/// signatures do not cover the kind and must not grant it silently.
fn parse_approval_version(body: &serde_json::Value) -> std::result::Result<u64, &'static str> {
    match body.get("approval_version") {
        None | Some(serde_json::Value::Null) => Ok(1),
        Some(v) => match v.as_u64() {
            Some(1) | Some(2) | Some(3) => Ok(v.as_u64().unwrap()),
            _ => Err("invalid approval_version"),
        },
    }
}

pub(crate) fn enroll_kind_byte(kind: crate::family::tables::MembershipKind) -> u8 {
    match kind {
        crate::family::tables::MembershipKind::Helper => crate::identity::ENROLL_KIND_BYTE_HELPER,
        crate::family::tables::MembershipKind::Resident => crate::identity::ENROLL_KIND_BYTE_RESIDENT,
    }
}

pub(crate) fn enroll_role_byte(role: crate::family::tables::HouseholdMemberRole) -> u8 {
    use crate::family::tables::HouseholdMemberRole;
    match role {
        HouseholdMemberRole::SuperUser => crate::identity::ENROLL_ROLE_BYTE_SUPER_USER,
        HouseholdMemberRole::Fledgling => crate::identity::ENROLL_ROLE_BYTE_FLEDGLING,
        // Founder is never enrolled via approve; it maps to the user
        // byte so a stray founder value cannot be signed into being.
        HouseholdMemberRole::User | HouseholdMemberRole::Founder => {
            crate::identity::ENROLL_ROLE_BYTE_USER
        }
    }
}

fn plain_user_enroll_role() -> crate::enroll::tables::EnrollMemberRole {
    crate::enroll::tables::EnrollMemberRole::plain_user()
}

pub(crate) fn is_valid_invite_id(s: &str) -> bool {
    s.len() == 32
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// `POST /enroll/begin` — the joining device opens a pairing.
/// Unauthenticated by design: the device has no credentials yet;
/// the pairing code it gets back is the capability, and nothing
/// is enrolled until an approver signs (see
/// [`handle_enroll_approve`]). Body (JSON): `member_pubkey`,
/// `device_pubkey`, `display_name`, and `device_cert` (hex of
/// the member-signed `DeviceCertificate` protobuf the device
/// made locally — its member key never leaves the device), plus
/// an optional `invite_id` (32 lowercase hex chars) the joiner
/// scanned from the parent's invite QR. The invite id is stored
/// on the pending enrollment for identification only; it is
/// never a capability and approving still requires the presence
/// proof and the parent's tap.
/// Replies `{status:"pending", code, expires_at, ...}`; the
/// device shows the code to the parent (typed or as a QR/link).
/// Nothing is enrolled until a parent approves with a valid
/// Bluetooth presence proof (see [`handle_enroll_approve`]).
pub(crate) fn handle_enroll_begin(state: &ApiState, request: &Request) -> Response {
    if let Err(r) = state.open_doors.enter(crate::api::intake::OpenDoor::Enroll, request, now_epoch()) {
        return r;
    }
    let now = now_epoch();
    let Some(body) = json_body(request) else {
        enroll_reject("begin", "body is not valid JSON");
        return Response::json_error(400, "Invalid JSON body");
    };
    let Some(member_pubkey) = json_hex_32(&body, "member_pubkey") else {
        enroll_reject("begin", "missing or invalid member_pubkey");
        return Response::json_error(400, "Missing or invalid member_pubkey");
    };
    let Some(device_pubkey) = json_hex_32(&body, "device_pubkey") else {
        enroll_reject(
            &format!("begin member={}", enroll_key_prefix(&member_pubkey)),
            "missing or invalid device_pubkey",
        );
        return Response::json_error(400, "Missing or invalid device_pubkey");
    };
    let context = format!(
        "begin member={} device={}",
        enroll_key_prefix(&member_pubkey),
        enroll_key_prefix(&device_pubkey)
    );
    let display_name = body
        .get("display_name")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let display_name = if display_name.is_empty() {
        "Member".to_string()
    } else {
        display_name
    };
    if display_name.chars().count() > ENROLL_BEGIN_DISPLAY_NAME_MAX_LEN {
        enroll_reject(&context, "display_name is too long");
        return Response::json_error(400, "display_name is too long");
    }
    let invite_id: Option<String> = match body.get("invite_id") {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(s)) if is_valid_invite_id(s) => Some(s.clone()),
        Some(_) => {
            enroll_reject(&context, "missing or invalid invite_id");
            return Response::json_error(400, "Missing or invalid invite_id");
        }
    };
    let fledgling_marker = match parse_fledgling_marker(&body) {
        Ok(v) => v,
        Err(reason) => {
            enroll_reject(&context, reason);
            return Response::json_error(400, reason);
        }
    };
    let (is_fledgling, fledgling_sponsor) = fledgling_marker.unwrap_or((false, None));
    let Some(cert_hex) = body.get("device_cert").and_then(|v| v.as_str()) else {
        enroll_reject(&context, "missing device_cert");
        return Response::json_error(400, "Missing device_cert");
    };
    let Some(cert_bytes) = hex_decode(cert_hex) else {
        enroll_reject(&context, "device_cert is not hex");
        return Response::json_error(400, "Invalid device_cert");
    };
    let cert = match DeviceCertificate::decode(cert_bytes.as_slice()) {
        Ok(c) => c,
        Err(_) => {
            enroll_reject(&context, "device_cert does not decode");
            return Response::json_error(400, "Invalid device certificate");
        }
    };
    if cert.member_pubkey != member_pubkey[..] || cert.device_pubkey != device_pubkey[..] {
        enroll_reject(
            &context,
            "device certificate names different keys than the request",
        );
        return Response::json_error(
            400,
            "Device certificate does not match member/device pubkey",
        );
    }
    let store = crate::store::lock_store(&state.store);
    match store.pairing_pending_count() {
        Ok(n) if n >= ENROLL_BEGIN_PENDING_GLOBAL_MAX => {
            enroll_reject(&context, "too many pending enrollments globally");
            return Response::json_error(503, "Too many pending enrollments");
        }
        Err(e) => {
            enroll_reject(&context, &format!("store error counting pending pairings: {e}"));
            return Response::json_error(500, "Internal error");
        }
        Ok(_) => {}
    }
    match store.pairing_pending_count_for_member(&member_pubkey) {
        Ok(n) if n >= ENROLL_BEGIN_PENDING_PER_MEMBER_MAX => {
            enroll_reject(&context, "too many pending enrollments for member");
            return Response::json_error(429, "Too many pending enrollments for this member");
        }
        Err(e) => {
            enroll_reject(&context, &format!("store error counting member pending pairings: {e}"));
            return Response::json_error(500, "Internal error");
        }
        Ok(_) => {}
    }
    match store.device_is_trusted(&member_pubkey, &device_pubkey, now) {
        Ok(true) => {
            enroll_reject(&context, "device is already enrolled");
            return Response::json_error(400, "Device already enrolled");
        }
        Ok(false) => {}
        Err(e) => {
            enroll_reject(&context, &format!("store error checking device: {e}"));
            return Response::json_error(500, "Internal error");
        }
    }
    if !state
        .enroll_begin_throttle
        .allow(&member_pubkey, &device_pubkey, now)
    {
        enroll_reject(&context, "enrollment begin rate limited");
        return Response::json_error(429, "Too many enrollment attempts; try again later");
    }
    let Some((code, code_hash)) = generate_pairing_code() else {
        enroll_reject(&context, "failed to generate pairing code");
        return Response::json_error(500, "Internal error");
    };
    let expires_at = now + PAIRING_CODE_TTL_SECONDS;
    if let Err(e) = store.pairing_create(
        &code_hash,
        &cert,
        &display_name,
        now,
        expires_at,
        invite_id.as_deref(),
        is_fledgling,
        fledgling_sponsor.as_ref(),
    ) {
        // The store verified the certificate before storing;
        // its rejection reason was logged by `identity`.
        enroll_reject(&context, &format!("pairing not created: {e}"));
        return Response::json_error(400, "Device certificate rejected");
    }
    enroll_info(&format!(
        "begin accepted display_name={display_name:?} member={} device={} code={} invite_id={} expires_at={expires_at}",
        enroll_key_prefix(&member_pubkey),
        enroll_key_prefix(&device_pubkey),
        enroll_prefix(&code),
        invite_id
            .as_deref()
            .map(|id| enroll_prefix(id))
            .unwrap_or_else(|| "none".to_string()),
    ));
    Response::json(
        200,
        json!({
            "status": "pending",
            "code": code,
            "expires_at": expires_at,
            "member_pubkey": hex_encode(&member_pubkey),
            "device_pubkey": hex_encode(&device_pubkey),
            "tls_cert_sha256": tls_pin_field(state),
        })
        .to_string(),
    )
}

/// `POST /enroll/presence-challenge` — an enrolled parent member
/// creates a Bluetooth presence challenge for a pending enrollment.
/// Signed (TWREQUEST, member key) and restricted to parent members
/// (the same standing as `POST /enroll/approve`'s parent path:
/// a registered member with at least one device on record).
/// Body (JSON): exactly one of `code` (the
/// pairing code; `pairing_code` accepted as an alias) or
/// `code_hash` (64 lowercase hex of the stored pairing code hash,
/// as listed by `GET /enroll/pending`). Creates a
/// 32-byte random nonce, stores only SHA-256 of it bound to the
/// enrollment's canonical id (`code_hash`, the pairing primary
/// key), single-use, 2-minute expiry; minting replaces any live
/// challenge for that enrollment. Replies
/// `{"nonce": "<hex>", "expires_at": <epoch seconds>}`.
pub(crate) fn handle_enroll_presence_challenge(state: &ApiState, request: &Request) -> Response {
    let now = now_epoch();
    let store = crate::store::lock_store(&state.store);
    let requester = match validate_request_auth_at(
        request,
        &store,
        &state.request_replay_cache,
        now,
    ) {
        Ok(k) => k,
        Err(e) => {
            enroll_reject(
                "presence-challenge",
                &format!("unauthenticated mint: {}", e.error_string()),
            );
            if matches!(e, RequestAuthResult::Error) {
                return Response::json_error(500, "Store error");
            }
            return Response::json_error(401, e.error_string());
        }
    };
    match store.may_approve_newcomer(&requester) {
        Ok(verdict) => {
            if let Err(r) = enforce("presence challenge", &requester, verdict) {
                return r;
            }
        }
        Err(e) => {
            enroll_reject(
                "presence-challenge",
                &format!("store error reading admin standing: {e}"),
            );
            return Response::json_error(500, "Store error");
        }
    }
    // The same device-trust rule `is_enrolled` applies,
    // propagated: a storage failure is a 500, never the
    // genuine no-trusted-device denial below.
    let has_trusted_device = match store.device_list(&requester) {
        Ok(devices) => {
            let mut trusted = false;
            for d in &devices {
                match store.device_is_trusted(&requester, &d.device_pubkey, now) {
                    Ok(true) => {
                        trusted = true;
                        break;
                    }
                    Ok(false) => {}
                    Err(e) => {
                        enroll_reject(
                            "presence-challenge",
                            &format!("store error checking device trust: {e}"),
                        );
                        return Response::json_error(500, "Store error");
                    }
                }
            }
            trusted
        }
        Err(e) => {
            enroll_reject(
                "presence-challenge",
                &format!("store error listing devices: {e}"),
            );
            return Response::json_error(500, "Store error");
        }
    };
    if !has_trusted_device {
        enroll_reject(
            "presence-challenge",
            &format!(
                "{} has no trusted device",
                enroll_key_prefix(&requester)
            ),
        );
        return Response::json_error(
            403,
            "Only enrolled parent members may create presence challenges",
        );
    }
    let Some(body) = json_body(request) else {
        enroll_reject("presence-challenge", "body is not valid JSON");
        return Response::json_error(400, "Invalid JSON body");
    };
    let (code_hash, id_form) =
        match resolve_pending_code_hash(&body, "presence-challenge", true) {
            Ok(v) => v,
            Err(resp) => return resp,
        };
    let record = match store.pairing_get(&code_hash) {
        Ok(Some(r)) => r,
        Ok(None) => {
            enroll_reject("presence-challenge", "unknown pairing code");
            return Response::json_error(404, "Unknown pairing code");
        }
        Err(e) => {
            enroll_reject(
                "presence-challenge",
                &format!("store error loading pairing: {e}"),
            );
            return Response::json_error(500, "Internal error");
        }
    };
    if record.status == "used" {
        enroll_reject("presence-challenge", "pairing code already used");
        return Response::json_error(400, "Pairing code already used");
    }
    if record.status == "expired" || now >= record.expires_at {
        if record.status == "pending" {
            let _ = store.pairing_mark_expired(&code_hash);
        }
        enroll_reject("presence-challenge", "pairing code expired");
        return Response::json_error(400, "Pairing code expired");
    }
    let mut nonce = [0u8; PRESENCE_NONCE_BYTES];
    if getrandom::getrandom(&mut nonce).is_err() {
        enroll_reject("presence-challenge", "failed to generate presence nonce");
        return Response::json_error(500, "Internal error");
    }
    let nonce_hash: [u8; 32] = Sha256::digest(nonce).into();
    let expires_at = now + PRESENCE_CHALLENGE_TTL_SECONDS;
    match store.presence_challenge_create(&code_hash, &nonce_hash, now, expires_at) {
        Ok(()) => {
            enroll_info(&format!(
                "presence-challenge issued requester={} form={id_form} code_hash={} member={} expires_at={expires_at}",
                enroll_key_prefix(&requester),
                enroll_hash_prefix(&code_hash),
                enroll_key_prefix(&record.member_pubkey),
            ));
            Response::json(
                200,
                json!({
                    "nonce": hex_encode(&nonce),
                    "expires_at": expires_at,
                })
                .to_string(),
            )
        }
        Err(e) => {
            enroll_reject(
                "presence-challenge",
                &format!("store error minting challenge: {e}"),
            );
            Response::json_error(500, "Internal error")
        }
    }
}

/// `POST /enroll/approve` — an approver completes a pairing.
/// Body (JSON): exactly one of `code` / `code_hash` (see
/// [`resolve_pending_code_hash`]), `timestamp`, `signature` (hex), plus
/// the parent approver (`approver_member_pubkey` +
/// `approver_device_pubkey`). The signature is the approver's
/// device key over the enrollment approval digest, binding
/// the joining member key, device key, and certificate hash
/// at `timestamp` (see
/// `crate::identity::enrollment_approval_digest`). With
/// `"approval_version": 2` the signature is over the v2 digest
/// (`crate::identity::enrollment_approval_digest_v2`), which also
/// binds the enrolled role and fledgling sponsor; a legacy v1
/// signature enrolls a plain `user` with no sponsor regardless of
/// any role/sponsor fields in the body. Enrolling a `super_user`
/// via v2 additionally requires the approver to be the founder.
/// Every
/// approval must also carry a valid Bluetooth presence proof
/// (`presence_nonce` + `presence_signature`, see
/// [`handle_enroll_presence_challenge`]); an approval without
/// one is rejected. On success the member + device are
/// enrolled atomically and can use the whole API immediately —
/// one join lights up every feature.
pub(crate) fn handle_enroll_approve(state: &ApiState, request: &Request) -> Response {
    let now = now_epoch();
    let Some(body) = json_body(request) else {
        enroll_reject("approve", "body is not valid JSON");
        return Response::json_error(400, "Invalid JSON body");
    };
    let (code_hash, id_form) = match resolve_pending_code_hash(&body, "approve", false) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Some(timestamp) = body.get("timestamp").and_then(|v| v.as_u64()) else {
        enroll_reject("approve", "missing or invalid timestamp");
        return Response::json_error(400, "Missing or invalid timestamp");
    };
    let Some(signature) = body
        .get("signature")
        .and_then(|v| v.as_str())
        .and_then(hex_decode)
        .filter(|s| s.len() == 64)
    else {
        enroll_reject("approve", "missing or invalid signature");
        return Response::json_error(400, "Missing or invalid signature");
    };
    // Bluetooth presence proof (required). When either presence
    // field is present (non-null), both must be present and valid;
    // verification itself runs after the approver is known (the
    // transcript binds the parent device key). An approval
    // carrying neither field is rejected below, once the approver
    // form is known.
    let presence_requested = [body.get("presence_signature"), body.get("presence_nonce")]
        .into_iter()
        .any(|v| matches!(v, Some(v) if !v.is_null()));
    let presence: Option<([u8; 32], Vec<u8>)> = if presence_requested {
        let Some(nonce) = body
            .get("presence_nonce")
            .and_then(|v| v.as_str())
            .and_then(hex_decode)
            .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
        else {
            enroll_reject("approve", "missing or invalid presence_nonce");
            return Response::json_error(400, "Missing or invalid presence_nonce");
        };
        let Some(sig) = body
            .get("presence_signature")
            .and_then(|v| v.as_str())
            .and_then(hex_decode)
            .filter(|s| s.len() == 64)
        else {
            enroll_reject("approve", "missing or invalid presence_signature");
            return Response::json_error(400, "Missing or invalid presence_signature");
        };
        Some((nonce, sig))
    } else {
        None
    };

    let store = crate::store::lock_store(&state.store);
    let record = match store.pairing_get(&code_hash) {
        Ok(Some(r)) => r,
        Ok(None) => {
            enroll_reject("approve", "unknown pairing code");
            return Response::json_error(404, "Unknown pairing code");
        }
        Err(e) => {
            enroll_reject("approve", &format!("store error loading pairing: {e}"));
            return Response::json_error(500, "Internal error");
        }
    };
    let context = format!(
        "approve form={id_form} code_hash={} member={} device={}",
        enroll_hash_prefix(&code_hash),
        enroll_key_prefix(&record.member_pubkey),
        enroll_key_prefix(&record.device_pubkey)
    );
    if record.status == "used" {
        enroll_reject(&context, "pairing code already used");
        return Response::json_error(400, "Pairing code already used");
    }
    if record.status == "expired" || now >= record.expires_at {
        if record.status == "pending" {
            let _ = store.pairing_mark_expired(&code_hash);
        }
        enroll_reject(&context, "pairing code expired");
        return Response::json_error(400, "Pairing code expired");
    }
    if timestamp > now.saturating_add(REQUEST_FUTURE_SKEW)
        || timestamp < now.saturating_sub(REQUEST_TIMESTAMP_WINDOW)
    {
        enroll_reject(
            &context,
            &format!("approval timestamp {timestamp} outside the window at {now}"),
        );
        return Response::json_error(400, "Approval timestamp outside window");
    }

    let signed_enroll_role: Option<crate::enroll::tables::EnrollMemberRole>;
    let parent = (
        json_hex_32(&body, "approver_member_pubkey"),
        json_hex_32(&body, "approver_device_pubkey"),
    );
    let approval = match parent {
        (Some(approver_member), Some(approver_device)) => {
            // The approver must be an enrolled, active member
            // standing behind a currently trusted device.
            match store.user_exists(&approver_member) {
                Ok(true) => {}
                Ok(false) => {
                    enroll_reject(
                        &context,
                        &format!(
                            "approver member={} is not an enrolled member",
                            enroll_key_prefix(&approver_member)
                        ),
                    );
                    return Response::json_error(403, "Approver is not an enrolled member");
                }
                Err(e) => {
                    enroll_reject(&context, &format!("store error reading approver member: {e}"));
                    return Response::json_error(500, "Store error");
                }
            }
            let approver = match load_person(&store, &approver_member) {
                Ok(p) => p,
                Err(r) => return r,
            };
            if let Err(r) = enforce(
                &context,
                &approver_member,
                crate::policy::family::approve_newcomer(&approver),
            ) {
                return r;
            }
            match store.device_is_trusted(&approver_member, &approver_device, now) {
                Ok(true) => {}
                Ok(false) => {
                    enroll_reject(
                        &context,
                        &format!(
                            "approver device={} is not a trusted device of the approver",
                            enroll_key_prefix(&approver_device)
                        ),
                    );
                    return Response::json_error(403, "Approver device not trusted");
                }
                Err(e) => {
                    enroll_reject(&context, &format!("store error checking approver device: {e}"));
                    return Response::json_error(500, "Internal error");
                }
            }
            // Versioned digest: v2 binds role+sponsor; legacy v1
            // ignores any role/sponsor in the body (plain user).
            let approval_version = match parse_approval_version(&body) {
                Ok(v) => v,
                Err(reason) => {
                    enroll_reject(&context, reason);
                    return Response::json_error(400, reason);
                }
            };
            let signed_role = if approval_version >= 2 {
                match parse_enroll_member_role(&body) {
                    Ok(v) => v,
                    Err(reason) => {
                        enroll_reject(&context, reason);
                        return Response::json_error(400, reason);
                    }
                }
            } else {
                // v1 signs neither role nor kind: an explicit helper
                // request must not be silently downgraded to resident.
                match parse_membership_kind(&body) {
                    Ok(crate::family::tables::MembershipKind::Resident) => {}
                    Ok(crate::family::tables::MembershipKind::Helper) => {
                        enroll_reject(&context, "helper enrollment requires approval_version 3");
                        return Response::json_error(
                            400,
                            "Helper enrollment requires approval_version 3",
                        );
                    }
                    Err(reason) => {
                        enroll_reject(&context, reason);
                        return Response::json_error(400, reason);
                    }
                }
                plain_user_enroll_role()
            };
            if signed_role.membership_kind.is_helper() && approval_version != 3 {
                enroll_reject(&context, "helper enrollment requires approval_version 3");
                return Response::json_error(400, "Helper enrollment requires approval_version 3");
            }
            if let Err(r) = enforce(
                &context,
                &approver_member,
                crate::policy::family::approve_newcomer_as(&approver, signed_role.role),
            ) {
                return r;
            }
            signed_enroll_role = Some(signed_role);
            let verify_result = if approval_version >= 2 {
                let sponsor_or_zero = if signed_role.role
                    == crate::family::tables::HouseholdMemberRole::Fledgling
                {
                    match signed_role.fledgling_sponsor_member_pubkey {
                        Some(s) => s,
                        None => {
                            enroll_reject(
                                &context,
                                "fledgling enrollment requires fledgling_sponsor_member_pubkey",
                            );
                            return Response::json_error(
                                400,
                                "fledgling enrollment requires fledgling_sponsor_member_pubkey",
                            );
                        }
                    }
                } else {
                    [0u8; 32]
                };
                if approval_version == 3 {
                    crate::identity::verify_enrollment_approval_v3(
                        &approver_device,
                        &record.member_pubkey,
                        &record.device_pubkey,
                        &record.cert_hash,
                        timestamp,
                        enroll_role_byte(signed_role.role),
                        &sponsor_or_zero,
                        enroll_kind_byte(signed_role.membership_kind),
                        &signature,
                    )
                } else {
                    crate::identity::verify_enrollment_approval_v2(
                        &approver_device,
                        &record.member_pubkey,
                        &record.device_pubkey,
                        &record.cert_hash,
                        timestamp,
                        enroll_role_byte(signed_role.role),
                        &sponsor_or_zero,
                        &signature,
                    )
                }
            } else {
                crate::identity::verify_enrollment_approval(
                    &approver_device,
                    &record.member_pubkey,
                    &record.device_pubkey,
                    &record.cert_hash,
                    timestamp,
                    &signature,
                )
            };
            if let Err(e) = verify_result {
                enroll_reject(&context, &format!("approval signature rejected: {e}"));
                return Response::json_error(401, "Invalid approval signature");
            }
            crate::enroll::tables::PairingApproval {
                approver_kind: "parent".to_string(),
                approver_member_pubkey: Some(approver_member),
                approver_device_pubkey: Some(approver_device),
                approval_signature: signature,
                approval_timestamp: timestamp,
            }
        }
        _ => {
            enroll_reject(
                &context,
                "body must carry a parent approver: approver_member_pubkey + approver_device_pubkey",
            );
            return Response::json_error(400, "Provide approver keys");
        }
    };

    // Role/sponsor come only from what was signed: the v2 signed
    // role above, or plain `user` for a legacy v1 approval. Any
    // role/sponsor fields in a v1 body are ignored here. Validate
    // before presence or completion so a failed check never burns
    // the single-use challenge.
    let enroll_role = signed_enroll_role.unwrap_or_else(plain_user_enroll_role);
    if enroll_role.role == crate::family::tables::HouseholdMemberRole::Fledgling {
        let Some(sponsor) = enroll_role.fledgling_sponsor_member_pubkey else {
            enroll_reject(&context, "fledgling enrollment requires fledgling_sponsor_member_pubkey");
            return Response::json_error(
                400,
                "fledgling enrollment requires fledgling_sponsor_member_pubkey",
            );
        };
        match store.user_exists(&sponsor) {
            Ok(true) => {}
            Ok(false) => {
                enroll_reject(
                    &context,
                    &format!(
                        "fledgling sponsor member={} is not enrolled",
                        enroll_key_prefix(&sponsor)
                    ),
                );
                return Response::json_error(400, "Fledgling sponsor is not an enrolled member");
            }
            Err(e) => {
                enroll_reject(&context, &format!("store error reading sponsor: {e}"));
                return Response::json_error(500, "Store error");
            }
        }
    }

    // No founder approval step exists for remote invites any more
    // (UX revision 2): approval always requires a presence proof.
    // Remote joiners enroll through `POST /enroll/remote-redeem`.
    if presence.is_none() {
        enroll_reject(&context, "missing presence proof (approval requires a presence proof; remote joiners use /enroll/remote-redeem)");
        return Response::json_error(400, "Missing presence proof");
    }

    // Presence proof: verified before approving, after the
    // approver (and thus the parent device key the transcript
    // binds) and the approval signature are known. Consumption
    // happens inside `pairing_complete` so challenge, user, and
    // pairing state commit or roll back together.
    if let Some((nonce_bytes, presence_signature)) = &presence {
        let Some(parent_device_pubkey) = approval.approver_device_pubkey else {
            enroll_reject(&context, "presence proof requires a parent approver");
            return Response::json_error(
                400,
                "Presence proof requires a parent approver",
            );
        };
        let challenge = match store.presence_challenge_get(&code_hash) {
            Ok(Some(c)) => c,
            Ok(None) => {
                enroll_reject(&context, "no live presence challenge for this enrollment");
                return Response::json_error(400, "No live presence challenge");
            }
            Err(e) => {
                enroll_reject(&context, &format!("store error loading presence challenge: {e}"));
                return Response::json_error(500, "Internal error");
            }
        };
        if challenge.status == "used" {
            enroll_reject(&context, "presence challenge already used");
            return Response::json_error(400, "Presence challenge already used");
        }
        if challenge.status == "expired" || now >= challenge.expires_at {
            if challenge.status == "pending" {
                let _ = store.presence_challenge_mark_expired(&code_hash);
            }
            enroll_reject(&context, "presence challenge expired");
            return Response::json_error(400, "Presence challenge expired");
        }
        let presented_hash: [u8; 32] = Sha256::digest(nonce_bytes).into();
        if presented_hash != challenge.nonce_hash {
            enroll_reject(&context, "presence nonce does not match challenge");
            return Response::json_error(400, "Presence nonce mismatch");
        }
        if let Err(e) = crate::identity::verify_presence_proof(
            &record.device_pubkey,
            nonce_bytes,
            &code_hash,
            &parent_device_pubkey,
            presence_signature,
        ) {
            enroll_reject(&context, &format!("presence signature rejected: {e}"));
            return Response::json_error(401, "Invalid presence signature");
        }
    }

    let completion = store.pairing_complete_with_presence(&code_hash, &approval, enroll_role, now);
    match completion {
        Ok(crate::enroll::tables::PairingCompleteOutcome::Completed) => {
            enroll_info(&format!(
                "approve approved approver={} joiner={} approver_device={} joiner_device={} form={id_form} code_hash={}",
                approval
                    .approver_member_pubkey
                    .as_ref()
                    .map(enroll_key_prefix)
                    .unwrap_or_else(|| "none".to_string()),
                enroll_key_prefix(&record.member_pubkey),
                approval
                    .approver_device_pubkey
                    .as_ref()
                    .map(enroll_key_prefix)
                    .unwrap_or_else(|| "none".to_string()),
                enroll_key_prefix(&record.device_pubkey),
                enroll_hash_prefix(&code_hash),
            ));
            Response::json(
                200,
                json!({
                    "status": "approved",
                    "member_pubkey": hex_encode(&record.member_pubkey),
                    "device_pubkey": hex_encode(&record.device_pubkey),
                    "approver": approval.approver_kind,
                    "role": enroll_role.role.as_str(),
                    "membership_kind": enroll_role.membership_kind.as_str(),
                    "remote": false,
                    "remote_added": false,
                })
                .to_string(),
            )
        }
        Ok(crate::enroll::tables::PairingCompleteOutcome::UnknownCode) => {
            enroll_reject(&context, "pairing vanished before completion");
            Response::json_error(404, "Unknown pairing code")
        }
        Ok(crate::enroll::tables::PairingCompleteOutcome::AlreadyUsed) => {
            enroll_reject(&context, "pairing code already used");
            Response::json_error(400, "Pairing code already used")
        }
        Ok(crate::enroll::tables::PairingCompleteOutcome::Expired) => {
            enroll_reject(&context, "pairing code expired");
            Response::json_error(400, "Pairing code expired")
        }
        Err(e) => {
            enroll_reject(&context, &format!("enrollment completion failed: {e}"));
            Response::json_error(400, "Enrollment could not be completed")
        }
    }
}

/// `GET /enroll/status?code=...` — the joining device polls
/// its pairing. The code is the capability: knowing it is what
/// the device proved by displaying it. Replies `pending`,
/// `approved`, `expired`, or `unknown`.
pub(crate) fn handle_enroll_status(state: &ApiState, request: &Request) -> Response {
    let Some(code) = request.query_var("code") else {
        enroll_debug("status rejected: missing code");
        return Response::json_error(400, "Missing code");
    };
    let code_hash = pairing_code_hash(&code);
    let now = now_epoch();
    let store = crate::store::lock_store(&state.store);
    let record = match store.pairing_get(&code_hash) {
        Ok(r) => r,
        Err(e) => {
            enroll_reject("status", &format!("store error loading pairing: {e}"));
            return Response::json_error(500, "Internal error");
        }
    };
    let Some(mut record) = record else {
        enroll_debug(&format!(
            "status code={} status=unknown",
            enroll_prefix(&code)
        ));
        return Response::json(200, "{\"status\":\"unknown\"}");
    };
    if record.status == "pending" && now >= record.expires_at {
        let _ = store.pairing_mark_expired(&code_hash);
        record.status = "expired".to_string();
    }
    let status = if record.status == "used" {
        "approved"
    } else {
        record.status.as_str()
    };
    enroll_debug(&format!(
        "status code={} status={status} member={} expires_at={}",
        enroll_prefix(&code),
        enroll_key_prefix(&record.member_pubkey),
        record.expires_at
    ));
    let mut answer = json!({
        "status": status,
        "member_pubkey": hex_encode(&record.member_pubkey),
        "device_pubkey": hex_encode(&record.device_pubkey),
        "expires_at": record.expires_at,
    });
    if status == "approved" {
        match crate::visibility::oversight::newcomer_is_told(&store, &record.member_pubkey) {
            Ok(told) => answer["parents_read_chats"] = json!(told),
            Err(e) => {
                enroll_reject("status", &format!("store error reading monitoring: {e}"));
                return Response::json_error(500, "Internal error");
            }
        }
    }
    Response::json(200, answer.to_string())
}

/// The joiner-details object for one still-pending pairing:
/// everything an approver needs to sign `POST /enroll/approve`,
/// plus `code_hash` (hex of the stored pairing code hash, so the
/// approver can identify this pending by hash alone) and
/// `invite_id` when the joiner carried one. `Err` is the
/// stored-certificate decode failure.
fn pending_entry(record: &PairingRecord) -> Result<serde_json::Value, String> {
    let cert = DeviceCertificate::decode(record.cert.as_slice()).map_err(|e| e.to_string())?;
    let mut pending = json!({
        "status": "pending",
        "display_name": record.display_name,
        "device_label": cert.label,
        "member_pubkey": hex_encode(&record.member_pubkey),
        "device_pubkey": hex_encode(&record.device_pubkey),
        "cert_hash": hex_encode(&record.cert_hash),
        "code_hash": hex_encode(&record.code_hash),
        "expires_at": record.expires_at,
    });
    if let Some(invite_id) = &record.invite_id {
        pending["invite_id"] = json!(invite_id);
    }
    if record.is_fledgling {
        pending["is_fledgling"] = json!(true);
        if let Some(sponsor) = record.fledgling_sponsor_member_pubkey {
            pending["fledgling_sponsor_member_pubkey"] = json!(hex_encode(&sponsor));
        }
    }
    Ok(pending)
}

/// `GET /enroll/pending` — signed (TWREQUEST, member key) and
/// restricted to enrolled members (registered with at least one
/// device on record, the same gate as `GET /household/devices`
/// and the approve path): an unenrolled caller learns nothing.
///
/// With `?code=...`, an approver looks up who is asking to join
/// by the pairing code the joining phone shows them. Only a
/// still-pending pairing returns joiner details (see
/// [`pending_entry`]); unknown, expired and already-used codes
/// return only their `status`, with no joiner details.
///
/// With no `code`, it lists every still-pending enrollment as
/// `{"pending": [...]}` (each entry in the by-code shape above),
/// past-expiry pendings marked expired and omitted. An optional
/// `?invite_id=...` (32 lowercase hex) filters the list to
/// entries carrying that invite; a malformed one is a 400.
pub(crate) fn handle_enroll_pending(state: &ApiState, request: &Request) -> Response {
    let now = now_epoch();
    let store = crate::store::lock_store(&state.store);
    let requester = match validate_request_auth_at(
        request,
        &store,
        &state.request_replay_cache,
        now,
    ) {
        Ok(k) => k,
        Err(e) => {
            enroll_reject("pending", &format!("unauthenticated lookup: {}", e.error_string()));
            if matches!(e, RequestAuthResult::Error) {
                return Response::json_error(500, "Store error");
            }
            return Response::json_error(401, e.error_string());
        }
    };
    match store.membership().is_enrolled(&requester, now_epoch()) {
        Ok(true) => {}
        Ok(false) => {
            enroll_reject(
                "pending",
                &format!("{} is registered but not enrolled", enroll_key_prefix(&requester)),
            );
            return Response::json_error(403, "Not enrolled");
        }
        Err(e) => {
            enroll_reject("pending", &format!("store error reading enrollment: {e}"));
            return Response::json_error(500, "Store error");
        }
    }
    let caller_prefix = enroll_key_prefix(&requester);
    let capabilities = match load_person(&store, &requester) {
        Ok(viewer) => {
            let roles: Vec<&str> = crate::policy::family::newcomer_roles(&viewer)
                .iter()
                .map(|r| r.as_str())
                .collect();
            json!({
                "can_approve": crate::policy::allowed(
                    crate::policy::family::approve_newcomer(&viewer),
                ),
                "assignable_roles": roles,
            })
        }
        Err(r) => return r,
    };
    let Some(code) = request.query_var("code") else {
        return handle_enroll_pending_list(&store, request, &caller_prefix, capabilities);
    };
    let invite_filter = request.query_var("invite_id");
    let invite_filter_log = invite_filter
        .as_deref()
        .map(enroll_prefix)
        .unwrap_or_else(|| "none".to_string());
    let code_hash = pairing_code_hash(&code);
    let now = now_epoch();
    let record = match store.pairing_get(&code_hash) {
        Ok(r) => r,
        Err(e) => {
            enroll_reject("pending", &format!("store error loading pairing: {e}"));
            return Response::json_error(500, "Internal error");
        }
    };
    let Some(mut record) = record else {
        enroll_info(&format!(
            "pending caller={caller_prefix} form=by-code code={} invite_filter={invite_filter_log} returned=0 status=unknown",
            enroll_prefix(&code)
        ));
        return Response::json(200, "{\"status\":\"unknown\"}");
    };
    if record.status == "pending" && now >= record.expires_at {
        let _ = store.pairing_mark_expired(&code_hash);
        record.status = "expired".to_string();
    }
    if record.status == "used" {
        enroll_info(&format!(
            "pending caller={caller_prefix} form=by-code code={} invite_filter={invite_filter_log} returned=0 status=approved",
            enroll_prefix(&code)
        ));
        return Response::json(200, "{\"status\":\"approved\"}");
    }
    if record.status != "pending" {
        enroll_info(&format!(
            "pending caller={caller_prefix} form=by-code code={} invite_filter={invite_filter_log} returned=0 status={}",
            enroll_prefix(&code),
            record.status
        ));
        return Response::json(
            200,
            json!({ "status": record.status }).to_string(),
        );
    }
    let mut pending = match pending_entry(&record) {
        Ok(p) => p,
        Err(e) => {
            enroll_reject("pending", &format!("stored certificate does not decode: {e}"));
            return Response::json_error(500, "Internal error");
        }
    };
    enroll_info(&format!(
        "pending caller={caller_prefix} form=by-code code={} invite_filter={invite_filter_log} returned=1 status=pending member={} invite_id={} expires_at={}",
        enroll_prefix(&code),
        enroll_key_prefix(&record.member_pubkey),
        record
            .invite_id
            .as_deref()
            .map(enroll_prefix)
            .unwrap_or_else(|| "none".to_string()),
        record.expires_at
    ));
    pending["capabilities"] = capabilities;
    Response::json(200, pending.to_string())
}

/// List form of `GET /enroll/pending` (no `code`): every
/// still-pending enrollment for an already-authorized caller,
/// optionally filtered to one `invite_id`.
fn handle_enroll_pending_list(
    store: &Store,
    request: &Request,
    caller_prefix: &str,
    capabilities: serde_json::Value,
) -> Response {
    let invite_filter = request.query_var("invite_id");
    if let Some(filter) = &invite_filter {
        if !is_valid_invite_id(filter) {
            enroll_reject(
                &format!("pending caller={caller_prefix} form=list+invite"),
                &format!("invalid invite_id {}", enroll_prefix(filter)),
            );
            return Response::json_error(400, "Missing or invalid invite_id");
        }
    }
    let records = match store.pairing_list_pending() {
        Ok(r) => r,
        Err(e) => {
            enroll_reject("pending", &format!("store error listing pendings: {e}"));
            return Response::json_error(500, "Internal error");
        }
    };
    let now = now_epoch();
    let mut entries = Vec::new();
    for record in records {
        if now >= record.expires_at {
            let _ = store.pairing_mark_expired(&record.code_hash);
            continue;
        }
        if let Some(filter) = &invite_filter {
            if record.invite_id.as_deref() != Some(filter.as_str()) {
                continue;
            }
        }
        match pending_entry(&record) {
            Ok(entry) => entries.push(entry),
            Err(e) => {
                enroll_reject("pending", &format!("stored certificate does not decode: {e}"));
                return Response::json_error(500, "Internal error");
            }
        }
    }
    let returned = entries.len();
    match &invite_filter {
        Some(filter) => enroll_info(&format!(
            "pending caller={caller_prefix} form=list+invite invite={} returned={returned}",
            enroll_prefix(filter)
        )),
        None => enroll_info(&format!(
            "pending caller={caller_prefix} form=list returned={returned}"
        )),
    }
    Response::json(200, json!({ "pending": entries, "capabilities": capabilities }).to_string())
}
