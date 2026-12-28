//! Who is asking: signed requests, and what a signer must be to go further.

use std::sync::Mutex;
use std::collections::HashMap;
use sha2::{Digest, Sha256};

use crate::api::{ApiState, hex_decode, hex_decode_32, hex_encode, now_epoch};
use crate::enroll::routes::enroll_key_prefix;
use crate::api::http::{Request, Response};
use crate::devices::proof::PhoneStanding;
use crate::store::{DatasetKind, PUBKEY_SIZE, Store};
use crate::validation;
use crate::api::paths::{guest_shared_route, route, Route, withdrawn_readable_route};
use crate::blobs::routes::blobs_reject;

/// C `REQUEST_TIMESTAMP_WINDOW`: requests older than this many
/// seconds are rejected as expired.
pub const REQUEST_TIMESTAMP_WINDOW: u64 = 300;

/// Future clock skew tolerated for request timestamps (C: 60s).
pub const REQUEST_FUTURE_SKEW: u64 = 60;

/// Counterpart of C `RequestAuthResult` (the `OK` case is
/// `Ok(pubkey)` in [`validate_request_auth_at`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestAuthResult {
    /// C `REQUEST_AUTH_MISSING_PUBKEY`.
    MissingPubkey,
    /// C `REQUEST_AUTH_MISSING_SIGNATURE`.
    MissingSignature,
    /// C `REQUEST_AUTH_MISSING_TIMESTAMP`.
    MissingTimestamp,
    /// C `REQUEST_AUTH_INVALID_PUBKEY`.
    InvalidPubkey,
    /// C `REQUEST_AUTH_INVALID_SIGNATURE`.
    InvalidSignature,
    /// C `REQUEST_AUTH_USER_NOT_REGISTERED`.
    UserNotRegistered,
    /// Not known in this neighborhood while a member family's box cannot
    /// be asked. They may well live there.
    FamilyUnreachable,
    /// C `REQUEST_AUTH_EXPIRED_TIMESTAMP`.
    ExpiredTimestamp,
    /// C `REQUEST_AUTH_FUTURE_TIMESTAMP`.
    FutureTimestamp,
    /// C `REQUEST_AUTH_ERROR`.
    Error,
    /// The same authenticated request was presented again within
    /// the timestamp window (replay cache).
    ReplayDetected,
    /// `X-Nonce` was present but not 32 lowercase hex chars (16 bytes).
    InvalidNonce,
    /// `X-Timestamp` was present but not a canonical unsigned decimal.
    InvalidTimestamp,
    /// The phone's own proof ([`crate::devices::proof`]) was present and
    /// does not hold.
    InvalidPhoneProof,
    /// The phone the request came from was taken off.
    PhoneRevoked,
    /// The request does not say which phone sent it, and this person's
    /// phones all do.
    PhoneProofNeeded,
}

impl RequestAuthResult {
    /// C `request_auth_error_string`.
    pub fn error_string(self) -> &'static str {
        match self {
            RequestAuthResult::MissingPubkey => "Missing X-User-Pubkey header",
            RequestAuthResult::MissingSignature => "Missing X-Signature header",
            RequestAuthResult::MissingTimestamp => "Missing X-Timestamp header",
            RequestAuthResult::InvalidPubkey => "Invalid public key format",
            RequestAuthResult::InvalidSignature => "Invalid signature",
            RequestAuthResult::UserNotRegistered => "User not registered",
            RequestAuthResult::FamilyUnreachable => {
                "A family's box in this neighborhood cannot be reached. Try again soon."
            }
            RequestAuthResult::ExpiredTimestamp => "Request timestamp expired",
            RequestAuthResult::FutureTimestamp => "Request timestamp too far in future",
            RequestAuthResult::Error => "Authentication error",
            RequestAuthResult::ReplayDetected => "Replayed request",
            RequestAuthResult::InvalidNonce => "Invalid nonce format",
            RequestAuthResult::InvalidTimestamp => "Invalid X-Timestamp header",
            RequestAuthResult::InvalidPhoneProof => "Invalid phone signature",
            RequestAuthResult::PhoneRevoked => "This phone's access was taken away",
            RequestAuthResult::PhoneProofNeeded => {
                "Update Tinyweb on this phone to keep using it"
            }
        }
    }
}

#[cfg(test)]
/// Pre-body-binding TWREQUEST digest (no `SHA256(body)` term).
/// Used in tests to assert such signatures are rejected.
pub fn compute_request_digest_legacy(
    method: &str,
    uri: &str,
    query: &str,
    timestamp: &str,
    pubkey: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"TWREQUEST\0");
    hasher.update(method.as_bytes());
    hasher.update(uri.as_bytes());
    if !query.is_empty() {
        hasher.update(query.as_bytes());
    }
    hasher.update(timestamp.as_bytes());
    hasher.update(pubkey);
    hasher.finalize().into()
}

/// Parse an `X-Nonce` header: exactly 32 lowercase hex chars
/// (16 raw bytes). Anything else is malformed.
pub fn parse_nonce(header: &str) -> Option<[u8; 16]> {
    let bytes = header.as_bytes();
    if bytes.len() != 32
        || !bytes
            .iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
    {
        return None;
    }
    <[u8; 16]>::try_from(hex_decode(header)?.as_slice()).ok()
}

#[cfg(test)]
/// The request signing digest (current clients):
/// `SHA256("TWREQUEST\0" || method || uri || query? || timestamp || pubkey32 || SHA256(body))`.
/// `query` is included only when non-empty (C `hm->query.len > 0`).
/// `timestamp` is the literal `X-Timestamp` header value.
///
/// Field concatenation has no length prefixes; distinct path/query splits
/// can yield the same digest (accepted client-compat risk — do not change
/// without a versioned migration).
pub fn compute_request_digest(
    method: &str,
    uri: &str,
    query: &str,
    timestamp: &str,
    pubkey: &[u8; 32],
    body: &[u8],
) -> [u8; 32] {
    compute_request_digest_with_nonce(method, uri, query, timestamp, pubkey, None, body)
}

/// TWREQUEST digest with the optional nonce (spec `/tmp/nonce-spec.md`):
/// when `nonce` is present, the 16 raw nonce bytes are inserted
/// after the pubkey and before `SHA256(body)`; when absent the
/// digest is exactly [`compute_request_digest`].
#[cfg(test)]
pub fn compute_request_digest_with_nonce(
    method: &str,
    uri: &str,
    query: &str,
    timestamp: &str,
    pubkey: &[u8; 32],
    nonce: Option<&[u8; 16]>,
    body: &[u8],
) -> [u8; 32] {
    request_digest_of_hash(method, uri, query, timestamp, pubkey, nonce, &Sha256::digest(body).into())
}

/// The same digest from the body's hash alone, which is known before the
/// body is when the request says what it will hash to.
fn request_digest_of_hash(
    method: &str,
    uri: &str,
    query: &str,
    timestamp: &str,
    pubkey: &[u8; 32],
    nonce: Option<&[u8; 16]>,
    body_hash: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"TWREQUEST\0");
    hasher.update(method.as_bytes());
    hasher.update(uri.as_bytes());
    if !query.is_empty() {
        hasher.update(query.as_bytes());
    }
    hasher.update(timestamp.as_bytes());
    hasher.update(pubkey);
    if let Some(nonce) = nonce {
        hasher.update(nonce);
    }
    hasher.update(body_hash);
    hasher.finalize().into()
}

/// In-memory replay cache for signed HTTP requests. Without a
/// nonce, the same `(device_pubkey, timestamp, signature)` seen
/// twice while the timestamp is still inside
/// [`REQUEST_TIMESTAMP_WINDOW`] is refused. With a valid nonce,
/// the replay key is `(device_pubkey, nonce16)` (spec
/// `/tmp/nonce-spec.md`).
#[derive(Debug)]
pub struct RequestReplayCache {
    /// Key -> request timestamp (for window pruning).
    inner: Mutex<HashMap<RequestReplayKey, u64>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum RequestReplayKey {
    Signature {
        device: [u8; 32],
        timestamp: u64,
        signature: [u8; 64],
    },
    Nonce {
        device: [u8; 32],
        nonce: [u8; 16],
    },
}

impl RequestReplayCache {
    pub fn new() -> Self {
        RequestReplayCache {
            inner: Mutex::new(HashMap::new()),
        }
    }

    /// Like [`Self::note_success`], but when `nonce` is present the
    /// replay key is `(device, nonce)` instead of the signature triple.
    pub fn note_success_with_nonce(
        &self,
        device: &[u8; 32],
        timestamp: u64,
        signature: &[u8; 64],
        nonce: Option<&[u8; 16]>,
        now: u64,
    ) -> bool {
        let key = match nonce {
            Some(nonce) => RequestReplayKey::Nonce {
                device: *device,
                nonce: *nonce,
            },
            None => RequestReplayKey::Signature {
                device: *device,
                timestamp,
                signature: *signature,
            },
        };
        let mut guard = self.inner.lock().unwrap();
        guard.retain(|_, ts| {
            *ts >= now.saturating_sub(REQUEST_TIMESTAMP_WINDOW)
                && *ts <= now.saturating_add(REQUEST_FUTURE_SKEW)
        });
        if guard.contains_key(&key) {
            return true;
        }
        guard.insert(key, timestamp);
        false
    }
}

/// Parse `X-Timestamp`: the whole header (after trim) must be ASCII
/// digits that fit in `u64`; anything else is rejected.
fn parse_timestamp_header(value: &str) -> Result<u64, RequestAuthResult> {
    let trimmed = value.trim();
    if trimmed.is_empty() || !trimmed.chars().all(|c| c.is_ascii_digit()) {
        return Err(RequestAuthResult::InvalidTimestamp);
    }
    trimmed
        .parse::<u64>()
        .map_err(|_| RequestAuthResult::InvalidTimestamp)
}

/// What a correctly signed request carried.
struct SignedHeaders {
    pubkey: [u8; PUBKEY_SIZE],
    timestamp: u64,
    signature: [u8; 64],
    nonce: Option<[u8; 16]>,
    /// What `signature` signs.
    digest: [u8; 32],
}

/// The phone's own key, on a request it also signs as itself.
pub(crate) const PHONE_KEY_HEADER: &str = "X-Device-Pubkey";
/// That signature, over [`crate::devices::proof::phone_proof_digest`].
pub(crate) const PHONE_SIGNATURE_HEADER: &str = "X-Device-Signature";

/// The phone a signed request proves it came from: `None` when it does
/// not say (an app from before the proof). A proof that is there and does
/// not hold is refused, never ignored.
fn proven_phone(
    request: &Request,
    signed: &SignedHeaders,
) -> Result<Option<[u8; PUBKEY_SIZE]>, RequestAuthResult> {
    let present = |name: &str| request.header(name).filter(|v| !v.is_empty());
    let (key, signature) = (present(PHONE_KEY_HEADER), present(PHONE_SIGNATURE_HEADER));
    if key.is_none() && signature.is_none() {
        return Ok(None);
    }
    let invalid = RequestAuthResult::InvalidPhoneProof;
    let phone = key.and_then(hex_decode_32).ok_or(invalid)?;
    let signature = signature.and_then(hex_decode).filter(|s| s.len() == 64).ok_or(invalid)?;
    let digest = crate::devices::proof::phone_proof_digest(&signed.digest, &phone, request.dataset_prefix());
    if !validation::verify_signature(&signature, &digest, &phone) {
        return Err(invalid);
    }
    Ok(Some(phone))
}

/// Steps 1-5 of request auth, for the key named in `key_header`: the key,
/// the timestamp window (300s past, 60s future), the signature header, the
/// optional nonce, and the Ed25519 signature over
/// [`compute_request_digest_with_nonce`]. Who the key belongs to, and the
/// replay slot, are the caller's.
fn verify_signed_headers(
    request: &Request,
    key_header: &str,
    now: u64,
) -> Result<SignedHeaders, RequestAuthResult> {
    verify_signed_head(request, key_header, &Sha256::digest(&request.body).into(), now)
}

/// [`verify_signed_headers`] for a body that hashes to `body_hash`.
fn verify_signed_head(
    request: &Request,
    key_header: &str,
    body_hash: &[u8; 32],
    now: u64,
) -> Result<SignedHeaders, RequestAuthResult> {
    // 1. Public key header.
    let pubkey_hex = match request.header(key_header) {
        Some(v) if !v.is_empty() => v,
        _ => return Err(RequestAuthResult::MissingPubkey),
    };
    let pubkey: [u8; PUBKEY_SIZE] = match hex_decode_32(pubkey_hex) {
        Some(k) => k,
        None => return Err(RequestAuthResult::InvalidPubkey),
    };

    // 2. Timestamp header and window (300s past, 60s future).
    let timestamp_str = match request.header("X-Timestamp") {
        Some(v) if !v.is_empty() => v.to_string(),
        _ => return Err(RequestAuthResult::MissingTimestamp),
    };
    let timestamp = parse_timestamp_header(&timestamp_str)?;
    if timestamp > now.saturating_add(REQUEST_FUTURE_SKEW) {
        return Err(RequestAuthResult::FutureTimestamp);
    }
    if timestamp < now.saturating_sub(REQUEST_TIMESTAMP_WINDOW) {
        return Err(RequestAuthResult::ExpiredTimestamp);
    }

    // 3. Signature header.
    let signature_hex = match request.header("X-Signature") {
        Some(v) if !v.is_empty() => v,
        _ => return Err(RequestAuthResult::MissingSignature),
    };
    let signature = match hex_decode(signature_hex) {
        Some(s) if s.len() == 64 => s,
        _ => return Err(RequestAuthResult::InvalidSignature),
    };
    let signature: [u8; 64] = signature.try_into().unwrap();

    // 3b. Optional nonce: present but malformed is an auth failure.
    let nonce: Option<[u8; 16]> = match request.header("X-Nonce") {
        Some(v) => match parse_nonce(v) {
            Some(n) => Some(n),
            None => return Err(RequestAuthResult::InvalidNonce),
        },
        None => None,
    };

    // 4+5. Digest and Ed25519 verification (body-bound).
    let digest = request_digest_of_hash(
        &request.method,
        &request.path,
        &request.query,
        &timestamp_str,
        &pubkey,
        nonce.as_ref(),
        body_hash,
    );
    if !validation::verify_signature(&signature, &digest, &pubkey) {
        return Err(RequestAuthResult::InvalidSignature);
    }

    Ok(SignedHeaders { pubkey, timestamp, signature, nonce, digest })
}

/// [`validate_request_auth`] as of `now` (deterministic core for
/// tests; the C function reads `time(NULL)` internally).
///
/// Check order matches C: pubkey header, timestamp window,
/// signature header, Ed25519 verification over
/// [`compute_request_digest`], then membership of the store's
/// dataset ([`Store::membership`]).
pub fn validate_request_auth_at(
    request: &Request,
    store: &Store,
    replay: &RequestReplayCache,
    now: u64,
) -> Result<[u8; PUBKEY_SIZE], RequestAuthResult> {
    let signed = verify_signed_headers(request, "X-User-Pubkey", now)?;
    let phone = proven_phone(request, &signed)?;
    let SignedHeaders { pubkey, timestamp, signature, nonce, .. } = signed;

    // 6. Membership must hold before a replay slot is recorded
    // (unregistered keys cannot grow the cache). Replay state
    // remains process-local — a restart clears it while timestamps
    // may still be inside the window. Joining bootstrap:
    // `NeighborhoodAccept` is exempt from this step only — a family
    // that accepts is not a member yet, and the handler carries its
    // own signed authorization. Signature/digest/
    // replay checks above stay intact for them; every other route
    // stays member-gated. A withdrawn household founder keeps step 6 for the two
    // neighborhood-record reads only (`withdrawn_readable_route`:
    // clan/members GET, via `hood_withdrawn_household_founder`),
    // so the flagged record stays readable locally while every
    // other route refuses as for a non-member. On a hood
    // dataset there are no hood users (William, Dec 14, 2026).
    // Who is a member is the dataset's membership owner's answer
    // (`Store::membership`).
    let bootstrap_route = matches!(
        route(&request.path),
        Route::NeighborhoodAccept
    );
    // Storage failure is its own outcome (CS-4 taxonomy): never
    // collapsed to `UserNotRegistered`.
    let membership = store.membership();
    let member_ok = bootstrap_route
        || (|| -> crate::store::Result<bool> {
            let r = route(&request.path);
            Ok(membership.is_member(&pubkey)?
                || (withdrawn_readable_route(&r, &request.method)
                    && membership.is_withdrawn_founder(&pubkey)?)
                || (guest_shared_route(&r, &request.method)
                    && membership.is_active_guest(&pubkey, now)?))
        })()
        .map_err(|e| {
            eprintln!(
                "request_auth: membership read failed for {}: {e}",
                hex_encode(&pubkey)
            );
            RequestAuthResult::Error
        })?;
    if !member_ok {
        let unsure = store.dataset_kind() == DatasetKind::Neighborhood
            && store.has_unreachable_family().map_err(|_| RequestAuthResult::Error)?;
        return Err(if unsure {
            RequestAuthResult::FamilyUnreachable
        } else {
            RequestAuthResult::UserNotRegistered
        });
    }

    // 7. Which phone it is from: one that was taken off gets nothing,
    // though it holds the person's key.
    let standing = store.phone_standing(&pubkey, phone.as_ref(), now).map_err(|e| {
        eprintln!("request_auth: phone read failed for {}: {e}", hex_encode(&pubkey));
        RequestAuthResult::Error
    })?;
    let refused = match standing {
        PhoneStanding::Accepted => None,
        PhoneStanding::Revoked => Some(RequestAuthResult::PhoneRevoked),
        PhoneStanding::ProofNeeded => Some(RequestAuthResult::PhoneProofNeeded),
    };
    if let Some(reason) = refused {
        eprintln!(
            "request_auth: refused {} from phone {}: {}",
            enroll_key_prefix(&pubkey),
            phone.map_or("unknown".to_string(), |p| enroll_key_prefix(&p)),
            reason.error_string()
        );
        return Err(reason);
    }

    if replay.note_success_with_nonce(&pubkey, timestamp, &signature, nonce.as_ref(), now) {
        eprintln!(
            "request_auth: rejected replayed TWREQUEST from {}",
            hex_encode(&pubkey)
        );
        return Err(RequestAuthResult::ReplayDetected);
    }

    Ok(pubkey)
}

/// Run request auth against the shared store; on failure the
/// 401 response the C handlers send (`{"error":"<reason>"}`).
///
/// A browser holding a web pass is the member who let it in, on the
/// routes its pass covers and no others.
pub(crate) fn authenticate(
    state: &ApiState,
    request: &Request,
) -> Result<[u8; PUBKEY_SIZE], Response> {
    if has_web_pass_header(request) {
        return web_pass_for_request(state, request, None, "request").map(|pass| pass.member_pubkey);
    }
    let store = crate::mutex_hold::lock_store_site(&state.store, crate::mutex_hold::SITE_AUTH);
    validate_request_auth_at(
        request,
        &store,
        &state.request_replay_cache,
        now_epoch(),
    )
    .map_err(|e| match e {
        RequestAuthResult::Error => Response::json_error(500, "Store error"),
        RequestAuthResult::FamilyUnreachable => Response::json_error(503, e.error_string()),
        _ => Response::json_error(401, e.error_string()),
    })
}

/// Authenticate + require enrollment (a registered member
/// with a device on record), the gate for blob transfer and
/// household config reads.
pub(crate) fn authenticate_enrolled(
    state: &ApiState,
    request: &Request,
    context: &str,
) -> Result<[u8; PUBKEY_SIZE], Response> {
    let requester = authenticate(state, request)?;
    // An active guest on a hood dataset has no hood enrollment
    // (their devices live at home); the visit record is their
    // session, so the enrolled check does not apply to them.
    let enrolled = {
        let store =
            crate::mutex_hold::lock_store_site(&state.store, crate::mutex_hold::SITE_AUTH);
        let membership = store.membership();
        let now = now_epoch();
        membership
            .is_active_guest(&requester, now)
            .and_then(|guest| Ok(guest || membership.is_enrolled(&requester, now)?))
            .map_err(|_| Response::json_error(500, "Store error"))?
    };
    if !enrolled {
        blobs_reject(
            context,
            &format!("{} is registered but not enrolled", enroll_key_prefix(&requester)),
        );
        return Err(Response::json_error(403, "Not enrolled"));
    }
    Ok(requester)
}

/// The header a browser holding a web pass names its key in, in place of
/// `X-User-Pubkey`, which it never sends. Every route that does not ask
/// for a web pass therefore finds no signer and refuses: a pass reaches
/// only the routes written to take one.
pub(crate) const WEB_PASS_HEADER: &str = "X-Web-Pass";

/// Whether the request is signed by a browser holding a web pass.
pub(crate) fn has_web_pass_header(request: &Request) -> bool {
    request.header(WEB_PASS_HEADER).is_some_and(|v| !v.is_empty())
}

/// Authenticate a browser holding a web pass for `scope`: signed headers
/// as for a member, a pass in force for that key that covers `scope`
/// and this route, a member still enrolled, and the replay slot.
/// Returns the pass, whose member is who the browser acts for.
pub(crate) fn authenticate_web_pass(
    state: &ApiState,
    request: &Request,
    scope: crate::webpass::Scope,
    context: &str,
) -> Result<crate::webpass::WebPass, Response> {
    web_pass_for_request(state, request, Some(scope), context)
}

/// The pass a browser's signed request carries, refused unless it is in
/// force, covers `needed` (when a route names a scope) and covers this
/// route and method ([`crate::webpass::Scope::covers_route`]), and its
/// member is still enrolled.
fn web_pass_for_request(
    state: &ApiState,
    request: &Request,
    needed: Option<crate::webpass::Scope>,
    context: &str,
) -> Result<crate::webpass::WebPass, Response> {
    let refuse = |status: u16, reason: &str, message: &str| {
        eprintln!("api web pass: refused {context}: {reason}");
        Err(Response::json_error(status, message))
    };
    if request.header("X-User-Pubkey").is_some_and(|v| !v.is_empty()) {
        return refuse(400, "signed both as a member and with a web pass", "Sign as a member or with a web pass, not both");
    }
    let now = now_epoch();
    let signed = match verify_signed_headers(request, WEB_PASS_HEADER, now) {
        Ok(s) => s,
        Err(e) => return refuse(401, e.error_string(), e.error_string()),
    };
    let store = crate::mutex_hold::lock_store_site(&state.store, crate::mutex_hold::SITE_AUTH);
    let pass = match store.web_pass_in_force(&signed.pubkey, now) {
        Ok(Some(pass)) => pass,
        Ok(None) => {
            return refuse(
                401,
                &format!("browser {} holds no pass in force", enroll_key_prefix(&signed.pubkey)),
                "This browser's sign-in has ended. Sign in again with your phone.",
            )
        }
        Err(e) => return refuse(500, &format!("store error reading pass: {e}"), "Store error"),
    };
    let route = crate::api::paths::route(&request.path);
    let covered = needed.is_none_or(|scope| pass.scope.includes(scope))
        && pass.scope.covers_route(&route, &request.method);
    if !covered {
        return refuse(
            403,
            &format!("{} pass does not cover {} {}", pass.scope.as_str(), request.method, request.path),
            "This browser's sign-in does not cover that",
        );
    }
    match store.membership().is_enrolled(&pass.member_pubkey, now) {
        Ok(true) => {}
        Ok(false) => return refuse(403, "the member who signed the pass is not enrolled", "Not enrolled"),
        Err(e) => return refuse(500, &format!("store error reading enrollment: {e}"), "Store error"),
    }
    if state.request_replay_cache.note_success_with_nonce(
        &signed.pubkey,
        signed.timestamp,
        &signed.signature,
        signed.nonce.as_ref(),
        now,
    ) {
        return refuse(401, "replayed request", RequestAuthResult::ReplayDetected.error_string());
    }
    Ok(pass)
}

/// The sender's own word for what the body hashes to, so that who they are
/// can be checked before a big body is read. It is only ever used for that:
/// the request is judged again on the bytes that came.
pub(crate) const BODY_HASH_HEADER: &str = "X-Body-SHA256";

/// How far a big upload could be checked from its headers alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UploadHead {
    /// Signed by someone who may upload here, for exactly this body.
    Proven,
    /// Names someone who may, but cannot be checked until the body is in.
    Claimed,
}

/// Whether to read a big upload at all. `body_hash` is what the body will
/// hash to, when the request says so: the blob's id for a whole file, else
/// [`BODY_HASH_HEADER`].
pub(crate) fn check_upload_head(
    state: &ApiState,
    head: &Request,
    blob_id: Option<[u8; 32]>,
) -> Result<UploadHead, Response> {
    let now = now_epoch();
    let refuse = |e: RequestAuthResult| {
        eprintln!("api uploads: refused before reading: {}", e.error_string());
        match e {
            RequestAuthResult::Error => Response::json_error(500, "Store error"),
            _ => Response::json_error(401, e.error_string()),
        }
    };
    let store_error = |_| refuse(RequestAuthResult::Error);
    let (key_header, browser) =
        if has_web_pass_header(head) { (WEB_PASS_HEADER, true) } else { ("X-User-Pubkey", false) };
    let body_hash = match head.header(BODY_HASH_HEADER) {
        Some(hex) => Some(hex_decode_32(hex).ok_or_else(|| Response::json_error(400, "Invalid X-Body-SHA256"))?),
        None => blob_id,
    };
    let signed = match &body_hash {
        Some(hash) => Some(verify_signed_head(head, key_header, hash, now).map_err(refuse)?),
        None => None,
    };
    let key = match &signed {
        Some(signed) => signed.pubkey,
        None => head
            .header(key_header)
            .and_then(hex_decode_32)
            .ok_or_else(|| refuse(RequestAuthResult::MissingPubkey))?,
    };
    let phone = match (&signed, browser) {
        (Some(signed), false) => proven_phone(head, signed).map_err(refuse)?,
        _ => None,
    };
    let store = crate::mutex_hold::lock_store_site(&state.store, crate::mutex_hold::SITE_AUTH);
    let theirs = if browser {
        store.web_pass_in_force(&key, now).map_err(store_error)?.is_some()
    } else {
        store.membership().is_enrolled(&key, now).map_err(store_error)?
            && (signed.is_none()
                || store.phone_standing(&key, phone.as_ref(), now).map_err(store_error)?
                    == PhoneStanding::Accepted)
    };
    if !theirs {
        return Err(refuse(RequestAuthResult::UserNotRegistered));
    }
    Ok(if signed.is_some() { UploadHead::Proven } else { UploadHead::Claimed })
}

/// [`authenticate_enrolled`] on a route a browser with a web pass for
/// `scope` may also use. Returns the member either way.
pub(crate) fn authenticate_enrolled_or_web_pass(
    state: &ApiState,
    request: &Request,
    scope: crate::webpass::Scope,
    context: &str,
) -> Result<[u8; PUBKEY_SIZE], Response> {
    if has_web_pass_header(request) {
        authenticate_web_pass(state, request, scope, context).map(|pass| pass.member_pubkey)
    } else {
        authenticate_enrolled(state, request, context)
    }
}

/// Whether the request carries normal signed-auth headers.
/// When they are present (even invalid), header auth decides
/// and any `stream_token` parameter is ignored; the token
/// path is only for players that cannot sign at all.
pub(crate) fn has_auth_headers(request: &Request) -> bool {
    request
        .header("X-User-Pubkey")
        .is_some_and(|v| !v.is_empty())
}

/// The people a family rule is about. A storage failure is a 500,
/// never a refusal.
pub(crate) fn load_person(
    store: &Store,
    key: &[u8; PUBKEY_SIZE],
) -> Result<crate::policy::family::Person, Response> {
    crate::policy::family::Person::load(store, key).map_err(|e| {
        eprintln!("api policy: store error reading standing: {e}");
        Response::json_error(500, "Store error")
    })
}

/// Turn a rule's "no" into the response, with a log line.
pub(crate) fn enforce(context: &str, actor: &[u8; PUBKEY_SIZE], verdict: crate::policy::Verdict) -> Result<(), Response> {
    verdict.map_err(|refusal| {
        eprintln!(
            "api policy: refused {context} by {}: {} ({})",
            enroll_key_prefix(actor),
            refusal.message,
            refusal.code
        );
        Response::refused(&refusal)
    })
}

pub(crate) fn handle_login(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate(state, request) {
        Ok(k) => k,
        Err(r) => return r,
    };
    // C re-checks registration after auth (auth already enforces it).
    {
        let store = crate::store::lock_store(&state.store);
        let member = store.membership().is_member(&requester);
        match member {
            Ok(true) => {}
            Ok(false) => return Response::json_error(403, "User not registered"),
            Err(_) => return Response::json_error(500, "Store error"),
        }
    }
    Response::json(
        200,
        format!(
            "{{\"status\":\"success\",\"pubkey\":\"{}\"}}",
            hex_encode(&requester)
        ),
    )
}
