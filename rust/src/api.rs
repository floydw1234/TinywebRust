//! HTTP API handlers.
//!
//! Rust counterpart of the C HTTP API in `src/packages/comm/`
//! (`gossipApi.c`, `messagesApi.c`, `userMessagesApi.c`,
//! `locationApi.c`, `authApi.c` and `request_auth.c`): the
//! TCP/8000 client-facing endpoints for submitting and fetching
//! messages, location updates, gossip peer listing, and health
//! checks.
//!
//! The wire behaviour mirrors the C Mongoose server: same paths,
//! methods, JSON/protobuf response shapes, status codes and CORS
//! headers. The server itself is hand-rolled on
//! `std::net::TcpListener` (one thread per connection) to keep
//! the port dependency-light; no HTTP crate is used.
//!
//! DESIGN.md 2.1: `ClientRequest` disappears as a wire format.
//! `POST /location/update` therefore takes a signed `Envelope`
//! (the shape [`client_request_to_envelope`] — the port of
//! `client_request_converter.c` — would have produced from a C
//! client request), stores it through the envelope location
//! store and broadcasts the envelope itself. Nothing here writes
//! the legacy `gossip_messages` table (DESIGN.md 4.2); messages
//! go to the `user_messages` projection via the store module.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::JoinHandle;
use std::time::{SystemTime, UNIX_EPOCH};

use prost::Message as _;
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::content::{Here, Then};
use crate::gossip::GossipService;
use crate::membership::{FamilyMembership, Membership};
use crate::proto::{
    CalendarEvent, ClientRequest, ConversationList, DeviceCertificate,
    Envelope, Message, MessageList,
};
use crate::store::{
    DatasetKind, DeviceStatus, EventRecord, GroupRecord, LocationRecord, PairingRecord,
    PermissionScope, ReactionRecord, Store, DEFAULT_ENABLED_APPS, PERMISSION_VIEW_LOCATION,
    PUBKEY_SIZE,
};
use crate::validation::{
    self, GossipValidationConfig,
};

/// C `REQUEST_TIMESTAMP_WINDOW`: requests older than this many
/// seconds are rejected as expired.
pub const REQUEST_TIMESTAMP_WINDOW: u64 = 300;
/// Future clock skew tolerated for request timestamps (C: 60s).
pub const REQUEST_FUTURE_SKEW: u64 = 60;
/// Body size limit enforced before protobuf decoding (C: 1 MiB).
pub const MAX_BODY_BYTES: usize = 1024 * 1024;

/// Maximum bytes to accept while reading an inbound HTTP body for
/// this method and path (streaming cap; matches handler limits).
pub fn inbound_body_byte_limit(method: &str, path: &str) -> usize {
    if method.eq_ignore_ascii_case("PUT") && matches!(route(path), Route::Blob { .. }) {
        crate::blobs::MAX_BLOB_BYTES as usize
    } else {
        MAX_BODY_BYTES
    }
}

fn payload_too_large_response(method: &str, path: &str) -> Response {
    let msg = if method.eq_ignore_ascii_case("PUT") && matches!(route(path), Route::Blob { .. }) {
        "Blob too large"
    } else if method.eq_ignore_ascii_case("POST") && path == "/sync/pull" {
        "Body too large"
    } else {
        "Payload too large"
    };
    Response::json_error(413, msg)
}

fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Hex helpers (C: sodium_bin2hex / sodium_hex2bin)
// ---------------------------------------------------------------------------

/// Lowercase hex encoding (libsodium `sodium_bin2hex`).
pub fn hex_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len() * 2);
    for byte in data {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// Strict hex decoding (libsodium `sodium_hex2bin` with no ignore
/// characters): odd length or a non-hex digit is an error.
pub fn hex_decode(hex: &str) -> Option<Vec<u8>> {
    let bytes = hex.as_bytes();
    if bytes.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = char::from(pair[0]).to_digit(16)?;
        let lo = char::from(pair[1]).to_digit(16)?;
        out.push((hi * 16 + lo) as u8);
    }
    Some(out)
}

fn hex_decode_32(hex: &str) -> Option<[u8; 32]> {
    <[u8; 32]>::try_from(hex_decode(hex)?.as_slice()).ok()
}

// ---------------------------------------------------------------------------
// Signed request auth (`request_auth.c`)
// ---------------------------------------------------------------------------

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
            RequestAuthResult::ExpiredTimestamp => "Request timestamp expired",
            RequestAuthResult::FutureTimestamp => "Request timestamp too far in future",
            RequestAuthResult::Error => "Authentication error",
            RequestAuthResult::ReplayDetected => "Replayed request",
            RequestAuthResult::InvalidNonce => "Invalid nonce format",
            RequestAuthResult::InvalidTimestamp => "Invalid X-Timestamp header",
        }
    }
}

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
pub fn compute_request_digest_with_nonce(
    method: &str,
    uri: &str,
    query: &str,
    timestamp: &str,
    pubkey: &[u8; 32],
    nonce: Option<&[u8; 16]>,
    body: &[u8],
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
    let body_hash: [u8; 32] = Sha256::digest(body).into();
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

    /// Record a successful auth and return `true` when this triple
    /// was already seen inside the replay window.
    pub fn note_success(
        &self,
        device: &[u8; 32],
        timestamp: u64,
        signature: &[u8; 64],
        now: u64,
    ) -> bool {
        self.note_success_with_nonce(device, timestamp, signature, None, now)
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

/// Validate a signed request at wall-clock time (C
/// `validate_request_auth`). On success returns the requester's
/// 32-byte public key.
pub fn validate_request_auth(
    request: &Request,
    store: &Store,
    replay: &RequestReplayCache,
) -> Result<[u8; PUBKEY_SIZE], RequestAuthResult> {
    validate_request_auth_at(request, store, replay, now_epoch())
}

/// Shared-space routes an active neighborhood guest may use
/// (brief §2/§3.2): bulletin/groups and messages, photo wall,
/// events and RSVPs, and announcements read. Every other hood
/// route stays member-only, so a guest fails member powers,
/// family admin, monitoring, and hood admin by construction.
/// House-only routes are already refused for everyone on a hood
/// dataset by `neighborhood_refuses_route`.
fn guest_shared_route(r: &Route, method: &str) -> bool {
    match r {
        Route::Groups
        | Route::ContentSubmit
        | Route::ContentRecent
        | Route::SubmitMessage
        | Route::RecentMessages
        | Route::Conversation
        | Route::Conversations
        | Route::PhotoPosts
        | Route::PhotoComments
        | Route::Events
        | Route::EventRsvps
        | Route::Announcements
        | Route::Reactions
        | Route::NeighborhoodVisits
        | Route::NeighborhoodVisitLeave => true,
        Route::Event { .. } => method == "GET" || method == "POST",
        Route::Blob { .. } => method == "GET" || method == "PUT" || method == "HEAD",
        _ => false,
    }
}

/// Hood reads a withdrawn household founder may still make:
/// the neighborhood record itself (`clan`/`members`), so the
/// app can show the neighborhood as withdrawn. Every other
/// hood route stays member-gated for a withdrawn household —
/// the step-6 check below refuses exactly as for a non-member.
fn withdrawn_readable_route(r: &Route, method: &str) -> bool {
    method == "GET"
        && matches!(r, Route::NeighborhoodClan | Route::NeighborhoodMembers)
}

/// Shared-space content types a guest-only caller may submit
/// (see `handle_content_submit`). House announcements are
/// read-only for guests and so appear only in the read set.
fn guest_shared_submit_content_type(content_type: u32) -> bool {
    crate::content::kind(content_type).is_some_and(|k| k.rules().guests_may_submit)
}

/// Content types that exist only in a family's own dataset: a
/// neighborhood answers 404 for them.
fn house_only_content_type(content_type: u32) -> bool {
    crate::content::kind(content_type).is_some_and(|k| k.rules().house_only)
}

/// Shared-space content types a guest-only caller may read via
/// `handle_content_recent`: the submit allowlist plus the house
/// announcement (read-only for guests). Every other type —
/// watch, TV/couch, game, call notes, locations, chores, lobby —
/// is above the fledgling ceiling and refused for guests.
fn guest_shared_read_content_type(content_type: u32) -> bool {
    crate::content::kind(content_type).is_some_and(|k| k.rules().guests_may_read)
}

/// Whether a hood store is still empty for the pair-decision bootstrap:
/// no clan config, no member rows (any status), and no family rosters.
/// While this holds, no principal can be a hood member yet, so pairing
/// approval resolves its approver through the box-local home carry
/// instead (see `authorize_pair_decision`). Reads stay on the
/// membership owners above; a storage failure propagates as `Err`.
fn hood_pair_bootstrap_open(store: &Store) -> crate::store::Result<bool> {
    if !store.neighborhood_members_list()?.is_empty() {
        return Ok(false);
    }
    if !store.neighborhood_family_rosters_list()?.is_empty() {
        return Ok(false);
    }
    Ok(store.clan_config_get().is_none())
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
    // 1. Public key header.
    let pubkey_hex = match request.header("X-User-Pubkey") {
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
    let digest = compute_request_digest_with_nonce(
        &request.method,
        &request.path,
        &request.query,
        &timestamp_str,
        &pubkey,
        nonce.as_ref(),
        &request.body,
    );
    if !validation::verify_signature(&signature, &digest, &pubkey) {
        return Err(RequestAuthResult::InvalidSignature);
    }

    // 6. Membership must hold before a replay slot is recorded
    // (unregistered keys cannot grow the cache). Replay state
    // remains process-local — a restart clears it while timestamps
    // may still be inside the window. Founding bootstrap:
    // `NeighborhoodFound` and `NeighborhoodAccept` are exempt
    // from this step only — the hood dataset is empty on a fresh
    // box, and both handlers carry their own signed authorization,
    // so no caller could ever be a member first. Signature/digest/
    // replay checks above stay intact for them; every other route
    // stays member-gated. Pairing bootstrap (same shape): on a
    // neighborhood dataset whose store is still empty
    // (`hood_pair_bootstrap_open`), `SyncPairApprove` and
    // `SyncPairDeny` are exempt too —
    // replication cannot create the membership a pair approver would
    // need before the pairing that admits replication exists. The
    // handler then carries its own authorization (the box-local home
    // founder through the hood-homes carry); signature/digest/replay
    // checks above stay intact, and the exemption closes as soon as
    // the hood store holds a clan, member row, or roster. A
    // withdrawn household founder keeps step 6 for the two
    // neighborhood-record reads only (`withdrawn_readable_route`:
    // clan/members GET, via `hood_withdrawn_household_founder`),
    // so the flagged record stays readable locally while every
    // other route refuses as for a non-member. On a hood
    // dataset there are no hood users (William, Dec 14, 2026).
    // Who is a member is the dataset's membership owner's answer
    // (`Store::membership`).
    let pair_bootstrap_route = if store.dataset_kind() == DatasetKind::Neighborhood
        && matches!(route(&request.path), Route::SyncPairApprove | Route::SyncPairDeny)
    {
        match hood_pair_bootstrap_open(store) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("request_auth: pair-bootstrap read failed for {}: {e}", hex_encode(&pubkey));
                return Err(RequestAuthResult::Error);
            }
        }
    } else {
        false
    };
    let bootstrap_route = pair_bootstrap_route
        || matches!(
            route(&request.path),
            Route::NeighborhoodFound | Route::NeighborhoodAccept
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
        return Err(RequestAuthResult::UserNotRegistered);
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

// ---------------------------------------------------------------------------
// ClientRequest -> Envelope conversion (`client_request_converter.c`)
// ---------------------------------------------------------------------------

/// Port of `client_request_to_envelope`: field-for-field mapping
/// of a C client request onto an envelope (header fields,
/// payload nonce/ciphertext, ephemeral key, keywraps and the
/// signature are copied verbatim). Returns `None` exactly where
/// the C function returns NULL (missing header, a key field of
/// the wrong length, or an empty ciphertext/wrapped key).
pub fn client_request_to_envelope(request: &ClientRequest) -> Option<Envelope> {
    let req_hdr = request.header.as_ref()?;
    if req_hdr.sender_pubkey.len() != 32 {
        return None;
    }
    for recipient in &req_hdr.recipients_pubkey {
        if recipient.len() != 32 {
            return None;
        }
    }
    if request.payload_nonce.len() != 24
        || request.ephemeral_pubkey.len() != 32
        || request.payload_ciphertext.is_empty()
        || request.signature.len() != 64
    {
        return None;
    }
    let mut keywraps = Vec::with_capacity(request.keywraps.len());
    for wrap in &request.keywraps {
        if wrap.recipient_pubkey.len() != 32
            || wrap.key_nonce.len() != 24
            || wrap.wrapped_key.is_empty()
        {
            return None;
        }
        keywraps.push(crate::proto::RecipientKeyWrap {
            recipient_pubkey: wrap.recipient_pubkey.clone(),
            key_nonce: wrap.key_nonce.clone(),
            wrapped_key: wrap.wrapped_key.clone(),
        });
    }
    Some(Envelope {
        header: Some(crate::proto::EnvelopeHeader {
            version: req_hdr.version,
            content_type: req_hdr.content_type,
            schema_version: req_hdr.schema_version,
            timestamp: req_hdr.timestamp,
            sender_pubkey: req_hdr.sender_pubkey.clone(),
            recipients_pubkey: req_hdr.recipients_pubkey.clone(),
            group_id: req_hdr.group_id.clone(),
        }),
        payload_nonce: request.payload_nonce.clone(),
        ephemeral_pubkey: request.ephemeral_pubkey.clone(),
        payload_ciphertext: request.payload_ciphertext.clone(),
        keywraps,
        signature: request.signature.clone(),
    })
}

/// Every header recipient must have exactly one matching keywrap
/// (the envelope analogue of C `client_request_validate_recipients`,
/// applied to a converted submission).
fn envelope_recipients_have_keywraps(envelope: &Envelope) -> bool {
    let Some(header) = envelope.header.as_ref() else {
        return false;
    };
    if header.recipients_pubkey.is_empty()
        || envelope.keywraps.len() != header.recipients_pubkey.len()
    {
        return false;
    }
    header.recipients_pubkey.iter().all(|recipient| {
        envelope
            .keywraps
            .iter()
            .any(|w| w.recipient_pubkey.len() == 32 && &w.recipient_pubkey == recipient)
    })
}

// ---------------------------------------------------------------------------
// HTTP request/response types and routing
// ---------------------------------------------------------------------------

/// One parsed HTTP request. `path` is the URI without the query
/// string (Mongoose `hm->uri`), `query` the raw query without `?`
/// (Mongoose `hm->query`).
#[derive(Debug, Clone)]
pub struct Request {
    pub method: String,
    pub path: String,
    pub query: String,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

impl Request {
    /// Case-insensitive header lookup (C `mg_http_get_header`).
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(&name.to_ascii_lowercase())
            .map(|v| v.as_str())
    }

    /// One URL-decoded query variable (C `mg_http_get_var`).
    pub fn query_var(&self, name: &str) -> Option<String> {
        for pair in self.query.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (key, value) = match pair.split_once('=') {
                Some((k, v)) => (k, v),
                None => (pair, ""),
            };
            if url_decode(key) == name {
                return Some(url_decode(value));
            }
        }
        None
    }
}

/// Percent/`+` decoding for query variables.
fn url_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
                match u8::from_str_radix(hex, 16) {
                    Ok(b) => {
                        out.push(b);
                        i += 3;
                    }
                    Err(_) => {
                        out.push(bytes[i]);
                        i += 1;
                    }
                }
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// One HTTP response: status, optional content type and raw body.
/// `Access-Control-Allow-Origin: *` is added on the wire for
/// every response, as every C handler does.
#[derive(Debug, Clone)]
pub struct Response {
    pub status: u16,
    pub content_type: Option<String>,
    pub body: Vec<u8>,
    /// Extra headers (used by the global OPTIONS reply).
    pub extra_headers: Vec<(String, String)>,
    /// HEAD answer: headers (incl. Content-Length) describe
    /// the body a GET would return, but no body goes on the wire.
    pub suppress_body: bool,
}

impl Response {
    pub(crate) fn json(status: u16, body: impl Into<String>) -> Self {
        Response {
            status,
            content_type: Some("application/json".to_string()),
            body: body.into().into_bytes(),
            extra_headers: Vec::new(),
            suppress_body: false,
        }
    }
    pub(crate) fn json_error(status: u16, error: &str) -> Self {
        Response::json(status, json!({ "error": error }).to_string())
    }
    /// A permission refusal: `error` is the sentence, `code` says
    /// which rule, so a phone can refresh its flags and explain.
    fn refused(refusal: &crate::policy::Refusal) -> Self {
        Response::json(
            refusal.status,
            json!({ "error": refusal.message, "code": refusal.code }).to_string(),
        )
    }
    fn content_refused(refusal: &crate::content::Refusal) -> Self {
        match refusal.code {
            Some(code) => Response::json(
                refusal.status,
                json!({ "error": refusal.message, "code": code }).to_string(),
            ),
            None => Response::json_error(refusal.status, &refusal.message),
        }
    }
    fn plain(status: u16, body: &str) -> Self {
        Response {
            status,
            content_type: None,
            body: body.as_bytes().to_vec(),
            extra_headers: Vec::new(),
            suppress_body: false,
        }
    }
    fn protobuf(status: u16, body: Vec<u8>) -> Self {
        Response {
            status,
            content_type: Some("application/x-protobuf".to_string()),
            body,
            extra_headers: Vec::new(),
            suppress_body: false,
        }
    }
    fn empty(status: u16) -> Self {
        Response {
            status,
            content_type: None,
            body: Vec::new(),
            extra_headers: Vec::new(),
            suppress_body: false,
        }
    }
}

/// The routes the C dispatcher knows, in dispatch order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Route {
    /// `POST /gossip/message` (gossipApi.c)
    GossipMessage,
    /// `GET /gossip/peers` (gossipApi.c)
    GossipPeers,
    /// `GET /health` (gossipApi.c)
    Health,
    /// `GET /node/info` — node identity incl. TLS cert pin.
    NodeInfo,
    /// `POST /messages/submit` (messagesApi.c)
    SubmitMessage,
    /// `GET /messages/recent` (userMessagesApi.c)
    RecentMessages,
    /// `GET /messages/conversation` (userMessagesApi.c)
    Conversation,
    /// `GET /messages/conversations` (userMessagesApi.c)
    Conversations,
    /// `GET /users` (userMessagesApi.c)
    Users,
    /// `POST /location/update` (locationApi.c)
    LocationUpdate,
    /// `GET /location/:user_id` (locationApi.c)
    Location { user_id: String },
    /// `GET /location/history/:user_id` (locationApi.c)
    LocationHistory { user_id: String },
    /// `POST /auth/login` (authApi.c)
    Login,
    /// `POST /enroll/begin` (Phase B3, DESIGN.md §5)
    EnrollBegin,
    /// `POST /enroll/approve` (Phase B3, DESIGN.md §5)
    EnrollApprove,
    /// `GET /enroll/status` (Phase B3, DESIGN.md §5)
    EnrollStatus,
    /// `GET /enroll/pending` — signed approver lookup by pairing
    /// code, or (no `code`) the list of pending enrollments.
    EnrollPending,
    /// `POST /enroll/presence-challenge` — signed parent-minted
    /// single-use Bluetooth presence challenge for a pending
    /// enrollment.
    EnrollPresenceChallenge,
    /// `POST /enroll/backup-approve` — backup-key device blessing (Brief BK1).
    EnrollBackupApprove,
    /// `GET|POST /enroll/remote-invite` — founder-signed remote invite.
    EnrollRemoteInvite,
    /// `POST /enroll/remote-invite/cancel` — founder cancels the invite.
    EnrollRemoteInviteCancel,
    /// `POST /enroll/remote-redeem` — joiner redeems with the word key.
    EnrollRemoteRedeem,
    /// `GET|PUT /family/remote-add` — founder-only remote-add switch.
    FamilyRemoteAdd,
    /// `GET|POST|DELETE /members/backup-key` — per-member backup key (Brief BK1).
    MembersBackupKey,
    /// `POST /setup/founder` (first-run setup)
    SetupFounder,
    /// `GET /setup/status` (first-run setup)
    SetupStatus,
    /// `GET|POST /groups` (Phase C1, DESIGN.md §5)
    Groups,
    /// `POST /groups/:id/members` (Phase C1, DESIGN.md §5)
    GroupMembers { group_id: String },
    /// `DELETE /groups/:id/members/:pubkey` (Phase C1)
    GroupMember { group_id: String, member: String },
    /// `GET /devices` (Phase C1, DESIGN.md §5)
    Devices,
    /// `POST /devices/revoke` (Phase C1, DESIGN.md §5)
    RevokeDevice,
    /// `GET /household/devices` (Phase C4, DESIGN.md §5)
    HouseholdDevices,
    /// `POST /content/submit` (Phase C2, DESIGN.md §5)
    ContentSubmit,
    /// `GET /content/recent` (Phase C2, DESIGN.md §5)
    ContentRecent,
    /// `GET /groups/:id/share-recipients` (Phase C2)
    GroupShareRecipients { group_id: String },
    /// `GET|POST /events` (Phase C3, DESIGN.md §5)
    Events,
    /// `GET|PUT|POST|DELETE /events/:id` (Phase C3)
    Event { event_id: String },
    /// `GET /reactions` — current reactions for one thread context.
    Reactions,
    /// `GET /locations` — current location per sharing member.
    Locations,
    /// `PUT|GET /blobs/:id` — blob ciphertext transfer (Phase D1).
    Blob { blob_id: String },
    /// `GET|POST /household/config` — enabled Apps (Phase D1).
    HouseholdConfig,
    /// `GET|POST|DELETE /family/parent-links` — parent–child links.
    FamilyParentLinks,
    /// `GET|POST /family/roles` — flat household member roles.
    FamilyRoles,
    /// `GET|PUT /family/visibility` — parental visibility per child.
    FamilyVisibility,
    /// `GET /monitoring/conversations` — a kid's conversations (metadata).
    MonitoringConversations,
    /// `GET /monitoring/thread` — one thread's stored records (Full).
    MonitoringThread,
    /// `GET /monitoring/messages` — recent records across a kid's threads (Full).
    MonitoringMessages,
    /// `GET /monitoring/flags` — a kid's flag inbox (metadata).
    MonitoringFlags,
    /// `GET|PUT /family/monitoring` — founder-only monitoring switch.
    FamilyMonitoring,
    /// `GET|PUT /family/box-capabilities` — per-box key-holder flags.
    FamilyBoxCapabilities,
    /// `POST /family/remove` — remove a household member.
    FamilyRemove,
    /// `GET /watch/items` — Watch library listing.
    WatchItems,
    /// `DELETE /watch/items/:id` — remove one library item.
    WatchItem { item_id: String },

/// `GET /watch/progress` — own Watch resume progress.
    WatchProgress,
    /// `POST /watch/stream-token` — issue a playback token.
    WatchStreamToken,
    /// `GET /calls/signals` — call signals addressed to the caller.
    CallSignals,
    /// `GET /calls/turn-credentials` — fresh TURN iceServers.
    CallTurnCredentials,
    /// `POST /calls/stats` — finished-call summary.
    CallStats,
    /// `POST /push/register` — register the caller's push token.
    PushRegister,
    /// `POST /push/unregister` — delete the caller's push token.
    PushUnregister,
    /// `GET /watch/tv` — current living-room TV state.
    WatchTv,
    /// `GET /watch/couch` — currently seated members for the TV session.
    WatchCouch,
    /// `GET /watch/chat` — couch chat lines for one session.
    WatchChat,
    /// `GET /missed-notes` — missed-call notes for the caller.
    MissedNotes,
    /// `GET /games` — every game record held (the game-room tables).
    Games,
    /// `GET /game-chat` — match-chat lines for one game.
    GameChat,
    /// `GET /photo-comments` — comments on one photo blob.
    PhotoComments,
    /// `GET /photo-posts` — photo-wall posts (live photo blobs + posts).
    PhotoPosts,
    /// `GET /events/rsvps` — RSVPs for one calendar event.
    EventRsvps,
    /// `GET /lobby/presence` — who is in a voice lobby room.
    LobbyPresence,
    /// `GET /lobby/signals` — pending lobby mesh signals.
    LobbySignals,
    /// `GET /announcements` — parent house intercom feed.
    Announcements,
    /// `GET /chores` — household chore chart with folded state.
    Chores,
    /// `GET /sync/fingerprint` — this box's household sync fingerprint.
    SyncFingerprint,
    /// `POST /sync/checkin` — compare a peer's fingerprint against ours.
    SyncCheckin,
    /// `GET /sync/digests` — every record digest this box holds.
    SyncDigests,
    /// `POST /sync/pull` — serve the records a peer lacks, by digest.
    SyncPull,
    /// `GET /sync/blob-fingerprint` — this box's blob-set fingerprint.
    SyncBlobFingerprint,
    /// `GET /sync/blob-ids` — every blob id this box holds.
    SyncBlobIds,
    /// `GET /sync/blob?id=` — one blob's ciphertext, raw.
    SyncBlob,
    /// `GET /sync/status` — per-peer sync state for the app.
    SyncStatus,
    /// `GET /sync/peers` — gossip address book (enrolled devices).
    SyncPeers,
    /// `GET /sync/roster` — node-signed household roster snapshot.
    SyncRoster,
    /// `POST /sync/pair/request` — a new box introduces itself.
    SyncPairRequest,
    /// `GET /sync/pair/pending` — pending box-pair requests.
    SyncPairPending,
    /// `POST /sync/pair/approve` — parent approves a box pair.
    SyncPairApprove,
    /// `POST /sync/pair/deny` — parent denies a box pair.
    SyncPairDeny,
    /// `GET /sync/pair/status` — requesting box polls approval.
    SyncPairStatus,
    /// `GET /sync/message-digests` — every chat message digest held.
    SyncMessageDigests,
    /// `POST /sync/message-pull` — serve chat messages by digest.
    SyncMessagePull,
    /// `GET /neighborhood/members` — member households of this dataset.
    NeighborhoodMembers,
    /// `POST /neighborhood/admit` — neighborhood founder admits a household.
    NeighborhoodAdmit,
    /// `POST /neighborhood/accept` — household founder accepts admission.
    NeighborhoodAccept,
    /// `POST /neighborhood/found` — neighborhood founder founds the clan.
    NeighborhoodFound,
    /// `GET /neighborhood/clan` — clan-config + member households.
    NeighborhoodClan,
    /// `POST /neighborhood/remove` — neighborhood founder removes a household.
    NeighborhoodRemove,
    /// `POST /neighborhood/withdraw` — household founder withdraws.
    NeighborhoodWithdraw,
    /// `POST /neighborhood/decline` — decline cleanup on the founding hood.
    NeighborhoodDecline,
    /// `POST /neighborhood/invite` — neighborhood founder issues a founding invite (Front Door, primary).
    NeighborhoodInvite,
    /// `POST /neighborhood/roster` — household founder pushes a refreshed signed family roster.
    NeighborhoodRoster,
    /// `POST /neighborhood/visit/knock` — visitor knocks on a host family's home.
    NeighborhoodVisitKnock,
    /// `POST /neighborhood/visit/admit` — host founder admits a knocked guest.
    NeighborhoodVisitAdmit,
    /// `POST /neighborhood/visit/deny` — host founder denies a knock.
    NeighborhoodVisitDeny,
    /// `POST /neighborhood/visit/leave` — guest leaves a visit.
    NeighborhoodVisitLeave,
    /// `POST /neighborhood/visit/revoke` — host founder revokes a visit.
    NeighborhoodVisitRevoke,
    /// `GET /neighborhood/visits` — visits by host family or by visitor.
    NeighborhoodVisits,
    /// `POST /frontdoor/inbox/deliver` — box-to-box invitation delivery.
    FrontdoorDeliver,
    /// `POST /frontdoor/inbox/redeem` — words fallback delivers into the inbox.
    FrontdoorRedeem,
    /// `GET /frontdoor/inbox` — founder-only Front Door inbox.
    FrontdoorInbox,
    /// `POST /frontdoor/inbox/accept` — founder buy-in from the inbox.
    FrontdoorAccept,
    /// `POST /frontdoor/inbox/decline` — founder declines from the inbox.
    FrontdoorDecline,
    /// `POST /frontdoor/inbox/declined` — founding box learns of a decline.
    FrontdoorDeclined,
    /// No route matched: C replies 404.
    NotFound,
}

/// Match a path to its route, mirroring the C dispatch:
/// exact matches first, then the `/location/` prefix with
/// `/location/history/` taking precedence over `/location/:id`.
pub fn route(path: &str) -> Route {
    match path {
        "/gossip/message" => Route::GossipMessage,
        "/gossip/peers" => Route::GossipPeers,
        "/health" => Route::Health,
        "/node/info" => Route::NodeInfo,
        "/messages/submit" => Route::SubmitMessage,
        "/messages/recent" => Route::RecentMessages,
        "/messages/conversation" => Route::Conversation,
        "/messages/conversations" => Route::Conversations,
        "/users" => Route::Users,
        "/location/update" => Route::LocationUpdate,
        "/auth/login" => Route::Login,
        "/enroll/begin" => Route::EnrollBegin,
        "/enroll/approve" => Route::EnrollApprove,
        "/enroll/status" => Route::EnrollStatus,
        "/enroll/pending" => Route::EnrollPending,
        "/enroll/presence-challenge" => Route::EnrollPresenceChallenge,
        "/enroll/backup-approve" => Route::EnrollBackupApprove,
        "/enroll/remote-invite" => Route::EnrollRemoteInvite,
        "/enroll/remote-invite/cancel" => Route::EnrollRemoteInviteCancel,
        "/enroll/remote-redeem" => Route::EnrollRemoteRedeem,
        "/family/remote-add" => Route::FamilyRemoteAdd,
        "/members/backup-key" => Route::MembersBackupKey,
        "/setup/founder" => Route::SetupFounder,
        "/setup/status" => Route::SetupStatus,
        "/groups" => Route::Groups,
        "/content/submit" => Route::ContentSubmit,
        "/content/recent" => Route::ContentRecent,
        "/devices" => Route::Devices,
        "/devices/revoke" => Route::RevokeDevice,
        "/household/devices" => Route::HouseholdDevices,
        "/events" => Route::Events,
        "/reactions" => Route::Reactions,
        "/locations" => Route::Locations,
        "/household/config" => Route::HouseholdConfig,
        "/family/parent-links" => Route::FamilyParentLinks,
        "/family/roles" => Route::FamilyRoles,
        "/family/visibility" => Route::FamilyVisibility,
        "/monitoring/conversations" => Route::MonitoringConversations,
        "/monitoring/thread" => Route::MonitoringThread,
        "/monitoring/messages" => Route::MonitoringMessages,
        "/monitoring/flags" => Route::MonitoringFlags,
        "/family/monitoring" => Route::FamilyMonitoring,
        "/family/box-capabilities" => Route::FamilyBoxCapabilities,
        "/family/remove" => Route::FamilyRemove,
        "/watch/items" => Route::WatchItems,
        "/watch/progress" => Route::WatchProgress,
        "/watch/stream-token" => Route::WatchStreamToken,
        "/calls/signals" => Route::CallSignals,
        "/calls/turn-credentials" => Route::CallTurnCredentials,
        "/calls/stats" => Route::CallStats,
        "/push/register" => Route::PushRegister,
        "/push/unregister" => Route::PushUnregister,
        "/watch/tv" => Route::WatchTv,
        "/watch/couch" => Route::WatchCouch,
        "/watch/chat" => Route::WatchChat,
        "/missed-notes" => Route::MissedNotes,
        "/games" => Route::Games,
        "/game-chat" => Route::GameChat,
        "/photo-comments" => Route::PhotoComments,
        "/photo-posts" => Route::PhotoPosts,
        "/events/rsvps" => Route::EventRsvps,
        "/lobby/presence" => Route::LobbyPresence,
        "/lobby/signals" => Route::LobbySignals,
        "/announcements" => Route::Announcements,
        "/chores" => Route::Chores,
        "/sync/fingerprint" => Route::SyncFingerprint,
        "/sync/checkin" => Route::SyncCheckin,
        "/sync/digests" => Route::SyncDigests,
        "/sync/pull" => Route::SyncPull,
        "/sync/blob-fingerprint" => Route::SyncBlobFingerprint,
        "/sync/blob-ids" => Route::SyncBlobIds,
        "/sync/blob" => Route::SyncBlob,
        "/sync/status" => Route::SyncStatus,
        "/sync/peers" => Route::SyncPeers,
        "/sync/roster" => Route::SyncRoster,
        "/sync/pair/request" => Route::SyncPairRequest,
        "/sync/pair/pending" => Route::SyncPairPending,
        "/sync/pair/approve" => Route::SyncPairApprove,
        "/sync/pair/deny" => Route::SyncPairDeny,
        "/sync/pair/status" => Route::SyncPairStatus,
        "/sync/message-digests" => Route::SyncMessageDigests,
        "/sync/message-pull" => Route::SyncMessagePull,
        "/neighborhood/members" => Route::NeighborhoodMembers,
        "/neighborhood/admit" => Route::NeighborhoodAdmit,
        "/neighborhood/accept" => Route::NeighborhoodAccept,
        "/neighborhood/found" => Route::NeighborhoodFound,
        "/neighborhood/clan" => Route::NeighborhoodClan,
        "/neighborhood/remove" => Route::NeighborhoodRemove,
        "/neighborhood/withdraw" => Route::NeighborhoodWithdraw,
        "/neighborhood/decline" => Route::NeighborhoodDecline,
        "/neighborhood/invite" => Route::NeighborhoodInvite,
        "/neighborhood/roster" => Route::NeighborhoodRoster,
        "/neighborhood/visit/knock" => Route::NeighborhoodVisitKnock,
        "/neighborhood/visit/admit" => Route::NeighborhoodVisitAdmit,
        "/neighborhood/visit/deny" => Route::NeighborhoodVisitDeny,
        "/neighborhood/visit/leave" => Route::NeighborhoodVisitLeave,
        "/neighborhood/visit/revoke" => Route::NeighborhoodVisitRevoke,
        "/neighborhood/visits" => Route::NeighborhoodVisits,
        "/frontdoor/inbox/deliver" => Route::FrontdoorDeliver,
        "/frontdoor/inbox/redeem" => Route::FrontdoorRedeem,
        "/frontdoor/inbox" => Route::FrontdoorInbox,
        "/frontdoor/inbox/accept" => Route::FrontdoorAccept,
        "/frontdoor/inbox/decline" => Route::FrontdoorDecline,
        "/frontdoor/inbox/declined" => Route::FrontdoorDeclined,
        _ => {
            if let Some(rest) = path.strip_prefix("/blobs/") {
                if !rest.is_empty() && !rest.contains('/') {
                    return Route::Blob {
                        blob_id: rest.to_string(),
                    };
                }
            }
            if let Some(rest) = path.strip_prefix("/events/") {
                if !rest.is_empty() && !rest.contains('/') {
                    return Route::Event {
                        event_id: rest.to_string(),
                    };
                }
            }
            if let Some(rest) = path.strip_prefix("/watch/items/") {
                if !rest.is_empty() && !rest.contains('/') {
                    return Route::WatchItem {
                        item_id: rest.to_string(),
                    };
                }
            }
            if let Some(rest) = path.strip_prefix("/groups/") {
                let parts: Vec<&str> = rest.split('/').collect();
                match parts.as_slice() {
                    [id, "share-recipients"] if !id.is_empty() => {
                        return Route::GroupShareRecipients {
                            group_id: id.to_string(),
                        };
                    }
                    [id, "members"] if !id.is_empty() => {
                        return Route::GroupMembers {
                            group_id: id.to_string(),
                        };
                    }
                    [id, "members", member] if !id.is_empty() && !member.is_empty() => {
                        return Route::GroupMember {
                            group_id: id.to_string(),
                            member: member.to_string(),
                        };
                    }
                    _ => {}
                }
            }
            if let Some(rest) = path.strip_prefix("/location/history/") {
                if !rest.is_empty() && !rest.contains('/') {
                    return Route::LocationHistory {
                        user_id: rest.to_string(),
                    };
                }
            }
            if let Some(rest) = path.strip_prefix("/location/") {
                if !rest.is_empty() && !rest.contains('/') {
                    return Route::Location {
                        user_id: rest.to_string(),
                    };
                }
            }
            Route::NotFound
        }
    }
}

/// `Access-Control-Allow-Methods` for the global OPTIONS handler
/// in gossipApi.c.
fn allowed_methods_for(path: &str) -> &'static str {
    match path {
        "/members/backup-key" => "GET, POST, DELETE, OPTIONS",
        "/messages/submit" | "/gossip/message" | "/location/update" | "/enroll/begin"
        | "/enroll/approve" | "/enroll/presence-challenge" | "/enroll/backup-approve"
        | "/setup/founder" | "/devices/revoke"
        | "/content/submit" | "/push/register" | "/push/unregister" => {
            "POST, OPTIONS"
        }
        "/groups" => "GET, POST, OPTIONS",
        _ if path.starts_with("/groups/") => "GET, POST, DELETE, OPTIONS",
        "/events" => "GET, POST, OPTIONS",
        "/reactions" => "GET, OPTIONS",
        "/locations" => "GET, OPTIONS",
        "/household/config" => "GET, POST, OPTIONS",
        "/family/parent-links" => "GET, POST, DELETE, OPTIONS",
        "/family/roles" => "GET, POST, OPTIONS",
        "/family/visibility" => "GET, PUT, OPTIONS",
        "/monitoring/conversations" | "/monitoring/thread" | "/monitoring/messages"
        | "/monitoring/flags" => "GET, OPTIONS",
        "/family/monitoring" => "GET, PUT, OPTIONS",
        "/family/remote-add" => "GET, PUT, OPTIONS",
        "/enroll/remote-invite" => "GET, POST, OPTIONS",
        "/enroll/remote-invite/cancel" => "POST, OPTIONS",
        "/enroll/remote-redeem" => "POST, OPTIONS",
        "/family/box-capabilities" => "GET, PUT, OPTIONS",
        "/family/remove" => "POST, OPTIONS",
        "/watch/items" | "/watch/progress" => "GET, OPTIONS",
        _ if path.starts_with("/watch/items/") => "DELETE, OPTIONS",
        "/watch/stream-token" => "POST, OPTIONS",
        "/calls/signals" => "GET, OPTIONS",
        "/calls/turn-credentials" => "GET, OPTIONS",
        "/calls/stats" => "POST, OPTIONS",
        "/watch/tv" | "/watch/couch" | "/watch/chat" => "GET, OPTIONS",
        "/missed-notes" => "GET, OPTIONS",
        "/games" | "/game-chat" | "/photo-comments" | "/photo-posts" | "/events/rsvps" | "/lobby/presence"
        | "/lobby/signals" | "/announcements" | "/chores" => {
            "GET, OPTIONS"
        }
        "/sync/fingerprint" => "GET, OPTIONS",
        "/sync/checkin" => "POST, OPTIONS",
        "/sync/digests" => "GET, OPTIONS",
        "/sync/pull" => "POST, OPTIONS",
        "/sync/blob-fingerprint" | "/sync/blob-ids" | "/sync/blob" => "GET, OPTIONS",
        "/sync/status" | "/sync/peers" => "GET, OPTIONS",
        "/sync/roster" => "GET, OPTIONS",
        "/sync/pair/request" | "/sync/pair/approve" | "/sync/pair/deny" => "POST, OPTIONS",
        "/sync/pair/pending" | "/sync/pair/status" => "GET, OPTIONS",
        "/sync/message-digests" => "GET, OPTIONS",
        "/sync/message-pull" => "POST, OPTIONS",
        "/neighborhood/members" => "GET, OPTIONS",
        "/neighborhood/admit" | "/neighborhood/accept" => "POST, OPTIONS",
        "/neighborhood/found" | "/neighborhood/remove" | "/neighborhood/withdraw"
        | "/neighborhood/decline" | "/neighborhood/invite" | "/neighborhood/roster" => "POST, OPTIONS",
        "/neighborhood/clan" => "GET, OPTIONS",
        "/neighborhood/visit/knock" | "/neighborhood/visit/admit" | "/neighborhood/visit/deny"
        | "/neighborhood/visit/leave" | "/neighborhood/visit/revoke" => "POST, OPTIONS",
        "/neighborhood/visits" => "GET, OPTIONS",
        "/frontdoor/inbox" => "GET, OPTIONS",
        "/frontdoor/inbox/deliver" | "/frontdoor/inbox/redeem" | "/frontdoor/inbox/accept"
        | "/frontdoor/inbox/decline" | "/frontdoor/inbox/declined" => "POST, OPTIONS",
        _ if path.starts_with("/blobs/") => "GET, HEAD, PUT, OPTIONS",
        _ if path.starts_with("/events/") => "GET, POST, PUT, DELETE, OPTIONS",
        "/content/recent" => "GET, OPTIONS",
        "/gossip/peers"
        | "/health"
        | "/node/info"
        | "/messages/recent"
        | "/messages/conversation"
        | "/messages/conversations"
        | "/users"
        | "/devices"
        | "/household/devices"
        | "/enroll/status"
        | "/enroll/pending"
        | "/setup/status" => "GET, OPTIONS",
        _ if path.starts_with("/location/") => "GET, OPTIONS",
        _ => "GET, POST, OPTIONS",
    }
}

// ---------------------------------------------------------------------------
// Shared API state and the HTTP server
// ---------------------------------------------------------------------------

/// State shared by all API connections: the node store, the
/// gossip service (for broadcasts; `None` in tests) and the
/// gossip validation limits from the node config.
#[derive(Clone)]
pub struct ApiState {
    pub store: Arc<Mutex<Store>>,
    pub gossip: Option<Arc<Mutex<GossipService>>>,
    pub validation_config: GossipValidationConfig,
    /// Directory holding blob ciphertext files, named by
    /// blob id (Phase D1). Defaults to a per-process scratch
    /// dir; the node binary points it at `state/blobs` and
    /// tests point it at a scratch dir of their own.
    pub blob_dir: std::path::PathBuf,
    /// Push wake service (control-plane URL + secret + sender),
    /// `None` when wake-ups are disabled (no wake secret
    /// configured): push registration still works, call INVITEs
    /// simply wake nobody.
    pub wake_service: Option<Arc<crate::push::WakeService>>,
    /// TURN credentials service (control-plane URL + wake
    /// secret + fetcher + 1h cache), `None` when no wake secret
    /// is configured: turn-credentials then replies 503.
    pub turn_service: Option<Arc<crate::turn::TurnService>>,
    /// This box's reachable address for approved pair status
    /// (`GET /sync/pair/status`); empty uses `"unknown"`.
    pub node_address: String,
    /// This box's HTTP API port (same).
    pub node_api_port: u16,
    /// This box's gossip UDP port (`GET /sync/pair/status` peer info).
    pub node_gossip_port: u16,
    /// This box's node Ed25519 public key (pair-status peer info).
    pub node_pubkey: Option<[u8; PUBKEY_SIZE]>,
    /// This dataset's own reader (encryption) Ed25519 public key, a
    /// SEPARATE keypair from the node signing key (Brief S1) and
    /// from every sibling dataset's reader key (shim-pin-lifecycle);
    /// `GET /health` advertises it as `reader_pubkey` so peers seal
    /// wrapped keys for this dataset to it.
    pub reader_pubkey: Option<[u8; PUBKEY_SIZE]>,
    /// This dataset's own auto-scanner (Brief S3), built on this
    /// dataset's reader keypair: freshly stored messages are
    /// scanned for monitored kids; `None` disables scanning.
    pub scanner: Option<Arc<crate::scanner::BoxScanner>>,
    /// LIGHT posture for this box's dataset: no box-share reading
    /// keys are held, so box shares are refused at submit even if
    /// a scanner is attached.
    pub dataset_light: bool,
    /// Validator opt-out for this neighborhood dataset on this
    /// box: no store, forward, or validate. Every route on this
    /// dataset refuses 403 while true. Box-local config only.
    pub validator_off: bool,
    /// P5: this dataset is a neighborhood (shared) space. House-only
    /// routes/content (chores, location, bedrooms/household devices,
    /// monitoring, visibility) are absent by construction here.
    pub is_neighborhood: bool,
    /// P5 visibility carry-over: box-local home stores keyed by
    /// household founder, set only on neighborhood datasets.
    /// Hood code resolves a member's home via the membership graph,
    /// not a single primary alias.
    pub hood_homes: crate::hood_homes::HoodHomeStores,
    /// Relay mode (cloud relay): only encrypted traffic routes
    /// are served; everything else is refused at the gate.
    pub relay_mode: bool,
    /// Short-lived replay cache for TWREQUEST-authenticated HTTP.
    pub request_replay_cache: Arc<RequestReplayCache>,
    /// Short-lived replay cache for node-authenticated sync HTTP.
    pub node_auth_replay_cache: Arc<crate::sync::NodeAuthReplayCache>,
    /// Throttle rapid unauthenticated `/enroll/begin` from the same pair.
    pub enroll_begin_throttle: Arc<EnrollBeginThrottle>,
    /// SHA-256 fingerprint (hex) of the box TLS certificate for
    /// client pinning — box identity (one listener, one cert),
    /// recorded on this dataset from the box owner at build time,
    /// never copied from a sibling dataset; unset in unit tests
    /// that bypass the listener.
    pub tls_cert_sha256: Option<String>,
    /// Hood-removal purge: this neighborhood dataset copy has been
    /// retired on this box (see `Store::hood_purge_due`: a local
    /// household `removed` by the neighborhood, or the founding
    /// household tombstoned on a non-founder box — never a local
    /// self-withdrawal, whose flagged copy stays). Once set,
    /// every request on this state refuses 404.
    pub retired: Arc<AtomicBool>,
}

impl ApiState {
    pub fn new(
        store: Arc<Mutex<Store>>,
        gossip: Option<Arc<Mutex<GossipService>>>,
        validation_config: GossipValidationConfig,
    ) -> Self {
        ApiState {
            store,
            gossip,
            validation_config,
            blob_dir: std::env::temp_dir()
                .join(format!("tinyweb-blobs-{}", std::process::id())),
            wake_service: None,
            turn_service: None,
            node_address: String::new(),
            node_api_port: 0,
            node_gossip_port: 0,
            node_pubkey: None,
            reader_pubkey: None,
            scanner: None,
            dataset_light: false,
            validator_off: false,
            is_neighborhood: false,
            hood_homes: crate::hood_homes::HoodHomeStores::default(),
            relay_mode: false,
            request_replay_cache: Arc::new(RequestReplayCache::new()),
            node_auth_replay_cache: Arc::new(crate::sync::NodeAuthReplayCache::new()),
            enroll_begin_throttle: Arc::new(EnrollBeginThrottle::new()),
            tls_cert_sha256: None,
            retired: Arc::new(AtomicBool::new(false)),
        }
    }

    /// [`ApiState::new`] with an explicit blob directory
    /// (the node binary's `state/blobs`).
    pub fn with_blob_dir(
        store: Arc<Mutex<Store>>,
        gossip: Option<Arc<Mutex<GossipService>>>,
        validation_config: GossipValidationConfig,
        blob_dir: std::path::PathBuf,
    ) -> Self {
        ApiState {
            store,
            gossip,
            validation_config,
            blob_dir,
            wake_service: None,
            turn_service: None,
            node_address: String::new(),
            node_api_port: 0,
            node_gossip_port: 0,
            node_pubkey: None,
            reader_pubkey: None,
            scanner: None,
            dataset_light: false,
            validator_off: false,
            is_neighborhood: false,
            hood_homes: crate::hood_homes::HoodHomeStores::default(),
            relay_mode: false,
            request_replay_cache: Arc::new(RequestReplayCache::new()),
            node_auth_replay_cache: Arc::new(crate::sync::NodeAuthReplayCache::new()),
            enroll_begin_throttle: Arc::new(EnrollBeginThrottle::new()),
            tls_cert_sha256: None,
            retired: Arc::new(AtomicBool::new(false)),
        }
    }

    /// [`ApiState::new`] with a push wake service (the node
    /// binary wires the configured one; tests wire a local one).
    pub fn with_wake_service(mut self, wake_service: Option<Arc<crate::push::WakeService>>) -> Self {
        self.wake_service = wake_service;
        self
    }

    /// [`ApiState::new`] with a TURN credentials service.
    pub fn with_turn_service(mut self, turn_service: Option<Arc<crate::turn::TurnService>>) -> Self {
        self.turn_service = turn_service;
        self
    }

    /// [`ApiState::new`] with this box's reader (encryption) pubkey
    /// (Brief S1); advertised as `reader_pubkey` by `GET /health`.
    pub fn with_reader_pubkey(
        mut self,
        reader_pubkey: Option<[u8; PUBKEY_SIZE]>,
    ) -> Self {
        self.reader_pubkey = reader_pubkey;
        self
    }

    /// [`ApiState::new`] with the validator opt-out posture.
    pub fn with_validator_off(mut self, off: bool) -> Self {
        self.validator_off = off;
        self
    }

    /// [`ApiState::new`] with the LIGHT dataset posture.
    pub fn with_dataset_light(mut self, light: bool) -> Self {
        self.dataset_light = light;
        self
    }

    /// P5: mark this dataset as a neighborhood space.
    pub fn with_neighborhood(mut self, neighborhood: bool) -> Self {
        self.is_neighborhood = neighborhood;
        crate::store::lock_store(&self.store).set_dataset_kind(if neighborhood {
            DatasetKind::Neighborhood
        } else {
            DatasetKind::Home
        });
        self
    }

    /// P5: wire box-local home store(s) for hood membership resolution.
    pub fn with_home_carry(
        mut self,
        home_store: Option<Arc<Mutex<Store>>>,
        home_scanner: Option<Arc<crate::scanner::BoxScanner>>,
    ) -> Self {
        if let Some(store) = home_store {
            self.hood_homes = crate::hood_homes::HoodHomeStores::register(store, home_scanner);
        }
        self
    }

    pub fn with_hood_homes(mut self, homes: crate::hood_homes::HoodHomeStores) -> Self {
        self.hood_homes = homes;
        self
    }

    /// [`ApiState::new`] with relay mode (cloud relay gate).
    pub fn with_relay_mode(mut self, relay: bool) -> Self {
        self.relay_mode = relay;
        self
    }

    /// [`ApiState::new`] with the box auto-scanner (Brief S3).
    pub fn with_scanner(
        mut self,
        scanner: Option<Arc<crate::scanner::BoxScanner>>,
    ) -> Self {
        self.scanner = scanner;
        self
    }

    /// Advertised hostname, API port, and node key for pair-status
    /// replies.
    pub fn with_node_identity(
        mut self,
        address: String,
        api_port: u16,
        gossip_port: u16,
        node_pubkey: Option<[u8; PUBKEY_SIZE]>,
    ) -> Self {
        self.node_address = address;
        self.node_api_port = api_port;
        self.node_gossip_port = gossip_port;
        self.node_pubkey = node_pubkey;
        self
    }

    /// TLS certificate SHA-256 fingerprint (hex) for API discovery
    /// payloads (`tls_cert_sha256`).
    pub fn with_tls_cert_sha256(mut self, fingerprint: Option<String>) -> Self {
        self.tls_cert_sha256 = fingerprint;
        self
    }

    pub fn is_retired(&self) -> bool {
        self.retired.load(Ordering::SeqCst)
    }

    pub fn mark_retired(&self) {
        self.retired.store(true, Ordering::SeqCst);
    }
}

/// Whether this hood dataset copy must retire on this box.
/// The rule itself is the store-owned
/// [`crate::store::Store::hood_purge_due`] predicate (local
/// household `removed`, or founding household tombstoned on a
/// non-founder box); this router reads it through the store
/// with the box-local households from `hood_homes`. A local
/// household that withdrew ITSELF keeps its flagged copy and
/// never retires here. Returns the tombstone time when
/// retirement is due.
fn hood_retirement_due(state: &ApiState, _primary: Option<&ApiState>) -> Option<u64> {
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

fn tls_pin_field(state: &ApiState) -> serde_json::Value {
    match &state.tls_cert_sha256 {
        Some(fp) => json!(fp),
        None => serde_json::Value::Null,
    }
}

fn node_info_body(state: &ApiState) -> serde_json::Value {
    let mut out = json!({
        "status": "healthy",
        "service": "tinyweb",
        "tls_cert_sha256": tls_pin_field(state),
    });
    if let Some(pk) = state.node_pubkey {
        out["node_pubkey"] = json!(hex_encode(&pk));
    }
    if let Some(pk) = state.reader_pubkey {
        out["reader_pubkey"] = json!(hex_encode(&pk));
    }
    if state.node_api_port != 0 {
        out["api_port"] = json!(state.node_api_port);
    }
    if !state.node_address.is_empty() {
        out["address"] = json!(state.node_address);
    }
    out
}

/// How long the accept loop waits when no connection is queued.
const ACCEPT_IDLE_WAIT: std::time::Duration = std::time::Duration::from_millis(10);
/// How long the accept loop waits after a failed accept before
/// trying again (e.g. out of file descriptors, or a client that
/// dropped mid-handshake). Long enough not to spin while the box
/// is overloaded, short enough that service resumes promptly.
const ACCEPT_ERROR_WAIT: std::time::Duration = std::time::Duration::from_millis(100);

/// The one accept loop shared by [`ApiServer`] and [`RelayServer`].
///
/// Runs until `running` is cleared by `stop()`. A failed accept is
/// never fatal: it is logged and retried after [`ACCEPT_ERROR_WAIT`].
/// Before this, any accept error other than `WouldBlock` ended the
/// loop for good, so one transient failure (EMFILE under load,
/// ECONNABORTED) left a box that looked alive but refused every
/// new connection until it was restarted. Logging is throttled to
/// the first failure of a run and every 100th after, so a long
/// overload cannot flood the log.
fn run_accept_loop<C>(
    running: &AtomicBool,
    label: &str,
    mut accept: impl FnMut() -> std::io::Result<C>,
    mut on_connection: impl FnMut(C),
) {
    let mut consecutive_failures: u64 = 0;
    while running.load(Ordering::SeqCst) {
        match accept() {
            Ok(conn) => {
                if consecutive_failures > 0 {
                    eprintln!(
                        "{label}: accept recovered after {consecutive_failures} failure(s)"
                    );
                    consecutive_failures = 0;
                }
                on_connection(conn);
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(ACCEPT_IDLE_WAIT);
            }
            Err(e) => {
                consecutive_failures += 1;
                if consecutive_failures == 1 || consecutive_failures % 100 == 0 {
                    eprintln!(
                        "{label}: accept failed ({e}); retrying (failure {consecutive_failures} in a row)"
                    );
                }
                std::thread::sleep(ACCEPT_ERROR_WAIT);
            }
        }
    }
}

/// The HTTP API server (C `GossipApiServer` / `gossip_api_start`).
pub struct ApiServer {
    port: u16,
    running: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl ApiServer {
    /// Bind `0.0.0.0:port` and serve HTTPS on a background thread
    /// (C `gossip_api_start`; TLS wraps the same TCP listener).
    pub fn start(
        port: u16,
        state: ApiState,
        tls_config: std::sync::Arc<rustls::ServerConfig>,
    ) -> std::io::Result<Self> {
        Self::start_with_router(port, DatasetRouter::new(state), tls_config)
    }

    /// [`ApiServer::start`] serving every dataset in `router`
    /// (primary at the root, extras under `/d/<name>/`).
    pub fn start_with_router(
        port: u16,
        router: DatasetRouter,
        tls_config: std::sync::Arc<rustls::ServerConfig>,
    ) -> std::io::Result<Self> {
        let listener = TcpListener::bind(("0.0.0.0", port))?;
        listener.set_nonblocking(true)?;
        let running = Arc::new(AtomicBool::new(true));
        let thread_running = running.clone();
        let thread = std::thread::spawn(move || {
            run_accept_loop(&thread_running, "api", || listener.accept(), |(stream, _addr)| {
                    let conn_router = router.clone();
                    let cfg = std::sync::Arc::clone(&tls_config);
                    std::thread::spawn(move || {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream
                            .set_read_timeout(Some(std::time::Duration::from_secs(30)));
                        let _ = stream
                            .set_write_timeout(Some(std::time::Duration::from_secs(30)));
                        let Ok(mut tls) = crate::tls::accept_tls_connection(&cfg, stream) else {
                            return;
                        };
                        let _ = handle_router_connection(&mut tls, &conn_router);
                    });
            });
        });
        println!("Gossip HTTPS API listening on https://0.0.0.0:{port}");
        Ok(ApiServer {
            port,
            running,
            thread: Some(thread),
        })
    }

    /// The port the server was started on.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Whether the accept loop is running (C `gossip_api_is_running`).
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }

    /// Stop accepting and join the accept thread (C `gossip_api_stop`).
    pub fn stop(&mut self) {
        self.running.store(false, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for ApiServer {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Founder member pubkey (lowercase hex) of the household in
/// `state`'s store, or `None` when no founder row exists yet.
fn dataset_founder_pubkey(state: &ApiState) -> Option<String> {
    let store = crate::store::lock_store(&state.store);
    store
        .member_role_founders_pubkey()
        .ok()
        .flatten()
        .map(|pk| hex_encode(&pk))
}

/// May `requester` found this neighborhood? Reads who leads it, or on
/// an empty store who leads a family on this box. A hood state with no
/// home stores falls back to the handler's signed founding proofs.
fn may_found_neighborhood(
    state: &ApiState,
    requester: &[u8; PUBKEY_SIZE],
) -> crate::store::Result<crate::policy::Verdict> {
    let founder = crate::store::lock_store(&state.store).membership().founder()?;
    let leads_family = state.hood_homes.local_household_founders().is_empty()
        || hood_home_founder_authorized(state, requester)?;
    Ok(crate::policy::neighborhood::found(requester, founder.as_ref(), leads_family))
}

/// Whether `requester` is a founder in any box-local home store this
/// hood state carries (`member_role_is_founder` in the home store that
/// hosts the household; founders resolve live — see
/// `HoodHomeStores`). Strict: no fallback for an absent carry.
/// Callers with their own signed proofs (founding) decide what an
/// absent carry means; pair-approval bootstrap has no such proof and
/// requires this check outright.
fn hood_home_founder_authorized(
    state: &ApiState,
    requester: &[u8; PUBKEY_SIZE],
) -> crate::store::Result<bool> {
    for founder in state.hood_homes.local_household_founders() {
        let Some((home_store, _)) = state.hood_homes.get(&founder) else {
            continue;
        };
        let home = crate::store::lock_store(&home_store);
        if home.member_role_is_founder(requester)? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn family_roster_json(roster: &crate::store::NeighborhoodFamilyRoster) -> serde_json::Value {
    json!({
        "household_founder_pubkey": hex_encode(&roster.household_founder_pubkey),
        "member_pubkeys": roster.member_pubkeys.iter().map(|k| hex_encode(k)).collect::<Vec<_>>(),
        "updated_at": roster.updated_at,
        "signature": hex_encode(&roster.signature),
    })
}

/// Parse the optional founder-signed `family_roster` object of a
/// found/accept/roster body: `{member_pubkeys: [hex],
/// updated_at, signature}` with the signature by the household
/// founder over `identity::neighborhood_roster_digest`.
/// `Ok(None)` when the field is absent.
fn parse_family_roster_body(
    body: &serde_json::Value,
    household_founder: &[u8; PUBKEY_SIZE],
) -> std::result::Result<Option<crate::store::NeighborhoodFamilyRoster>, Response> {
    let Some(raw) = body.get("family_roster") else {
        return Ok(None);
    };
    if raw.is_null() {
        return Ok(None);
    }
    let bad = |msg: &str| Response::json_error(400, msg);
    let Some(list) = raw.get("member_pubkeys").and_then(|v| v.as_array()) else {
        return Err(bad("Missing or invalid family_roster.member_pubkeys"));
    };
    if list.is_empty() || list.len() > 256 {
        return Err(bad("Missing or invalid family_roster.member_pubkeys"));
    }
    let mut member_pubkeys = Vec::new();
    for entry in list {
        let Some(member) = entry.as_str().and_then(hex_decode_32) else {
            return Err(bad("Missing or invalid family_roster.member_pubkeys"));
        };
        member_pubkeys.push(member);
    }
    let Some(updated_at) = raw.get("updated_at").and_then(|v| v.as_u64()) else {
        return Err(bad("Missing or invalid family_roster.updated_at"));
    };
    let Some(signature) = raw
        .get("signature")
        .and_then(|v| v.as_str())
        .and_then(hex_decode)
        .filter(|b| b.len() == 64)
    else {
        return Err(bad("Missing or invalid family_roster.signature"));
    };
    if crate::identity::verify_neighborhood_roster(
        household_founder,
        &member_pubkeys,
        updated_at,
        &signature,
    )
    .is_err()
    {
        neighborhood_reject("family roster signature rejected");
        return Err(Response::json_error(401, "Invalid family roster signature"));
    }
    Ok(Some(crate::store::NeighborhoodFamilyRoster {
        household_founder_pubkey: *household_founder,
        member_pubkeys,
        updated_at,
        signature,
    }))
}

/// The resident member pubkeys of a family's primary dataset:
/// active, non-removed resident rows (helpers never propagate
/// to a neighborhood).
fn primary_family_member_pubkeys(store: &Store) -> Vec<[u8; PUBKEY_SIZE]> {
    match store.roster_users_list() {
        Ok(rows) => rows
            .iter()
            .filter(|r| {
                r.is_active
                    && r.removed_at.is_none()
                    && r.membership_kind == crate::store::MembershipKind::Resident
            })
            .map(|r| r.pubkey)
            .collect(),
        Err(_) => Vec::new(),
    }
}

/// Record a family's HOME roster in the hood store after a
/// successful found/accept. A founder-signed roster supplied in
/// the request wins; otherwise, when this box's primary dataset
/// is that family's own (its founder matches), the roster is
/// read from the primary dataset; otherwise only the founder —
/// attested by the found/accept proof itself — is recorded
/// until the founder pushes a signed roster. A newer stored
/// roster is never replaced by an older one. Non-fatal: the
/// founding/acceptance writes have already committed.
///
/// Hood membership is roster plus `neighborhood_members` only;
/// devices for roster members are replicated into the hood store
/// when this box holds the family's home dataset (otherwise
/// roster sync supplies device rows). No hood `users` rows.
fn record_family_home(
    state: &ApiState,
    store: &Store,
    household_founder: &[u8; PUBKEY_SIZE],
    household_name: &str,
    supplied: Option<crate::store::NeighborhoodFamilyRoster>,
    at: u64,
) {
    let roster = match supplied {
        Some(roster) => roster,
        None => {
            let mut members = vec![*household_founder];
            if let Some((home_store, _)) = state.hood_homes.get(household_founder) {
                let home = crate::store::lock_store(&home_store);
                if home
                    .member_role_founders_pubkey()
                    .ok()
                    .flatten()
                    == Some(*household_founder)
                {
                    members = primary_family_member_pubkeys(&home);
                }
            }
            crate::store::NeighborhoodFamilyRoster {
                household_founder_pubkey: *household_founder,
                member_pubkeys: members,
                updated_at: at,
                signature: Vec::new(),
            }
        }
    };
    let mut members = roster.member_pubkeys.clone();
    if !members.contains(household_founder) {
        members.push(*household_founder);
    }
    if let Ok(Some(existing)) = store.neighborhood_family_roster_get(household_founder) {
        if existing.updated_at > roster.updated_at {
            return;
        }
    }
    if let Err(e) = store.neighborhood_family_roster_set(&roster) {
        neighborhood_reject(&format!("hood family roster record failed: {e}"));
    }
    replicate_hood_family_devices_from_home(state, store, household_founder, &members, at);
}

/// Copy active home-device rows onto the hood store for one
/// family's roster members when this box holds that family's
/// home dataset (`hood_homes` carry). Roster ingest paths call
/// this after the family roster lands; peers without the home
/// dataset rely on roster snapshot device merge instead. The
/// adoption rule itself lives on `HoodHomeStores` (shared with
/// sync roster apply); this wrapper only adds api-layer logging.
fn replicate_hood_family_devices_from_home(
    state: &ApiState,
    hood_store: &Store,
    household_founder: &[u8; PUBKEY_SIZE],
    members: &[[u8; PUBKEY_SIZE]],
    at: u64,
) {
    if let Err(e) = state.hood_homes.adopt_family_devices_from_home(
        hood_store,
        household_founder,
        members,
        at,
    ) {
        neighborhood_reject(&format!("hood device replication failed: {e}"));
    }
}

/// Routes requests across every dataset this box serves: the
/// primary dataset at the root paths (exactly as a single-dataset
/// box behaves), plus each additional dataset under `/d/<name>/`.
/// `GET /datasets` is a node-level route answered before any
/// dataset dispatch.
/// File-backed storage for neighborhoods created on demand.
/// `None` fields mean in-memory stores (unit tests).
#[derive(Clone, Default)]
pub struct NeighborhoodStorage {
    pub datasets_root: Option<std::path::PathBuf>,
    pub manifest_path: Option<std::path::PathBuf>,
}

/// Dev bench layer config (dev-vite-bypass): a directory of
/// pre-built bench files plus the optional dev gate key.
/// `None` on the router means the layer is disabled entirely.
#[derive(Clone, Debug)]
pub struct BenchConfig {
    pub dir: std::path::PathBuf,
    /// `TINYWEB_DEV_KEY`; `None` fails closed for gated traffic.
    pub dev_key: Option<String>,
}

/// Refuse a bench dir that cannot serve a bench at all.
pub fn validate_dev_bench_dir(dir: &std::path::Path) -> Result<(), String> {
    if !dir.is_dir() {
        return Err(format!(
            "bench dir {} is missing or not a directory (TINYWEB_BENCH_DIR)",
            dir.display()
        ));
    }
    if !dir.join("index.html").is_file() {
        return Err(format!(
            "bench dir {} has no index.html (TINYWEB_BENCH_DIR)",
            dir.display()
        ));
    }
    Ok(())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff: u8 = (a.len() != b.len()) as u8;
    let n = a.len().max(b.len());
    for i in 0..n {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        diff |= x ^ y;
    }
    diff == 0
}

/// Percent-decode a URL path (`+` stays literal, unlike query vars).
fn percent_decode_path(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
            match u8::from_str_radix(hex, 16) {
                Ok(b) => {
                    out.push(b);
                    i += 3;
                }
                Err(_) => {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn percent_encode_component(value: &str) -> String {
    let mut out = String::new();
    for b in value.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'!' | b'~'
            | b'*' | b'\'' | b'(' | b')' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Strip exactly one `/api` prefix; `/api` alone becomes `/`.
fn strip_api_prefix(path: &str) -> Option<String> {
    if path == "/api" {
        Some("/".to_string())
    } else {
        path.strip_prefix("/api/").map(|rest| format!("/{rest}"))
    }
}

fn is_blob_path(path: &str) -> bool {
    if let Some(rest) = path.strip_prefix("/blobs/") {
        return !rest.is_empty() && !rest.contains('/');
    }
    if let Some(rest) = path.strip_prefix("/d/") {
        if let Some((_name, tail)) = rest.split_once('/') {
            if let Some(blob) = tail.strip_prefix("blobs/") {
                return !blob.is_empty() && !blob.contains('/');
            }
        }
    }
    false
}

fn is_static_candidate(path: &str) -> bool {
    path != "/datasets"
        && path != "/neighborhoods/create"
        && !path.starts_with("/d/")
        && matches!(route(path), Route::NotFound)
}

fn has_twrequest_headers(request: &Request) -> bool {
    ["x-user-pubkey", "x-signature", "x-timestamp"]
        .iter()
        .all(|name| request.header(name).is_some_and(|v| !v.is_empty()))
}

fn cookie_value(request: &Request, name: &str) -> Option<String> {
    let header = request.header("cookie")?;
    for part in header.split(';') {
        let part = part.trim();
        if let Some((k, v)) = part.split_once('=') {
            if k.trim() == name {
                return Some(url_decode(v.trim()));
            }
        }
    }
    None
}

fn dev_gate_unauthorized() -> Response {
    Response {
        status: 401,
        content_type: Some("text/plain; charset=utf-8".to_string()),
        body: b"Unauthorized: a valid API key is required.".to_vec(),
        extra_headers: Vec::new(),
        suppress_body: false,
    }
}

fn bench_content_type(path: &std::path::Path) -> &'static str {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
        .as_str()
    {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" => "application/json",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "wasm" => "application/wasm",
        "map" => "application/json",
        _ => "application/octet-stream",
    }
}

fn bench_cache_control(request_path: &str, is_index: bool) -> &'static str {
    if is_index {
        return "no-cache";
    }
    let in_assets = request_path.split('/').any(|seg| seg == "assets");
    let file = request_path.rsplit('/').next().unwrap_or("");
    // Vite hashed names look like `index-a1b2c3d4.js`.
    let hashed = file.rsplit_once('-').is_some_and(|(_, tail)| {
        let stem = tail.split('.').next().unwrap_or("");
        stem.len() >= 6 && stem.bytes().all(|b| b.is_ascii_alphanumeric())
    });
    if in_assets || hashed {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    }
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = ((m + 9) % 12) as i64;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn format_http_date(epoch_secs: u64) -> String {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let days = (epoch_secs / 86400) as i64;
    let secs = epoch_secs % 86400;
    let (y, m, d) = civil_from_days(days);
    format!(
        "{}, {:02} {} {:04} {:02}:{:02}:{:02} GMT",
        DAYS[(days.rem_euclid(7)) as usize],
        d,
        MONTHS[(m - 1) as usize],
        y,
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

fn parse_http_date(value: &str) -> Option<u64> {
    // IMF-fixdate: `Sun, 06 Nov 1994 08:49:37 GMT`
    let s = value.trim();
    let (_, rest) = s.split_once(", ")?;
    let mut parts = rest.split(' ');
    let day: u32 = parts.next()?.parse().ok()?;
    let month_str = parts.next()?;
    let month = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ]
    .iter()
    .position(|m| *m == month_str)? as u32
        + 1;
    let year: i64 = parts.next()?.parse().ok()?;
    let time = parts.next()?;
    let mut t = time.split(':');
    let hh: u64 = t.next()?.parse().ok()?;
    let mm: u64 = t.next()?.parse().ok()?;
    let ss: u64 = t.next()?.parse().ok()?;
    let days = days_from_civil(year, month, day);
    if days < 0 {
        return None;
    }
    Some(days as u64 * 86400 + hh * 3600 + mm * 60 + ss)
}

enum BenchServe {
    Served(Response),
    Reject,
    Fallback,
}

fn bench_serve_file(
    file_path: &std::path::Path,
    request_path: &str,
    is_index: bool,
    request: &Request,
) -> BenchServe {
    let body = match std::fs::read(file_path) {
        Ok(b) => b,
        Err(_) => return BenchServe::Reject,
    };
    let metadata = std::fs::metadata(file_path).ok();
    let mtime = metadata
        .as_ref()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let etag = format!("\"{mtime}-{}\"", body.len());
    let cache = bench_cache_control(request_path, is_index);
    let not_modified = request
        .header("if-none-match")
        .is_some_and(|v| v.trim() == etag)
        || request
            .header("if-modified-since")
            .and_then(parse_http_date)
            .is_some_and(|since| mtime <= since);
    if not_modified {
        return BenchServe::Served(Response {
            status: 304,
            content_type: None,
            body: Vec::new(),
            extra_headers: vec![
                ("ETag".to_string(), etag),
                ("Cache-Control".to_string(), cache.to_string()),
            ],
            suppress_body: true,
        });
    }
    BenchServe::Served(Response {
        status: 200,
        content_type: Some(bench_content_type(file_path).to_string()),
        body,
        extra_headers: vec![
            ("Cache-Control".to_string(), cache.to_string()),
            ("ETag".to_string(), etag),
            ("Last-Modified".to_string(), format_http_date(mtime)),
        ],
        suppress_body: request.method == "HEAD",
    })
}

fn bench_serve(bench_dir: &std::path::Path, request: &Request) -> BenchServe {
    let decoded = percent_decode_path(&request.path);
    if decoded.contains('\0') {
        return BenchServe::Reject;
    }
    if decoded == "/" || decoded == "/index.html" {
        return bench_serve_file(&bench_dir.join("index.html"), &decoded, true, request);
    }
    let mut relative = std::path::PathBuf::new();
    for seg in decoded.split('/').filter(|s| !s.is_empty()) {
        if seg == ".." || seg == "." || seg.starts_with('.') {
            return BenchServe::Reject;
        }
        relative.push(seg);
    }
    let candidate = bench_dir.join(&relative);
    if candidate.exists() {
        let (Ok(base), Ok(canon)) = (
            std::fs::canonicalize(bench_dir),
            std::fs::canonicalize(&candidate),
        ) else {
            return BenchServe::Reject;
        };
        if !canon.starts_with(&base) || canon.is_dir() {
            return BenchServe::Reject;
        }
        return bench_serve_file(&canon, &decoded, false, request);
    }
    BenchServe::Fallback
}

/// Per-dataset serving posture: the single decision gating both
/// classification and box-share acceptance on this box.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DatasetPosture {
    Full,
    Light,
}

/// Posture for one dataset: classifier off forces Light; otherwise a
/// dataset listed in `light_datasets` runs Light; everything else Full.
pub fn dataset_posture(
    classifier_enabled: bool,
    light_datasets: &[String],
    dataset_id: Option<&str>,
) -> (DatasetPosture, &'static str) {
    if !classifier_enabled {
        return (DatasetPosture::Light, "TINYWEB_CLASSIFIER=off");
    }
    if let Some(id) = dataset_id {
        if light_datasets.iter().any(|d| d == id) {
            return (DatasetPosture::Light, "TINYWEB_LIGHT_DATASETS");
        }
    }
    (DatasetPosture::Full, "default")
}

/// Posture for an additional dataset: like [`dataset_posture`], plus
/// the neighborhood default — a dataset founded by a different
/// household than this box's primary (a joined neighborhood,
/// replicated here) runs LIGHT unless this box was granted FULL for
/// it via `full_datasets` (the neighborhood key-holding grant, off by
/// default). A dataset founded by the primary household (hosted home)
/// keeps the default FULL posture.
pub fn extra_dataset_posture(
    classifier_enabled: bool,
    light_datasets: &[String],
    full_datasets: &[String],
    dataset_id: Option<&str>,
    primary_id: Option<&str>,
) -> (DatasetPosture, &'static str) {
    if !classifier_enabled {
        return (DatasetPosture::Light, "TINYWEB_CLASSIFIER=off");
    }
    if let Some(id) = dataset_id {
        if light_datasets.iter().any(|d| d == id) {
            return (DatasetPosture::Light, "TINYWEB_LIGHT_DATASETS");
        }
        if full_datasets.iter().any(|d| d == id) {
            return (DatasetPosture::Full, "TINYWEB_FULL_DATASETS");
        }
        if let Some(primary) = primary_id {
            if id != primary {
                return (DatasetPosture::Light, "neighborhood default (foreign-founded)");
            }
        }
    }
    (DatasetPosture::Full, "default")
}

/// Whether this box validates a dataset: ON by default for every
/// neighborhood dataset, OFF only when the owner listed the name in
/// `validator_off_datasets`. Non-neighborhood datasets are never
/// opted out (the primary home always serves).
pub fn validator_enabled_for_dataset(
    is_neighborhood: bool,
    dataset_name: &str,
    validator_off_datasets: &[String],
) -> bool {
    if !is_neighborhood {
        return true;
    }
    !validator_off_datasets.iter().any(|n| n == dataset_name)
}

/// Founder member pubkey (lowercase hex) identifying a dataset for
/// posture. Neighborhood datasets resolve through the one Store
/// founder resolver ([`Store::hood_neighborhood_founder_pubkey`]:
/// clan config via the single Store parse, else active member
/// rows — never a hood `users` row); home datasets resolve to
/// their founder row. The one derivation shared by the startup
/// restore path and [`DatasetRouter::build_dataset_state`].
pub fn dataset_founder_id(store: &Store, is_neighborhood: bool) -> Option<String> {
    if is_neighborhood {
        return store
            .hood_neighborhood_founder_pubkey()
            .map(|pk| hex_encode(&pk));
    }
    store
        .member_role_founders_pubkey()
        .ok()
        .flatten()
        .map(|pk| hex_encode(&pk))
}

/// Box identity record: the values that name the physical box and
/// its one listener — TLS certificate pin, advertised node
/// address/ports, node pubkey, and the wake/TURN box services.
/// Set once at startup from the certificate/keystore/config owners
/// (`lib.rs`) and read by [`DatasetRouter::build_dataset_state`]
/// for every dataset it builds. Values legitimately coincide
/// across datasets (one cert, one listener, one node key); the
/// ownership point is that they are sourced here, from the box
/// owner, never copied out of a sibling dataset's `ApiState`
/// (shim-pin-lifecycle). Default (unset) serves routers built
/// without startup wiring.
#[derive(Clone, Default)]
pub struct BoxIdentity {
    pub tls_cert_sha256: Option<String>,
    pub node_address: String,
    pub node_api_port: u16,
    pub node_gossip_port: u16,
    pub node_pubkey: Option<[u8; PUBKEY_SIZE]>,
    pub wake_service: Option<Arc<crate::push::WakeService>>,
    pub turn_service: Option<Arc<crate::turn::TurnService>>,
}

/// Box dataset policy: the posture inputs every dataset state built
/// by a [`DatasetRouter`] is derived from, plus the box inputs a
/// per-dataset scanner is built from — the box node signing key
/// (cloned per dataset scanner), the shared classifier Arc (box
/// compute, one instance), and the root under which each dataset's
/// own reader keypair file lives (`<root>/<dataset name>/`). Set
/// once at startup from node config + keystore; default policy
/// (classifier on, no lists, no signing key, ephemeral dataset
/// reader keypairs) serves routers built without startup wiring.
#[derive(Clone)]
pub struct DatasetBuildPolicy {
    pub classifier_enabled: bool,
    pub light_datasets: Vec<String>,
    pub full_datasets: Vec<String>,
    pub validator_off_datasets: Vec<String>,
    pub box_signing_key: Option<ed25519_dalek::SigningKey>,
    pub shared_classifier: Option<Arc<dyn crate::scanner::TextClassifier>>,
    pub dataset_keys_root: Option<std::path::PathBuf>,
}

impl Default for DatasetBuildPolicy {
    fn default() -> Self {
        DatasetBuildPolicy {
            classifier_enabled: true,
            light_datasets: Vec::new(),
            full_datasets: Vec::new(),
            validator_off_datasets: Vec::new(),
            box_signing_key: None,
            shared_classifier: None,
            dataset_keys_root: None,
        }
    }
}

#[derive(Clone)]
pub struct DatasetRouter {
    primary: ApiState,
    extras: Arc<RwLock<Vec<(String, ApiState)>>>,
    neighborhood_storage: NeighborhoodStorage,
    bench: Option<BenchConfig>,
    hood_homes: crate::hood_homes::HoodHomeStores,
    dataset_policy: DatasetBuildPolicy,
    box_identity: BoxIdentity,
}

impl DatasetRouter {
    pub fn new(primary: ApiState) -> Self {
        DatasetRouter {
            hood_homes: crate::hood_homes::HoodHomeStores::default(),
            primary,
            extras: Arc::new(RwLock::new(Vec::new())),
            neighborhood_storage: NeighborhoodStorage::default(),
            bench: None,
            dataset_policy: DatasetBuildPolicy::default(),
            box_identity: BoxIdentity::default(),
        }
    }

    /// Box dataset policy (posture inputs + per-dataset scanner
    /// box inputs) every dataset state built by this router is
    /// derived from.
    pub fn with_dataset_policy(mut self, policy: DatasetBuildPolicy) -> Self {
        self.dataset_policy = policy;
        self
    }

    /// Box identity record (pin, node identity, wake/TURN services)
    /// every dataset state built by this router records at build
    /// time. Set once at startup; never derived from the primary
    /// dataset's state.
    pub fn with_box_identity(mut self, identity: BoxIdentity) -> Self {
        self.box_identity = identity;
        self
    }

    /// The one dataset-state construction: build an additional
    /// dataset's `ApiState` from its own store/blob dir, this
    /// router's box-identity record and dataset policy. Used for
    /// startup-restored datasets and for hoods created at runtime
    /// (`POST /neighborhoods/create`) alike, so a hood's validator
    /// posture, scanner, and LIGHT posture cannot differ across a
    /// restart. `dataset_founder` is the founding household
    /// founder (hex) when the caller has it from the authenticated
    /// founding act; `None` derives it from the store via
    /// [`dataset_founder_id`]. Extras never carry a gossip service
    /// in `ApiState` (per-dataset sync pipelines are startup
    /// wiring in `lib.rs`, not API state).
    ///
    /// Identity (shim-pin-lifecycle): box-scoped fields (TLS pin,
    /// node identity, wake/TURN) are recorded from this router's
    /// [`BoxIdentity`] — never copied from the primary sibling.
    /// Dataset-scoped identity is derived here from the dataset
    /// being built: its own reader keypair (loaded/created under
    /// `policy.dataset_keys_root/<name>/`, or an ephemeral generated
    /// keypair when no root is configured), its own `BoxScanner`
    /// when Full and a box signing key is configured, and the
    /// self-assert of its own reader pubkey into its own store.
    /// A reader keypair that cannot be loaded/created is an error
    /// — callers fail loudly (startup) or reply 500 (runtime
    /// creation); there is no neighbour-key fallback.
    pub fn build_dataset_state(
        &self,
        name: &str,
        store: Arc<Mutex<Store>>,
        blob_dir: std::path::PathBuf,
        is_neighborhood: bool,
        dataset_founder: Option<&str>,
    ) -> Result<ApiState, String> {
        let policy = &self.dataset_policy;
        let founder_id = dataset_founder.map(|f| f.to_string()).or_else(|| {
            dataset_founder_id(&crate::store::lock_store(&store), is_neighborhood)
        });
        let primary_founder = dataset_founder_pubkey(&self.primary);
        let (posture, _) = extra_dataset_posture(
            policy.classifier_enabled,
            &policy.light_datasets,
            &policy.full_datasets,
            founder_id.as_deref(),
            primary_founder.as_deref(),
        );
        // This dataset's own reader keypair: the dataset identity
        // record, loaded/created at the one builder. Persistent
        // when a keys root is configured (stable across restarts);
        // ephemeral only for filesystem-less datasets (in-memory
        // runtime hoods, test routers), whose stores are ephemeral
        // by the same definition.
        let reader_keystore = match &policy.dataset_keys_root {
            Some(root) => {
                let keys_dir = root.join(name);
                crate::keystore::ensure_reader_keypair(&keys_dir).map_err(|e| {
                    format!(
                        "dataset \"{name}\" reader keypair ({}): {e}",
                        keys_dir.display()
                    )
                })?
            }
            None => {
                let mut keystore = crate::keystore::Keystore::new();
                keystore.generate_keypair().map_err(|e| {
                    format!("dataset \"{name}\" ephemeral reader keypair: {e}")
                })?;
                keystore
            }
        };
        let reader_pubkey = reader_keystore
            .get_public_key()
            .map_err(|e| format!("dataset \"{name}\" reader pubkey: {e}"))?;
        // Own scanner only when Full and the box signing key is
        // configured: dataset reader keypair + cloned box signing
        // key + the shared classifier Arc.
        let scanner = if posture == DatasetPosture::Full {
            match &policy.box_signing_key {
                Some(signing) => {
                    // The one shared classifier is built beside the
                    // signing key in lib.rs; an unpaired policy is a
                    // misconfiguration, never a licence to build a
                    // second per-dataset classifier here.
                    let classifier =
                        policy.shared_classifier.clone().ok_or_else(|| {
                            format!(
                                "dataset \"{name}\" shared classifier: box signing key configured without the shared classifier"
                            )
                        })?;
                    Some(Arc::new(
                        crate::scanner::BoxScanner::with_shared_classifier(
                            signing.clone(),
                            reader_keystore,
                            classifier,
                        )
                        .map_err(|e| format!("dataset \"{name}\" scanner: {e}"))?,
                    ))
                }
                None => None,
            }
        } else {
            None
        };
        // Self-assert this dataset's own reader pubkey in its own
        // store's box_capabilities entry (founder controls only
        // key_holder), so a box share addressed to this dataset is
        // recognised on the dataset that receives it — including
        // runtime-created hoods, which no startup loop reaches.
        if let Some(node_pubkey) = self.box_identity.node_pubkey {
            let guard = crate::store::lock_store(&store);
            guard
                .household_record_own_reader_pubkey(&node_pubkey, &reader_pubkey, now_epoch())
                .map_err(|e| {
                    format!("dataset \"{name}\" own reader pubkey record: {e}")
                })?;
        }
        let validator_off =
            !validator_enabled_for_dataset(is_neighborhood, name, &policy.validator_off_datasets);
        let mut state = ApiState::with_blob_dir(
            store,
            None,
            self.primary.validation_config,
            blob_dir,
        )
        .with_wake_service(self.box_identity.wake_service.clone())
        .with_turn_service(self.box_identity.turn_service.clone())
        .with_reader_pubkey(Some(reader_pubkey))
        .with_node_identity(
            self.box_identity.node_address.clone(),
            self.box_identity.node_api_port,
            self.box_identity.node_gossip_port,
            self.box_identity.node_pubkey,
        )
        .with_tls_cert_sha256(self.box_identity.tls_cert_sha256.clone())
        .with_scanner(scanner)
        .with_dataset_light(posture == DatasetPosture::Light)
        .with_neighborhood(is_neighborhood)
        .with_validator_off(validator_off);
        if is_neighborhood {
            state = state.with_hood_homes(self.effective_hood_homes());
        }
        Ok(state)
    }

    /// Box-local home stores for hood membership resolution on every
    /// neighborhood dataset this router serves.
    pub fn with_hood_homes(mut self, homes: crate::hood_homes::HoodHomeStores) -> Self {
        self.hood_homes = homes.clone();
        self.primary.hood_homes = homes;
        self
    }

    /// Enable the dev bench layer (static + gate + `/api` strip).
    /// `bench_dir: None` leaves the layer disabled (the default).
    pub fn with_dev_bench(
        mut self,
        bench_dir: Option<std::path::PathBuf>,
        dev_key: Option<String>,
    ) -> Self {
        self.bench = bench_dir.map(|dir| BenchConfig {
            dir,
            dev_key: dev_key.filter(|k| !k.is_empty()),
        });
        self
    }

    pub fn bench_enabled(&self) -> bool {
        self.bench.is_some()
    }

    /// Home stores every neighborhood dataset on this router uses:
    /// explicit `with_hood_homes`, else register the primary household.
    fn effective_hood_homes(&self) -> crate::hood_homes::HoodHomeStores {
        if !self.hood_homes.local_household_founders().is_empty() {
            return self.hood_homes.clone();
        }
        crate::hood_homes::HoodHomeStores::register(
            self.primary.store.clone(),
            self.primary.scanner.clone(),
        )
    }

    /// Add one additional dataset served under `/d/<name>/`.
    pub fn with_dataset(self, name: impl Into<String>, mut state: ApiState) -> Self {
        if state.is_neighborhood && state.hood_homes.local_household_founders().is_empty() {
            state.hood_homes = self.effective_hood_homes();
        }
        self.extras.write().unwrap().push((name.into(), state));
        self
    }

    /// Serve neighborhoods created on demand from file-backed
    /// stores under `datasets_root` and persist their names in
    /// the manifest at `manifest_path` (node state, no env vars).
    pub fn with_neighborhood_storage(
        mut self,
        datasets_root: std::path::PathBuf,
        manifest_path: std::path::PathBuf,
    ) -> Self {
        self.neighborhood_storage = NeighborhoodStorage {
            datasets_root: Some(datasets_root),
            manifest_path: Some(manifest_path),
        };
        self
    }

    /// Register a dataset at runtime; `false` when the name is taken.
    pub fn register_dataset(&self, name: impl Into<String>, state: ApiState) -> bool {
        let name = name.into();
        let mut extras = self.extras.write().unwrap();
        if extras.iter().any(|(n, _)| n == &name) {
            return false;
        }
        extras.push((name, state));
        true
    }

    pub fn has_dataset(&self, name: &str) -> bool {
        self.extras.read().unwrap().iter().any(|(n, _)| n == name)
    }

    /// Unregister a dataset; returns its state when present.
    pub fn unregister_dataset(&self, name: &str) -> Option<ApiState> {
        let mut extras = self.extras.write().unwrap();
        let pos = extras.iter().position(|(n, _)| n == name)?;
        Some(extras.remove(pos).1)
    }

    /// Retire one neighborhood dataset copy on this box
    /// (hood-removal purge): stop serving it, drop its mesh peers
    /// so replication stops, remove its manifest entry, and move
    /// its files aside recoverably (never hard-delete). Returns
    /// `false` when no such dataset is served.
    pub fn retire_neighborhood_dataset(&self, name: &str, retired_at: u64) -> bool {
        let Some(state) = self.unregister_dataset(name) else {
            // Already unregistered: still flag a held state if any.
            return false;
        };
        state.mark_retired();
        {
            let store = crate::store::lock_store(&state.store);
            if let Err(e) = store.neighborhood_drop_mesh_peers() {
                eprintln!("api neighborhoods: retire mesh peer drop failed: {e}");
            }
        }
        if let Some(path) = &self.neighborhood_storage.manifest_path {
            if let Err(e) = crate::remove_created_neighborhood_dataset(path, name) {
                eprintln!("api neighborhoods: retire manifest removal failed for {name}: {e}");
            }
        }
        if let Some(root) = &self.neighborhood_storage.datasets_root {
            if let Some(dest) = crate::retire_neighborhood_dataset_dir(root, name, retired_at) {
                eprintln!(
                    "api neighborhoods: retired dataset {name} files moved aside to {}",
                    dest.display()
                );
            }
        }
        true
    }

    /// Retire `name` when its hood copy is due (see
    /// `hood_retirement_due`). Returns whether it retired.
    fn maybe_retire_neighborhood(&self, name: &str, state: &ApiState) -> bool {
        let Some(at) = hood_retirement_due(state, Some(&self.primary)) else {
            return false;
        };
        eprintln!("api neighborhoods: retiring local copy of dataset {name} (tombstone at {at})");
        self.retire_neighborhood_dataset(name, at)
    }

    /// Remove a just-built dataset's files so a failed founding
    /// cannot be revived by the startup directory scan.
    fn discard_neighborhood_files(&self, name: &str) {
        if self.has_dataset(name) {
            return;
        }
        if let Some(root) = &self.neighborhood_storage.datasets_root {
            let _ = std::fs::remove_dir_all(root.join(name));
        }
    }

    /// Join identity of a held dataset: `Some(true)` when its clan
    /// is the joined neighborhood, `Some(false)` when its clan is a
    /// different neighborhood, `None` when it has no clan yet.
    fn dataset_join_identity(
        state: &ApiState,
        founder: &[u8; PUBKEY_SIZE],
        neighborhood_name: &str,
    ) -> Option<bool> {
        let store = crate::store::lock_store(&state.store);
        store.clan_config_get().map(|config| {
            config.neighborhood_founder_pubkey == *founder
                && config.neighborhood_name == neighborhood_name
        })
    }

    pub fn dataset_names(&self) -> Vec<String> {
        self.extras
            .read()
            .unwrap()
            .iter()
            .map(|(n, _)| n.clone())
            .collect()
    }

    pub fn dataset_state(&self, name: &str) -> Option<ApiState> {
        self.extras
            .read()
            .unwrap()
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, s)| s.clone())
    }

    pub fn primary(&self) -> &ApiState {
        &self.primary
    }

    /// Dispatch with the dev bench layer (when enabled) in front
    /// of [`Self::handle_dispatch`]: `/api` strip, dev gate, then
    /// existing dispatch, then bench static / SPA fallback.
    pub fn handle(&self, request: &Request) -> Response {
        let Some(bench) = &self.bench else {
            return self.handle_dispatch(request);
        };
        let is_api = strip_api_prefix(&request.path).is_some();
        let mut effective = request.clone();
        if let Some(stripped) = strip_api_prefix(&request.path) {
            effective.path = stripped;
        }
        // Global OPTIONS preflight stays first, as in handle_request.
        if request.method == "OPTIONS" {
            return self.handle_dispatch(&effective);
        }
        let is_static = !is_api
            && (request.method == "GET" || request.method == "HEAD")
            && is_static_candidate(&effective.path);
        let gated = is_api || is_static;
        if gated {
            let blob_exempt = is_blob_path(&effective.path)
                && effective
                    .query_var("stream_token")
                    .is_some_and(|v| !v.is_empty());
            if !blob_exempt {
                // First-visit bootstrap: GET /?key=<key> (bench root only).
                if !is_api && request.method == "GET" && effective.path == "/" {
                    if let (Some(key), Some(given)) =
                        (&bench.dev_key, effective.query_var("key"))
                    {
                        if constant_time_eq(given.as_bytes(), key.as_bytes()) {
                            return Response {
                                status: 302,
                                content_type: None,
                                body: Vec::new(),
                                extra_headers: vec![
                                    ("Location".to_string(), "/".to_string()),
                                    (
                                        "Set-Cookie".to_string(),
                                        format!(
                                            "tw_dev_key={}; Path=/; HttpOnly; Secure; SameSite=Lax",
                                            percent_encode_component(key)
                                        ),
                                    ),
                                ],
                                suppress_body: false,
                            };
                        }
                    }
                }
                let key_pass = bench.dev_key.as_ref().is_some_and(|key| {
                    request
                        .header("x-api-key")
                        .is_some_and(|v| constant_time_eq(v.as_bytes(), key.as_bytes()))
                        || cookie_value(request, "tw_dev_key")
                            .is_some_and(|v| constant_time_eq(v.as_bytes(), key.as_bytes()))
                });
                let twrequest_pass = is_api && has_twrequest_headers(request);
                if !key_pass && !twrequest_pass {
                    return dev_gate_unauthorized();
                }
            }
        }
        if is_static {
            // API/dataset dispatch wins over static fallback.
            let dispatched = self.handle_dispatch(&effective);
            if dispatched.status != 404 {
                return dispatched;
            }
            return match bench_serve(&bench.dir, &effective) {
                BenchServe::Served(resp) => resp,
                BenchServe::Reject => dispatched,
                BenchServe::Fallback => {
                    match bench_serve_file(
                        &bench.dir.join("index.html"),
                        "/index.html",
                        true,
                        &effective,
                    ) {
                        BenchServe::Served(resp) => resp,
                        _ => dispatched,
                    }
                }
            };
        }
        self.handle_dispatch(&effective)
    }

    /// Dispatch one parsed request to the dataset that owns it.
    fn handle_dispatch(&self, request: &Request) -> Response {
        // Node-level listing; non-GET falls through to the
        // primary dataset's normal routing below.
        if request.method == "GET" && request.path == "/datasets" {
            return self.handle_datasets();
        }
        if request.path == "/neighborhoods/create" {
            if request.method != "POST" {
                return Response::json_error(405, "Method Not Allowed");
            }
            return self.handle_neighborhoods_create(request);
        }
        if let Some(rest) = request.path.strip_prefix("/d/") {
            let (name, remainder) = match rest.split_once('/') {
                Some((name, tail)) => (name, format!("/{tail}")),
                None => (rest, "/".to_string()),
            };
            if name.is_empty() {
                return Response::json_error(404, "Not Found");
            }
            let state = self.dataset_state(name);
            return match state {
                Some(state) => {
                    // Hood-removal purge: a copy already due for
                    // retirement (`hood_purge_due`: local `removed`,
                    // or founding household tombstoned elsewhere;
                    // a local self-withdrawal is never due) retires
                    // before serving anything further. The
                    // remove/withdraw call that creates the
                    // tombstone is exempt here so it can return
                    // its 200; a purge-due copy retires just below
                    // instead, a withdrawn copy keeps serving.
                    let is_remove_withdraw = matches!(
                        route(&remainder),
                        Route::NeighborhoodRemove | Route::NeighborhoodWithdraw
                    );
                    if state.is_neighborhood
                        && !is_remove_withdraw
                        && self.maybe_retire_neighborhood(name, &state)
                    {
                        return Response::json_error(404, "Not Found");
                    }
                    // Query lives in its own field (see Request),
                    // so only the path is rewritten.
                    let mut routed = request.clone();
                    routed.path = remainder;
                    let response = handle_box_request(&state, &routed, Some(self));
                    if state.is_neighborhood
                        && response.status == 200
                        && is_remove_withdraw
                    {
                        let _ = self.maybe_retire_neighborhood(name, &state);
                    }
                    response
                }
                None => Response::json_error(404, "Not Found"),
            };
        }
        handle_box_request(&self.primary, request, Some(self))
    }

    /// Who founded the neighborhood this box serves as `dataset`, by
    /// that neighborhood's own record. `None` when there is none.
    fn neighborhood_founder(
        &self,
        dataset: &str,
    ) -> crate::store::Result<Option<[u8; PUBKEY_SIZE]>> {
        let Some(state) = self.dataset_state(dataset).filter(|s| s.is_neighborhood) else {
            return Ok(None);
        };
        if self.maybe_retire_neighborhood(dataset, &state) {
            return Ok(None);
        }
        let store = crate::store::lock_store(&state.store);
        let founder = store.membership().founder()?;
        Ok(founder)
    }

    /// `GET /datasets`: one object per dataset, primary first.
    fn handle_datasets(&self) -> Response {
        // Retire any hood copy whose tombstone already replicated
        // here, so the listing never advertises a retired hood.
        for name in self.dataset_names() {
            if let Some(state) = self.dataset_state(&name) {
                let _ = self.maybe_retire_neighborhood(&name, &state);
            }
        }
        let mut out = vec![Self::dataset_entry("primary", &self.primary)];
        let extras = self.extras.read().unwrap();
        for (name, state) in extras.iter() {
            out.push(Self::dataset_entry(name, state));
        }
        Response::json(200, serde_json::Value::Array(out).to_string())
    }

    /// Open (creating if needed) the store + blob dir for a hood
    /// created at runtime. File creation only — the `ApiState` is
    /// built by [`Self::build_dataset_state`], the same builder the
    /// startup restore path uses.
    fn open_created_neighborhood_store(
        &self,
        name: &str,
    ) -> Result<(Arc<Mutex<Store>>, std::path::PathBuf), Response> {
        match &self.neighborhood_storage.datasets_root {
            Some(root) => {
                let dataset_root = root.join(name);
                let storage = dataset_root.join("storage");
                let blobs = dataset_root.join("blobs");
                std::fs::create_dir_all(&storage)
                    .and_then(|()| std::fs::create_dir_all(&blobs))
                    .map_err(|e| {
                        Response::json_error(500, &format!("dataset directory failed: {e}"))
                    })?;
                let db_path = storage.join("tinyweb.db");
                let store = Store::open(&db_path).map_err(|e| {
                    Response::json_error(500, &format!("dataset store failed: {e}"))
                })?;
                store.init_schema().map_err(|e| {
                    Response::json_error(500, &format!("dataset schema failed: {e}"))
                })?;
                Ok((Arc::new(Mutex::new(store)), blobs))
            }
            None => {
                let store = Store::open_in_memory()
                    .map_err(|e| Response::json_error(500, &format!("dataset store failed: {e}")))?;
                store.init_schema().map_err(|e| {
                    Response::json_error(500, &format!("dataset schema failed: {e}"))
                })?;
                Ok((
                    Arc::new(Mutex::new(store)),
                    std::env::temp_dir().join(format!("tinyweb-blobs-{name}-{}", std::process::id())),
                ))
            }
        }
    }

    fn persist_created(&self, name: &str) {
        if let Some(path) = &self.neighborhood_storage.manifest_path {
            if let Err(e) = crate::persist_created_neighborhood_dataset(path, name) {
                eprintln!("api neighborhoods: manifest persist failed for {name}: {e}");
            }
        }
    }

    /// Exact-replay lookup: only the identical founding proof
    /// (same founder, name, household, household name, time and
    /// founding signature) reuses an existing dataset. A different
    /// founding of the same name is a new founding, never a replay.
    fn existing_founded_neighborhood(
        &self,
        founder: &[u8; PUBKEY_SIZE],
        neighborhood_name: &str,
        household_id: &str,
        founding_household_name: &str,
        founded_at: u64,
        signature: &[u8],
    ) -> Option<(String, ApiState)> {
        let extras = self.extras.read().unwrap();
        for (name, state) in extras.iter() {
            if !state.is_neighborhood {
                continue;
            }
            let store = crate::store::lock_store(&state.store);
            if let Some(config) = store.clan_config_get() {
                if config.neighborhood_founder_pubkey == *founder
                    && config.neighborhood_name == neighborhood_name
                    && config.household_id == household_id
                    && config.founding_household_name == founding_household_name
                    && config.founded_at == founded_at
                    && config.signature == signature
                {
                    return Some((name.clone(), state.clone()));
                }
            }
        }
        None
    }

    /// Undo a partial founding in an already-served dataset so a
    /// failed founding leaves it unfounded again.
    fn rollback_unfounded(state: &ApiState, founder: &[u8; PUBKEY_SIZE]) {
        let store = crate::store::lock_store(&state.store);
        if let Err(e) = store.neighborhood_rollback_unfounded(founder) {
            eprintln!(
                "api neighborhoods: unfound rollback failed for founder {}: {e}",
                hex_encode(founder)
            );
        }
    }

    /// `POST /neighborhoods/create` — create a neighborhood
    /// dataset on demand. Found mode carries the `found` body
    /// and its founder proof; join mode carries the invite's
    /// `neighborhood_dataset` fields. See the brief.
    fn handle_neighborhoods_create(&self, request: &Request) -> Response {
        let requester = match authenticate(&self.primary, request) {
            Ok(k) => k,
            Err(r) => return r,
        };
        let Some(body) = json_body(request) else {
            return Response::json_error(400, "Invalid JSON body");
        };
        let is_join = body
            .get("neighborhood_dataset")
            .and_then(|v| v.as_str())
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false)
            && body.get("neighborhood_founder_pubkey").is_some();
        if is_join {
            return self.handle_neighborhood_join_create(&body, &requester);
        }
        self.handle_neighborhood_found_create(&body, &requester)
    }

    /// Starting or joining a neighborhood is the family founder's call.
    /// A box with no family yet has nobody to ask.
    fn require_family_representative(
        &self,
        requester: &[u8; PUBKEY_SIZE],
        context: &str,
    ) -> Result<(), Response> {
        let store = crate::store::lock_store(&self.primary.store);
        let founded = store
            .membership()
            .founder()
            .map_err(|_| Response::json_error(500, "Store error"))?
            .is_some();
        if !founded {
            return Ok(());
        }
        let person = load_person(&store, requester)?;
        enforce(context, requester, crate::policy::family::represent_in_neighborhoods(&person))
    }

    fn handle_neighborhood_found_create(
        &self,
        body: &serde_json::Value,
        requester: &[u8; PUBKEY_SIZE],
    ) -> Response {
        // Primary-founder gate: the caller must be the primary
        // dataset's founder (same gate founding uses on a fresh hood).
        if let Err(r) = self.require_family_representative(requester, "neighborhood create") {
            return r;
        }
        let Some(neighborhood_name) = body
            .get("neighborhood_name")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty() && s.len() <= 80)
        else {
            return Response::json_error(400, "Missing or invalid neighborhood_name");
        };
        let household_id = body
            .get("household_id")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|| hex_encode(requester));
        if household_id != hex_encode(requester) {
            return Response::json_error(400, "household_id must be the founding household id");
        }
        let founding_household_name = body
            .get("founding_household_name")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| neighborhood_name.clone());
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
            return Response::json_error(400, "Missing or invalid signature");
        };
        let Some(admit_signature) = body
            .get("admit_signature")
            .and_then(|v| v.as_str())
            .and_then(hex_decode)
            .filter(|b| b.len() == 64)
        else {
            return Response::json_error(400, "Missing or invalid admit_signature");
        };
        let Some(accept_signature) = body
            .get("accept_signature")
            .and_then(|v| v.as_str())
            .and_then(hex_decode)
            .filter(|b| b.len() == 64)
        else {
            return Response::json_error(400, "Missing or invalid accept_signature");
        };
        let family_roster = match parse_family_roster_body(body, requester) {
            Ok(roster) => roster,
            Err(r) => return r,
        };
        // The typed founding record this request founds; its
        // signature is verified through the one Store-owned
        // mapping BEFORE any dataset is created: a bad proof
        // creates nothing.
        let config = crate::store::ClanConfig {
            neighborhood_name: neighborhood_name.clone(),
            neighborhood_founder_pubkey: *requester,
            household_id: household_id.clone(),
            founding_household_name: founding_household_name.clone(),
            founded_at,
            signature,
        };
        if !config.signature_valid() {
            return Response::json_error(401, "Invalid founding signature");
        }
        if crate::identity::verify_neighborhood_admit(
            requester,
            requester,
            &founding_household_name,
            founded_at,
            &admit_signature,
        )
        .is_err()
        {
            return Response::json_error(401, "Invalid admit signature");
        }
        if crate::identity::verify_neighborhood_accept(
            requester,
            requester,
            &founding_household_name,
            founded_at,
            &accept_signature,
        )
        .is_err()
        {
            return Response::json_error(401, "Invalid accept signature");
        }
        // Idempotent replay of the identical founding only.
        if let Some((name, state)) = self.existing_founded_neighborhood(
            requester,
            &neighborhood_name,
            &household_id,
            &founding_household_name,
            founded_at,
            &config.signature,
        ) {
            let store = crate::store::lock_store(&state.store);
            let config = store.clan_config_get();
            return match store.neighborhood_member_get(requester) {
                Ok(Some(row)) => Response::json(
                    200,
                    json!({
                        "neighborhood_dataset": name,
                        "dataset": name,
                        "clan_config": config.as_ref().map(|c| c.to_json_value()),
                        "member": neighborhood_member_json(&row, requester, Some(requester)),
                    })
                    .to_string(),
                ),
                _ => Response::json_error(500, "Internal error"),
            };
        }
        // First neighborhood reuses the structural `hood` when it
        // is present and unfounded; otherwise derive `hood-<id>`.
        // `is_new` marks a state built here and not yet served: it
        // is founded before registration so a failure is atomic.
        let (dataset_name, state, is_new) =
            match self.dataset_state(crate::STRUCTURAL_HOOD_DATASET) {
                Some(hood) => {
                    let unfounded = {
                        let store = crate::store::lock_store(&hood.store);
                        store.clan_config_get().is_none()
                    };
                    if unfounded {
                        (crate::STRUCTURAL_HOOD_DATASET.to_string(), hood, false)
                    } else {
                        let name = crate::derive_neighborhood_dataset_name(
                            requester,
                            &neighborhood_name,
                            founded_at,
                        );
                        if let Some(existing) = self.dataset_state(&name) {
                            let has_clan = {
                                let store = crate::store::lock_store(&existing.store);
                                store.clan_config_get().is_some()
                            };
                            if has_clan {
                                return Response::json_error(
                                    409,
                                    "Neighborhood dataset already exists",
                                );
                            }
                            // An empty dataset under the derived
                            // name is unclaimed: found into it.
                            (name, existing, false)
                        } else {
                            match self.open_created_neighborhood_store(&name) {
                                Ok((store, blob_dir)) => {
                                    let founder = hex_encode(requester);
                                    let state = match self.build_dataset_state(
                                        &name, store, blob_dir, true, Some(&founder),
                                    ) {
                                        Ok(state) => state,
                                        Err(e) => {
                                            eprintln!("api neighborhoods: dataset identity failed for {name}: {e}");
                                            return Response::json_error(500, "Dataset identity failed");
                                        }
                                    };
                                    (name, state, true)
                                }
                                Err(r) => return r,
                            }
                        }
                    }
                }
                None => {
                    let name = crate::STRUCTURAL_HOOD_DATASET.to_string();
                    match self.open_created_neighborhood_store(&name) {
                        Ok((store, blob_dir)) => {
                            let founder = hex_encode(requester);
                            let state = match self.build_dataset_state(
                                &name, store, blob_dir, true, Some(&founder),
                            ) {
                                Ok(state) => state,
                                Err(e) => {
                                    eprintln!("api neighborhoods: dataset identity failed for {name}: {e}");
                                    return Response::json_error(500, "Dataset identity failed");
                                }
                            };
                            (name, state, true)
                        }
                        Err(r) => return r,
                    }
                }
            };
        // Found the neighborhood inside its dataset with the
        // typed record verified above.
        let founded_member = {
            let store = crate::store::lock_store(&state.store);
            let result = (|| -> Result<crate::store::NeighborhoodMember, Response> {
                if store.clan_config_get().is_some() {
                    return Err(Response::json_error(409, "Neighborhood is already founded"));
                }
                store
                    .clan_config_set(&config)
                    .map_err(|_| Response::json_error(500, "Store error"))?;
                store
                    .neighborhood_member_admit(
                        requester,
                        &founding_household_name,
                        requester,
                        founded_at,
                        &admit_signature,
                    )
                    .map_err(|_| Response::json_error(500, "Store error"))?;
                let accepted = store
                    .neighborhood_member_accept(requester, founded_at, &accept_signature)
                    .map_err(|_| Response::json_error(500, "Store error"))?;
                if !accepted {
                    return Err(Response::json_error(500, "Store error"));
                }
                record_family_home(&state, &store, requester, &founding_household_name, family_roster, founded_at);
                store
                    .neighborhood_member_get(requester)
                    .map_err(|_| Response::json_error(500, "Store error"))?
                    .ok_or_else(|| Response::json_error(500, "Internal error"))
            })();
            match result {
                Ok(row) => row,
                Err(resp) => {
                    // Atomic founding: no half-created dataset.
                    drop(store);
                    if is_new {
                        self.discard_neighborhood_files(&dataset_name);
                    } else {
                        Self::rollback_unfounded(&state, requester);
                    }
                    return resp;
                }
            }
        };
        if is_new && !self.register_dataset(dataset_name.clone(), state.clone()) {
            self.discard_neighborhood_files(&dataset_name);
            return Response::json_error(409, "Neighborhood dataset already exists");
        }
        if is_new {
            self.persist_created(&dataset_name);
        }
        Response::json(
            200,
            json!({
                "neighborhood_dataset": dataset_name,
                "dataset": dataset_name,
                "clan_config": config.to_json_value(),
                "member": neighborhood_member_json(&founded_member, requester, Some(requester)),
            })
            .to_string(),
        )
    }

    fn handle_neighborhood_join_create(
        &self,
        body: &serde_json::Value,
        requester: &[u8; PUBKEY_SIZE],
    ) -> Response {
        // The joining caller must be its own primary founder.
        if let Err(r) = self.require_family_representative(requester, "neighborhood join") {
            return r;
        }
        let Some(neighborhood_name) = body
            .get("neighborhood_name")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
        else {
            return Response::json_error(400, "Missing or invalid neighborhood_name");
        };
        let Some(remote_dataset) = body
            .get("neighborhood_dataset")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
        else {
            return Response::json_error(400, "Missing or invalid neighborhood_dataset");
        };
        // The remote name is untrusted: apply the same validity
        // rule as local dataset names (and refuse the reserved
        // `primary`) before any filesystem or store use, so it can
        // never escape the datasets root or vanish on restart.
        if remote_dataset == "primary" || !crate::dataset_name_valid(&remote_dataset) {
            return Response::json_error(400, "Missing or invalid neighborhood_dataset");
        }
        let Some(neighborhood_founder) = json_hex_32(body, "neighborhood_founder_pubkey") else {
            return Response::json_error(400, "Missing or invalid neighborhood_founder_pubkey");
        };
        let Some(neighborhood_household_id) = body
            .get("neighborhood_household_id")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
        else {
            return Response::json_error(400, "Missing or invalid neighborhood_household_id");
        };
        // Same neighborhood already held locally: idempotent. A
        // dataset with no clan yet is unclaimed, so holding it
        // under the remote name serves this join; a dataset whose
        // clan is a different neighborhood never counts as success.
        if let Some(state) = self.dataset_state(&remote_dataset) {
            match Self::dataset_join_identity(&state, &neighborhood_founder, &neighborhood_name) {
                Some(false) => {}
                _ => {
                    if remote_dataset != crate::STRUCTURAL_HOOD_DATASET {
                        self.persist_created(&remote_dataset);
                    }
                    return Response::json(
                        200,
                        json!({
                            "neighborhood_dataset": remote_dataset,
                            "dataset": remote_dataset,
                        })
                        .to_string(),
                    );
                }
            }
        }
        let local_name = if !self.has_dataset(&remote_dataset) {
            remote_dataset.clone()
        } else {
            crate::derive_joined_neighborhood_dataset_name(
                &neighborhood_founder,
                &neighborhood_name,
                &neighborhood_household_id,
            )
        };
        if let Some(state) = self.dataset_state(&local_name) {
            return match Self::dataset_join_identity(
                &state,
                &neighborhood_founder,
                &neighborhood_name,
            ) {
                Some(false) => Response::json_error(
                    409,
                    "Neighborhood dataset already exists for a different neighborhood",
                ),
                _ => {
                    if local_name != crate::STRUCTURAL_HOOD_DATASET {
                        self.persist_created(&local_name);
                    }
                    Response::json(
                        200,
                        json!({
                            "neighborhood_dataset": local_name,
                            "dataset": local_name,
                        })
                        .to_string(),
                    )
                }
            };
        }
        let (store, blob_dir) = match self.open_created_neighborhood_store(&local_name) {
            Ok(opened) => opened,
            Err(r) => return r,
        };
        let founder = hex_encode(&neighborhood_founder);
        let state = match self.build_dataset_state(&local_name, store, blob_dir, true, Some(&founder)) {
            Ok(state) => state,
            Err(e) => {
                eprintln!("api neighborhoods: dataset identity failed for {local_name}: {e}");
                return Response::json_error(500, "Dataset identity failed");
            }
        };
        if !self.register_dataset(local_name.clone(), state) {
            self.discard_neighborhood_files(&local_name);
            return Response::json_error(409, "Neighborhood dataset already exists");
        }
        self.persist_created(&local_name);
        Response::json(
            200,
            json!({
                "neighborhood_dataset": local_name,
                "dataset": local_name,
            })
            .to_string(),
        )
    }

    fn dataset_entry(id: &str, state: &ApiState) -> serde_json::Value {
        // A hood dataset has no founder user; its founder is the
        // neighborhood (clan) founder once founded.
        let founder_pubkey = if state.is_neighborhood {
            let store = crate::store::lock_store(&state.store);
            store
                .hood_neighborhood_founder_pubkey()
                .map(|k| hex_encode(&k))
        } else {
            dataset_founder_pubkey(state)
        };
        json!({
            "id": id,
            "founder_pubkey": founder_pubkey,
            "posture": if state.dataset_light { "light" } else { "full" },
            "kind": if state.is_neighborhood { "neighborhood" } else { "home" },
        })
    }
}

/// The cloud relay HTTP server: one TLS listener serving many
/// household datasets, routed by `/d/<dataset-id>/` prefix.
pub struct RelayServer {
    port: u16,
    running: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

/// Route one parsed request for the relay listener: root
/// health/dataset listing, per-dataset dispatch, else 404.
fn relay_dispatch(datasets: &[(String, ApiState)], request: &Request) -> Response {
    if request.method == "GET" && request.path == "/health" {
        return match datasets.first() {
            Some((_, state)) => Response::json(200, node_info_body(state).to_string()),
            None => Response::json(
                200,
                json!({ "status": "healthy", "service": "tinyweb-relay" }).to_string(),
            ),
        };
    }
    if request.method == "GET" && request.path == "/datasets" {
        let list: Vec<serde_json::Value> = datasets
            .iter()
            .map(|(id, _)| json!({ "id": id }))
            .collect();
        return Response::json(200, json!({ "datasets": list }).to_string());
    }
    if let Some(rest) = request.path.strip_prefix("/d/") {
        let (id, sub) = match rest.split_once('/') {
            Some((id, tail)) => (id, format!("/{tail}")),
            None => (rest, "/".to_string()),
        };
        if let Some((_, state)) = datasets.iter().find(|(ds_id, _)| ds_id == id) {
            let routed = Request {
                method: request.method.clone(),
                path: sub,
                query: request.query.clone(),
                headers: request.headers.clone(),
                body: request.body.clone(),
            };
            return handle_request(state, &routed);
        }
        eprintln!("relay: unknown dataset {id}");
        return Response::json_error(404, "Unknown dataset");
    }
    if request.method == "GET" && request.path == "/node/info" {
        if let Some((_, state)) = datasets.first() {
            return Response::json(200, node_info_body(state).to_string());
        }
    }
    if request.path.starts_with("/sync/") {
        let matched = request
            .header("X-Node-Pubkey")
            .and_then(hex_decode_32)
            .and_then(|key| {
                datasets.iter().find(|(_, state)| {
                    matches!(
                        crate::store::lock_store(&state.store)
                            .node_trust_is_pairing_trusted(&key),
                        Ok(true)
                    )
                })
            });
        if let Some((_, state)) = matched {
            return handle_request(state, request);
        }
        eprintln!(
            "relay: refused root sync route {} {} — unknown box node",
            request.method, request.path
        );
        return Response::json_error(404, "Not Found");
    }
    eprintln!(
        "relay: refused route {} {} (relay serves encrypted traffic only)",
        request.method, request.path
    );
    Response::json_error(404, "Not Found")
}

impl RelayServer {
    /// Bind `0.0.0.0:port` and serve HTTPS on a background thread,
    /// one dataset ApiState per household dataset.
    pub fn start(
        port: u16,
        datasets: Vec<(String, ApiState)>,
        tls_config: std::sync::Arc<rustls::ServerConfig>,
    ) -> std::io::Result<Self> {
        let listener = TcpListener::bind(("0.0.0.0", port))?;
        listener.set_nonblocking(true)?;
        let running = Arc::new(AtomicBool::new(true));
        let thread_running = running.clone();
        let datasets = Arc::new(datasets);
        let thread = std::thread::spawn(move || {
            run_accept_loop(&thread_running, "relay", || listener.accept(), |(stream, _addr)| {
                    let conn_datasets = datasets.clone();
                    let cfg = std::sync::Arc::clone(&tls_config);
                    std::thread::spawn(move || {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream
                            .set_read_timeout(Some(std::time::Duration::from_secs(30)));
                        let _ = stream
                            .set_write_timeout(Some(std::time::Duration::from_secs(30)));
                        let Ok(mut tls) = crate::tls::accept_tls_connection(&cfg, stream) else {
                            return;
                        };
                        let response = match read_request(&mut tls) {
                            ReadRequestResult::Ok(request) => {
                                relay_dispatch(&conn_datasets, &request)
                            }
                            ReadRequestResult::PayloadTooLarge(response) => response,
                            ReadRequestResult::Malformed => return,
                        };
                        let _ = write_response(&mut tls, &response, true);
                    });
            });
        });
        println!("Relay HTTPS API listening on https://0.0.0.0:{port}");
        Ok(RelayServer {
            port,
            running,
            thread: Some(thread),
        })
    }

    /// The port the server was started on.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Whether the accept loop is running.
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }

    /// Stop accepting and join the accept thread.
    pub fn stop(&mut self) {
        self.running.store(false, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for RelayServer {
    fn drop(&mut self) {
        self.stop();
    }
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        202 => "Accepted",
        206 => "Partial Content",
        416 => "Range Not Satisfiable",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        409 => "Conflict",
        422 => "Unprocessable Entity",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "OK",
    }
}

fn write_response(
    stream: &mut impl Write,
    response: &Response,
    close: bool,
) -> std::io::Result<()> {
    let connection = if close { "close" } else { "keep-alive" };
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nAccess-Control-Allow-Origin: *\r\nContent-Length: {}\r\nConnection: {}\r\n",
        response.status,
        reason_phrase(response.status),
        response.body.len(),
        connection
    );
    if let Some(content_type) = &response.content_type {
        head.push_str(&format!("Content-Type: {content_type}\r\n"));
    }
    for (name, value) in &response.extra_headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes())?;
    if !response.suppress_body {
        stream.write_all(&response.body)?;
    }
    stream.flush()
}

/// Outcome of reading one HTTP request from the wire.
#[derive(Debug)]
enum ReadRequestResult {
    Ok(Request),
    PayloadTooLarge(Response),
    Malformed,
}

/// Read and parse one HTTP request (headers + Content-Length or
/// chunked body), enforcing the per-route body size limit while
/// reading. Oversize bodies stop reading and yield
/// [`ReadRequestResult::PayloadTooLarge`].
fn read_request(stream: &mut impl Read) -> ReadRequestResult {
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 8192];
    let header_end = loop {
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 64 * 1024 {
            return ReadRequestResult::Malformed;
        }
        match stream.read(&mut chunk) {
            Ok(0) => return ReadRequestResult::Malformed,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(_) => return ReadRequestResult::Malformed,
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head.lines();
    let request_line = match lines.next() {
        Some(l) => l,
        None => return ReadRequestResult::Malformed,
    };
    let mut parts = request_line.split_whitespace();
    let method = match parts.next() {
        Some(m) => m.to_string(),
        None => return ReadRequestResult::Malformed,
    };
    let target = match parts.next() {
        Some(t) => t.to_string(),
        None => return ReadRequestResult::Malformed,
    };
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target, String::new()),
    };
    let limit = inbound_body_byte_limit(&method, &path);
    let mut headers = HashMap::new();
    let mut content_length: usize = 0;
    let mut chunked = false;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            let name = name.trim().to_ascii_lowercase();
            let value = value.trim().to_string();
            if name == "content-length" {
                content_length = value.parse().unwrap_or(0);
            }
            if name == "transfer-encoding" && value.eq_ignore_ascii_case("chunked") {
                chunked = true;
            }
            headers.insert(name, value);
        }
    }
    if !chunked && content_length > limit {
        return ReadRequestResult::PayloadTooLarge(payload_too_large_response(&method, &path));
    }
    let mut body = buf.split_off(header_end);
    if chunked {
        loop {
            match decode_chunked(&body, limit) {
                ChunkedDecode::Complete { body: decoded } => {
                    body = decoded;
                    break;
                }
                ChunkedDecode::NeedMore => match stream.read(&mut chunk) {
                    Ok(0) => return ReadRequestResult::Malformed,
                    Ok(n) => body.extend_from_slice(&chunk[..n]),
                    Err(_) => return ReadRequestResult::Malformed,
                },
                ChunkedDecode::TooLarge => {
                    return ReadRequestResult::PayloadTooLarge(payload_too_large_response(
                        &method, &path,
                    ));
                }
            }
        }
    } else {
        while body.len() < content_length {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    let take = n.min(content_length - body.len());
                    body.extend_from_slice(&chunk[..take]);
                    if body.len() > limit {
                        return ReadRequestResult::PayloadTooLarge(payload_too_large_response(
                            &method, &path,
                        ));
                    }
                }
                Err(_) => break,
            }
        }
        if body.len() > limit {
            return ReadRequestResult::PayloadTooLarge(payload_too_large_response(&method, &path));
        }
        body.truncate(content_length);
    }
    ReadRequestResult::Ok(Request {
        method,
        path,
        query,
        headers,
        body,
    })
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|w| w == needle)
}

enum ChunkedDecode {
    Complete { body: Vec<u8> },
    NeedMore,
    TooLarge,
}

/// Decode a complete chunked body up to `limit` bytes of payload.
fn decode_chunked(data: &[u8], limit: usize) -> ChunkedDecode {
    let mut out = Vec::new();
    let mut pos = 0;
    loop {
        let Some(rel) = find_subslice(&data[pos..], b"\r\n") else {
            return ChunkedDecode::NeedMore;
        };
        let line_end = rel + pos;
        let size_str = match std::str::from_utf8(&data[pos..line_end]) {
            Ok(s) => s.trim(),
            Err(_) => return ChunkedDecode::NeedMore,
        };
        let size = match usize::from_str_radix(size_str.split(';').next().unwrap_or(""), 16) {
            Ok(s) => s,
            Err(_) => return ChunkedDecode::NeedMore,
        };
        pos = line_end + 2;
        if size == 0 {
            return ChunkedDecode::Complete { body: out };
        }
        if out.len().saturating_add(size) > limit {
            return ChunkedDecode::TooLarge;
        }
        if data.len() < pos + size + 2 {
            return ChunkedDecode::NeedMore;
        }
        out.extend_from_slice(&data[pos..pos + size]);
        pos += size + 2; // chunk + trailing CRLF
    }
}

/// Whether the request asked to close the connection after its
/// response (header name is lowercased by [`read_request`]).
fn request_wants_close(request: &Request) -> bool {
    request
        .header("connection")
        .is_some_and(|value| value.trim().eq_ignore_ascii_case("close"))
}

/// Single-dataset connection handler (tests use it directly;
/// the server itself goes through [`handle_router_connection`]).
#[cfg(test)]
fn handle_io_connection(stream: &mut (impl Read + Write), state: &ApiState) -> std::io::Result<()> {
    for served in 0..100 {
        let (response, close) = match read_request(stream) {
            ReadRequestResult::Ok(request) => {
                let close = request_wants_close(&request) || served == 99;
                (handle_request(state, &request), close)
            }
            ReadRequestResult::PayloadTooLarge(response) => (response, true),
            ReadRequestResult::Malformed => return Ok(()),
        };
        write_response(stream, &response, close)?;
        if close {
            break;
        }
    }
    Ok(())
}

fn handle_router_connection(
    stream: &mut (impl Read + Write),
    router: &DatasetRouter,
) -> std::io::Result<()> {
    for served in 0..100 {
        let (response, close) = match read_request(stream) {
            ReadRequestResult::Ok(request) => {
                let close = request_wants_close(&request) || served == 99;
                (router.handle(&request), close)
            }
            ReadRequestResult::PayloadTooLarge(response) => (response, true),
            ReadRequestResult::Malformed => return Ok(()),
        };
        write_response(stream, &response, close)?;
        if close {
            break;
        }
    }
    Ok(())
}



// ---------------------------------------------------------------------------
// Route dispatch and endpoint handlers
// ---------------------------------------------------------------------------

/// Whether the relay carries this envelope content type: only
/// encrypted traffic (group key shares, blob announcements for
/// sealed blobs, and call signals) is ever stored or forwarded.
pub fn relay_allows_content_type(content_type: u32) -> bool {
    crate::content::kind(content_type).is_some_and(|k| k.rules().relayed)
}

/// Whether the relay serves this route at all (relay gate).
fn relay_allows_route(route: &Route, method: &str) -> bool {
    match route {
        Route::Health
        | Route::NodeInfo
        | Route::GossipMessage
        | Route::SubmitMessage
        | Route::RecentMessages
        | Route::Conversation
        | Route::Conversations
        | Route::Users
        | Route::GroupShareRecipients { .. }
        | Route::ContentSubmit
        | Route::ContentRecent
        | Route::Blob { .. }
        | Route::CallSignals
        | Route::SyncFingerprint
        | Route::SyncCheckin
        | Route::SyncDigests
        | Route::SyncPull
        | Route::SyncBlobFingerprint
        | Route::SyncBlobIds
        | Route::SyncBlob
        | Route::SyncRoster
        | Route::SyncStatus
        | Route::SyncPeers
        | Route::SyncPairRequest
        | Route::SyncPairPending
        | Route::SyncPairStatus
        | Route::SyncMessageDigests
        | Route::SyncMessagePull => true,
        // Group definitions live on the family box; the relay
        // only ever reads the list, never creates.
        Route::Groups => method == "GET",
        _ => false,
    }
}

/// P5: house-only routes absent from a neighborhood dataset by
/// construction. Lists have no route in this codebase at all, so
/// they are absent everywhere; the routes below are the concrete
/// house-only surfaces (chores, bedrooms/utility via household
/// devices, monitoring UI, location).
fn neighborhood_refuses_route(r: &Route) -> bool {
    matches!(
        r,
        Route::Chores
            | Route::Locations
            | Route::LocationUpdate
            | Route::Location { .. }
            | Route::LocationHistory { .. }
            | Route::HouseholdDevices
            | Route::MonitoringConversations
            | Route::MonitoringThread
            | Route::MonitoringMessages
            | Route::MonitoringFlags
            | Route::FamilyMonitoring
            | Route::FamilyVisibility
    )
}

/// P5 carry-over: copy a neighborhood group message into the kid's
/// HOME store (and scan it there) only when the sender is a kid of
/// that home at effective Full there — exactly the home conditions
/// (master ON + monitored ON + level full, via
/// `visibility_effective_get`). Otherwise nothing is copied, so the
/// home box holds no readable copy. Best-effort, logged, never
/// fails the neighborhood submit.
fn carry_neighborhood_message_to_home(state: &ApiState, msg: &Message) {
    if !state.is_neighborhood {
        return;
    }
    let Some(header) = &msg.header else { return };
    let Ok(sender) = <[u8; PUBKEY_SIZE]>::try_from(header.sender_pubkey.as_slice()) else { return };
    let household_founder = {
        let hood = crate::store::lock_store(&state.store);
        match hood.hood_household_founder_for_member(&sender) {
            Ok(v) => v,
            Err(e) => {
                eprintln!(
                    "neighborhood carry: membership read failed for sender {}; skipping home copy: {e}",
                    hex_encode(&sender)
                );
                return;
            }
        }
    };
    let Some(household_founder) = household_founder else { return };
    let Some((home_store, home_scanner)) = state.hood_homes.get(&household_founder) else {
        return;
    };
    let expires_at = validation::message_validation_get_expiration(msg);
    let digest = crate::store::message_store_compute_digest(msg);
    {
        let mut home = crate::store::lock_store(&home_store);
        // Storage failures are logged as storage failures (the
        // hood-side read above does the same), never collapsed
        // into the genuine-skip outcomes below.
        let effective = match home.visibility_effective_get(&sender) {
            Ok(v) => v,
            Err(e) => {
                eprintln!(
                    "neighborhood carry: visibility read failed for sender {}; skipping home copy: {e}",
                    hex_encode(&sender)
                );
                return;
            }
        };
        if effective != crate::store::VisibilityLevel::Full {
            return;
        }
        match home.member_role_get(&sender) {
            Ok(crate::store::HouseholdMemberRole::User) => {}
            Ok(_) => return,
            Err(e) => {
                eprintln!(
                    "neighborhood carry: member role read failed for sender {}; skipping home copy: {e}",
                    hex_encode(&sender)
                );
                return;
            }
        }
        match home.message_store_has_seen(&digest) {
            Ok(true) => return,
            Ok(false) => {}
            Err(e) => {
                eprintln!(
                    "neighborhood carry: seen check failed for sender {}; skipping home copy: {e}",
                    hex_encode(&sender)
                );
                return;
            }
        }
        if let Err(e) = home.message_store_save(msg, expires_at) {
            eprintln!("api neighborhood carry-over: home save failed: {e}");
            return;
        }
        let _ = home.message_store_mark_seen(&digest, expires_at);
    }
    if let Some(scanner) = home_scanner {
        let home = crate::store::lock_store(&home_store);
        if let Err(e) = scanner.scan_message(&home, msg, now_epoch()) {
            eprintln!("api neighborhood carry-over: home scan failed: {e}");
        }
    }
}

/// Dispatch one parsed request, mirroring `gossip_api_handler`:
/// global OPTIONS first, then the gossipApi routes, then the
/// messages, user-messages, location and auth modules in order.
pub fn handle_request(state: &ApiState, request: &Request) -> Response {
    handle_box_request(state, request, None)
}

/// [`handle_request`] for a dataset served beside others: `on_box` is
/// how a family's route asks about a neighborhood on the same box.
fn handle_box_request(
    state: &ApiState,
    request: &Request,
    on_box: Option<&DatasetRouter>,
) -> Response {
    if state.is_retired() {
        return Response::json_error(404, "Not Found in the neighborhood");
    }
    // Global CORS preflight (gossipApi.c, must be first).
    if request.method == "OPTIONS" {
        let mut response = Response::empty(200);
        response.extra_headers = vec![
            (
                "Access-Control-Allow-Methods".to_string(),
                allowed_methods_for(&request.path).to_string(),
            ),
            (
                "Access-Control-Allow-Headers".to_string(),
                "Content-Type, X-User-Pubkey, X-Signature, X-Timestamp".to_string(),
            ),
            ("Access-Control-Max-Age".to_string(), "86400".to_string()),
        ];
        return response;
    }

    if state.validator_off {
        eprintln!(
            "api validator: refused {} {} (validator opted out for this dataset on this box)",
            request.method, request.path
        );
        return Response::json_error(
            403,
            "validator opted out for this dataset on this box; use another member box for this neighborhood",
        );
    }

    if state.is_neighborhood && neighborhood_refuses_route(&route(&request.path)) {
        eprintln!(
            "api neighborhood: refused house-only route {} {} (absent in the neighborhood)",
            request.method, request.path
        );
        return Response::json_error(404, "Not Found in the neighborhood");
    }

    if state.relay_mode && !relay_allows_route(&route(&request.path), &request.method) {
        eprintln!(
            "relay: refused route {} {} (relay serves encrypted traffic only)",
            request.method, request.path
        );
        return Response::json_error(403, "relay serves encrypted traffic only");
    }

    match route(&request.path) {
        Route::GossipMessage => {
            if request.method == "POST" {
                handle_gossip_message(state, request)
            } else {
                Response::json_error(405, "Method Not Allowed")
            }
        }
        Route::GossipPeers => {
            if request.method == "GET" {
                handle_get_peers(state)
            } else {
                Response::json_error(405, "Method Not Allowed")
            }
        }
        Route::Health => {
            if request.method == "GET" {
                Response::json(200, node_info_body(state).to_string())
            } else {
                Response::json_error(405, "Method Not Allowed")
            }
        }
        Route::NodeInfo => {
            if request.method == "GET" {
                Response::json(200, node_info_body(state).to_string())
            } else {
                Response::json_error(405, "Method Not Allowed")
            }
        }
        Route::SubmitMessage => match request.method.as_str() {
            "POST" => handle_submit_message(state, request),
            _ => Response::plain(405, "Method Not Allowed"),
        },
        Route::RecentMessages => {
            if request.method == "GET" {
                handle_get_recent(state, request)
            } else {
                Response::json_error(404, "Not Found")
            }
        }
        Route::Conversation => {
            if request.method == "GET" {
                handle_get_conversation(state, request)
            } else {
                Response::json_error(404, "Not Found")
            }
        }
        Route::Conversations => {
            if request.method == "GET" {
                handle_get_conversations(state, request)
            } else {
                Response::json_error(404, "Not Found")
            }
        }
        Route::Users => {
            if request.method == "GET" {
                handle_get_users(state, request)
            } else {
                Response::json_error(404, "Not Found")
            }
        }
        Route::LocationUpdate => match request.method.as_str() {
            "POST" => handle_submit_location_update(state, request),
            _ => Response::plain(405, "Method Not Allowed"),
        },
        Route::Location { .. } => match request.method.as_str() {
            "GET" => handle_get_location(state, request),
            _ => Response::plain(405, "Method Not Allowed"),
        },
        Route::LocationHistory { .. } => match request.method.as_str() {
            "GET" => handle_get_location_history(state, request),
            _ => Response::plain(405, "Method Not Allowed"),
        },
        Route::Login => match request.method.as_str() {
            "POST" => handle_login(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::EnrollBegin => match request.method.as_str() {
            "POST" => handle_enroll_begin(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::EnrollApprove => match request.method.as_str() {
            "POST" => handle_enroll_approve(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::EnrollStatus => match request.method.as_str() {
            "GET" => handle_enroll_status(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::EnrollPending => match request.method.as_str() {
            "GET" => handle_enroll_pending(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::EnrollPresenceChallenge => match request.method.as_str() {
            "POST" => handle_enroll_presence_challenge(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::EnrollBackupApprove => match request.method.as_str() {
            "POST" => handle_enroll_backup_approve(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::EnrollRemoteInvite => match request.method.as_str() {
            "POST" => handle_remote_invite_issue(state, request),
            "GET" => handle_remote_invite_get(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::EnrollRemoteInviteCancel => match request.method.as_str() {
            "POST" => handle_remote_invite_cancel(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::EnrollRemoteRedeem => match request.method.as_str() {
            "POST" => handle_remote_redeem(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::FamilyRemoteAdd => match request.method.as_str() {
            "GET" => handle_family_remote_add_get(state, request),
            "PUT" => handle_family_remote_add_put(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::MembersBackupKey => match request.method.as_str() {
            "POST" => handle_backup_key_register(state, request),
            "DELETE" => handle_backup_key_delete(state, request),
            "GET" => handle_backup_key_get(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::SetupFounder => match request.method.as_str() {
            "POST" => handle_setup_founder(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::SetupStatus => match request.method.as_str() {
            "GET" => handle_setup_status(state),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::Groups => match request.method.as_str() {
            "POST" => handle_create_group(state, request),
            "GET" => handle_list_groups(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::GroupMembers { group_id } => match request.method.as_str() {
            "POST" => handle_add_group_member(state, request, &group_id),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::GroupMember { group_id, member } => match request.method.as_str() {
            "DELETE" => handle_remove_group_member(state, request, &group_id, &member),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::Devices => match request.method.as_str() {
            "GET" => handle_list_devices(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::RevokeDevice => match request.method.as_str() {
            "POST" => handle_revoke_device(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::HouseholdDevices => match request.method.as_str() {
            "GET" => handle_household_devices(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::ContentSubmit => match request.method.as_str() {
            "POST" => handle_content_submit(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::ContentRecent => match request.method.as_str() {
            "GET" => handle_content_recent(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::GroupShareRecipients { group_id } => match request.method.as_str() {
            "GET" => handle_group_share_recipients(state, request, &group_id),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::Events => match request.method.as_str() {
            "POST" => handle_create_event(state, request),
            "GET" => handle_list_events(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::Event { event_id } => match request.method.as_str() {
            "GET" => handle_get_event(state, request, &event_id),
            "PUT" | "POST" => handle_update_event(state, request, &event_id),
            "DELETE" => handle_delete_event(state, request, &event_id),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::Reactions => match request.method.as_str() {
            "GET" => handle_list_reactions(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::Locations => match request.method.as_str() {
            "GET" => handle_list_locations(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::Blob { blob_id } => match request.method.as_str() {
            "PUT" => handle_blob_put(state, request, &blob_id),
            "GET" => handle_blob_get(state, request, &blob_id),
            // HEAD is the GET answer with no body on the wire:
            // media players probe stream URLs this way, and a
            // 405 here reads to them as a dead stream.
            "HEAD" => {
                let mut response = handle_blob_get(state, request, &blob_id);
                response.suppress_body = true;
                response
            }
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::HouseholdConfig => match request.method.as_str() {
            "GET" => handle_household_config_get(state, request),
            "POST" => handle_household_config_set(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::FamilyParentLinks => match request.method.as_str() {
            "GET" => handle_family_parent_links_get(state, request),
            "POST" => handle_family_parent_links_add(state, request),
            "DELETE" => handle_family_parent_links_remove(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::FamilyRoles => match request.method.as_str() {
            "GET" => handle_family_roles_get(state, request),
            "POST" => handle_family_roles_set(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::FamilyVisibility => match request.method.as_str() {
            "GET" => handle_family_visibility_get(state, request),
            "PUT" => handle_family_visibility_put(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::MonitoringConversations => match request.method.as_str() {
            "GET" => handle_monitoring_conversations(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::MonitoringThread => match request.method.as_str() {
            "GET" => handle_monitoring_thread(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::MonitoringMessages => match request.method.as_str() {
            "GET" => handle_monitoring_messages(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::MonitoringFlags => match request.method.as_str() {
            "GET" => handle_monitoring_flags(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::FamilyMonitoring => match request.method.as_str() {
            "GET" => handle_family_monitoring_get(state, request),
            "PUT" => handle_family_monitoring_put(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::FamilyBoxCapabilities => match request.method.as_str() {
            "GET" => handle_family_box_capabilities_get(state, request),
            "PUT" => handle_family_box_capabilities_put(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::FamilyRemove => match request.method.as_str() {
            "POST" => handle_family_remove(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::WatchItems => match request.method.as_str() {
            "GET" => handle_watch_items(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::WatchItem { item_id } => match request.method.as_str() {
            "DELETE" => handle_watch_item_delete(state, request, &item_id),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::WatchProgress => match request.method.as_str() {
            "GET" => handle_watch_progress(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::WatchStreamToken => match request.method.as_str() {
            "POST" => handle_watch_stream_token(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::CallSignals => match request.method.as_str() {
            "GET" => handle_call_signals(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::CallTurnCredentials => match request.method.as_str() {
            "GET" => handle_turn_credentials(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::CallStats => match request.method.as_str() {
            "POST" => handle_call_stats(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::PushRegister => match request.method.as_str() {
            "POST" => handle_push_register(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::PushUnregister => match request.method.as_str() {
            "POST" => handle_push_unregister(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::WatchTv => match request.method.as_str() {
            "GET" => handle_watch_tv(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::WatchCouch => match request.method.as_str() {
            "GET" => handle_watch_couch(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::WatchChat => match request.method.as_str() {
            "GET" => handle_watch_chat(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::MissedNotes => match request.method.as_str() {
            "GET" => handle_missed_notes(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::Games => match request.method.as_str() {
            "GET" => crate::games::routes::list(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::GameChat => match request.method.as_str() {
            "GET" => crate::games::routes::chat(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::PhotoComments => match request.method.as_str() {
            "GET" => handle_photo_comments(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::PhotoPosts => match request.method.as_str() {
            "GET" => handle_photo_posts(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::EventRsvps => match request.method.as_str() {
            "GET" => handle_event_rsvps(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::LobbyPresence => match request.method.as_str() {
            "GET" => handle_lobby_presence(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::LobbySignals => match request.method.as_str() {
            "GET" => handle_lobby_signals(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::Announcements => match request.method.as_str() {
            "GET" => handle_announcements(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::Chores => match request.method.as_str() {
            "GET" => handle_chores(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::SyncFingerprint => match request.method.as_str() {
            "GET" => handle_sync_fingerprint(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::SyncCheckin => match request.method.as_str() {
            "POST" => handle_sync_checkin(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::SyncDigests => match request.method.as_str() {
            "GET" => handle_sync_digests(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::SyncPull => match request.method.as_str() {
            "POST" => handle_sync_pull(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::SyncBlobFingerprint => match request.method.as_str() {
            "GET" => handle_sync_blob_fingerprint(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::SyncBlobIds => match request.method.as_str() {
            "GET" => handle_sync_blob_ids(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::SyncBlob => match request.method.as_str() {
            "GET" => handle_sync_blob(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::SyncStatus => match request.method.as_str() {
            "GET" => handle_sync_status(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::SyncPeers => match request.method.as_str() {
            "GET" => handle_sync_peers(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::SyncRoster => match request.method.as_str() {
            "GET" => handle_sync_roster(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::SyncPairRequest => match request.method.as_str() {
            "POST" => handle_sync_pair_request(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::SyncPairPending => match request.method.as_str() {
            "GET" => handle_sync_pair_pending(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::SyncPairApprove => match request.method.as_str() {
            "POST" => handle_sync_pair_approve(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::SyncPairDeny => match request.method.as_str() {
            "POST" => handle_sync_pair_deny(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::SyncPairStatus => match request.method.as_str() {
            "GET" => handle_sync_pair_status(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::SyncMessageDigests => match request.method.as_str() {
            "GET" => handle_sync_message_digests(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::SyncMessagePull => match request.method.as_str() {
            "POST" => handle_sync_message_pull(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::NeighborhoodMembers => match request.method.as_str() {
            "GET" => handle_neighborhood_members(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::NeighborhoodAdmit => match request.method.as_str() {
            "POST" => handle_neighborhood_admit(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::NeighborhoodAccept => match request.method.as_str() {
            "POST" => handle_neighborhood_accept(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::NeighborhoodFound => match request.method.as_str() {
            "POST" => handle_neighborhood_found(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::NeighborhoodClan => match request.method.as_str() {
            "GET" => handle_neighborhood_clan(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::NeighborhoodRemove => match request.method.as_str() {
            "POST" => handle_neighborhood_remove(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::NeighborhoodWithdraw => match request.method.as_str() {
            "POST" => handle_neighborhood_withdraw(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::NeighborhoodDecline => match request.method.as_str() {
            "POST" => handle_neighborhood_decline(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::NeighborhoodInvite => match request.method.as_str() {
            "POST" => handle_neighborhood_invite(state, request, on_box),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::NeighborhoodRoster => match request.method.as_str() {
            "POST" => handle_neighborhood_roster(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::NeighborhoodVisitKnock => match request.method.as_str() {
            "POST" => handle_neighborhood_visit_knock(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::NeighborhoodVisitAdmit => match request.method.as_str() {
            "POST" => handle_neighborhood_visit_admit(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::NeighborhoodVisitDeny => match request.method.as_str() {
            "POST" => handle_neighborhood_visit_deny(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::NeighborhoodVisitLeave => match request.method.as_str() {
            "POST" => handle_neighborhood_visit_leave(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::NeighborhoodVisitRevoke => match request.method.as_str() {
            "POST" => handle_neighborhood_visit_revoke(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::NeighborhoodVisits => match request.method.as_str() {
            "GET" => handle_neighborhood_visits(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::FrontdoorDeliver => match request.method.as_str() {
            "POST" => handle_frontdoor_deliver(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::FrontdoorRedeem => match request.method.as_str() {
            "POST" => handle_frontdoor_redeem(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::FrontdoorInbox => match request.method.as_str() {
            "GET" => handle_frontdoor_inbox(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::FrontdoorAccept => match request.method.as_str() {
            "POST" => handle_frontdoor_accept(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::FrontdoorDecline => match request.method.as_str() {
            "POST" => handle_frontdoor_decline(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::FrontdoorDeclined => match request.method.as_str() {
            "POST" => handle_frontdoor_declined(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::NotFound => Response::json_error(404, "Not Found"),
    }
}

/// Run request auth against the shared store; on failure the
/// 401 response the C handlers send (`{"error":"<reason>"}`).
fn authenticate(
    state: &ApiState,
    request: &Request,
) -> Result<[u8; PUBKEY_SIZE], Response> {
    let store = crate::mutex_hold::lock_store_site(&state.store, crate::mutex_hold::SITE_AUTH);
    validate_request_auth_at(
        request,
        &store,
        &state.request_replay_cache,
        now_epoch(),
    )
    .map_err(|e| {
        if matches!(e, RequestAuthResult::Error) {
            Response::json_error(500, "Store error")
        } else {
            Response::json_error(401, e.error_string())
        }
    })
}

fn query_pubkey(request: &Request, name: &str) -> Option<[u8; PUBKEY_SIZE]> {
    let value = request.query_var(name)?;
    hex_decode_32(&value)
}

fn query_limit(request: &Request, default: u32) -> u32 {
    match request.query_var("limit") {
        Some(v) => match v.parse::<i64>() {
            Ok(parsed) if parsed > 0 && parsed <= 1000 => parsed as u32,
            _ => default,
        },
        None => default,
    }
}

// -- gossipApi.c -------------------------------------------------------------

fn gossip_peers_json_response(state: &ApiState) -> Response {
    let peers = {
        let store = crate::store::lock_store(&state.store);
        store.gossip_peers_fetch_all()
    };
    let peers = match peers {
        Ok(p) => p,
        Err(_) => return Response::json_error(500, "Failed to fetch peers"),
    };
    let mut peer_objs = Vec::new();
    for peer in &peers {
        let mut obj = json!({
            "hostname": peer.hostname,
            "gossip_port": peer.gossip_port,
            "api_port": peer.api_port,
            "first_seen": peer.first_seen,
            "last_seen": peer.last_seen,
        });
        if !peer.tags.is_empty() {
            obj["tags"] = json!(peer.tags);
        }
        // C adds the hex pubkey when any of its 32 bytes is set.
        if peer.node_pubkey.iter().any(|b| *b != 0) {
            obj["node_pubkey"] = json!(hex_encode(&peer.node_pubkey));
        }
        peer_objs.push(obj);
    }
    let body = json!({ "peers": peer_objs, "count": peers.len() });
    Response::json(200, body.to_string())
}

fn handle_get_peers(state: &ApiState) -> Response {
    gossip_peers_json_response(state)
}

/// `GET /sync/peers` — gossip peer address book for the app;
/// enrolled devices only (same gate as `GET /sync/status`).
fn handle_sync_peers(state: &ApiState, request: &Request) -> Response {
    if let Err(r) = authenticate_enrolled(state, request, "sync peers") {
        return r;
    }
    gossip_peers_json_response(state)
}

/// Box auto-scan (Brief S3) for one just-stored message: mint
/// flags for monitored kids and gossip them. Best-effort — a
/// scan failure is logged (ids only, never content) and never
/// fails the message request that stored it.
fn scan_stored_message(state: &ApiState, msg: &Message) {
    let Some(scanner) = &state.scanner else {
        return;
    };
    let created = {
        let store = crate::store::lock_store(&state.store);
        scanner.scan_message(&store, msg, now_epoch())
    };
    match created {
        Ok(flags) => {
            if let Some(gossip) = &state.gossip {
                let service = gossip.lock().unwrap();
                for (_, flag_envelope) in &flags {
                    let _ = service.broadcast_envelope(flag_envelope);
                }
            }
        }
        Err(e) => {
            eprintln!("api: box scan failed for stored message: {e}");
        }
    }
}

/// `POST /gossip/message` (gossipApi.c `handle_gossip_message`):
/// validate (422 on failure), dedup, store, rebroadcast.
fn handle_gossip_message(state: &ApiState, request: &Request) -> Response {
    if request.body.is_empty() {
        return Response::json_error(400, "Empty body");
    }
    let msg = match Message::decode(request.body.as_slice()) {
        Ok(m) => m,
        Err(_) => return Response::json_error(400, "Invalid protobuf"),
    };
    if let Err(e) = validation::message_validate(&msg) {
        let result = Err(e);
        return Response::json_error(
            422,
            validation::message_validation_result_to_string(&result),
        );
    }
    let digest = crate::store::message_store_compute_digest(&msg);
    let expires_at = validation::message_validation_get_expiration(&msg);
    {
        let mut store = crate::store::lock_store(&state.store);
        match store.message_store_has_seen(&digest) {
            Ok(true) => return Response::json(200, "{\"status\":\"duplicate\"}"),
            Ok(false) => {}
            Err(_) => return Response::json_error(500, "Internal error"),
        }
        if store.message_store_save(&msg, expires_at).is_err() {
            return Response::json_error(500, "Storage failed");
        }
        let _ = store.message_store_mark_seen(&digest, expires_at);
    }
    scan_stored_message(state, &msg);
    carry_neighborhood_message_to_home(state, &msg);
    if let Some(gossip) = &state.gossip {
        let service = gossip.lock().unwrap();
        let _ = service.rebroadcast_message(&msg, None);
    }
    Response::json(202, "{\"status\":\"accepted\"}")
}

// -- messagesApi.c -----------------------------------------------------------

/// `POST /messages/submit`: signed `Message` protobuf, requester
/// must be the sender, sender/recipients must be registered.
fn handle_submit_message(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate(state, request) {
        Ok(k) => k,
        Err(r) => return r,
    };
    if request.body.is_empty() {
        return Response::json_error(400, "Empty body");
    }
    if request.body.len() > MAX_BODY_BYTES {
        return Response::json_error(413, "Payload too large");
    }
    let msg = match Message::decode(request.body.as_slice()) {
        Ok(m) => m,
        Err(_) => return Response::json_error(400, "Invalid protobuf"),
    };
    if let Err(e) = validation::message_validate(&msg) {
        let result = Err(e);
        return Response::json_error(
            400,
            validation::message_validation_result_to_string(&result),
        );
    }
    let header = msg.header.as_ref().expect("validated message has header");
    let sender: [u8; PUBKEY_SIZE] =
        match header.sender_pubkey.as_slice().try_into() {
            Ok(k) => k,
            Err(_) => return Response::json_error(400, "Invalid message format"),
        };
    if requester != sender {
        return Response::json_error(403, "Requester must match message sender");
    }
    {
        let store = crate::store::lock_store(&state.store);
        match store.membership().is_member_or_guest(&sender, now_epoch()) {
            Ok(true) => {}
            Ok(false) => return Response::json_error(403, "Sender not registered"),
            Err(_) => return Response::json_error(500, "Store error"),
        }
        for recipient in &header.recipients_pubkey {
            let Ok(recipient_key) =
                <[u8; PUBKEY_SIZE]>::try_from(recipient.as_slice())
            else {
                return Response::json_error(403, "Recipient not registered");
            };
            match store.membership().is_member_or_guest(&recipient_key, now_epoch()) {
                Ok(true) => {}
                Ok(false) => return Response::json_error(403, "Recipient not registered"),
                Err(_) => return Response::json_error(500, "Store error"),
            }
        }
    }
    // Group gates (Phase C1). A message carrying a group id is
    // a group message: the sender and every header recipient
    // must be current members of the conversation — so a
    // removed member is not even addressed by later messages —
    // and a sender-session message must not ride a session a
    // membership change has retired: the sender rotates first
    // (Phase B4), which is what keeps a removed member's
    // devices from ever receiving the new session's shares and
    // gets a new member included. Every refusal is logged.
    if !header.group_id.is_empty() {
        if state.relay_mode {
            if msg.session_id.is_empty() {
                eprintln!(
                    "relay: refused group message without a session from {}",
                    hex_encode(&sender)
                );
                return Response::json_error(400, "relay: group message without a session");
            }
            let exists = {
                let store = crate::store::lock_store(&state.store);
                store.session_exists(&msg.session_id)
            };
            match exists {
                Ok(true) => {
                    // The relay holds no group definitions; sender + recipients were already verified registered above.
                }
                Ok(false) => {
                    eprintln!(
                        "relay: refused group message with unknown session {} from {}",
                        hex_encode(&msg.session_id),
                        hex_encode(&sender)
                    );
                    return Response::json_error(
                        403,
                        "relay: unknown group session (group definitions live on the family box)",
                    );
                }
                Err(_) => return Response::json_error(500, "Store error"),
            }
        } else {
        let store = crate::store::lock_store(&state.store);
        if reconcile_if_bulletin(&store, &header.group_id, now_epoch()).is_err() {
            return Response::json_error(500, "Store error");
        }
        let members = match store.conversation_members(&header.group_id) {
            Ok(m) => m,
            Err(_) => return Response::json_error(500, "Store error"),
        };
        if members.is_empty() {
            eprintln!(
                "api groups: rejected group message from {}: unknown group {}",
                hex_encode(&sender),
                hex_encode(&header.group_id)
            );
            return Response::json_error(403, "Unknown group");
        }
        if !members.contains(&sender) {
            eprintln!(
                "api groups: rejected group message from {}: sender is not a member of group {}",
                hex_encode(&sender),
                hex_encode(&header.group_id)
            );
            return Response::json_error(403, "Sender is not a group member");
        }
        for recipient in &header.recipients_pubkey {
            let Ok(recipient_key) =
                <[u8; PUBKEY_SIZE]>::try_from(recipient.as_slice())
            else {
                return Response::json_error(403, "Recipient is not a group member");
            };
            if !members.contains(&recipient_key) {
                eprintln!(
                    "api groups: rejected group message from {}: recipient {} is not a member of group {}",
                    hex_encode(&sender),
                    hex_encode(&recipient_key),
                    hex_encode(&header.group_id)
                );
                return Response::json_error(403, "Recipient is not a group member");
            }
        }
        if !msg.session_id.is_empty() {
            match store.group_session_is_retired(&msg.session_id) {
                Ok(true) => {
                    eprintln!(
                        "api groups: rejected group message from {}: session {} was retired by a membership change in group {}",
                        hex_encode(&sender),
                        hex_encode(&msg.session_id),
                        hex_encode(&header.group_id)
                    );
                    return Response::json_error(
                        403,
                        "Session retired by a membership change; rotate the session",
                    );
                }
                Ok(false) => {}
                Err(_) => return Response::json_error(500, "Store error"),
            }
        }
        }
    } else if !msg.session_id.is_empty() {
        eprintln!(
            "api groups: rejected session message from {}: session id without a group id",
            hex_encode(&sender)
        );
        return Response::json_error(400, "Session message without a group id");
    }
    // C `message_permissions_check` currently allows all messaging
    // between registered users (checked above), so no further gate.
    let digest = crate::store::message_store_compute_digest(&msg);
    let expires_at = validation::message_validation_get_expiration(&msg);
    {
        let mut store = crate::store::lock_store(&state.store);
        match store.message_store_has_seen(&digest) {
            Ok(true) => return Response::json(202, "{\"status\":\"duplicate\"}"),
            Ok(false) => {}
            Err(_) => return Response::json_error(500, "Internal error"),
        }
        if store.message_store_save(&msg, expires_at).is_err() {
            return Response::json_error(500, "Storage failed");
        }
        let _ = store.message_store_mark_seen(&digest, expires_at);
    }
    scan_stored_message(state, &msg);
    carry_neighborhood_message_to_home(state, &msg);
    // Broadcast after the accept decision, as in C (which replies
    // first); the outcome is identical from the client's view.
    if let Some(gossip) = &state.gossip {
        let service = gossip.lock().unwrap();
        let _ = service.broadcast_message(&msg);
    }
    Response::json(202, "{\"status\":\"accepted\"}")
}

// -- userMessagesApi.c -------------------------------------------------------

fn handle_get_recent(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate(state, request) {
        Ok(k) => k,
        Err(r) => return r,
    };
    let Some(user) = query_pubkey(request, "user") else {
        return Response::json_error(400, "Missing user");
    };
    let limit = query_limit(request, 50);
    if requester != user {
        return Response::json_error(
            403,
            "Unauthorized: can only access own messages",
        );
    }
    let messages = {
        let store = crate::store::lock_store(&state.store);
        store.message_store_fetch_recent(&user, limit)
    };
    let messages = match messages {
        Ok(m) => m,
        Err(_) => return Response::json_error(500, "Store error"),
    };
    let total_count = messages.len() as u32;
    let list = MessageList {
        messages,
        total_count,
    };
    Response::protobuf(200, list.encode_to_vec())
}

fn handle_get_conversation(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate(state, request) {
        Ok(k) => k,
        Err(r) => return r,
    };
    let (Some(user), Some(with)) = (
        query_pubkey(request, "user"),
        query_pubkey(request, "with"),
    ) else {
        return Response::json_error(400, "Missing params");
    };
    // C fixes this endpoint's limit at 100 (never parses `limit`).
    let limit = 100;
    if requester != user && requester != with {
        return Response::json_error(
            403,
            "Unauthorized: must be conversation participant",
        );
    }
    {
        let store = crate::store::lock_store(&state.store);
        let membership = store.membership();
        let now = now_epoch();
        match membership.is_member_or_guest(&user, now) {
            Ok(true) => {}
            Ok(false) => return Response::json_error(403, "User not registered"),
            Err(_) => return Response::json_error(500, "Store error"),
        }
        match membership.is_member_or_guest(&with, now) {
            Ok(true) => {}
            Ok(false) => {
                return Response::json_error(403, "Conversation partner not registered")
            }
            Err(_) => return Response::json_error(500, "Store error"),
        }
    }
    let messages = {
        let store = crate::store::lock_store(&state.store);
        store.message_store_fetch_conversation(&user, &with, limit)
    };
    let messages = match messages {
        Ok(m) => m,
        Err(_) => return Response::json_error(500, "Store error"),
    };
    let total_count = messages.len() as u32;
    let list = MessageList {
        messages,
        total_count,
    };
    Response::protobuf(200, list.encode_to_vec())
}

fn handle_get_conversations(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate(state, request) {
        Ok(k) => k,
        Err(r) => return r,
    };
    let Some(user) = query_pubkey(request, "user") else {
        return Response::json_error(400, "Missing user");
    };
    // C fixes this endpoint's limit at 100 (never parses `limit`).
    let limit = 100;
    if requester != user {
        return Response::json_error(
            403,
            "Unauthorized: can only access own conversations",
        );
    }
    let list: ConversationList = {
        let store = crate::store::lock_store(&state.store);
        match store.message_store_fetch_conversations(&user, limit) {
            Ok(l) => l,
            Err(_) => return Response::json_error(500, "Store error"),
        }
    };
    Response::protobuf(200, list.encode_to_vec())
}

fn handle_get_users(state: &ApiState, request: &Request) -> Response {
    if let Err(r) = authenticate(state, request) {
        return r;
    }
    let store = crate::store::lock_store(&state.store);
    // Resident list: helpers administer the house but do not live
    // there, so they are excluded from `/users`.
    let rows = match store.active_users_list(false) {
        Ok(r) => r,
        Err(_) => return Response::json_error(500, "Store error"),
    };
    let users: Vec<serde_json::Value> = rows
        .iter()
        .map(|u| {
            let mut obj = json!({});
            obj["pubkey"] = json!(hex_encode(&u.pubkey));
            obj["username"] = json!(u.username);
            if let Some(age) = u.age {
                obj["age"] = json!(age);
            }
            obj
        })
        .collect();
    Response::json(200, json!({ "users": users }).to_string())
}

// -- locationApi.c -----------------------------------------------------------

/// `POST /location/update`. DESIGN.md 2.1: the submission is a
/// signed `Envelope` (what [`client_request_to_envelope`] would
/// have produced from a C `ClientRequest`); it is validated as an
/// envelope, stored via the envelope location store and the
/// envelope itself is broadcast — no `ClientRequest` on the wire
/// and no legacy `gossip_messages` write.
fn handle_submit_location_update(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate(state, request) {
        Ok(k) => k,
        Err(r) => return r,
    };
    if request.body.is_empty() {
        return Response::json_error(400, "Empty body");
    }
    if request.body.len() > MAX_BODY_BYTES {
        return Response::json_error(413, "Payload too large");
    }
    let envelope = match Envelope::decode(request.body.as_slice()) {
        Ok(e) => e,
        Err(_) => return Response::json_error(400, "Invalid protobuf"),
    };
    if let Err(e) = validation::gossip_validate_envelope(
        &envelope,
        &state.validation_config,
        now_epoch(),
    ) {
        let result = Err(e);
        return Response::json_error(
            400,
            validation::gossip_validation_error_string(&result),
        );
    }
    if !envelope_recipients_have_keywraps(&envelope) {
        return Response::json_error(400, "Invalid recipients (missing keywraps)");
    }
    let header = envelope.header.as_ref().expect("validated envelope has header");
    let sender: [u8; PUBKEY_SIZE] =
        match header.sender_pubkey.as_slice().try_into() {
            Ok(k) => k,
            Err(_) => return Response::json_error(400, "Invalid message format"),
        };
    if requester != sender {
        return Response::json_error(403, "Requester must match request sender");
    }
    {
        let store = crate::store::lock_store(&state.store);
        // C `location_permissions_check_submit`: a registered user
        // may submit their own location updates.
        match store.user_exists(&sender) {
            Ok(true) => {}
            Ok(false) => return Response::json_error(403, "Sender not registered"),
            Err(_) => return Response::json_error(500, "Store error"),
        }
        for recipient in &header.recipients_pubkey {
            let Ok(recipient_key) =
                <[u8; PUBKEY_SIZE]>::try_from(recipient.as_slice())
            else {
                return Response::json_error(403, "Recipient not registered");
            };
            match store.user_exists(&recipient_key) {
                Ok(true) => {}
                Ok(false) => return Response::json_error(403, "Recipient not registered"),
                Err(_) => return Response::json_error(500, "Store error"),
            }
        }
    }
    let digest = crate::store::location_store_compute_digest_envelope(&envelope);
    // C `client_request_get_expiration`: header timestamp + 7 days.
    let expires_at = header
        .timestamp
        .wrapping_add(validation::CLIENT_REQUEST_TTL_SECONDS);
    {
        let mut store = crate::store::lock_store(&state.store);
        match store.location_store_has_seen(&digest) {
            Ok(true) => return Response::json(202, "{\"status\":\"duplicate\"}"),
            Ok(false) => {}
            Err(_) => return Response::json_error(500, "Internal error"),
        }
        if store
            .location_store_save_envelope(&envelope, expires_at)
            .is_err()
        {
            return Response::json_error(500, "Storage failed");
        }
        let _ = store.location_store_mark_seen(&digest, expires_at);
    }
    if let Some(gossip) = &state.gossip {
        let service = gossip.lock().unwrap();
        let _ = service.broadcast_envelope(&envelope);
    }
    Response::json(202, "{\"status\":\"accepted\"}")
}

/// C `location_permissions_check_view`: self always, otherwise a
/// VIEW_LOCATION grant in a supervised/global/direct scope.
fn location_can_view(
    store: &Store,
    requester: &[u8; PUBKEY_SIZE],
    user: &[u8; PUBKEY_SIZE],
) -> bool {
    if requester == user {
        return true;
    }
    store.check_user_permission(
        requester,
        PERMISSION_VIEW_LOCATION,
        PermissionScope::SupervisedUsers,
    ) || store.check_user_permission(
        requester,
        PERMISSION_VIEW_LOCATION,
        PermissionScope::Global,
    ) || store.check_user_permission(
        requester,
        PERMISSION_VIEW_LOCATION,
        PermissionScope::Direct,
    )
}

fn path_user_pubkey(request: &Request) -> Option<[u8; PUBKEY_SIZE]> {
    let segment = request.path.rsplit('/').next()?;
    hex_decode_32(segment)
}

fn handle_get_location(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate(state, request) {
        Ok(k) => k,
        Err(r) => return r,
    };
    let Some(user) = path_user_pubkey(request) else {
        return Response::json_error(400, "Invalid user_id format");
    };
    let latest = {
        let store = crate::store::lock_store(&state.store);
        if !location_can_view(&store, &requester, &user) {
            return Response::json_error(403, "Forbidden");
        }
        store.location_store_get_latest(&user)
    };
    let latest = match latest {
        Ok(Some(d)) => d,
        Ok(None) => return Response::json_error(404, "Location not found"),
        Err(_) => return Response::json_error(500, "Store error"),
    };
    let body = json!({
        "is_envelope": latest.is_envelope,
        "data_hex": hex_encode(&latest.data),
    });
    Response::json(200, body.to_string())
}

fn handle_get_location_history(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate(state, request) {
        Ok(k) => k,
        Err(r) => return r,
    };
    let Some(user) = path_user_pubkey(request) else {
        return Response::json_error(400, "Invalid user_id format");
    };
    let limit = query_limit(request, 50);
    let offset: u32 = match request.query_var("offset") {
        Some(v) => match v.parse::<i64>() {
            Ok(parsed) if parsed >= 0 => parsed as u32,
            _ => 0,
        },
        None => 0,
    };
    let history = {
        let store = crate::store::lock_store(&state.store);
        if !location_can_view(&store, &requester, &user) {
            return Response::json_error(403, "Forbidden");
        }
        store.location_store_get_history(&user, limit, offset)
    };
    let history = match history {
        Ok(h) => h,
        Err(_) => return Response::json_error(500, "Failed to query history"),
    };
    let updates: Vec<_> = history
        .iter()
        .filter(|d| !d.data.is_empty())
        .map(|d| json!({ "is_envelope": d.is_envelope, "data_hex": hex_encode(&d.data) }))
        .collect();
    let count = updates.len();
    Response::json(
        200,
        json!({ "updates": updates, "count": count }).to_string(),
    )
}

// -- authApi.c ---------------------------------------------------------------

fn handle_login(state: &ApiState, request: &Request) -> Response {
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

// -- enrollment (Phase B3, DESIGN.md §3.2/§5) -------------------------------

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
fn generate_pairing_code() -> Option<(String, [u8; PUBKEY_SIZE])> {
    let mut raw = [0u8; PAIRING_CODE_BYTES];
    getrandom::getrandom(&mut raw).ok()?;
    let code = hex_encode(&raw);
    let hash: [u8; PUBKEY_SIZE] = Sha256::digest(code.as_bytes()).into();
    Some((code, hash))
}

/// The store lookup hash for a presented code. Codes are
/// case-insensitive hex; surrounding whitespace is ignored.
fn pairing_code_hash(code: &str) -> [u8; PUBKEY_SIZE] {
    let normalized = code.trim().to_ascii_lowercase();
    Sha256::digest(normalized.as_bytes()).into()
}

fn json_body(request: &Request) -> Option<serde_json::Value> {
    serde_json::from_slice(&request.body).ok()
}

fn json_hex_32(body: &serde_json::Value, field: &str) -> Option<[u8; PUBKEY_SIZE]> {
    hex_decode_32(body.get(field)?.as_str()?)
}

fn enroll_reject(context: &str, reason: &str) {
    eprintln!("enroll: rejected {context}: {reason}");
}

fn enroll_info(message: &str) {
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
fn enroll_key_prefix(key: &[u8; PUBKEY_SIZE]) -> String {
    hex_encode(&key[..4])
}

/// First 8 chars of an identifier or code, for logs.
fn enroll_prefix(value: &str) -> String {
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

fn parse_membership_kind(
    body: &serde_json::Value,
) -> std::result::Result<crate::store::MembershipKind, &'static str> {
    use crate::store::MembershipKind;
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
fn parse_enroll_member_role(
    body: &serde_json::Value,
) -> std::result::Result<crate::store::EnrollMemberRole, &'static str> {
    use crate::store::{EnrollMemberRole, HouseholdMemberRole, MembershipKind};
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

fn enroll_kind_byte(kind: crate::store::MembershipKind) -> u8 {
    match kind {
        crate::store::MembershipKind::Helper => crate::identity::ENROLL_KIND_BYTE_HELPER,
        crate::store::MembershipKind::Resident => crate::identity::ENROLL_KIND_BYTE_RESIDENT,
    }
}

fn enroll_role_byte(role: crate::store::HouseholdMemberRole) -> u8 {
    use crate::store::HouseholdMemberRole;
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

fn plain_user_enroll_role() -> crate::store::EnrollMemberRole {
    crate::store::EnrollMemberRole::plain_user()
}

fn is_valid_invite_id(s: &str) -> bool {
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
fn handle_enroll_begin(state: &ApiState, request: &Request) -> Response {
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
fn handle_enroll_presence_challenge(state: &ApiState, request: &Request) -> Response {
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
fn handle_enroll_approve(state: &ApiState, request: &Request) -> Response {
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

    let signed_enroll_role: Option<crate::store::EnrollMemberRole>;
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
                    Ok(crate::store::MembershipKind::Resident) => {}
                    Ok(crate::store::MembershipKind::Helper) => {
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
                    == crate::store::HouseholdMemberRole::Fledgling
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
            crate::store::PairingApproval {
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
    if enroll_role.role == crate::store::HouseholdMemberRole::Fledgling {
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
        Ok(crate::store::PairingCompleteOutcome::Completed) => {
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
        Ok(crate::store::PairingCompleteOutcome::UnknownCode) => {
            enroll_reject(&context, "pairing vanished before completion");
            Response::json_error(404, "Unknown pairing code")
        }
        Ok(crate::store::PairingCompleteOutcome::AlreadyUsed) => {
            enroll_reject(&context, "pairing code already used");
            Response::json_error(400, "Pairing code already used")
        }
        Ok(crate::store::PairingCompleteOutcome::Expired) => {
            enroll_reject(&context, "pairing code expired");
            Response::json_error(400, "Pairing code expired")
        }
        Err(e) => {
            enroll_reject(&context, &format!("enrollment completion failed: {e}"));
            Response::json_error(400, "Enrollment could not be completed")
        }
    }
}

fn backup_key_reject(context: &str, reason: &str) {
    eprintln!("api backup-key: rejected {context}: {reason}");
}

fn backup_key_json(row: &crate::store::BackupKeyRow) -> serde_json::Value {
    json!({
        "member_pubkey": hex_encode(&row.member_pubkey),
        "backup_pubkey": row.backup_pubkey.map(|k| hex_encode(&k)),
        "set_by": hex_encode(&row.set_by),
        "updated_at": row.updated_at,
    })
}

fn backup_timestamp_in_window(timestamp: u64, now: u64) -> bool {
    timestamp <= now.saturating_add(REQUEST_FUTURE_SKEW)
        && timestamp >= now.saturating_sub(REQUEST_TIMESTAMP_WINDOW)
}

/// `POST /members/backup-key` — register or replace the
/// caller's backup key (Brief BK1). Authorized by the caller's
/// own TWREQUEST (member key) plus a member-key signature over
/// `backup_registration_digest(member, backup, timestamp)`.
/// Body (JSON): `backup_pubkey`, `timestamp`, `signature` (hex);
/// `member_pubkey` is optional and must name the caller. The
/// backup key itself can never authorize a (re)registration.
fn handle_backup_key_register(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate_enrolled(state, request, "backup-key register") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let Some(body) = json_body(request) else {
        backup_key_reject("register", "body is not valid JSON");
        return Response::json_error(400, "Invalid JSON body");
    };
    if let Some(claimed) = body.get("member_pubkey") {
        if !claimed.is_null() && json_hex_32(&body, "member_pubkey") != Some(requester) {
            backup_key_reject("register", "member_pubkey does not name the caller");
            return Response::json_error(403, "member_pubkey must name the caller");
        }
    }
    let Some(backup_pubkey) = json_hex_32(&body, "backup_pubkey") else {
        backup_key_reject("register", "missing or invalid backup_pubkey");
        return Response::json_error(400, "Missing or invalid backup_pubkey");
    };
    if backup_pubkey == requester || backup_pubkey == [0u8; PUBKEY_SIZE] {
        backup_key_reject("register", "backup_pubkey must be a separate key");
        return Response::json_error(400, "backup_pubkey must be a separate key");
    }
    let Some(timestamp) = body.get("timestamp").and_then(|v| v.as_u64()) else {
        backup_key_reject("register", "missing or invalid timestamp");
        return Response::json_error(400, "Missing or invalid timestamp");
    };
    let Some(signature) = body
        .get("signature")
        .and_then(|v| v.as_str())
        .and_then(hex_decode)
        .filter(|s| s.len() == 64)
    else {
        backup_key_reject("register", "missing or invalid signature");
        return Response::json_error(400, "Missing or invalid signature");
    };
    let now = now_epoch();
    if !backup_timestamp_in_window(timestamp, now) {
        backup_key_reject("register", "registration timestamp outside window");
        return Response::json_error(400, "Registration timestamp outside window");
    }
    if crate::identity::verify_backup_registration(
        &requester,
        &backup_pubkey,
        timestamp,
        &signature,
    )
    .is_err()
    {
        backup_key_reject("register", "registration signature rejected");
        return Response::json_error(401, "Invalid registration signature");
    }
    let store = crate::store::lock_store(&state.store);
    if store
        .backup_key_set(&requester, &backup_pubkey, &requester, timestamp, &signature)
        .is_err()
    {
        backup_key_reject("register", "store error");
        return Response::json_error(500, "Store error");
    }
    Response::json(
        200,
        json!({
            "member_pubkey": hex_encode(&requester),
            "backup_pubkey": hex_encode(&backup_pubkey),
            "set_by": hex_encode(&requester),
            "updated_at": timestamp,
        })
        .to_string(),
    )
}

/// `DELETE /members/backup-key` — clear a backup key (Brief
/// BK1): the member themself, or the founder for any member
/// (leaked-backup kill switch). A non-founder admin may not
/// clear another member's. Target: JSON body `member_pubkey`
/// or `?member=<hex>`; absent means the caller.
fn handle_backup_key_delete(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate_enrolled(state, request, "backup-key delete") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let mut target = requester;
    if let Some(hex) = request.query_var("member") {
        let Some(parsed) = hex_decode_32(&hex) else {
            backup_key_reject("delete", "invalid member query");
            return Response::json_error(400, "Invalid member");
        };
        target = parsed;
    } else if !request.body.is_empty() {
        let Some(body) = json_body(request) else {
            backup_key_reject("delete", "body is not valid JSON");
            return Response::json_error(400, "Invalid JSON body");
        };
        if let Some(parsed) = json_hex_32(&body, "member_pubkey") {
            target = parsed;
        } else if body.get("member_pubkey").is_some_and(|v| !v.is_null()) {
            backup_key_reject("delete", "missing or invalid member_pubkey");
            return Response::json_error(400, "Missing or invalid member_pubkey");
        }
    }
    let store = crate::store::lock_store(&state.store);
    let verdict = match load_person(&store, &requester) {
        Ok(actor) => crate::policy::family::clear_backup_key(&actor, &target),
        Err(r) => return r,
    };
    if let Err(r) = enforce("backup key clear", &requester, verdict) {
        return r;
    }
    let now = now_epoch();
    match store.backup_key_clear(&target, &requester, now) {
        Ok(true) => Response::json(
            200,
            json!({
                "status": "cleared",
                "member_pubkey": hex_encode(&target),
                "updated_at": now,
            })
            .to_string(),
        ),
        Ok(false) => {
            backup_key_reject("delete", "no backup key registered for member");
            Response::json_error(404, "No backup key registered")
        }
        Err(_) => Response::json_error(500, "Store error"),
    }
}

/// `GET /members/backup-key?member=<hex>` — any enrolled
/// member may check whether a member has a backup key. Replies
/// `backup_pubkey` + `updated_at`, or both `null` when none.
fn handle_backup_key_get(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate_enrolled(state, request, "backup-key get") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let viewer = match load_person(&crate::store::lock_store(&state.store), &requester) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let Some(hex) = request.query_var("member") else {
        backup_key_reject("get", "missing member query");
        return Response::json_error(400, "Missing member");
    };
    let Some(target) = hex_decode_32(&hex) else {
        backup_key_reject("get", "invalid member query");
        return Response::json_error(400, "Invalid member");
    };
    let store = crate::store::lock_store(&state.store);
    let mut body = match store.backup_key_get(&target) {
        Ok(Some(row)) => backup_key_json(&row),
        Ok(None) => json!({
            "member_pubkey": hex_encode(&target),
            "backup_pubkey": serde_json::Value::Null,
            "set_by": serde_json::Value::Null,
            "updated_at": serde_json::Value::Null,
        }),
        Err(_) => return Response::json_error(500, "Store error"),
    };
    body["capabilities"] = json!({
        "can_clear": crate::policy::allowed(crate::policy::family::clear_backup_key(&viewer, &target)),
    });
    Response::json(200, body.to_string())
}

/// `POST /enroll/backup-approve` — the backup blessing (Brief
/// BK1). Unauthenticated like `/enroll/approve`: the new device
/// has no credentials yet and the backup key is the authority.
/// Body (JSON): `member_pubkey`, `device_pubkey`,
/// `device_label`, `timestamp`, `signature` (hex; the backup
/// key over `backup_device_blessing_digest`). On success the
/// device is enrolled exactly as an approver-approved device
/// (same `devices` row and `device_is_trusted` distribution
/// check), the member's existing role/standing is untouched,
/// and old devices are NOT auto-revoked.
fn handle_enroll_backup_approve(state: &ApiState, request: &Request) -> Response {
    let now = now_epoch();
    let Some(body) = json_body(request) else {
        backup_key_reject("backup-approve", "body is not valid JSON");
        return Response::json_error(400, "Invalid JSON body");
    };
    let Some(member_pubkey) = json_hex_32(&body, "member_pubkey") else {
        backup_key_reject("backup-approve", "missing or invalid member_pubkey");
        return Response::json_error(400, "Missing or invalid member_pubkey");
    };
    let context = format!("backup-approve member={}", enroll_key_prefix(&member_pubkey));
    let Some(device_pubkey) = json_hex_32(&body, "device_pubkey") else {
        backup_key_reject(&context, "missing or invalid device_pubkey");
        return Response::json_error(400, "Missing or invalid device_pubkey");
    };
    let Some(label) = body
        .get("device_label")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && s.chars().count() <= 128)
    else {
        backup_key_reject(&context, "missing or invalid device_label");
        return Response::json_error(400, "Missing or invalid device_label");
    };
    let Some(timestamp) = body.get("timestamp").and_then(|v| v.as_u64()) else {
        backup_key_reject(&context, "missing or invalid timestamp");
        return Response::json_error(400, "Missing or invalid timestamp");
    };
    let Some(signature) = body
        .get("signature")
        .and_then(|v| v.as_str())
        .and_then(hex_decode)
        .filter(|s| s.len() == 64)
    else {
        backup_key_reject(&context, "missing or invalid signature");
        return Response::json_error(400, "Missing or invalid signature");
    };
    if !backup_timestamp_in_window(timestamp, now) {
        backup_key_reject(&context, "blessing timestamp outside window");
        return Response::json_error(400, "Blessing timestamp outside window");
    }
    let store = crate::store::lock_store(&state.store);
    match store.user_exists(&member_pubkey) {
        Ok(true) => {}
        Ok(false) => {
            backup_key_reject(&context, "member is not an enrolled member");
            return Response::json_error(403, "Member is not enrolled");
        }
        Err(e) => {
            backup_key_reject(&context, &format!("store error reading member: {e}"));
            return Response::json_error(500, "Store error");
        }
    }
    match store.member_is_removed(&member_pubkey) {
        Ok(false) => {}
        Ok(true) => {
            backup_key_reject(&context, "member is not an enrolled member");
            return Response::json_error(403, "Member is not enrolled");
        }
        Err(e) => {
            backup_key_reject(&context, &format!("store error reading member removal: {e}"));
            return Response::json_error(500, "Store error");
        }
    }
    let Some(registration) = (match store.backup_key_get(&member_pubkey) {
        Ok(r) => r,
        Err(_) => return Response::json_error(500, "Store error"),
    }) else {
        backup_key_reject(&context, "no backup key registered for member");
        return Response::json_error(403, "No backup key registered");
    };
    let backup_pubkey = registration.backup_pubkey.expect("active row has a backup key");
    if crate::identity::verify_backup_blessing(
        &backup_pubkey,
        &member_pubkey,
        &device_pubkey,
        &label,
        timestamp,
        &signature,
    )
    .is_err()
    {
        backup_key_reject(&context, "blessing signature rejected");
        return Response::json_error(401, "Invalid blessing signature");
    }
    match store.device_get(&member_pubkey, &device_pubkey) {
        Ok(Some(existing)) => {
            backup_key_reject(
                &context,
                &format!("device already recorded with status {:?}", existing.status),
            );
            return Response::json_error(400, "Device already enrolled or revoked");
        }
        Ok(None) => {}
        Err(_) => return Response::json_error(500, "Store error"),
    }
    if let Ok(Some(owner)) = store.member_for_device_pubkey(&device_pubkey) {
        if owner != member_pubkey {
            backup_key_reject(&context, "device already enrolled for another member");
            return Response::json_error(400, "Device already enrolled or revoked");
        }
    }
    match store.device_enroll_backup_blessed(
        &member_pubkey,
        &device_pubkey,
        &label,
        timestamp,
        &signature,
        now,
    ) {
        Ok(()) => Response::json(
            200,
            json!({
                "status": "approved",
                "member_pubkey": hex_encode(&member_pubkey),
                "device_pubkey": hex_encode(&device_pubkey),
                "approver": "backup",
            })
            .to_string(),
        ),
        Err(e) => {
            backup_key_reject(&context, &format!("blessing enrollment failed: {e}"));
            Response::json_error(400, "Enrollment could not be completed")
        }
    }
}

/// `GET /enroll/status?code=...` — the joining device polls
/// its pairing. The code is the capability: knowing it is what
/// the device proved by displaying it. Replies `pending`,
/// `approved`, `expired`, or `unknown`.
fn handle_enroll_status(state: &ApiState, request: &Request) -> Response {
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
    Response::json(
        200,
        json!({
            "status": status,
            "member_pubkey": hex_encode(&record.member_pubkey),
            "device_pubkey": hex_encode(&record.device_pubkey),
            "expires_at": record.expires_at,
        })
        .to_string(),
    )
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
fn handle_enroll_pending(state: &ApiState, request: &Request) -> Response {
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

// -- first-run setup -------------------------------------------------------

fn setup_reject(reason: &str) {
    eprintln!("api setup: rejected founder: {reason}");
}

/// `GET /setup/status` — unauthenticated first-run probe.
/// Replies `{"fresh": bool, "member_count": number}`; `fresh`
/// is true iff the household has zero members.
fn handle_setup_status(state: &ApiState) -> Response {
    let store = crate::store::lock_store(&state.store);
    match store.user_count() {
        Ok(count) => Response::json(
            200,
            json!({
                "fresh": count == 0,
                "member_count": count,
                "tls_cert_sha256": tls_pin_field(state),
            })
            .to_string(),
        ),
        Err(e) => {
            setup_reject(&format!("store error counting members: {e}"));
            Response::json_error(500, "Internal error")
        }
    }
}

/// `POST /setup/founder` — phone-driven first-run setup, the
/// HTTP counterpart of the `bootstrap-founder` CLI. Unauthenticated:
/// it only runs while the household has no member at all, and
/// refuses with 409 once any member exists. Body (JSON):
/// `display_name`, `device_label`, `member_pubkey` (hex),
/// `device_pubkey` (hex), `device_cert` (hex of the serialized
/// member-signed `DeviceCertificate`, exactly the bytes the node
/// stores for enrolled devices), and optionally `recovery_pubkey`
/// (hex). On success it writes exactly the records
/// `bootstrap_founder_in_store` writes: an active founder user row,
/// the first device active with its certificate stored, and when
/// `recovery_pubkey` is supplied, that key recorded as a `backup card`
/// record, and a
/// `founder` enrollment audit record with an empty approval
/// signature. Replies `{"member_pubkey": hex, "device_pubkey": hex}`.
fn handle_setup_founder(state: &ApiState, request: &Request) -> Response {
    if state.is_neighborhood {
        setup_reject("founder setup refused on a neighborhood dataset");
        return Response::json_error(
            409,
            "Founder setup is not available on a neighborhood dataset",
        );
    }
    let now = now_epoch();
    let Some(body) = json_body(request) else {
        setup_reject("body is not valid JSON");
        return Response::json_error(400, "Invalid JSON body");
    };
    let store = crate::store::lock_store(&state.store);
    let Some(display_name) = body.get("display_name").and_then(|v| v.as_str()) else {
        setup_reject("missing or invalid display_name");
        return Response::json_error(400, "Missing or invalid display_name");
    };
    let display_name = display_name.trim().to_string();
    if display_name.is_empty() {
        setup_reject("display_name is empty");
        return Response::json_error(400, "Missing or invalid display_name");
    }
    let Some(device_label) = body.get("device_label").and_then(|v| v.as_str()) else {
        setup_reject("missing or invalid device_label");
        return Response::json_error(400, "Missing or invalid device_label");
    };
    if let Err(e) = crate::keystore::validate_device_label(device_label) {
        setup_reject(&format!("invalid device_label: {e}"));
        return Response::json_error(400, "Invalid device label");
    }
    let Some(member_pubkey) = json_hex_32(&body, "member_pubkey") else {
        setup_reject("missing or invalid member_pubkey");
        return Response::json_error(400, "Missing or invalid member_pubkey");
    };
    let Some(device_pubkey) = json_hex_32(&body, "device_pubkey") else {
        setup_reject("missing or invalid device_pubkey");
        return Response::json_error(400, "Missing or invalid device_pubkey");
    };
    let recovery_pubkey = match body.get("recovery_pubkey") {
        None => None,
        Some(value) => {
            let Some(hex) = value.as_str() else {
                setup_reject("missing or invalid recovery_pubkey");
                return Response::json_error(400, "Missing or invalid recovery_pubkey");
            };
            let Some(pk) = hex_decode_32(hex) else {
                setup_reject("missing or invalid recovery_pubkey");
                return Response::json_error(400, "Missing or invalid recovery_pubkey");
            };
            Some(pk)
        }
    };
    let context = format!(
        "member={} device={}",
        hex_encode(&member_pubkey),
        hex_encode(&device_pubkey)
    );
    let Some(cert_hex) = body.get("device_cert").and_then(|v| v.as_str()) else {
        setup_reject(&format!("{context}: missing device_cert"));
        return Response::json_error(400, "Missing device_cert");
    };
    let Some(cert_bytes) = hex_decode(cert_hex) else {
        setup_reject(&format!("{context}: device_cert is not hex"));
        return Response::json_error(400, "Invalid device_cert");
    };
    let cert = match DeviceCertificate::decode(cert_bytes.as_slice()) {
        Ok(c) => c,
        Err(_) => {
            setup_reject(&format!("{context}: device_cert does not decode"));
            return Response::json_error(400, "Invalid device certificate");
        }
    };
    if cert.member_pubkey != member_pubkey[..] || cert.device_pubkey != device_pubkey[..] {
        setup_reject(&format!(
            "{context}: device certificate names different keys than the request"
        ));
        return Response::json_error(
            400,
            "Device certificate does not match member/device pubkey",
        );
    }
    if cert.label != device_label {
        setup_reject(&format!(
            "{context}: device_label does not match the device certificate label"
        ));
        return Response::json_error(
            400,
            "Device label does not match device certificate",
        );
    }
    if let Err(e) = crate::identity::verify_device_certificate(&cert, now) {
        setup_reject(&format!("{context}: device certificate rejected: {e}"));
        return Response::json_error(400, "Device certificate rejected");
    }
    // All validation is done before any write; the four bootstrap
    // records commit in one store transaction (Store::founder_setup
    // owns the empty-household guard, mapped to 409 here).
    let cert_hash: [u8; 32] = Sha256::digest(cert_bytes.as_slice()).into();
    if let Err(e) = store.founder_setup(
        &member_pubkey,
        &display_name,
        &cert,
        &cert_bytes,
        &cert_hash,
        recovery_pubkey.as_ref(),
        now,
    ) {
        if matches!(e, crate::store::Error::FounderHouseholdNotEmpty { .. }) {
            setup_reject(&format!("{context}: {e}; setup only runs on an empty node"));
            return Response::json_error(
                409,
                "Household already has a member; founder setup is only available on a fresh node",
            );
        }
        setup_reject(&format!("{context}: founder setup failed: {e}"));
        return Response::json_error(500, "Internal error");
    }
    Response::json(
        200,
        json!({
            "member_pubkey": hex_encode(&member_pubkey),
            "device_pubkey": hex_encode(&device_pubkey),
        })
        .to_string(),
    )
}

// -- groups & devices (Phase C1, DESIGN.md §5) ----------------------------

fn groups_reject(context: &str, reason: &str) {
    eprintln!("api groups: rejected {context}: {reason}");
}

fn devices_reject(context: &str, reason: &str) {
    eprintln!("api devices: rejected {context}: {reason}");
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
fn trigger_group_rotation(store: &Store, group_id: &[u8], now: u64) -> usize {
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
/// the name is what a plain group list shows.
const FAMILY_BULLETIN_NAME: &str = "Living Room";
const NEIGHBORHOOD_BULLETIN_NAME: &str = "Bulletin Board";

/// The bulletin's conversation id, derived from the dataset's
/// founder so every box holding the dataset names the same
/// conversation (groups are box-local records; a random id
/// would split a replicated neighborhood's board in two).
fn bulletin_group_id(founder: &[u8; PUBKEY_SIZE]) -> [u8; crate::sessions::GROUP_ID_SIZE] {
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
fn reconcile_dataset_bulletin(
    store: &Store,
    now: u64,
) -> crate::store::Result<Option<crate::store::GroupRecord>> {
    let record = match store.group_bulletin_get()? {
        Some(r) => r,
        None => {
            let Some(founder) = store.membership().founder()? else { return Ok(None) };
            let name = match store.dataset_kind() {
                DatasetKind::Home => FAMILY_BULLETIN_NAME,
                DatasetKind::Neighborhood => NEIGHBORHOOD_BULLETIN_NAME,
            };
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
        if !want.contains(pk) {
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
fn reconcile_if_bulletin(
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
fn refuse_bulletin_membership_write(context: &str, record: &crate::store::GroupRecord) -> Option<Response> {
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
fn handle_create_group(state: &ApiState, request: &Request) -> Response {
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
fn handle_list_groups(state: &ApiState, request: &Request) -> Response {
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
fn handle_add_group_member(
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
fn handle_remove_group_member(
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

/// The JSON shape one device is reported in — shared by the
/// C1 per-member list and the C4 household overview.
fn device_json(d: &crate::store::DeviceEntry) -> serde_json::Value {
    json!({
        "device_pubkey": hex_encode(&d.device_pubkey),
        "label": d.label,
        "status": match d.status {
            DeviceStatus::Active => "active",
            DeviceStatus::Revoked => "revoked",
        },
        "issued_at": d.issued_at,
        "expires_at": d.expires_at,
        "revoked_at": d.revoked_at,
    })
}

/// `GET /devices?member=<pubkey>` — one member's devices
/// (label, status, issued/expires). The caller must be that
/// member or a recorded parent of them; anyone else is refused
/// and logged.
fn handle_list_devices(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate(state, request) {
        Ok(k) => k,
        Err(r) => return r,
    };
    let Some(member) = query_pubkey(request, "member") else {
        devices_reject("list", "missing or invalid member query variable");
        return Response::json_error(400, "Missing member");
    };
    let store = crate::store::lock_store(&state.store);
    let allowed = if requester == member {
        true
    } else {
        match store.parents_of(&member) {
            Ok(parents) => parents.contains(&requester),
            Err(e) => {
                devices_reject("list", &format!("store error reading parents: {e}"));
                return Response::json_error(500, "Store error");
            }
        }
    };
    if !allowed {
        devices_reject(
            "list",
            &format!(
                "{} may not list devices of {} (not the member or a recorded parent)",
                hex_encode(&requester),
                hex_encode(&member)
            ),
        );
        return Response::json_error(403, "Forbidden");
    }
    let devices = match store.device_list(&member) {
        Ok(d) => d,
        Err(_) => return Response::json_error(500, "Store error"),
    };
    let list: Vec<serde_json::Value> = devices.iter().map(device_json).collect();
    Response::json(
        200,
        json!({ "member": hex_encode(&member), "devices": list }).to_string(),
    )
}

/// `GET /household/devices` — the whole household's members
/// with their devices (Phase C4). Unlike `GET /devices`, which
/// answers only for the member or a recorded parent, this
/// overview answers for ANY enrolled member: device pubkeys,
/// labels and statuses are household directory data — the
/// member list is already visible to every member via
/// `GET /users`, and device certificates are gossiped signed
/// records. No key material or private data is exposed, and
/// revocation permissions are unchanged (member themselves, or
/// the household founder via `POST /devices/revoke`). The
/// household founder's member pubkey rides along as a top-level
/// `founder_member_pubkey` so a client can offer a founder revoke
/// action exactly where the node will allow one, instead of
/// guessing. Unauthenticated and not-enrolled requesters are
/// refused and logged.
fn handle_household_devices(state: &ApiState, request: &Request) -> Response {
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
            devices_reject(
                "household",
                &format!("unauthenticated overview request: {}", e.error_string()),
            );
            if matches!(e, RequestAuthResult::Error) {
                return Response::json_error(500, "Store error");
            }
            return Response::json_error(401, e.error_string());
        }
    };
    match store.membership().is_enrolled(&requester, now_epoch()) {
        Ok(true) => {}
        Ok(false) => {
            devices_reject(
                "household",
                &format!(
                    "{} is registered but not enrolled (no device on record)",
                    hex_encode(&requester)
                ),
            );
            return Response::json_error(403, "Not enrolled");
        }
        Err(e) => {
            devices_reject("household", &format!("store error reading enrollment: {e}"));
            return Response::json_error(500, "Store error");
        }
    }
    // The whole-household member listing (helpers included):
    // the one Store listing shared with `GET /users`.
    let rows = match store.active_users_list(true) {
        Ok(r) => r,
        Err(_) => return Response::json_error(500, "Store error"),
    };
    let founder_member_pubkey = store
        .member_role_founders_pubkey()
        .map(|f| f.map(|pk| hex_encode(&pk)))
        .unwrap_or_default();
    let mut members = Vec::new();
    for row in &rows {
        let member = row.pubkey;
        let devices = match store.device_list(&member) {
            Ok(d) => d.iter().map(device_json).collect::<Vec<_>>(),
            Err(_) => return Response::json_error(500, "Store error"),
        };
        members.push(json!({
            "member": hex_encode(&member),
            "username": row.username,
            // Compat stopgap: the parent-links model is gone and
            // `parents` is always empty, but shipped app decoders
            // (iOS HouseholdMember) still require the key - an
            // absent key makes the whole member list fail to load.
            "parents": [],
            "devices": devices,
        }));
    }
    Response::json(
        200,
        json!({ "founder_member_pubkey": founder_member_pubkey, "members": members }).to_string(),
    )
}

/// `POST /devices/revoke` — revoke one device. The household
/// founder (the member whose role is `founder`) is the only
/// revoker, signing with a trusted *device key* over the B2
/// revocation digest — body fields `founder_member_pubkey`,
/// `founder_device_pubkey`, `timestamp` and `signature` (the
/// founder's device key is not a `users` key, so, exactly as in
/// `/enroll/approve`, the authorization rides in the body rather
/// than the request headers). There is no self-revocation: a
/// request without valid founder authorization is refused 403,
/// including a member revoking their own device. The founder is
/// never a valid target and is refused 403 before other checks.
/// A `parent_links` row grants nothing: a non-founder signer is
/// refused even if recorded as a parent. The founder may target
/// any non-founder member's device. The revocation itself is the
/// B2 store operation; revoked devices are excluded from future
/// B4 distributions by the distribution machinery's trust check.
fn handle_revoke_device(state: &ApiState, request: &Request) -> Response {
    let Some(body) = json_body(request) else {
        devices_reject("revoke", "body is not valid JSON");
        return Response::json_error(400, "Invalid JSON body");
    };
    let Some(member) = json_hex_32(&body, "member_pubkey") else {
        devices_reject("revoke", "missing or invalid member_pubkey");
        return Response::json_error(400, "Missing or invalid member_pubkey");
    };
    let Some(device) = json_hex_32(&body, "device_pubkey") else {
        devices_reject("revoke", "missing or invalid device_pubkey");
        return Response::json_error(400, "Missing or invalid device_pubkey");
    };
    let reason = body
        .get("reason")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let now = now_epoch();

    // The founder is never a valid target, refused before any
    // authorization or device-existence check.
    {
        let store = crate::store::lock_store(&state.store);
        let verdict = match load_person(&store, &member) {
            Ok(target) => crate::policy::family::devices_can_be_revoked(&target),
            Err(r) => return r,
        };
        if let Err(refusal) = verdict {
            devices_reject("revoke", &format!("target member {}: {}", hex_encode(&member), refusal.message));
            return Response::refused(&refusal);
        }
    }

    // Founder mode is the only authorization: the household
    // founder's trusted device key signs the revocation digest
    // for the target device. A request without valid founder
    // authorization — including a member's TWREQUEST-signed
    // attempt to revoke their own device — is refused 403.
    {
        let (Some(founder_member), Some(founder_device)) = (
            json_hex_32(&body, "founder_member_pubkey"),
            json_hex_32(&body, "founder_device_pubkey"),
        ) else {
            devices_reject("revoke", "missing or incomplete founder authorization");
            return Response::json_error(403, "Founder authorization required");
        };
        let Some(timestamp) = body.get("timestamp").and_then(|v| v.as_u64()) else {
            devices_reject("revoke", "founder authorization has no timestamp");
            return Response::json_error(403, "Missing timestamp");
        };
        let Some(signature) = body
            .get("signature")
            .and_then(|v| v.as_str())
            .and_then(hex_decode)
            .filter(|s| s.len() == 64)
        else {
            devices_reject("revoke", "founder authorization has no valid signature");
            return Response::json_error(403, "Missing or invalid signature");
        };
        let store = crate::store::lock_store(&state.store);
        let verdict = match (load_person(&store, &founder_member), load_person(&store, &member)) {
            (Ok(actor), Ok(target)) => crate::policy::family::revoke_devices(&actor, &target),
            (Err(r), _) | (_, Err(r)) => return r,
        };
        if let Err(refusal) = verdict {
            devices_reject(
                "revoke",
                &format!(
                    "{} revoking member {} device {}: {}",
                    hex_encode(&founder_member),
                    hex_encode(&member),
                    hex_encode(&device),
                    refusal.message
                ),
            );
            return Response::refused(&refusal);
        }
        match store.device_is_trusted(&founder_member, &founder_device, now) {
            Ok(true) => {}
            Ok(false) => {
                devices_reject(
                    "revoke",
                    &format!(
                        "founder device {} of {} is not trusted",
                        hex_encode(&founder_device),
                        hex_encode(&founder_member)
                    ),
                );
                return Response::json_error(403, "Founder device not trusted");
            }
            Err(e) => {
                devices_reject("revoke", &format!("store error checking founder device: {e}"));
                return Response::json_error(500, "Store error");
            }
        }
        if timestamp > now.saturating_add(REQUEST_FUTURE_SKEW)
            || timestamp < now.saturating_sub(REQUEST_TIMESTAMP_WINDOW)
        {
            devices_reject("revoke", "founder authorization timestamp out of window");
            return Response::json_error(403, "Authorization timestamp out of window");
        }
        let digest = crate::identity::device_revocation_digest(
            &member, &device, timestamp, &reason,
        );
        if !validation::verify_signature(&signature, &digest, &founder_device) {
            devices_reject(
                "revoke",
                &format!(
                    "founder device signature does not verify for member {} device {}",
                    hex_encode(&member),
                    hex_encode(&device)
                ),
            );
            return Response::json_error(403, "Invalid founder device signature");
        }
    }

    let store = crate::store::lock_store(&state.store);
    match store.device_get(&member, &device) {
        Ok(Some(_)) => {}
        Ok(None) => {
            devices_reject(
                "revoke",
                &format!(
                    "unknown device {} for member {}",
                    hex_encode(&device),
                    hex_encode(&member)
                ),
            );
            return Response::json_error(404, "Device not found");
        }
        Err(_) => return Response::json_error(500, "Store error"),
    }
    let changed = match store.device_revoke(&member, &device, now) {
        Ok(c) => c,
        Err(_) => return Response::json_error(500, "Store error"),
    };
    Response::json(
        200,
        json!({
            "status": if changed { "revoked" } else { "already_revoked" },
            "member_pubkey": hex_encode(&member),
            "device_pubkey": hex_encode(&device),
        })
        .to_string(),
    )
}


// -- content path (Phase C2, DESIGN.md §5) -------------------------------

fn content_reject(context: &str, reason: &str) {
    eprintln!("api content: rejected {context}: {reason}");
}

fn content_project_or_fail(
    label: &str,
    result: crate::store::Result<usize>,
) -> Result<(), Response> {
    result.map_err(|e| {
        content_reject("submit", &format!("{label} projection failed: {e}"));
        Response::json_error(500, "Projection failed")
    })?;
    Ok(())
}

/// `POST /content/submit` — the generalized content path
/// (DESIGN.md §5): one signed `Envelope` submitted by an
/// enrolled member over TWREQUEST auth, stored in the same
/// envelope store the gossip pipeline maintains.
///
/// Each content type's rules are in [`crate::content`]. A type
/// that is not there, or that members do not make, is refused and
/// logged.
fn handle_content_submit(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate(state, request) {
        Ok(k) => k,
        Err(r) => return r,
    };
    if request.body.is_empty() {
        content_reject("submit", "empty body");
        return Response::json_error(400, "Empty body");
    }
    if request.body.len() > MAX_BODY_BYTES {
        content_reject("submit", "body too large");
        return Response::json_error(413, "Payload too large");
    }
    let envelope = match Envelope::decode(request.body.as_slice()) {
        Ok(e) => e,
        Err(_) => {
            content_reject("submit", "body is not a valid Envelope protobuf");
            return Response::json_error(400, "Invalid protobuf");
        }
    };
    if let Err(e) = validation::gossip_validate_envelope(
        &envelope,
        &state.validation_config,
        now_epoch(),
    ) {
        let result = Err(e);
        let reason = validation::gossip_validation_error_string(&result);
        content_reject("submit", &format!("envelope validation failed: {reason}"));
        return Response::json_error(400, reason);
    }
    let header = envelope.header.as_ref().expect("validated envelope has header");
    let content_type = header.content_type;
    let kind = crate::content::kind(content_type);
    if state.is_neighborhood && house_only_content_type(content_type) {
        content_reject(
            "submit",
            &format!("content type {content_type} is house-only and absent in the neighborhood"),
        );
        return Response::json_error(404, "Not Found in the neighborhood");
    }
    // Guest-only callers (active visit, not a member-family key)
    // may submit only shared-space content. Announcements stay
    // read-only for guests, and games, calls, watch, lobby, and
    // every house-only type stay refused.
    {
        let guest_only = {
            let store = crate::store::lock_store(&state.store);
            let standing = store.membership().is_guest_only(&requester, now_epoch());
            match standing {
                Ok(v) => v,
                Err(e) => {
                    content_reject(
                        "submit",
                        &format!("store error reading guest standing: {e}"),
                    );
                    return Response::json_error(500, "Store error");
                }
            }
        };
        if guest_only && !guest_shared_submit_content_type(content_type) {
            content_reject(
                "submit",
                &format!("content type {content_type} is not a guest shared-space type"),
            );
            return Response::json_error(403, "Guests may only use shared spaces");
        }
    }
    if state.relay_mode && !relay_allows_content_type(content_type) {
        eprintln!(
            "relay: refused content type {} ({}) — unencrypted records are not carried by the relay; nothing stored",
            content_type,
            crate::gossip::envelope_content_type_name(content_type)
        );
        return Response::json_error(403, "relay serves encrypted traffic only");
    }
    let Some(kind) = kind.filter(|k| k.rules().members_may_submit) else {
        content_reject(
            "submit",
            &format!("content type {content_type} is not accepted on /content/submit"),
        );
        return Response::json_error(
            400,
            &format!("Content type {content_type} is not accepted here"),
        );
    };
    let checked = {
        let store = crate::store::lock_store(&state.store);
        let here = Here {
            store: &store,
            blob_dir: &state.blob_dir,
            scanner: state.scanner.as_deref(),
            light: state.dataset_light,
        };
        kind.check_submitted(&here, &envelope, &requester, now_epoch())
    };
    let record = match checked {
        Ok(record) => record,
        Err(refusal) => {
            content_reject(&format!("submit {}", kind.rules().name), &refusal.message);
            return Response::content_refused(&refusal);
        }
    };

    // Dedup + store, mirroring gossip ingest steps 3-4.
    let digest = crate::store::location_store_compute_digest_envelope(&envelope);
    let usual = validation::gossip_validation_expiration(&envelope, &state.validation_config);
    let expires_at = record.keep.expires_at(usual);
    {
        let store = crate::store::lock_store(&state.store);
        match store.gossip_store_has_seen(&digest) {
            Ok(true) => return Response::json(202, "{\"status\":\"duplicate\"}"),
            Ok(false) => {}
            Err(_) => return Response::json_error(500, "Internal error"),
        }
        if store.gossip_store_save_envelope(&envelope, expires_at).is_err() {
            return Response::json_error(500, "Storage failed");
        }
        if let Err(e) = store.gossip_store_mark_seen(&digest, expires_at) {
            content_reject("submit", &format!("mark_seen failed: {e}"));
            return Response::json_error(500, "Store error");
        }
        if let Some(Then::LogShare(share)) = &record.then {
            if let Err(e) = crate::sessions::log_share(&store, share, &envelope) {
                content_reject("submit", &format!("logging the share failed: {e}"));
                return Response::json_error(500, "Store error");
            }
        }
        if let Some(table) = kind.rules().table {
            if let Err(r) = content_project_or_fail(table.name, (table.project)(&store)) {
                return r;
            }
        }
    }
    match record.then {
        // Fire-and-forget on a spawned thread, never on this request
        // path: a wake failure never changes this response.
        Some(Then::Wake(member)) => {
            if let Some(service) = &state.wake_service {
                crate::push::WakeService::spawn_wake_member(
                    service.clone(),
                    state.store.clone(),
                    member,
                );
            }
        }
        // The sweep is idempotent and also runs on blob reads and
        // writes, so a failure here is only logged.
        Some(Then::FreeFiles) => {
            let store = crate::store::lock_store(&state.store);
            if let Err(e) = crate::blobs::sweep_tombstoned_blobs(&store, &state.blob_dir) {
                eprintln!("api blobs: tombstone sweep failed: {e}");
            }
        }
        // Logged above, with the envelope.
        Some(Then::LogShare(_)) | None => {}
    }
    // Rebroadcast to peer nodes, as the message path does; the
    // outcome is identical from the client's view.
    if let Some(gossip) = &state.gossip {
        let service = gossip.lock().unwrap();
        let _ = service.broadcast_envelope(&envelope);
    }
    Response::json(202, "{\"status\":\"accepted\"}")
}

// -- blobs + household config (Phase D1) --------------------

fn blobs_reject(context: &str, reason: &str) {
    eprintln!("api blobs: rejected {context}: {reason}");
}

fn parse_blob_id(context: &str, blob_id_hex: &str) -> Result<[u8; 32], Response> {
    match hex_decode_32(blob_id_hex) {
        Some(id) => Ok(id),
        None => {
            blobs_reject(context, &format!("invalid blob id {blob_id_hex}"));
            Err(Response::json_error(400, "Invalid blob id"))
        }
    }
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

/// Stream token lifetime: 6 hours from issue.
pub const STREAM_TOKEN_TTL_SECONDS: u64 = 6 * 60 * 60;
/// Stream token entropy: 32 random bytes, hex-encoded for
/// transport (64 hex chars). Only SHA-256 of the raw bytes
/// is stored.
pub const STREAM_TOKEN_BYTES: usize = 32;

/// Whether the request carries normal signed-auth headers.
/// When they are present (even invalid), header auth decides
/// and any `stream_token` parameter is ignored; the token
/// path is only for players that cannot sign at all.
fn has_auth_headers(request: &Request) -> bool {
    request
        .header("X-User-Pubkey")
        .is_some_and(|v| !v.is_empty())
}

/// Validate a `?stream_token=` playback token for one blob
/// as of `now`. On success returns the issuing member.
/// Any mismatch, expiry, or unknown token is `None` (the
/// caller replies 401); an expired token is swept lazily.
fn stream_token_member(
    state: &ApiState,
    request: &Request,
    blob_id: &[u8; 32],
    now: u64,
) -> crate::store::Result<Option<[u8; PUBKEY_SIZE]>> {
    let Some(token_str) = request.query_var("stream_token") else {
        return Ok(None);
    };
    let Some(raw) = hex_decode(&token_str) else {
        return Ok(None);
    };
    if raw.len() != STREAM_TOKEN_BYTES {
        return Ok(None);
    }
    let token_hash: [u8; 32] = Sha256::digest(&raw).into();
    let store = crate::store::lock_store(&state.store);
    let Some(record) = store.stream_token_get(&token_hash)? else {
        return Ok(None);
    };
    if now >= record.expires_at {
        let _ = store.stream_token_delete(&token_hash);
        return Ok(None);
    }
    if record.blob_id != blob_id[..] {
        return Ok(None);
    }
    // Family only: a neighborhood stream token has never resolved
    // (it needed a `users` row), and this keeps it that way.
    if !FamilyMembership::new(&store).is_enrolled(&record.member_pubkey, now)? {
        return Ok(None);
    }
    Ok(Some(record.member_pubkey))
}

/// `POST /watch/stream-token` — issue a short-lived playback
/// token for one streamable blob. Authenticated like other
/// member endpoints (enrolled members). Body:
/// `{"blob_id": "<hex>"}`. The blob must exist, be uploaded,
/// and have a live (non-tombstoned) announcement, else 404.
/// Success: `200 {"stream_token": "<hex>", "expires_at": n}`
/// with a 6-hour TTL. Only SHA-256 of the token is stored.
fn handle_watch_stream_token(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate_enrolled(state, request, "stream-token") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let Some(body) = json_body(request) else {
        return Response::json_error(400, "Invalid JSON body");
    };
    let Some(blob_id) = json_hex_32(&body, "blob_id") else {
        return Response::json_error(400, "Missing or invalid blob_id");
    };
    let announced = {
        let store = crate::store::lock_store(&state.store);
        match store.blob_get(&blob_id) {
            Ok(row) => row,
            Err(_) => return Response::json_error(500, "Store error"),
        }
    };
    match announced {
        Some(row) if !row.deleted => {}
        _ => return Response::json_error(404, "Blob not found"),
    }
    if !crate::blobs::blob_has_bytes(&state.blob_dir, &blob_id) {
        return Response::json_error(404, "Blob not found");
    }
    let mut raw = [0u8; STREAM_TOKEN_BYTES];
    if getrandom::getrandom(&mut raw).is_err() {
        return Response::json_error(500, "Internal error");
    }
    let now = now_epoch();
    let expires_at = now + STREAM_TOKEN_TTL_SECONDS;
    let token_hash: [u8; 32] = Sha256::digest(raw).into();
    {
        let store = crate::store::lock_store(&state.store);
        if store
            .stream_token_create(&token_hash, &requester, &blob_id, now, expires_at)
            .is_err()
        {
            return Response::json_error(500, "Store error");
        }
    }
    Response::json(
        200,
        json!({
            "stream_token": hex_encode(&raw),
            "expires_at": expires_at,
        })
        .to_string(),
    )
}

/// `PUT /blobs/:id` — upload one blob's ciphertext. The id
/// is the SHA-256 of the ciphertext: the node recomputes it,
/// checks the length against the signed announcement, and
/// refuses (logged) a hash mismatch, a size mismatch, an
/// oversize body, an unknown/tombstoned announcement, or a
/// collision with different existing bytes. Re-uploading
/// identical bytes is idempotent. The node never inspects
/// the bytes beyond hashing them.
fn handle_blob_put(state: &ApiState, request: &Request, blob_id_hex: &str) -> Response {
    let _requester = match authenticate_enrolled(state, request, "put") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let blob_id = match parse_blob_id("put", blob_id_hex) {
        Ok(id) => id,
        Err(r) => return r,
    };
    // Oversize: the declared length (when sent) and the
    // received length are both checked against the 2 GiB cap.
    if let Some(declared) = request
        .header("Content-Length")
        .and_then(|v| v.parse::<u64>().ok())
    {
        if let Err(e) = crate::blobs::check_blob_len(declared, crate::blobs::MAX_BLOB_BYTES) {
            blobs_reject("put", &format!("blob {}: {e}", blob_id_hex));
            return Response::json_error(413, "Blob too large");
        }
    }
    if let Err(e) =
        crate::blobs::check_blob_len(request.body.len() as u64, crate::blobs::MAX_BLOB_BYTES)
    {
        blobs_reject("put", &format!("blob {}: {e}", blob_id_hex));
        return Response::json_error(413, "Blob too large");
    }
    let announced = {
        let store = crate::store::lock_store(&state.store);
        // A gossip-arrived tombstone is swept lazily here too.
        let _ = crate::blobs::sweep_tombstoned_blobs(&store, &state.blob_dir);
        match store.blob_get(&blob_id) {
            Ok(row) => row,
            Err(_) => return Response::json_error(500, "Store error"),
        }
    };
    let Some(announced) = announced else {
        blobs_reject("put", &format!("blob {blob_id_hex} has no announcement"));
        return Response::json_error(404, "Blob not announced");
    };
    if announced.deleted {
        blobs_reject("put", &format!("blob {blob_id_hex} is tombstoned"));
        return Response::json_error(404, "Blob not found");
    }
    if request.body.len() as u64 != announced.size {
        blobs_reject(
            "put",
            &format!(
                "blob {blob_id_hex} size mismatch: announced {} bytes, received {}",
                announced.size,
                request.body.len()
            ),
        );
        return Response::json_error(400, "Blob size does not match announcement");
    }
    let digest: [u8; 32] = Sha256::digest(&request.body).into();
    if digest != blob_id {
        blobs_reject(
            "put",
            &format!(
                "blob {blob_id_hex} hash mismatch: received bytes hash to {}",
                hex_encode(&digest)
            ),
        );
        return Response::json_error(400, "Blob hash does not match id");
    }
    match crate::blobs::blob_store_bytes(&state.blob_dir, &blob_id, &request.body) {
        Ok(()) => Response::json(
            200,
            json!({
                "status": "stored",
                "blob_id": blob_id_hex.to_ascii_lowercase(),
                "size": announced.size,
            })
            .to_string(),
        ),
        Err(e) if matches!(e, crate::blobs::Error::Malformed(_)) => {
            blobs_reject("put", &format!("blob {blob_id_hex}: {e}"));
            Response::json_error(409, "Blob id collides with different existing bytes")
        }
        Err(e) => {
            blobs_reject("put", &format!("blob {blob_id_hex}: {e}"));
            Response::json_error(500, "Blob storage failed")
        }
    }
}

/// `GET /blobs/:id` — download one blob's ciphertext.
/// Enrolled members only; an unknown (or tombstoned, or
/// announced-but-never-uploaded) id is a 404. Possession of
/// a key wrap is the decryption gate, exactly as with
/// messages: the node cannot tell whether the caller can
/// decrypt, and does not try.
fn handle_blob_get(state: &ApiState, request: &Request, blob_id_hex: &str) -> Response {
    // Playback token: only when no signed-auth headers are
    // present, `?stream_token=` authenticates as the issuing
    // member for this blob only. Any token failure is 401.
    // A token never authorizes any other endpoint or blob.
    let (_requester, blob_id) = if !has_auth_headers(request)
        && request.query_var("stream_token").is_some()
    {
        let blob_id = match parse_blob_id("get", blob_id_hex) {
            Ok(id) => id,
            Err(_) => return Response::json_error(401, "Invalid stream token"),
        };
        match stream_token_member(state, request, &blob_id, now_epoch()) {
            Ok(Some(k)) => (k, blob_id),
            Ok(None) => return Response::json_error(401, "Invalid stream token"),
            Err(_) => return Response::json_error(500, "Store error"),
        }
    } else {
        let requester = match authenticate_enrolled(state, request, "get") {
            Ok(k) => k,
            Err(r) => return r,
        };
        let blob_id = match parse_blob_id("get", blob_id_hex) {
            Ok(id) => id,
            Err(r) => return r,
        };
        (requester, blob_id)
    };
    let announced = {
        let store = crate::store::lock_store(&state.store);
        let _ = crate::blobs::sweep_tombstoned_blobs(&store, &state.blob_dir);
        match store.blob_get(&blob_id) {
            Ok(row) => row,
            Err(_) => return Response::json_error(500, "Store error"),
        }
    };
    let announced_size = match announced {
        Some(row) if !row.deleted => row.size,
        Some(_) => {
            blobs_reject("get", &format!("blob {blob_id_hex} is tombstoned"));
            return Response::json_error(404, "Blob not found");
        }
        None => {
            blobs_reject("get", &format!("unknown blob {blob_id_hex}"));
            return Response::json_error(404, "Blob not found");
        }
    };
    // Library media gets its declared format's Content-Type;
    // everything else stays application/octet-stream.
    let content_type = {
        let store = crate::store::lock_store(&state.store);
        match store.watch_item_by_blob(&blob_id) {
            Ok(Some(item)) if item.media_blob_id == blob_id => {
                crate::watch::format_content_type(&item.format).to_string()
            }
            _ => "application/octet-stream".to_string(),
        }
    };
    match crate::blobs::blob_read_bytes_capped(&state.blob_dir, &blob_id, announced_size) {
        Ok(Some(bytes)) => blob_bytes_response(bytes, &content_type, request.header("Range")),
        Ok(None) => {
            blobs_reject(
                "get",
                &format!("blob {blob_id_hex} is announced but its bytes are not held"),
            );
            Response::json_error(404, "Blob not found")
        }
        Err(e) => {
            blobs_reject("get", &format!("blob {blob_id_hex}: {e}"));
            Response::json_error(500, "Blob storage failed")
        }
    }
}

/// Parsed single-range outcome against a body length.
#[derive(Debug, PartialEq, Eq)]
enum RangeOutcome {
    /// No/invalid Range header: serve the full body (RFC 9110
    /// allows ignoring an invalid range).
    Full,
    Partial(u64, u64),
    Unsatisfiable,
}

fn parse_range(header: Option<&str>, len: u64) -> RangeOutcome {
    let Some(header) = header else { return RangeOutcome::Full };
    let Some(spec) = header.trim().strip_prefix("bytes=") else { return RangeOutcome::Full };
    if spec.contains(',') { return RangeOutcome::Full; }
    let Some((start_s, end_s)) = spec.split_once('-') else { return RangeOutcome::Full };
    if start_s.is_empty() {
        // Suffix form: last N bytes.
        let Ok(n) = end_s.parse::<u64>() else { return RangeOutcome::Full };
        if n == 0 || len == 0 { return RangeOutcome::Unsatisfiable; }
        if n >= len { return RangeOutcome::Partial(0, len - 1); }
        return RangeOutcome::Partial(len - n, len - 1);
    }
    let Ok(start) = start_s.parse::<u64>() else { return RangeOutcome::Full };
    if start >= len { return RangeOutcome::Unsatisfiable; }
    if end_s.is_empty() { return RangeOutcome::Partial(start, len - 1); }
    let Ok(end) = end_s.parse::<u64>() else { return RangeOutcome::Full };
    if end < start { return RangeOutcome::Full; }
    RangeOutcome::Partial(start, end.min(len - 1))
}

fn blob_bytes_response(bytes: Vec<u8>, content_type: &str, range: Option<&str>) -> Response {
    let len = bytes.len() as u64;
    match parse_range(range, len) {
        RangeOutcome::Partial(s, e) => Response {
            status: 206,
            content_type: Some(content_type.to_string()),
            body: bytes[s as usize..=e as usize].to_vec(),
            extra_headers: vec![
                ("Accept-Ranges".to_string(), "bytes".to_string()),
                ("Content-Range".to_string(), format!("bytes {s}-{e}/{len}")),
            ],
            suppress_body: false,
        },
        RangeOutcome::Unsatisfiable => Response {
            status: 416,
            content_type: None,
            body: Vec::new(),
            extra_headers: vec![
                ("Accept-Ranges".to_string(), "bytes".to_string()),
                ("Content-Range".to_string(), format!("bytes */{len}")),
            ],
            suppress_body: false,
        },
        RangeOutcome::Full => Response {
            status: 200,
            content_type: Some(content_type.to_string()),
            body: bytes,
            extra_headers: vec![("Accept-Ranges".to_string(), "bytes".to_string())],
            suppress_body: false,
        },
    }
}

fn watch_reject(context: &str, reason: &str) {
    eprintln!("api watch: rejected {context}: {reason}");
}

/// `GET /watch/items` — current (non-tombstoned) library
/// items with all metadata, for any enrolled member.
fn handle_watch_items(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate_enrolled(state, request, "watch items") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let viewer = match load_person(&crate::store::lock_store(&state.store), &requester) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let records = { let store = crate::store::lock_store(&state.store); store.watch_items_list(false) };
    match records {
        Ok(records) => {
            let items: Vec<serde_json::Value> = records.iter().map(|i| json!({
                "item_id": hex_encode(&i.item_id),
                "title": i.title,
                "kind": i.kind,
                "show_title": i.show_title,
                "season": i.season,
                "episode": i.episode,
                "runtime_seconds": i.runtime_seconds,
                "media_blob_id": hex_encode(&i.media_blob_id),
                "poster_blob_id": hex_encode(&i.poster_blob_id),
                "format": i.format,
                "added_by_member_pubkey": hex_encode(&i.added_by_member_pubkey),
                "added_by_device_pubkey": hex_encode(&i.added_by_device_pubkey),
                "created_at": i.created_at,
                "updated_at": i.updated_at,
                "capabilities": {
                    "can_delete": crate::policy::allowed(crate::policy::family::delete_watch_item(
                        &viewer, &i.added_by_member_pubkey,
                    )),
                },
            })).collect();
            let count = items.len();
            Response::json(200, json!({ "items": items, "count": count }).to_string())
        }
        Err(_) => { watch_reject("items", "store error"); Response::json_error(500, "Store error") }
    }
}

/// Whether `blob_id` is still referenced by a live record
/// other than watch item `exclude_item_id`: another live watch
/// item, a photo with comments, a missed-note voice blob, or a
/// live non-library blob announcement (photo/voice/file whose
/// bytes are its own content). Errors read as referenced
/// (fail closed: keep the bytes).
fn blob_still_referenced(store: &Store, blob_id: &[u8; 32], exclude_item_id: &[u8]) -> bool {
    match store.watch_items_list(false) {
        Ok(items) => {
            if items.iter().any(|i| {
                i.item_id != exclude_item_id
                    && (i.media_blob_id == blob_id[..] || i.poster_blob_id == blob_id[..])
            }) {
                return true;
            }
        }
        Err(_) => return true,
    }
    match store.photo_comments_for_blob(blob_id, 0) {
        Ok(rows) if !rows.is_empty() => return true,
        Ok(_) => {}
        Err(_) => return true,
    }
    match store.missed_notes_any_voice_blob(blob_id) {
        Ok(true) => return true,
        Ok(false) => {}
        Err(_) => return true,
    }
    match store.blob_get(blob_id) {
        Ok(Some(rec)) if !rec.deleted && !rec.library => return true,
        _ => {}
    }
    false
}

/// `DELETE /watch/items/:id` — remove a library item by item id
/// or media/poster blob id (hex). Parent-only. Like event
/// deletion, a deletion is a family fact, so it is content, not
/// a bare API call: the body must carry the signed tombstone
/// envelope (`deleted = true`, newer `updated_at`, signed by
/// the item adder's device) for the item named in the path.
/// The tombstone is stored/broadcast via the same
/// verify/project path as `POST /content/submit`, so peers fold
/// it and stop serving the item. Blob bytes are reclaimed
/// locally only when no other live record references them;
/// byte-delete failures are logged, never silent.
fn handle_watch_item_delete(state: &ApiState, request: &Request, id_hex: &str) -> Response {
    let requester = match authenticate_enrolled(state, request, "watch delete") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let Some(id_bytes) = hex_decode(id_hex).filter(|b| b.len() == 16 || b.len() == 32) else {
        watch_reject("delete", "id is not 16 or 32 bytes of hex");
        return Response::json_error(400, "Invalid watch item id");
    };
    let item = {
        let store = crate::store::lock_store(&state.store);
        match store.watch_item_resolve(&id_bytes) {
            Ok(v) => v,
            Err(_) => {
                watch_reject("delete", "store error");
                return Response::json_error(500, "Store error");
            }
        }
    };
    let Some(item) = item else {
        watch_reject(
            "delete",
            &format!("no live watch item for id {}", id_hex),
        );
        return Response::json_error(404, "Watch item not found");
    };
    let verdict = match load_person(&crate::store::lock_store(&state.store), &requester) {
        Ok(actor) => crate::policy::family::delete_watch_item(&actor, &item.added_by_member_pubkey),
        Err(r) => return r,
    };
    if let Err(r) = enforce("watch item delete", &requester, verdict) {
        return r;
    }
    if request.body.is_empty() {
        watch_reject(
            "delete",
            "DELETE requires the signed tombstone envelope in the body",
        );
        return Response::json_error(
            400,
            "DELETE requires the signed tombstone envelope in the body",
        );
    }
    if request.body.len() > MAX_BODY_BYTES {
        return Response::json_error(413, "Payload too large");
    }
    let envelope = match Envelope::decode(request.body.as_slice()) {
        Ok(e) => e,
        Err(_) => {
            watch_reject("delete", "body is not a valid Envelope protobuf");
            return Response::json_error(400, "Invalid protobuf");
        }
    };
    if let Err(e) = validation::gossip_validate_envelope(
        &envelope,
        &state.validation_config,
        now_epoch(),
    ) {
        let result = Err(e);
        let reason = validation::gossip_validation_error_string(&result);
        watch_reject("delete", &format!("envelope validation failed: {reason}"));
        return Response::json_error(400, reason);
    }
    let header = envelope.header.as_ref().expect("validated envelope has header");
    if header.content_type != crate::watch::CONTENT_WATCH_LIBRARY_ITEM {
        watch_reject("delete", "envelope is not a watch library item");
        return Response::json_error(400, "Invalid content type");
    }
    let now = now_epoch();
    let tombstone = {
        let store = crate::store::lock_store(&state.store);
        match crate::watch::verify_watch_item_envelope(&store, &envelope, now) {
            Ok(t) => t,
            Err(e) => {
                watch_reject("delete", &format!("tombstone rejected: {e}"));
                return Response::json_error(403, &format!("Watch item rejected: {e}"));
            }
        }
    };
    if !tombstone.deleted {
        watch_reject("delete", "envelope is not a tombstone version (deleted = false)");
        return Response::json_error(400, "Not a tombstone version");
    }
    if tombstone.item_id != item.item_id {
        watch_reject("delete", "tombstone item id does not match path id");
        return Response::json_error(400, "Watch item id mismatch");
    }
    if tombstone.actor_member_pubkey != requester.as_slice() {
        watch_reject("delete", "tombstone actor is not the requester");
        return Response::json_error(403, "Watch item actor must be the requesting member");
    }
    let item_id = item.item_id.clone();
    let media = item.media_blob_id.clone();
    let poster = item.poster_blob_id.clone();
    let digest = crate::store::location_store_compute_digest_envelope(&envelope);
    let expires_at = validation::gossip_validation_expiration(&envelope, &state.validation_config);
    {
        let store = crate::store::lock_store(&state.store);
        match store.gossip_store_has_seen(&digest) {
            Ok(true) => {}
            Ok(false) => {
                if store.gossip_store_save_envelope(&envelope, expires_at).is_err() {
                    watch_reject("delete", "store error saving tombstone");
                    return Response::json_error(500, "Storage failed");
                }
                let _ = store.gossip_store_mark_seen(&digest, expires_at);
            }
            Err(_) => return Response::json_error(500, "Internal error"),
        }
        if let Err(e) = store.watch_items_project_pending() {
            watch_reject("delete", &format!("tombstone projection failed: {e}"));
            return Response::json_error(500, "Store error");
        }
        // Confirm the tombstone folded: the item must no longer be live.
        match store.watch_item_resolve(&item_id) {
            Ok(None) => {}
            Ok(Some(_)) => {
                watch_reject("delete", "tombstone did not fold (item still live)");
                return Response::json_error(500, "Store error");
            }
            Err(_) => return Response::json_error(500, "Store error"),
        }
    }
    if let Some(gossip) = &state.gossip {
        let service = gossip.lock().unwrap();
        let _ = service.broadcast_envelope(&envelope);
    }
    // Local blob-byte cleanup, reference-checked.
    for (label, blob) in [("media", &media), ("poster", &poster)] {
        if blob.len() == 32 {
            let mut blob_id = [0u8; 32];
            blob_id.copy_from_slice(blob);
            let referenced = {
                let store = crate::store::lock_store(&state.store);
                blob_still_referenced(&store, &blob_id, &item_id)
            };
            if referenced {
                watch_reject(
                    "delete",
                    &format!("{label} blob {} still referenced; keeping bytes", hex_encode(&blob_id)),
                );
                continue;
            }
            if let Err(e) = crate::blobs::blob_delete_bytes(&state.blob_dir, &blob_id) {
                watch_reject(
                    "delete",
                    &format!("failed to delete {label} blob {} bytes: {e}", hex_encode(&blob_id)),
                );
            }
        }
    }
    Response::json(
        200,
        json!({
            "deleted": true,
            "item_id": hex_encode(&item_id),
        })
        .to_string(),
    )
}

/// `GET /watch/progress` — ONLY the authenticated member's
/// own progress rows.
fn handle_watch_progress(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate_enrolled(state, request, "watch progress") { Ok(k) => k, Err(r) => return r };
    let records = { let store = crate::store::lock_store(&state.store); store.watch_progress_for_member(&requester) };
    match records {
        Ok(records) => {
            let progress: Vec<serde_json::Value> = records.iter().map(|p| json!({
                "item_id": hex_encode(&p.item_id),
                "member_pubkey": hex_encode(&p.actor_member_pubkey),
                "position_seconds": p.position_seconds,
                "watched": p.watched,
                "updated_at": p.updated_at,
            })).collect();
            let count = progress.len();
            Response::json(200, json!({ "progress": progress, "count": count }).to_string())
        }
        Err(_) => { watch_reject("progress", "store error"); Response::json_error(500, "Store error") }
    }
}

fn tv_reject(context: &str, reason: &str) {
    eprintln!("api tv: rejected {context}: {reason}");
}

/// `GET /watch/tv` — the current TV state, or an off state
/// if none has ever been published. Any enrolled member.
fn handle_watch_tv(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate_enrolled(state, request, "watch tv") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let (record, viewer) = {
        let store = crate::store::lock_store(&state.store);
        match load_person(&store, &requester) {
            Ok(viewer) => (store.tv_state_get(), viewer),
            Err(r) => return r,
        }
    };
    // Who may take the remote from whoever holds it; the phone knows
    // whether it is the holder and whether the TV is on.
    let may_take = crate::policy::family::control_tv(&viewer, crate::policy::family::Remote::Theirs);
    let capabilities = json!({ "can_take_remote": crate::policy::allowed(may_take) });
    match record {
        Ok(Some(s)) => Response::json(200, json!({
            "capabilities": capabilities,
            "item_id": hex_encode(&s.item_id),
            "status": s.status,
            "position_seconds": s.position_seconds,
            "playback_rate": crate::tv::tv_playback_rate_effective(s.playback_rate),
            "stamped_at": s.stamped_at,
            "remote_member_pubkey": hex_encode(&s.remote_member_pubkey),
            "remote_device_pubkey": hex_encode(&s.remote_device_pubkey),
            "session_id": hex_encode(&s.session_id),
            "updated_at": s.updated_at,
            "actor_member_pubkey": hex_encode(&s.actor_member_pubkey),
            "actor_device_pubkey": hex_encode(&s.actor_device_pubkey),
        }).to_string()),
        Ok(None) => Response::json(200, json!({
            "capabilities": capabilities,
            "item_id": "",
            "status": "off",
            "position_seconds": 0,
            "playback_rate": crate::tv::TV_PLAYBACK_RATE_DEFAULT,
            "stamped_at": 0,
            "remote_member_pubkey": "",
            "remote_device_pubkey": "",
            "session_id": "",
            "updated_at": 0,
            "actor_member_pubkey": "",
            "actor_device_pubkey": "",
        }).to_string()),
        Err(_) => { tv_reject("tv", "store error"); Response::json_error(500, "Store error") }
    }
}

/// `GET /watch/couch` — currently seated members for the
/// CURRENT TV session: newest record per member, only
/// seated=true, only within the last 120 seconds.
fn handle_watch_couch(state: &ApiState, request: &Request) -> Response {
    if let Err(r) = authenticate_enrolled(state, request, "watch couch") { return r; }
    let now = now_epoch();
    let result = {
        let store = crate::store::lock_store(&state.store);
        match store.tv_state_get() {
            Ok(Some(s)) if s.status != "off" && !s.item_id.is_empty() => store.couch_seats_current(&s.session_id, now),
            Ok(_) => Ok(Vec::new()),
            Err(e) => Err(e),
        }
    };
    match result {
        Ok(records) => {
            let seats: Vec<serde_json::Value> = records.iter().map(|s| json!({
                "member_pubkey": hex_encode(&s.actor_member_pubkey),
                "updated_at": s.updated_at,
            })).collect();
            let count = seats.len();
            Response::json(200, json!({ "seats": seats, "count": count }).to_string())
        }
        Err(_) => { tv_reject("couch", "store error"); Response::json_error(500, "Store error") }
    }
}

/// `GET /watch/chat?session=<hex>&since=<unix>` — lines for
/// that session with created_at > since, ordered by
/// created_at then message_id. Any enrolled member.
fn handle_watch_chat(state: &ApiState, request: &Request) -> Response {
    if let Err(r) = authenticate_enrolled(state, request, "watch chat") { return r; }
    let Some(session) = request.query_var("session").and_then(|v| hex_decode(&v)).filter(|b| b.len() == crate::tv::ID_SIZE) else {
        tv_reject("chat", "missing or invalid session query variable");
        return Response::json_error(400, "Missing or invalid session");
    };
    let since: u64 = match request.query_var("since") {
        Some(v) => match v.parse::<u64>() {
            Ok(n) => n,
            Err(_) => { tv_reject("chat", "invalid since query variable"); return Response::json_error(400, "Invalid since"); }
        },
        None => 0,
    };
    let records = { let store = crate::store::lock_store(&state.store); store.couch_chat_list(&session, since) };
    match records {
        Ok(records) => {
            let lines: Vec<serde_json::Value> = records.iter().map(|l| json!({
                "message_id": hex_encode(&l.message_id),
                "member_pubkey": hex_encode(&l.actor_member_pubkey),
                "kind": l.kind,
                "text": l.text,
                "created_at": l.created_at,
            })).collect();
            let count = lines.len();
            Response::json(200, json!({ "lines": lines, "count": count }).to_string())
        }
        Err(_) => { tv_reject("chat", "store error"); Response::json_error(500, "Store error") }
    }
}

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
fn handle_call_signals(state: &ApiState, request: &Request) -> Response {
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
            })
        })
        .collect();
    let count = signals.len();
    Response::json(200, json!({ "signals": signals, "count": count }).to_string())
}

fn sync_reject(context: &str, reason: &str) {
    eprintln!("api sync: rejected {context}: {reason}");
}
/// Auth for the box-to-box sync data endpoints: node auth
/// only. A peer BOX must present its node key — the key must
/// be in node_trust (pairing put it there) and the request must
/// carry a fresh signature from it (crate::sync node auth).
/// Member/enrolled-device auth does not suffice for these
/// endpoints, which expose the whole household store.
fn authenticate_sync(state: &ApiState, request: &Request) -> Result<(), Response> {
    if let Some(pubkey_hex) = request.header("X-Node-Pubkey") {
        let reject = |reason: &str| {
            sync_reject("node auth", reason);
            Response::json_error(401, "Invalid node signature")
        };
        let Some(node_pubkey) = hex_decode_32(pubkey_hex) else {
            return Err(reject("malformed node pubkey header"));
        };
        let Some(signature) = request
            .header("X-Node-Signature")
            .and_then(|h| hex_decode(h))
            .and_then(|b| <[u8; 64]>::try_from(b.as_slice()).ok())
        else {
            return Err(reject("missing or malformed node signature header"));
        };
        let Some(timestamp) = request
            .header("X-Node-Timestamp")
            .and_then(|h| h.parse::<u64>().ok())
        else {
            return Err(reject("missing or malformed node timestamp header"));
        };
        let trusted = {
            let store = crate::store::lock_store(&state.store);
            // Pairing-grade only: roster-imported trust must not
            // satisfy node auth (roster merge is a pairing bypass
            // otherwise).
            store
                .node_trust_is_pairing_trusted(&node_pubkey)
                .unwrap_or(false)
        };
        if !trusted {
            return Err(reject("node key is not trusted"));
        }
        let now = crate::sync::now_unix();
        if !crate::sync::node_auth_verify(
            &node_pubkey,
            &signature,
            &request.method,
            &request.path,
            &request.query,
            timestamp,
            &request.body,
            now,
        ) {
            return Err(reject("signature does not verify"));
        }
        if state
            .node_auth_replay_cache
            .note_success(&node_pubkey, timestamp, &signature, now)
        {
            sync_reject("node auth", "replayed node-authenticated request");
            return Err(Response::json_error(401, "Invalid node signature"));
        }
        return Ok(());
    }
    sync_reject("node auth", "missing node pubkey header");
    Err(Response::json_error(401, "Invalid node signature"))
}

fn sync_pair_reject(context: &str, reason: &str) {
    eprintln!("api sync pair: rejected {context}: {reason}");
}

fn sync_pair_info(message: &str) {
    eprintln!("api sync pair: {message}");
}

/// Node-auth for pairing endpoints: verify signature against the
/// claimed pubkey only (the key is not trusted yet).
fn authenticate_untrusted_node(request: &Request, context: &str) -> Result<[u8; PUBKEY_SIZE], Response> {
    let reject = |reason: &str| {
        sync_pair_reject(context, reason);
        Response::json_error(401, "Invalid node signature")
    };
    let Some(pubkey_hex) = request.header("X-Node-Pubkey") else {
        return Err(reject("missing node pubkey header"));
    };
    let Some(node_pubkey) = hex_decode_32(pubkey_hex) else {
        return Err(reject("malformed node pubkey header"));
    };
    let Some(signature) = request
        .header("X-Node-Signature")
        .and_then(|h| hex_decode(h))
        .and_then(|b| <[u8; 64]>::try_from(b.as_slice()).ok())
    else {
        return Err(reject("missing or malformed node signature header"));
    };
    let Some(timestamp) = request
        .header("X-Node-Timestamp")
        .and_then(|h| h.parse::<u64>().ok())
    else {
        return Err(reject("missing or malformed node timestamp header"));
    };
    let now = crate::sync::now_unix();
    if !crate::sync::node_auth_verify(
        &node_pubkey,
        &signature,
        &request.method,
        &request.path,
        &request.query,
        timestamp,
        &request.body,
        now,
    ) {
        return Err(reject("signature does not verify"));
    }
    Ok(node_pubkey)
}

fn box_pair_request_json(row: &crate::store::BoxPairRequest) -> serde_json::Value {
    let mut out = json!({
        "id": row.id,
        "node_pubkey": hex_encode(&row.node_pubkey),
        "address": row.address,
        "gossip_port": row.gossip_port,
        "api_port": row.api_port,
        "requested_at": row.requested_at,
    });
    if let Some(pin) = &row.tls_cert_sha256 {
        out["tls_cert_sha256"] = json!(pin);
    }
    out
}

fn valid_box_port(port: u64) -> bool {
    (1024..=65535).contains(&port)
}

/// `POST /sync/pair/request` — a new box introduces itself with
/// node-signed auth (key not trusted yet). Body: node_pubkey,
/// address, api_port, gossip_port.
fn handle_sync_pair_request(state: &ApiState, request: &Request) -> Response {
    let header_pubkey = match authenticate_untrusted_node(request, "request") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let Some(body) = json_body(request) else {
        sync_pair_reject("request", "body is not valid JSON");
        return Response::json_error(400, "Invalid JSON body");
    };
    let Some(body_pubkey) = json_hex_32(&body, "node_pubkey") else {
        sync_pair_reject("request", "missing or invalid node_pubkey");
        return Response::json_error(400, "Missing or invalid node_pubkey");
    };
    if body_pubkey != header_pubkey {
        sync_pair_reject("request", "body node_pubkey does not match header");
        return Response::json_error(400, "node_pubkey mismatch");
    }
    let Some(address) = body.get("address").and_then(|v| v.as_str()).filter(|s| !s.is_empty())
    else {
        sync_pair_reject("request", "missing or empty address");
        return Response::json_error(400, "Missing or invalid address");
    };
    let Some(api_port) = body.get("api_port").and_then(|v| v.as_u64()) else {
        sync_pair_reject("request", "missing or invalid api_port");
        return Response::json_error(400, "Missing or invalid api_port");
    };
    let Some(gossip_port) = body.get("gossip_port").and_then(|v| v.as_u64()) else {
        sync_pair_reject("request", "missing or invalid gossip_port");
        return Response::json_error(400, "Missing or invalid gossip_port");
    };
    if !valid_box_port(api_port) || !valid_box_port(gossip_port) {
        sync_pair_reject("request", "port out of range");
        return Response::json_error(400, "Invalid port");
    }
    let tls_pin = match body.get("tls_cert_sha256") {
        None | Some(serde_json::Value::Null) => None,
        Some(v) => {
            let Some(pin) = v.as_str() else {
                sync_pair_reject("request", "invalid tls_cert_sha256");
                return Response::json_error(400, "Invalid tls_cert_sha256");
            };
            if !crate::tls::is_tls_pin_hex(pin) {
                sync_pair_reject("request", "invalid tls_cert_sha256");
                return Response::json_error(400, "Invalid tls_cert_sha256");
            }
            Some(pin)
        }
    };
    let now = crate::sync::now_unix();
    let result = {
        let store = crate::store::lock_store(&state.store);
        store.box_pair_upsert_request(
            &body_pubkey,
            address,
            gossip_port as u16,
            api_port as u16,
            tls_pin,
            now,
        )
    };
    match result {
        Ok(id) => {
            let status = {
                let store = crate::store::lock_store(&state.store);
                store
                    .box_pair_get_by_id(id)
                    .ok()
                    .flatten()
                    .map(|r| r.status)
                    .unwrap_or_else(|| "pending".to_string())
            };
            sync_pair_info(&format!(
                "request id={id} node={} address={address} status={status}",
                enroll_key_prefix(&body_pubkey)
            ));
            Response::json(
                200,
                json!({
                    "request_id": id,
                    "status": status,
                    "tls_cert_sha256": tls_pin_field(state),
                })
                .to_string(),
            )
        }
        Err(_) => Response::json_error(500, "Store error"),
    }
}

/// `GET /sync/pair/pending` — enrolled members list pending box
/// pair requests for the parent app.
fn handle_sync_pair_pending(state: &ApiState, request: &Request) -> Response {
    if let Err(r) = authenticate_enrolled(state, request, "pair pending") {
        return r;
    }
    let pending = {
        let store = crate::store::lock_store(&state.store);
        store.box_pair_list_pending()
    };
    match pending {
        Ok(rows) => {
            let requests: Vec<serde_json::Value> = rows
                .iter()
                .map(box_pair_request_json)
                .collect();
            let count = requests.len();
            Response::json(200, json!({ "requests": requests, "count": count }).to_string())
        }
        Err(_) => Response::json_error(500, "Store error"),
    }
}

/// Who decides a pending pair request, to approve or to deny it.
///
/// Pairing bootstrap: while a neighborhood dataset's store is still
/// empty (`hood_pair_bootstrap_open`), step 6 is exempt for this route
/// and the enrolled/parent gates are replaced by the box-local home
/// founder check — the same principal `founding_founder_authorized`
/// resolves through the hood-homes carry on a fresh box. No hood
/// membership is created or consulted there; pair trust is still
/// written only below, into this dataset's own pair table. A caller
/// who is not that local founder gets the gate's own answer (401
/// `User not registered`). Once the store holds a clan, member row, or
/// roster the bootstrap closes and the enrolled hood-founder path
/// below is the only way in.
fn authorize_pair_decision(
    state: &ApiState,
    request: &Request,
    action: &str,
) -> Result<[u8; PUBKEY_SIZE], Response> {
    let bootstrap_open = state.is_neighborhood && {
        let store = crate::store::lock_store(&state.store);
        hood_pair_bootstrap_open(&store).map_err(|e| {
            sync_pair_reject(action, &format!("store error reading hood state: {e}"));
            Response::json_error(500, "Store error")
        })?
    };
    if bootstrap_open {
        let requester = authenticate(state, request)?;
        return match hood_home_founder_authorized(state, &requester) {
            Ok(true) => Ok(requester),
            Ok(false) => {
                sync_pair_reject(
                    action,
                    &format!(
                        "{} is not a box-local home founder (hood pair bootstrap)",
                        hex_encode(&requester)
                    ),
                );
                Err(Response::json_error(401, "User not registered"))
            }
            Err(e) => {
                sync_pair_reject(action, &format!("store error reading home founder standing: {e}"));
                Err(Response::json_error(500, "Store error"))
            }
        };
    }
    let requester = authenticate_enrolled(state, request, &format!("pair {action}"))?;
    let verdict = crate::store::lock_store(&state.store)
        .may_decide_box_pairing(&requester)
        .map_err(|e| {
            sync_pair_reject(action, &format!("store error reading standing: {e}"));
            Response::json_error(500, "Store error")
        })?;
    enforce(&format!("pair {action}"), &requester, verdict)?;
    Ok(requester)
}

/// `POST /sync/pair/approve` — approve a pending request
/// ([`authorize_pair_decision`]).
fn handle_sync_pair_approve(state: &ApiState, request: &Request) -> Response {
    let requester = match authorize_pair_decision(state, request, "approve") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let Some(body) = json_body(request) else {
        sync_pair_reject("approve", "body is not valid JSON");
        return Response::json_error(400, "Invalid JSON body");
    };
    let Some(request_id) = body.get("request_id").and_then(|v| v.as_i64()) else {
        sync_pair_reject("approve", "missing or invalid request_id");
        return Response::json_error(400, "Missing or invalid request_id");
    };
    let now = crate::sync::now_unix();
    let approved = {
        let store = crate::store::lock_store(&state.store);
        store.box_pair_approve(request_id, now)
    };
    match approved {
        Ok(true) => {
            sync_pair_info(&format!(
                "approved id={request_id} by parent={}",
                enroll_key_prefix(&requester)
            ));
            Response::json(200, json!({ "status": "approved" }).to_string())
        }
        Ok(false) => {
            sync_pair_reject("approve", &format!("unknown or non-pending id={request_id}"));
            Response::json_error(404, "Unknown or non-pending request")
        }
        Err(_) => Response::json_error(500, "Store error"),
    }
}

/// `POST /sync/pair/deny` — deny a pending request, under the same
/// rule as approving one.
fn handle_sync_pair_deny(state: &ApiState, request: &Request) -> Response {
    let requester = match authorize_pair_decision(state, request, "deny") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let Some(body) = json_body(request) else {
        sync_pair_reject("deny", "body is not valid JSON");
        return Response::json_error(400, "Invalid JSON body");
    };
    let Some(request_id) = body.get("request_id").and_then(|v| v.as_i64()) else {
        sync_pair_reject("deny", "missing or invalid request_id");
        return Response::json_error(400, "Missing or invalid request_id");
    };
    let now = crate::sync::now_unix();
    let denied = {
        let store = crate::store::lock_store(&state.store);
        store.box_pair_deny(request_id, now)
    };
    match denied {
        Ok(true) => {
            sync_pair_info(&format!(
                "denied id={request_id} by parent={}",
                enroll_key_prefix(&requester)
            ));
            Response::json(200, json!({ "status": "denied" }).to_string())
        }
        Ok(false) => {
            sync_pair_reject("deny", &format!("unknown or non-pending id={request_id}"));
            Response::json_error(404, "Unknown or non-pending request")
        }
        Err(_) => Response::json_error(500, "Store error"),
    }
}

/// `GET /sync/pair/status` — the requesting box polls with node auth.
fn handle_sync_pair_status(state: &ApiState, request: &Request) -> Response {
    let node_pubkey = match authenticate_untrusted_node(request, "status") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let record = {
        let store = crate::store::lock_store(&state.store);
        store.box_pair_get_by_pubkey(&node_pubkey)
    };
    match record {
        Ok(Some(row)) => {
            let status = row.status.as_str();
            let mut out = json!({ "status": status });
            if status == "approved" {
                let Some(home_pubkey) = state.node_pubkey else {
                    sync_pair_reject("status", "node identity not configured");
                    return Response::json_error(500, "Node key unavailable");
                };
                let address = if state.node_address.is_empty() {
                    "unknown".to_string()
                } else {
                    state.node_address.clone()
                };
                out["peer"] = json!({
                    "node_pubkey": hex_encode(&home_pubkey),
                    "address": address,
                    "api_port": state.node_api_port,
                    "gossip_port": state.node_gossip_port,
                    "tls_cert_sha256": tls_pin_field(state),
                });
            }
            Response::json(200, out.to_string())
        }
        Ok(None) => Response::json(200, json!({ "status": "unknown" }).to_string()),
        Err(_) => Response::json_error(500, "Store error"),
    }
}


fn neighborhood_reject(reason: &str) {
    eprintln!("api neighborhood: rejected: {reason}");
}

/// One visit as `viewer` sees it, with what they may do about it.
fn neighborhood_guest_visit_json(
    state: &ApiState,
    store: &Store,
    v: &crate::store::NeighborhoodGuestVisit,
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

/// One member family as `viewer` sees it. `founder` is the
/// neighborhood's. The flags say who may, not whether the row is
/// still live; `status` says that.
fn neighborhood_member_json(
    m: &crate::store::NeighborhoodMember,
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
        "household_name": m.household_name,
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
            neighborhood_member_json(&row, viewer, founder.as_ref()).to_string(),
        ),
        (row, founder) => {
            neighborhood_reject(&format!("member row read-back failed: {row:?} / {founder:?}"));
            Response::json_error(500, "Internal error")
        }
    }
}

fn founding_invite_json(invite: &crate::store::FoundingInvite) -> serde_json::Value {
    json!({
        "invite_id": invite.invite_id,
        "direction": invite.direction,
        "neighborhood_name": invite.neighborhood_name,
        "neighborhood_dataset": invite.neighborhood_dataset,
        "neighborhood_founder_pubkey": hex_encode(&invite.neighborhood_founder_pubkey),
        "neighborhood_household_id": invite.neighborhood_household_id,
        "founding_box_url": invite.founding_box_url,
        "founding_tls_cert_sha256": invite.founding_tls_cert_sha256,
        "invited_household_founder_pubkey": invite.invited_household_founder_pubkey.map(|k| hex_encode(&k)),
        "invited_household_name": invite.invited_household_name,
        "member_families": serde_json::from_str::<serde_json::Value>(&invite.member_families_json).unwrap_or(json!([])),
        "target_box_url": invite.target_box_url,
        "transport": invite.transport,
        "status": invite.status,
        "sealed_payload": invite.sealed_payload,
        "failed_attempts": invite.failed_attempts,
        "failed_attempts_max": REMOTE_INVITE_MAX_FAILED_ATTEMPTS,
        "signature": hex_encode(&invite.signature),
        "created_at": invite.created_at,
        "expires_at": invite.expires_at,
        "resolved_at": invite.resolved_at,
    })
}

/// Verify a founding invite's issuer signature, reusing the
/// remote-intro digest (`sponsor` = neighborhood founder,
/// role byte `user`, kind byte `resident`, `household_id` =
/// founding household id).
fn verify_founding_invite(invite: &crate::store::FoundingInvite) -> bool {
    let Some(invite_bytes) = hex_decode(&invite.invite_id)
        .and_then(|b| <[u8; 16]>::try_from(b.as_slice()).ok())
    else {
        return false;
    };
    crate::identity::verify_remote_invite(
        &invite.neighborhood_founder_pubkey,
        &invite_bytes,
        enroll_role_byte(crate::store::HouseholdMemberRole::User),
        &invite.neighborhood_founder_pubkey,
        enroll_kind_byte(crate::store::MembershipKind::Resident),
        &invite.neighborhood_household_id,
        invite.expires_at,
        &invite.verifier_hash,
        &invite.signature,
    )
    .is_ok()
}

/// Parse the shared founding-invitation payload carried by
/// issue/deliver/redeem bodies into an invite template
/// (direction/status filled by the caller).
fn parse_founding_payload(
    body: &serde_json::Value,
) -> Option<crate::store::FoundingInvite> {
    let invite_id = body
        .get("invite_id")
        .and_then(|v| v.as_str())
        .filter(|s| is_valid_invite_id(s))?
        .to_string();
    let neighborhood_founder = json_hex_32(body, "neighborhood_founder_pubkey")?;
    let verifier_hash = body
        .get("verifier_hash")
        .and_then(|v| v.as_str())
        .and_then(hex_decode)
        .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())?;
    let signature = body
        .get("signature")
        .and_then(|v| v.as_str())
        .and_then(hex_decode)
        .filter(|b| b.len() == 64)?;
    let member_families_json = match body.get("member_families") {
        Some(v) if v.is_array() => v.to_string(),
        _ => "[]".to_string(),
    };
    Some(crate::store::FoundingInvite {
        invite_id,
        direction: String::new(),
        neighborhood_name: body
            .get("neighborhood_name")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())?,
        neighborhood_dataset: body
            .get("neighborhood_dataset")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())?,
        neighborhood_founder_pubkey: neighborhood_founder,
        neighborhood_household_id: body
            .get("neighborhood_household_id")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())?,
        founding_box_url: body
            .get("founding_box_url")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .trim_end_matches('/')
            .to_string(),
        founding_tls_cert_sha256: body
            .get("founding_tls_cert_sha256")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
        invited_household_founder_pubkey: match body.get("invited_household_founder_pubkey") {
            None | Some(serde_json::Value::Null) => None,
            Some(_) => Some(json_hex_32(body, "invited_household_founder_pubkey")?),
        },
        invited_household_name: body
            .get("invited_household_name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string(),
        member_families_json,
        target_box_url: body
            .get("target_box_url")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .trim_end_matches('/')
            .to_string(),
        transport: body
            .get("transport")
            .and_then(|v| v.as_str())
            .unwrap_or("words")
            .to_string(),
        status: "pending".to_string(),
        verifier_hash,
        sealed_payload: body
            .get("sealed_payload")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty() && s.len() <= 8192)?
            .to_string(),
        failed_attempts: 0,
        signature,
        created_at: 0,
        expires_at: body.get("expires_at").and_then(|v| v.as_u64())?,
        resolved_at: None,
    })
}

fn founding_agent(pin: Option<&str>) -> ureq::Agent {
    let builder = ureq::AgentBuilder::new().timeout(std::time::Duration::from_secs(10));
    match pin.filter(|p| crate::tls::is_tls_pin_hex(p)) {
        Some(p) => builder
            .tls_config(crate::tls_ureq::pinned_client_config(&p.to_ascii_lowercase()))
            .build(),
        None => builder
            .tls_config(crate::tls_ureq::observed_client_config(std::sync::Arc::new(
                std::sync::Mutex::new(None),
            )))
            .build(),
    }
}

fn founding_post_json(
    url: &str,
    body: &serde_json::Value,
    pin: Option<&str>,
) -> std::result::Result<(u16, serde_json::Value), String> {
    let agent = founding_agent(pin);
    match agent.post(url).send_json(body.clone()) {
        Ok(resp) => {
            let status = resp.status();
            Ok((status, resp.into_json().unwrap_or(serde_json::Value::Null)))
        }
        Err(ureq::Error::Status(code, resp)) => {
            Ok((code, resp.into_json().unwrap_or(serde_json::Value::Null)))
        }
        Err(e) => Err(format!("{e}")),
    }
}

/// Validate that `base_url` resolves to a tinyweb box (`GET
/// /node/info` service + `GET /datasets`); returns the primary
/// founder pubkey hex (when founded) and the observed TLS pin.
fn founding_validate_box(
    base_url: &str,
) -> std::result::Result<(Option<String>, Option<String>), String> {
    let observed = std::sync::Arc::new(std::sync::Mutex::new(None));
    let agent = ureq::AgentBuilder::new()
        .timeout(std::time::Duration::from_secs(10))
        .tls_config(crate::tls_ureq::observed_client_config(std::sync::Arc::clone(&observed)))
        .build();
    let base = base_url.trim().trim_end_matches('/');
    let info: serde_json::Value = agent
        .get(&format!("{base}/node/info"))
        .call()
        .map_err(|e| format!("target /node/info: {e}"))?
        .into_json()
        .map_err(|e| format!("target /node/info bad JSON: {e}"))?;
    if info.get("service").and_then(|v| v.as_str()) != Some("tinyweb") {
        return Err("target /node/info is not a tinyweb box".to_string());
    }
    let datasets: serde_json::Value = agent
        .get(&format!("{base}/datasets"))
        .call()
        .map_err(|e| format!("target /datasets: {e}"))?
        .into_json()
        .map_err(|e| format!("target /datasets bad JSON: {e}"))?;
    let founder = datasets
        .as_array()
        .and_then(|rows| rows.first())
        .and_then(|row| row.get("founder_pubkey"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let pin = observed.lock().ok().and_then(|slot| slot.clone());
    Ok((founder, pin))
}

fn founding_reject(reason: &str) {
    eprintln!("api founding: rejected: {reason}");
}

/// `GET /neighborhood/members` — family-authorized callers list
/// this dataset's member households (both approvals per row).
/// Hood membership is family-level (William, Dec 14, 2026): the
/// caller is a member household's founder or a key in a member
/// family's stored roster; there are no hood users.
fn handle_neighborhood_members(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate(state, request) {
        Ok(k) => k,
        Err(r) => return r,
    };
    let store = crate::store::lock_store(&state.store);
    match neighborhood_members_json(&store, &requester) {
        Ok(body) => Response::json(200, body.to_string()),
        Err(e) => {
            neighborhood_reject(&format!("store error listing members: {e}"));
            Response::json_error(500, "Internal error")
        }
    }
}

/// The member families, and what `viewer` may do here.
fn neighborhood_members_json(
    store: &Store,
    viewer: &[u8; PUBKEY_SIZE],
) -> crate::store::Result<serde_json::Value> {
    let founder = store.membership().founder()?;
    let members: Vec<serde_json::Value> = store
        .neighborhood_members_list()?
        .iter()
        .map(|m| neighborhood_member_json(m, viewer, founder.as_ref()))
        .collect();
    let may_approve = crate::policy::neighborhood::approve_family(viewer, founder.as_ref());
    Ok(json!({
        "count": members.len(),
        "members": members,
        "capabilities": { "can_approve_families": crate::policy::allowed(may_approve) },
    }))
}

/// `POST /neighborhood/admit` — the neighborhood founder admits
/// a household. Body: `neighborhood_founder_pubkey`,
/// `household_founder_pubkey`, `household_name`, `admitted_at`,
/// `admit_signature` (all pubkeys/signatures hex). The signature
/// is the neighborhood founder member key over
/// `identity::neighborhood_admit_digest`; the signer must be
/// this dataset's founder. No TWREQUEST auth: the household
/// founder is not yet a member of this dataset, so both join
/// approvals travel as self-verifying member signatures.
fn handle_neighborhood_admit(state: &ApiState, request: &Request) -> Response {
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
    let Some(household_name) = body.get("household_name").and_then(|v| v.as_str()).map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) else {
        neighborhood_reject("admit missing household_name");
        return Response::json_error(400, "Missing or invalid household_name");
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
    if let Err(e) = crate::identity::verify_neighborhood_admit(&neighborhood_founder, &household_founder, &household_name, admitted_at, &admit_signature) {
        neighborhood_reject(&format!("admit signature rejected: {e}"));
        return Response::json_error(401, "Invalid admit signature");
    }
    let store = crate::store::lock_store(&state.store);
    match store.neighborhood_member_admit(&household_founder, &household_name, &neighborhood_founder, admitted_at, &admit_signature) {
        Ok(()) => member_row_response(&store, &household_founder, &neighborhood_founder),
        Err(e) => {
            neighborhood_reject(&format!("admit store error: {e}"));
            Response::json_error(500, "Internal error")
        }
    }
}

/// `POST /neighborhood/accept` — the household founder accepts
/// a pending admission. Body: `neighborhood_founder_pubkey`,
/// `household_founder_pubkey`, `household_name`, `accepted_at`,
/// `accept_signature` (hex). The signature is the household
/// founder member key over `identity::neighborhood_accept_digest`
/// and must match the pending admission's name and founder.
fn handle_neighborhood_accept(state: &ApiState, request: &Request) -> Response {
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
    // Optional founder-signed family roster, recorded as the
    // family's HOME in the hood store on acceptance.
    let family_roster = match parse_family_roster_body(&body, &household_founder) {
        Ok(roster) => roster,
        Err(r) => return r,
    };
    // Bootstrap TWREQUEST (optional): box-to-box forwarding sends
    // no auth headers and is authorized by the body signatures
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
    if let Err(e) = crate::identity::verify_neighborhood_accept(&neighborhood_founder, &household_founder, &household_name, accepted_at, &accept_signature) {
        neighborhood_reject(&format!("accept signature rejected: {e}"));
        return Response::json_error(401, "Invalid accept signature");
    }
    let store = crate::store::lock_store(&state.store);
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
    let pending = match store.neighborhood_member_get(&household_founder) {
        Ok(Some(row)) if row.status == "pending" => row,
        Ok(Some(_)) => {
            neighborhood_reject("accept on non-pending admission");
            return Response::json_error(409, "Household admission is not pending");
        }
        Ok(None) => {
            neighborhood_reject("accept without prior admission");
            return Response::json_error(404, "No pending admission for this household");
        }
        Err(e) => {
            neighborhood_reject(&format!("accept store error: {e}"));
            return Response::json_error(500, "Internal error");
        }
    };
    if pending.neighborhood_founder_pubkey != neighborhood_founder || pending.household_name != household_name {
        neighborhood_reject("accept does not match the pending admission");
        return Response::json_error(400, "Accept does not match the pending admission");
    }
    match store.neighborhood_member_accept(&household_founder, accepted_at, &accept_signature) {
        Ok(true) => {
            record_family_home(state, &store, &household_founder, &household_name, family_roster, accepted_at);
            member_row_response(&store, &household_founder, &household_founder)
        }
        Ok(false) => Response::json_error(409, "Household admission is not pending"),
        Err(e) => {
            neighborhood_reject(&format!("accept store error: {e}"));
            Response::json_error(500, "Internal error")
        }
    }
}

/// `POST /neighborhood/found` — an authenticated household
/// founder founds the neighborhood on this (neighborhood)
/// dataset: writes the signed clan-config and the founding
/// household's own active member row. Body:
/// `neighborhood_name`, `household_id` (must equal the
/// requester's member pubkey hex), `founding_household_name`,
/// `founded_at`, `signature` (over
/// `identity::clan_founding_digest`), `admit_signature`,
/// `accept_signature` (the P2 self-admission pair at
/// `founded_at`). Founding bootstrap: TWREQUEST signature only
/// (no `user_exists`/enrollment gate — the hood store starts
/// empty); the requester must be the hood dataset's founder, or
/// the primary dataset's founder on a fresh hood store.
fn handle_neighborhood_found(state: &ApiState, request: &Request) -> Response {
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
    let household_id = body
        .get("household_id")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| hex_encode(&requester));
    if household_id != hex_encode(&requester) {
        founding_reject("found household_id is not the founder's household id");
        return Response::json_error(400, "household_id must be the founding household id");
    }
    let founding_household_name = body
        .get("founding_household_name")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| neighborhood_name.clone());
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
    // Optional founder-signed family roster, recorded as the
    // founding family's HOME in the hood store.
    let family_roster = match parse_family_roster_body(&body, &requester) {
        Ok(roster) => roster,
        Err(r) => return r,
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
    let config = crate::store::ClanConfig {
        neighborhood_name: neighborhood_name.clone(),
        neighborhood_founder_pubkey: requester,
        household_id: household_id.clone(),
        founding_household_name: founding_household_name.clone(),
        founded_at,
        signature,
    };
    if !config.signature_valid() {
        founding_reject("founding signature rejected");
        return Response::json_error(401, "Invalid founding signature");
    }
    if crate::identity::verify_neighborhood_admit(&requester, &requester, &founding_household_name, founded_at, &admit_signature).is_err() {
        founding_reject("found admit signature rejected");
        return Response::json_error(401, "Invalid admit signature");
    }
    if crate::identity::verify_neighborhood_accept(&requester, &requester, &founding_household_name, founded_at, &accept_signature).is_err() {
        founding_reject("found accept signature rejected");
        return Response::json_error(401, "Invalid accept signature");
    }
    let store = crate::store::lock_store(&state.store);
    if let Some(existing) = store.clan_config_get() {
        if existing.neighborhood_founder_pubkey == requester
            && existing.neighborhood_name == neighborhood_name
        {
            record_family_home(state, &store, &requester, &founding_household_name, family_roster, founded_at);
            return match store.neighborhood_member_get(&requester) {
                Ok(Some(row)) => Response::json(
                    200,
                    json!({ "clan_config": existing.to_json_value(), "member": neighborhood_member_json(&row, &requester, Some(&requester)) }).to_string(),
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
        .neighborhood_member_admit(&requester, &founding_household_name, &requester, founded_at, &admit_signature)
        .is_err()
        || store
            .neighborhood_member_accept(&requester, founded_at, &accept_signature)
            .is_err()
    {
        return Response::json_error(500, "Store error");
    }
    record_family_home(state, &store, &requester, &founding_household_name, family_roster, founded_at);
    match store.neighborhood_member_get(&requester) {
        Ok(Some(row)) => Response::json(
            200,
            json!({ "clan_config": config.to_json_value(), "member": neighborhood_member_json(&row, &requester, Some(&requester)) }).to_string(),
        ),
        _ => Response::json_error(500, "Internal error"),
    }
}

/// `POST /neighborhood/roster` — a household founder pushes a
/// refreshed signed roster for their own family. Body:
/// `household_founder_pubkey`, `family_roster`
/// (`{member_pubkeys, updated_at, signature}`; signature by the
/// household founder over `identity::neighborhood_roster_digest`).
/// Same body-signature pattern as admit/accept (no TWREQUEST):
/// the signer must found an `active` member household, and a
/// roster not newer than the stored one is refused. This is the
/// roster-update path; found/accept record the initial roster.
fn handle_neighborhood_roster(state: &ApiState, request: &Request) -> Response {
    if !state.is_neighborhood {
        return Response::json_error(404, "Not Found in the neighborhood");
    }
    let Some(body) = json_body(request) else {
        neighborhood_reject("roster body is not valid JSON");
        return Response::json_error(400, "Invalid JSON body");
    };
    let Some(household_founder) = json_hex_32(&body, "household_founder_pubkey") else {
        neighborhood_reject("roster missing household_founder_pubkey");
        return Response::json_error(400, "Missing or invalid household_founder_pubkey");
    };
    let roster = match parse_family_roster_body(&body, &household_founder) {
        Ok(Some(roster)) => roster,
        Ok(None) => {
            neighborhood_reject("roster missing family_roster");
            return Response::json_error(400, "Missing or invalid family_roster");
        }
        Err(r) => return r,
    };
    let store = crate::store::lock_store(&state.store);
    match store.neighborhood_member_get(&household_founder) {
        Ok(Some(row)) if row.status == "active" => {}
        Ok(_) => {
            neighborhood_reject("roster push by a non-member household");
            return Response::json_error(403, "Only a member household founder may push a family roster");
        }
        Err(_) => return Response::json_error(500, "Internal error"),
    }
    if let Ok(Some(existing)) = store.neighborhood_family_roster_get(&household_founder) {
        if roster.updated_at <= existing.updated_at {
            neighborhood_reject("roster push is not newer than the stored roster");
            return Response::json_error(409, "Family roster is not newer than the stored roster");
        }
    }
    match store.neighborhood_family_roster_set(&roster) {
        Ok(()) => {
            let mut members = roster.member_pubkeys.clone();
            if !members.contains(&household_founder) {
                members.push(household_founder);
            }
            replicate_hood_family_devices_from_home(
                state,
                &store,
                &household_founder,
                &members,
                roster.updated_at,
            );
            Response::json(200, family_roster_json(&roster).to_string())
        }
        Err(e) => {
            neighborhood_reject(&format!("roster store error: {e}"));
            Response::json_error(500, "Internal error")
        }
    }
}

/// `GET /neighborhood/clan` — clan-config + member households
/// of this neighborhood dataset (family-authorized callers; see
/// `handle_neighborhood_members` for the gate).
fn handle_neighborhood_clan(state: &ApiState, request: &Request) -> Response {
    if !state.is_neighborhood {
        return Response::json_error(404, "Not Found in the neighborhood");
    }
    let requester = match authenticate(state, request) {
        Ok(k) => k,
        Err(r) => return r,
    };
    let store = crate::store::lock_store(&state.store);
    match neighborhood_members_json(&store, &requester) {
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
) -> crate::store::Result<Option<crate::store::HouseholdMemberRole>> {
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
    visit: &crate::store::NeighborhoodGuestVisit,
    key: &[u8; PUBKEY_SIZE],
) -> crate::store::Result<crate::policy::Verdict> {
    let in_family = hood_family_key(store, &visit.visitor_household_founder_pubkey, key)?
        && store.membership().is_member(key)?;
    Ok(crate::policy::neighborhood::end_visit(key, &visit.visitor_member_pubkey, in_family))
}

fn require_host_approver(
    state: &ApiState,
    store: &Store,
    visit: &crate::store::NeighborhoodGuestVisit,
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
fn handle_neighborhood_visit_knock(state: &ApiState, request: &Request) -> Response {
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
    let visit = crate::store::NeighborhoodGuestVisit {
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
        Ok(()) => visit_row_response(state, &store, &visit.visit_id, &signer),
        Err(e) => {
            neighborhood_reject(&format!("visit knock store error: {e}"));
            Response::json_error(500, "Internal error")
        }
    }
}

fn visit_lookup_for_host_action(
    state: &ApiState,
    request: &Request,
) -> Result<(crate::store::NeighborhoodGuestVisit, [u8; PUBKEY_SIZE], serde_json::Value), Response> {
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
fn handle_neighborhood_visit_admit(state: &ApiState, request: &Request) -> Response {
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
    let day_expiry = crate::store::guest_visit_day_expiry(server_admitted_at);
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
fn handle_neighborhood_visit_deny(state: &ApiState, request: &Request) -> Response {
    handle_neighborhood_visit_close_as(state, request, "denied")
}

/// `POST /neighborhood/visit/revoke` — a host approver revokes
/// a visit; the next guest request fails at once.
fn handle_neighborhood_visit_revoke(state: &ApiState, request: &Request) -> Response {
    handle_neighborhood_visit_close_as(state, request, "revoked")
}

/// `POST /neighborhood/visit/leave` — the guest (or their
/// sponsoring parent in the visitor family's roster) leaves.
fn handle_neighborhood_visit_leave(state: &ApiState, request: &Request) -> Response {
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
fn handle_neighborhood_visits(state: &ApiState, request: &Request) -> Response {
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
    // No already-tombstoned fast path: every call is
    // signature-verified first, then routed through the store
    // gate, whose idempotent arm completes any leftover
    // roster/visit/hood-user cleanup on a duplicate remove.
    let verified = if withdrawn {
        crate::identity::verify_neighborhood_withdraw(&neighborhood_founder, &household_founder, removed_at, signature)
    } else {
        crate::identity::verify_neighborhood_remove(&neighborhood_founder, &household_founder, removed_at, signature)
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
            // Removal drops the family's roster copy here too, so
            // it stops being advertised to peer boxes; peers drop
            // their copies when the tombstone replicates.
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
fn handle_neighborhood_remove(state: &ApiState, request: &Request) -> Response {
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
fn handle_neighborhood_withdraw(state: &ApiState, request: &Request) -> Response {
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
/// founding hood: deletes the still-`pending` admission of a
/// household whose founder declined, so nothing about that
/// family persists in the clan. Body: `invite_id`,
/// `neighborhood_founder_pubkey`, `household_founder_pubkey`,
/// `declined_at`, `signature` (household founder over
/// `identity::neighborhood_decline_digest`).
fn handle_neighborhood_decline(state: &ApiState, request: &Request) -> Response {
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
        Ok(Some(row)) if row.status != "pending" => {
            founding_reject("decline cleanup on a non-pending admission");
            Response::json_error(409, "Household admission is not pending")
        }
        Ok(_) => match store.neighborhood_member_delete_pending(&household_founder) {
            Ok(cleaned) => Response::json(
                200,
                json!({ "status": "declined", "cleaned": cleaned, "invite_id": invite_id }).to_string(),
            ),
            Err(_) => Response::json_error(500, "Internal error"),
        },
        Err(_) => Response::json_error(500, "Internal error"),
    }
}

fn frontdoor_refuse_neighborhood(state: &ApiState) -> Option<Response> {
    if state.is_neighborhood {
        return Some(Response::json_error(404, "Not Found in the neighborhood"));
    }
    None
}

/// The Front Door, both ways: only the family's founder speaks for it
/// in a neighborhood. Whether an invited family is let in is decided
/// on the neighborhood itself (`/neighborhood/admit`).
fn require_family_representative(
    state: &ApiState,
    request: &Request,
    context: &str,
) -> std::result::Result<[u8; PUBKEY_SIZE], Response> {
    let requester = authenticate_enrolled(state, request, context)?;
    let person = load_person(&crate::store::lock_store(&state.store), &requester)?;
    enforce(context, &requester, crate::policy::family::represent_in_neighborhoods(&person))?;
    Ok(requester)
}

/// `POST /neighborhood/invite` — the neighborhood founder
/// (Front Door, primary dataset) issues a family invitation,
/// reusing the remote-intro machinery (single-use, 24h,
/// sealed, word-key verifier, founder signature over
/// `identity::remote_invite_digest`). Body: `invite_id`,
/// `neighborhood_name`, `neighborhood_dataset`,
/// `neighborhood_household_id`, `founding_box_url`,
/// `target_box_url` (optional), `invited_household_founder_pubkey`
/// (optional; learned from the target box when omitted),
/// `invited_household_name`, `member_families`,
/// `expires_at`, `verifier_hash`, `sealed_payload`,
/// `signature`. With a target URL the box validates it
/// resolves to a tinyweb box and delivers box-to-box into
/// that box's founder inbox (`transport: "direct"`); without
/// one (or when delivery fails) the link + 3 words remain
/// the transport (`transport: "words"`).
///
/// Only the founder of the neighborhood the invite names may send it,
/// by that neighborhood's own record on this box.
fn handle_neighborhood_invite(
    state: &ApiState,
    request: &Request,
    on_box: Option<&DatasetRouter>,
) -> Response {
    if let Some(r) = frontdoor_refuse_neighborhood(state) {
        return r;
    }
    let requester = match require_family_representative(state, request, "neighborhood invite") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let Some(body) = json_body(request) else {
        founding_reject("invite body is not valid JSON");
        return Response::json_error(400, "Invalid JSON body");
    };
    if let Some(claimed) = body.get("neighborhood_founder_pubkey") {
        if json_hex_32(&body, "neighborhood_founder_pubkey") != Some(requester) {
            founding_reject("invite neighborhood founder is not the requester");
            return Response::json_error(403, "Only the neighborhood founder may issue a founding invite");
        }
        let _ = claimed;
    }
    let Some(mut invite) = parse_founding_payload(&body) else {
        founding_reject("invite payload malformed");
        return Response::json_error(400, "Missing or invalid invite fields");
    };
    let founder = match on_box.map(|b| b.neighborhood_founder(&invite.neighborhood_dataset)) {
        Some(Ok(founder)) => founder,
        None => None,
        Some(Err(e)) => {
            founding_reject(&format!("invite: store error reading the neighborhood's founder: {e}"));
            return Response::json_error(500, "Store error");
        }
    };
    let verdict = crate::policy::neighborhood::invite_family(&requester, founder.as_ref());
    if let Err(r) = enforce("neighborhood invite", &requester, verdict) {
        return r;
    }
    invite.neighborhood_founder_pubkey = requester;
    // A neighborhood is identified by its founder's household.
    if invite.neighborhood_household_id != hex_encode(&requester) {
        founding_reject("invite names another neighborhood's household id");
        return Response::json_error(400, "neighborhood_household_id is not this neighborhood's");
    }
    let now = now_epoch();
    if invite.expires_at <= now || invite.expires_at > now + REMOTE_INVITE_TTL_SECONDS + 60 {
        founding_reject("invite expires_at outside the 24 hour lifetime");
        return Response::json_error(400, "Invite expiry must be within 24 hours");
    }
    if !verify_founding_invite(&invite) {
        founding_reject("invite signature rejected");
        return Response::json_error(401, "Invalid invite signature");
    }
    // Box-URL addressing: validate the target resolves to a
    // tinyweb box and learn the invited founder when unknown.
    let mut target_pin: Option<String> = None;
    if !invite.target_box_url.is_empty() {
        match founding_validate_box(&invite.target_box_url) {
            Ok((founder_hex, pin)) => {
                target_pin = pin;
                if invite.invited_household_founder_pubkey.is_none() {
                    invite.invited_household_founder_pubkey =
                        founder_hex.and_then(|h| hex_decode_32(&h));
                }
            }
            Err(e) => {
                founding_reject(&format!("invite target validation failed: {e}"));
                return Response::json_error(400, "target_box_url does not resolve to a tinyweb box");
            }
        }
    }
    invite.direction = "outgoing".to_string();
    invite.status = "pending".to_string();
    invite.transport = "words".to_string();
    invite.created_at = now;
    invite.founding_tls_cert_sha256 = state.tls_cert_sha256.clone();
    {
        let store = crate::store::lock_store(&state.store);
        if store.founding_invite_get(&invite.invite_id).ok().flatten().is_some() {
            founding_reject("invite invite_id already exists");
            return Response::json_error(409, "Invite already exists");
        }
        if store.founding_invite_create(&invite).is_err() {
            return Response::json_error(500, "Store error");
        }
    }
    // Direct box-to-box delivery into the target founder inbox.
    let mut delivered = false;
    if !invite.target_box_url.is_empty() {
        let mut payload = founding_invite_json(&invite);
        payload["verifier_hash"] = json!(hex_encode(&invite.verifier_hash));
        payload["transport"] = json!("direct");
        let url = format!("{}/frontdoor/inbox/deliver", invite.target_box_url);
        match founding_post_json(&url, &payload, target_pin.as_deref()) {
            Ok((200, _)) => {
                delivered = true;
                let store = crate::store::lock_store(&state.store);
                let _ = store.founding_invite_mark_delivered(&invite.invite_id);
                invite.transport = "direct".to_string();
                invite.status = "delivered".to_string();
            }
            Ok((code, resp)) => {
                founding_reject(&format!("invite direct delivery refused {code}: {resp}"));
            }
            Err(e) => {
                founding_reject(&format!("invite direct delivery failed: {e}"));
            }
        }
    }
    let mut out = founding_invite_json(&invite);
    out["delivered"] = json!(delivered);
    Response::json(200, out.to_string())
}

/// `POST /frontdoor/inbox/deliver` — box-to-box delivery of a
/// founding invitation into this box's founder inbox.
/// Unauthenticated: the payload is self-verifying (issuer
/// signature over the remote-intro digest). Body is the full
/// invitation payload (see `parse_founding_payload`).
fn handle_frontdoor_deliver(state: &ApiState, request: &Request) -> Response {
    if let Some(r) = frontdoor_refuse_neighborhood(state) {
        return r;
    }
    let Some(body) = json_body(request) else {
        founding_reject("deliver body is not valid JSON");
        return Response::json_error(400, "Invalid JSON body");
    };
    let Some(mut invite) = parse_founding_payload(&body) else {
        founding_reject("deliver payload malformed");
        return Response::json_error(400, "Missing or invalid invite fields");
    };
    let now = now_epoch();
    if invite.expires_at <= now {
        founding_reject("deliver of an expired invite");
        return Response::json_error(400, "Invite expired");
    }
    if !verify_founding_invite(&invite) {
        founding_reject("deliver signature rejected");
        return Response::json_error(401, "Invalid invite signature");
    }
    invite.direction = "incoming".to_string();
    invite.status = "delivered".to_string();
    if invite.transport != "direct" {
        invite.transport = "direct".to_string();
    }
    invite.created_at = now;
    let store = crate::store::lock_store(&state.store);
    match store.founding_invite_get(&invite.invite_id) {
        Ok(Some(existing)) => {
            if existing.direction == "incoming"
                && (existing.status == "pending" || existing.status == "delivered")
            {
                return Response::json(200, founding_invite_json(&existing).to_string());
            }
            founding_reject("deliver over a resolved invite");
            Response::json_error(409, "Invite already resolved")
        }
        Ok(None) => match store.founding_invite_create(&invite) {
            Ok(()) => Response::json(200, founding_invite_json(&invite).to_string()),
            Err(_) => Response::json_error(500, "Store error"),
        },
        Err(_) => Response::json_error(500, "Store error"),
    }
}

/// `POST /frontdoor/inbox/redeem` — the link + 3 words
/// fallback: redeeming delivers the invitation INTO this
/// box's founder inbox. Body is the invitation payload plus
/// `word_key` (64 hex, from `identity::remote_invite_word_key`).
/// Wrong words count toward burning after
/// `REMOTE_INVITE_MAX_FAILED_ATTEMPTS`, as in remote-intro.
fn handle_frontdoor_redeem(state: &ApiState, request: &Request) -> Response {
    if let Some(r) = frontdoor_refuse_neighborhood(state) {
        return r;
    }
    let Some(body) = json_body(request) else {
        founding_reject("redeem body is not valid JSON");
        return Response::json_error(400, "Invalid JSON body");
    };
    let Some(mut invite) = parse_founding_payload(&body) else {
        founding_reject("redeem payload malformed");
        return Response::json_error(400, "Missing or invalid invite fields");
    };
    let Some(word_key) = body
        .get("word_key")
        .and_then(|v| v.as_str())
        .and_then(hex_decode)
        .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
    else {
        founding_reject("redeem missing word_key");
        return Response::json_error(400, "Missing or invalid word_key");
    };
    if !verify_founding_invite(&invite) {
        founding_reject("redeem signature rejected");
        return Response::json_error(401, "Invalid invite signature");
    }
    let now = now_epoch();
    if invite.expires_at <= now {
        founding_reject("redeem of an expired invite");
        return Response::json_error(400, "Invite expired");
    }
    let store = crate::store::lock_store(&state.store);
    let existing = store.founding_invite_get(&invite.invite_id).ok().flatten();
    if let Some(row) = &existing {
        if row.direction != "incoming" {
            founding_reject("redeem of a non-incoming invite");
            return Response::json_error(400, "Invite is not redeemable here");
        }
        match row.status.as_str() {
            "burned" => {
                founding_reject("redeem of a burned invite");
                return Response::json_error(400, "Invite burned after too many failed attempts; ask the founder to reissue");
            }
            "accepted" | "declined" | "expired" | "cancelled" => {
                founding_reject("redeem of a resolved invite");
                return Response::json_error(400, "Invite already resolved");
            }
            _ => {}
        }
        if row.verifier_hash != invite.verifier_hash {
            founding_reject("redeem verifier does not match the delivered invite");
            return Response::json_error(400, "Invite payload does not match the delivered invite");
        }
        invite = row.clone();
    }
    if crate::identity::remote_invite_verifier_hash(&word_key) != invite.verifier_hash {
        if existing.is_none() {
            // First sight of this invite on this box: keep only
            // the husk needed to count (and burn) attempts.
            invite.direction = "incoming".to_string();
            invite.status = "pending".to_string();
            invite.transport = "words".to_string();
            invite.created_at = now;
            if store.founding_invite_create(&invite).is_err() {
                return Response::json_error(500, "Store error");
            }
        }
        return match store.founding_invite_record_failed_attempt(&invite.invite_id, REMOTE_INVITE_MAX_FAILED_ATTEMPTS) {
            Ok((_count, true)) => {
                founding_reject("redeem wrong words: invite burned");
                Response::json_error(401, "Wrong invite words. This invite has been burned after 5 failed attempts; ask the founder to reissue.")
            }
            Ok((count, false)) => {
                founding_reject(&format!("redeem wrong words (attempt {count})"));
                Response::json_error(401, &format!("Wrong invite words (failed attempt {count} of {REMOTE_INVITE_MAX_FAILED_ATTEMPTS})."))
            }
            Err(_) => Response::json_error(500, "Internal error"),
        };
    }
    if existing.is_none() {
        invite.direction = "incoming".to_string();
        invite.status = "pending".to_string();
        invite.transport = "words".to_string();
        invite.created_at = now;
        if store.founding_invite_create(&invite).is_err() {
            return Response::json_error(500, "Store error");
        }
    } else if let Some(row) = store.founding_invite_get(&invite.invite_id).ok().flatten() {
        invite = row;
    }
    let mut out = founding_invite_json(&invite);
    out["in_inbox"] = json!(true);
    Response::json(200, out.to_string())
}

/// `GET /frontdoor/inbox` — the Front Door requests inbox:
/// incoming invitations and the state of invitations this
/// founder has sent. Founders only.
fn handle_frontdoor_inbox(state: &ApiState, request: &Request) -> Response {
    if let Some(r) = frontdoor_refuse_neighborhood(state) {
        return r;
    }
    if let Err(r) = require_family_representative(state, request, "frontdoor inbox") {
        return r;
    }
    let now = now_epoch();
    let store = crate::store::lock_store(&state.store);
    let rows = match store.founding_invites_list() {
        Ok(rows) => rows,
        Err(_) => return Response::json_error(500, "Store error"),
    };
    let mut incoming = Vec::new();
    let mut outgoing = Vec::new();
    for row in &rows {
        let mut row = row.clone();
        if (row.status == "pending" || row.status == "delivered") && now >= row.expires_at {
            let _ = store.founding_invite_set_status(&row.invite_id, "expired", Some(now));
            row.status = "expired".to_string();
            row.resolved_at = Some(now);
        }
        if row.direction == "incoming" {
            incoming.push(founding_invite_json(&row));
        } else {
            outgoing.push(founding_invite_json(&row));
        }
    }
    Response::json(
        200,
        json!({ "incoming": incoming, "outgoing": outgoing }).to_string(),
    )
}

/// `POST /frontdoor/inbox/accept` — the invited household's
/// founder buys in from the inbox. Body: `invite_id`,
/// `accepted_at`, `accept_signature` (household founder over
/// `identity::neighborhood_accept_digest`). The box forwards
/// the acceptance to the founding box's hood
/// (`POST /d/<dataset>/neighborhood/accept`, the P2/P3
/// precedent) and marks the invite accepted only when the
/// founding box records it.
fn handle_frontdoor_accept(state: &ApiState, request: &Request) -> Response {
    if let Some(r) = frontdoor_refuse_neighborhood(state) {
        return r;
    }
    let requester = match require_family_representative(state, request, "frontdoor accept") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let Some(body) = json_body(request) else {
        founding_reject("accept body is not valid JSON");
        return Response::json_error(400, "Invalid JSON body");
    };
    let Some(invite_id) = body
        .get("invite_id")
        .and_then(|v| v.as_str())
        .filter(|s| is_valid_invite_id(s))
    else {
        founding_reject("accept missing invite_id");
        return Response::json_error(400, "Missing or invalid invite_id");
    };
    let invite_id = invite_id.to_string();
    let Some(accepted_at) = body.get("accepted_at").and_then(|v| v.as_u64()) else {
        founding_reject("accept missing accepted_at");
        return Response::json_error(400, "Missing or invalid accepted_at");
    };
    let Some(accept_signature) = body
        .get("accept_signature")
        .and_then(|v| v.as_str())
        .and_then(hex_decode)
        .filter(|b| b.len() == 64)
    else {
        founding_reject("accept missing accept_signature");
        return Response::json_error(400, "Missing or invalid accept_signature");
    };
    let invite = {
        let store = crate::store::lock_store(&state.store);
        match store.founding_invite_get(&invite_id) {
            Ok(Some(row)) if row.direction == "incoming" => row,
            Ok(_) => {
                founding_reject("accept of an unknown or non-incoming invite");
                return Response::json_error(404, "No incoming invite with that id");
            }
            Err(_) => return Response::json_error(500, "Store error"),
        }
    };
    if invite.status != "pending" && invite.status != "delivered" {
        founding_reject("accept of a resolved invite");
        return Response::json_error(409, "Invite is not pending");
    }
    if now_epoch() >= invite.expires_at {
        founding_reject("accept of an expired invite");
        return Response::json_error(400, "Invite expired");
    }
    if let Some(invited) = invite.invited_household_founder_pubkey {
        if invited != requester {
            founding_reject("accept by a founder the invite does not name");
            return Response::json_error(403, "This invitation names a different household");
        }
    }
    if invite.invited_household_name.is_empty() {
        founding_reject("accept of an invite that names no household");
        return Response::json_error(400, "Invite does not name this household");
    }
    if crate::identity::verify_neighborhood_accept(
        &invite.neighborhood_founder_pubkey,
        &requester,
        &invite.invited_household_name,
        accepted_at,
        &accept_signature,
    )
    .is_err()
    {
        founding_reject("accept signature rejected");
        return Response::json_error(401, "Invalid accept signature");
    }
    if invite.founding_box_url.is_empty() {
        founding_reject("accept without a founding box URL");
        return Response::json_error(502, "Founding box unreachable (no founding_box_url); submit the accept signature to the founding box directly");
    }
    let mut accept_body = json!({
        "neighborhood_founder_pubkey": hex_encode(&invite.neighborhood_founder_pubkey),
        "household_founder_pubkey": hex_encode(&requester),
        "household_name": invite.invited_household_name,
        "accepted_at": accepted_at,
        "accept_signature": hex_encode(&accept_signature),
    });
    // Forward a founder-signed family roster when the client
    // supplied one, so the founding hood records the family's
    // HOME (its member roster), not a hood user.
    if let Some(roster) = body.get("family_roster") {
        accept_body["family_roster"] = roster.clone();
    }
    let url = format!(
        "{}/d/{}/neighborhood/accept",
        invite.founding_box_url, invite.neighborhood_dataset
    );
    let member = match founding_post_json(&url, &accept_body, invite.founding_tls_cert_sha256.as_deref()) {
        Ok((200, member)) => member,
        Ok((code, resp)) => {
            founding_reject(&format!("accept forwarding refused {code}: {resp}"));
            return Response::json_error(502, "Founding box refused the acceptance");
        }
        Err(e) => {
            founding_reject(&format!("accept forwarding failed: {e}"));
            return Response::json_error(502, "Founding box unreachable; try again when it is reachable");
        }
    };
    {
        let store = crate::store::lock_store(&state.store);
        let _ = store.founding_invite_set_status(&invite_id, "accepted", Some(accepted_at));
    }
    Response::json(
        200,
        json!({ "status": "accepted", "invite_id": invite_id, "member": member }).to_string(),
    )
}

/// `POST /frontdoor/inbox/decline` — the invited household's
/// founder declines from the inbox: the invite is burned
/// locally and the founding box is told to delete the pending
/// admission and mark its outgoing invite declined (both
/// best-effort and logged; the local decline always stands).
/// Body: `invite_id`, `declined_at`, `signature` (household
/// founder over `identity::neighborhood_decline_digest`).
fn handle_frontdoor_decline(state: &ApiState, request: &Request) -> Response {
    if let Some(r) = frontdoor_refuse_neighborhood(state) {
        return r;
    }
    let requester = match require_family_representative(state, request, "frontdoor decline") {
        Ok(k) => k,
        Err(r) => return r,
    };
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
    let invite = {
        let store = crate::store::lock_store(&state.store);
        match store.founding_invite_get(&invite_id) {
            Ok(Some(row)) if row.direction == "incoming" => row,
            Ok(_) => {
                founding_reject("decline of an unknown or non-incoming invite");
                return Response::json_error(404, "No incoming invite with that id");
            }
            Err(_) => return Response::json_error(500, "Store error"),
        }
    };
    if invite.status != "pending" && invite.status != "delivered" {
        founding_reject("decline of a resolved invite");
        return Response::json_error(409, "Invite is not pending");
    }
    if crate::identity::verify_neighborhood_decline(
        &invite.neighborhood_founder_pubkey,
        &requester,
        &invite_id,
        declined_at,
        &signature,
    )
    .is_err()
    {
        founding_reject("decline signature rejected");
        return Response::json_error(401, "Invalid decline signature");
    }
    {
        let store = crate::store::lock_store(&state.store);
        let _ = store.founding_invite_set_status(&invite_id, "declined", Some(declined_at));
    }
    // Best-effort founding-box cleanup (hood pending admission
    // + the founder's outgoing sent-state).
    let mut hood_cleaned: Option<bool> = None;
    let mut inbox_marked: Option<bool> = None;
    if !invite.founding_box_url.is_empty() {
        let hood_body = json!({
            "invite_id": invite_id,
            "neighborhood_founder_pubkey": hex_encode(&invite.neighborhood_founder_pubkey),
            "household_founder_pubkey": hex_encode(&requester),
            "declined_at": declined_at,
            "signature": hex_encode(&signature),
        });
        let hood_url = format!(
            "{}/d/{}/neighborhood/decline",
            invite.founding_box_url, invite.neighborhood_dataset
        );
        match founding_post_json(&hood_url, &hood_body, invite.founding_tls_cert_sha256.as_deref()) {
            Ok((200, resp)) => {
                hood_cleaned = resp.get("cleaned").and_then(|v| v.as_bool());
            }
            Ok((code, resp)) => {
                founding_reject(&format!("decline hood cleanup refused {code}: {resp}"));
            }
            Err(e) => {
                founding_reject(&format!("decline hood cleanup failed: {e}"));
            }
        }
        let inbox_url = format!("{}/frontdoor/inbox/declined", invite.founding_box_url);
        match founding_post_json(&inbox_url, &hood_body, invite.founding_tls_cert_sha256.as_deref()) {
            Ok((200, _)) => inbox_marked = Some(true),
            Ok((code, resp)) => {
                founding_reject(&format!("decline inbox marking refused {code}: {resp}"));
                inbox_marked = Some(false);
            }
            Err(e) => {
                founding_reject(&format!("decline inbox marking failed: {e}"));
                inbox_marked = Some(false);
            }
        }
    }
    Response::json(
        200,
        json!({
            "status": "declined",
            "invite_id": invite_id,
            "cleanup": { "hood_pending_deleted": hood_cleaned, "founder_inbox_marked": inbox_marked },
        })
        .to_string(),
    )
}

/// `POST /frontdoor/inbox/declined` — the founding box learns
/// (signature-verified) that an invited founder declined, and
/// marks its outgoing invite declined. Body: `invite_id`,
/// `neighborhood_founder_pubkey`, `household_founder_pubkey`,
/// `declined_at`, `signature`.
fn handle_frontdoor_declined(state: &ApiState, request: &Request) -> Response {
    if let Some(r) = frontdoor_refuse_neighborhood(state) {
        return r;
    }
    let Some(body) = json_body(request) else {
        founding_reject("declined body is not valid JSON");
        return Response::json_error(400, "Invalid JSON body");
    };
    let Some(invite_id) = body
        .get("invite_id")
        .and_then(|v| v.as_str())
        .filter(|s| is_valid_invite_id(s))
    else {
        founding_reject("declined missing invite_id");
        return Response::json_error(400, "Missing or invalid invite_id");
    };
    let invite_id = invite_id.to_string();
    let Some(neighborhood_founder) = json_hex_32(&body, "neighborhood_founder_pubkey") else {
        founding_reject("declined missing neighborhood_founder_pubkey");
        return Response::json_error(400, "Missing or invalid neighborhood_founder_pubkey");
    };
    let Some(household_founder) = json_hex_32(&body, "household_founder_pubkey") else {
        founding_reject("declined missing household_founder_pubkey");
        return Response::json_error(400, "Missing or invalid household_founder_pubkey");
    };
    let Some(declined_at) = body.get("declined_at").and_then(|v| v.as_u64()) else {
        founding_reject("declined missing declined_at");
        return Response::json_error(400, "Missing or invalid declined_at");
    };
    let Some(signature) = body
        .get("signature")
        .and_then(|v| v.as_str())
        .and_then(hex_decode)
        .filter(|b| b.len() == 64)
    else {
        founding_reject("declined missing signature");
        return Response::json_error(400, "Missing or invalid signature");
    };
    let store = crate::store::lock_store(&state.store);
    let row = match store.founding_invite_get(&invite_id) {
        Ok(Some(row)) if row.direction == "outgoing" => row,
        Ok(_) => {
            founding_reject("declined for an unknown or non-outgoing invite");
            return Response::json_error(404, "No outgoing invite with that id");
        }
        Err(_) => return Response::json_error(500, "Store error"),
    };
    if row.neighborhood_founder_pubkey != neighborhood_founder {
        founding_reject("declined neighborhood founder mismatch");
        return Response::json_error(400, "neighborhood_founder_pubkey does not match the invite");
    }
    if let Some(invited) = row.invited_household_founder_pubkey {
        if invited != household_founder {
            founding_reject("declined household founder mismatch");
            return Response::json_error(400, "household_founder_pubkey does not match the invite");
        }
    }
    if crate::identity::verify_neighborhood_decline(&neighborhood_founder, &household_founder, &invite_id, declined_at, &signature).is_err() {
        founding_reject("declined signature rejected");
        return Response::json_error(401, "Invalid decline signature");
    }
    match store.founding_invite_set_status(&invite_id, "declined", Some(declined_at)) {
        Ok(_) => Response::json(
            200,
            json!({ "status": "declined", "invite_id": invite_id }).to_string(),
        ),
        Err(_) => Response::json_error(500, "Store error"),
    }
}

/// `GET /sync/fingerprint` — this box's household fingerprint:
/// per content type, how many signed records the box holds
/// and a hash of their signing digests. A peer box compares
/// it against its own to learn whether the two boxes hold
/// the same household (see crate::sync). Enrolled auth for
/// now; box-to-box pairing takes over when the second-box
/// rig lands (sync-plan.md).
/// `GET /sync/roster` — this box's signed household roster
/// (users, devices, sender-trust keys) for peer failover sync.
fn handle_sync_roster(state: &ApiState, request: &Request) -> Response {
    if let Err(r) = authenticate_sync(state, request) {
        return r;
    }
    let Ok(pubkey) = crate::keystore::keystore_get_public_key() else {
        return Response::json_error(500, "Node key unavailable");
    };
    let Ok(secret) = crate::keystore::keystore_get_private_key() else {
        return Response::json_error(500, "Node key unavailable");
    };
    let Ok(signing_key) = ed25519_dalek::SigningKey::from_keypair_bytes(&secret) else {
        return Response::json_error(500, "Node key invalid");
    };
    let issued_at = crate::sync::now_unix();
    let snapshot = {
        let store = crate::store::lock_store(&state.store);
        crate::sync::roster_snapshot_response_json(&store, &pubkey, &signing_key, issued_at)
    };
    match snapshot {
        Ok(body) => match serde_json::to_vec(&body) {
            Ok(wire) => Response::json(
                200,
                String::from_utf8(wire).unwrap_or_else(|_| body.to_string()),
            ),
            Err(_) => Response::json_error(500, "Store error"),
        },
        Err(_) => Response::json_error(500, "Store error"),
    }
}

fn handle_sync_fingerprint(state: &ApiState, request: &Request) -> Response {
    if let Err(r) = authenticate_sync(state, request) {
        return r;
    }
    let fingerprint = {
        let store = crate::store::lock_store(&state.store);
        crate::sync::household_fingerprint(&store)
    };
    match fingerprint {
        Ok(types) => Response::json(
            200,
            crate::sync::fingerprint_response_json(&types).to_string(),
        ),
        Err(_) => Response::json_error(500, "Store error"),
    }
}

/// `POST /sync/checkin` — the body is a peer box's
/// fingerprint (the shape `GET /sync/fingerprint` returns);
/// the reply says, per content type, whether the two boxes
/// agree and which side is ahead when they don't. No records
/// move; this is the cheap drift check before any catch-up.
fn handle_sync_checkin(state: &ApiState, request: &Request) -> Response {
    if let Err(r) = authenticate_sync(state, request) {
        return r;
    }
    let Some(remote) = parse_sync_fingerprint(&request.body) else {
        sync_reject("checkin", "body is not a valid fingerprint");
        return Response::json_error(400, "Invalid fingerprint");
    };
    let local = {
        let store = crate::store::lock_store(&state.store);
        crate::sync::household_fingerprint(&store)
    };
    match local {
        Ok(local) => {
            let comparison = crate::sync::compare(&local, &remote);
            let types: Vec<serde_json::Value> = comparison
                .iter()
                .map(|c| {
                    json!({
                        "content_type": c.content_type,
                        "local_count": c.local_count,
                        "remote_count": c.remote_count,
                        "state": c.state.as_str(),
                    })
                })
                .collect();
            Response::json(
                200,
                json!({ "in_sync": crate::sync::all_in_sync(&comparison), "types": types })
                    .to_string(),
            )
        }
        Err(_) => Response::json_error(500, "Store error"),
    }
}


/// `GET /sync/digests` — every envelope signing digest this
/// box holds, with content types: the digest-level exchange
/// a peer uses to compute exactly which records it lacks
/// (crate::sync::missing). Small by design — a digest per
/// record, no content.
/// `GET /sync/blob-fingerprint` — this box's blob-set
/// fingerprint (count + hash of the content-hash ids its
/// blob directory holds).
fn handle_sync_blob_fingerprint(state: &ApiState, request: &Request) -> Response {
    if let Err(r) = authenticate_sync(state, request) {
        return r;
    }
    let blobs = crate::sync::DirBlobStore {
        dir: state.blob_dir.clone(),
    };
    let ids = {
        let store = crate::store::lock_store(&state.store);
        crate::sync::servable_blob_ids(&store, &blobs)
    };
    match ids {
        Ok(ids) => Response::json(
            200,
            crate::sync::blob_fingerprint_response_json(&crate::sync::blob_fingerprint(&ids))
                .to_string(),
        ),
        Err(_) => Response::json_error(500, "Store error"),
    }
}

/// `GET /sync/blob-ids` — every blob id this box holds.
fn handle_sync_blob_ids(state: &ApiState, request: &Request) -> Response {
    if let Err(r) = authenticate_sync(state, request) {
        return r;
    }
    let blobs = crate::sync::DirBlobStore {
        dir: state.blob_dir.clone(),
    };
    let ids = {
        let store = crate::store::lock_store(&state.store);
        crate::sync::servable_blob_ids(&store, &blobs)
    };
    match ids {
        Ok(ids) => Response::json(
            200,
            crate::sync::blob_ids_response_json(&ids).to_string(),
        ),
        Err(_) => Response::json_error(500, "Store error"),
    }
}

/// `GET /sync/blob?id=<hex>` — one blob's ciphertext, raw.
/// The id is the SHA-256 of the bytes, so the receiving box
/// verifies the transfer by hashing what arrived. Any blob
/// whose bytes this box holds is served: household state
/// (announcements, tombstones) travels as records, and the
/// receiving box's own sweep applies it there.
fn handle_sync_blob(state: &ApiState, request: &Request) -> Response {
    if let Err(r) = authenticate_sync(state, request) {
        return r;
    }
    let Some(blob_id) = request.query_var("id").and_then(|v| hex_decode_32(&v)) else {
        return Response::json_error(400, "Missing or invalid id");
    };
    let announced_size = {
        let store = crate::store::lock_store(&state.store);
        match store.blob_get(&blob_id) {
            Ok(Some(row)) if !row.deleted => row.size,
            Ok(Some(_)) | Ok(None) => return Response::json_error(404, "Blob not found"),
            Err(_) => return Response::json_error(500, "Store error"),
        }
    };
    match crate::blobs::blob_read_bytes_capped(&state.blob_dir, &blob_id, announced_size) {
        Ok(Some(bytes)) => blob_bytes_response(bytes, "application/octet-stream", None),
        Ok(None) => Response::json_error(404, "Blob not found"),
        Err(_) => Response::json_error(500, "Blob storage failed"),
    }
}

/// `GET /sync/status` — what this box holds and, per known
/// peer box, whether it is paired and what the last sync
/// round with it did. For the app's Settings display
/// (utility room); enrolled devices only.
fn handle_sync_status(state: &ApiState, request: &Request) -> Response {
    if let Err(r) = authenticate_enrolled(state, request, "sync status") {
        return r;
    }
    let (peers, own_records) = {
        let store = crate::store::lock_store(&state.store);
        let own_records = match store.gossip_store_envelope_digests() {
            Ok(d) => d.len() as u64,
            Err(_) => return Response::json_error(500, "Store error"),
        };
        let peers = match store.gossip_peers_fetch_all() {
            Ok(peers) => peers
                .iter()
                .map(|p| {
                    let trusted = if p.node_pubkey.iter().all(|b| *b == 0) {
                        false
                    } else {
                        store.node_trust_is_trusted(&p.node_pubkey).unwrap_or(false)
                    };
                    (p.hostname.clone(), p.api_port, trusted)
                })
                .collect::<Vec<_>>(),
            Err(_) => return Response::json_error(500, "Store error"),
        };
        (peers, own_records)
    };
    let blobs = crate::sync::DirBlobStore {
        dir: state.blob_dir.clone(),
    };
    let own_blobs = match blobs.ids() {
        Ok(ids) => ids.len() as u64,
        Err(_) => return Response::json_error(500, "Store error"),
    };
    Response::json(
        200,
        crate::sync::sync_status_response_json(
            &peers,
            &crate::sync::peer_sync_statuses(),
            own_records,
            own_blobs,
        )
        .to_string(),
    )
}

fn handle_sync_digests(state: &ApiState, request: &Request) -> Response {
    if let Err(r) = authenticate_sync(state, request) {
        return r;
    }
    let digests = {
        let store = crate::store::lock_store(&state.store);
        store.gossip_store_envelope_digests()
    };
    match digests {
        Ok(mut digests) => {
            if digests.len() > crate::sync::SYNC_DIGESTS_MAX {
                eprintln!(
                    "sync digests: capping response at {} (store holds {})",
                    crate::sync::SYNC_DIGESTS_MAX,
                    digests.len()
                );
                digests.truncate(crate::sync::SYNC_DIGESTS_MAX);
            }
            Response::json(
                200,
                crate::sync::digests_response_json(&digests).to_string(),
            )
        }
        Err(_) => Response::json_error(500, "Store error"),
    }
}

/// `POST /sync/pull` — the body names the records a peer
/// computed it lacks (`{"digests":["<64 hex>", ...]}`); the
/// reply carries the full envelopes held (hex prost bytes,
/// the /content/recent shape) plus the digests this box does
/// NOT hold, so the peer knows its pull came back short.
/// Batches are capped (crate::sync::PULL_BATCH): a box far
/// behind pulls batch after batch, and an interrupted pull
/// loses nothing — the next check-in re-computes the rest.
fn handle_sync_pull(state: &ApiState, request: &Request) -> Response {
    if let Err(r) = authenticate_sync(state, request) {
        return r;
    }
    if request.body.len() > MAX_BODY_BYTES {
        sync_reject("pull", "body too large");
        return Response::json_error(413, "Body too large");
    }
    let Some(wanted) = parse_sync_pull_body(&request.body) else {
        sync_reject("pull", "body is not a valid digest list");
        return Response::json_error(400, "Invalid digest list");
    };
    if wanted.len() > crate::sync::PULL_BATCH {
        sync_reject("pull", "batch too large");
        return Response::json_error(400, "Batch too large");
    }
    let found = {
        let store = crate::store::lock_store(&state.store);
        crate::sync::pull_response_json(&store, &wanted)
    };
    match found {
        Ok(value) => Response::json(200, value.to_string()),
        Err(_) => Response::json_error(500, "Store error"),
    }
}

/// `GET /sync/message-digests` — every chat message digest
/// this box holds (the message catch-up exchange).
fn handle_sync_message_digests(state: &ApiState, request: &Request) -> Response {
    if let Err(r) = authenticate_sync(state, request) {
        return r;
    }
    let digests = {
        let store = crate::store::lock_store(&state.store);
        store.message_store_all_digests()
    };
    match digests {
        Ok(mut digests) => {
            if digests.len() > crate::sync::SYNC_DIGESTS_MAX {
                eprintln!(
                    "sync message digests: capping response at {} (store holds {})",
                    crate::sync::SYNC_DIGESTS_MAX,
                    digests.len()
                );
                digests.truncate(crate::sync::SYNC_DIGESTS_MAX);
            }
            Response::json(
                200,
                crate::sync::message_digests_response_json(&digests).to_string(),
            )
        }
        Err(_) => Response::json_error(500, "Store error"),
    }
}

/// `POST /sync/message-pull` — serve the chat messages a peer
/// lacks, by digest (batches capped at PULL_BATCH).
fn handle_sync_message_pull(state: &ApiState, request: &Request) -> Response {
    if let Err(r) = authenticate_sync(state, request) {
        return r;
    }
    if request.body.len() > MAX_BODY_BYTES {
        sync_reject("message pull", "body too large");
        return Response::json_error(413, "Body too large");
    }
    let Some(wanted) = parse_sync_pull_body(&request.body) else {
        sync_reject("message pull", "body is not a valid digest list");
        return Response::json_error(400, "Invalid digest list");
    };
    if wanted.len() > crate::sync::PULL_BATCH {
        sync_reject("message pull", "batch too large");
        return Response::json_error(400, "Batch too large");
    }
    let found = {
        let store = crate::store::lock_store(&state.store);
        crate::sync::message_pull_response_json(&store, &wanted)
    };
    match found {
        Ok(value) => Response::json(200, value.to_string()),
        Err(_) => Response::json_error(500, "Store error"),
    }
}

/// Parse a pull body of the shape `{"digests":["<64 hex>", ...]}`.
fn parse_sync_pull_body(body: &[u8]) -> Option<Vec<[u8; 32]>> {
    let value: serde_json::Value = serde_json::from_slice(body).ok()?;
    let entries = value.get("digests")?.as_array()?;
    let mut out = Vec::new();
    for entry in entries {
        out.push(entry.as_str().and_then(hex_decode_32)?);
    }
    Some(out)
}

/// Parse a fingerprint body of the shape
/// `{"types":[{"content_type":162,"count":3,"hash":"<64 hex>"}]}`.
fn parse_sync_fingerprint(body: &[u8]) -> Option<Vec<crate::sync::TypeFingerprint>> {
    let value: serde_json::Value = serde_json::from_slice(body).ok()?;
    crate::sync::parse_fingerprint_response(&value)
}

fn photowall_reject(context: &str, reason: &str) {
    eprintln!("api photo-comments: rejected {context}: {reason}");
}

fn rsvp_reject(context: &str, reason: &str) {
    eprintln!("api events/rsvps: rejected {context}: {reason}");
}

fn lobby_reject(context: &str, reason: &str) {
    eprintln!("api lobby: rejected {context}: {reason}");
}

fn intercom_reject(context: &str, reason: &str) {
    eprintln!("api announcements: rejected {context}: {reason}");
}

fn chores_reject(context: &str, reason: &str) {
    eprintln!("api chores: rejected {context}: {reason}");
}

/// `GET /chores` — chore definitions with folded state. Any
/// enrolled member may read (device-auth).
fn handle_chores(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate_enrolled(state, request, "chores") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let viewer = match load_person(&crate::store::lock_store(&state.store), &requester) {
        Ok(p) => p,
        Err(r) => return r,
    };
    match crate::store::lock_store(&state.store).chores_list() {
        Ok(rows) => {
            let chores: Vec<serde_json::Value> = rows
                .iter()
                .map(|c| {
                    json!({
                        "chore_id": c.chore_id.to_string(),
                        "title": c.title,
                        "kid_pubkey": hex_encode(&c.kid_member_pubkey),
                        "repeat": c.repeat,
                        "state": c.state,
                        "created_at": c.created_at,
                        "creator_pubkey": hex_encode(&c.creator_member_pubkey),
                        "capabilities": {
                            "can_mark_done": crate::policy::allowed(crate::policy::family::mark_chore_done(
                                &requester, &c.kid_member_pubkey,
                            )),
                        },
                    })
                })
                .collect();
            let count = chores.len();
            Response::json(200, json!({
                "chores": chores,
                "count": count,
                "capabilities": { "can_manage": crate::policy::allowed(crate::policy::family::manage_chores(&viewer)) },
            }).to_string())
        }
        Err(_) => {
            chores_reject("list", "store error");
            Response::json_error(500, "Store error")
        }
    }
}

/// `GET /announcements` — house intercom lines, newest first
/// (cap 20). Any enrolled member may read.
fn handle_announcements(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate_enrolled(state, request, "announcements") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let loaded = {
        let store = crate::store::lock_store(&state.store);
        store
            .house_announcements_list(crate::intercom::ANNOUNCEMENTS_LIST_CAP)
            .and_then(|rows| Ok((rows, store.may_post_announcement(&requester)?)))
    };
    match loaded {
        Ok((rows, may_post)) => {
            let announcements: Vec<serde_json::Value> = rows
                .iter()
                .map(|a| {
                    json!({
                        "text": a.text,
                        "created_at": a.created_at,
                        "member_pubkey": hex_encode(&a.actor_member_pubkey),
                        "device_pubkey": hex_encode(&a.actor_device_pubkey),
                    })
                })
                .collect();
            let count = announcements.len();
            Response::json(
                200,
                json!({
                    "announcements": announcements,
                    "count": count,
                    "capabilities": { "can_post": crate::policy::allowed(may_post) },
                })
                .to_string(),
            )
        }
        Err(_) => {
            intercom_reject("list", "store error");
            Response::json_error(500, "Store error")
        }
    }
}

/// `GET /events/rsvps?event=<hex>` — latest RSVP per member for
/// one calendar event. Any enrolled member may read; members
/// with no RSVP are omitted.
fn handle_event_rsvps(state: &ApiState, request: &Request) -> Response {
    if let Err(r) = authenticate_enrolled(state, request, "event rsvps") {
        return r;
    }
    let Some(event_hex) = request.query_var("event") else {
        rsvp_reject("list", "missing event query variable");
        return Response::json_error(400, "Missing event");
    };
    if event_hex.len() != crate::events::EVENT_ID_SIZE * 2
        || !event_hex.chars().all(|c| c.is_ascii_hexdigit())
    {
        rsvp_reject("list", "invalid event query variable");
        return Response::json_error(400, "Invalid event");
    }
    let mut event_id = [0u8; crate::events::EVENT_ID_SIZE];
    for i in 0..crate::events::EVENT_ID_SIZE {
        event_id[i] = u8::from_str_radix(&event_hex[i * 2..i * 2 + 2], 16).unwrap_or(0);
    }
    match crate::store::lock_store(&state.store).event_rsvps_for_event(&event_id) {
        Ok(rows) => {
            let rsvps: Vec<serde_json::Value> = rows
                .iter()
                .map(|r| {
                    json!({
                        "event": hex_encode(&r.event_id),
                        "status": r.status,
                        "member_pubkey": hex_encode(&r.actor_member_pubkey),
                        "device_pubkey": hex_encode(&r.actor_device_pubkey),
                        "updated_at": r.updated_at,
                    })
                })
                .collect();
            let count = rsvps.len();
            Response::json(
                200,
                json!({ "rsvps": rsvps, "count": count }).to_string(),
            )
        }
        Err(_) => {
            rsvp_reject("list", "store error");
            Response::json_error(500, "Store error")
        }
    }
}

/// `GET /photo-comments?photo=<hex>&since=<unix seconds>` —
/// comments on one photo blob, posting order (envelope ingest
/// order). Any enrolled member may read.
fn handle_photo_comments(state: &ApiState, request: &Request) -> Response {
    if let Err(r) = authenticate_enrolled(state, request, "photo comments") {
        return r;
    }
    let Some(photo_id) = request
        .query_var("photo")
        .and_then(|v| hex_decode(&v))
        .filter(|b| b.len() == 32)
    else {
        photowall_reject("comments", "missing or invalid photo query variable");
        return Response::json_error(400, "Missing or invalid photo");
    };
    let since: u64 = match request.query_var("since") {
        Some(v) => match v.parse::<u64>() {
            Ok(n) => n,
            Err(_) => {
                photowall_reject("comments", "invalid since query variable");
                return Response::json_error(400, "Invalid since");
            }
        },
        None => 0,
    };
    let mut photo = [0u8; 32];
    photo.copy_from_slice(&photo_id);
    match crate::store::lock_store(&state.store).photo_comments_for_blob(&photo, since) {
        Ok(rows) => {
            let comments: Vec<serde_json::Value> = rows
                .iter()
                .map(|c| {
                    json!({
                        "photo": hex_encode(&c.photo_blob_id),
                        "text": c.text,
                        "comment_id": hex_encode(&c.comment_id),
                        "member_pubkey": hex_encode(&c.actor_member_pubkey),
                        "device_pubkey": hex_encode(&c.actor_device_pubkey),
                        "created_at": c.created_at,
                    })
                })
                .collect();
            let count = comments.len();
            Response::json(
                200,
                json!({ "comments": comments, "count": count }).to_string(),
            )
        }
        Err(_) => Response::json_error(500, "Store error"),
    }
}

/// `GET /photo-posts` — every live photo blob left-joined
/// with its post (if any), newest first. Any enrolled
/// member may read.
fn handle_photo_posts(state: &ApiState, request: &Request) -> Response {
    if let Err(r) = authenticate_enrolled(state, request, "photo posts") {
        return r;
    }
    match crate::store::lock_store(&state.store).photo_wall_posts() {
        Ok(rows) => {
            let posts: Vec<serde_json::Value> = rows
                .iter()
                .map(|p| {
                    json!({
                        "post_id": p.post_id.as_ref().map(|id| hex_encode(id)),
                        "blob_id": hex_encode(&p.blob_id),
                        "caption": p.caption,
                        "poster_member_pubkey": hex_encode(&p.poster_member_pubkey),
                        "poster_device_pubkey": hex_encode(&p.poster_device_pubkey),
                        "created_at": p.created_at,
                        "blob_created_at": p.blob_created_at,
                        "size": p.size,
                        "kind": p.kind,
                        "filename": p.filename,
                        "comment_count": p.comment_count,
                    })
                })
                .collect();
            let count = posts.len();
            Response::json(
                200,
                json!({ "posts": posts, "count": count }).to_string(),
            )
        }
        Err(_) => Response::json_error(500, "Store error"),
    }
}

/// `GET /lobby/presence?room=<name>` — members currently
/// present in the standing voice lobby for `room`.
fn handle_lobby_presence(state: &ApiState, request: &Request) -> Response {
    if let Err(r) = authenticate_enrolled(state, request, "lobby presence") {
        return r;
    }
    let Some(room) = request.query_var("room").filter(|r| !r.is_empty()) else {
        lobby_reject("presence", "missing room query variable");
        return Response::json_error(400, "Missing room");
    };
    let now = now_epoch();
    match crate::store::lock_store(&state.store).lobby_presence_for_room(&room, now) {
        Ok(rows) => {
            let members: Vec<serde_json::Value> = rows
                .iter()
                .map(|p| {
                    json!({
                        "member_pubkey": hex_encode(&p.actor_member_pubkey),
                        "device_pubkey": hex_encode(&p.actor_device_pubkey),
                        "action": p.action,
                        "ts": p.ts,
                    })
                })
                .collect();
            let count = members.len();
            Response::json(
                200,
                json!({ "room": room, "members": members, "count": count }).to_string(),
            )
        }
        Err(_) => Response::json_error(500, "Store error"),
    }
}

/// `GET /lobby/signals?since=<unix seconds>` — pending lobby
/// mesh signals for the caller's devices (not call signals).
fn handle_lobby_signals(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate_enrolled(state, request, "lobby signals") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let since: u64 = match request.query_var("since") {
        Some(v) => match v.parse::<u64>() {
            Ok(n) => n,
            Err(_) => {
                lobby_reject("signals", "invalid since query variable");
                return Response::json_error(400, "Invalid since");
            }
        },
        None => 0,
    };
    let now = now_epoch();
    let mut records = Vec::new();
    if state.is_neighborhood {
        // Hood datasets hold no device rows by design, so the
        // per-device enumeration below never runs there and
        // accepted 178 signals were never delivered. Signals
        // are addressed to member+device; a hood member
        // authenticated by family roster polls by member key.
        let store = crate::store::lock_store(&state.store);
        match store.lobby_signals_for_member(&requester, since, now) {
            Ok(rows) => records = rows,
            Err(_) => return Response::json_error(500, "Store error"),
        }
    } else {
        let devices = {
            let store = crate::store::lock_store(&state.store);
            match store.device_list(&requester) {
                Ok(d) => d,
                Err(_) => return Response::json_error(500, "Store error"),
            }
        };
        let store = crate::store::lock_store(&state.store);
        for device in &devices {
            match store.lobby_signals_for_device(
                &requester,
                &device.device_pubkey,
                since,
                now,
            ) {
                Ok(mut rows) => records.append(&mut rows),
                Err(_) => return Response::json_error(500, "Store error"),
            }
        }
    }
    records.sort_by(|a, b| a.ts.cmp(&b.ts).then_with(|| a.envelope_digest.cmp(&b.envelope_digest)));
    let signals: Vec<serde_json::Value> = records
        .iter()
        .map(|s| {
            json!({
                "room": s.room,
                "kind": s.kind,
                "to": hex_encode(&s.to_device_pubkey),
                "from_member_pubkey": hex_encode(&s.from_member_pubkey),
                "from_device_pubkey": hex_encode(&s.from_device_pubkey),
                "data": s.data,
                "ts": s.ts,
            })
        })
        .collect();
    let count = signals.len();
    Response::json(200, json!({ "signals": signals, "count": count }).to_string())
}

fn missed_reject(context: &str, reason: &str) {
    eprintln!("api missed: rejected {context}: {reason}");
}

fn missed_note_json(note: &crate::store::MissedNoteRecord) -> serde_json::Value {
    json!({
        "call_id": hex_encode(&note.call_id),
        "caller_member_pubkey": hex_encode(&note.caller_member_pubkey),
        "caller_device_pubkey": hex_encode(&note.caller_device_pubkey),
        "callee_member_pubkey": hex_encode(&note.callee_member_pubkey),
        "created_at": note.created_at,
        "voice_blob_id": if note.voice_blob_id.is_empty() { String::new() } else { hex_encode(&note.voice_blob_id) },
        "voice_duration_seconds": note.voice_duration_seconds,
        "voice_format": note.voice_format,
    })
}

/// `GET /missed-notes?since=<unix seconds>` — missed-call
/// notes addressed TO the caller (as callee) with
/// `created_at > since`, newest first. Authenticated: the
/// caller is an enrolled member (TWREQUEST); a member can
/// only ever receive their own notes, so the result is
/// exactly the notes whose `callee_member_pubkey` is the
/// authenticated member. Submission reuses
/// `POST /content/submit` (content type 172).
fn handle_missed_notes(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate_enrolled(state, request, "missed notes") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let since: u64 = match request.query_var("since") {
        Some(v) => match v.parse::<u64>() {
            Ok(n) => n,
            Err(_) => {
                missed_reject("notes", "invalid since query variable");
                return Response::json_error(400, "Invalid since");
            }
        },
        None => 0,
    };
    let records = {
        let store = crate::store::lock_store(&state.store);
        store.missed_notes_for_callee(&requester, since)
    };
    match records {
        Ok(records) => {
            let notes: Vec<serde_json::Value> = records.iter().map(missed_note_json).collect();
            let count = notes.len();
            Response::json(200, json!({ "notes": notes, "count": count }).to_string())
        }
        Err(_) => Response::json_error(500, "Store error"),
    }
}

/// `GET /calls/turn-credentials` — fresh Cloudflare TURN
/// iceServers for the app, in `{"ice_servers": [...],
/// "fetched_at": <unix>, "stun_url": "stun:…"}`. Enrolled members only (signed
/// member auth; unauthenticated is 401). Fetched from the
/// control plane with the wake secret and cached for up to
/// an hour by the turn service. When TURN is not configured
/// or the control plane is unreachable / replies 503, this
/// is a plain 503. Only outcomes are logged (`turn:`).
fn handle_turn_credentials(state: &ApiState, request: &Request) -> Response {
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
fn handle_call_stats(state: &ApiState, request: &Request) -> Response {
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
    let record = crate::store::CallStatsRecord {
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

fn push_reject(context: &str, reason: &str) {
    eprintln!("push: rejected {context}: {reason}");
}

/// Resolve which of the caller's devices a push register /
/// unregister acts on. The body may name `device_pubkey` (hex);
/// it must be an enrolled, currently trusted device of the
/// caller. Without one, the caller's sole trusted device is
/// used; several trusted devices with none named is a 400 (the
/// caller must say which device the token belongs to), and no
/// trusted device is a 403.
fn resolve_push_device(
    state: &ApiState,
    requester: &[u8; PUBKEY_SIZE],
    body: &serde_json::Value,
    context: &str,
) -> Result<[u8; PUBKEY_SIZE], Response> {
    let now = now_epoch();
    let store = crate::store::lock_store(&state.store);
    if let Some(value) = body.get("device_pubkey") {
        if !value.is_null() {
            let Some(device) = value.as_str().and_then(hex_decode_32) else {
                push_reject(context, "invalid device_pubkey");
                return Err(Response::json_error(400, "Invalid device_pubkey"));
            };
            return match store.device_is_trusted(requester, &device, now) {
                Ok(true) => Ok(device),
                Ok(false) => {
                    push_reject(
                        context,
                        &format!(
                            "device {} is not an enrolled device of the caller",
                            enroll_key_prefix(&device)
                        ),
                    );
                    Err(Response::json_error(403, "Device not enrolled"))
                }
                Err(_) => Err(Response::json_error(500, "Store error")),
            };
        }
    }
    let devices = match store.device_list(requester) {
        Ok(d) => d,
        Err(_) => return Err(Response::json_error(500, "Store error")),
    };
    let mut trusted = Vec::new();
    for device in &devices {
        match store.device_is_trusted(requester, &device.device_pubkey, now) {
            Ok(true) => trusted.push(device.device_pubkey),
            Ok(false) => {}
            Err(_) => return Err(Response::json_error(500, "Store error")),
        }
    }
    match trusted.as_slice() {
        [only] => Ok(*only),
        [] => {
            push_reject(context, "caller has no enrolled device");
            Err(Response::json_error(403, "Not enrolled"))
        }
        _ => {
            push_reject(context, "device_pubkey required: caller has several devices");
            Err(Response::json_error(
                400,
                "device_pubkey required: caller has several enrolled devices",
            ))
        }
    }
}

/// The validated platform from a push body (`apns` | `fcm`),
/// a 400 otherwise.
fn push_platform(body: &serde_json::Value, context: &str) -> Result<String, Response> {
    match body.get("platform").and_then(|v| v.as_str()) {
        Some(p) if crate::push::is_valid_platform(p) => Ok(p.to_string()),
        _ => {
            push_reject(context, "missing or invalid platform");
            Err(Response::json_error(400, "Missing or invalid platform"))
        }
    }
}

/// `POST /push/register` — an enrolled device registers its
/// own push token for call wake-ups. Authenticated like the
/// other member endpoints (TWREQUEST, member key) and gated on
/// enrollment: unenrolled callers are refused. Body (JSON):
/// `{"platform": "apns"|"fcm", "token": "<string>",
/// "environment": "sandbox"|"production"}` (environment
/// optional, default `sandbox`; `device_pubkey` optional hex,
/// see [`resolve_push_device`]). Upserts on (device, platform).
/// Only the token's 8-char prefix is ever logged.
fn handle_push_register(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate_enrolled(state, request, "push register") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let Some(body) = json_body(request) else {
        push_reject("register", "invalid JSON body");
        return Response::json_error(400, "Invalid JSON body");
    };
    let platform = match push_platform(&body, "register") {
        Ok(p) => p,
        Err(r) => return r,
    };
    let token = match body.get("token").and_then(|v| v.as_str()) {
        Some(t) if !t.trim().is_empty() => t.to_string(),
        _ => {
            push_reject("register", "missing or empty token");
            return Response::json_error(400, "Missing or empty token");
        }
    };
    let environment = match body.get("environment") {
        None | Some(serde_json::Value::Null) => crate::push::DEFAULT_PUSH_ENVIRONMENT.to_string(),
        Some(v) => match v.as_str() {
            Some(e) if crate::push::is_valid_environment(e) => e.to_string(),
            _ => {
                push_reject("register", "invalid environment");
                return Response::json_error(400, "Invalid environment");
            }
        },
    };
    let device = match resolve_push_device(state, &requester, &body, "register") {
        Ok(d) => d,
        Err(r) => return r,
    };
    {
        let store = crate::store::lock_store(&state.store);
        if store
            .push_token_upsert(&requester, &device, &platform, &token, &environment, now_epoch())
            .is_err()
        {
            return Response::json_error(500, "Store error");
        }
    }
    eprintln!(
        "push: registered platform={platform} environment={environment} token={} member={} device={}",
        crate::push::token_prefix(&token),
        enroll_key_prefix(&requester),
        enroll_key_prefix(&device)
    );
    Response::json(
        200,
        json!({
            "status": "registered",
            "platform": platform,
            "environment": environment,
            "device_pubkey": hex_encode(&device),
        })
        .to_string(),
    )
}

/// `POST /push/unregister` — delete the caller's push token
/// row for one platform. Body (JSON): `{"platform": ...}`
/// (`device_pubkey` optional, as in register). Deleting a row
/// that does not exist is still a 200.
fn handle_push_unregister(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate_enrolled(state, request, "push unregister") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let Some(body) = json_body(request) else {
        push_reject("unregister", "invalid JSON body");
        return Response::json_error(400, "Invalid JSON body");
    };
    let platform = match push_platform(&body, "unregister") {
        Ok(p) => p,
        Err(r) => return r,
    };
    let device = match resolve_push_device(state, &requester, &body, "unregister") {
        Ok(d) => d,
        Err(r) => return r,
    };
    let deleted = {
        let store = crate::store::lock_store(&state.store);
        match store.push_token_delete(&device, &platform) {
            Ok(d) => d,
            Err(_) => return Response::json_error(500, "Store error"),
        }
    };
    eprintln!(
        "push: unregistered platform={platform} deleted={deleted} member={} device={}",
        enroll_key_prefix(&requester),
        enroll_key_prefix(&device)
    );
    Response::json(
        200,
        json!({
            "status": "unregistered",
            "platform": platform,
            "deleted": deleted,
        })
        .to_string(),
    )
}

fn household_reject(context: &str, reason: &str) {
    eprintln!("api household: rejected {context}: {reason}");
}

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
fn handle_family_parent_links_get(state: &ApiState, request: &Request) -> Response {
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
fn handle_family_parent_links_add(state: &ApiState, request: &Request) -> Response {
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
fn handle_family_parent_links_remove(state: &ApiState, request: &Request) -> Response {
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

/// The people a family rule is about. A storage failure is a 500,
/// never a refusal.
fn load_person(
    store: &Store,
    key: &[u8; PUBKEY_SIZE],
) -> Result<crate::policy::family::Person, Response> {
    crate::policy::family::Person::load(store, key).map_err(|e| {
        eprintln!("api policy: store error reading standing: {e}");
        Response::json_error(500, "Store error")
    })
}

/// Turn a rule's "no" into the response, with a log line.
fn enforce(context: &str, actor: &[u8; PUBKEY_SIZE], verdict: crate::policy::Verdict) -> Result<(), Response> {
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

fn family_roles_reject(context: &str, reason: &str) {
    eprintln!("api family-roles: rejected {context}: {reason}");
}

/// `GET /family/roles` — every active member's assigned role.
/// Any enrolled member may read. Removed members disappear
/// from this active roster (their tombstone still replicates).
fn handle_family_roles_get(state: &ApiState, request: &Request) -> Response {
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
    role: &crate::store::HouseholdMemberRole,
    sponsor: Option<&[u8; PUBKEY_SIZE]>,
    kind: crate::store::MembershipKind,
) -> serde_json::Value {
    let mut obj = json!({
        "member_pubkey": hex_encode(pk),
        "role": role.as_str(),
        "membership_kind": kind.as_str(),
    });
    if *role == crate::store::HouseholdMemberRole::Fledgling {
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
fn handle_family_roles_set(state: &ApiState, request: &Request) -> Response {
    use crate::store::{HouseholdMemberRole, MembershipKind};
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

fn monitoring_json(s: &crate::store::MonitoringSetting) -> serde_json::Value {
    json!({
        "enabled": s.enabled,
        "set_by": s.set_by.map(|k| hex_encode(&k)),
        "updated_at": s.updated_at,
    })
}

/// `PUT /family/monitoring` — founder exactly (not super_user) flips the switch.
fn handle_family_monitoring_put(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate_enrolled(state, request, "monitoring put") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let store = crate::store::lock_store(&state.store);
    let verdict = match load_person(&store, &requester) {
        Ok(actor) => crate::policy::family::change_monitoring(&actor),
        Err(r) => return r,
    };
    if let Err(r) = enforce("monitoring switch", &requester, verdict) {
        return r;
    }
    let Some(body) = json_body(request) else {
        return Response::json_error(400, "Invalid JSON body");
    };
    let Some(enabled) = body.get("enabled").and_then(|v| v.as_bool()) else {
        return Response::json_error(400, "Missing or invalid enabled");
    };
    let now = now_epoch();
    if store.monitoring_set(enabled, &requester, now).is_err() {
        return Response::json_error(500, "Store error");
    }
    Response::json(200, monitoring_json(&crate::store::MonitoringSetting {
        enabled, set_by: Some(requester), updated_at: now,
    }).to_string())
}

/// `GET /family/monitoring` — any enrolled member reads the switch.
fn handle_family_monitoring_get(state: &ApiState, request: &Request) -> Response {
    use crate::policy::{allowed, family};
    let requester = match authenticate_enrolled(state, request, "monitoring get") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let store = crate::store::lock_store(&state.store);
    let viewer = match load_person(&store, &requester) {
        Ok(p) => p,
        Err(r) => return r,
    };
    match store.monitoring_get() {
        Ok(s) => {
            let mut body = monitoring_json(&s);
            body["capabilities"] = json!({ "can_change": allowed(family::change_monitoring(&viewer)), "can_use": allowed(family::use_monitoring(&viewer)) });
            Response::json(200, body.to_string())
        }
        Err(_) => Response::json_error(500, "Store error"),
    }
}

pub const REMOTE_INVITE_TTL_SECONDS: u64 = 24 * 60 * 60;
pub const REMOTE_ENROLLMENTS_PER_DAY_MAX: usize = 3;
pub const REMOTE_INVITES_OUTSTANDING_MAX: usize = 1;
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

fn remote_invite_json(invite: &crate::store::RemoteInvite) -> serde_json::Value {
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

fn remote_add_json(s: &crate::store::MonitoringSetting) -> serde_json::Value {
    json!({
        "enabled": s.enabled,
        "set_by": s.set_by.map(|k| hex_encode(&k)),
        "updated_at": s.updated_at,
    })
}

/// `PUT /family/remote-add` — founder exactly (not super_user)
/// flips the remote-add switch, mirroring `PUT /family/monitoring`.
fn handle_family_remote_add_put(state: &ApiState, request: &Request) -> Response {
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
    Response::json(200, remote_add_json(&crate::store::MonitoringSetting {
        enabled, set_by: Some(requester), updated_at: now,
    }).to_string())
}

/// `GET /family/remote-add` — any enrolled member reads the switch.
fn handle_family_remote_add_get(state: &ApiState, request: &Request) -> Response {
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
fn handle_remote_invite_issue(state: &ApiState, request: &Request) -> Response {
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
    if enroll_role.role == crate::store::HouseholdMemberRole::Founder {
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
    let invite = crate::store::RemoteInvite {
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
fn handle_remote_invite_cancel(state: &ApiState, request: &Request) -> Response {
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
fn handle_remote_redeem(state: &ApiState, request: &Request) -> Response {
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
    if invite.role == crate::store::HouseholdMemberRole::Fledgling {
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
    let is_fledgling = invite.role == crate::store::HouseholdMemberRole::Fledgling;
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
    let enroll_role = crate::store::EnrollMemberRole {
        role: invite.role,
        membership_kind: invite.membership_kind,
        fledgling_sponsor_member_pubkey: if is_fledgling { Some(invite.sponsor) } else { None },
    };
    let approval = crate::store::PairingApproval {
        approver_kind: "remote_invite".to_string(),
        approver_member_pubkey: Some(invite.issuer),
        approver_device_pubkey: None,
        approval_signature: invite.signature.clone(),
        approval_timestamp: invite.created_at,
    };
    match store.pairing_complete_remote(&code_hash, &approval, enroll_role, now, &invite.invite_id) {
        Ok(crate::store::PairingCompleteOutcome::Completed) => {
            enroll_info(&format!("remote redeem enrolled member={} device={} invite={} role={}", enroll_key_prefix(&member_pubkey), enroll_key_prefix(&device_pubkey), enroll_prefix(&invite_id), invite.role.as_str()));
            Response::json(200, json!({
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
        Ok(crate::store::PairingCompleteOutcome::AlreadyUsed) => {
            remote_reject(&context, "remote invite already used");
            Response::json_error(400, "Remote invite already used")
        }
        Ok(crate::store::PairingCompleteOutcome::Expired) => {
            remote_reject(&context, "remote invite expired");
            Response::json_error(400, "Remote invite expired")
        }
        Ok(crate::store::PairingCompleteOutcome::UnknownCode) => {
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
fn handle_remote_invite_get(state: &ApiState, request: &Request) -> Response {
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

fn box_capabilities_reject(context: &str, reason: &str) {
    eprintln!("api box-capabilities: rejected {context}: {reason}");
}

fn box_capabilities_json(
    caps: &std::collections::BTreeMap<String, crate::store::BoxCapability>,
) -> serde_json::Value {
    let mut object = serde_json::Map::new();
    for (key, cap) in caps {
        let mut entry = json!({ "key_holder": cap.key_holder });
        if let Some(reader) = cap.reader_pubkey {
            entry["reader_pubkey"] = json!(hex_encode(&reader));
        }
        object.insert(key.clone(), entry);
    }
    serde_json::Value::Object(object)
}

/// Validate a box-capabilities map body: a JSON object mapping
/// 64-char hex pubkeys to `{"key_holder": bool}`. A wrapped
/// `{"box_capabilities": {...}}` body is also accepted. Returns the
/// normalized (lowercase-hex) map, or a clear error string.
fn parse_box_capabilities_body(
    body: &serde_json::Value,
) -> std::result::Result<std::collections::BTreeMap<String, crate::store::BoxCapability>, String> {
    let map_value = match body.get("box_capabilities") {
        Some(inner) => inner,
        None => body,
    };
    let Some(object) = map_value.as_object() else {
        return Err(
            "Invalid box capabilities: body must be a JSON object mapping node pubkey hex to {\"key_holder\": bool}"
                .to_string(),
        );
    };
    let mut out = std::collections::BTreeMap::new();
    for (key, entry) in object {
        let Some(pubkey) = hex_decode_32(key) else {
            return Err(format!(
                "Invalid box capabilities: key {key:?} is not a 64-character hex pubkey"
            ));
        };
        let Some(entry_object) = entry.as_object() else {
            return Err(format!(
                "Invalid box capabilities: value for {key} must be an object with a bool key_holder"
            ));
        };
        let Some(key_holder) = entry_object.get("key_holder").and_then(|v| v.as_bool()) else {
            return Err(format!(
                "Invalid box capabilities: key_holder for {key} must be a bool"
            ));
        };
        // `reader_pubkey` is never accepted from the caller: the
        // store layer preserves the self-asserted stored value.
        out.insert(
            hex_encode(&pubkey),
            crate::store::BoxCapability { key_holder, reader_pubkey: None },
        );
    }
    Ok(out)
}

/// `GET /family/box-capabilities` — any enrolled member reads the
/// map (phones need this to decide key distribution). Returns the
/// full JSON map: node pubkey hex -> `{"key_holder": bool}`.
fn handle_family_box_capabilities_get(state: &ApiState, request: &Request) -> Response {
    if let Err(r) = authenticate_enrolled(state, request, "box-capabilities get") {
        return r;
    }
    let caps = {
        let store = crate::store::lock_store(&state.store);
        store.household_box_capabilities()
    };
    match caps {
        Ok(caps) => Response::json(200, box_capabilities_json(&caps).to_string()),
        Err(e) => {
            box_capabilities_reject("get", &format!("store error: {e}"));
            Response::json_error(500, "Store error")
        }
    }
}

/// `PUT /family/box-capabilities` — founder exactly (not
/// super_user) replaces the map, mirroring
/// `PUT /family/monitoring`. Body is the full JSON map; malformed
/// bodies are refused with a clear error and logged.
fn handle_family_box_capabilities_put(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate_enrolled(state, request, "box-capabilities put") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let verdict = match load_person(&crate::store::lock_store(&state.store), &requester) {
        Ok(actor) => crate::policy::family::change_box_capabilities(&actor),
        Err(r) => return r,
    };
    if let Err(r) = enforce("box capabilities", &requester, verdict) {
        return r;
    }
    let Some(body) = json_body(request) else {
        box_capabilities_reject("put", "body is not valid JSON");
        return Response::json_error(400, "Invalid JSON body");
    };
    let caps = match parse_box_capabilities_body(&body) {
        Ok(c) => c,
        Err(e) => {
            box_capabilities_reject("put", &e);
            return Response::json_error(400, &e);
        }
    };
    let now = now_epoch();
    let result = {
        let store = crate::store::lock_store(&state.store);
        store.household_set_box_capabilities(&caps, &requester, now)
    };
    match result {
        Ok(()) => {
            // Reply with the stored map so preserved reader pubkeys show.
            let stored = {
                let store = crate::store::lock_store(&state.store);
                store.household_box_capabilities().unwrap_or(caps)
            };
            Response::json(200, box_capabilities_json(&stored).to_string())
        }
        Err(e) => {
            box_capabilities_reject("put", &format!("store error: {e}"));
            Response::json_error(500, "Store error")
        }
    }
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
fn handle_family_remove(state: &ApiState, request: &Request) -> Response {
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

fn family_visibility_reject(context: &str, reason: &str) {
    eprintln!("api family-visibility: rejected {context}: {reason}");
}

fn parse_visibility_level(body: &serde_json::Value) -> Option<crate::store::VisibilityLevel> {
    let text = body.get("level")?.as_str()?;
    Some(match text {
        "none" => crate::store::VisibilityLevel::None,
        "recipients_and_times" => crate::store::VisibilityLevel::RecipientsAndTimes,
        "full" => crate::store::VisibilityLevel::Full,
        _ => return None,
    })
}

/// `PUT /family/visibility` — set a child's visibility level.
/// Admins only; target must be `user` (kid) — fledgling
/// (guest) targets are rejected. Body may carry an optional
/// `monitored` bool alongside `level`: absent keeps the
/// stored value (no row yet reads as `false`).
fn handle_family_visibility_put(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate_enrolled(state, request, "visibility put") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let actor = match load_person(&crate::store::lock_store(&state.store), &requester) {
        Ok(p) => p,
        Err(r) => return r,
    };
    if let Err(r) = enforce("visibility change", &requester, crate::policy::family::use_monitoring(&actor)) {
        return r;
    }
    let Some(body) = json_body(request) else {
        family_visibility_reject("put", "body is not valid JSON");
        return Response::json_error(400, "Invalid JSON body");
    };
    let Some(target) = json_hex_32(&body, "member_pubkey") else {
        family_visibility_reject("put", "missing or invalid member_pubkey");
        return Response::json_error(400, "Missing or invalid member_pubkey");
    };
    let Some(level) = parse_visibility_level(&body) else {
        family_visibility_reject("put", "missing or invalid level");
        return Response::json_error(400, "Missing or invalid level");
    };
    let monitored_arg: Option<bool> = match body.get("monitored") {
        None => None,
        Some(value) => match value.as_bool() {
            Some(flag) => Some(flag),
            None => {
                family_visibility_reject("put", "monitored is not a bool");
                return Response::json_error(400, "monitored must be a bool");
            }
        },
    };
    let store = crate::store::lock_store(&state.store);
    if level != crate::store::VisibilityLevel::None || monitored_arg == Some(true) {
        match store.monitoring_enabled() {
            Ok(true) => {}
            Ok(false) => {
                family_visibility_reject("put", "monitoring is disabled");
                return Response::json_error(403, "Monitoring is disabled");
            }
            Err(e) => {
                family_visibility_reject("put", &format!("store error reading monitoring switch: {e}"));
                return Response::json_error(500, "Store error");
            }
        }
    }
    let verdict = match load_person(&store, &target) {
        Ok(person) => crate::policy::family::monitor(&actor, &person),
        Err(r) => return r,
    };
    if let Err(r) = enforce("visibility change", &requester, verdict) {
        return r;
    }
    match store.user_exists(&target) {
        Ok(true) => {}
        Ok(false) => {
            family_visibility_reject("put", "target is not enrolled");
            return Response::json_error(403, "Member not enrolled");
        }
        Err(e) => {
            family_visibility_reject("put", &format!("store error reading target: {e}"));
            return Response::json_error(500, "Store error");
        }
    }
    let monitored = match monitored_arg {
        Some(flag) => flag,
        None => match store.visibility_monitored_get(&target) {
            Ok(v) => v,
            Err(_) => return Response::json_error(500, "Store error"),
        },
    };
    let now = now_epoch();
    if store.visibility_set(&target, level, monitored, &requester, now).is_err() {
        return Response::json_error(500, "Store error");
    }
    Response::json(
        200,
        json!({
            "member_pubkey": hex_encode(&target),
            "level": level.as_str(),
            "monitored": monitored,
        })
        .to_string(),
    )
}

/// `GET /family/visibility` — admins read all; a member may read
/// their own row via `?member=<hex>`.
fn handle_family_visibility_get(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate_enrolled(state, request, "visibility get") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let store = crate::store::lock_store(&state.store);
    let may_list = match load_person(&store, &requester) {
        Ok(actor) => crate::policy::family::use_monitoring(&actor),
        Err(r) => return r,
    };
    if let Some(hex) = request.query_var("member") {
        let Some(target) = hex_decode(&hex)
            .filter(|b| b.len() == PUBKEY_SIZE)
            .and_then(|b| <[u8; PUBKEY_SIZE]>::try_from(b.as_slice()).ok())
        else {
            family_visibility_reject("get", "invalid member query");
            return Response::json_error(400, "Invalid member");
        };
        if target != requester {
            if let Err(r) = enforce("visibility read", &requester, may_list) {
                return r;
            }
        }
        let level = match store.visibility_get(&target) {
            Ok(l) => l,
            Err(_) => return Response::json_error(500, "Store error"),
        };
        let monitored = match store.visibility_monitored_get(&target) {
            Ok(m) => m,
            Err(_) => return Response::json_error(500, "Store error"),
        };
        let monitoring = match store.monitoring_enabled() {
            Ok(m) => m,
            Err(_) => return Response::json_error(500, "Store error"),
        };
        let effective = if monitoring { level } else { crate::store::VisibilityLevel::None };
        return Response::json(
            200,
            json!({
                "member_pubkey": hex_encode(&target),
                "level": level.as_str(),
                "monitored": monitored,
                "effective_level": effective.as_str(),
                "monitoring_enabled": monitoring,
            })
            .to_string(),
        );
    }
    if let Err(r) = enforce("visibility list", &requester, may_list) {
        return r;
    }
    let rows = match store.visibility_settings_list() {
        Ok(v) => v,
        Err(_) => return Response::json_error(500, "Store error"),
    };
    let monitoring = match store.monitoring_enabled() {
        Ok(m) => m,
        Err(_) => return Response::json_error(500, "Store error"),
    };
    let settings: Vec<serde_json::Value> = rows
        .iter()
        .map(|row| {
            let effective = if monitoring { row.level } else { crate::store::VisibilityLevel::None };
            json!({
                "member_pubkey": hex_encode(&row.child_member_pubkey),
                "level": row.level.as_str(),
                "monitored": row.monitored,
                "effective_level": effective.as_str(),
                "set_by": hex_encode(&row.set_by),
                "updated_at": row.updated_at,
            })
        })
        .collect();
    Response::json(200, json!({ "visibility": settings, "monitoring_enabled": monitoring }).to_string())
}

// -- monitoring reads (Brief S4) ----------------------------------

fn monitoring_reject(endpoint: &str, reason: &str) {
    // Reason only: never a member key, flag, or message content.
    eprintln!("api monitoring: rejected {endpoint}: {reason}");
}

/// Shared Brief S4 gate, fails closed: TWREQUEST-enrolled
/// admin caller (founder or super user), target enrolled with
/// role `user` (kid), and effective visibility (master ON +
/// kid's monitored ON + level) at or above the endpoint's
/// need. Every failure is 403 except a malformed `member`.
fn monitoring_authorize(
    state: &ApiState,
    request: &Request,
    endpoint: &str,
    need_full: bool,
) -> Result<([u8; PUBKEY_SIZE], crate::store::VisibilityLevel), Response> {
    use crate::store::VisibilityLevel;
    let requester = authenticate_enrolled(state, request, "monitoring")?;
    let store = crate::store::lock_store(&state.store);
    let actor = load_person(&store, &requester)?;
    enforce(endpoint, &requester, crate::policy::family::use_monitoring(&actor))?;
    let Some(target) = query_pubkey(request, "member") else {
        monitoring_reject(endpoint, "missing or invalid member query");
        return Err(Response::json_error(400, "Missing or invalid member"));
    };
    match store.user_exists(&target) {
        Ok(true) => {}
        Ok(false) => {
            monitoring_reject(endpoint, "target is not enrolled");
            return Err(Response::json_error(403, "Member not enrolled"));
        }
        Err(e) => {
            monitoring_reject(endpoint, &format!("store error reading target: {e}"));
            return Err(Response::json_error(500, "Store error"));
        }
    }
    let person = load_person(&store, &target)?;
    enforce(endpoint, &requester, crate::policy::family::monitor(&actor, &person))?;
    let effective = match store.visibility_effective_get(&target) {
        Ok(level) => level,
        Err(_) => {
            monitoring_reject(endpoint, "visibility lookup failed");
            return Err(Response::json_error(403, "Monitoring is not available"));
        }
    };
    if effective == VisibilityLevel::None {
        monitoring_reject(endpoint, "effective visibility is none");
        return Err(Response::json_error(403, "Monitoring is not available for this member"));
    }
    if need_full && effective != VisibilityLevel::Full {
        monitoring_reject(endpoint, "endpoint requires full visibility");
        return Err(Response::json_error(403, "Full visibility is required"));
    }
    Ok((target, effective))
}

/// One stored message record as JSON (Brief S4): the envelope
/// is ciphertext + keywraps exactly as stored — the server
/// never decrypts it. `sender_device_pubkey` is the session
/// sender's device (the stored ephemeral field of a session
/// message); `null` for legacy keywrap messages.
fn monitoring_message_json(record: &crate::store::MonitoringMessageRecord) -> serde_json::Value {
    let msg = &record.message;
    let header = msg.header.as_ref();
    let sender_member: Vec<u8> = header.map(|h| h.sender_pubkey.clone()).unwrap_or_default();
    let recipients: Vec<String> = header
        .map(|h| h.recipients_pubkey.iter().map(|r| hex_encode(r)).collect())
        .unwrap_or_default();
    let group_id: Vec<u8> = header.map(|h| h.group_id.clone()).unwrap_or_default();
    let timestamp = header.map(|h| h.timestamp).unwrap_or(0);
    let version = header.map(|h| h.version).unwrap_or(0);
    let message_id = crate::store::message_store_compute_digest(msg);
    json!({
        "id": record.id,
        "message_id": hex_encode(&message_id),
        "group_id": if group_id.is_empty() { serde_json::Value::Null } else { json!(hex_encode(&group_id)) },
        "sender_member_pubkey": hex_encode(&sender_member),
        "sender_device_pubkey": if msg.session_id.is_empty() { serde_json::Value::Null } else { json!(hex_encode(&msg.ephemeral_pubkey)) },
        "timestamp": timestamp,
        "envelope": {
            "version": version,
            "timestamp": timestamp,
            "sender_pubkey": hex_encode(&sender_member),
            "recipients_pubkey": recipients,
            "group_id": if group_id.is_empty() { serde_json::Value::Null } else { json!(hex_encode(&group_id)) },
            "payload_nonce": hex_encode(&msg.payload_nonce),
            "ephemeral_pubkey": hex_encode(&msg.ephemeral_pubkey),
            "payload_ciphertext": hex_encode(&msg.payload_ciphertext),
            "keywraps": msg.keywraps.iter().map(|w| json!({
                "recipient_pubkey": hex_encode(&w.recipient_pubkey),
                "key_nonce": hex_encode(&w.key_nonce),
                "wrapped_key": hex_encode(&w.wrapped_key),
            })).collect::<Vec<_>>(),
            "signature": hex_encode(&msg.signature),
            "session_id": if msg.session_id.is_empty() { serde_json::Value::Null } else { json!(hex_encode(&msg.session_id)) },
            "message_index": msg.message_index,
        },
    })
}

fn monitoring_flag_ref_json(value: &Option<crate::store::MonitoringFlagRef>) -> serde_json::Value {
    use crate::store::MonitoringFlagRef;
    match value {
        None => serde_json::Value::Null,
        Some(MonitoringFlagRef::Integer(i)) => json!(*i),
        Some(MonitoringFlagRef::Bytes(b)) => json!(hex_encode(b)),
        Some(MonitoringFlagRef::Text(t)) => json!(t),
    }
}

/// `GET /monitoring/conversations?member=<kid hex>` — metadata level and up.
fn handle_monitoring_conversations(state: &ApiState, request: &Request) -> Response {
    let (target, level) = match monitoring_authorize(state, request, "conversations", false) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let store = crate::store::lock_store(&state.store);
    let conversations = match store.monitoring_conversations(&target) {
        Ok(v) => v,
        Err(_) => return Response::json_error(500, "Store error"),
    };
    let list: Vec<serde_json::Value> = conversations
        .iter()
        .map(|c| {
            json!({
                "group_id": hex_encode(&c.group_id),
                "kind": c.kind,
                "counterparties": c.counterparties.iter().map(|m| hex_encode(m)).collect::<Vec<_>>(),
                "last_activity": c.last_activity,
                "message_count": c.message_count,
            })
        })
        .collect();
    Response::json(
        200,
        json!({
            "member_pubkey": hex_encode(&target),
            "level": level.as_str(),
            "conversations": list,
        })
        .to_string(),
    )
}

/// `GET /monitoring/thread?member=<kid hex>&group=<hex>&limit=<n>&before=<id>` — Full only.
fn handle_monitoring_thread(state: &ApiState, request: &Request) -> Response {
    let (target, level) = match monitoring_authorize(state, request, "thread", true) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let Some(group_id) = request
        .query_var("group")
        .and_then(|v| hex_decode(&v))
        .filter(|b| !b.is_empty())
    else {
        monitoring_reject("thread", "missing or invalid group query");
        return Response::json_error(400, "Missing or invalid group");
    };
    let before: Option<i64> = match request.query_var("before") {
        None => None,
        Some(v) => match v.parse::<i64>() {
            Ok(n) if n > 0 => Some(n),
            _ => {
                monitoring_reject("thread", "invalid before query");
                return Response::json_error(400, "Invalid before");
            }
        },
    };
    let limit = query_limit(request, 100);
    let store = crate::store::lock_store(&state.store);
    match store.monitoring_child_in_conversation(&target, &group_id) {
        Ok(true) => {}
        Ok(false) => {
            monitoring_reject("thread", "member is not in that conversation");
            return Response::json_error(403, "Member is not in that conversation");
        }
        Err(_) => return Response::json_error(500, "Store error"),
    }
    let records = match store.monitoring_thread(&group_id, limit, before) {
        Ok(v) => v,
        Err(_) => return Response::json_error(500, "Store error"),
    };
    Response::json(
        200,
        json!({
            "member_pubkey": hex_encode(&target),
            "group_id": hex_encode(&group_id),
            "level": level.as_str(),
            "messages": records.iter().map(monitoring_message_json).collect::<Vec<_>>(),
        })
        .to_string(),
    )
}

/// `GET /monitoring/messages?member=<kid hex>&limit=<n>` — Full only.
/// Recent records across all the kid's conversations; the app
/// builds its search index client-side (the box holds no plaintext).
fn handle_monitoring_messages(state: &ApiState, request: &Request) -> Response {
    let (target, level) = match monitoring_authorize(state, request, "messages", true) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let limit = query_limit(request, 100);
    let store = crate::store::lock_store(&state.store);
    let records = match store.monitoring_recent_messages(&target, limit) {
        Ok(v) => v,
        Err(_) => return Response::json_error(500, "Store error"),
    };
    Response::json(
        200,
        json!({
            "member_pubkey": hex_encode(&target),
            "level": level.as_str(),
            "messages": records.iter().map(monitoring_message_json).collect::<Vec<_>>(),
        })
        .to_string(),
    )
}

/// `GET /monitoring/flags?member=<kid hex>` — metadata level and up.
fn handle_monitoring_flags(state: &ApiState, request: &Request) -> Response {
    let (target, level) = match monitoring_authorize(state, request, "flags", false) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let store = crate::store::lock_store(&state.store);
    let flags = match store.monitoring_flags_for_child(&target) {
        Ok(v) => v,
        Err(_) => return Response::json_error(500, "Store error"),
    };
    let list: Vec<serde_json::Value> = flags
        .iter()
        .map(|f| {
            json!({
                "flag_id": monitoring_flag_ref_json(&f.flag_id),
                "child_member": hex_encode(&f.child_member),
                "group_id": f.group_id.as_ref().map(|g| hex_encode(g)),
                "message_id": monitoring_flag_ref_json(&f.message_id),
                "sender_member": f.sender_member.as_ref().map(|s| hex_encode(s)),
                "category": f.category,
                "score": f.score,
                "created_at": f.created_at,
            })
        })
        .collect();
    Response::json(
        200,
        json!({
            "member_pubkey": hex_encode(&target),
            "level": level.as_str(),
            "flags": list,
        })
        .to_string(),
    )
}

/// Maximum household display-name length (P4), in chars.
const HOUSEHOLD_NAME_MAX_LEN: usize = 80;

/// `GET /household/config` — `{"enabled_apps": [...],
/// "household_name": "..."}`: the family's enabled Apps and
/// its display name (P4; empty string until an admin sets
/// one). Any enrolled member may read it. The phone apps
/// treat a failure/404 as "show all Apps with a visible
/// warning", so this must be a correct 200.
fn handle_household_config_get(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate_enrolled(state, request, "config get") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let viewer = match load_person(&crate::store::lock_store(&state.store), &requester) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let (apps, name) = {
        let store = crate::store::lock_store(&state.store);
        (store.household_enabled_apps(), store.household_name())
    };
    match (apps, name) {
        (Ok(apps), Ok(name)) => {
            Response::json(200, json!({ "enabled_apps": apps, "household_name": name, "dataset_kind": if state.is_neighborhood { "neighborhood" } else { "home" }, "capabilities": { "can_edit": crate::policy::allowed(crate::policy::family::edit_house_config(&viewer)), "can_represent_family": !state.is_neighborhood && crate::policy::allowed(crate::policy::family::represent_in_neighborhoods(&viewer)) } }).to_string())
        }
        _ => Response::json_error(500, "Store error"),
    }
}

/// `POST /household/config` — replace the enabled-Apps
/// list and/or set the household display name (P4).
/// Admin-only: the requester must be a household admin —
/// founder or super_user role, or a P3 helper
/// (`member_is_admin` covers all three). A non-admin
/// attempt is logged and refused 403, never silent.
/// Body (JSON): `{"enabled_apps": ["messages", ...]}` and/or
/// `{"household_name": "..."}`; at least one field is
/// required. The answer carries both current values.
fn handle_household_config_set(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate_enrolled(state, request, "config set") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let verdict = match load_person(&crate::store::lock_store(&state.store), &requester) {
        Ok(actor) => crate::policy::family::edit_house_config(&actor),
        Err(r) => return r,
    };
    if let Err(r) = enforce("house config", &requester, verdict) {
        return r;
    }
    let Some(body) = json_body(request) else {
        household_reject("config set", "body is not valid JSON");
        return Response::json_error(400, "Invalid JSON body");
    };
    let has_name = body.get("household_name").is_some();
    let new_name: Option<String> = if has_name {
        let Some(name) = body
            .get("household_name")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
        else {
            household_reject("config set", "missing or invalid household_name");
            return Response::json_error(400, "Missing or invalid household_name");
        };
        if name.chars().count() > HOUSEHOLD_NAME_MAX_LEN {
            household_reject("config set", "household_name is too long");
            return Response::json_error(400, "household_name is too long");
        }
        Some(name)
    } else {
        None
    };
    if !has_name && body.get("enabled_apps").is_none() {
        household_reject("config set", "no household_name or enabled_apps field");
        return Response::json_error(400, "Missing household_name or enabled_apps");
    }
    if body.get("enabled_apps").is_none() {
        // Name-only update: store the name, echo both values.
        let now = now_epoch();
        let result = {
            let store = crate::store::lock_store(&state.store);
            match new_name.as_deref() {
                Some(name) => store.household_set_name(name, &requester, now).and_then(|()| {
                    Ok((store.household_enabled_apps()?, store.household_name()?))
                }),
                None => Err(crate::store::Error::InvalidArgument("no update".into())),
            }
        };
        return match result {
            Ok((apps, name)) => {
                Response::json(200, json!({ "enabled_apps": apps, "household_name": name, "dataset_kind": if state.is_neighborhood { "neighborhood" } else { "home" } }).to_string())
            }
            Err(_) => Response::json_error(500, "Store error"),
        };
    }
    let Some(apps_value) = body.get("enabled_apps").and_then(|v| v.as_array()) else {
        household_reject("config set", "missing or invalid enabled_apps");
        return Response::json_error(400, "Missing or invalid enabled_apps");
    };
    if apps_value.is_empty() {
        household_reject("config set", "enabled_apps is empty");
        return Response::json_error(400, "enabled_apps must not be empty");
    }
    let mut apps: Vec<String> = Vec::new();
    for value in apps_value {
        let Some(app) = value.as_str().filter(|s| !s.is_empty()) else {
            household_reject("config set", "enabled_apps holds a non-string or empty entry");
            return Response::json_error(400, "Invalid enabled_apps entry");
        };
        if !DEFAULT_ENABLED_APPS.contains(&app) {
            household_reject("config set", &format!("unknown app id {app}"));
            return Response::json_error(400, &format!("Unknown app id: {app}"));
        }
        if !apps.iter().any(|a| a == app) {
            apps.push(app.to_string());
        }
    }
    if apps.is_empty() {
        household_reject("config set", "enabled_apps is empty after validation");
        return Response::json_error(400, "enabled_apps must not be empty");
    }
    let now = now_epoch();
    let result = {
        let store = crate::store::lock_store(&state.store);
        store.household_set_enabled_apps(&apps, &requester, now).and_then(|()| {
            if let Some(name) = new_name.as_deref() {
                store.household_set_name(name, &requester, now)?;
            }
            Ok((store.household_enabled_apps()?, store.household_name()?))
        })
    };
    match result {
        Ok((apps, name)) => {
            Response::json(200, json!({ "enabled_apps": apps, "household_name": name, "dataset_kind": if state.is_neighborhood { "neighborhood" } else { "home" } }).to_string())
        }
        Err(_) => Response::json_error(500, "Store error"),
    }
}

// -- events (Phase C3, DESIGN.md §5) -------------------------------

fn events_reject(context: &str, reason: &str) {
    eprintln!("api events: rejected {context}: {reason}");
}

fn event_json(event: &EventRecord) -> serde_json::Value {
    json!({
        "event_id": hex_encode(&event.event_id),
        "title": event.title,
        "notes": event.notes,
        "location": event.location,
        "start_unix": event.start_unix,
        "end_unix": event.end_unix,
        "timezone": event.timezone,
        "all_day": event.all_day,
        "rrule": event.rrule,
        "recurring": !event.rrule.is_empty(),
        "created_by": hex_encode(&event.created_by),
        "created_at": event.created_at,
        "updated_at": event.updated_at,
        "deleted": event.deleted,
    })
}

fn parse_event_id(context: &str, event_id_hex: &str) -> Result<Vec<u8>, Response> {
    match hex_decode(event_id_hex) {
        Some(id) if id.len() == crate::events::EVENT_ID_SIZE => Ok(id),
        _ => {
            events_reject(context, &format!("invalid event id {event_id_hex}"));
            Err(Response::json_error(400, "Invalid event id"))
        }
    }
}

fn decode_event_envelope(context: &str, request: &Request) -> Result<Envelope, Response> {
    if request.body.is_empty() {
        events_reject(context, "empty body");
        return Err(Response::json_error(400, "Empty body"));
    }
    if request.body.len() > MAX_BODY_BYTES {
        events_reject(context, "body too large");
        return Err(Response::json_error(413, "Payload too large"));
    }
    let envelope = match Envelope::decode(request.body.as_slice()) {
        Ok(e) => e,
        Err(_) => {
            events_reject(context, "body is not a valid Envelope protobuf");
            return Err(Response::json_error(400, "Invalid protobuf"));
        }
    };
    match envelope.header.as_ref() {
        Some(h) if h.content_type == crate::events::CONTENT_CALENDAR_EVENT => Ok(envelope),
        Some(h) => {
            events_reject(
                context,
                &format!("content type {} is not a calendar event", h.content_type),
            );
            Err(Response::json_error(400, "Not a calendar event envelope"))
        }
        None => {
            events_reject(context, "envelope has no header");
            Err(Response::json_error(400, "Invalid envelope"))
        }
    }
}

/// The shared event submission core behind `POST /events`,
/// `PUT|POST /events/:id`, `DELETE /events/:id` (and, in its
/// own flow, `/content/submit`): envelope validation, full
/// event verification (signatures, actor enrollment,
/// creator/parent authorization, version rule), dedup,
/// storage with event retention, projection, broadcast.
/// Returns the verified record and whether the envelope was
/// already held (a duplicate, not an error).
fn submit_event_envelope(
    state: &ApiState,
    requester: &[u8; PUBKEY_SIZE],
    envelope: &Envelope,
) -> Result<(CalendarEvent, bool), Response> {
    if let Err(e) = validation::gossip_validate_envelope(
        envelope,
        &state.validation_config,
        now_epoch(),
    ) {
        events_reject("submit", &format!("envelope validation failed: {e}"));
        return Err(Response::json_error(400, &e.to_string()));
    }
    let event = {
        let store = crate::store::lock_store(&state.store);
        match crate::events::verify_event_envelope(&store, envelope, now_epoch()) {
            Ok(event) => event,
            Err(e) => {
                events_reject("submit", &format!("event rejected: {e}"));
                return Err(Response::json_error(
                    403,
                    &format!("Calendar event rejected: {e}"),
                ));
            }
        }
    };
    if event.actor_member_pubkey != requester.as_slice() {
        events_reject(
            "submit",
            &format!(
                "event actor member {} is not the requester {}",
                hex_encode(&event.actor_member_pubkey),
                hex_encode(requester)
            ),
        );
        return Err(Response::json_error(
            403,
            "Event actor must be the requesting member",
        ));
    }
    let digest = crate::store::location_store_compute_digest_envelope(envelope);
    let expires_at = crate::events::event_expires_at(
        &event,
        validation::gossip_validation_expiration(envelope, &state.validation_config),
    );
    let duplicate = {
        let store = crate::store::lock_store(&state.store);
        match store.gossip_store_has_seen(&digest) {
            Ok(true) => true,
            Ok(false) => {
                if store.gossip_store_save_envelope(envelope, expires_at).is_err() {
                    return Err(Response::json_error(500, "Storage failed"));
                }
                if let Err(e) = store.gossip_store_mark_seen(&digest, expires_at) {
                    events_reject("submit", &format!("mark_seen failed: {e}"));
                    return Err(Response::json_error(500, "Store error"));
                }
                if let Err(e) = store.events_project_pending() {
                    events_reject("submit", &format!("events projection failed: {e}"));
                    return Err(Response::json_error(500, "Projection failed"));
                }
                false
            }
            Err(_) => return Err(Response::json_error(500, "Internal error")),
        }
    };
    if !duplicate {
        if let Some(gossip) = &state.gossip {
            let service = gossip.lock().unwrap();
            let _ = service.broadcast_envelope(envelope);
        }
    }
    Ok((event, duplicate))
}

fn event_submit_response(state: &ApiState, event: &CalendarEvent, duplicate: bool) -> Response {
    let record = {
        let store = crate::store::lock_store(&state.store);
        store.event_get(&event.event_id)
    };
    let status = if duplicate { "duplicate" } else { "accepted" };
    match record {
        Ok(Some(rec)) => Response::json(
            202,
            json!({ "status": status, "event": event_json(&rec) }).to_string(),
        ),
        _ => Response::json(202, json!({ "status": status }).to_string()),
    }
}

/// `POST /events` — create an event (or issue any version of
/// it): the body is one signed `CONTENT_CALENDAR_EVENT`
/// envelope, exactly as on the generalized `/content/submit`
/// path. Replies 202 with the projected record.
fn handle_create_event(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate(state, request) {
        Ok(k) => k,
        Err(r) => return r,
    };
    let envelope = match decode_event_envelope("create", request) {
        Ok(e) => e,
        Err(r) => return r,
    };
    match submit_event_envelope(state, &requester, &envelope) {
        Ok((event, duplicate)) => event_submit_response(state, &event, duplicate),
        Err(r) => r,
    }
}

/// `PUT|POST /events/:id` — issue a new version of one event;
/// the envelope in the body must name the same event id as
/// the path.
fn handle_update_event(state: &ApiState, request: &Request, event_id_hex: &str) -> Response {
    let requester = match authenticate(state, request) {
        Ok(k) => k,
        Err(r) => return r,
    };
    let event_id = match parse_event_id("update", event_id_hex) {
        Ok(id) => id,
        Err(r) => return r,
    };
    let envelope = match decode_event_envelope("update", request) {
        Ok(e) => e,
        Err(r) => return r,
    };
    match CalendarEvent::decode(envelope.payload_ciphertext.as_slice()) {
        Ok(event) if event.event_id == event_id => {}
        Ok(event) => {
            events_reject(
                "update",
                &format!(
                    "path event id {} does not match envelope event id {}",
                    event_id_hex,
                    hex_encode(&event.event_id)
                ),
            );
            return Response::json_error(400, "Event id mismatch");
        }
        Err(_) => {
            events_reject("update", "payload does not decode as CalendarEvent");
            return Response::json_error(400, "Invalid event payload");
        }
    }
    match submit_event_envelope(state, &requester, &envelope) {
        Ok((event, duplicate)) => event_submit_response(state, &event, duplicate),
        Err(r) => r,
    }
}

/// `DELETE /events/:id` — delete an event by issuing its
/// tombstone version. A deletion is a family fact, so it is
/// content, not a bare API call (DESIGN.md §5): the body must
/// carry the signed tombstone envelope (`deleted = true`) for
/// the event named in the path, signed by the creator's — or
/// a recorded parent of the creator's — device.
fn handle_delete_event(state: &ApiState, request: &Request, event_id_hex: &str) -> Response {
    let requester = match authenticate(state, request) {
        Ok(k) => k,
        Err(r) => return r,
    };
    let event_id = match parse_event_id("delete", event_id_hex) {
        Ok(id) => id,
        Err(r) => return r,
    };
    if request.body.is_empty() {
        events_reject(
            "delete",
            "DELETE requires the signed tombstone envelope in the body",
        );
        return Response::json_error(
            400,
            "DELETE requires the signed tombstone envelope in the body",
        );
    }
    let envelope = match decode_event_envelope("delete", request) {
        Ok(e) => e,
        Err(r) => return r,
    };
    match CalendarEvent::decode(envelope.payload_ciphertext.as_slice()) {
        Ok(event) if event.event_id == event_id && event.deleted => {}
        Ok(event) if event.event_id == event_id => {
            events_reject("delete", "envelope is not a tombstone version (deleted = false)");
            return Response::json_error(400, "Not a tombstone version");
        }
        Ok(event) => {
            events_reject(
                "delete",
                &format!(
                    "path event id {} does not match envelope event id {}",
                    event_id_hex,
                    hex_encode(&event.event_id)
                ),
            );
            return Response::json_error(400, "Event id mismatch");
        }
        Err(_) => {
            events_reject("delete", "payload does not decode as CalendarEvent");
            return Response::json_error(400, "Invalid event payload");
        }
    }
    match submit_event_envelope(state, &requester, &envelope) {
        Ok((event, duplicate)) => event_submit_response(state, &event, duplicate),
        Err(r) => r,
    }
}

/// `GET /events/:id` — one event's currently held version
/// (including a tombstone; the record says `deleted`).
fn handle_get_event(state: &ApiState, request: &Request, event_id_hex: &str) -> Response {
    if let Err(r) = authenticate_enrolled(state, request, "event get") {
        return r;
    }
    let event_id = match parse_event_id("get", event_id_hex) {
        Ok(id) => id,
        Err(r) => return r,
    };
    let record = {
        let store = crate::store::lock_store(&state.store);
        store.event_get(&event_id)
    };
    match record {
        Ok(Some(rec)) => Response::json(200, json!({ "event": event_json(&rec) }).to_string()),
        Ok(None) => Response::json_error(404, "Event not found"),
        Err(_) => Response::json_error(500, "Store error"),
    }
}

fn query_i64(request: &Request, name: &str, default: i64) -> Result<i64, Response> {
    match request.query_var(name) {
        Some(v) => match v.parse::<i64>() {
            Ok(n) => Ok(n),
            Err(_) => {
                events_reject("list", &format!("invalid {name} query variable"));
                Err(Response::json_error(400, &format!("Invalid {name}")))
            }
        },
        None => Ok(default),
    }
}

/// `GET /events?from=<unix>&to=<unix>&include_deleted=1` —
/// the household calendar in a range: the newest version of
/// every event whose start falls in `[from, to)`, plus every
/// recurring series that started before `to` (occurrences are
/// not expanded in this phase; the RRULE rides along).
/// Tombstones are hidden unless `include_deleted=1`.
/// Defaults: from = 0, to = 2100-01-01 UTC.
fn handle_list_events(state: &ApiState, request: &Request) -> Response {
    if let Err(r) = authenticate_enrolled(state, request, "events") {
        return r;
    }
    let from = match query_i64(request, "from", 0) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let to = match query_i64(request, "to", 4_102_444_800) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let include_deleted = matches!(
        request.query_var("include_deleted").as_deref(),
        Some("1") | Some("true")
    );
    let records = {
        let store = crate::store::lock_store(&state.store);
        store.events_list_range(from, to, include_deleted)
    };
    match records {
        Ok(records) => {
            let events: Vec<serde_json::Value> = records.iter().map(event_json).collect();
            let count = events.len();
            Response::json(
                200,
                json!({ "events": events, "count": count }).to_string(),
            )
        }
        Err(_) => Response::json_error(500, "Store error"),
    }
}

// -- reactions --------------------------------------------------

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

/// `GET /reactions?context=<id>[&target_id=<id>][&include_removed=1]`
/// — the current reactions for one thread: the newest version
/// per (target_id, reacting member) in `context` (a DM partner
/// member id or a group id). Removed reactions are hidden
/// unless `include_removed=1`.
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
fn handle_list_reactions(state: &ApiState, request: &Request) -> Response {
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
    let records = {
        let store = crate::store::lock_store(&state.store);
        store.reactions_for_context(&context, include_removed)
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

// -- member locations -------------------------------------------

fn locations_reject(context: &str, reason: &str) {
    eprintln!("api locations: rejected {context}: {reason}");
}

fn location_json(location: &LocationRecord) -> serde_json::Value {
    json!({
        "member_pubkey": hex_encode(&location.actor_member_pubkey),
        "latitude": location.latitude,
        "longitude": location.longitude,
        "accuracy": location.accuracy,
        "updated_at": location.updated_at,
    })
}

/// `GET /locations` — the current location per member: the
/// newest location version held for each member who is
/// sharing. Members with no record, and members whose newest
/// version is a `sharing_off` tombstone, are absent.
///
/// Why a dedicated endpoint: submission reuses the generic
/// `POST /content/submit` (content type 164), but the generic
/// `GET /content/recent` fetch is keyed by envelope
/// sender/recipient and location envelopes are addressed to
/// no key (like events/reactions), so it cannot serve every
/// member's current location; this projection-backed
/// endpoint can. Only enrolled members may read it, and only
/// locations they may view (self + permitted members) are returned.
fn handle_list_locations(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate_enrolled(state, request, "locations") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let records = {
        let store = crate::store::lock_store(&state.store);
        match store.locations_list() {
            Ok(records) => {
                let mut kept = Vec::new();
                let mut failure = None;
                for record in records {
                    // Helpers do not live in the house: their
                    // location is never a resident location.
                    match store.member_is_helper(&record.actor_member_pubkey) {
                        Ok(true) => continue,
                        Ok(false) => {
                            if location_can_view(&store, &requester, &record.actor_member_pubkey) {
                                kept.push(record);
                            }
                        }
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
        }
    };
    match records {
        Ok(records) => {
            let locations: Vec<serde_json::Value> =
                records.iter().map(location_json).collect();
            let count = locations.len();
            Response::json(
                200,
                json!({ "locations": locations, "count": count }).to_string(),
            )
        }
        Err(_) => {
            locations_reject("list", "store error");
            Response::json_error(500, "Store error")
        }
    }
}

/// `GET /content/recent?for=<pubkey>&content_type=<n>&limit=<n>`
/// — the client half of the sync path (DESIGN.md §5): envelopes
/// from the gossip envelope store that were sent by, or
/// addressed to, the `for` key. `for` must be the requester's
/// own member key or one of the requester's devices — this is
/// how a device picks up the group key shares addressed to it
/// (content type 25, the default). Returns the serialized
/// envelopes as hex in a JSON body, newest first.
/// Whether a content type is a signed household record
/// with no per-recipient keywraps, readable by every
/// enrolled member (see handle_content_recent).
fn is_broadcast_content_type(content_type: u32) -> bool {
    crate::content::kind(content_type).is_some_and(|k| k.rules().members_read_all)
}

fn handle_content_recent(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate_enrolled(state, request, "content recent") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let Some(for_key) = query_pubkey(request, "for") else {
        content_reject("recent", "missing or invalid for query variable");
        return Response::json_error(400, "Missing or invalid for");
    };
    let content_type: u32 = match request.query_var("content_type") {
        Some(v) => match v.parse::<u32>() {
            Ok(n) => n,
            Err(_) => {
                content_reject("recent", "invalid content_type query variable");
                return Response::json_error(400, "Invalid content_type");
            }
        },
        None => crate::sessions::CONTENT_GROUP_KEY_SHARE,
    };
    let limit = query_limit(request, 100);
    {
        let store = crate::store::lock_store(&state.store);
        let allowed = if for_key == requester {
            true
        } else {
            match store.device_list(&requester) {
                Ok(devices) => devices.iter().any(|d| d.device_pubkey == for_key),
                Err(e) => {
                    content_reject("recent", &format!("store error listing devices: {e}"));
                    return Response::json_error(500, "Store error");
                }
            }
        };
        if !allowed {
            content_reject(
                "recent",
                &format!(
                    "{} may not fetch content for {} (not the member or their device)",
                    hex_encode(&requester),
                    hex_encode(&for_key)
                ),
            );
            return Response::json_error(403, "Forbidden");
        }
        // Guest-only callers (active visit, not a member-family
        // key) may read only shared-space types here. Without
        // this fence the broadcast branch below would hand a
        // guest every watch/TV/game/call record on the hood
        // store, above the fledgling ceiling.
        if !guest_shared_read_content_type(content_type) {
            match store.membership().is_guest_only(&requester, now_epoch()) {
                Ok(true) => {
                    content_reject(
                        "recent",
                        &format!("content type {content_type} is not a guest shared-space type"),
                    );
                    return Response::json_error(403, "Guests may only use shared spaces");
                }
                Ok(false) => {}
                Err(e) => {
                    content_reject(
                        "recent",
                        &format!("store error reading guest standing: {e}"),
                    );
                    return Response::json_error(500, "Store error");
                }
            }
        }
    }
    let stored = {
        let store = crate::store::lock_store(&state.store);
        // Signed household records (events, reactions,
        // locations, watch/TV/game/call-note records) carry
        // no per-recipient keywraps: every enrolled member
        // may read them, so their listing is household-wide.
        // Addressed content (key shares and the like) keeps
        // the sender/recipient filter.
        let fetched = if is_broadcast_content_type(content_type) {
            store.gossip_store_fetch_recent_envelopes_by_type(content_type, 1000)
        } else {
            store.gossip_store_fetch_recent_envelopes_for_user(&for_key, 1000)
        };
        match fetched {
            Ok(s) => s,
            Err(_) => return Response::json_error(500, "Store error"),
        }
    };
    let envelopes: Vec<serde_json::Value> = stored
        .iter()
        // Call signals are transient relay traffic, never
        // content: they never appear in a content listing.
        .filter(|s| s.content_type == content_type && s.content_type != crate::calls::CONTENT_CALL_SIGNAL)
        .take(limit as usize)
        .map(|s| {
            json!({
                "content_type": s.content_type,
                "timestamp": s.timestamp,
                "envelope": hex_encode(&s.envelope),
            })
        })
        .collect();
    let count = envelopes.len();
    Response::json(
        200,
        json!({
            "for": hex_encode(&for_key),
            "content_type": content_type,
            "envelopes": envelopes,
            "count": count,
        })
        .to_string(),
    )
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
fn handle_group_share_recipients(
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
    let devices: Vec<serde_json::Value> = distribution
        .devices
        .iter()
        .map(|(member, device)| {
            json!({
                "member_pubkey": hex_encode(member),
                "device_pubkey": hex_encode(device),
            })
        })
        .collect();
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

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests;
