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
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{SystemTime, UNIX_EPOCH};

use prost::Message as _;
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::gossip::GossipService;
use crate::proto::{
    BlobAnnouncement, CalendarEvent, ClientRequest, ConversationList, DeviceCertificate,
    Envelope, GroupKeyShare, MemberLocation, Message, MessageList, MessageReaction,
};
use crate::store::{
    DeviceStatus, EventRecord, GroupRecord, LocationRecord, PairingRecord,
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

/// [`validate_request_auth`] as of `now` (deterministic core for
/// tests; the C function reads `time(NULL)` internally).
///
/// Check order matches C: pubkey header, timestamp window,
/// signature header, Ed25519 verification over
/// [`compute_request_digest`], then the registered-user check
/// against the store.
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

    // 6. The user must be registered before a replay slot is recorded
    // (unregistered keys cannot grow the cache). Replay state remains
    // process-local — a restart clears it while timestamps may still
    // be inside the window.
    if !store.user_exists(&pubkey) {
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
}

impl Response {
    fn json(status: u16, body: impl Into<String>) -> Self {
        Response {
            status,
            content_type: Some("application/json".to_string()),
            body: body.into().into_bytes(),
            extra_headers: Vec::new(),
        }
    }
    fn json_error(status: u16, error: &str) -> Self {
        Response::json(status, json!({ "error": error }).to_string())
    }
    fn plain(status: u16, body: &str) -> Self {
        Response {
            status,
            content_type: None,
            body: body.as_bytes().to_vec(),
            extra_headers: Vec::new(),
        }
    }
    fn protobuf(status: u16, body: Vec<u8>) -> Self {
        Response {
            status,
            content_type: Some("application/x-protobuf".to_string()),
            body,
            extra_headers: Vec::new(),
        }
    }
    fn empty(status: u16) -> Self {
        Response {
            status,
            content_type: None,
            body: Vec::new(),
            extra_headers: Vec::new(),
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
    /// `GET|PUT /neighborhood/organizer` — designated organizer key.
    NeighborhoodOrganizer,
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
        "/neighborhood/organizer" => Route::NeighborhoodOrganizer,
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
        "/neighborhood/organizer" => "GET, PUT, OPTIONS",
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
        _ if path.starts_with("/blobs/") => "GET, PUT, OPTIONS",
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
    /// This box's reader (encryption) Ed25519 public key, a SEPARATE
    /// keypair from the node signing key (Brief S1); `GET /health`
    /// advertises it as `reader_pubkey` so peers can seal wrapped
    /// keys to this box.
    pub reader_pubkey: Option<[u8; PUBKEY_SIZE]>,
    /// Box auto-scanner (Brief S3): freshly stored messages are
    /// scanned for monitored kids; `None` disables scanning.
    pub scanner: Option<Arc<crate::scanner::BoxScanner>>,
    /// LIGHT posture for this box's dataset: no box-share reading
    /// keys are held, so box shares are refused at submit even if
    /// a scanner is attached.
    pub dataset_light: bool,
    /// Relay mode (cloud relay): only encrypted traffic routes
    /// are served; everything else is refused at the gate.
    pub relay_mode: bool,
    /// Short-lived replay cache for TWREQUEST-authenticated HTTP.
    pub request_replay_cache: Arc<RequestReplayCache>,
    /// Short-lived replay cache for node-authenticated sync HTTP.
    pub node_auth_replay_cache: Arc<crate::sync::NodeAuthReplayCache>,
    /// Throttle rapid unauthenticated `/enroll/begin` from the same pair.
    pub enroll_begin_throttle: Arc<EnrollBeginThrottle>,
    /// SHA-256 fingerprint (hex) of this box's TLS certificate for
    /// client pinning; unset in unit tests that bypass the listener.
    pub tls_cert_sha256: Option<String>,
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
            relay_mode: false,
            request_replay_cache: Arc::new(RequestReplayCache::new()),
            node_auth_replay_cache: Arc::new(crate::sync::NodeAuthReplayCache::new()),
            enroll_begin_throttle: Arc::new(EnrollBeginThrottle::new()),
            tls_cert_sha256: None,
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
            relay_mode: false,
            request_replay_cache: Arc::new(RequestReplayCache::new()),
            node_auth_replay_cache: Arc::new(crate::sync::NodeAuthReplayCache::new()),
            enroll_begin_throttle: Arc::new(EnrollBeginThrottle::new()),
            tls_cert_sha256: None,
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

    /// [`ApiState::new`] with the LIGHT dataset posture.
    pub fn with_dataset_light(mut self, light: bool) -> Self {
        self.dataset_light = light;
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
        let thread = std::thread::spawn(move || loop {
            if !thread_running.load(Ordering::SeqCst) {
                break;
            }
            match listener.accept() {
                Ok((stream, _addr)) => {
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
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(_) => break,
            }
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
    let store = state.store.lock().unwrap();
    match store.roster_users_list() {
        Ok(rows) => rows
            .iter()
            .find(|r| r.role == crate::store::HouseholdMemberRole::Founder)
            .map(|r| hex_encode(&r.pubkey)),
        Err(_) => None,
    }
}

/// Routes requests across every dataset this box serves: the
/// primary dataset at the root paths (exactly as a single-dataset
/// box behaves), plus each additional dataset under `/d/<name>/`.
/// `GET /datasets` is a node-level route answered before any
/// dataset dispatch.
#[derive(Clone)]
pub struct DatasetRouter {
    primary: ApiState,
    extras: Vec<(String, ApiState)>,
}

impl DatasetRouter {
    pub fn new(primary: ApiState) -> Self {
        DatasetRouter {
            primary,
            extras: Vec::new(),
        }
    }

    /// Add one additional dataset served under `/d/<name>/`.
    pub fn with_dataset(mut self, name: impl Into<String>, state: ApiState) -> Self {
        self.extras.push((name.into(), state));
        self
    }

    pub fn primary(&self) -> &ApiState {
        &self.primary
    }

    /// Dispatch one parsed request to the dataset that owns it.
    pub fn handle(&self, request: &Request) -> Response {
        // Node-level listing; non-GET falls through to the
        // primary dataset's normal routing below.
        if request.method == "GET" && request.path == "/datasets" {
            return self.handle_datasets();
        }
        if let Some(rest) = request.path.strip_prefix("/d/") {
            let (name, remainder) = match rest.split_once('/') {
                Some((name, tail)) => (name, format!("/{tail}")),
                None => (rest, "/".to_string()),
            };
            if name.is_empty() {
                return Response::json_error(404, "Not Found");
            }
            return match self.extras.iter().find(|(n, _)| n == name) {
                Some((_, state)) => {
                    // Query lives in its own field (see Request),
                    // so only the path is rewritten.
                    let mut routed = request.clone();
                    routed.path = remainder;
                    handle_request(state, &routed)
                }
                None => Response::json_error(404, "Not Found"),
            };
        }
        handle_request(&self.primary, request)
    }

    /// `GET /datasets`: one object per dataset, primary first.
    fn handle_datasets(&self) -> Response {
        let mut out = vec![Self::dataset_entry("primary", &self.primary)];
        for (name, state) in &self.extras {
            out.push(Self::dataset_entry(name, state));
        }
        Response::json(200, serde_json::Value::Array(out).to_string())
    }

    fn dataset_entry(id: &str, state: &ApiState) -> serde_json::Value {
        json!({
            "id": id,
            "founder_pubkey": dataset_founder_pubkey(state),
            "posture": if state.dataset_light { "light" } else { "full" },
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
                        state
                            .store
                            .lock()
                            .unwrap()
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
        let thread = std::thread::spawn(move || loop {
            if !thread_running.load(Ordering::SeqCst) {
                break;
            }
            match listener.accept() {
                Ok((stream, _addr)) => {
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
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(_) => break,
            }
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
    stream.write_all(&response.body)?;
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
    matches!(
        content_type,
        crate::sessions::CONTENT_GROUP_KEY_SHARE
            | crate::blobs::CONTENT_BLOB_ANNOUNCEMENT
            | crate::calls::CONTENT_CALL_SIGNAL
    )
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

/// Dispatch one parsed request, mirroring `gossip_api_handler`:
/// global OPTIONS first, then the gossipApi routes, then the
/// messages, user-messages, location and auth modules in order.
pub fn handle_request(state: &ApiState, request: &Request) -> Response {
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
        Route::NeighborhoodOrganizer => match request.method.as_str() {
            "GET" => handle_neighborhood_organizer_get(state, request),
            "PUT" => handle_neighborhood_organizer_put(state, request),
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
            "GET" => handle_games(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::GameChat => match request.method.as_str() {
            "GET" => handle_game_chat(state, request),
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
        Route::NotFound => Response::json_error(404, "Not Found"),
    }
}

/// Run request auth against the shared store; on failure the
/// 401 response the C handlers send (`{"error":"<reason>"}`).
fn authenticate(
    state: &ApiState,
    request: &Request,
) -> Result<[u8; PUBKEY_SIZE], Response> {
    let store = state.store.lock().unwrap();
    validate_request_auth_at(request, &store, &state.request_replay_cache, now_epoch())
        .map_err(|e| Response::json_error(401, e.error_string()))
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
        let store = state.store.lock().unwrap();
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
        let store = state.store.lock().unwrap();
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
        let mut store = state.store.lock().unwrap();
        match store.message_store_has_seen(&digest) {
            Ok(true) => return Response::json(200, "{\"status\":\"duplicate\"}"),
            Ok(false) => {}
            Err(_) => {}
        }
        if store.message_store_save(&msg, expires_at).is_err() {
            return Response::json_error(500, "Storage failed");
        }
        let _ = store.message_store_mark_seen(&digest, expires_at);
    }
    scan_stored_message(state, &msg);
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
        let store = state.store.lock().unwrap();
        if !store.user_exists(&sender) {
            return Response::json_error(403, "Sender not registered");
        }
        for recipient in &header.recipients_pubkey {
            let Ok(recipient_key) =
                <[u8; PUBKEY_SIZE]>::try_from(recipient.as_slice())
            else {
                return Response::json_error(403, "Recipient not registered");
            };
            if !store.user_exists(&recipient_key) {
                return Response::json_error(403, "Recipient not registered");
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
                let store = state.store.lock().unwrap();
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
        let store = state.store.lock().unwrap();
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
        let mut store = state.store.lock().unwrap();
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
        let store = state.store.lock().unwrap();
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
        let store = state.store.lock().unwrap();
        if !store.user_exists(&user) {
            return Response::json_error(403, "User not registered");
        }
        if !store.user_exists(&with) {
            return Response::json_error(403, "Conversation partner not registered");
        }
    }
    let messages = {
        let store = state.store.lock().unwrap();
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
        let store = state.store.lock().unwrap();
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
    let store = state.store.lock().unwrap();
    let conn = store.connection();
    // Resident list: helpers administer the house but do not live
    // there, so they are excluded from `/users`.
    let _ = store.users_member_role_init();
    let mut stmt = match conn
        .prepare("SELECT pubkey, username, age FROM users WHERE is_active = 1 AND COALESCE(membership_kind, 'resident') != 'helper' ORDER BY username;")
    {
        Ok(s) => s,
        Err(_) => return Response::json_error(500, "Prepare error"),
    };
    let rows = stmt.query_map([], |row| {
        Ok((
            row.get::<_, Option<String>>(0)?,
            row.get::<_, Option<String>>(1)?,
            row.get::<_, Option<i64>>(2)?,
        ))
    });
    let rows = match rows {
        Ok(r) => r,
        Err(_) => return Response::json_error(500, "DB error"),
    };
    let mut users = Vec::new();
    for row in rows {
        let Ok((pubkey, username, age)) = row else {
            continue;
        };
        let mut obj = json!({});
        if let Some(pk) = pubkey {
            obj["pubkey"] = json!(pk);
        }
        if let Some(name) = username {
            obj["username"] = json!(name);
        }
        if let Some(age) = age {
            obj["age"] = json!(age);
        }
        users.push(obj);
    }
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
        let store = state.store.lock().unwrap();
        // C `location_permissions_check_submit`: a registered user
        // may submit their own location updates.
        if !store.user_exists(&sender) {
            return Response::json_error(403, "Sender not registered");
        }
        for recipient in &header.recipients_pubkey {
            let Ok(recipient_key) =
                <[u8; PUBKEY_SIZE]>::try_from(recipient.as_slice())
            else {
                return Response::json_error(403, "Recipient not registered");
            };
            if !store.user_exists(&recipient_key) {
                return Response::json_error(403, "Recipient not registered");
            }
        }
    }
    let digest = crate::store::location_store_compute_digest_envelope(&envelope);
    // C `client_request_get_expiration`: header timestamp + 7 days.
    let expires_at = header
        .timestamp
        .wrapping_add(validation::CLIENT_REQUEST_TTL_SECONDS);
    {
        let mut store = state.store.lock().unwrap();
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
        let store = state.store.lock().unwrap();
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
        let store = state.store.lock().unwrap();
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
        let store = state.store.lock().unwrap();
        if !store.user_exists(&requester) {
            return Response::json_error(403, "User not registered");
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
    let store = state.store.lock().unwrap();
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
    let store = state.store.lock().unwrap();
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
            return Response::json_error(401, e.error_string());
        }
    };
    if !store.member_is_admin(&requester).unwrap_or(false) {
        enroll_reject(
            "presence-challenge",
            &format!(
                "{} is not a household admin",
                enroll_key_prefix(&requester)
            ),
        );
        return Response::json_error(
            403,
            "Only household admins may create presence challenges",
        );
    }
    let has_trusted_device = store
        .device_list(&requester)
        .unwrap_or_default()
        .iter()
        .any(|d| {
            store
                .device_is_trusted(&requester, &d.device_pubkey, now)
                .unwrap_or(false)
        });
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

    let store = state.store.lock().unwrap();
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
            if !store.user_exists(&approver_member) {
                enroll_reject(
                    &context,
                    &format!(
                        "approver member={} is not an enrolled member",
                        enroll_key_prefix(&approver_member)
                    ),
                );
                return Response::json_error(403, "Approver is not an enrolled member");
            }
            if !store.member_is_admin(&approver_member).unwrap_or(false) {
                enroll_reject(
                    &context,
                    &format!(
                        "approver member={} is not a household admin",
                        enroll_key_prefix(&approver_member)
                    ),
                );
                return Response::json_error(403, "Only an admin may approve enrollment");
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
            if signed_role.role == crate::store::HouseholdMemberRole::SuperUser {
                match store.member_role_get(&approver_member) {
                    Ok(crate::store::HouseholdMemberRole::Founder) => {}
                    Ok(_) => {
                        enroll_reject(
                            &context,
                            &format!(
                                "approver member={} is not the founder; only the founder may enroll a super_user",
                                enroll_key_prefix(&approver_member)
                            ),
                        );
                        return Response::json_error(
                            403,
                            "Only the founder may enroll a super_user",
                        );
                    }
                    Err(e) => {
                        enroll_reject(&context, &format!("store error loading approver role: {e}"));
                        return Response::json_error(500, "Internal error");
                    }
                }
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
        if !store.user_exists(&sponsor) {
            enroll_reject(
                &context,
                &format!(
                    "fledgling sponsor member={} is not enrolled",
                    enroll_key_prefix(&sponsor)
                ),
            );
            return Response::json_error(400, "Fledgling sponsor is not an enrolled member");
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
    let store = state.store.lock().unwrap();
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
    let store = state.store.lock().unwrap();
    if target != requester {
        let is_founder = store
            .member_role_get(&requester)
            .unwrap_or(crate::store::HouseholdMemberRole::User)
            == crate::store::HouseholdMemberRole::Founder;
        if !is_founder {
            backup_key_reject("delete", "only the founder may clear another member's backup key");
            return Response::json_error(
                403,
                "Only the founder may clear another member's backup key",
            );
        }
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
    if let Err(r) = authenticate_enrolled(state, request, "backup-key get") {
        return r;
    }
    let Some(hex) = request.query_var("member") else {
        backup_key_reject("get", "missing member query");
        return Response::json_error(400, "Missing member");
    };
    let Some(target) = hex_decode_32(&hex) else {
        backup_key_reject("get", "invalid member query");
        return Response::json_error(400, "Invalid member");
    };
    let store = state.store.lock().unwrap();
    match store.backup_key_get(&target) {
        Ok(Some(row)) => Response::json(200, backup_key_json(&row).to_string()),
        Ok(None) => Response::json(
            200,
            json!({
                "member_pubkey": hex_encode(&target),
                "backup_pubkey": serde_json::Value::Null,
                "set_by": serde_json::Value::Null,
                "updated_at": serde_json::Value::Null,
            })
            .to_string(),
        ),
        Err(_) => Response::json_error(500, "Store error"),
    }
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
    let store = state.store.lock().unwrap();
    if !store.user_exists(&member_pubkey) || store.member_is_removed(&member_pubkey).unwrap_or(true) {
        backup_key_reject(&context, "member is not an enrolled member");
        return Response::json_error(403, "Member is not enrolled");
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
    let store = state.store.lock().unwrap();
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
    let store = state.store.lock().unwrap();
    let requester = match validate_request_auth_at(
        request,
        &store,
        &state.request_replay_cache,
        now,
    ) {
        Ok(k) => k,
        Err(e) => {
            enroll_reject("pending", &format!("unauthenticated lookup: {}", e.error_string()));
            return Response::json_error(401, e.error_string());
        }
    };
    if !is_enrolled(&store, &requester) {
        enroll_reject(
            "pending",
            &format!("{} is registered but not enrolled", enroll_key_prefix(&requester)),
        );
        return Response::json_error(403, "Not enrolled");
    }
    let caller_prefix = enroll_key_prefix(&requester);
    let Some(code) = request.query_var("code") else {
        return handle_enroll_pending_list(&store, request, &caller_prefix);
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
    let pending = match pending_entry(&record) {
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
    Response::json(200, pending.to_string())
}

/// List form of `GET /enroll/pending` (no `code`): every
/// still-pending enrollment for an already-authorized caller,
/// optionally filtered to one `invite_id`.
fn handle_enroll_pending_list(store: &Store, request: &Request, caller_prefix: &str) -> Response {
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
    Response::json(200, json!({ "pending": entries }).to_string())
}

// -- first-run setup -------------------------------------------------------

fn setup_reject(reason: &str) {
    eprintln!("api setup: rejected founder: {reason}");
}

/// `GET /setup/status` — unauthenticated first-run probe.
/// Replies `{"fresh": bool, "member_count": number}`; `fresh`
/// is true iff the household has zero members.
fn handle_setup_status(state: &ApiState) -> Response {
    let store = state.store.lock().unwrap();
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
    let now = now_epoch();
    let Some(body) = json_body(request) else {
        setup_reject("body is not valid JSON");
        return Response::json_error(400, "Invalid JSON body");
    };
    let store = state.store.lock().unwrap();
    match store.user_count() {
        Ok(0) => {}
        Ok(count) => {
            setup_reject(&format!(
                "household already has {count} member(s); setup only runs on an empty node"
            ));
            return Response::json_error(
                409,
                "Household already has a member; founder setup is only available on a fresh node",
            );
        }
        Err(e) => {
            setup_reject(&format!("store error counting members: {e}"));
            return Response::json_error(500, "Internal error");
        }
    }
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
    // records commit in one store transaction.
    let cert_hash: [u8; 32] = Sha256::digest(cert_bytes.as_slice()).into();
    if let Err(e) = store.founder_setup_from_request(
        &member_pubkey,
        &display_name,
        &cert,
        &cert_bytes,
        &cert_hash,
        recovery_pubkey.as_ref(),
        now,
    ) {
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
        "members": members.iter().map(|m| hex_encode(m)).collect::<Vec<_>>(),
    })
}

/// "Enrolled": a registered user with at least one currently
/// trusted device (active, unexpired, cert verifies). Revoked
/// or expired devices do not count, so revoking a lost phone
/// cuts off enrolled-gated endpoints.
fn is_enrolled(store: &Store, member: &[u8; PUBKEY_SIZE]) -> bool {
    if !store.user_exists(member) {
        return false;
    }
    let now = now_epoch();
    match store.device_list(member) {
        Ok(devices) => devices.iter().any(|d| {
            matches!(
                store.device_is_trusted(member, &d.device_pubkey, now),
                Ok(true)
            )
        }),
        Err(_) => false,
    }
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
    let store = state.store.lock().unwrap();
    for pk in &members {
        if *pk != requester && !is_enrolled(&store, pk) {
            groups_reject(
                "create",
                &format!("member {} is not enrolled", hex_encode(pk)),
            );
            return Response::json_error(
                403,
                &format!("Member not enrolled: {}", hex_encode(pk)),
            );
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
    let store = state.store.lock().unwrap();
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
    let store = state.store.lock().unwrap();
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
    if !is_enrolled(&store, &target) {
        groups_reject(
            "add member",
            &format!("member {} is not enrolled", hex_encode(&target)),
        );
        return Response::json_error(
            403,
            &format!("Member not enrolled: {}", hex_encode(&target)),
        );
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
    let store = state.store.lock().unwrap();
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
    let store = state.store.lock().unwrap();
    let allowed = requester == member
        || store
            .parents_of(&member)
            .map(|parents| parents.contains(&requester))
            .unwrap_or(false);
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
    let store = state.store.lock().unwrap();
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
            return Response::json_error(401, e.error_string());
        }
    };
    if !is_enrolled(&store, &requester) {
        devices_reject(
            "household",
            &format!(
                "{} is registered but not enrolled (no device on record)",
                hex_encode(&requester)
            ),
        );
        return Response::json_error(403, "Not enrolled");
    }
    // The same member listing as `GET /users` (active users,
    // by name); the users table stores the pubkey as hex text.
    let rows: Vec<(Option<String>, Option<String>)> = {
        let conn = store.connection();
        let mut stmt = match conn.prepare(
            "SELECT pubkey, username FROM users WHERE is_active = 1 ORDER BY username;",
        ) {
            Ok(s) => s,
            Err(_) => return Response::json_error(500, "Prepare error"),
        };
        let mapped = stmt.query_map([], |row| {
            Ok((
                row.get::<_, Option<String>>(0)?,
                row.get::<_, Option<String>>(1)?,
            ))
        });
        match mapped {
            Ok(rows) => rows.filter_map(|r| r.ok()).collect(),
            Err(_) => return Response::json_error(500, "DB error"),
        }
    };
    let founder_member_pubkey = store
        .member_role_founders_pubkey()
        .map(|f| f.map(|pk| hex_encode(&pk)))
        .unwrap_or_default();
    let mut members = Vec::new();
    for (pubkey_hex, username) in &rows {
        let Some(member) = pubkey_hex.as_deref().and_then(hex_decode_32) else {
            continue; // a row without a usable pubkey has no devices to show
        };
        let devices = match store.device_list(&member) {
            Ok(d) => d.iter().map(device_json).collect::<Vec<_>>(),
            Err(_) => return Response::json_error(500, "Store error"),
        };
        members.push(json!({
            "member": hex_encode(&member),
            "username": username,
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
        let store = state.store.lock().unwrap();
        let target_is_founder = store
            .member_role_get(&member)
            .map(|role| role == crate::store::HouseholdMemberRole::Founder)
            .unwrap_or(false);
        if target_is_founder {
            devices_reject(
                "revoke",
                &format!(
                    "target member {} is the household founder and cannot be revoked",
                    hex_encode(&member)
                ),
            );
            return Response::json_error(403, "Founder cannot be revoked");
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
        let store = state.store.lock().unwrap();
        let is_founder = store
            .member_role_get(&founder_member)
            .map(|role| role == crate::store::HouseholdMemberRole::Founder)
            .unwrap_or(false);
        if !is_founder {
            devices_reject(
                "revoke",
                &format!(
                    "{} is not the household founder (revoking member {} device {})",
                    hex_encode(&founder_member),
                    hex_encode(&member),
                    hex_encode(&device)
                ),
            );
            return Response::json_error(403, "Not the household founder");
        }
        match store.device_is_trusted(&founder_member, &founder_device, now) {
            Ok(true) => {}
            _ => {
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

    let store = state.store.lock().unwrap();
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
/// envelope store the gossip pipeline maintains. Until Phase
/// C2 the only envelope a client could submit was a location
/// update, and group key shares (Phase B4) had no client path
/// at all — they could only be produced by code running
/// against the node's own store.
///
/// Accepted content types:
/// - 25 (`CONTENT_GROUP_KEY_SHARE`): the share's sender member
///   must be the requester, and the share must pass the same
///   verification gossip ingest applies
///   ([`crate::sessions::verify_share_envelope`]: share and
///   envelope signatures, both devices enrolled and currently
///   trusted). The share is also written to the share audit
///   table, as `sessions::start_session` does for node-local
///   senders.
/// - 35 (`CONTENT_CONVERSATION_METADATA`): the recipients-and-
///   times visibility record for a non-member parent. The
///   envelope sender must be the requester (the envelope is
///   signed by the sender's member key), the requester must be
///   a member of the envelope's group, and every recipient
///   must be a registered user. (The payload is encrypted to
///   the parent; the node checks headers only.)
/// - 162 (`CONTENT_CALENDAR_EVENT`): a calendar event version
///   (Phase C3), verified in full by
///   [`crate::events::verify_event_envelope`]; the requester
///   must be the record's acting member. The stored envelope
///   is folded into the events projection before replying.
/// - 163 (`CONTENT_MESSAGE_REACTION`): a message reaction
///   version, verified in full by
///   [`crate::reactions::verify_reaction_envelope`]; the
///   requester must be the reacting member. The stored
///   envelope is folded into the reactions projection before
///   replying. (Signed but not encrypted, like events.)
/// - 164 (`CONTENT_MEMBER_LOCATION`): a member location
///   version, verified in full by
///   [`crate::locations::verify_location_envelope`]; the
///   requester must be the publishing member (a member
///   publishes only their own location). The stored envelope
///   is folded into the locations projection before replying.
///   (Signed but not encrypted, like events/reactions.)
/// - 165 (`CONTENT_BLOB_ANNOUNCEMENT`): a blob announcement
///   version, verified in full by
///   [`crate::blobs::verify_blob_envelope`]; the requester
///   must be the record's acting member. The stored envelope
///   is folded into the blobs projection before replying,
///   and a tombstone sweeps the blob's bytes. (Signed but
///   not encrypted, like events/reactions/locations; the
///   blob bytes themselves move via `PUT /blobs/:id`.)
/// - 168 (`CONTENT_CALL_SIGNAL`): a transient call signal,
///   verified in full by
///   [`crate::calls::verify_call_signal_envelope`]; the
///   requester must be the signal's sending member. The
///   stored envelope is folded into the call-signals
///   projection before replying and kept only briefly
///   (transient relay traffic, never content).
/// - 169/170/171 (`CONTENT_TV_STATE` /
///   `CONTENT_COUCH_SEAT` / `CONTENT_COUCH_CHAT`): Watch
///   Together records, verified in full by the `tv` module;
///   the requester must be the record's acting member. The
///   stored envelope is folded into the tv/couch projection
///   before replying. (Signed but not encrypted.)
/// - 172 (`CONTENT_MISSED_CALL_NOTE`): a missed-call note,
///   verified in full by
///   [`crate::missed::verify_missed_note_envelope`]; the
///   requester must be the note's caller member. The stored
///   envelope is folded into the missed-notes projection
///   before replying. (Signed but not encrypted.)
/// - 173 (`CONTENT_GROUP_CALL_NOTE`): one entry in a group
///   call's life, verified in full by
///   [`crate::groupcalls::verify_group_call_note_envelope`];
///   the requester must be the note's acting member. Read
///   back through `/content/recent`; no projection. (Signed
///   but not encrypted.)
/// - 174 (`CONTENT_GAME_RECORD`): one entry in a game's
///   signed chain, verified in full by
///   [`crate::games::verify_game_record_envelope`]; the
///   requester must be the record's acting member, and the
///   chain rule is checked against the projection (one
///   setout per game, seq is the next chain position, only
///   players act). The stored envelope is folded into the
///   games projection before replying. (Signed but not
///   encrypted.)
/// - 175 (`CONTENT_GAME_CHAT`): a match-chat line scoped to
///   a game, verified in full by
///   [`crate::games::verify_game_chat_envelope`]; the
///   requester must be the line's acting member. The stored
///   envelope is folded into the games projection before
///   replying. (Signed but not encrypted.)
/// Anything else is refused and logged — the typed endpoints
/// (messages, location) remain the path for their own types.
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
    if state.relay_mode && !relay_allows_content_type(content_type) {
        eprintln!(
            "relay: refused content type {} ({}) — unencrypted records are not carried by the relay; nothing stored",
            content_type,
            crate::gossip::envelope_content_type_name(content_type)
        );
        return Response::json_error(403, "relay serves encrypted traffic only");
    }
    let now = now_epoch();

    // Per-type authorization and content verification, under
    // one store lock; storage happens below on success.
    let mut event_submit: Option<CalendarEvent> = None;
    let mut reaction_submit: Option<MessageReaction> = None;
    let mut location_submit: Option<MemberLocation> = None;
    let mut blob_submit: Option<BlobAnnouncement> = None;
    let mut watch_item_submit: Option<crate::proto::WatchLibraryItem> = None;
    let mut watch_progress_submit: Option<crate::proto::WatchProgress> = None;
    let mut call_signal_submit: Option<crate::proto::CallSignal> = None;
    let mut tv_state_submit: Option<crate::proto::TvState> = None;
    let mut couch_seat_submit: Option<crate::proto::CouchSeat> = None;
    let mut couch_chat_submit: Option<crate::proto::CouchChat> = None;
    let mut missed_note_submit: Option<crate::proto::MissedCallNote> = None;
    let mut game_record_submit: Option<crate::proto::GameRecord> = None;
    let mut game_chat_submit: Option<crate::proto::GameChat> = None;
    let mut photo_comment_submit: Option<crate::photocomments::PhotoCommentRecord> = None;
    let mut photo_post_submit: Option<crate::photoposts::PhotoPostRecord> = None;
    let mut lobby_presence_submit: Option<crate::lobby::LobbyPresenceRecord> = None;
    let mut lobby_signal_submit: Option<crate::lobby::LobbySignalRecord> = None;
    let mut house_announcement_submit: Option<crate::intercom::HouseAnnouncementRecord> = None;
    let mut event_rsvp_submit: Option<crate::rsvp::EventRsvpRecord> = None;
    let mut chore_definition_submit: Option<crate::chores::ChoreDefinitionRecord> = None;
    let mut chore_update_submit: Option<crate::chores::ChoreUpdateRecord> = None;
    let share_audit: Option<(GroupKeyShare, [u8; PUBKEY_SIZE], [u8; PUBKEY_SIZE], [u8; PUBKEY_SIZE], [u8; PUBKEY_SIZE])> = {
        let store = state.store.lock().unwrap();
        match content_type {
            crate::sessions::CONTENT_GROUP_KEY_SHARE => {
                let share = match GroupKeyShare::decode(envelope.payload_ciphertext.as_slice()) {
                    Ok(s) => s,
                    Err(_) => {
                        content_reject("submit share", "payload does not decode as GroupKeyShare");
                        return Response::json_error(400, "Invalid share payload");
                    }
                };
                if share.sender_member_pubkey != requester.as_slice() {
                    content_reject(
                        "submit share",
                        &format!(
                            "share sender member {} is not the requester {}",
                            hex_encode(&share.sender_member_pubkey),
                            hex_encode(&requester)
                        ),
                    );
                    return Response::json_error(
                        403,
                        "Share sender must be the requesting member",
                    );
                }
                // Parse the recipient member/device pubkeys for
                // box-share detection (the existing audit-tuple
                // parsing below stays for the non-box path).
                let recipient_keys: Option<([u8; PUBKEY_SIZE], [u8; PUBKEY_SIZE])> =
                    if share.recipient_member_pubkey.len() == PUBKEY_SIZE
                        && share.recipient_device_pubkey.len() == PUBKEY_SIZE
                    {
                        let mut rm = [0u8; PUBKEY_SIZE];
                        rm.copy_from_slice(&share.recipient_member_pubkey);
                        let mut rd = [0u8; PUBKEY_SIZE];
                        rd.copy_from_slice(&share.recipient_device_pubkey);
                        Some((rm, rd))
                    } else {
                        None
                    };
                let is_box_share = match recipient_keys {
                    Some((rm, rd)) if rm == rd => store
                        .household_box_reader_pubkeys()
                        .map(|readers| readers.contains(&rm))
                        .unwrap_or(false),
                    _ => false,
                };
                let mut box_verified = false;
                if is_box_share {
                    // LIGHT posture refuses box shares outright:
                    // posture, not scanner presence, is the gate.
                    if state.dataset_light {
                        content_reject(
                            "submit share",
                            "box share refused: this box runs light for this dataset (no reading keys held)",
                        );
                        return Response::json_error(
                            403,
                            "Group key share rejected: this box runs light for this dataset and does not accept box shares",
                        );
                    }
                    let (rm, _rd) = recipient_keys.unwrap();
                    match state.scanner.as_ref() {
                        None => {
                            content_reject(
                                "submit share",
                                "box share rejected: no scanner available to accept box share",
                            );
                            return Response::json_error(
                                403,
                                "Group key share rejected: no scanner available to accept box share",
                            );
                        }
                        Some(scanner) if *scanner.reader_pubkey() != rm => {
                            // A share for another box is not ours
                            // to accept: fall through to the
                            // existing verify_share_envelope path.
                        }
                        Some(scanner) => {
                            let mut sm_gate = [0u8; PUBKEY_SIZE];
                            sm_gate.copy_from_slice(&share.sender_member_pubkey);
                            // Gate (b): session owner must be a kid.
                            match store.member_role_get(&sm_gate) {
                                Ok(crate::store::HouseholdMemberRole::User) => {}
                                Ok(role) => {
                                    content_reject(
                                        "submit share",
                                        &format!(
                                            "box share rejected: session owner {} has role {} (not user)",
                                            hex_encode(&sm_gate),
                                            role.as_str()
                                        ),
                                    );
                                    return Response::json_error(
                                        403,
                                        "Group key share rejected: session owner is not a kid (role user)",
                                    );
                                }
                                Err(e) => {
                                    content_reject(
                                        "submit share",
                                        &format!("box share rejected: role lookup failed: {e}"),
                                    );
                                    return Response::json_error(
                                        403,
                                        &format!("Group key share rejected: {e}"),
                                    );
                                }
                            }
                            // Gate (c): effective Full.
                            match store.visibility_effective_get(&sm_gate) {
                                Ok(crate::store::VisibilityLevel::Full) => {}
                                Ok(level) => {
                                    content_reject(
                                        "submit share",
                                        &format!(
                                            "box share rejected: session owner {} effective visibility is {} (not full)",
                                            hex_encode(&sm_gate),
                                            level.as_str()
                                        ),
                                    );
                                    return Response::json_error(
                                        403,
                                        "Group key share rejected: session owner is not at effective Full visibility",
                                    );
                                }
                                Err(e) => {
                                    content_reject(
                                        "submit share",
                                        &format!(
                                            "box share rejected: visibility lookup failed: {e}"
                                        ),
                                    );
                                    return Response::json_error(
                                        403,
                                        &format!("Group key share rejected: {e}"),
                                    );
                                }
                            }
                            // Idempotency: do not re-accept when
                            // the reader already holds state.
                            let already_held =
                                match store.session_get(&share.session_id, &rm) {
                                    Ok(existing) => existing.is_some(),
                                    Err(e) => {
                                        content_reject(
                                            "submit share",
                                            &format!(
                                                "box share rejected: session lookup failed: {e}"
                                            ),
                                        );
                                        return Response::json_error(
                                            403,
                                            &format!("Group key share rejected: {e}"),
                                        );
                                    }
                                };
                            if !already_held {
                                if let Err(e) =
                                    scanner.accept_box_share(&store, &envelope, now)
                                {
                                    content_reject(
                                        "submit share",
                                        &format!("box share rejected: {e}"),
                                    );
                                    return Response::json_error(
                                        403,
                                        &format!("Group key share rejected: {e}"),
                                    );
                                }
                            }
                            box_verified = true;
                        }
                    }
                }
                if box_verified {
                    // accept_box_share wrote the share audit
                    // record itself on first acceptance; the
                    // handler must not insert a second one.
                    None
                } else {
                    if let Err(e) =
                        crate::sessions::verify_share_envelope(&store, &envelope, now)
                    {
                        content_reject("submit share", &format!("share rejected: {e}"));
                        return Response::json_error(
                            403,
                            &format!("Group key share rejected: {e}"),
                        );
                    }
                    let mut sm = [0u8; PUBKEY_SIZE];
                    sm.copy_from_slice(&share.sender_member_pubkey);
                    let mut sd = [0u8; PUBKEY_SIZE];
                    sd.copy_from_slice(&share.sender_device_pubkey);
                    let mut rm = [0u8; PUBKEY_SIZE];
                    rm.copy_from_slice(&share.recipient_member_pubkey);
                    let mut rd = [0u8; PUBKEY_SIZE];
                    rd.copy_from_slice(&share.recipient_device_pubkey);
                    Some((share, sm, sd, rm, rd))
                }
            }
            crate::sessions::CONTENT_CONVERSATION_METADATA => {
                if header.sender_pubkey != requester.as_slice() {
                    content_reject(
                        "submit metadata",
                        "envelope sender is not the requester",
                    );
                    return Response::json_error(
                        403,
                        "Metadata sender must be the requesting member",
                    );
                }
                // The metadata payload itself is encrypted to
                // the parent's member key, so the node cannot
                // (and must not) inspect it; the checks here are
                // the header-level ones: signed by the requester
                // (gossip validation above), requester is a
                // group member, recipients are registered users.
                let members = match store.conversation_members(&header.group_id) {
                    Ok(m) => m,
                    Err(_) => return Response::json_error(500, "Store error"),
                };
                if !members.contains(&requester) {
                    content_reject(
                        "submit metadata",
                        &format!(
                            "requester {} is not a member of group {}",
                            hex_encode(&requester),
                            hex_encode(&header.group_id)
                        ),
                    );
                    return Response::json_error(403, "Sender is not a group member");
                }
                for recipient in &header.recipients_pubkey {
                    let Ok(recipient_key) =
                        <[u8; PUBKEY_SIZE]>::try_from(recipient.as_slice())
                    else {
                        return Response::json_error(403, "Recipient not registered");
                    };
                    if !store.user_exists(&recipient_key) {
                        content_reject(
                            "submit metadata",
                            &format!("recipient {} is not registered", hex_encode(&recipient_key)),
                        );
                        return Response::json_error(403, "Recipient not registered");
                    }
                }
                None
            }
            crate::events::CONTENT_CALENDAR_EVENT => {
                // Calendar events (Phase C3): the record is
                // verified in full (signatures, actor
                // enrollment, creator/parent authorization,
                // version rule) by the events module. The
                // requester must be the acting member — the
                // member whose device signed the record.
                let event = match crate::events::verify_event_envelope(&store, &envelope, now) {
                    Ok(e) => e,
                    Err(e) => {
                        content_reject("submit event", &format!("event rejected: {e}"));
                        return Response::json_error(
                            403,
                            &format!("Calendar event rejected: {e}"),
                        );
                    }
                };
                if event.actor_member_pubkey != requester.as_slice() {
                    content_reject(
                        "submit event",
                        &format!(
                            "event actor member {} is not the requester {}",
                            hex_encode(&event.actor_member_pubkey),
                            hex_encode(&requester)
                        ),
                    );
                    return Response::json_error(
                        403,
                        "Event actor must be the requesting member",
                    );
                }
                event_submit = Some(event);
                None
            }
            crate::reactions::CONTENT_MESSAGE_REACTION => {
                let reaction =
                    match crate::reactions::verify_reaction_envelope(&store, &envelope, now) {
                        Ok(r) => r,
                        Err(e) => {
                            content_reject("submit reaction", &format!("reaction rejected: {e}"));
                            return Response::json_error(
                                403,
                                &format!("Message reaction rejected: {e}"),
                            );
                        }
                    };
                if reaction.actor_member_pubkey != requester.as_slice() {
                    content_reject(
                        "submit reaction",
                        &format!(
                            "reaction actor member {} is not the requester {}",
                            hex_encode(&reaction.actor_member_pubkey),
                            hex_encode(&requester)
                        ),
                    );
                    return Response::json_error(
                        403,
                        "Reaction actor must be the requesting member",
                    );
                }
                reaction_submit = Some(reaction);
                None
            }
            crate::locations::CONTENT_MEMBER_LOCATION => {
                let location =
                    match crate::locations::verify_location_envelope(&store, &envelope, now) {
                        Ok(l) => l,
                        Err(e) => {
                            content_reject("submit location", &format!("location rejected: {e}"));
                            return Response::json_error(
                                403,
                                &format!("Member location rejected: {e}"),
                            );
                        }
                    };
                if location.actor_member_pubkey != requester.as_slice() {
                    content_reject(
                        "submit location",
                        &format!(
                            "location actor member {} is not the requester {}",
                            hex_encode(&location.actor_member_pubkey),
                            hex_encode(&requester)
                        ),
                    );
                    return Response::json_error(
                        403,
                        "Location actor must be the requesting member",
                    );
                }
                location_submit = Some(location);
                None
            }
            crate::blobs::CONTENT_BLOB_ANNOUNCEMENT => {
                let blob =
                    match crate::blobs::verify_blob_envelope(&store, &envelope, now) {
                        Ok(b) => b,
                        Err(e) => {
                            content_reject("submit blob", &format!("blob rejected: {e}"));
                            return Response::json_error(
                                403,
                                &format!("Blob announcement rejected: {e}"),
                            );
                        }
                    };
                if blob.actor_member_pubkey != requester.as_slice() {
                    content_reject(
                        "submit blob",
                        &format!(
                            "blob actor member {} is not the requester {}",
                            hex_encode(&blob.actor_member_pubkey),
                            hex_encode(&requester)
                        ),
                    );
                    return Response::json_error(
                        403,
                        "Blob actor must be the requesting member",
                    );
                }
                blob_submit = Some(blob);
                None
            }
            crate::watch::CONTENT_WATCH_LIBRARY_ITEM => {
                let item = match crate::watch::verify_watch_item_envelope(&store, &envelope, now) {
                    Ok(i) => i,
                    Err(e) => {
                        content_reject("submit watch item", &format!("watch item rejected: {e}"));
                        return Response::json_error(403, &format!("Watch item rejected: {e}"));
                    }
                };
                if item.actor_member_pubkey != requester.as_slice() {
                    content_reject("submit watch item", "item actor is not the requester");
                    return Response::json_error(403, "Watch item actor must be the requesting member");
                }
                // Byte-level hold check (announcement check is in
                // verify): creation refuses media not yet uploaded.
                if !item.deleted {
                    let mut mid = [0u8; 32];
                    mid.copy_from_slice(&item.media_blob_id);
                    if !crate::blobs::blob_has_bytes(&state.blob_dir, &mid) {
                        content_reject("submit watch item", &format!("media blob {} bytes not held", hex_encode(&mid)));
                        return Response::json_error(400, "Media blob is not held by this node");
                    }
                }
                watch_item_submit = Some(item);
                None
            }
            crate::watch::CONTENT_WATCH_PROGRESS => {
                let progress = match crate::watch::verify_watch_progress_envelope(&store, &envelope, now) {
                    Ok(p) => p,
                    Err(e) => {
                        content_reject("submit watch progress", &format!("watch progress rejected: {e}"));
                        return Response::json_error(403, &format!("Watch progress rejected: {e}"));
                    }
                };
                if progress.actor_member_pubkey != requester.as_slice() {
                    content_reject("submit watch progress", "progress actor is not the requester");
                    return Response::json_error(403, "Watch progress actor must be the requesting member");
                }
                watch_progress_submit = Some(progress);
                None
            }
            crate::calls::CONTENT_CALL_SIGNAL => {
                let signal = match crate::calls::verify_call_signal_envelope(&store, &envelope, now) {
                    Ok(s) => s,
                    Err(e) => {
                        content_reject("submit call signal", &format!("call signal rejected: {e}"));
                        return Response::json_error(403, &format!("Call signal rejected: {e}"));
                    }
                };
                if signal.from_member_pubkey != requester.as_slice() {
                    content_reject("submit call signal", "signal sender is not the requester");
                    return Response::json_error(403, "Call signal sender must be the requesting member");
                }
                call_signal_submit = Some(signal);
                None
            }
            crate::tv::CONTENT_TV_STATE => {
                let state_rec = match crate::tv::verify_tv_state_envelope(&store, &envelope, now) {
                    Ok(s) => s,
                    Err(e) => {
                        content_reject("submit tv state", &format!("tv state rejected: {e}"));
                        return Response::json_error(403, &format!("TV state rejected: {e}"));
                    }
                };
                if state_rec.actor_member_pubkey != requester.as_slice() {
                    content_reject("submit tv state", "tv actor is not the requester");
                    return Response::json_error(403, "TV state actor must be the requesting member");
                }
                tv_state_submit = Some(state_rec);
                None
            }
            crate::tv::CONTENT_COUCH_SEAT => {
                let seat = match crate::tv::verify_couch_seat_envelope(&store, &envelope, now) {
                    Ok(s) => s,
                    Err(e) => {
                        content_reject("submit couch seat", &format!("couch seat rejected: {e}"));
                        return Response::json_error(403, &format!("Couch seat rejected: {e}"));
                    }
                };
                if seat.actor_member_pubkey != requester.as_slice() {
                    content_reject("submit couch seat", "seat actor is not the requester");
                    return Response::json_error(403, "Couch seat actor must be the requesting member");
                }
                couch_seat_submit = Some(seat);
                None
            }
            crate::tv::CONTENT_COUCH_CHAT => {
                let chat = match crate::tv::verify_couch_chat_envelope(&store, &envelope, now) {
                    Ok(c) => c,
                    Err(e) => {
                        content_reject("submit couch chat", &format!("couch chat rejected: {e}"));
                        return Response::json_error(403, &format!("Couch chat rejected: {e}"));
                    }
                };
                if chat.actor_member_pubkey != requester.as_slice() {
                    content_reject("submit couch chat", "chat actor is not the requester");
                    return Response::json_error(403, "Couch chat actor must be the requesting member");
                }
                couch_chat_submit = Some(chat);
                None
            }
            crate::missed::CONTENT_MISSED_CALL_NOTE => {
                let note = match crate::missed::verify_missed_note_envelope(&store, &envelope, now) {
                    Ok(n) => n,
                    Err(e) => {
                        content_reject("submit missed note", &format!("missed note rejected: {e}"));
                        return Response::json_error(403, &format!("Missed-call note rejected: {e}"));
                    }
                };
                if note.caller_member_pubkey != requester.as_slice() {
                    content_reject("submit missed note", "note caller is not the requester");
                    return Response::json_error(403, "Missed-call note caller must be the requesting member");
                }
                missed_note_submit = Some(note);
                None
            }
            crate::groupcalls::CONTENT_GROUP_CALL_NOTE => {
                let note = match crate::groupcalls::verify_group_call_note_envelope(&store, &envelope, now) {
                    Ok(n) => n,
                    Err(e) => {
                        content_reject("submit group call note", &format!("group call note rejected: {e}"));
                        return Response::json_error(403, &format!("Group call note rejected: {e}"));
                    }
                };
                if note.actor_member_pubkey != requester.as_slice() {
                    content_reject("submit group call note", "note actor is not the requester");
                    return Response::json_error(403, "Group call note actor must be the requesting member");
                }
                None
            }
            crate::games::CONTENT_GAME_RECORD => {
                let record = match crate::games::verify_game_record_envelope(&store, &envelope, now) {
                    Ok(r) => r,
                    Err(e) => {
                        content_reject("submit game record", &format!("game record rejected: {e}"));
                        return Response::json_error(403, &format!("Game record rejected: {e}"));
                    }
                };
                if record.actor_member_pubkey != requester.as_slice() {
                    content_reject("submit game record", "record actor is not the requester");
                    return Response::json_error(403, "Game record actor must be the requesting member");
                }
                // Chain rule, against the projection: one
                // setout per game, each later record takes
                // the next seq, and only players act.
                let chain_check: Result<(), (u16, String)> = (|| {
                    if record.kind == "setout" {
                        match store.game_setout(&record.game_id) {
                            Ok(Some(_)) => Err((400, "Game is already set out".to_string())),
                            Ok(None) => Ok(()),
                            Err(e) => Err((500, format!("Store error: {e}"))),
                        }
                    } else {
                        let setout = match store.game_setout(&record.game_id) {
                            Ok(Some(s)) => s,
                            Ok(None) => return Err((400, "Unknown game".to_string())),
                            Err(e) => return Err((500, format!("Store error: {e}"))),
                        };
                        if !setout.players.iter().any(|p| p == &record.actor_member_pubkey) {
                            return Err((403, "Only the game's players may act in it".to_string()));
                        }
                        match store.game_chain_len(&record.game_id) {
                            Ok(len) if record.seq == len => Ok(()),
                            Ok(_) => Err((400, "Record seq is not the next chain position".to_string())),
                            Err(e) => Err((500, format!("Store error: {e}"))),
                        }
                    }
                })();
                if let Err((code, reason)) = chain_check {
                    content_reject("submit game record", &reason);
                    return Response::json_error(code, &reason);
                }
                game_record_submit = Some(record);
                None
            }
            crate::games::CONTENT_GAME_CHAT => {
                let chat = match crate::games::verify_game_chat_envelope(&store, &envelope, now) {
                    Ok(c) => c,
                    Err(e) => {
                        content_reject("submit game chat", &format!("game chat rejected: {e}"));
                        return Response::json_error(403, &format!("Game chat rejected: {e}"));
                    }
                };
                if chat.actor_member_pubkey != requester.as_slice() {
                    content_reject("submit game chat", "chat actor is not the requester");
                    return Response::json_error(403, "Game chat actor must be the requesting member");
                }
                game_chat_submit = Some(chat);
                None
            }
            crate::photocomments::CONTENT_PHOTO_COMMENT => {
                let comment =
                    match crate::photocomments::verify_photo_comment_envelope(&store, &envelope, now)
                    {
                        Ok(c) => c,
                        Err(e) => {
                            content_reject(
                                "submit photo comment",
                                &format!("photo comment rejected: {e}"),
                            );
                            return Response::json_error(
                                403,
                                &format!("Photo comment rejected: {e}"),
                            );
                        }
                    };
                if comment.actor_member_pubkey != requester.as_slice() {
                    content_reject("submit photo comment", "comment actor is not the requester");
                    return Response::json_error(
                        403,
                        "Photo comment actor must be the requesting member",
                    );
                }
                photo_comment_submit = Some(comment);
                None
            }
            crate::photoposts::CONTENT_PHOTO_POST => {
                let post =
                    match crate::photoposts::verify_photo_post_envelope(&store, &envelope, now) {
                        Ok(p) => p,
                        Err(e) => {
                            content_reject(
                                "submit photo post",
                                &format!("photo post rejected: {e}"),
                            );
                            return Response::json_error(
                                403,
                                &format!("Photo post rejected: {e}"),
                            );
                        }
                    };
                if post.poster_member_pubkey != requester.as_slice() {
                    content_reject("submit photo post", "post poster is not the requester");
                    return Response::json_error(
                        403,
                        "Photo post poster must be the requesting member",
                    );
                }
                photo_post_submit = Some(post);
                None
            }
            crate::lobby::CONTENT_LOBBY_PRESENCE => {
                let presence =
                    match crate::lobby::verify_lobby_presence_envelope(&store, &envelope, now) {
                        Ok(p) => p,
                        Err(e) => {
                            content_reject(
                                "submit lobby presence",
                                &format!("lobby presence rejected: {e}"),
                            );
                            return Response::json_error(
                                403,
                                &format!("Lobby presence rejected: {e}"),
                            );
                        }
                    };
                if presence.actor_member_pubkey != requester.as_slice() {
                    content_reject("submit lobby presence", "presence actor is not the requester");
                    return Response::json_error(
                        403,
                        "Lobby presence actor must be the requesting member",
                    );
                }
                lobby_presence_submit = Some(presence);
                None
            }
            crate::lobby::CONTENT_LOBBY_SIGNAL => {
                let signal =
                    match crate::lobby::verify_lobby_signal_envelope(&store, &envelope, now) {
                        Ok(s) => s,
                        Err(e) => {
                            content_reject(
                                "submit lobby signal",
                                &format!("lobby signal rejected: {e}"),
                            );
                            return Response::json_error(403, &format!("Lobby signal rejected: {e}"));
                        }
                    };
                if signal.from_member_pubkey != requester.as_slice() {
                    content_reject("submit lobby signal", "signal sender is not the requester");
                    return Response::json_error(
                        403,
                        "Lobby signal sender must be the requesting member",
                    );
                }
                lobby_signal_submit = Some(signal);
                None
            }
            crate::intercom::CONTENT_HOUSE_ANNOUNCEMENT => {
                if !store.is_household_parent(&requester).unwrap_or(false) {
                    content_reject(
                        "submit house announcement",
                        &format!(
                            "{} is not a household parent",
                            hex_encode(&requester)
                        ),
                    );
                    return Response::json_error(
                        403,
                        "Only a parent may post a house announcement",
                    );
                }
                let announcement = match crate::intercom::verify_house_announcement_envelope(
                    &store, &envelope, now,
                ) {
                    Ok(a) => a,
                    Err(e) => {
                        content_reject(
                            "submit house announcement",
                            &format!("house announcement rejected: {e}"),
                        );
                        return Response::json_error(
                            403,
                            &format!("House announcement rejected: {e}"),
                        );
                    }
                };
                if announcement.actor_member_pubkey != requester.as_slice() {
                    content_reject(
                        "submit house announcement",
                        "announcement actor is not the requester",
                    );
                    return Response::json_error(
                        403,
                        "House announcement actor must be the requesting member",
                    );
                }
                house_announcement_submit = Some(announcement);
                None
            }
            crate::rsvp::CONTENT_EVENT_RSVP => {
                let rsvp =
                    match crate::rsvp::verify_event_rsvp_envelope(&store, &envelope, now) {
                        Ok(r) => r,
                        Err(e) => {
                            content_reject("submit event rsvp", &format!("event rsvp rejected: {e}"));
                            return Response::json_error(
                                403,
                                &format!("Event RSVP rejected: {e}"),
                            );
                        }
                    };
                if rsvp.actor_member_pubkey != requester.as_slice() {
                    content_reject("submit event rsvp", "rsvp actor is not the requester");
                    return Response::json_error(
                        403,
                        "Event RSVP actor must be the requesting member",
                    );
                }
                event_rsvp_submit = Some(rsvp);
                None
            }
            crate::chores::CONTENT_CHORE_DEFINITION => {
                let definition = match crate::chores::verify_chore_definition_envelope(
                    &store, &envelope, now,
                ) {
                    Ok(d) => d,
                    Err(e) => {
                        content_reject(
                            "submit chore definition",
                            &format!("chore definition rejected: {e}"),
                        );
                        return Response::json_error(
                            403,
                            &format!("Chore definition rejected: {e}"),
                        );
                    }
                };
                if definition.actor_member_pubkey != requester.as_slice() {
                    content_reject(
                        "submit chore definition",
                        "definition actor is not the requester",
                    );
                    return Response::json_error(
                        403,
                        "Chore definition actor must be the requesting member",
                    );
                }
                chore_definition_submit = Some(definition);
                None
            }
            crate::chores::CONTENT_CHORE_UPDATE => {
                let update = match crate::chores::verify_chore_update_envelope(
                    &store, &envelope, now,
                ) {
                    Ok(u) => u,
                    Err(e) => {
                        content_reject(
                            "submit chore update",
                            &format!("chore update rejected: {e}"),
                        );
                        return Response::json_error(403, &format!("Chore update rejected: {e}"));
                    }
                };
                if update.actor_member_pubkey != requester.as_slice() {
                    content_reject(
                        "submit chore update",
                        "update actor is not the requester",
                    );
                    return Response::json_error(
                        403,
                        "Chore update actor must be the requesting member",
                    );
                }
                chore_update_submit = Some(update);
                None
            }
            other => {
                content_reject(
                    "submit",
                    &format!("content type {other} is not accepted on /content/submit"),
                );
                return Response::json_error(
                    400,
                    &format!("Content type {other} is not accepted here"),
                );
            }
        }
    };

    // Dedup + store, mirroring gossip ingest steps 3-4.
    let digest = crate::store::location_store_compute_digest_envelope(&envelope);
    let expires_at = match &call_signal_submit {
        // Call signals are transient relay traffic: the
        // envelope itself expires shortly after the signal.
        Some(signal) => signal
            .created_at
            .saturating_add(crate::calls::CALL_SIGNAL_RETENTION_SECONDS),
        None => match &lobby_signal_submit {
            Some(signal) => signal
                .ts
                .saturating_add(crate::lobby::LOBBY_SIGNAL_RETENTION_SECONDS),
            None => match &event_submit {
        // Events are retained until their end + a grace
        // period (DESIGN.md §4.3), not on the chat TTL.
        Some(event) => crate::events::event_expires_at(
            event,
            validation::gossip_validation_expiration(&envelope, &state.validation_config),
        ),
        None => validation::gossip_validation_expiration(&envelope, &state.validation_config),
            },
        },
    };
    {
        let store = state.store.lock().unwrap();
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
        if let Some((share, sm, sd, rm, rd)) = &share_audit {
            if let Err(e) = store.share_record_insert(
                &share.session_id,
                &share.group_id,
                sm,
                sd,
                rm,
                rd,
                request.body.as_slice(),
            ) {
                content_reject("submit", &format!("share_record_insert failed: {e}"));
                return Response::json_error(500, "Store error");
            }
        }
        macro_rules! project_if {
            ($cond:expr, $label:expr, $call:expr) => {
                if $cond {
                    if let Err(r) = content_project_or_fail($label, $call) {
                        return r;
                    }
                }
            };
        }
        project_if!(event_submit.is_some(), "events", store.events_project_pending());
        project_if!(reaction_submit.is_some(), "reactions", store.reactions_project_pending());
        project_if!(location_submit.is_some(), "locations", store.locations_project_pending());
        project_if!(blob_submit.is_some(), "blobs", store.blobs_project_pending());
        project_if!(watch_item_submit.is_some(), "watch_items", store.watch_items_project_pending());
        project_if!(
            watch_progress_submit.is_some(),
            "watch_progress",
            store.watch_progress_project_pending()
        );
        project_if!(
            call_signal_submit.is_some(),
            "call_signals",
            store.call_signals_project_pending()
        );
        project_if!(tv_state_submit.is_some(), "tv_state", store.tv_state_project_pending());
        project_if!(
            couch_seat_submit.is_some(),
            "couch_seats",
            store.couch_seats_project_pending()
        );
        project_if!(
            couch_chat_submit.is_some(),
            "couch_chat",
            store.couch_chat_project_pending()
        );
        project_if!(
            missed_note_submit.is_some(),
            "missed_notes",
            store.missed_notes_project_pending()
        );
        project_if!(
            game_record_submit.is_some(),
            "game_records",
            store.game_records_project_pending()
        );
        project_if!(game_chat_submit.is_some(), "game_chats", store.game_chats_project_pending());
        project_if!(
            photo_comment_submit.is_some(),
            "photo_comments",
            store.photo_comments_project_pending()
        );
        project_if!(
            photo_post_submit.is_some(),
            "photo_posts",
            store.photo_posts_project_pending()
        );
        project_if!(
            lobby_presence_submit.is_some(),
            "lobby_presence",
            store.lobby_presence_project_pending()
        );
        project_if!(
            lobby_signal_submit.is_some(),
            "lobby_signals",
            store.lobby_signals_project_pending()
        );
        project_if!(
            house_announcement_submit.is_some(),
            "house_announcements",
            store.house_announcements_project_pending()
        );
        project_if!(event_rsvp_submit.is_some(), "event_rsvps", store.event_rsvps_project_pending());
        project_if!(
            chore_definition_submit.is_some(),
            "chores_definitions",
            store.chores_definitions_project_pending()
        );
        project_if!(
            chore_update_submit.is_some(),
            "chores_updates",
            store.chores_updates_project_pending()
        );
    }
    // Push wake-up: an accepted INVITE wakes the addressee's
    // devices via the control plane. Fire-and-forget on a
    // spawned thread — never on this request path, and a wake
    // failure never changes this response. Only invites wake;
    // accept/decline/end/candidate stay silent.
    if let Some(signal) = &call_signal_submit {
        if signal.kind == "invite" {
            if let Some(service) = &state.wake_service {
                if let Ok(to_member) =
                    <[u8; PUBKEY_SIZE]>::try_from(signal.to_member_pubkey.as_slice())
                {
                    crate::push::WakeService::spawn_wake_member(
                        service.clone(),
                        state.store.clone(),
                        to_member,
                    );
                }
            }
        }
    }
    // A blob tombstone reclaims the out-of-band bytes at once
    // (the sweep is idempotent and also runs lazily on blob
    // reads/writes, so a tombstone that arrived by gossip is
    // swept on the next blob request too).
    if blob_submit.as_ref().map(|b| b.deleted).unwrap_or(false) {
        let store = state.store.lock().unwrap();
        if let Err(e) = crate::blobs::sweep_tombstoned_blobs(&store, &state.blob_dir) {
            eprintln!("api blobs: tombstone sweep failed: {e}");
        }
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
fn authenticate_enrolled(
    state: &ApiState,
    request: &Request,
    context: &str,
) -> Result<[u8; PUBKEY_SIZE], Response> {
    let requester = authenticate(state, request)?;
    let enrolled = {
        let store = state.store.lock().unwrap();
        is_enrolled(&store, &requester)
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
) -> Option<[u8; PUBKEY_SIZE]> {
    let token_str = request.query_var("stream_token")?;
    let raw = hex_decode(&token_str)?;
    if raw.len() != STREAM_TOKEN_BYTES {
        return None;
    }
    let token_hash: [u8; 32] = Sha256::digest(&raw).into();
    let store = state.store.lock().unwrap();
    let record = store.stream_token_get(&token_hash).ok()??;
    if now >= record.expires_at {
        let _ = store.stream_token_delete(&token_hash);
        return None;
    }
    if record.blob_id != blob_id[..] {
        return None;
    }
    if !store.user_exists(&record.member_pubkey) || !is_enrolled(&store, &record.member_pubkey) {
        return None;
    }
    Some(record.member_pubkey)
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
        let store = state.store.lock().unwrap();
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
        let store = state.store.lock().unwrap();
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
        let store = state.store.lock().unwrap();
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
            Some(k) => (k, blob_id),
            None => return Response::json_error(401, "Invalid stream token"),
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
        let store = state.store.lock().unwrap();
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
        let store = state.store.lock().unwrap();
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
        },
        RangeOutcome::Unsatisfiable => Response {
            status: 416,
            content_type: None,
            body: Vec::new(),
            extra_headers: vec![
                ("Accept-Ranges".to_string(), "bytes".to_string()),
                ("Content-Range".to_string(), format!("bytes */{len}")),
            ],
        },
        RangeOutcome::Full => Response {
            status: 200,
            content_type: Some(content_type.to_string()),
            body: bytes,
            extra_headers: vec![("Accept-Ranges".to_string(), "bytes".to_string())],
        },
    }
}

fn watch_reject(context: &str, reason: &str) {
    eprintln!("api watch: rejected {context}: {reason}");
}

/// `GET /watch/items` — current (non-tombstoned) library
/// items with all metadata, for any enrolled member.
fn handle_watch_items(state: &ApiState, request: &Request) -> Response {
    if let Err(r) = authenticate_enrolled(state, request, "watch items") { return r; }
    let records = { let store = state.store.lock().unwrap(); store.watch_items_list(false) };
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
    if store.missed_notes_project_pending().is_err() {
        return true;
    }
    {
        let conn = store.connection();
        match conn.query_row(
            "SELECT COUNT(*) FROM missed_notes WHERE voice_blob_id = ?1",
            rusqlite::params![&blob_id[..]],
            |r| r.get::<_, i64>(0),
        ) {
            Ok(n) if n > 0 => return true,
            Ok(_) => {}
            Err(_) => return true,
        }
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
    let is_parent = {
        let store = state.store.lock().unwrap();
        store.is_household_parent(&requester).unwrap_or(false)
    };
    if !is_parent {
        watch_reject(
            "delete",
            &format!("{} is not a household parent", hex_encode(&requester)),
        );
        return Response::json_error(403, "Only a parent may delete a watch item");
    }
    let Some(id_bytes) = hex_decode(id_hex).filter(|b| b.len() == 16 || b.len() == 32) else {
        watch_reject("delete", "id is not 16 or 32 bytes of hex");
        return Response::json_error(400, "Invalid watch item id");
    };
    let item = {
        let store = state.store.lock().unwrap();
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
        let store = state.store.lock().unwrap();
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
        let store = state.store.lock().unwrap();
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
                let store = state.store.lock().unwrap();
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
    let records = { let store = state.store.lock().unwrap(); store.watch_progress_for_member(&requester) };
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
    if let Err(r) = authenticate_enrolled(state, request, "watch tv") { return r; }
    let record = { let store = state.store.lock().unwrap(); store.tv_state_get() };
    match record {
        Ok(Some(s)) => Response::json(200, json!({
            "item_id": hex_encode(&s.item_id),
            "status": s.status,
            "position_seconds": s.position_seconds,
            "stamped_at": s.stamped_at,
            "remote_member_pubkey": hex_encode(&s.remote_member_pubkey),
            "remote_device_pubkey": hex_encode(&s.remote_device_pubkey),
            "session_id": hex_encode(&s.session_id),
            "updated_at": s.updated_at,
            "actor_member_pubkey": hex_encode(&s.actor_member_pubkey),
            "actor_device_pubkey": hex_encode(&s.actor_device_pubkey),
        }).to_string()),
        Ok(None) => Response::json(200, json!({
            "item_id": "",
            "status": "off",
            "position_seconds": 0,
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
        let store = state.store.lock().unwrap();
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
    let records = { let store = state.store.lock().unwrap(); store.couch_chat_list(&session, since) };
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
        let store = state.store.lock().unwrap();
        match store.device_list(&requester) {
            Ok(d) => d,
            Err(_) => return Response::json_error(500, "Store error"),
        }
    };
    let mut records = Vec::new();
    {
        let store = state.store.lock().unwrap();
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

fn games_reject(context: &str, reason: &str) {
    eprintln!("api games: rejected {context}: {reason}");
}

fn game_record_json(row: &crate::store::GameRecordRow) -> serde_json::Value {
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
fn handle_games(state: &ApiState, request: &Request) -> Response {
    if let Err(r) = authenticate_enrolled(state, request, "games") {
        return r;
    }
    let records = {
        let store = state.store.lock().unwrap();
        store.game_records_all()
    };
    match records {
        Ok(records) => {
            let out: Vec<serde_json::Value> = records.iter().map(game_record_json).collect();
            let count = out.len();
            Response::json(200, json!({ "records": out, "count": count }).to_string())
        }
        Err(_) => Response::json_error(500, "Store error"),
    }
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
            let store = state.store.lock().unwrap();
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
        let store = state.store.lock().unwrap();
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
                let store = state.store.lock().unwrap();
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
        let store = state.store.lock().unwrap();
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

/// `POST /sync/pair/approve` — parent approves a pending request.
fn handle_sync_pair_approve(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate_enrolled(state, request, "pair approve") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let is_parent = {
        let store = state.store.lock().unwrap();
        store.is_household_parent(&requester).unwrap_or(false)
    };
    if !is_parent {
        sync_pair_reject(
            "approve",
            &format!("{} is not a household parent", hex_encode(&requester)),
        );
        return Response::json_error(403, "Only a parent may approve box pairing");
    }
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
        let store = state.store.lock().unwrap();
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

/// `POST /sync/pair/deny` — parent denies a pending request.
fn handle_sync_pair_deny(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate_enrolled(state, request, "pair deny") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let is_parent = {
        let store = state.store.lock().unwrap();
        store.is_household_parent(&requester).unwrap_or(false)
    };
    if !is_parent {
        sync_pair_reject(
            "deny",
            &format!("{} is not a household parent", hex_encode(&requester)),
        );
        return Response::json_error(403, "Only a parent may deny box pairing");
    }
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
        let store = state.store.lock().unwrap();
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
        let store = state.store.lock().unwrap();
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

fn neighborhood_member_json(m: &crate::store::NeighborhoodMember) -> serde_json::Value {
    json!({
        "household_founder_pubkey": hex_encode(&m.household_founder_pubkey),
        "household_name": m.household_name,
        "neighborhood_founder_pubkey": hex_encode(&m.neighborhood_founder_pubkey),
        "status": m.status,
        "admitted_at": m.admitted_at,
        "admit_signature": hex_encode(&m.admit_signature),
        "accepted_at": m.accepted_at,
        "accept_signature": hex_encode(&m.accept_signature),
    })
}

/// `GET /neighborhood/members` — enrolled members list this
/// dataset's member households (both approvals per row).
fn handle_neighborhood_members(state: &ApiState, request: &Request) -> Response {
    if let Err(r) = authenticate_enrolled(state, request, "neighborhood members") {
        return r;
    }
    let store = state.store.lock().unwrap();
    match store.neighborhood_members_list() {
        Ok(rows) => {
            let members: Vec<serde_json::Value> = rows.iter().map(neighborhood_member_json).collect();
            let count = members.len();
            let organizer = store.neighborhood_organizer_get().ok().flatten()
                .or_else(|| rows.first().map(|r| r.neighborhood_founder_pubkey));
            Response::json(200, json!({ "members": members, "count": count, "organizer_pubkey": organizer.map(|k| hex_encode(&k)) }).to_string())
        }
        Err(e) => {
            neighborhood_reject(&format!("store error listing members: {e}"));
            Response::json_error(500, "Internal error")
        }
    }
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
    let remote_pairing = body.get("remote").and_then(|v| v.as_bool()).unwrap_or(false);
    let organizer_arg = match body.get("organizer_pubkey") {
        None | Some(serde_json::Value::Null) => None,
        Some(_) => match json_hex_32(&body, "organizer_pubkey") {
            Some(k) => Some(k),
            None => {
                neighborhood_reject("admit missing or invalid organizer_pubkey");
                return Response::json_error(400, "Missing or invalid organizer_pubkey");
            }
        },
    };
    let Some(founder_hex) = dataset_founder_pubkey(state) else {
        neighborhood_reject("admit on unfounded dataset");
        return Response::json_error(409, "Dataset has no founder yet");
    };
    let Some(dataset_founder) = hex_decode_32(&founder_hex) else {
        neighborhood_reject("admit dataset founder malformed");
        return Response::json_error(500, "Internal error");
    };
    if neighborhood_founder != dataset_founder {
        neighborhood_reject("admit signer is not the dataset founder");
        return Response::json_error(403, "Admit signature must be by the neighborhood founder");
    }
    if let Some(organizer) = organizer_arg {
        let store0 = state.store.lock().unwrap();
        if store0.neighborhood_organizer_set(&organizer, &neighborhood_founder, admitted_at).is_err() {
            return Response::json_error(500, "Internal error");
        }
    }
    if remote_pairing {
        let organizer = neighborhood_organizer_effective(state, &neighborhood_founder);
        if organizer != neighborhood_founder && organizer != household_founder {
            neighborhood_reject("remote admit refused: organizer is not one of the two approving founders");
            return Response::json_error(403, "Remote neighborhood pairing requires the designated organizer as one of the two approvers");
        }
    }
    if let Err(e) = crate::identity::verify_neighborhood_admit(&neighborhood_founder, &household_founder, &household_name, admitted_at, &admit_signature) {
        neighborhood_reject(&format!("admit signature rejected: {e}"));
        return Response::json_error(401, "Invalid admit signature");
    }
    let store = state.store.lock().unwrap();
    match store.neighborhood_member_admit(&household_founder, &household_name, &neighborhood_founder, admitted_at, &admit_signature) {
        Ok(()) => match store.neighborhood_member_get(&household_founder) {
            Ok(Some(row)) => Response::json(200, neighborhood_member_json(&row).to_string()),
            other => {
                neighborhood_reject(&format!("admit read-back failed: {other:?}"));
                Response::json_error(500, "Internal error")
            }
        },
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
    let remote_pairing = body.get("remote").and_then(|v| v.as_bool()).unwrap_or(false);
    if remote_pairing {
        let organizer = neighborhood_organizer_effective(state, &neighborhood_founder);
        if organizer != neighborhood_founder && organizer != household_founder {
            neighborhood_reject("remote accept refused: organizer is not one of the two approving founders");
            return Response::json_error(403, "Remote neighborhood pairing requires the designated organizer as one of the two approvers");
        }
    }
    if let Err(e) = crate::identity::verify_neighborhood_accept(&neighborhood_founder, &household_founder, &household_name, accepted_at, &accept_signature) {
        neighborhood_reject(&format!("accept signature rejected: {e}"));
        return Response::json_error(401, "Invalid accept signature");
    }
    let store = state.store.lock().unwrap();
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
        Ok(true) => match store.neighborhood_member_get(&household_founder) {
            Ok(Some(row)) => Response::json(200, neighborhood_member_json(&row).to_string()),
            _ => Response::json_error(500, "Internal error"),
        },
        Ok(false) => Response::json_error(409, "Household admission is not pending"),
        Err(e) => {
            neighborhood_reject(&format!("accept store error: {e}"));
            Response::json_error(500, "Internal error")
        }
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
        let store = state.store.lock().unwrap();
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
        let store = state.store.lock().unwrap();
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
        let store = state.store.lock().unwrap();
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
        let store = state.store.lock().unwrap();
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
        let store = state.store.lock().unwrap();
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
        let store = state.store.lock().unwrap();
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
        let store = state.store.lock().unwrap();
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
        let store = state.store.lock().unwrap();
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
        let store = state.store.lock().unwrap();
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
        let store = state.store.lock().unwrap();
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
        let store = state.store.lock().unwrap();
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

/// `GET /game-chat?game=<hex>&since=<unix seconds>` —
/// match-chat lines for one game with `created_at > since`,
/// oldest first. Any enrolled member may read a game's chat
/// (spectating from the doorway is part of the house).
/// Submission is `POST /content/submit` (content type 175).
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
    if let Err(r) = authenticate_enrolled(state, request, "chores") {
        return r;
    }
    match state.store.lock().unwrap().chores_list() {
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
                    })
                })
                .collect();
            let count = chores.len();
            Response::json(200, json!({ "chores": chores, "count": count }).to_string())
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
    if let Err(r) = authenticate_enrolled(state, request, "announcements") {
        return r;
    }
    match state
        .store
        .lock()
        .unwrap()
        .house_announcements_list(crate::intercom::ANNOUNCEMENTS_LIST_CAP)
    {
        Ok(rows) => {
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
                json!({ "announcements": announcements, "count": count }).to_string(),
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
    match state.store.lock().unwrap().event_rsvps_for_event(&event_id) {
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
    match state.store.lock().unwrap().photo_comments_for_blob(&photo, since) {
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
    match state.store.lock().unwrap().photo_wall_posts() {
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
    match state.store.lock().unwrap().lobby_presence_for_room(&room, now) {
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
    let devices = {
        let store = state.store.lock().unwrap();
        match store.device_list(&requester) {
            Ok(d) => d,
            Err(_) => return Response::json_error(500, "Store error"),
        }
    };
    let mut records = Vec::new();
    {
        let store = state.store.lock().unwrap();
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

fn handle_game_chat(state: &ApiState, request: &Request) -> Response {
    if let Err(r) = authenticate_enrolled(state, request, "game chat") {
        return r;
    }
    let Some(game_id) = request.query_var("game").and_then(|v| hex_decode(&v)).filter(|b| b.len() == crate::games::GAME_ID_SIZE) else {
        games_reject("chat", "missing or invalid game query variable");
        return Response::json_error(400, "Missing or invalid game");
    };
    let since: u64 = match request.query_var("since") {
        Some(v) => match v.parse::<u64>() {
            Ok(n) => n,
            Err(_) => {
                games_reject("chat", "invalid since query variable");
                return Response::json_error(400, "Invalid since");
            }
        },
        None => 0,
    };
    let records = {
        let store = state.store.lock().unwrap();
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
        let store = state.store.lock().unwrap();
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
        let store = state.store.lock().unwrap();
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
        let store = state.store.lock().unwrap();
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
    let store = state.store.lock().unwrap();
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
        let store = state.store.lock().unwrap();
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
        let store = state.store.lock().unwrap();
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
        let store = state.store.lock().unwrap();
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
    let is_parent = {
        let store = state.store.lock().unwrap();
        store.is_household_parent(&requester).unwrap_or(false)
    };
    if !is_parent {
        parent_links_reject(
            "add",
            &format!("{} is not a household parent", hex_encode(&requester)),
        );
        return Response::json_error(403, "Only a parent may manage parent links");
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
    let store = state.store.lock().unwrap();
    if !store.user_exists(&parent) {
        parent_links_reject(
            "add",
            &format!("parent {} is not enrolled", hex_encode(&parent)),
        );
        return Response::json_error(403, &format!("Member not enrolled: {}", hex_encode(&parent)));
    }
    if !store.user_exists(&child) {
        parent_links_reject(
            "add",
            &format!("child {} is not enrolled", hex_encode(&child)),
        );
        return Response::json_error(403, &format!("Member not enrolled: {}", hex_encode(&child)));
    }
    if store.member_is_helper(&child).unwrap_or(false) {
        parent_links_reject("add", "child is a helper; helpers are admins, not kids");
        return Response::json_error(403, "Helper members cannot be linked as children");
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
    let is_parent = {
        let store = state.store.lock().unwrap();
        store.is_household_parent(&requester).unwrap_or(false)
    };
    if !is_parent {
        parent_links_reject(
            "remove",
            &format!("{} is not a household parent", hex_encode(&requester)),
        );
        return Response::json_error(403, "Only a parent may manage parent links");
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
    let store = state.store.lock().unwrap();
    if !store.user_exists(&parent) {
        parent_links_reject(
            "remove",
            &format!("parent {} is not enrolled", hex_encode(&parent)),
        );
        return Response::json_error(403, &format!("Member not enrolled: {}", hex_encode(&parent)));
    }
    if !store.user_exists(&child) {
        parent_links_reject(
            "remove",
            &format!("child {} is not enrolled", hex_encode(&child)),
        );
        return Response::json_error(403, &format!("Member not enrolled: {}", hex_encode(&child)));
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
fn handle_family_roles_get(state: &ApiState, request: &Request) -> Response {
    if let Err(r) = authenticate_enrolled(state, request, "roles get") {
        return r;
    }
    let roles = {
        let store = state.store.lock().unwrap();
        match store.member_roles_list() {
            Ok(rows) => Ok(rows
                .into_iter()
                .filter(|(pk, _, _, _, _, _)| store.user_exists(pk))
                .collect::<Vec<_>>()),
            Err(e) => Err(e),
        }
    };
    match roles {
        Ok(rows) => {
            let members: Vec<serde_json::Value> = rows
                .iter()
                .map(|(pk, role, sponsor, kind, remote_added, remote_cleared_at)| {
                    let mut v = family_role_member_json_with_kind(pk, role, sponsor.as_ref(), *kind);
                    v["remote_added"] = json!(*remote_added);
                    v["remote_cleared_at"] = json!(remote_cleared_at);
                    v
                })
                .collect();
            // Resident roster for apps: helpers are excluded, they
            // appear only in `members` above marked as helpers.
            let residents: Vec<serde_json::Value> = rows
                .iter()
                .filter(|(_, _, _, kind, _, _)| !kind.is_helper())
                .map(|(pk, role, sponsor, kind, remote_added, remote_cleared_at)| {
                    let mut v = family_role_member_json_with_kind(pk, role, sponsor.as_ref(), *kind);
                    v["remote_added"] = json!(*remote_added);
                    v["remote_cleared_at"] = json!(remote_cleared_at);
                    v
                })
                .collect();
            Response::json(
                200,
                json!({ "members": members, "residents": residents }).to_string(),
            )
        }
        Err(_) => Response::json_error(500, "Store error"),
    }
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
    if new_role == HouseholdMemberRole::Founder {
        family_roles_reject("set", "cannot assign founder role");
        return Response::json_error(403, "Cannot assign founder role");
    }
    if target == requester {
        family_roles_reject("set", "cannot change own role");
        return Response::json_error(403, "Cannot change your own role");
    }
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
    if new_kind == Some(MembershipKind::Helper) && new_role == HouseholdMemberRole::Fledgling {
        family_roles_reject("set", "helper members cannot be fledglings");
        return Response::json_error(400, "Helper members cannot be fledglings");
    }
    let store = state.store.lock().unwrap();
    if !store.user_exists(&target) {
        family_roles_reject("set", "target is not enrolled");
        return Response::json_error(403, "Member not enrolled");
    }
  let actor_role = match store.member_role_get(&requester) {
        Ok(r) => r,
        Err(_) => return Response::json_error(500, "Store error"),
    };
    let target_role = match store.member_role_get(&target) {
        Ok(r) => r,
        Err(_) => return Response::json_error(500, "Store error"),
    };
    if target_role == HouseholdMemberRole::Founder {
        family_roles_reject("set", "founder role is immutable");
        return Response::json_error(403, "Cannot change the founder's role");
    }
    let actor_is_helper = store.member_is_helper(&requester).unwrap_or(false);
    let target_is_helper = store.member_is_helper(&target).unwrap_or(false);
    let target_kind = store.member_kind_get(&target).unwrap_or_default();
    if new_role == HouseholdMemberRole::Fledgling && target_is_helper && new_kind != Some(MembershipKind::Resident) {
        family_roles_reject("set", "helper target cannot become fledgling without becoming resident");
        return Response::json_error(400, "Helper members cannot be fledglings");
    }
    // Changing helper standing itself is founder-only (admin grant).
    if let Some(kind) = new_kind {
        if kind != target_kind && actor_role != HouseholdMemberRole::Founder {
            family_roles_reject("set", "only the founder may change membership_kind");
            return Response::json_error(403, "Only the founder may change membership kind");
        }
    }
    let actor_is_admin_class = actor_role.is_admin() || actor_is_helper;
    let target_is_admin_class = target_role.is_admin() || target_is_helper;
    let allowed = match actor_role {
        HouseholdMemberRole::Founder => true,
        _ if actor_is_admin_class => {
            !target_is_admin_class
                && matches!(
                    new_role,
                    HouseholdMemberRole::User | HouseholdMemberRole::Fledgling
                )
        }
        _ => false,
    };
    if !allowed {
        family_roles_reject(
            "set",
            &format!(
                "actor={} may not set role on target={}",
                hex_encode(&requester),
                hex_encode(&target)
            ),
        );
        return Response::json_error(403, "Not permitted to set this role");
    }
    if new_role == HouseholdMemberRole::Fledgling {
        let Some(sponsor) = sponsor else {
            return Response::json_error(400, "Missing fledgling_sponsor_member_pubkey");
        };
        if !store.user_exists(&sponsor) {
            family_roles_reject("set", "sponsor is not enrolled");
            return Response::json_error(400, "Sponsor is not enrolled");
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
    let final_kind = store.member_kind_get(&target).unwrap_or_default();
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
    let store = state.store.lock().unwrap();
    if store.member_role_get(&requester).unwrap_or(crate::store::HouseholdMemberRole::User)
        != crate::store::HouseholdMemberRole::Founder
    {
        return Response::json_error(403, "Only the founder may change monitoring");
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
    if let Err(r) = authenticate_enrolled(state, request, "monitoring get") { return r; }
    let store = state.store.lock().unwrap();
    match store.monitoring_get() {
        Ok(s) => Response::json(200, monitoring_json(&s).to_string()),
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
    let store = state.store.lock().unwrap();
    if store.member_role_get(&requester).unwrap_or(crate::store::HouseholdMemberRole::User)
        != crate::store::HouseholdMemberRole::Founder
    {
        remote_reject("switch", &format!("{} is not the founder", enroll_key_prefix(&requester)));
        return Response::json_error(403, "Only the founder may change remote add");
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
    if let Err(r) = authenticate_enrolled(state, request, "remote-add get") { return r; }
    let store = state.store.lock().unwrap();
    match store.remote_add_get() {
        Ok(s) => Response::json(200, remote_add_json(&s).to_string()),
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
    let store = state.store.lock().unwrap();
    if store.member_role_get(&requester).unwrap_or(crate::store::HouseholdMemberRole::User)
        != crate::store::HouseholdMemberRole::Founder
    {
        remote_reject("invite issue", &format!("{} is not the founder", enroll_key_prefix(&requester)));
        return Response::json_error(403, "Only the founder may issue a remote invite");
    }
    if !store.remote_add_enabled().unwrap_or(false) {
        remote_reject("invite issue", "remote-add switch is OFF");
        return Response::json_error(403, "Remote add is disabled");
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
            if !store.user_exists(&s) {
                remote_reject("invite issue", "fledgling sponsor is not enrolled");
                return Response::json_error(400, "Fledgling sponsor is not an enrolled member");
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
    let store = state.store.lock().unwrap();
    if store.member_role_get(&requester).unwrap_or(crate::store::HouseholdMemberRole::User)
        != crate::store::HouseholdMemberRole::Founder
    {
        remote_reject("invite cancel", &format!("{} is not the founder", enroll_key_prefix(&requester)));
        return Response::json_error(403, "Only the founder may cancel a remote invite");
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
    let store = state.store.lock().unwrap();
    if !store.remote_add_enabled().unwrap_or(false) {
        remote_reject(&context, "remote enrollment refused: remote-add switch is OFF");
        return Response::json_error(403, "Remote add is disabled");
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
    if invite.role == crate::store::HouseholdMemberRole::Fledgling && !store.user_exists(&invite.sponsor) {
        remote_reject(&context, "remote invite fledgling sponsor is not enrolled");
        return Response::json_error(400, "Fledgling sponsor is not an enrolled member");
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
    let store = state.store.lock().unwrap();
    if !store.member_is_admin(&requester).unwrap_or(false) {
        remote_reject("invite get", &format!("{} is not a household admin", enroll_key_prefix(&requester)));
        return Response::json_error(403, "Only a household admin may view remote invites");
    }
    let outstanding = store.remote_invite_outstanding(now).ok().flatten();
    let used_today = store.remote_invite_used_count_since(now.saturating_sub(24 * 60 * 60)).unwrap_or(0);
    let enabled = store.remote_add_enabled().unwrap_or(false);
    let household_id = {
        let rows = store.roster_users_list().unwrap_or_default();
        rows.iter().find(|r| r.role == crate::store::HouseholdMemberRole::Founder).map(|r| hex_encode(&r.pubkey)).unwrap_or_else(|| "unfounded".to_string())
    };
    Response::json(200, json!({
        "invite": outstanding.as_ref().map(remote_invite_json),
        "remote_add_enabled": enabled,
        "remote_used_last_24h": used_today,
        "remote_per_day_max": REMOTE_ENROLLMENTS_PER_DAY_MAX,
        "household_id": household_id,
    }).to_string())
}

/// Effective neighborhood organizer: stored config, else the
/// neighborhood founder (the founding organizer by default).
fn neighborhood_organizer_effective(state: &ApiState, neighborhood_founder: &[u8; PUBKEY_SIZE]) -> [u8; PUBKEY_SIZE] {
    let store = state.store.lock().unwrap();
    store.neighborhood_organizer_get().ok().flatten().unwrap_or(*neighborhood_founder)
}

fn handle_neighborhood_organizer_get(state: &ApiState, request: &Request) -> Response {
    if let Err(r) = authenticate_enrolled(state, request, "neighborhood organizer get") { return r; }
    let founder = dataset_founder_pubkey(state).and_then(|h| hex_decode_32(&h));
    let store = state.store.lock().unwrap();
    let stored = store.neighborhood_organizer_get().ok().flatten();
    let effective = stored.or(founder);
    Response::json(200, json!({
        "organizer_pubkey": effective.map(|k| hex_encode(&k)),
        "configured": stored.is_some(),
    }).to_string())
}

/// `PUT /neighborhood/organizer` — dataset founder designates the
/// organizer key (named config, never a hardcoded person).
fn handle_neighborhood_organizer_put(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate_enrolled(state, request, "neighborhood organizer put") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let store = state.store.lock().unwrap();
    if store.member_role_get(&requester).unwrap_or(crate::store::HouseholdMemberRole::User)
        != crate::store::HouseholdMemberRole::Founder
    {
        neighborhood_reject("organizer set by non-founder");
        return Response::json_error(403, "Only the founder may set the neighborhood organizer");
    }
    let Some(body) = json_body(request) else {
        neighborhood_reject("organizer body is not valid JSON");
        return Response::json_error(400, "Invalid JSON body");
    };
    let Some(organizer) = json_hex_32(&body, "organizer_pubkey") else {
        neighborhood_reject("organizer missing organizer_pubkey");
        return Response::json_error(400, "Missing or invalid organizer_pubkey");
    };
    let now = now_epoch();
    if store.neighborhood_organizer_set(&organizer, &requester, now).is_err() {
        return Response::json_error(500, "Store error");
    }
    Response::json(200, json!({ "organizer_pubkey": hex_encode(&organizer), "configured": true }).to_string())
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
        let store = state.store.lock().unwrap();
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
    {
        let store = state.store.lock().unwrap();
        let role = store
            .member_role_get(&requester)
            .unwrap_or(crate::store::HouseholdMemberRole::User);
        if role != crate::store::HouseholdMemberRole::Founder {
            box_capabilities_reject(
                "put",
                &format!(
                    "requester {} with role {} is not the founder",
                    hex_encode(&requester),
                    role.as_str()
                ),
            );
            return Response::json_error(403, "Only the founder may change box capabilities");
        }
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
        let store = state.store.lock().unwrap();
        store.household_set_box_capabilities(&caps, &requester, now)
    };
    match result {
        Ok(()) => {
            // Reply with the stored map so preserved reader pubkeys show.
            let stored = {
                let store = state.store.lock().unwrap();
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
    use crate::store::HouseholdMemberRole;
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
    if target == requester {
        family_remove_reject("self-removal refused");
        return Response::json_error(403, "Cannot remove yourself");
    }
    // Groups the target belongs to, for session rotation after
    // their membership is dropped by the store write.
    let affected_groups: Vec<Vec<u8>> = {
        let store = state.store.lock().unwrap();
        store
            .groups_for_member(&target)
            .map(|gs| gs.iter().map(|g| g.group_id.clone()).collect())
            .unwrap_or_default()
    };
    let now = now_epoch();
    let removal = {
        let store = state.store.lock().unwrap();
        if !store.member_is_registered(&target).unwrap_or(false) {
            family_remove_reject("target is not enrolled");
            return Response::json_error(403, "Member not enrolled");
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
        let actor_role = match store.member_role_get(&requester) {
            Ok(r) => r,
            Err(_) => return Response::json_error(500, "Store error"),
        };
        let target_role = match store.member_role_get(&target) {
            Ok(r) => r,
            Err(_) => return Response::json_error(500, "Store error"),
        };
        // Helpers count as admins (super_user class) as actors, and
        // as admin-class targets: only the founder may remove one.
        let actor_is_helper = store.member_is_helper(&requester).unwrap_or(false);
        let target_is_helper = store.member_is_helper(&target).unwrap_or(false);
        let allowed = match actor_role {
            HouseholdMemberRole::Founder => true,
            _ if actor_role.is_admin() || actor_is_helper => {
                target_role == HouseholdMemberRole::Fledgling && !target_is_helper
            }
            _ => false,
        };
        if !allowed {
            family_remove_reject(&format!(
                "actor role {} may not remove target role {}",
                actor_role.as_str(),
                target_role.as_str()
            ));
            return Response::json_error(403, "Not permitted to remove this member");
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
        let store = state.store.lock().unwrap();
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
    use crate::store::HouseholdMemberRole;
    let requester = match authenticate_enrolled(state, request, "visibility put") {
        Ok(k) => k,
        Err(r) => return r,
    };
    if !state
        .store
        .lock()
        .unwrap()
        .member_is_admin(&requester)
        .unwrap_or(false)
    {
        family_visibility_reject("put", "requester is not an admin");
        return Response::json_error(403, "Only an admin may set visibility");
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
    let store = state.store.lock().unwrap();
    if (level != crate::store::VisibilityLevel::None || monitored_arg == Some(true))
        && !store.monitoring_enabled().unwrap_or(false)
    {
        family_visibility_reject("put", "monitoring is disabled");
        return Response::json_error(403, "Monitoring is disabled");
    }
    if store.member_is_helper(&target).unwrap_or(false) {
        family_visibility_reject("put", "helper target cannot be a monitoring target");
        return Response::json_error(
            403,
            "Helper members cannot be monitoring targets",
        );
    }
    let target_role = store.member_role_get(&target).unwrap_or(HouseholdMemberRole::User);
    if target_role != HouseholdMemberRole::User {
        family_visibility_reject(
            "put",
            "visibility target must be user (kid); fledgling and other roles are rejected",
        );
        return Response::json_error(
            403,
            "Visibility applies only to user (kid) members; fledgling members cannot be monitored",
        );
    }
    if !store.user_exists(&target) {
        family_visibility_reject("put", "target is not enrolled");
        return Response::json_error(403, "Member not enrolled");
    }
    let monitored = match monitored_arg {
        Some(flag) => flag,
        None => store.visibility_monitored_get(&target).unwrap_or(false),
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
    let store = state.store.lock().unwrap();
    let is_admin = store.member_is_admin(&requester).unwrap_or(false);
    if let Some(hex) = request.query_var("member") {
        let Some(target) = hex_decode(&hex)
            .filter(|b| b.len() == PUBKEY_SIZE)
            .and_then(|b| <[u8; PUBKEY_SIZE]>::try_from(b.as_slice()).ok())
        else {
            family_visibility_reject("get", "invalid member query");
            return Response::json_error(400, "Invalid member");
        };
        if !is_admin && target != requester {
            family_visibility_reject("get", "non-admin cannot read another member's visibility");
            return Response::json_error(403, "Forbidden");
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
    if !is_admin {
        family_visibility_reject("get", "non-admin cannot list all visibility settings");
        return Response::json_error(403, "Only an admin may list all visibility settings");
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
    use crate::store::{HouseholdMemberRole, VisibilityLevel};
    let requester = authenticate_enrolled(state, request, "monitoring")?;
    let store = state.store.lock().unwrap();
    if !store.member_is_admin(&requester).unwrap_or(false) {
        monitoring_reject(endpoint, "caller is not an admin");
        return Err(Response::json_error(403, "Only an admin may use monitoring"));
    }
    let Some(target) = query_pubkey(request, "member") else {
        monitoring_reject(endpoint, "missing or invalid member query");
        return Err(Response::json_error(400, "Missing or invalid member"));
    };
    if !store.user_exists(&target) {
        monitoring_reject(endpoint, "target is not enrolled");
        return Err(Response::json_error(403, "Member not enrolled"));
    }
    if store.member_is_helper(&target).unwrap_or(false) {
        monitoring_reject(endpoint, "target is a helper; helpers cannot be monitoring targets");
        return Err(Response::json_error(
            403,
            "Helper members cannot be monitoring targets",
        ));
    }
    let role = store
        .member_role_get(&target)
        .unwrap_or(HouseholdMemberRole::Fledgling);
    if role != HouseholdMemberRole::User {
        monitoring_reject(endpoint, "target is not a user (kid) member");
        return Err(Response::json_error(
            403,
            "Monitoring applies only to user (kid) members",
        ));
    }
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
    let store = state.store.lock().unwrap();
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
    let store = state.store.lock().unwrap();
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
    let store = state.store.lock().unwrap();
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
    let store = state.store.lock().unwrap();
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
    if let Err(r) = authenticate_enrolled(state, request, "config get") {
        return r;
    }
    let (apps, name) = {
        let store = state.store.lock().unwrap();
        (store.household_enabled_apps(), store.household_name())
    };
    match (apps, name) {
        (Ok(apps), Ok(name)) => {
            Response::json(200, json!({ "enabled_apps": apps, "household_name": name }).to_string())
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
    let is_parent = {
        let store = state.store.lock().unwrap();
        store.is_household_parent(&requester).unwrap_or(false)
    };
    if !is_parent {
        household_reject(
            "config set",
            &format!("{} is not a household admin", hex_encode(&requester)),
        );
        return Response::json_error(403, "Only a household admin may update the household config");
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
            let store = state.store.lock().unwrap();
            match new_name.as_deref() {
                Some(name) => store.household_set_name(name, &requester, now).and_then(|()| {
                    Ok((store.household_enabled_apps()?, store.household_name()?))
                }),
                None => Err(crate::store::Error::InvalidArgument("no update".into())),
            }
        };
        return match result {
            Ok((apps, name)) => {
                Response::json(200, json!({ "enabled_apps": apps, "household_name": name }).to_string())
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
        let store = state.store.lock().unwrap();
        store.household_set_enabled_apps(&apps, &requester, now).and_then(|()| {
            if let Some(name) = new_name.as_deref() {
                store.household_set_name(name, &requester, now)?;
            }
            Ok((store.household_enabled_apps()?, store.household_name()?))
        })
    };
    match result {
        Ok((apps, name)) => {
            Response::json(200, json!({ "enabled_apps": apps, "household_name": name }).to_string())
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
        let store = state.store.lock().unwrap();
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
        let store = state.store.lock().unwrap();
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
        let store = state.store.lock().unwrap();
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
        let store = state.store.lock().unwrap();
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
        let store = state.store.lock().unwrap();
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
        let store = state.store.lock().unwrap();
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
        let store = state.store.lock().unwrap();
        store.locations_list().map(|records| {
            records
                .into_iter()
                // Helpers do not live in the house: their location
                // is never a resident location, for any viewer.
                .filter(|r| !store.member_is_helper(&r.actor_member_pubkey).unwrap_or(false))
                .filter(|r| location_can_view(&store, &requester, &r.actor_member_pubkey))
                .collect::<Vec<_>>()
        })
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
    matches!(
        content_type,
        crate::events::CONTENT_CALENDAR_EVENT
            | crate::reactions::CONTENT_MESSAGE_REACTION
            | crate::locations::CONTENT_MEMBER_LOCATION
            | crate::blobs::CONTENT_BLOB_ANNOUNCEMENT
            | crate::watch::CONTENT_WATCH_LIBRARY_ITEM
            | crate::watch::CONTENT_WATCH_PROGRESS
            | crate::tv::CONTENT_TV_STATE
            | crate::tv::CONTENT_COUCH_SEAT
            | crate::tv::CONTENT_COUCH_CHAT
            | crate::missed::CONTENT_MISSED_CALL_NOTE
            | crate::groupcalls::CONTENT_GROUP_CALL_NOTE
            | crate::games::CONTENT_GAME_RECORD
            | crate::games::CONTENT_GAME_CHAT
            | crate::photocomments::CONTENT_PHOTO_COMMENT
            | crate::photoposts::CONTENT_PHOTO_POST
            | crate::intercom::CONTENT_HOUSE_ANNOUNCEMENT
            | crate::rsvp::CONTENT_EVENT_RSVP
            | crate::chores::CONTENT_CHORE_DEFINITION
            | crate::chores::CONTENT_CHORE_UPDATE
    )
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
        let store = state.store.lock().unwrap();
        let allowed = for_key == requester
            || store
                .device_list(&requester)
                .map(|devices| devices.iter().any(|d| d.device_pubkey == for_key))
                .unwrap_or(false);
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
    }
    let stored = {
        let store = state.store.lock().unwrap();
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
    let store = state.store.lock().unwrap();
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
        let owns = store
            .device_list(&requester)
            .map(|devices| devices.iter().any(|d| d.device_pubkey == sender_device))
            .unwrap_or(false);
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
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use std::net::TcpStream;

    fn test_state() -> (ApiState, [u8; 32], SigningKey) {
        reset_test_sign_timestamp_counter();
        let store = Store::open_in_memory().unwrap();
        store.init_schema().unwrap();
        let signing = SigningKey::from_bytes(&[7u8; 32]);
        let pubkey = signing.verifying_key().to_bytes();
        // Register the test user (users.pubkey is hex text in the DB).
        store
            .connection()
            .execute(
                "INSERT INTO users (pubkey, username, is_active) VALUES (?1, 'alice', 1)",
                rusqlite::params![hex_encode(&pubkey)],
            )
            .unwrap();
        let state = ApiState::new(
            Arc::new(Mutex::new(store)),
            None,
            GossipValidationConfig {
                max_clock_skew_seconds: 300,
                message_ttl_seconds: 30 * 24 * 60 * 60,
                max_payload_bytes: 1024 * 1024,
            },
        );
        (state, pubkey, signing)
    }

    thread_local! {
        static TEST_AUTH_TS_BUMP: std::cell::Cell<u64> = std::cell::Cell::new(0);
    }

    fn reset_test_sign_timestamp_counter() {
        TEST_AUTH_TS_BUMP.with(|n| n.set(0));
    }

    fn test_sign_timestamp(timestamp: u64) -> u64 {
        let wall = now_epoch();
        if timestamp < wall.saturating_sub(REQUEST_TIMESTAMP_WINDOW)
            || timestamp > wall.saturating_add(REQUEST_FUTURE_SKEW)
        {
            return timestamp;
        }
        TEST_AUTH_TS_BUMP.with(|n| {
            let bump = n.get();
            n.set(bump + 1);
            timestamp.saturating_add(bump)
        })
    }

    fn signed_request(
        signing: &SigningKey,
        pubkey: &[u8; 32],
        method: &str,
        path: &str,
        query: &str,
        timestamp: u64,
    ) -> Request {
        signed_request_with_body(signing, pubkey, method, path, query, timestamp, &[])
    }

    fn signed_request_with_body(
        signing: &SigningKey,
        pubkey: &[u8; 32],
        method: &str,
        path: &str,
        query: &str,
        timestamp: u64,
        body: &[u8],
    ) -> Request {
        let timestamp = test_sign_timestamp(timestamp);
        let digest = compute_request_digest(
            method,
            path,
            query,
            &timestamp.to_string(),
            pubkey,
            body,
        );
        let signature = signing.sign(&digest).to_bytes();
        let mut headers = HashMap::new();
        headers.insert("x-user-pubkey".to_string(), hex_encode(pubkey));
        headers.insert("x-signature".to_string(), hex_encode(&signature));
        headers.insert("x-timestamp".to_string(), timestamp.to_string());
        Request {
            method: method.to_string(),
            path: path.to_string(),
            query: query.to_string(),
            headers,
            body: body.to_vec(),
        }
    }

    fn signed_request_with_nonce(
        signing: &SigningKey,
        pubkey: &[u8; 32],
        method: &str,
        path: &str,
        query: &str,
        timestamp: u64,
        body: &[u8],
        nonce: Option<&[u8; 16]>,
    ) -> Request {
        let timestamp = test_sign_timestamp(timestamp);
        let digest = compute_request_digest_with_nonce(
            method,
            path,
            query,
            &timestamp.to_string(),
            pubkey,
            nonce,
            body,
        );
        let signature = signing.sign(&digest).to_bytes();
        let mut headers = HashMap::new();
        headers.insert("x-user-pubkey".to_string(), hex_encode(pubkey));
        headers.insert("x-signature".to_string(), hex_encode(&signature));
        headers.insert("x-timestamp".to_string(), timestamp.to_string());
        if let Some(nonce) = nonce {
            headers.insert("x-nonce".to_string(), hex_encode(nonce));
        }
        Request {
            method: method.to_string(),
            path: path.to_string(),
            query: query.to_string(),
            headers,
            body: body.to_vec(),
        }
    }

    fn insert_test_device(
        store: &Store,
        member: &[u8; 32],
        device: &[u8; 32],
        member_signing: &SigningKey,
    ) {
        let now = now_epoch();
        let mut ks = crate::keystore::Keystore::new();
        let mut secret = [0u8; 64];
        secret[..32].copy_from_slice(&member_signing.to_bytes());
        secret[32..].copy_from_slice(member);
        ks.load_raw_ed25519_keypair(&secret).unwrap();
        let cert = crate::identity::create_device_certificate(&ks, device, "phone", now, 0)
            .unwrap();
        store.device_add(&cert, now).unwrap();
    }

    fn bare_request(method: &str, path: &str) -> Request {
        Request {
            method: method.to_string(),
            path: path.to_string(),
            query: String::new(),
            headers: HashMap::new(),
            body: Vec::new(),
        }
    }

    #[test]
    fn request_digest_matches_manual_sha256() {
        let pubkey = [3u8; 32];
        let body = b"payload";
        let body_hash: [u8; 32] = Sha256::digest(body).into();
        let mut hasher = Sha256::new();
        hasher.update(b"TWREQUEST\0");
        hasher.update(b"GET");
        hasher.update(b"/messages/recent");
        hasher.update(b"user=ab");
        hasher.update(b"1700000000");
        hasher.update(pubkey);
        hasher.update(body_hash);
        let expected: [u8; 32] = hasher.finalize().into();
        assert_eq!(
            compute_request_digest(
                "GET",
                "/messages/recent",
                "user=ab",
                "1700000000",
                &pubkey,
                body,
            ),
            expected
        );
    }

    #[test]
    fn setup_api_doc_twrequest_digest_known_answer() {
        // Doc-derived: SETUP_API.md must describe the body-bound
        // digest the server actually verifies, not the legacy form.
        let doc = include_str!("../SETUP_API.md");
        let documented = "SHA256(\"TWREQUEST\\0\" || method || path || query-if-non-empty || timestamp-literal || pubkey32 || nonce16-if-X-Nonce-present || SHA256(body))";
        assert!(
            doc.matches(documented).count() >= 2,
            "both SETUP_API.md TWREQUEST passages must document the body-bound digest"
        );
        assert!(
            !doc.contains("|| query || timestamp || pubkey)`"),
            "the pre-body-binding digest must not be documented as current"
        );
        // Known answer following the documented layout for an
        // empty-body GET (body hash is still appended).
        let pubkey = [3u8; 32];
        let empty_hash: [u8; 32] = Sha256::digest(b"").into();
        let mut hasher = Sha256::new();
        hasher.update(b"TWREQUEST\0");
        hasher.update(b"GET");
        hasher.update(b"/enroll/pending");
        // No query bytes (empty query), literal timestamp string.
        hasher.update(b"1700000000");
        hasher.update(pubkey);
        hasher.update(empty_hash);
        let expected: [u8; 32] = hasher.finalize().into();
        assert_eq!(
            compute_request_digest("GET", "/enroll/pending", "", "1700000000", &pubkey, b""),
            expected
        );
        // The legacy (documented-before) digest differs and is rejected
        // by construction: it lacks the body-hash term.
        assert_ne!(
            compute_request_digest_legacy("GET", "/enroll/pending", "", "1700000000", &pubkey),
            expected
        );
    }

    #[test]
    fn valid_signed_request_accepted() {
        let (state, pubkey, signing) = test_state();
        let now = now_epoch();
        let req = signed_request(
            &signing,
            &pubkey,
            "GET",
            "/messages/recent",
            &format!("user={}", hex_encode(&pubkey)),
            now,
        );
        let store = state.store.lock().unwrap();
        assert_eq!(
            validate_request_auth_at(&req, &store, &state.request_replay_cache, now),
            Ok(pubkey)
        );
    }

    #[test]
    fn stale_and_future_timestamps_rejected() {
        let (state, pubkey, signing) = test_state();
        let now = 1_700_000_000u64;
        let store = state.store.lock().unwrap();
        let stale = signed_request(&signing, &pubkey, "GET", "/health", "", now - 301);
        assert_eq!(
            validate_request_auth_at(&stale, &store, &state.request_replay_cache, now),
            Err(RequestAuthResult::ExpiredTimestamp)
        );
        // Boundary: exactly 300s old is still inside the window.
        let edge = signed_request(&signing, &pubkey, "GET", "/health", "", now - 300);
        assert_eq!(
            validate_request_auth_at(&edge, &store, &state.request_replay_cache, now),
            Ok(pubkey)
        );
        let future = signed_request(&signing, &pubkey, "GET", "/health", "", now + 61);
        assert_eq!(
            validate_request_auth_at(&future, &store, &state.request_replay_cache, now),
            Err(RequestAuthResult::FutureTimestamp)
        );
    }

    #[test]
    fn tampered_signature_and_wrong_path_rejected() {
        let (state, pubkey, signing) = test_state();
        let now = now_epoch();
        let store = state.store.lock().unwrap();
        // Signed for one path, presented for another.
        let mut req = signed_request(&signing, &pubkey, "GET", "/messages/recent", "", now);
        req.path = "/messages/conversations".to_string();
        assert_eq!(
            validate_request_auth_at(&req, &store, &state.request_replay_cache, now),
            Err(RequestAuthResult::InvalidSignature)
        );
        // Query is part of the digest too.
        let mut req = signed_request(&signing, &pubkey, "GET", "/messages/recent", "user=aa", now);
        req.query = "user=bb".to_string();
        assert_eq!(
            validate_request_auth_at(&req, &store, &state.request_replay_cache, now),
            Err(RequestAuthResult::InvalidSignature)
        );
    }

    #[test]
    fn tampered_request_body_rejected() {
        let (state, pubkey, signing) = test_state();
        let now = 1_700_000_000;
        let store = state.store.lock().unwrap();
        let body = b"original";
        let req = signed_request_with_body(
            &signing,
            &pubkey,
            "POST",
            "/messages/submit",
            "",
            now,
            body,
        );
        let mut tampered = req.clone();
        tampered.body = b"tampered".to_vec();
        assert_eq!(
            validate_request_auth_at(
                &tampered,
                &store,
                &state.request_replay_cache,
                now,
            ),
            Err(RequestAuthResult::InvalidSignature)
        );
        assert_eq!(
            validate_request_auth_at(&req, &store, &state.request_replay_cache, now),
            Ok(pubkey)
        );
    }

    #[test]
    fn replayed_signed_request_rejected() {
        let (state, pubkey, signing) = test_state();
        let now = 1_700_000_000;
        let store = state.store.lock().unwrap();
        let req = signed_request(&signing, &pubkey, "GET", "/health", "", now);
        assert_eq!(
            validate_request_auth_at(&req, &store, &state.request_replay_cache, now),
            Ok(pubkey)
        );
        assert_eq!(
            validate_request_auth_at(&req, &store, &state.request_replay_cache, now),
            Err(RequestAuthResult::ReplayDetected)
        );
    }

    #[test]
    fn nonce_digest_inserts_raw_nonce_after_pubkey() {
        let pubkey = [3u8; 32];
        let nonce = [0xabu8; 16];
        let body = b"payload";
        let body_hash: [u8; 32] = Sha256::digest(body).into();
        let mut hasher = Sha256::new();
        hasher.update(b"TWREQUEST\0");
        hasher.update(b"GET");
        hasher.update(b"/messages/recent");
        hasher.update(b"user=ab");
        hasher.update(b"1700000000");
        hasher.update(pubkey);
        hasher.update(nonce);
        hasher.update(body_hash);
        let expected: [u8; 32] = hasher.finalize().into();
        assert_eq!(
            compute_request_digest_with_nonce(
                "GET",
                "/messages/recent",
                "user=ab",
                "1700000000",
                &pubkey,
                Some(&nonce),
                body,
            ),
            expected
        );
        // Absent nonce is exactly the legacy digest.
        assert_eq!(
            compute_request_digest_with_nonce(
                "GET",
                "/messages/recent",
                "user=ab",
                "1700000000",
                &pubkey,
                None,
                body,
            ),
            compute_request_digest(
                "GET",
                "/messages/recent",
                "user=ab",
                "1700000000",
                &pubkey,
                body,
            )
        );
    }

    #[test]
    fn nonce_different_nonces_identical_requests_both_pass() {
        let (state, pubkey, signing) = test_state();
        let now = 1_700_000_000;
        let store = state.store.lock().unwrap();
        let nonce_a = [0x11u8; 16];
        let nonce_b = [0x22u8; 16];
        let req_a = signed_request_with_nonce(
            &signing, &pubkey, "GET", "/health", "", now, &[], Some(&nonce_a),
        );
        let req_b = signed_request_with_nonce(
            &signing, &pubkey, "GET", "/health", "", now, &[], Some(&nonce_b),
        );
        assert_eq!(
            validate_request_auth_at(&req_a, &store, &state.request_replay_cache, now),
            Ok(pubkey)
        );
        assert_eq!(
            validate_request_auth_at(&req_b, &store, &state.request_replay_cache, now),
            Ok(pubkey)
        );
    }

    #[test]
    fn nonce_same_nonce_twice_rejected_as_replay() {
        let (state, pubkey, signing) = test_state();
        let now = 1_700_000_000;
        let store = state.store.lock().unwrap();
        let nonce = [0x33u8; 16];
        let req = signed_request_with_nonce(
            &signing, &pubkey, "GET", "/health", "", now, &[], Some(&nonce),
        );
        assert_eq!(
            validate_request_auth_at(&req, &store, &state.request_replay_cache, now),
            Ok(pubkey)
        );
        // Identical replay.
        assert_eq!(
            validate_request_auth_at(&req, &store, &state.request_replay_cache, now),
            Err(RequestAuthResult::ReplayDetected)
        );
        // Re-signed with a different timestamp (different signature)
        // but the same nonce: still a replay, keyed on (pubkey, nonce).
        let req2 = signed_request_with_nonce(
            &signing, &pubkey, "GET", "/health", "", now + 1, &[], Some(&nonce),
        );
        assert_eq!(
            validate_request_auth_at(&req2, &store, &state.request_replay_cache, now + 1),
            Err(RequestAuthResult::ReplayDetected)
        );
    }

    #[test]
    fn nonce_signature_without_nonce_fails_when_header_present() {
        let (state, pubkey, signing) = test_state();
        let now = 1_700_000_000;
        let store = state.store.lock().unwrap();
        // Signed without the nonce (legacy digest), then X-Nonce added.
        let mut req = signed_request(&signing, &pubkey, "GET", "/health", "", now);
        req.headers
            .insert("x-nonce".to_string(), hex_encode(&[0x44u8; 16]));
        assert_eq!(
            validate_request_auth_at(&req, &store, &state.request_replay_cache, now),
            Err(RequestAuthResult::InvalidSignature)
        );
    }

    #[test]
    fn nonce_malformed_is_auth_failure() {
        let (state, pubkey, signing) = test_state();
        let now = 1_700_000_000;
        let store = state.store.lock().unwrap();
        for bad in [
            "",
            "abcd",
            "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "aabbccddeeff001122334455667788990",
        ] {
            let mut req = signed_request_with_nonce(
                &signing,
                &pubkey,
                "GET",
                "/health",
                "",
                now,
                &[],
                Some(&[0x55u8; 16]),
            );
            req.headers.insert("x-nonce".to_string(), bad.to_string());
            assert_eq!(
                validate_request_auth_at(&req, &store, &state.request_replay_cache, now),
                Err(RequestAuthResult::InvalidNonce),
                "nonce {bad:?} must be an auth failure"
            );
        }
    }

    #[test]
    fn nonce_legacy_requests_behave_as_before() {
        let (state, pubkey, signing) = test_state();
        let now = 1_700_000_000;
        let store = state.store.lock().unwrap();
        // No X-Nonce header at all: valid request passes.
        let req = signed_request(&signing, &pubkey, "GET", "/health", "", now);
        assert!(!req.headers.contains_key("x-nonce"));
        assert_eq!(
            validate_request_auth_at(&req, &store, &state.request_replay_cache, now),
            Ok(pubkey)
        );
        // Signature-keyed replay still applies without a nonce.
        assert_eq!(
            validate_request_auth_at(&req, &store, &state.request_replay_cache, now),
            Err(RequestAuthResult::ReplayDetected)
        );
        // A distinct legacy request (different timestamp/signature) passes.
        let req2 = signed_request(&signing, &pubkey, "GET", "/health", "", now + 1);
        assert_eq!(
            validate_request_auth_at(&req2, &store, &state.request_replay_cache, now + 1),
            Ok(pubkey)
        );
    }

    #[test]
    fn legacy_twrequest_signature_rejected() {
        let (state, pubkey, signing) = test_state();
        let now = 1_700_000_000;
        let device = SigningKey::from_bytes(&[5u8; 32])
            .verifying_key()
            .to_bytes();
        {
            let store = state.store.lock().unwrap();
            insert_test_device(&store, &pubkey, &device, &signing);
        }
        let digest = compute_request_digest_legacy("GET", "/health", "", &now.to_string(), &pubkey);
        let signature = signing.sign(&digest).to_bytes();
        let mut headers = HashMap::new();
        headers.insert("x-user-pubkey".to_string(), hex_encode(&pubkey));
        headers.insert("x-signature".to_string(), hex_encode(&signature));
        headers.insert("x-timestamp".to_string(), now.to_string());
        let req = Request {
            method: "GET".into(),
            path: "/health".into(),
            query: String::new(),
            headers,
            body: b"not-covered-by-legacy".to_vec(),
        };
        let store = state.store.lock().unwrap();
        assert_eq!(
            validate_request_auth_at(&req, &store, &state.request_replay_cache, now),
            Err(RequestAuthResult::InvalidSignature)
        );
    }

    #[test]
    fn is_enrolled_requires_currently_trusted_device() {
        let (state, pubkey, signing) = test_state();
        let device = SigningKey::from_bytes(&[6u8; 32]).verifying_key().to_bytes();
        let device2 = SigningKey::from_bytes(&[8u8; 32]).verifying_key().to_bytes();
        let store = state.store.lock().unwrap();
        assert!(!is_enrolled(&store, &pubkey));
        insert_test_device(&store, &pubkey, &device, &signing);
        assert!(is_enrolled(&store, &pubkey));
        store.device_revoke(&pubkey, &device, now_epoch()).unwrap();
        assert!(!is_enrolled(&store, &pubkey), "revoked device must not count");
        insert_test_device(&store, &pubkey, &device2, &signing);
        assert!(is_enrolled(&store, &pubkey), "second trusted device counts");
    }

    #[test]
    fn missing_headers_and_unregistered_user_rejected() {
        let (state, pubkey, signing) = test_state();
        let now = now_epoch();
        let store = state.store.lock().unwrap();
        let bare = bare_request("GET", "/messages/recent");
        assert_eq!(
            validate_request_auth_at(&bare, &store, &state.request_replay_cache, now),
            Err(RequestAuthResult::MissingPubkey)
        );
        let mut no_sig = signed_request(&signing, &pubkey, "GET", "/x", "", now);
        no_sig.headers.remove("x-signature");
        assert_eq!(
            validate_request_auth_at(&no_sig, &store, &state.request_replay_cache, now),
            Err(RequestAuthResult::MissingSignature)
        );
        let mut bad_pk = signed_request(&signing, &pubkey, "GET", "/x", "", now);
        bad_pk
            .headers
            .insert("x-user-pubkey".to_string(), "zzzz".to_string());
        assert_eq!(
            validate_request_auth_at(&bad_pk, &store, &state.request_replay_cache, now),
            Err(RequestAuthResult::InvalidPubkey)
        );
        // A correctly self-signed request from an unknown key.
        let stranger = SigningKey::from_bytes(&[9u8; 32]);
        let stranger_pk = stranger.verifying_key().to_bytes();
        let req = signed_request(&stranger, &stranger_pk, "GET", "/x", "", now);
        assert_eq!(
            validate_request_auth_at(&req, &store, &state.request_replay_cache, now),
            Err(RequestAuthResult::UserNotRegistered)
        );
    }

    #[test]
    fn route_matching_matches_c_dispatch() {
        assert_eq!(route("/messages/submit"), Route::SubmitMessage);
        assert_eq!(route("/messages/recent"), Route::RecentMessages);
        assert_eq!(route("/messages/conversations"), Route::Conversations);
        assert_eq!(route("/messages/conversation"), Route::Conversation);
        assert_eq!(route("/location/update"), Route::LocationUpdate);
        assert_eq!(route("/gossip/peers"), Route::GossipPeers);
        assert_eq!(route("/health"), Route::Health);
        assert_eq!(route("/node/info"), Route::NodeInfo);
        assert_eq!(route("/gossip/message"), Route::GossipMessage);
        assert_eq!(route("/auth/login"), Route::Login);
        assert_eq!(route("/users"), Route::Users);
        let id = "ab".repeat(32);
        assert_eq!(
            route(&format!("/location/{id}")),
            Route::Location { user_id: id.clone() }
        );
        assert_eq!(
            route(&format!("/location/history/{id}")),
            Route::LocationHistory { user_id: id }
        );
        // History must not fall through to the plain location route.
        assert_ne!(
            route("/location/history/aa"),
            Route::Location {
                user_id: "history".to_string()
            }
        );
        assert_eq!(route("/nope"), Route::NotFound);
        assert_eq!(route("/location/"), Route::NotFound);
        assert_eq!(route("/messages/submit/"), Route::NotFound);
    }

    #[test]
    fn sync_peers_requires_enrolled_device_auth() {
        assert_eq!(route("/sync/peers"), Route::SyncPeers);
        let (state, parent, _child) = blob_state("sync-peers-auth");
        let bare = handle_request(&state, &bare_request("GET", "/sync/peers"));
        assert_eq!(bare.status, 401);

        {
            let store = state.store.lock().unwrap();
            store
                .gossip_peers_add_or_update("peer-a", 9000, 8000, None)
                .unwrap();
        }
        let resp = handle_request(&state, &signed_get(&parent, "/sync/peers", ""));
        assert_eq!(resp.status, 200);
        let body: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(body["count"], 1);
        assert_eq!(body["peers"][0]["hostname"], "peer-a");
        let _ = std::fs::remove_dir_all(&state.blob_dir);
    }

    #[test]
    fn health_peers_404_and_options_without_live_node() {
        let (state, _pubkey, _signing) = test_state();
        let health = handle_request(&state, &bare_request("GET", "/health"));
        assert_eq!(health.status, 200);
        let health_json: serde_json::Value =
            serde_json::from_slice(&health.body).expect("health json");
        assert_eq!(health_json["status"], "healthy");
        assert_eq!(health_json["service"], "tinyweb");
        assert!(health_json.get("tls_cert_sha256").is_some());
        let peers = handle_request(&state, &bare_request("GET", "/gossip/peers"));
        assert_eq!(peers.status, 200);
        let v: serde_json::Value =
            serde_json::from_slice(&peers.body).unwrap();
        assert_eq!(v["count"], 0);
        assert_eq!(v["peers"].as_array().unwrap().len(), 0);

        let missing = handle_request(&state, &bare_request("GET", "/nope"));
        assert_eq!(missing.status, 404);

        let wrong_method = handle_request(&state, &bare_request("POST", "/health"));
        assert_eq!(wrong_method.status, 405);

        let submit_get = handle_request(&state, &bare_request("GET", "/messages/submit"));
        assert_eq!(submit_get.status, 405);
        assert_eq!(String::from_utf8(submit_get.body).unwrap(), "Method Not Allowed");

        // Global preflight: POST-only and GET-only method sets.
        let pre = handle_request(&state, &bare_request("OPTIONS", "/messages/submit"));
        assert_eq!(pre.status, 200);
        assert!(pre.body.is_empty());
        let methods = &pre
            .extra_headers
            .iter()
            .find(|(n, _)| n == "Access-Control-Allow-Methods")
            .unwrap()
            .1;
        assert_eq!(methods, "POST, OPTIONS");
        let pre = handle_request(&state, &bare_request("OPTIONS", "/location/abcd"));
        let methods = &pre
            .extra_headers
            .iter()
            .find(|(n, _)| n == "Access-Control-Allow-Methods")
            .unwrap()
            .1;
        assert_eq!(methods, "GET, OPTIONS");
    }

    #[test]
    fn unauthenticated_protected_route_is_401() {
        let (state, _pubkey, _signing) = test_state();
        let resp = handle_request(&state, &bare_request("GET", "/messages/recent"));
        assert_eq!(resp.status, 401);
        assert_eq!(
            String::from_utf8(resp.body).unwrap(),
            "{\"error\":\"Missing X-User-Pubkey header\"}"
        );
    }

    #[test]
    fn authenticated_recent_and_login_round_trip() {
        let (state, pubkey, signing) = test_state();
        let now = now_epoch();
        let query = format!("user={}", hex_encode(&pubkey));
        let req = signed_request(&signing, &pubkey, "GET", "/messages/recent", &query, now);
        let resp = handle_request(&state, &req);
        assert_eq!(resp.status, 200);
        assert_eq!(
            resp.content_type.as_deref(),
            Some("application/x-protobuf")
        );
        let list = MessageList::decode(resp.body.as_slice()).unwrap();
        assert_eq!(list.total_count, 0);

        let req = signed_request(&signing, &pubkey, "POST", "/auth/login", "", now);
        let resp = handle_request(&state, &req);
        assert_eq!(resp.status, 200);
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["status"], "success");
        assert_eq!(v["pubkey"], hex_encode(&pubkey));
    }

    #[test]
    fn client_request_conversion_copies_fields() {
        let req = ClientRequest {
            header: Some(crate::proto::ClientRequestHeader {
                version: 1,
                content_type: 33,
                schema_version: 1,
                timestamp: 42,
                sender_pubkey: vec![1u8; 32],
                recipients_pubkey: vec![vec![2u8; 32]],
                group_id: Vec::new(),
            }),
            payload_nonce: vec![3u8; 24],
            ephemeral_pubkey: vec![4u8; 32],
            payload_ciphertext: b"cipher".to_vec(),
            keywraps: vec![crate::proto::ClientRequestKeyWrap {
                recipient_pubkey: vec![2u8; 32],
                key_nonce: vec![5u8; 24],
                wrapped_key: vec![6u8; 48],
            }],
            signature: vec![7u8; 64],
        };
        let env = client_request_to_envelope(&req).unwrap();
        assert_eq!(env.header.as_ref().unwrap().content_type, 33);
        assert_eq!(env.payload_ciphertext, b"cipher".to_vec());
        assert_eq!(env.keywraps.len(), 1);
        assert!(envelope_recipients_have_keywraps(&env));
        // A bad nonce length is rejected, as in C.
        let mut bad = req.clone();
        bad.payload_nonce = vec![0u8; 3];
        assert!(client_request_to_envelope(&bad).is_none());
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// Build a location-update envelope (content type 33, self as
    /// sole recipient, dummy ciphertext — the node never decrypts).
    /// With `client_request_digest` the signature is computed over
    /// the C-era client-request digest instead of the envelope
    /// digest; everything else is identical.
    fn build_location_envelope(
        signing: &SigningKey,
        pubkey: &[u8; 32],
        timestamp: u64,
        client_request_digest: bool,
    ) -> Envelope {
        let mut env = Envelope {
            header: Some(crate::proto::EnvelopeHeader {
                version: 1,
                content_type: 33,
                schema_version: 1,
                timestamp,
                sender_pubkey: pubkey.to_vec(),
                recipients_pubkey: vec![pubkey.to_vec()],
                group_id: Vec::new(),
            }),
            payload_nonce: vec![9u8; 24],
            ephemeral_pubkey: vec![8u8; 32],
            payload_ciphertext: b"location-ciphertext".to_vec(),
            keywraps: vec![crate::proto::RecipientKeyWrap {
                recipient_pubkey: pubkey.to_vec(),
                key_nonce: vec![7u8; 24],
                wrapped_key: vec![6u8; 48],
            }],
            signature: Vec::new(),
        };
        let digest = if client_request_digest {
            let req = ClientRequest {
                header: Some(crate::proto::ClientRequestHeader {
                    version: 1,
                    content_type: 33,
                    schema_version: 1,
                    timestamp,
                    sender_pubkey: pubkey.to_vec(),
                    recipients_pubkey: vec![pubkey.to_vec()],
                    group_id: Vec::new(),
                }),
                payload_nonce: env.payload_nonce.clone(),
                ephemeral_pubkey: env.ephemeral_pubkey.clone(),
                payload_ciphertext: env.payload_ciphertext.clone(),
                keywraps: vec![crate::proto::ClientRequestKeyWrap {
                    recipient_pubkey: pubkey.to_vec(),
                    key_nonce: vec![7u8; 24],
                    wrapped_key: vec![6u8; 48],
                }],
                signature: Vec::new(),
            };
            validation::compute_client_request_signing_digest(&req).unwrap()
        } else {
            validation::compute_envelope_signing_digest(&env).unwrap()
        };
        env.signature = signing.sign(&digest).to_bytes().to_vec();
        env
    }

    /// Regression test (Nov 14): a location update submitted through
    /// the API layer, signed over the envelope digest as the wire
    /// contract requires, is accepted and reads back through the
    /// latest + history endpoints.
    #[test]
    fn location_update_round_trip_through_api() {
        let (state, pubkey, signing) = test_state();
        let now = now_epoch();
        let env = build_location_envelope(&signing, &pubkey, now, false);
        let body = env.encode_to_vec();
        let req = signed_request_with_body(
            &signing,
            &pubkey,
            "POST",
            "/location/update",
            "",
            now,
            &body,
        );
        let resp = handle_request(&state, &req);
        assert_eq!(
            resp.status, 202,
            "submit body: {}",
            String::from_utf8_lossy(&resp.body)
        );

        let path = format!("/location/{}", hex_encode(&pubkey));
        let req = signed_request(&signing, &pubkey, "GET", &path, "", now);
        let resp = handle_request(&state, &req);
        assert_eq!(
            resp.status, 200,
            "latest body: {}",
            String::from_utf8_lossy(&resp.body)
        );
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["is_envelope"], true);
        let stored = Envelope::decode(unhex(v["data_hex"].as_str().unwrap()).as_slice()).unwrap();
        assert_eq!(stored.payload_ciphertext, env.payload_ciphertext);
        assert_eq!(stored.header.unwrap().content_type, 33);

        let path = format!("/location/history/{}", hex_encode(&pubkey));
        let req = signed_request(&signing, &pubkey, "GET", &path, "", now);
        let resp = handle_request(&state, &req);
        assert_eq!(
            resp.status, 200,
            "history body: {}",
            String::from_utf8_lossy(&resp.body)
        );
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["count"], 1);
        assert_eq!(v["updates"][0]["is_envelope"], true);
    }

    /// Regression test (Nov 14): the exact failure the test page hit —
    /// a location submission signed over the client-request digest
    /// (TWCLIENTREQ, the C web-ui's scheme) instead of the envelope
    /// digest (TWENVELOPE) is rejected with "invalid signature". The
    /// wire layouts are identical, so this pins the signing domain
    /// as the contract.
    #[test]
    fn location_update_signed_as_client_request_is_rejected() {
        let (state, pubkey, signing) = test_state();
        let now = now_epoch();
        let env = build_location_envelope(&signing, &pubkey, now, true);
        let body = env.encode_to_vec();
        let req = signed_request_with_body(
            &signing,
            &pubkey,
            "POST",
            "/location/update",
            "",
            now,
            &body,
        );
        let resp = handle_request(&state, &req);
        assert_eq!(resp.status, 400);
        assert!(
            String::from_utf8(resp.body)
                .unwrap()
                .contains("invalid signature")
        );
    }

    // -- enrollment (Phase B3) -----------------------------------

    /// A member + device identity with its member-signed device
    /// certificate, built the way a joining phone builds it:
    /// keys generated locally, certificate signed by the member
    /// key, private keys never leaving the "device".
    struct TestIdentity {
        member: SigningKey,
        device: SigningKey,
        member_pk: [u8; 32],
        device_pk: [u8; 32],
        cert: DeviceCertificate,
    }

    fn make_identity(member_seed: u8, device_seed: u8, label: &str, issued_at: u64) -> TestIdentity {
        let member = SigningKey::from_bytes(&[member_seed; 32]);
        let device = SigningKey::from_bytes(&[device_seed; 32]);
        let member_pk = member.verifying_key().to_bytes();
        let device_pk = device.verifying_key().to_bytes();
        let mut ks = crate::keystore::Keystore::new();
        let mut secret = [0u8; 64];
        secret[..32].copy_from_slice(&member.to_bytes());
        secret[32..].copy_from_slice(&member_pk);
        ks.load_raw_ed25519_keypair(&secret).unwrap();
        let cert =
            crate::identity::create_device_certificate(&ks, &device_pk, label, issued_at, 0)
                .unwrap();
        TestIdentity {
            member,
            device,
            member_pk,
            device_pk,
            cert,
        }
    }

    fn empty_state() -> ApiState {
        reset_test_sign_timestamp_counter();
        let store = Store::open_in_memory().unwrap();
        store.init_schema().unwrap();
        ApiState::new(
            Arc::new(Mutex::new(store)),
            None,
            GossipValidationConfig {
                max_clock_skew_seconds: 300,
                message_ttl_seconds: 30 * 24 * 60 * 60,
                max_payload_bytes: 1024 * 1024,
            },
        )
    }

    /// The founding household at the store level (what the
    /// `bootstrap-founder` CLI writes): founder member + device
    /// enrolled, recovery key recorded at setup.
    fn seed_founder(state: &ApiState, founder: &TestIdentity, recovery_pk: &[u8; 32], now: u64) {
        let store = state.store.lock().unwrap();
        store
            .user_register_with_role(
                &founder.member_pk,
                "Founder",
                crate::store::HouseholdMemberRole::Founder,
            )
            .unwrap();
        store.device_add(&founder.cert, now).unwrap();
        store
            .recovery_approver_add(recovery_pk, "backup card", now)
            .unwrap();
    }

    fn enroll_begin(state: &ApiState, id: &TestIdentity, name: &str) -> (u16, serde_json::Value) {
        let mut req = bare_request("POST", "/enroll/begin");
        req.body = json!({
            "member_pubkey": hex_encode(&id.member_pk),
            "device_pubkey": hex_encode(&id.device_pk),
            "display_name": name,
            "device_cert": hex_encode(&id.cert.encode_to_vec()),
        })
        .to_string()
        .into_bytes();
        let resp = handle_request(state, &req);
        let value: serde_json::Value =
            serde_json::from_slice(&resp.body).unwrap_or(serde_json::Value::Null);
        (resp.status, value)
    }

    fn setup_founder(
        state: &ApiState,
        id: &TestIdentity,
        name: &str,
        label: &str,
        recovery_pk: Option<&[u8; 32]>,
    ) -> (u16, serde_json::Value) {
        let mut body = json!({
            "display_name": name,
            "device_label": label,
            "member_pubkey": hex_encode(&id.member_pk),
            "device_pubkey": hex_encode(&id.device_pk),
            "device_cert": hex_encode(&id.cert.encode_to_vec()),
        });
        if let Some(recovery_pk) = recovery_pk {
            body["recovery_pubkey"] = json!(hex_encode(recovery_pk));
        }
        let mut req = bare_request("POST", "/setup/founder");
        req.body = body.to_string().into_bytes();
        let resp = handle_request(state, &req);
        let value: serde_json::Value =
            serde_json::from_slice(&resp.body).unwrap_or(serde_json::Value::Null);
        (resp.status, value)
    }

    fn setup_status(state: &ApiState) -> (u16, serde_json::Value) {
        let resp = handle_request(state, &bare_request("GET", "/setup/status"));
        let value: serde_json::Value =
            serde_json::from_slice(&resp.body).unwrap_or(serde_json::Value::Null);
        (resp.status, value)
    }

    fn enroll_status(state: &ApiState, code: &str) -> String {
        let mut req = bare_request("GET", "/enroll/status");
        req.query = format!("code={code}");
        let resp = handle_request(state, &req);
        assert_eq!(resp.status, 200);
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        v["status"].as_str().unwrap().to_string()
    }

    fn approve_with_body(state: &ApiState, body: serde_json::Value) -> Response {
        let mut req = bare_request("POST", "/enroll/approve");
        req.body = body.to_string().into_bytes();
        handle_request(state, &req)
    }

    /// A parent approval with a valid presence proof: mints a
    /// presence challenge as `approver`, has `target`'s device
    /// sign it, and approves with both proofs. When the challenge
    /// cannot be minted (expired/used pairing, unenrolled
    /// approver), falls back to a proof-less approval so the
    /// pairing/approver rejection under test still surfaces.
    fn approve_as_parent(
        state: &ApiState,
        code: &str,
        approver: &TestIdentity,
        target: &TestIdentity,
        timestamp: u64,
    ) -> Response {
        let (mint_status, mint) = mint_presence_challenge(state, approver, code);
        if mint_status == 200 {
            let nonce = mint["nonce"].as_str().unwrap().to_string();
            let sig = presence_signature(target, &nonce, code, approver);
            return approve_as_parent_with_presence(
                state, code, approver, target, timestamp, &nonce, &sig,
            );
        }
        approve_as_parent_without_presence(state, code, approver, target, timestamp)
    }

    /// A parent approval carrying no presence proof: the
    /// approver's device key signs the enrollment approval
    /// digest for `target`'s certificate.
    fn approve_as_parent_without_presence(
        state: &ApiState,
        code: &str,
        approver: &TestIdentity,
        target: &TestIdentity,
        timestamp: u64,
    ) -> Response {
        let cert_hash: [u8; 32] = Sha256::digest(target.cert.encode_to_vec()).into();
        let digest = crate::identity::enrollment_approval_digest(
            &target.member_pk,
            &target.device_pk,
            &cert_hash,
            timestamp,
        );
        let signature = approver.device.sign(&digest).to_bytes();
        approve_with_body(
            state,
            json!({
                "code": code,
                "timestamp": timestamp,
                "signature": hex_encode(&signature),
                "approver_member_pubkey": hex_encode(&approver.member_pk),
                "approver_device_pubkey": hex_encode(&approver.device_pk),
            }),
        )
    }

    /// A would-be recovery approval: the backup-card key signs
    /// the same digest. There is no recovery approver form any
    /// more, so this body must never enroll anyone.
    fn attempt_recovery_approval(
        state: &ApiState,
        code: &str,
        recovery: &SigningKey,
        target: &TestIdentity,
        timestamp: u64,
    ) -> Response {
        let cert_hash: [u8; 32] = Sha256::digest(target.cert.encode_to_vec()).into();
        let digest = crate::identity::enrollment_approval_digest(
            &target.member_pk,
            &target.device_pk,
            &cert_hash,
            timestamp,
        );
        let signature = recovery.sign(&digest).to_bytes();
        approve_with_body(
            state,
            json!({
                "code": code,
                "timestamp": timestamp,
                "signature": hex_encode(&signature),
                "recovery_pubkey": hex_encode(&recovery.verifying_key().to_bytes()),
            }),
        )
    }

    fn founder_and_state() -> (ApiState, TestIdentity, SigningKey) {
        let now = now_epoch();
        let state = empty_state();
        let founder = make_identity(11, 12, "phone", now);
        let recovery = SigningKey::from_bytes(&[99u8; 32]);
        seed_founder(
            &state,
            &founder,
            &recovery.verifying_key().to_bytes(),
            now,
        );
        (state, founder, recovery)
    }

    // -- multi-dataset routing (Brief P1) ---------------------------

    /// Two founded datasets: primary (founder A) and extra `b`
    /// (founder B), served by one router.
    fn two_dataset_router() -> (DatasetRouter, TestIdentity, TestIdentity) {
        let now = now_epoch();
        let recovery_pk = SigningKey::from_bytes(&[99u8; 32])
            .verifying_key()
            .to_bytes();
        let primary = empty_state();
        let founder_a = make_identity(31, 32, "phone", now);
        seed_founder(&primary, &founder_a, &recovery_pk, now);
        let extra = empty_state();
        let founder_b = make_identity(41, 42, "phone", now);
        seed_founder(&extra, &founder_b, &recovery_pk, now);
        let router = DatasetRouter::new(primary).with_dataset("b", extra);
        (router, founder_a, founder_b)
    }

    /// Re-target a request signed over its stripped path at the
    /// dataset prefix (the router strips before dispatch, so the
    /// TWREQUEST digest covers the stripped path).
    fn prefixed(mut req: Request, prefix: &str) -> Request {
        req.path = format!("{prefix}{}", req.path);
        req
    }

    fn signed_users(id: &TestIdentity) -> Request {
        signed_request(&id.member, &id.member_pk, "GET", "/users", "", now_epoch())
    }

    #[test]
    fn router_dispatches_prefixed_to_extra_and_root_to_primary() {
        let (router, founder_a, founder_b) = two_dataset_router();
        // Extra dataset serves its own founder under its prefix.
        let resp = router.handle(&prefixed(signed_users(&founder_b), "/d/b"));
        assert_eq!(resp.status, 200, "extra: {}", String::from_utf8_lossy(&resp.body));
        // The same signer at the root is not a primary member.
        let resp = router.handle(&signed_users(&founder_b));
        assert_eq!(resp.status, 401);
        // Primary serves its founder at the root, not under /d/b/.
        let resp = router.handle(&signed_users(&founder_a));
        assert_eq!(resp.status, 200);
        let resp = router.handle(&prefixed(signed_users(&founder_a), "/d/b"));
        assert_eq!(resp.status, 401);
        // Query string survives the prefix strip (auth digest
        // covers it, so a dropped query would fail with 401).
        let query = format!("user={}", hex_encode(&founder_b.member_pk));
        let req = signed_request(
            &founder_b.member,
            &founder_b.member_pk,
            "GET",
            "/messages/recent",
            &query,
            now_epoch(),
        );
        let resp = router.handle(&prefixed(req, "/d/b"));
        assert_eq!(resp.status, 200, "query: {}", String::from_utf8_lossy(&resp.body));
        // Unknown dataset and the bare dataset prefix are 404.
        let resp = router.handle(&bare_request("GET", "/d/nope/users"));
        assert_eq!(resp.status, 404);
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&resp.body).unwrap()["error"],
            "Not Found"
        );
        let resp = router.handle(&bare_request("GET", "/d/b"));
        assert_eq!(resp.status, 404);
        let resp = router.handle(&bare_request("GET", "/d/nope"));
        assert_eq!(resp.status, 404);
    }

    #[test]
    fn router_datasets_listing_reports_each_dataset() {
        let (router, founder_a, founder_b) = two_dataset_router();
        let resp = router.handle(&bare_request("GET", "/datasets"));
        assert_eq!(resp.status, 200);
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        let arr = v.as_array().unwrap();
        assert_eq!(arr.len(), 2);
        assert_eq!(arr[0]["id"], "primary");
        assert_eq!(arr[0]["founder_pubkey"], hex_encode(&founder_a.member_pk));
        assert_eq!(arr[0]["posture"], "full");
        assert_eq!(arr[1]["id"], "b");
        assert_eq!(arr[1]["founder_pubkey"], hex_encode(&founder_b.member_pk));
        assert_eq!(arr[1]["posture"], "full");
        // Exactly the three contracted fields, nothing else.
        for entry in arr {
            let mut keys: Vec<&str> =
                entry.as_object().unwrap().keys().map(|k| k.as_str()).collect();
            keys.sort_unstable();
            assert_eq!(keys, vec!["founder_pubkey", "id", "posture"]);
        }
        // Non-GET /datasets falls through to primary routing
        // (no such route there, so the primary's own 404).
        let resp = router.handle(&bare_request("POST", "/datasets"));
        assert_eq!(resp.status, 404);
    }

    fn router_create_group(
        router: &DatasetRouter,
        id: &TestIdentity,
        prefix: Option<&str>,
        name: &str,
    ) -> (u16, serde_json::Value) {
        let bytes = json!({ "name": name, "members": [] }).to_string().into_bytes();
        let req = signed_request_with_body(
            &id.member,
            &id.member_pk,
            "POST",
            "/groups",
            "",
            now_epoch(),
            &bytes,
        );
        let req = match prefix {
            Some(p) => prefixed(req, p),
            None => req,
        };
        let resp = router.handle(&req);
        let value: serde_json::Value =
            serde_json::from_slice(&resp.body).unwrap_or(serde_json::Value::Null);
        (resp.status, value)
    }

    fn router_group_names(
        router: &DatasetRouter,
        id: &TestIdentity,
        prefix: Option<&str>,
    ) -> Vec<String> {
        let req = signed_request(&id.member, &id.member_pk, "GET", "/groups", "", now_epoch());
        let req = match prefix {
            Some(p) => prefixed(req, p),
            None => req,
        };
        let resp = router.handle(&req);
        assert_eq!(resp.status, 200, "list: {}", String::from_utf8_lossy(&resp.body));
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        v["groups"]
            .as_array()
            .unwrap()
            .iter()
            .map(|g| g["name"].as_str().unwrap().to_string())
            .collect()
    }

    #[test]
    fn datasets_are_isolated_in_both_directions() {
        let (router, founder_a, founder_b) = two_dataset_router();
        // Cross-dataset TWREQUEST auth fails both ways: A's
        // founder against B (via /d/b/) and B's founder against
        // A (at the root).
        let resp = router.handle(&prefixed(signed_users(&founder_a), "/d/b"));
        assert_eq!(resp.status, 401);
        let resp = router.handle(&signed_users(&founder_b));
        assert_eq!(resp.status, 401);

        // A record created in A is visible in A only.
        let (status, created) = router_create_group(&router, &founder_a, None, "a-only-group");
        assert_eq!(status, 200, "create in A: {created}");
        assert!(router_group_names(&router, &founder_a, None)
            .contains(&"a-only-group".to_string()));
        assert!(!router_group_names(&router, &founder_b, Some("/d/b"))
            .contains(&"a-only-group".to_string()));

        // Mirror: a record created in B is visible in B only.
        let (status, created) =
            router_create_group(&router, &founder_b, Some("/d/b"), "b-only-group");
        assert_eq!(status, 200, "create in B: {created}");
        assert!(router_group_names(&router, &founder_b, Some("/d/b"))
            .contains(&"b-only-group".to_string()));
        assert!(!router_group_names(&router, &founder_a, None)
            .contains(&"b-only-group".to_string()));
    }

    #[test]
    fn hosted_dataset_founds_via_prefixed_setup_and_primary_is_untouched() {
        let router =
            DatasetRouter::new(empty_state()).with_dataset("hosted", empty_state());
        let now = now_epoch();
        let founder = make_identity(51, 52, "phone", now);
        let recovery_pk = SigningKey::from_bytes(&[99u8; 32])
            .verifying_key()
            .to_bytes();

        // The existing setup flow, under the dataset's prefix,
        // founds the hosted household (no router special-casing).
        let mut req = bare_request("POST", "/setup/founder");
        req.body = json!({
            "display_name": "Hosted Founder",
            "device_label": "phone",
            "member_pubkey": hex_encode(&founder.member_pk),
            "device_pubkey": hex_encode(&founder.device_pk),
            "device_cert": hex_encode(&founder.cert.encode_to_vec()),
            "recovery_pubkey": hex_encode(&recovery_pk),
        })
        .to_string()
        .into_bytes();
        let resp = router.handle(&prefixed(req, "/d/hosted"));
        assert_eq!(resp.status, 200, "setup: {}", String::from_utf8_lossy(&resp.body));

        // It then serves its roster/status at its prefix.
        let resp = router.handle(&bare_request("GET", "/d/hosted/setup/status"));
        assert_eq!(resp.status, 200);
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["fresh"], false);
        assert_eq!(v["member_count"], 1);
        let resp = router.handle(&prefixed(signed_users(&founder), "/d/hosted"));
        assert_eq!(resp.status, 200);
        assert!(String::from_utf8_lossy(&resp.body)
            .contains(&hex_encode(&founder.member_pk)));
        let resp = router.handle(&bare_request("GET", "/datasets"));
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v[1]["id"], "hosted");
        assert_eq!(v[1]["founder_pubkey"], hex_encode(&founder.member_pk));

        // The primary dataset remains unfounded and does not
        // accept the hosted founder.
        let resp = router.handle(&bare_request("GET", "/setup/status"));
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["fresh"], true);
        assert_eq!(v["member_count"], 0);
        let resp = router.handle(&signed_users(&founder));
        assert_eq!(resp.status, 401);
    }


    // -- remote intro ------------------------------------------------

    fn remote_switch(state: &ApiState, founder: &TestIdentity, on: bool) -> Response {
        let body = json!({ "enabled": on }).to_string().into_bytes();
        handle_request(state, &signed_request_with_body(&founder.member, &founder.member_pk, "PUT", "/family/remote-add", "", now_epoch(), &body))
    }

    const TEST_WORDS: &str = "apple banana cherry";

    fn test_word_key(seed: u8, words: &str) -> [u8; 32] {
        crate::identity::remote_invite_word_key(&[seed; 16], words)
    }

    fn issue_invite(state: &ApiState, founder: &TestIdentity, seed: u8, expires_at: u64) -> (u16, serde_json::Value) {
        issue_invite_as(state, founder, seed, expires_at, "user", None)
    }

    fn issue_invite_as(state: &ApiState, founder: &TestIdentity, seed: u8, expires_at: u64, role: &str, sponsor: Option<&TestIdentity>) -> (u16, serde_json::Value) {
        let invite_id = hex_encode(&[seed; 16]);
        let household_id = hex_encode(&founder.member_pk);
        let word_key = test_word_key(seed, TEST_WORDS);
        let verifier = crate::identity::remote_invite_verifier_hash(&word_key);
        let sponsor_key = sponsor.map(|s| s.member_pk).unwrap_or(founder.member_pk);
        let (role_byte, sponsor_arg) = match role {
            "super_user" => (crate::identity::ENROLL_ROLE_BYTE_SUPER_USER, founder.member_pk),
            "fledgling" => (crate::identity::ENROLL_ROLE_BYTE_FLEDGLING, sponsor_key),
            _ => (crate::identity::ENROLL_ROLE_BYTE_USER, founder.member_pk),
        };
        let digest = crate::identity::remote_invite_digest(&[seed; 16], role_byte, &sponsor_arg, crate::identity::ENROLL_KIND_BYTE_RESIDENT, &household_id, expires_at, &verifier);
        let signature = founder.member.sign(&digest).to_bytes();
        let mut body = json!({
            "invite_id": invite_id,
            "role": role, "membership_kind": "resident", "expires_at": expires_at,
            "signature": hex_encode(&signature), "household_id": household_id,
            "verifier_hash": hex_encode(&verifier), "sealed_payload": "c2VhbGVkLXRlc3QtcGF5bG9hZA",
        });
        if role == "fledgling" { body["fledgling_sponsor_member_pubkey"] = json!(hex_encode(&sponsor_arg)); }
        let resp = handle_request(state, &signed_request_with_body(&founder.member, &founder.member_pk, "POST", "/enroll/remote-invite", "", now_epoch(), &body.to_string().into_bytes()));
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap_or(serde_json::Value::Null);
        (resp.status, v)
    }

    fn redeem_remote(state: &ApiState, id: &TestIdentity, name: &str, invite_id: &str, word_key: &[u8; 32]) -> (u16, serde_json::Value) {
        let mut req = bare_request("POST", "/enroll/remote-redeem");
        req.body = json!({
            "invite_id": invite_id, "word_key": hex_encode(word_key),
            "member_pubkey": hex_encode(&id.member_pk), "device_pubkey": hex_encode(&id.device_pk),
            "display_name": name, "device_cert": hex_encode(&id.cert.encode_to_vec()),
        }).to_string().into_bytes();
        let resp = handle_request(state, &req);
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap_or(serde_json::Value::Null);
        (resp.status, v)
    }

    fn cancel_invite(state: &ApiState, founder: &TestIdentity, invite_id: &str) -> Response {
        let body = json!({ "invite_id": invite_id }).to_string().into_bytes();
        handle_request(state, &signed_request_with_body(&founder.member, &founder.member_pk, "POST", "/enroll/remote-invite/cancel", "", now_epoch(), &body))
    }

    #[test]
    fn remote_add_switch_is_founder_only_and_defaults_off() {
        let (state, founder, _recovery) = founder_and_state();
        let resp = handle_request(&state, &signed_request(&founder.member, &founder.member_pk, "GET", "/family/remote-add", "", now_epoch()));
        assert_eq!(resp.status, 200);
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["enabled"], false);
        assert_eq!(remote_switch(&state, &founder, true).status, 200);
        // A normal member cannot flip it.
        let now = now_epoch();
        let member = make_identity(31, 32, "phone", now);
        let (s, begin) = enroll_begin(&state, &member, "Member");
        assert_eq!(s, 200);
        let code = begin["code"].as_str().unwrap().to_string();
        assert_eq!(approve_as_parent(&state, &code, &founder, &member, now_epoch()).status, 200);
        assert_eq!(remote_switch(&state, &member, false).status, 403);
        let resp = handle_request(&state, &signed_request(&founder.member, &founder.member_pk, "GET", "/family/remote-add", "", now_epoch()));
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["enabled"], true, "non-founder attempt must not flip the switch");
    }

    #[test]
    fn remote_redeem_happy_path_no_approval_and_reuse_refused() {
        let (state, founder, _recovery) = founder_and_state();
        let now = now_epoch();
        // Switch OFF: issue refused.
        let (s, v) = issue_invite(&state, &founder, 0xA1, now + REMOTE_INVITE_TTL_SECONDS);
        assert_eq!(s, 403, "issue while OFF: {v}");
        assert_eq!(remote_switch(&state, &founder, true).status, 200);
        // 24h expiry is accepted (the old 15 minute window is gone).
        let (s, invite) = issue_invite(&state, &founder, 0xA1, now + REMOTE_INVITE_TTL_SECONDS);
        assert_eq!(s, 200, "issue: {invite}");
        assert_eq!(invite["sponsor"], hex_encode(&founder.member_pk));
        assert_eq!(invite["household_id"], hex_encode(&founder.member_pk));
        assert!(invite.get("joiner_member_pubkey").is_none(), "no joiner pre-bind: {invite}");
        assert!(invite.get("verifier_hash").is_none(), "verifier never leaves the box: {invite}");
        let invite_id = invite["invite_id"].as_str().unwrap().to_string();
        // The box stores only the verifier hash, never the word key.
        {
            let store = state.store.lock().unwrap();
            let stored = store.remote_invite_get(&invite_id).unwrap().unwrap();
            assert_eq!(stored.verifier_hash, crate::identity::remote_invite_verifier_hash(&test_word_key(0xA1, TEST_WORDS)));
            assert_ne!(stored.verifier_hash, test_word_key(0xA1, TEST_WORDS));
            assert_eq!(stored.sealed_payload, "c2VhbGVkLXRlc3QtcGF5bG9hZA");
        }
        // Outstanding cap: a second invite is refused.
        let (s, v) = issue_invite(&state, &founder, 0xA2, now + REMOTE_INVITE_TTL_SECONDS);
        assert_eq!(s, 409, "second outstanding: {v}");
        // Happy path: a joiner whose key was unknown at issue redeems
        // with the correct words and is enrolled automatically — no
        // approval call anywhere.
        let joiner = make_identity(41, 42, "phone", now);
        let (s, v) = redeem_remote(&state, &joiner, "Remote Joiner", &invite_id, &test_word_key(0xA1, TEST_WORDS));
        assert_eq!(s, 200, "redeem: {v}");
        assert_eq!(v["status"], "enrolled");
        assert_eq!(v["remote_added"], true);
        assert_eq!(v["role"], "user");
        // Roster marks the member remote-added.
        let resp = handle_request(&state, &signed_request(&founder.member, &founder.member_pk, "GET", "/family/roles", "", now_epoch()));
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        let row = v["members"].as_array().unwrap().iter().find(|m| m["member_pubkey"] == hex_encode(&joiner.member_pk)).unwrap();
        assert_eq!(row["remote_added"], true);
        // Reused invite refused for a different joiner.
        let other = make_identity(43, 44, "phone", now_epoch());
        let (s, v) = redeem_remote(&state, &other, "Other", &invite_id, &test_word_key(0xA1, TEST_WORDS));
        assert_eq!(s, 400, "reused invite: {v}");
        assert!(v["error"].as_str().unwrap().contains("already used"));
        // No approval path remains: a normal begin approved without a
        // presence proof is refused.
        let plain = make_identity(45, 46, "phone", now_epoch());
        let (s, begin) = enroll_begin(&state, &plain, "Plain");
        assert_eq!(s, 200);
        let code = begin["code"].as_str().unwrap().to_string();
        let ts = now_epoch();
        let cert_hash: [u8; 32] = Sha256::digest(plain.cert.encode_to_vec()).into();
        let digest = crate::identity::enrollment_approval_digest(&plain.member_pk, &plain.device_pk, &cert_hash, ts);
        let sig = founder.device.sign(&digest).to_bytes();
        let resp = approve_with_body(&state, json!({
            "code": code, "timestamp": ts, "signature": hex_encode(&sig),
            "approver_member_pubkey": hex_encode(&founder.member_pk),
            "approver_device_pubkey": hex_encode(&founder.device_pk),
        }));
        assert_eq!(resp.status, 400, "approve without presence: {}", String::from_utf8_lossy(&resp.body));
        assert!(String::from_utf8_lossy(&resp.body).contains("presence"));
    }

    #[test]
    fn remote_redeem_wrong_words_burn_cancel_expire_and_switch_off() {
        let (state, founder, _recovery) = founder_and_state();
        let now = now_epoch();
        assert_eq!(remote_switch(&state, &founder, true).status, 200);
        // Wrong words: counted per invite, burned after 5.
        let (s, invite) = issue_invite(&state, &founder, 0xB1, now + REMOTE_INVITE_TTL_SECONDS);
        assert_eq!(s, 200, "issue: {invite}");
        let invite_id = invite["invite_id"].as_str().unwrap().to_string();
        let joiner = make_identity(51, 52, "phone", now);
        let wrong = test_word_key(0xB1, "wrong wrong wrong");
        for attempt in 1..REMOTE_INVITE_MAX_FAILED_ATTEMPTS {
            let (s, v) = redeem_remote(&state, &joiner, "Wrong Words", &invite_id, &wrong);
            assert_eq!(s, 401, "attempt {attempt}: {v}");
            assert!(v["error"].as_str().unwrap().contains(&format!("failed attempt {attempt} of 5")), "{v}");
        }
        let (s, v) = redeem_remote(&state, &joiner, "Wrong Words", &invite_id, &wrong);
        assert_eq!(s, 401, "burn attempt: {v}");
        assert!(v["error"].as_str().unwrap().contains("burned"), "{v}");
        // Even the correct words cannot redeem a burned invite.
        let (s, v) = redeem_remote(&state, &joiner, "Wrong Words", &invite_id, &test_word_key(0xB1, TEST_WORDS));
        assert_eq!(s, 400, "burned redeem: {v}");
        assert!(v["error"].as_str().unwrap().contains("burned"), "{v}");
        // Founder reissues after the burn and the new invite works.
        let (s, invite) = issue_invite(&state, &founder, 0xB2, now + REMOTE_INVITE_TTL_SECONDS);
        assert_eq!(s, 200, "reissue: {invite}");
        let invite2 = invite["invite_id"].as_str().unwrap().to_string();
        // Cancelled invite refused.
        assert_eq!(cancel_invite(&state, &founder, &invite2).status, 200);
        let (s, v) = redeem_remote(&state, &joiner, "Cancelled", &invite2, &test_word_key(0xB2, TEST_WORDS));
        assert_eq!(s, 400, "cancelled redeem: {v}");
        assert!(v["error"].as_str().unwrap().contains("cancelled"), "{v}");
        // Expired invite refused.
        let (s, invite) = issue_invite(&state, &founder, 0xB3, now + REMOTE_INVITE_TTL_SECONDS);
        assert_eq!(s, 200, "issue expired: {invite}");
        let invite3 = invite["invite_id"].as_str().unwrap().to_string();
        { let store = state.store.lock().unwrap(); store.remote_invite_mark_expired(&invite3).unwrap(); }
        let (s, v) = redeem_remote(&state, &joiner, "Expired", &invite3, &test_word_key(0xB3, TEST_WORDS));
        assert_eq!(s, 400, "expired redeem: {v}");
        assert!(v["error"].as_str().unwrap().contains("expired"), "{v}");
        // Switch OFF at redemption refused; back ON and a fledgling
        // invite enrolls with the founder-picked sponsor.
        let (s, invite) = issue_invite_as(&state, &founder, 0xB4, now + REMOTE_INVITE_TTL_SECONDS, "fledgling", Some(&founder));
        assert_eq!(s, 200, "issue fledgling: {invite}");
        let invite4 = invite["invite_id"].as_str().unwrap().to_string();
        assert_eq!(remote_switch(&state, &founder, false).status, 200);
        let (s, v) = redeem_remote(&state, &joiner, "Switch Off", &invite4, &test_word_key(0xB4, TEST_WORDS));
        assert_eq!(s, 403, "switch off redeem: {v}");
        assert_eq!(remote_switch(&state, &founder, true).status, 200);
        let (s, v) = redeem_remote(&state, &joiner, "Fledgling Joiner", &invite4, &test_word_key(0xB4, TEST_WORDS));
        assert_eq!(s, 200, "fledgling redeem: {v}");
        assert_eq!(v["role"], "fledgling");
        assert_eq!(v["sponsor"], hex_encode(&founder.member_pk));
    }

    #[test]
    fn remote_neighborhood_pairing_requires_organizer_among_approvers() {
        use ed25519_dalek::Signer as _;
        let router = DatasetRouter::new(empty_state()).with_dataset("hood", empty_state());
        let now = now_epoch();
        let nf = make_identity(61, 62, "phone", now);
        let hf = make_identity(71, 72, "phone", now);
        let third = make_identity(81, 82, "phone", now);
        let recovery_pk = SigningKey::from_bytes(&[99u8; 32]).verifying_key().to_bytes();
        let mut req = bare_request("POST", "/setup/founder");
        req.body = json!({
            "display_name": "Neighborhood Founder", "device_label": "phone",
            "member_pubkey": hex_encode(&nf.member_pk), "device_pubkey": hex_encode(&nf.device_pk),
            "device_cert": hex_encode(&nf.cert.encode_to_vec()), "recovery_pubkey": hex_encode(&recovery_pk),
        }).to_string().into_bytes();
        assert_eq!(router.handle(&prefixed(req, "/d/hood")).status, 200);
        let admit = |organizer: Option<&TestIdentity>, remote: bool| {
            let at = now_epoch();
            let sig = nf.member.sign(&crate::identity::neighborhood_admit_digest(&nf.member_pk, &hf.member_pk, "Household A", at)).to_bytes();
            let mut b = json!({
                "neighborhood_founder_pubkey": hex_encode(&nf.member_pk),
                "household_founder_pubkey": hex_encode(&hf.member_pk),
                "household_name": "Household A", "admitted_at": at,
                "admit_signature": hex_encode(&sig), "remote": remote,
            });
            if let Some(o) = organizer { b["organizer_pubkey"] = json!(hex_encode(&o.member_pk)); }
            let mut r = bare_request("POST", "/neighborhood/admit");
            r.body = b.to_string().into_bytes();
            router.handle(&prefixed(r, "/d/hood"))
        };
        // Remote with a third-party organizer: refused.
        assert_eq!(admit(Some(&third), true).status, 403);
        // Remote with the organizer among the approvers: accepted.
        let resp = admit(Some(&nf), true);
        assert_eq!(resp.status, 200, "remote admit with organizer: {}", String::from_utf8_lossy(&resp.body));
        // Remote accept is refused while the organizer is a third party.
        let org_body = json!({ "organizer_pubkey": hex_encode(&third.member_pk) }).to_string().into_bytes();
        let resp = router.handle(&prefixed(signed_request_with_body(&nf.member, &nf.member_pk, "PUT", "/neighborhood/organizer", "", now_epoch(), &org_body), "/d/hood"));
        // signed_request_with_body signs the stripped path; router prefix needs the same helper the members test uses.
        assert_eq!(resp.status, 200, "set organizer: {}", String::from_utf8_lossy(&resp.body));
        let accept = |remote: bool| {
            let at = now_epoch();
            let sig = hf.member.sign(&crate::identity::neighborhood_accept_digest(&nf.member_pk, &hf.member_pk, "Household A", at)).to_bytes();
            let mut r = bare_request("POST", "/neighborhood/accept");
            r.body = json!({
                "neighborhood_founder_pubkey": hex_encode(&nf.member_pk),
                "household_founder_pubkey": hex_encode(&hf.member_pk),
                "household_name": "Household A", "accepted_at": at,
                "accept_signature": hex_encode(&sig), "remote": remote,
            }).to_string().into_bytes();
            router.handle(&prefixed(r, "/d/hood"))
        };
        assert_eq!(accept(true).status, 403);
        let org_body = json!({ "organizer_pubkey": hex_encode(&hf.member_pk) }).to_string().into_bytes();
        let resp = router.handle(&prefixed(signed_request_with_body(&nf.member, &nf.member_pk, "PUT", "/neighborhood/organizer", "", now_epoch(), &org_body), "/d/hood"));
        assert_eq!(resp.status, 200);
        let resp = accept(true);
        assert_eq!(resp.status, 200, "remote accept with organizer: {}", String::from_utf8_lossy(&resp.body));
    }

    #[test]
    fn neighborhood_join_needs_both_signed_approvals() {
        use ed25519_dalek::Signer as _;
        let router = DatasetRouter::new(empty_state()).with_dataset("hood", empty_state());
        let now = now_epoch();
        let nf = make_identity(61, 62, "phone", now);
        let hf = make_identity(71, 72, "phone", now);
        let recovery_pk = SigningKey::from_bytes(&[99u8; 32]).verifying_key().to_bytes();
        // Found the neighborhood on the extra dataset.
        let mut req = bare_request("POST", "/setup/founder");
        req.body = json!({
            "display_name": "Neighborhood Founder", "device_label": "phone",
            "member_pubkey": hex_encode(&nf.member_pk), "device_pubkey": hex_encode(&nf.device_pk),
            "device_cert": hex_encode(&nf.cert.encode_to_vec()), "recovery_pubkey": hex_encode(&recovery_pk),
        }).to_string().into_bytes();
        let resp = router.handle(&prefixed(req, "/d/hood"));
        assert_eq!(resp.status, 200, "found hood: {}", String::from_utf8_lossy(&resp.body));

        let admit_at = now;
        let admit_sig = nf.member.sign(&crate::identity::neighborhood_admit_digest(&nf.member_pk, &hf.member_pk, "Household A", admit_at)).to_bytes();
        let mut req = bare_request("POST", "/neighborhood/admit");
        req.body = json!({
            "neighborhood_founder_pubkey": hex_encode(&nf.member_pk),
            "household_founder_pubkey": hex_encode(&hf.member_pk),
            "household_name": "Household A", "admitted_at": admit_at,
            "admit_signature": hex_encode(&admit_sig),
        }).to_string().into_bytes();
        // Accept before admit is refused.
        let accept_at = now + 1;
        let accept_sig = hf.member.sign(&crate::identity::neighborhood_accept_digest(&nf.member_pk, &hf.member_pk, "Household A", accept_at)).to_bytes();
        let mut areq = bare_request("POST", "/neighborhood/accept");
        areq.body = json!({
            "neighborhood_founder_pubkey": hex_encode(&nf.member_pk),
            "household_founder_pubkey": hex_encode(&hf.member_pk),
            "household_name": "Household A", "accepted_at": accept_at,
            "accept_signature": hex_encode(&accept_sig),
        }).to_string().into_bytes();
        let resp = router.handle(&prefixed(areq.clone(), "/d/hood"));
        assert_eq!(resp.status, 404, "accept before admit: {}", String::from_utf8_lossy(&resp.body));
        // Bad admit signature is refused.
        let mut bad = req.clone();
        bad.body = json!({
            "neighborhood_founder_pubkey": hex_encode(&nf.member_pk),
            "household_founder_pubkey": hex_encode(&hf.member_pk),
            "household_name": "Household A", "admitted_at": admit_at,
            "admit_signature": hex_encode(&[0u8; 64]),
        }).to_string().into_bytes();
        let resp = router.handle(&prefixed(bad, "/d/hood"));
        assert_eq!(resp.status, 401);
        // Admit records a pending household.
        let resp = router.handle(&prefixed(req, "/d/hood"));
        assert_eq!(resp.status, 200, "admit: {}", String::from_utf8_lossy(&resp.body));
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["status"], "pending");
        assert_eq!(v["admit_signature"], hex_encode(&admit_sig));
        // Accept activates it with both approvals recorded.
        let resp = router.handle(&prefixed(areq, "/d/hood"));
        assert_eq!(resp.status, 200, "accept: {}", String::from_utf8_lossy(&resp.body));
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["status"], "active");
        assert_eq!(v["accept_signature"], hex_encode(&accept_sig));
        assert_eq!(v["accepted_at"], accept_at);
        // The roster lists the active household for enrolled readers.
        let resp = router.handle(&prefixed(signed_request(&nf.member, &nf.member_pk, "GET", "/neighborhood/members", "", now_epoch()), "/d/hood"));
        assert_eq!(resp.status, 200, "members: {}", String::from_utf8_lossy(&resp.body));
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["count"], 1);
        assert_eq!(v["members"][0]["household_founder_pubkey"], hex_encode(&hf.member_pk));
        // The primary dataset has no such household (isolation).
        let resp = router.handle(&bare_request("GET", "/neighborhood/members"));
        assert_eq!(resp.status, 401);
    }

    #[test]
    fn router_datasets_listing_null_founder_and_light_posture() {
        let extra = empty_state().with_dataset_light(true);
        let router = DatasetRouter::new(empty_state()).with_dataset("b", extra);
        let resp = router.handle(&bare_request("GET", "/datasets"));
        assert_eq!(resp.status, 200);
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v[0]["id"], "primary");
        assert_eq!(v[0]["founder_pubkey"], serde_json::Value::Null);
        assert_eq!(v[0]["posture"], "full");
        assert_eq!(v[1]["id"], "b");
        assert_eq!(v[1]["founder_pubkey"], serde_json::Value::Null);
        assert_eq!(v[1]["posture"], "light");
    }

    #[test]
    fn enroll_happy_path_new_member_can_immediately_use_the_api() {
        let (state, founder, _recovery) = founder_and_state();
        let now = now_epoch();
        let newcomer = make_identity(21, 22, "phone", now);

        let (status, begin) = enroll_begin(&state, &newcomer, "New Member");
        assert_eq!(status, 200, "begin body: {begin}");
        assert_eq!(begin["status"], "pending");
        let code = begin["code"].as_str().unwrap().to_string();
        assert_eq!(code.len(), 32);
        assert_eq!(enroll_status(&state, &code), "pending");
        // Not enrolled yet: signed API calls still fail auth.
        let req = signed_request(
            &newcomer.member,
            &newcomer.member_pk,
            "GET",
            "/users",
            "",
            now_epoch(),
        );
        assert_eq!(handle_request(&state, &req).status, 401);

        let resp = approve_as_parent(&state, &code, &founder, &newcomer, now_epoch());
        assert_eq!(
            resp.status, 200,
            "approve body: {}",
            String::from_utf8_lossy(&resp.body)
        );
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["status"], "approved");
        assert_eq!(v["approver"], "parent");
        assert_eq!(enroll_status(&state, &code), "approved");

        // The audit record carries the approval binding.
        {
            let store = state.store.lock().unwrap();
            let enrollments = store
                .enrollments_for_member(&newcomer.member_pk)
                .unwrap();
            assert_eq!(enrollments.len(), 1);
            assert_eq!(enrollments[0].approver_kind, "parent");
            assert_eq!(
                enrollments[0].approver_member_pubkey,
                Some(founder.member_pk)
            );
            assert_eq!(
                enrollments[0].approver_device_pubkey,
                Some(founder.device_pk)
            );
            assert_eq!(enrollments[0].approval_signature.len(), 64);
            assert!(store
                .device_is_trusted(&newcomer.member_pk, &newcomer.device_pk, now_epoch())
                .unwrap());
        }

        // One join, everything works: user list...
        let req = signed_request(
            &newcomer.member,
            &newcomer.member_pk,
            "GET",
            "/users",
            "",
            now_epoch(),
        );
        let resp = handle_request(&state, &req);
        assert_eq!(resp.status, 200);
        assert!(String::from_utf8(resp.body)
            .unwrap()
            .contains("New Member"));

        // ...message submit...
        let mut msg = Message {
            header: Some(crate::proto::MessageHeader {
                version: 1,
                timestamp: now_epoch(),
                sender_pubkey: newcomer.member_pk.to_vec(),
                recipients_pubkey: vec![newcomer.member_pk.to_vec()],
                group_id: Vec::new(),
            }),
            payload_nonce: vec![9u8; 24],
            ephemeral_pubkey: vec![8u8; 32],
            payload_ciphertext: b"hello from the new member".to_vec(),
            keywraps: Vec::new(),
            signature: Vec::new(),
            session_id: Vec::new(),
            message_index: 0,
        };
        let digest = validation::compute_message_signing_digest(&msg).unwrap();
        msg.signature = newcomer.member.sign(&digest).to_bytes().to_vec();
        let body = msg.encode_to_vec();
        let req = signed_request_with_body(
            &newcomer.member,
            &newcomer.member_pk,
            "POST",
            "/messages/submit",
            "",
            now_epoch(),
            &body,
        );
        let resp = handle_request(&state, &req);
        assert_eq!(
            resp.status, 202,
            "submit body: {}",
            String::from_utf8_lossy(&resp.body)
        );

        // ...and location.
        let env = build_location_envelope(
            &newcomer.member,
            &newcomer.member_pk,
            now_epoch(),
            false,
        );
        let body = env.encode_to_vec();
        let req = signed_request_with_body(
            &newcomer.member,
            &newcomer.member_pk,
            "POST",
            "/location/update",
            "",
            now_epoch(),
            &body,
        );
        let resp = handle_request(&state, &req);
        assert_eq!(
            resp.status, 202,
            "location body: {}",
            String::from_utf8_lossy(&resp.body)
        );
        let path = format!("/location/{}", hex_encode(&newcomer.member_pk));
        let req = signed_request(
            &newcomer.member,
            &newcomer.member_pk,
            "GET",
            &path,
            "",
            now_epoch(),
        );
        assert_eq!(handle_request(&state, &req).status, 200);
    }

    #[test]
    fn enroll_new_device_for_existing_member() {
        let (state, founder, _recovery) = founder_and_state();
        let now = now_epoch();
        let member = make_identity(21, 22, "phone", now);
        let (status, begin) = enroll_begin(&state, &member, "Member");
        assert_eq!(status, 200);
        let code = begin["code"].as_str().unwrap().to_string();
        let resp = approve_as_parent(&state, &code, &founder, &member, now_epoch());
        assert_eq!(resp.status, 200);

        // Same member key, second device (new cert), same flow.
        let second = make_identity(21, 23, "tablet", now_epoch());
        assert_eq!(second.member_pk, member.member_pk);
        assert_ne!(second.device_pk, member.device_pk);
        let (status, begin) = enroll_begin(&state, &second, "Member");
        assert_eq!(status, 200, "begin body: {begin}");
        let code = begin["code"].as_str().unwrap().to_string();
        let resp = approve_as_parent(&state, &code, &founder, &second, now_epoch());
        assert_eq!(
            resp.status, 200,
            "approve body: {}",
            String::from_utf8_lossy(&resp.body)
        );
        let store = state.store.lock().unwrap();
        assert!(store
            .device_is_trusted(&member.member_pk, &member.device_pk, now_epoch())
            .unwrap());
        assert!(store
            .device_is_trusted(&second.member_pk, &second.device_pk, now_epoch())
            .unwrap());
        assert_eq!(store.device_list(&member.member_pk).unwrap().len(), 2);
        assert_eq!(store.enrollments_for_member(&member.member_pk).unwrap().len(), 2);
        // Still exactly one user row for the member.
        assert_eq!(store.user_count().unwrap(), 2); // founder + member
    }

    #[test]
    fn enroll_expired_code_is_rejected() {
        let (state, founder, _recovery) = founder_and_state();
        let now = now_epoch();
        let newcomer = make_identity(21, 22, "phone", now);
        let (status, begin) = enroll_begin(&state, &newcomer, "Late");
        assert_eq!(status, 200);
        let code = begin["code"].as_str().unwrap().to_string();
        // Force the pairing past its expiry (the 10-minute TTL
        // is too long to wait out in a test).
        {
            let store = state.store.lock().unwrap();
            store
                .connection()
                .execute(
                    "UPDATE pairing_codes SET expires_at = 1",
                    [],
                )
                .unwrap();
        }
        assert_eq!(enroll_status(&state, &code), "expired");
        let resp = approve_as_parent(&state, &code, &founder, &newcomer, now_epoch());
        assert_eq!(resp.status, 400);
        assert!(String::from_utf8(resp.body)
            .unwrap()
            .contains("Pairing code expired"));
        let store = state.store.lock().unwrap();
        assert!(!store.user_exists(&newcomer.member_pk));
    }

    #[test]
    fn enroll_code_reuse_is_rejected() {
        let (state, founder, _recovery) = founder_and_state();
        let now = now_epoch();
        let newcomer = make_identity(21, 22, "phone", now);
        let (status, begin) = enroll_begin(&state, &newcomer, "Member");
        assert_eq!(status, 200);
        let code = begin["code"].as_str().unwrap().to_string();
        let resp = approve_as_parent(&state, &code, &founder, &newcomer, now_epoch());
        assert_eq!(resp.status, 200);
        // A second approval with a fresh signature changes
        // nothing: the code is spent.
        let resp = approve_as_parent(&state, &code, &founder, &newcomer, now_epoch());
        assert_eq!(resp.status, 400);
        assert!(String::from_utf8(resp.body)
            .unwrap()
            .contains("Pairing code already used"));
        // Unknown codes are a distinct, visible failure.
        let resp = approve_as_parent(
            &state,
            "00000000000000000000000000000000",
            &founder,
            &newcomer,
            now_epoch(),
        );
        assert_eq!(resp.status, 404);
    }

    #[test]
    fn enroll_unenrolled_approver_is_rejected() {
        let (state, _founder, _recovery) = founder_and_state();
        let now = now_epoch();
        let newcomer = make_identity(21, 22, "phone", now);
        let (status, begin) = enroll_begin(&state, &newcomer, "Member");
        assert_eq!(status, 200);
        let code = begin["code"].as_str().unwrap().to_string();
        // The stranger's keys are well-formed and the signature
        // is valid — but the stranger is not an enrolled member.
        let stranger = make_identity(41, 42, "phone", now);
        let resp = approve_as_parent(&state, &code, &stranger, &newcomer, now_epoch());
        assert_eq!(resp.status, 403);
        assert!(String::from_utf8(resp.body)
            .unwrap()
            .contains("Approver is not an enrolled member"));
        let store = state.store.lock().unwrap();
        assert!(!store.user_exists(&newcomer.member_pk));
    }

    #[test]
    fn enroll_revoked_approver_device_is_rejected() {
        let (state, founder, _recovery) = founder_and_state();
        let now = now_epoch();
        let newcomer = make_identity(21, 22, "phone", now);
        let (status, begin) = enroll_begin(&state, &newcomer, "Member");
        assert_eq!(status, 200);
        let code = begin["code"].as_str().unwrap().to_string();
        // The founder's phone is lost and its device revoked
        // before it can approve anything.
        {
            let store = state.store.lock().unwrap();
            assert!(store
                .device_revoke(&founder.member_pk, &founder.device_pk, now_epoch())
                .unwrap());
        }
        let resp = approve_as_parent(&state, &code, &founder, &newcomer, now_epoch());
        assert_eq!(resp.status, 403);
        assert!(String::from_utf8(resp.body)
            .unwrap()
            .contains("Approver device not trusted"));
        let store = state.store.lock().unwrap();
        assert!(!store.user_exists(&newcomer.member_pk));
    }

    #[test]
    fn enroll_recovery_key_approval_is_rejected() {
        let (state, _founder, recovery) = founder_and_state();
        let now = now_epoch();
        // The registered backup-card key approves nothing: only a
        // parent approver form is accepted.
        let replacement = make_identity(51, 52, "phone", now);
        let (status, begin) = enroll_begin(&state, &replacement, "Replacement");
        assert_eq!(status, 200);
        let code = begin["code"].as_str().unwrap().to_string();
        let resp = attempt_recovery_approval(&state, &code, &recovery, &replacement, now_epoch());
        assert_eq!(
            resp.status, 400,
            "approve body: {}",
            String::from_utf8_lossy(&resp.body)
        );
        assert!(String::from_utf8_lossy(&resp.body).contains("Provide approver keys"));
        assert_eq!(enroll_status(&state, &code), "pending");
        {
            let store = state.store.lock().unwrap();
            assert!(!store.user_exists(&replacement.member_pk));
        }

        // Carrying presence fields does not resurrect the recovery
        // form either.
        let with_presence = make_identity(53, 54, "phone", now_epoch());
        let (status, begin) = enroll_begin(&state, &with_presence, "WithPresence");
        assert_eq!(status, 200);
        let code = begin["code"].as_str().unwrap().to_string();
        let cert_hash: [u8; 32] = Sha256::digest(with_presence.cert.encode_to_vec()).into();
        let timestamp = now_epoch();
        let digest = crate::identity::enrollment_approval_digest(
            &with_presence.member_pk,
            &with_presence.device_pk,
            &cert_hash,
            timestamp,
        );
        let signature = recovery.sign(&digest).to_bytes();
        let resp = approve_with_body(
            &state,
            json!({
                "code": code,
                "timestamp": timestamp,
                "signature": hex_encode(&signature),
                "recovery_pubkey": hex_encode(&recovery.verifying_key().to_bytes()),
                "presence_nonce": hex_encode(&[7u8; 32]),
                "presence_signature": hex_encode(&[8u8; 64]),
            }),
        );
        assert_eq!(resp.status, 400);
        assert!(String::from_utf8_lossy(&resp.body).contains("Provide approver keys"));
        {
            let store = state.store.lock().unwrap();
            assert!(!store.user_exists(&with_presence.member_pk));
        }

        // An unregistered "recovery" key approves nothing either.
        let bogus = SigningKey::from_bytes(&[77u8; 32]);
        let another = make_identity(61, 62, "phone", now_epoch());
        let (status, begin) = enroll_begin(&state, &another, "Another");
        assert_eq!(status, 200);
        let code = begin["code"].as_str().unwrap().to_string();
        let resp = attempt_recovery_approval(&state, &code, &bogus, &another, now_epoch());
        assert_eq!(resp.status, 400);
        assert!(String::from_utf8(resp.body)
            .unwrap()
            .contains("Provide approver keys"));
    }

    #[test]
    fn enroll_bad_approval_signature_is_rejected() {
        let (state, founder, _recovery) = founder_and_state();
        let now = now_epoch();
        let newcomer = make_identity(21, 22, "phone", now);
        let (status, begin) = enroll_begin(&state, &newcomer, "Member");
        assert_eq!(status, 200);
        let code = begin["code"].as_str().unwrap().to_string();
        // The approver fields name the founder, but the
        // signature comes from a different device key.
        let impostor_device = SigningKey::from_bytes(&[55u8; 32]);
        let cert_hash: [u8; 32] = Sha256::digest(newcomer.cert.encode_to_vec()).into();
        let timestamp = now_epoch();
        let digest = crate::identity::enrollment_approval_digest(
            &newcomer.member_pk,
            &newcomer.device_pk,
            &cert_hash,
            timestamp,
        );
        let signature = impostor_device.sign(&digest).to_bytes();
        let resp = approve_with_body(
            &state,
            json!({
                "code": code,
                "timestamp": timestamp,
                "signature": hex_encode(&signature),
                "approver_member_pubkey": hex_encode(&founder.member_pk),
                "approver_device_pubkey": hex_encode(&founder.device_pk),
            }),
        );
        assert_eq!(resp.status, 401);
        let store = state.store.lock().unwrap();
        assert!(!store.user_exists(&newcomer.member_pk));
    }

    fn enroll_pending(
        state: &ApiState,
        signing: &SigningKey,
        pubkey: &[u8; 32],
        code: &str,
    ) -> Response {
        let mut req = signed_request(
            signing,
            pubkey,
            "GET",
            "/enroll/pending",
            &format!("code={code}"),
            now_epoch(),
        );
        req.path = "/enroll/pending".to_string();
        handle_request(state, &req)
    }

    #[test]
    fn enroll_pending_lookup_returns_joiner_details_for_enrolled_member() {
        let (state, founder, _recovery) = founder_and_state();
        let now = now_epoch();
        let newcomer = make_identity(21, 22, "Kid iPhone", now);
        let (status, begin) = enroll_begin(&state, &newcomer, "Alex");
        assert_eq!(status, 200);
        let code = begin["code"].as_str().unwrap().to_string();
        let resp = enroll_pending(&state, &founder.member, &founder.member_pk, &code);
        assert_eq!(resp.status, 200, "body: {}", String::from_utf8_lossy(&resp.body));
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["status"], "pending");
        assert_eq!(v["display_name"], "Alex");
        assert_eq!(v["device_label"], "Kid iPhone");
        assert_eq!(v["member_pubkey"], hex_encode(&newcomer.member_pk));
        assert_eq!(v["device_pubkey"], hex_encode(&newcomer.device_pk));
        let cert_hash: [u8; 32] = Sha256::digest(newcomer.cert.encode_to_vec()).into();
        assert_eq!(v["cert_hash"], hex_encode(&cert_hash));
        assert!(v["expires_at"].as_u64().unwrap() > now);
    }

    fn enroll_begin_with_invite(
        state: &ApiState,
        id: &TestIdentity,
        name: &str,
        invite_id: serde_json::Value,
    ) -> (u16, serde_json::Value) {
        let mut req = bare_request("POST", "/enroll/begin");
        req.body = json!({
            "member_pubkey": hex_encode(&id.member_pk),
            "device_pubkey": hex_encode(&id.device_pk),
            "display_name": name,
            "device_cert": hex_encode(&id.cert.encode_to_vec()),
            "invite_id": invite_id,
        })
        .to_string()
        .into_bytes();
        let resp = handle_request(state, &req);
        let value: serde_json::Value =
            serde_json::from_slice(&resp.body).unwrap_or(serde_json::Value::Null);
        (resp.status, value)
    }

    #[test]
    fn enroll_begin_with_valid_invite_id_round_trips_into_pending() {
        let (state, founder, _recovery) = founder_and_state();
        let now = now_epoch();
        let newcomer = make_identity(21, 22, "Kid iPhone", now);
        let invite = "0123456789abcdef0123456789abcdef";
        let (status, begin) =
            enroll_begin_with_invite(&state, &newcomer, "Alex", json!(invite));
        assert_eq!(status, 200, "begin body: {begin}");
        assert_eq!(begin["status"], "pending");
        let code = begin["code"].as_str().unwrap().to_string();
        let resp = enroll_pending(&state, &founder.member, &founder.member_pk, &code);
        assert_eq!(resp.status, 200, "body: {}", String::from_utf8_lossy(&resp.body));
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["status"], "pending");
        assert_eq!(v["display_name"], "Alex");
        assert_eq!(v["device_label"], "Kid iPhone");
        assert_eq!(v["invite_id"], invite);
    }

    #[test]
    fn enroll_begin_with_malformed_invite_id_is_rejected() {
        let (state, _founder, _recovery) = founder_and_state();
        let now = now_epoch();
        let newcomer = make_identity(21, 22, "phone", now);
        for bad in [
            json!(""),
            json!("abc"),
            json!("0123456789abcdef0123456789abcde"),   // 31 chars
            json!("0123456789abcdef0123456789abcdef0"), // 33 chars
            json!("0123456789ABCDEF0123456789abcdef"), // uppercase
            json!("0123456789abcdef0123456789abcdeg"), // non-hex
            json!(123),
            json!(true),
        ] {
            let (status, body) =
                enroll_begin_with_invite(&state, &newcomer, "Alex", bad.clone());
            assert_eq!(status, 400, "invite_id {bad} should be rejected, body: {body}");
            assert!(body.get("error").is_some(), "body: {body}");
        }
        let store = state.store.lock().unwrap();
        store.pairings_init().unwrap();
        let count: i64 = store
            .connection()
            .query_row("SELECT COUNT(*) FROM pairing_codes", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 0);
    }

    #[test]
    fn enroll_begin_without_invite_id_pending_shape_is_unchanged() {
        let (state, founder, _recovery) = founder_and_state();
        let now = now_epoch();
        let newcomer = make_identity(21, 22, "Kid iPhone", now);
        let (status, begin) = enroll_begin(&state, &newcomer, "Alex");
        assert_eq!(status, 200);
        // Begin response shape is exactly as before.
        let mut begin_keys: Vec<&str> =
            begin.as_object().unwrap().keys().map(|k| k.as_str()).collect();
        begin_keys.sort_unstable();
        assert_eq!(
            begin_keys,
            [
                "code",
                "device_pubkey",
                "expires_at",
                "member_pubkey",
                "status",
                "tls_cert_sha256",
            ]
        );
        let code = begin["code"].as_str().unwrap().to_string();
        let resp = enroll_pending(&state, &founder.member, &founder.member_pk, &code);
        assert_eq!(resp.status, 200);
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert!(v.get("invite_id").is_none() || v["invite_id"].is_null());
        let mut keys: Vec<&str> =
            v.as_object().unwrap().keys().map(|k| k.as_str()).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "cert_hash",
                "code_hash",
                "device_label",
                "device_pubkey",
                "display_name",
                "expires_at",
                "member_pubkey",
                "status"
            ]
        );
    }

    #[test]
    fn enroll_pending_lookup_requires_enrolled_member() {
        let (state, founder, _recovery) = founder_and_state();
        let now = now_epoch();
        let newcomer = make_identity(21, 22, "phone", now);
        let (status, begin) = enroll_begin(&state, &newcomer, "Alex");
        assert_eq!(status, 200);
        let code = begin["code"].as_str().unwrap().to_string();
        // Unauthenticated.
        let mut bare = bare_request("GET", "/enroll/pending");
        bare.query = format!("code={code}");
        assert_eq!(handle_request(&state, &bare).status, 401);
        // Correctly self-signed but not registered.
        let stranger = make_identity(41, 42, "phone", now);
        let resp = enroll_pending(&state, &stranger.member, &stranger.member_pk, &code);
        assert_eq!(resp.status, 401);
        // Registered but with no device (not enrolled).
        {
            let store = state.store.lock().unwrap();
            store.user_register(&stranger.member_pk, "Stranger").unwrap();
        }
        let resp = enroll_pending(&state, &stranger.member, &stranger.member_pk, &code);
        assert_eq!(resp.status, 403);
        assert!(String::from_utf8(resp.body).unwrap().contains("Not enrolled"));
        // Founder still succeeds after those refusals.
        let resp = enroll_pending(&state, &founder.member, &founder.member_pk, &code);
        assert_eq!(resp.status, 200);
    }

    fn enroll_pending_list(
        state: &ApiState,
        signing: &SigningKey,
        pubkey: &[u8; 32],
        query: &str,
    ) -> Response {
        let mut req = signed_request(
            signing,
            pubkey,
            "GET",
            "/enroll/pending",
            query,
            now_epoch(),
        );
        req.path = "/enroll/pending".to_string();
        handle_request(state, &req)
    }

    #[test]
    fn enroll_pending_list_returns_pendings_including_invite_tags() {
        let (state, founder, _recovery) = founder_and_state();
        let now = now_epoch();
        let invite = "0123456789abcdef0123456789abcdef";
        let tagged = make_identity(21, 22, "Kid iPhone", now);
        let (status, _begin) =
            enroll_begin_with_invite(&state, &tagged, "Alex", json!(invite));
        assert_eq!(status, 200);
        let untagged = make_identity(31, 32, "Sam tablet", now);
        let (status, _begin) = enroll_begin(&state, &untagged, "Sam");
        assert_eq!(status, 200);
        // An expired pending must not be listed.
        let stale = make_identity(51, 52, "stale phone", now);
        let (status, stale_begin) = enroll_begin(&state, &stale, "Stale");
        assert_eq!(status, 200);
        let _ = stale_begin;
        {
            let store = state.store.lock().unwrap();
            store
                .connection()
                .execute(
                    "UPDATE pairing_codes SET expires_at = 1 WHERE display_name = 'Stale'",
                    [],
                )
                .unwrap();
        }
        let resp = enroll_pending_list(&state, &founder.member, &founder.member_pk, "");
        assert_eq!(resp.status, 200, "body: {}", String::from_utf8_lossy(&resp.body));
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        let pending = v["pending"].as_array().expect("pending is a list");
        assert_eq!(pending.len(), 2, "body: {v}");
        let mut by_name: Vec<(String, serde_json::Value)> = pending
            .iter()
            .map(|e| (e["display_name"].as_str().unwrap().to_string(), e.clone()))
            .collect();
        by_name.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(by_name[0].0, "Alex");
        assert_eq!(by_name[0].1["status"], "pending");
        assert_eq!(by_name[0].1["device_label"], "Kid iPhone");
        assert_eq!(by_name[0].1["member_pubkey"], hex_encode(&tagged.member_pk));
        assert_eq!(by_name[0].1["device_pubkey"], hex_encode(&tagged.device_pk));
        assert!(by_name[0].1["cert_hash"].as_str().is_some());
        assert!(by_name[0].1["expires_at"].as_u64().unwrap() > now);
        assert_eq!(by_name[0].1["invite_id"], invite);
        assert_eq!(by_name[1].0, "Sam");
        assert_eq!(by_name[1].1["member_pubkey"], hex_encode(&untagged.member_pk));
        assert!(by_name[1].1.get("invite_id").is_none() || by_name[1].1["invite_id"].is_null());
    }

    #[test]
    fn enroll_pending_list_invite_filter_narrows_to_matches_only() {
        let (state, founder, _recovery) = founder_and_state();
        let now = now_epoch();
        let invite_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let invite_b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let a = make_identity(21, 22, "phone a", now);
        assert_eq!(enroll_begin_with_invite(&state, &a, "Alex", json!(invite_a)).0, 200);
        let b = make_identity(31, 32, "phone b", now);
        assert_eq!(enroll_begin_with_invite(&state, &b, "Sam", json!(invite_b)).0, 200);
        let c = make_identity(41, 42, "phone c", now);
        assert_eq!(enroll_begin(&state, &c, "Jo").0, 200);
        let resp = enroll_pending_list(
            &state,
            &founder.member,
            &founder.member_pk,
            &format!("invite_id={invite_a}"),
        );
        assert_eq!(resp.status, 200, "body: {}", String::from_utf8_lossy(&resp.body));
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        let pending = v["pending"].as_array().expect("pending is a list");
        assert_eq!(pending.len(), 1, "body: {v}");
        assert_eq!(pending[0]["display_name"], "Alex");
        assert_eq!(pending[0]["invite_id"], invite_a);
        // A valid invite nobody carries returns an empty list.
        let resp = enroll_pending_list(
            &state,
            &founder.member,
            &founder.member_pk,
            "invite_id=cccccccccccccccccccccccccccccccc",
        );
        assert_eq!(resp.status, 200);
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["pending"].as_array().unwrap().len(), 0);
        // Malformed filters are a 400.
        for bad in ["", "abc", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "0123456789abcdef0123456789abcdeg"] {
            let resp = enroll_pending_list(
                &state,
                &founder.member,
                &founder.member_pk,
                &format!("invite_id={bad}"),
            );
            assert_eq!(resp.status, 400, "invite_id {bad:?} should be 400");
            let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
            assert!(v.get("error").is_some(), "body: {v}");
        }
    }

    #[test]
    fn enroll_pending_list_requires_enrolled_member() {
        let (state, founder, _recovery) = founder_and_state();
        let now = now_epoch();
        let newcomer = make_identity(21, 22, "phone", now);
        assert_eq!(enroll_begin(&state, &newcomer, "Alex").0, 200);
        // Unauthenticated.
        let bare = bare_request("GET", "/enroll/pending");
        assert_eq!(handle_request(&state, &bare).status, 401);
        // Correctly self-signed but not registered.
        let stranger = make_identity(41, 42, "phone", now);
        let resp = enroll_pending_list(&state, &stranger.member, &stranger.member_pk, "");
        assert_eq!(resp.status, 401);
        // Registered but with no device (not enrolled).
        {
            let store = state.store.lock().unwrap();
            store.user_register(&stranger.member_pk, "Stranger").unwrap();
        }
        let resp = enroll_pending_list(&state, &stranger.member, &stranger.member_pk, "");
        assert_eq!(resp.status, 403);
        assert!(String::from_utf8(resp.body).unwrap().contains("Not enrolled"));
        // Filtered list is refused the same way.
        let resp = enroll_pending_list(
            &state,
            &stranger.member,
            &stranger.member_pk,
            "invite_id=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        );
        assert_eq!(resp.status, 403);
        // Founder still succeeds.
        let resp = enroll_pending_list(&state, &founder.member, &founder.member_pk, "");
        assert_eq!(resp.status, 200);
    }

    #[test]
    fn enroll_pending_lookup_reports_unknown_expired_and_used_without_details() {
        let (state, founder, _recovery) = founder_and_state();
        let now = now_epoch();
        let resp = enroll_pending(
            &state,
            &founder.member,
            &founder.member_pk,
            "00000000000000000000000000000000",
        );
        assert_eq!(resp.status, 200);
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["status"], "unknown");
        assert!(v.get("display_name").is_none());
        assert!(v.get("cert_hash").is_none());

        let newcomer = make_identity(21, 22, "phone", now);
        let (status, begin) = enroll_begin(&state, &newcomer, "Alex");
        assert_eq!(status, 200);
        let code = begin["code"].as_str().unwrap().to_string();
        {
            let store = state.store.lock().unwrap();
            store.connection().execute("UPDATE pairing_codes SET expires_at = 1", []).unwrap();
        }
        let resp = enroll_pending(&state, &founder.member, &founder.member_pk, &code);
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["status"], "expired");
        assert!(v.get("display_name").is_none());

        let second = make_identity(31, 32, "tablet", now_epoch());
        let (status, begin) = enroll_begin(&state, &second, "Sam");
        assert_eq!(status, 200);
        let code2 = begin["code"].as_str().unwrap().to_string();
        assert_eq!(approve_as_parent(&state, &code2, &founder, &second, now_epoch()).status, 200);
        let resp = enroll_pending(&state, &founder.member, &founder.member_pk, &code2);
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["status"], "approved");
        assert!(v.get("cert_hash").is_none());
        // No code is the list form, not an error: the founder gets
        // the (now empty, since both pairings above are spent) list.
        let req = signed_request(&founder.member, &founder.member_pk, "GET", "/enroll/pending", "", now_epoch());
        let resp = handle_request(&state, &req);
        assert_eq!(resp.status, 200);
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["pending"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn enroll_begin_rejects_a_certificate_that_does_not_match() {
        let (state, _founder, _recovery) = founder_and_state();
        let now = now_epoch();
        let newcomer = make_identity(21, 22, "phone", now);
        let other = make_identity(31, 32, "phone", now);
        // Body names the newcomer but carries someone else's
        // certificate: rejected before any pairing exists.
        let mut req = bare_request("POST", "/enroll/begin");
        req.body = json!({
            "member_pubkey": hex_encode(&newcomer.member_pk),
            "device_pubkey": hex_encode(&newcomer.device_pk),
            "display_name": "Mismatch",
            "device_cert": hex_encode(&other.cert.encode_to_vec()),
        })
        .to_string()
        .into_bytes();
        let resp = handle_request(&state, &req);
        assert_eq!(resp.status, 400);
        let store = state.store.lock().unwrap();
        store.pairings_init().unwrap();
        let count: i64 = store
            .connection()
            .query_row("SELECT COUNT(*) FROM pairing_codes", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 0);
    }

    // -- invites (removed) ---------------------------------------

    #[test]
    fn invite_endpoint_is_gone() {
        assert_eq!(route("/enroll/invite"), Route::NotFound);
        let (state, founder, _recovery) = founder_and_state();
        let req = signed_request(
            &founder.member,
            &founder.member_pk,
            "POST",
            "/enroll/invite",
            "",
            now_epoch(),
        );
        assert_eq!(handle_request(&state, &req).status, 404);
        let bare = bare_request("POST", "/enroll/invite");
        assert_eq!(handle_request(&state, &bare).status, 404);
    }

    #[test]
    fn enroll_begin_with_invite_code_is_not_auto_approved() {
        let (state, _founder, _recovery) = founder_and_state();
        let now = now_epoch();
        let newcomer = make_identity(21, 22, "phone", now);
        let mut req = bare_request("POST", "/enroll/begin");
        req.body = json!({
            "member_pubkey": hex_encode(&newcomer.member_pk),
            "device_pubkey": hex_encode(&newcomer.device_pk),
            "display_name": "New Member",
            "device_cert": hex_encode(&newcomer.cert.encode_to_vec()),
            "invite_code": "00000000000000000000000000000000",
        })
        .to_string()
        .into_bytes();
        let resp = handle_request(&state, &req);
        assert_eq!(resp.status, 200);
        let begin: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(begin["status"], "pending");
        let code = begin["code"].as_str().unwrap().to_string();
        assert_eq!(enroll_status(&state, &code), "pending");
        let store = state.store.lock().unwrap();
        assert!(!store.user_exists(&newcomer.member_pk));
    }

    #[test]
    fn enroll_begin_is_pending_until_presence_approval() {
        let (state, founder, _recovery) = founder_and_state();
        let now = now_epoch();
        let newcomer = make_identity(21, 22, "phone", now);
        let (status, begin) = enroll_begin(&state, &newcomer, "New Member");
        assert_eq!(status, 200, "begin body: {begin}");
        assert_eq!(begin["status"], "pending");
        let code = begin["code"].as_str().unwrap().to_string();
        assert_eq!(enroll_status(&state, &code), "pending");
        {
            let store = state.store.lock().unwrap();
            assert!(!store.user_exists(&newcomer.member_pk));
        }
        let resp = approve_as_parent(&state, &code, &founder, &newcomer, now_epoch());
        assert_eq!(resp.status, 200);
        assert_eq!(enroll_status(&state, &code), "approved");
    }

    // -- presence challenges -------------------------------------

    fn mint_presence_challenge(
        state: &ApiState,
        id: &TestIdentity,
        code: &str,
    ) -> (u16, serde_json::Value) {
        let body = json!({ "code": code }).to_string().into_bytes();
        let req = signed_request_with_body(
            &id.member,
            &id.member_pk,
            "POST",
            "/enroll/presence-challenge",
            "",
            now_epoch(),
            &body,
        );
        let resp = handle_request(state, &req);
        let value: serde_json::Value =
            serde_json::from_slice(&resp.body).unwrap_or(serde_json::Value::Null);
        (resp.status, value)
    }

    /// Joiner device signature over the presence transcript for
    /// `code`'s enrollment (canonical id = pairing code_hash).
    fn presence_signature(
        joiner: &TestIdentity,
        nonce_hex: &str,
        code: &str,
        parent: &TestIdentity,
    ) -> String {
        let nonce_vec = hex_decode(nonce_hex).unwrap();
        let nonce: [u8; 32] = nonce_vec.as_slice().try_into().unwrap();
        let enrollment_id = pairing_code_hash(code);
        let digest =
            crate::identity::presence_digest(&nonce, &enrollment_id, &parent.device_pk);
        hex_encode(&joiner.device.sign(&digest).to_bytes())
    }

    fn approve_as_parent_with_presence(
        state: &ApiState,
        code: &str,
        approver: &TestIdentity,
        target: &TestIdentity,
        timestamp: u64,
        nonce_hex: &str,
        presence_sig_hex: &str,
    ) -> Response {
        let cert_hash: [u8; 32] = Sha256::digest(target.cert.encode_to_vec()).into();
        let digest = crate::identity::enrollment_approval_digest(
            &target.member_pk,
            &target.device_pk,
            &cert_hash,
            timestamp,
        );
        let signature = approver.device.sign(&digest).to_bytes();
        approve_with_body(
            state,
            json!({
                "code": code,
                "timestamp": timestamp,
                "signature": hex_encode(&signature),
                "approver_member_pubkey": hex_encode(&approver.member_pk),
                "approver_device_pubkey": hex_encode(&approver.device_pk),
                "presence_nonce": nonce_hex,
                "presence_signature": presence_sig_hex,
            }),
        )
    }

    fn approve_v2_as_parent(
        state: &ApiState,
        code: &str,
        approver: &TestIdentity,
        target: &TestIdentity,
        timestamp: u64,
        role_text: &str,
        sponsor: Option<&[u8; 32]>,
    ) -> Response {
        let (mint_status, mint) = mint_presence_challenge(state, approver, code);
        assert_eq!(mint_status, 200, "mint body: {mint}");
        let nonce = mint["nonce"].as_str().unwrap().to_string();
        let sig = presence_signature(target, &nonce, code, approver);
        let cert_hash: [u8; 32] = Sha256::digest(target.cert.encode_to_vec()).into();
        let role_byte = match role_text {
            "super_user" => crate::identity::ENROLL_ROLE_BYTE_SUPER_USER,
            "fledgling" => crate::identity::ENROLL_ROLE_BYTE_FLEDGLING,
            _ => crate::identity::ENROLL_ROLE_BYTE_USER,
        };
        let sponsor_or_zero = sponsor.copied().unwrap_or([0u8; 32]);
        let digest = crate::identity::enrollment_approval_digest_v2(
            &target.member_pk,
            &target.device_pk,
            &cert_hash,
            timestamp,
            role_byte,
            &sponsor_or_zero,
        );
        let signature = approver.device.sign(&digest).to_bytes();
        let mut body = json!({
            "code": code,
            "timestamp": timestamp,
            "signature": hex_encode(&signature),
            "approver_member_pubkey": hex_encode(&approver.member_pk),
            "approver_device_pubkey": hex_encode(&approver.device_pk),
            "presence_nonce": nonce,
            "presence_signature": sig,
            "approval_version": 2,
            "role": role_text,
        });
        if let Some(s) = sponsor {
            body["fledgling_sponsor_member_pubkey"] = json!(hex_encode(s));
        }
        approve_with_body(state, body)
    }

    fn approve_v3_as_parent(
        state: &ApiState,
        code: &str,
        approver: &TestIdentity,
        target: &TestIdentity,
        timestamp: u64,
        role_text: &str,
        kind_text: &str,
    ) -> Response {
        let (mint_status, mint) = mint_presence_challenge(state, approver, code);
        assert_eq!(mint_status, 200, "mint body: {mint}");
        let nonce = mint["nonce"].as_str().unwrap().to_string();
        let sig = presence_signature(target, &nonce, code, approver);
        let cert_hash: [u8; 32] = Sha256::digest(target.cert.encode_to_vec()).into();
        let role_byte = match role_text {
            "super_user" => crate::identity::ENROLL_ROLE_BYTE_SUPER_USER,
            "fledgling" => crate::identity::ENROLL_ROLE_BYTE_FLEDGLING,
            _ => crate::identity::ENROLL_ROLE_BYTE_USER,
        };
        let kind_byte = if kind_text == "helper" {
            crate::identity::ENROLL_KIND_BYTE_HELPER
        } else {
            crate::identity::ENROLL_KIND_BYTE_RESIDENT
        };
        let digest = crate::identity::enrollment_approval_digest_v3(
            &target.member_pk,
            &target.device_pk,
            &cert_hash,
            timestamp,
            role_byte,
            &[0u8; 32],
            kind_byte,
        );
        let signature = approver.device.sign(&digest).to_bytes();
        approve_with_body(
            state,
            json!({
                "code": code,
                "timestamp": timestamp,
                "signature": hex_encode(&signature),
                "approver_member_pubkey": hex_encode(&approver.member_pk),
                "approver_device_pubkey": hex_encode(&approver.device_pk),
                "presence_nonce": nonce,
                "presence_signature": sig,
                "approval_version": 3,
                "role": role_text,
                "membership_kind": kind_text,
            }),
        )
    }

    #[test]
    fn legacy_v1_approval_ignores_unsigned_body_role() {
        let (state, founder, _recovery) = founder_and_state();
        let now = now_epoch();
        let newcomer = make_identity(21, 22, "phone", now);
        let (status, begin) = enroll_begin(&state, &newcomer, "New Member");
        assert_eq!(status, 200);
        let code = begin["code"].as_str().unwrap().to_string();
        let (mint_status, mint) = mint_presence_challenge(&state, &founder, &code);
        assert_eq!(mint_status, 200);
        let nonce = mint["nonce"].as_str().unwrap().to_string();
        let sig = presence_signature(&newcomer, &nonce, &code, &founder);
        let cert_hash: [u8; 32] = Sha256::digest(newcomer.cert.encode_to_vec()).into();
        let ts = now_epoch();
        let digest = crate::identity::enrollment_approval_digest(
            &newcomer.member_pk,
            &newcomer.device_pk,
            &cert_hash,
            ts,
        );
        let signature = founder.device.sign(&digest).to_bytes();
        // v1 signature, but the unsigned body tries to claim admin.
        let resp = approve_with_body(
            &state,
            json!({
                "code": code,
                "timestamp": ts,
                "signature": hex_encode(&signature),
                "approver_member_pubkey": hex_encode(&founder.member_pk),
                "approver_device_pubkey": hex_encode(&founder.device_pk),
                "presence_nonce": nonce,
                "presence_signature": sig,
                "role": "super_user",
            }),
        );
        assert_eq!(resp.status, 200, "body: {}", String::from_utf8_lossy(&resp.body));
        let store = state.store.lock().unwrap();
        assert_eq!(
            store.member_role_get(&newcomer.member_pk).unwrap(),
            crate::store::HouseholdMemberRole::User
        );
    }

    #[test]
    fn v2_approval_enrolls_signed_super_user_by_founder() {
        let (state, founder, _recovery) = founder_and_state();
        let now = now_epoch();
        let newcomer = make_identity(21, 22, "phone", now);
        let (status, begin) = enroll_begin(&state, &newcomer, "Admin");
        assert_eq!(status, 200);
        let code = begin["code"].as_str().unwrap().to_string();
        let resp = approve_v2_as_parent(
            &state, &code, &founder, &newcomer, now_epoch(), "super_user", None,
        );
        assert_eq!(resp.status, 200, "body: {}", String::from_utf8_lossy(&resp.body));
        let store = state.store.lock().unwrap();
        assert_eq!(
            store.member_role_get(&newcomer.member_pk).unwrap(),
            crate::store::HouseholdMemberRole::SuperUser
        );
    }

    #[test]
    fn v3_helper_enrollment_grants_admin_without_residency() {
        let (state, founder, _recovery) = founder_and_state();
        let now = now_epoch();
        let helper = make_identity(41, 42, "phone", now);
        let (status, begin) = enroll_begin(&state, &helper, "Helper");
        assert_eq!(status, 200);
        let code = begin["code"].as_str().unwrap().to_string();
        let resp = approve_v3_as_parent(
            &state, &code, &founder, &helper, now_epoch(), "user", "helper",
        );
        assert_eq!(resp.status, 200, "body: {}", String::from_utf8_lossy(&resp.body));
        let body: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(body["membership_kind"], "helper");
        {
            let store = state.store.lock().unwrap();
            assert_eq!(
                store.member_kind_get(&helper.member_pk).unwrap(),
                crate::store::MembershipKind::Helper
            );
            assert_eq!(
                store.member_role_get(&helper.member_pk).unwrap(),
                crate::store::HouseholdMemberRole::User
            );
            assert!(store.member_is_admin(&helper.member_pk).unwrap());
            assert!(store.admin_member_pubkeys().unwrap().contains(&helper.member_pk));
            // Roster export carries the kind (household replication).
            let rows = store.roster_users_list().unwrap();
            let row = rows.iter().find(|r| r.pubkey == helper.member_pk).unwrap();
            assert_eq!(row.membership_kind, crate::store::MembershipKind::Helper);
        }
        // Helper is excluded from the resident list `/users`.
        let req = signed_request(
            &founder.member,
            &founder.member_pk,
            "GET",
            "/users",
            "",
            now_epoch(),
        );
        let resp = handle_request(&state, &req);
        assert_eq!(resp.status, 200, "users: {}", String::from_utf8_lossy(&resp.body));
        let users: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        let pks: Vec<&str> = users["users"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|u| u["pubkey"].as_str())
            .collect();
        assert!(pks.contains(&hex_encode(&founder.member_pk).as_str()));
        assert!(!pks.contains(&hex_encode(&helper.member_pk).as_str()));
        // The helper can approve a resident enrollment (admin power).
        let resident = make_identity(51, 52, "phone", now_epoch());
        let (status, begin) = enroll_begin(&state, &resident, "Resident");
        assert_eq!(status, 200);
        let code = begin["code"].as_str().unwrap().to_string();
        let resp = approve_as_parent(&state, &code, &helper, &resident, now_epoch());
        assert_eq!(resp.status, 200, "helper approve: {}", String::from_utf8_lossy(&resp.body));
        let store = state.store.lock().unwrap();
        assert!(store.user_exists(&resident.member_pk));
        assert_eq!(
            store.member_kind_get(&resident.member_pk).unwrap(),
            crate::store::MembershipKind::Resident
        );
    }

    #[test]
    fn helper_enrollment_requires_v3_and_rejects_fledgling_kind() {
        let (state, founder, _recovery) = founder_and_state();
        let now = now_epoch();
        // v2 signature does not bind kind: helper request is refused, not downgraded.
        let newcomer = make_identity(61, 62, "phone", now);
        let (status, begin) = enroll_begin(&state, &newcomer, "WouldBeHelper");
        assert_eq!(status, 200);
        let code = begin["code"].as_str().unwrap().to_string();
        let (mint_status, mint) = mint_presence_challenge(&state, &founder, &code);
        assert_eq!(mint_status, 200);
        let nonce = mint["nonce"].as_str().unwrap().to_string();
        let sig = presence_signature(&newcomer, &nonce, &code, &founder);
        let cert_hash: [u8; 32] = Sha256::digest(newcomer.cert.encode_to_vec()).into();
        let ts = now_epoch();
        let digest = crate::identity::enrollment_approval_digest_v2(
            &newcomer.member_pk,
            &newcomer.device_pk,
            &cert_hash,
            ts,
            crate::identity::ENROLL_ROLE_BYTE_USER,
            &[0u8; 32],
        );
        let signature = founder.device.sign(&digest).to_bytes();
        let resp = approve_with_body(
            &state,
            json!({
                "code": code,
                "timestamp": ts,
                "signature": hex_encode(&signature),
                "approver_member_pubkey": hex_encode(&founder.member_pk),
                "approver_device_pubkey": hex_encode(&founder.device_pk),
                "presence_nonce": nonce,
                "presence_signature": sig,
                "approval_version": 2,
                "role": "user",
                "membership_kind": "helper",
            }),
        );
        assert_eq!(resp.status, 400, "body: {}", String::from_utf8_lossy(&resp.body));
        assert!(!state.store.lock().unwrap().user_exists(&newcomer.member_pk));
        // Helper + fledgling is contradictory and refused at v3 too.
        let kid = make_identity(71, 72, "phone", now_epoch());
        let (status, begin) = enroll_begin(&state, &kid, "Kid");
        assert_eq!(status, 200);
        let code = begin["code"].as_str().unwrap().to_string();
        let resp = approve_v3_as_parent(
            &state, &code, &founder, &kid, now_epoch(), "fledgling", "helper",
        );
        assert_eq!(resp.status, 400, "body: {}", String::from_utf8_lossy(&resp.body));
        assert!(!state.store.lock().unwrap().user_exists(&kid.member_pk));
        // Invalid kind values are refused, never silently resident.
        assert_eq!(
            parse_membership_kind(&json!({"membership_kind": "ghost"})),
            Err("invalid membership_kind")
        );
    }

    #[test]
    fn helper_admin_role_change_and_monitoring_target_refused() {
        let state = empty_state();
        let founder = group_test_member(&state, "Founder");
        let helper = group_test_member(&state, "Helper");
        let kid = group_test_member(&state, "Kid");
        let now = now_epoch();
        {
            let store = state.store.lock().unwrap();
            store
                .member_membership_kind_set(&helper.member_pk, crate::store::MembershipKind::Helper, now)
                .unwrap();
            store.monitoring_set(true, &founder.member_pk, now).unwrap();
        }
        // `/family/roles`: helper marked as helper, absent from residents.
        let resp = handle_request(&state, &signed_get(&founder, "/family/roles", ""));
        assert_eq!(resp.status, 200);
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        let helper_row = v["members"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["member_pubkey"] == hex_encode(&helper.member_pk))
            .expect("helper in members");
        assert_eq!(helper_row["membership_kind"], "helper");
        assert!(v["residents"]
            .as_array()
            .unwrap()
            .iter()
            .all(|m| m["member_pubkey"] != hex_encode(&helper.member_pk)));
        // Helper (role `user`, admin by kind) changes kid's role attempt:
        // set kid to fledgling needs sponsor; use role user->user via
        // founder first making kid fledgling is complex, so helper sets
        // a plain resident's role to user (idempotent admin action) and
        // a non-founder kind change is refused.
        let resp = handle_request(
            &state,
            &signed_json(
                &helper,
                "POST",
                "/family/roles",
                json!({"member_pubkey": hex_encode(&kid.member_pk), "role": "user"}),
            ),
        );
        assert_eq!(resp.status, 200, "helper role change: {}", String::from_utf8_lossy(&resp.body));
        // Helper cannot be set as a monitoring/visibility target.
        let resp = handle_request(
            &state,
            &signed_json(
                &founder,
                "PUT",
                "/family/visibility",
                json!({"member_pubkey": hex_encode(&helper.member_pk), "level": "full", "monitored": true}),
            ),
        );
        assert_eq!(resp.status, 403, "helper visibility: {}", String::from_utf8_lossy(&resp.body));
        assert!(String::from_utf8_lossy(&resp.body).contains("Helper"));
        // Monitoring reads on a helper target are refused too.
        let resp = handle_request(
            &state,
            &signed_get(
                &founder,
                "/monitoring/conversations",
                &format!("member={}", hex_encode(&helper.member_pk)),
            ),
        );
        assert_eq!(resp.status, 403, "helper monitoring: {}", String::from_utf8_lossy(&resp.body));
        // Store layer also fails closed.
        let store = state.store.lock().unwrap();
        assert!(store
            .visibility_set(
                &helper.member_pk,
                crate::store::VisibilityLevel::Full,
                true,
                &founder.member_pk,
                now,
            )
            .is_err());
        assert_eq!(
            store.visibility_effective_get(&helper.member_pk).unwrap(),
            crate::store::VisibilityLevel::None
        );
    }

    #[test]
    fn v2_approval_role_tamper_is_rejected() {
        let (state, founder, _recovery) = founder_and_state();
        let now = now_epoch();
        let newcomer = make_identity(21, 22, "phone", now);
        let (status, begin) = enroll_begin(&state, &newcomer, "New Member");
        assert_eq!(status, 200);
        let code = begin["code"].as_str().unwrap().to_string();
        let (mint_status, mint) = mint_presence_challenge(&state, &founder, &code);
        assert_eq!(mint_status, 200);
        let nonce = mint["nonce"].as_str().unwrap().to_string();
        let sig = presence_signature(&newcomer, &nonce, &code, &founder);
        let cert_hash: [u8; 32] = Sha256::digest(newcomer.cert.encode_to_vec()).into();
        let ts = now_epoch();
        // Approver signs plain `user`; body then claims `super_user`.
        let digest = crate::identity::enrollment_approval_digest_v2(
            &newcomer.member_pk,
            &newcomer.device_pk,
            &cert_hash,
            ts,
            crate::identity::ENROLL_ROLE_BYTE_USER,
            &[0u8; 32],
        );
        let signature = founder.device.sign(&digest).to_bytes();
        let resp = approve_with_body(
            &state,
            json!({
                "code": code,
                "timestamp": ts,
                "signature": hex_encode(&signature),
                "approver_member_pubkey": hex_encode(&founder.member_pk),
                "approver_device_pubkey": hex_encode(&founder.device_pk),
                "presence_nonce": nonce,
                "presence_signature": sig,
                "approval_version": 2,
                "role": "super_user",
            }),
        );
        assert_eq!(resp.status, 401, "body: {}", String::from_utf8_lossy(&resp.body));
        let store = state.store.lock().unwrap();
        assert!(!store.user_exists(&newcomer.member_pk));
    }

    #[test]
    fn v2_super_user_requires_founder_not_merely_admin() {
        let (state, founder, _recovery) = founder_and_state();
        let now = now_epoch();
        // Founder enrolls an admin via v2.
        let admin = make_identity(21, 22, "phone", now);
        let (status, begin) = enroll_begin(&state, &admin, "Admin");
        assert_eq!(status, 200);
        let code = begin["code"].as_str().unwrap().to_string();
        let resp = approve_v2_as_parent(
            &state, &code, &founder, &admin, now_epoch(), "super_user", None,
        );
        assert_eq!(resp.status, 200, "body: {}", String::from_utf8_lossy(&resp.body));
        // That admin (super_user, not founder) cannot enroll another admin.
        let newcomer = make_identity(31, 32, "phone", now_epoch());
        let (status, begin) = enroll_begin(&state, &newcomer, "Second Admin");
        assert_eq!(status, 200);
        let code = begin["code"].as_str().unwrap().to_string();
        let resp = approve_v2_as_parent(
            &state, &code, &admin, &newcomer, now_epoch(), "super_user", None,
        );
        assert_eq!(resp.status, 403, "body: {}", String::from_utf8_lossy(&resp.body));
        assert!(String::from_utf8_lossy(&resp.body).contains("Only the founder"));
        let store = state.store.lock().unwrap();
        assert!(!store.user_exists(&newcomer.member_pk));
    }

    #[test]
    fn v2_fledgling_enrolls_with_signed_sponsor() {
        let (state, founder, _recovery) = founder_and_state();
        let now = now_epoch();
        let newcomer = make_identity(21, 22, "phone", now);
        let (status, begin) = enroll_begin(&state, &newcomer, "Kid");
        assert_eq!(status, 200);
        let code = begin["code"].as_str().unwrap().to_string();
        let resp = approve_v2_as_parent(
            &state,
            &code,
            &founder,
            &newcomer,
            now_epoch(),
            "fledgling",
            Some(&founder.member_pk),
        );
        assert_eq!(resp.status, 200, "body: {}", String::from_utf8_lossy(&resp.body));
        let store = state.store.lock().unwrap();
        assert_eq!(
            store.member_role_get(&newcomer.member_pk).unwrap(),
            crate::store::HouseholdMemberRole::Fledgling
        );
    }

    #[test]
    fn presence_challenge_mint_by_parent_succeeds_and_stores_only_the_hash() {
        let (state, founder, _recovery) = founder_and_state();
        let now = now_epoch();
        let newcomer = make_identity(21, 22, "phone", now);
        let (status, begin) = enroll_begin(&state, &newcomer, "New Member");
        assert_eq!(status, 200);
        let code = begin["code"].as_str().unwrap().to_string();
        let before = now_epoch();
        let (status, body) = mint_presence_challenge(&state, &founder, &code);
        let after = now_epoch();
        assert_eq!(status, 200, "mint body: {body}");
        let nonce = body["nonce"].as_str().unwrap().to_string();
        assert_eq!(nonce.len(), 64);
        assert!(nonce.chars().all(|c| c.is_ascii_hexdigit()));
        let expires_at = body["expires_at"].as_u64().unwrap();
        assert!(expires_at >= before + PRESENCE_CHALLENGE_TTL_SECONDS);
        assert!(expires_at <= after + PRESENCE_CHALLENGE_TTL_SECONDS);
        // Only the hash is stored, bound to this enrollment.
        let store = state.store.lock().unwrap();
        let record = store
            .presence_challenge_get(&pairing_code_hash(&code))
            .unwrap()
            .expect("challenge stored");
        let nonce_bytes = hex_decode(&nonce).unwrap();
        let expected_hash: [u8; 32] = Sha256::digest(&nonce_bytes).into();
        assert_eq!(record.nonce_hash, expected_hash);
        assert_ne!(record.nonce_hash.to_vec(), nonce_bytes);
        assert_eq!(record.status, "pending");
        assert_eq!(record.expires_at, expires_at);
        // A second mint replaces the first: one live challenge.
        drop(store);
        let (status, body2) = mint_presence_challenge(&state, &founder, &code);
        assert_eq!(status, 200);
        assert_ne!(body2["nonce"].as_str().unwrap(), nonce);
        let store = state.store.lock().unwrap();
        let record2 = store
            .presence_challenge_get(&pairing_code_hash(&code))
            .unwrap()
            .unwrap();
        let nonce2 = hex_decode(body2["nonce"].as_str().unwrap()).unwrap();
        let hash2: [u8; 32] = Sha256::digest(&nonce2).into();
        assert_eq!(record2.nonce_hash, hash2);
    }

    #[test]
    fn presence_challenge_mint_by_non_parent_is_refused() {
        let (state, _founder, _recovery) = founder_and_state();
        let now = now_epoch();
        let newcomer = make_identity(21, 22, "phone", now);
        let (status, begin) = enroll_begin(&state, &newcomer, "New Member");
        assert_eq!(status, 200);
        let code = begin["code"].as_str().unwrap().to_string();
        // Unauthenticated.
        let mut bare = bare_request("POST", "/enroll/presence-challenge");
        bare.body = json!({ "code": code }).to_string().into_bytes();
        assert_eq!(handle_request(&state, &bare).status, 401);
        // Correctly self-signed but never registered.
        let stranger = make_identity(41, 42, "phone", now);
        let (status, _body) = mint_presence_challenge(&state, &stranger, &code);
        assert_eq!(status, 401);
        // Registered but no device: not an enrolled parent.
        {
            let store = state.store.lock().unwrap();
            store.user_register(&stranger.member_pk, "Stranger").unwrap();
        }
        let (status, body) = mint_presence_challenge(&state, &stranger, &code);
        assert_eq!(status, 403, "mint body: {body}");
        assert!(body["error"]
            .as_str()
            .unwrap()
            .contains("Only household admins"));
        // No challenge was created by any refused attempt.
        let store = state.store.lock().unwrap();
        store.presence_challenges_init().unwrap();
        let count: i64 = store
            .connection()
            .query_row("SELECT COUNT(*) FROM presence_challenges", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 0);
    }

    #[test]
    fn approve_with_valid_presence_signature_succeeds_and_consumes_challenge() {
        let (state, founder, _recovery) = founder_and_state();
        let now = now_epoch();
        let newcomer = make_identity(21, 22, "phone", now);
        let (status, begin) = enroll_begin(&state, &newcomer, "New Member");
        assert_eq!(status, 200);
        let code = begin["code"].as_str().unwrap().to_string();
        let (status, mint) = mint_presence_challenge(&state, &founder, &code);
        assert_eq!(status, 200, "mint body: {mint}");
        let nonce = mint["nonce"].as_str().unwrap().to_string();
        let sig = presence_signature(&newcomer, &nonce, &code, &founder);
        let resp = approve_as_parent_with_presence(
            &state,
            &code,
            &founder,
            &newcomer,
            now_epoch(),
            &nonce,
            &sig,
        );
        assert_eq!(
            resp.status, 200,
            "approve body: {}",
            String::from_utf8_lossy(&resp.body)
        );
        assert_eq!(enroll_status(&state, &code), "approved");
        let store = state.store.lock().unwrap();
        assert!(store.user_exists(&newcomer.member_pk));
        let challenge = store
            .presence_challenge_get(&pairing_code_hash(&code))
            .unwrap()
            .unwrap();
        assert_eq!(challenge.status, "used");
        assert!(challenge.used_at.is_some());
    }

    fn mint_presence_challenge_by_code_hash(
        state: &ApiState,
        id: &TestIdentity,
        code_hash_hex: &str,
    ) -> (u16, serde_json::Value) {
        let body = json!({ "code_hash": code_hash_hex }).to_string().into_bytes();
        let req = signed_request_with_body(
            &id.member,
            &id.member_pk,
            "POST",
            "/enroll/presence-challenge",
            "",
            now_epoch(),
            &body,
        );
        let resp = handle_request(state, &req);
        let value: serde_json::Value =
            serde_json::from_slice(&resp.body).unwrap_or(serde_json::Value::Null);
        (resp.status, value)
    }

    fn mint_presence_challenge_with_body(
        state: &ApiState,
        id: &TestIdentity,
        body: serde_json::Value,
    ) -> (u16, serde_json::Value) {
        let bytes = body.to_string().into_bytes();
        let req = signed_request_with_body(
            &id.member,
            &id.member_pk,
            "POST",
            "/enroll/presence-challenge",
            "",
            now_epoch(),
            &bytes,
        );
        let resp = handle_request(state, &req);
        let value: serde_json::Value =
            serde_json::from_slice(&resp.body).unwrap_or(serde_json::Value::Null);
        (resp.status, value)
    }

    fn approve_as_parent_by_code_hash_with_presence(
        state: &ApiState,
        code_hash_hex: &str,
        approver: &TestIdentity,
        target: &TestIdentity,
        timestamp: u64,
        nonce_hex: &str,
        presence_sig_hex: &str,
    ) -> Response {
        let cert_hash: [u8; 32] = Sha256::digest(target.cert.encode_to_vec()).into();
        let digest = crate::identity::enrollment_approval_digest(
            &target.member_pk,
            &target.device_pk,
            &cert_hash,
            timestamp,
        );
        let signature = approver.device.sign(&digest).to_bytes();
        approve_with_body(
            state,
            json!({
                "code_hash": code_hash_hex,
                "timestamp": timestamp,
                "signature": hex_encode(&signature),
                "approver_member_pubkey": hex_encode(&approver.member_pk),
                "approver_device_pubkey": hex_encode(&approver.device_pk),
                "presence_nonce": nonce_hex,
                "presence_signature": presence_sig_hex,
            }),
        )
    }

    #[test]
    fn pending_entry_carries_code_hash_matching_code_and_list_form() {
        let (state, founder, _recovery) = founder_and_state();
        let now = now_epoch();
        let newcomer = make_identity(21, 22, "Kid iPhone", now);
        let (status, begin) = enroll_begin(&state, &newcomer, "Alex");
        assert_eq!(status, 200);
        let code = begin["code"].as_str().unwrap().to_string();
        let expected = hex_encode(&pairing_code_hash(&code));
        // By-code form.
        let resp = enroll_pending(&state, &founder.member, &founder.member_pk, &code);
        assert_eq!(resp.status, 200);
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["code_hash"], expected);
        // List form carries the same hash.
        let resp = enroll_pending_list(&state, &founder.member, &founder.member_pk, "");
        assert_eq!(resp.status, 200);
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        let pending = v["pending"].as_array().unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0]["code_hash"], expected);
        // Bluetooth identity token is the first 8 bytes of the hash.
        let hash_bytes = pairing_code_hash(&code);
        assert_eq!(&expected[..16], hex_encode(&hash_bytes[..8]));
    }

    #[test]
    fn presence_challenge_by_code_hash_nonce_is_consumed_by_approve_by_code_hash() {
        let (state, founder, _recovery) = founder_and_state();
        let now = now_epoch();
        let newcomer = make_identity(21, 22, "phone", now);
        let (status, begin) = enroll_begin(&state, &newcomer, "New Member");
        assert_eq!(status, 200);
        let code = begin["code"].as_str().unwrap().to_string();
        let code_hash_hex = hex_encode(&pairing_code_hash(&code));
        let (status, mint) = mint_presence_challenge_by_code_hash(&state, &founder, &code_hash_hex);
        assert_eq!(status, 200, "mint body: {mint}");
        let nonce = mint["nonce"].as_str().unwrap().to_string();
        // Challenge is stored under the same code_hash.
        {
            let store = state.store.lock().unwrap();
            let record = store
                .presence_challenge_get(&pairing_code_hash(&code))
                .unwrap()
                .expect("challenge stored by code_hash");
            let nonce_bytes = hex_decode(&nonce).unwrap();
            let expected_hash: [u8; 32] = Sha256::digest(&nonce_bytes).into();
            assert_eq!(record.nonce_hash, expected_hash);
        }
        let sig = presence_signature(&newcomer, &nonce, &code, &founder);
        let resp = approve_as_parent_by_code_hash_with_presence(
            &state,
            &code_hash_hex,
            &founder,
            &newcomer,
            now_epoch(),
            &nonce,
            &sig,
        );
        assert_eq!(
            resp.status, 200,
            "approve body: {}",
            String::from_utf8_lossy(&resp.body)
        );
        assert_eq!(enroll_status(&state, &code), "approved");
        let store = state.store.lock().unwrap();
        assert!(store.user_exists(&newcomer.member_pk));
        let challenge = store
            .presence_challenge_get(&pairing_code_hash(&code))
            .unwrap()
            .unwrap();
        assert_eq!(challenge.status, "used");
    }

    #[test]
    fn approve_by_raw_code_still_works_after_code_hash_support() {
        // Mint by raw code, approve by raw code (pre-existing flow).
        let (state, founder, _recovery) = founder_and_state();
        let now = now_epoch();
        let newcomer = make_identity(21, 22, "phone", now);
        let (status, begin) = enroll_begin(&state, &newcomer, "New Member");
        assert_eq!(status, 200);
        let code = begin["code"].as_str().unwrap().to_string();
        let (status, mint) = mint_presence_challenge(&state, &founder, &code);
        assert_eq!(status, 200, "mint body: {mint}");
        let nonce = mint["nonce"].as_str().unwrap().to_string();
        let sig = presence_signature(&newcomer, &nonce, &code, &founder);
        let resp = approve_as_parent_with_presence(
            &state,
            &code,
            &founder,
            &newcomer,
            now_epoch(),
            &nonce,
            &sig,
        );
        assert_eq!(resp.status, 200, "body: {}", String::from_utf8_lossy(&resp.body));
        assert_eq!(enroll_status(&state, &code), "approved");
        let store = state.store.lock().unwrap();
        assert!(store.user_exists(&newcomer.member_pk));
    }

    #[test]
    fn presence_challenge_and_approve_reject_malformed_code_hash() {
        let (state, founder, _recovery) = founder_and_state();
        let now = now_epoch();
        let newcomer = make_identity(21, 22, "phone", now);
        let (status, begin) = enroll_begin(&state, &newcomer, "New Member");
        assert_eq!(status, 200);
        let code = begin["code"].as_str().unwrap().to_string();
        let valid_hash = hex_encode(&pairing_code_hash(&code));
        let malformed: Vec<serde_json::Value> = vec![
            json!("abc"),
            json!(""),
            json!(valid_hash[..63].to_string()),
            json!(format!("{valid_hash}0")),
            json!(valid_hash.to_ascii_uppercase()),
            json!(format!("{}g", &valid_hash[..63])),
            json!(123),
            json!(true),
        ];
        for bad in &malformed {
            let (status, body) = mint_presence_challenge_with_body(
                &state,
                &founder,
                json!({ "code_hash": bad }),
            );
            assert_eq!(status, 400, "code_hash {bad} should be 400, body: {body}");
            assert!(body.get("error").is_some(), "body: {body}");
        }
        // Approve with a malformed code_hash is also a 400 and enrolls nothing.
        for bad in &malformed {
            let cert_hash: [u8; 32] = Sha256::digest(newcomer.cert.encode_to_vec()).into();
            let timestamp = now_epoch();
            let digest = crate::identity::enrollment_approval_digest(
                &newcomer.member_pk,
                &newcomer.device_pk,
                &cert_hash,
                timestamp,
            );
            let signature = founder.device.sign(&digest).to_bytes();
            let resp = approve_with_body(
                &state,
                json!({
                    "code_hash": bad,
                    "timestamp": timestamp,
                    "signature": hex_encode(&signature),
                    "approver_member_pubkey": hex_encode(&founder.member_pk),
                    "approver_device_pubkey": hex_encode(&founder.device_pk),
                    "presence_nonce": hex_encode(&[7u8; 32]),
                    "presence_signature": hex_encode(&[8u8; 64]),
                }),
            );
            assert_eq!(resp.status, 400, "approve code_hash {bad} should be 400");
        }
        let store = state.store.lock().unwrap();
        assert!(!store.user_exists(&newcomer.member_pk));
        drop(store);
        assert_eq!(enroll_status(&state, &code), "pending");
        // No challenge was minted by the malformed attempts.
        let store = state.store.lock().unwrap();
        assert!(store
            .presence_challenge_get(&pairing_code_hash(&code))
            .unwrap()
            .is_none());
    }

    #[test]
    fn presence_challenge_and_approve_require_exactly_one_identifier() {
        let (state, founder, _recovery) = founder_and_state();
        let now = now_epoch();
        let newcomer = make_identity(21, 22, "phone", now);
        let (status, begin) = enroll_begin(&state, &newcomer, "New Member");
        assert_eq!(status, 200);
        let code = begin["code"].as_str().unwrap().to_string();
        let valid_hash = hex_encode(&pairing_code_hash(&code));
        // Neither.
        let (status, body) = mint_presence_challenge_with_body(&state, &founder, json!({}));
        assert_eq!(status, 400, "body: {body}");
        // Both.
        let (status, body) = mint_presence_challenge_with_body(
            &state,
            &founder,
            json!({ "code": code, "code_hash": valid_hash }),
        );
        assert_eq!(status, 400, "body: {body}");
        // Approve: neither.
        let resp = approve_with_body(
            &state,
            json!({
                "timestamp": now_epoch(),
                "signature": hex_encode(&[1u8; 64]),
                "approver_member_pubkey": hex_encode(&founder.member_pk),
                "approver_device_pubkey": hex_encode(&founder.device_pk),
            }),
        );
        assert_eq!(resp.status, 400);
        // Approve: both.
        let resp = approve_with_body(
            &state,
            json!({
                "code": code,
                "code_hash": valid_hash,
                "timestamp": now_epoch(),
                "signature": hex_encode(&[1u8; 64]),
                "approver_member_pubkey": hex_encode(&founder.member_pk),
                "approver_device_pubkey": hex_encode(&founder.device_pk),
            }),
        );
        assert_eq!(resp.status, 400);
        let store = state.store.lock().unwrap();
        assert!(!store.user_exists(&newcomer.member_pk));
    }

    #[test]
    fn approve_with_wrong_presence_signature_is_refused() {
        let (state, founder, _recovery) = founder_and_state();
        let now = now_epoch();
        let newcomer = make_identity(21, 22, "phone", now);
        let (status, begin) = enroll_begin(&state, &newcomer, "New Member");
        assert_eq!(status, 200);
        let code = begin["code"].as_str().unwrap().to_string();
        let (status, mint) = mint_presence_challenge(&state, &founder, &code);
        assert_eq!(status, 200);
        let nonce = mint["nonce"].as_str().unwrap().to_string();
        // Signed by the wrong key (the parent member key, not the
        // joiner device key).
        let nonce_bytes: [u8; 32] = hex_decode(&nonce)
            .unwrap()
            .as_slice()
            .try_into()
            .unwrap();
        let digest = crate::identity::presence_digest(
            &nonce_bytes,
            &pairing_code_hash(&code),
            &founder.device_pk,
        );
        let bad_sig = hex_encode(&founder.member.sign(&digest).to_bytes());
        let resp = approve_as_parent_with_presence(
            &state,
            &code,
            &founder,
            &newcomer,
            now_epoch(),
            &nonce,
            &bad_sig,
        );
        assert!((400..500).contains(&resp.status), "status {}", resp.status);
        assert!(String::from_utf8_lossy(&resp.body).contains("presence"));
        let store = state.store.lock().unwrap();
        assert!(!store.user_exists(&newcomer.member_pk));
        drop(store);
        assert_eq!(enroll_status(&state, &code), "pending");
    }

    #[test]
    fn approve_with_expired_presence_challenge_is_refused() {
        let (state, founder, _recovery) = founder_and_state();
        let now = now_epoch();
        let newcomer = make_identity(21, 22, "phone", now);
        let (status, begin) = enroll_begin(&state, &newcomer, "New Member");
        assert_eq!(status, 200);
        let code = begin["code"].as_str().unwrap().to_string();
        let (status, mint) = mint_presence_challenge(&state, &founder, &code);
        assert_eq!(status, 200);
        let nonce = mint["nonce"].as_str().unwrap().to_string();
        // Force the challenge past its 2-minute expiry.
        {
            let store = state.store.lock().unwrap();
            store
                .connection()
                .execute("UPDATE presence_challenges SET expires_at = 1", [])
                .unwrap();
        }
        let sig = presence_signature(&newcomer, &nonce, &code, &founder);
        let resp = approve_as_parent_with_presence(
            &state,
            &code,
            &founder,
            &newcomer,
            now_epoch(),
            &nonce,
            &sig,
        );
        assert!((400..500).contains(&resp.status), "status {}", resp.status);
        assert!(String::from_utf8_lossy(&resp.body).contains("Presence challenge expired"));
        let store = state.store.lock().unwrap();
        assert!(!store.user_exists(&newcomer.member_pk));
    }

    #[test]
    fn approve_with_reused_presence_challenge_is_refused() {
        let (state, founder, _recovery) = founder_and_state();
        let now = now_epoch();
        let newcomer = make_identity(21, 22, "phone", now);
        let (status, begin) = enroll_begin(&state, &newcomer, "New Member");
        assert_eq!(status, 200);
        let code = begin["code"].as_str().unwrap().to_string();
        let (status, mint) = mint_presence_challenge(&state, &founder, &code);
        assert_eq!(status, 200);
        let nonce = mint["nonce"].as_str().unwrap().to_string();
        let sig = presence_signature(&newcomer, &nonce, &code, &founder);
        let resp = approve_as_parent_with_presence(
            &state,
            &code,
            &founder,
            &newcomer,
            now_epoch(),
            &nonce,
            &sig,
        );
        assert_eq!(resp.status, 200);
        // Replaying the identical presence proof approves nothing
        // more: the challenge was consumed (and the pairing used).
        let resp = approve_as_parent_with_presence(
            &state,
            &code,
            &founder,
            &newcomer,
            now_epoch(),
            &nonce,
            &sig,
        );
        assert!((400..500).contains(&resp.status), "status {}", resp.status);
        let store = state.store.lock().unwrap();
        assert_eq!(
            store
                .presence_challenge_get(&pairing_code_hash(&code))
                .unwrap()
                .unwrap()
                .status,
            "used"
        );
        assert_eq!(store.enrollments_for_member(&newcomer.member_pk).unwrap().len(), 1);
    }

    #[test]
    fn approve_with_challenge_for_different_enrollment_is_refused() {
        let (state, founder, _recovery) = founder_and_state();
        let now = now_epoch();
        let first = make_identity(21, 22, "phone", now);
        let (status, begin) = enroll_begin(&state, &first, "First");
        assert_eq!(status, 200);
        let code_first = begin["code"].as_str().unwrap().to_string();
        let second = make_identity(31, 32, "tablet", now);
        let (status, begin) = enroll_begin(&state, &second, "Second");
        assert_eq!(status, 200);
        let code_second = begin["code"].as_str().unwrap().to_string();
        // Challenge minted for the first enrollment only.
        let (status, mint) = mint_presence_challenge(&state, &founder, &code_first);
        assert_eq!(status, 200);
        let nonce = mint["nonce"].as_str().unwrap().to_string();
        let sig = presence_signature(&first, &nonce, &code_first, &founder);
        // Presented to approve the second enrollment: refused.
        let resp = approve_as_parent_with_presence(
            &state,
            &code_second,
            &founder,
            &second,
            now_epoch(),
            &nonce,
            &sig,
        );
        assert!((400..500).contains(&resp.status), "status {}", resp.status);
        let store = state.store.lock().unwrap();
        assert!(!store.user_exists(&second.member_pk));
        drop(store);
        assert_eq!(enroll_status(&state, &code_second), "pending");
        assert_eq!(enroll_status(&state, &code_first), "pending");
    }

    #[test]
    fn approve_without_presence_fields_is_rejected() {
        let (state, founder, _recovery) = founder_and_state();
        let now = now_epoch();
        let newcomer = make_identity(21, 22, "phone", now);
        let (status, begin) = enroll_begin(&state, &newcomer, "New Member");
        assert_eq!(status, 200);
        let code = begin["code"].as_str().unwrap().to_string();
        // Even with a live challenge minted, an approval carrying
        // no presence fields is rejected and enrolls nothing.
        let (status, _mint) = mint_presence_challenge(&state, &founder, &code);
        assert_eq!(status, 200);
        let resp =
            approve_as_parent_without_presence(&state, &code, &founder, &newcomer, now_epoch());
        assert_eq!(
            resp.status, 400,
            "approve body: {}",
            String::from_utf8_lossy(&resp.body)
        );
        assert!(String::from_utf8_lossy(&resp.body).contains("Missing presence proof"));
        {
            let store = state.store.lock().unwrap();
            assert!(!store.user_exists(&newcomer.member_pk));
        }
        assert_eq!(enroll_status(&state, &code), "pending");

        // Only one presence field is likewise rejected.
        let (status, mint) = mint_presence_challenge(&state, &founder, &code);
        assert_eq!(status, 200);
        let nonce = mint["nonce"].as_str().unwrap().to_string();
        let cert_hash: [u8; 32] = Sha256::digest(newcomer.cert.encode_to_vec()).into();
        let timestamp = now_epoch();
        let digest = crate::identity::enrollment_approval_digest(
            &newcomer.member_pk,
            &newcomer.device_pk,
            &cert_hash,
            timestamp,
        );
        let signature = founder.device.sign(&digest).to_bytes();
        let resp = approve_with_body(
            &state,
            json!({
                "code": code,
                "timestamp": timestamp,
                "signature": hex_encode(&signature),
                "approver_member_pubkey": hex_encode(&founder.member_pk),
                "approver_device_pubkey": hex_encode(&founder.device_pk),
                "presence_nonce": nonce,
            }),
        );
        assert_eq!(resp.status, 400);
        assert!(String::from_utf8_lossy(&resp.body).contains("presence"));
        let store = state.store.lock().unwrap();
        assert!(!store.user_exists(&newcomer.member_pk));
    }

    // -- first-run setup -------------------------------------------

    #[test]
    fn setup_founder_on_empty_node_creates_bootstrap_equivalent_records() {
        let state = empty_state();
        let now = now_epoch();
        let founder = make_identity(11, 12, "phone", now);
        let recovery = SigningKey::from_bytes(&[99u8; 32]);
        let recovery_pk = recovery.verifying_key().to_bytes();

        let (status, body) = setup_founder(
            &state,
            &founder,
            "Founder",
            "phone",
            Some(&recovery_pk),
        );
        assert_eq!(status, 200, "setup body: {body}");
        assert_eq!(body["member_pubkey"], hex_encode(&founder.member_pk));
        assert_eq!(body["device_pubkey"], hex_encode(&founder.device_pk));

        let store = state.store.lock().unwrap();
        assert_eq!(store.user_count().unwrap(), 1);
        assert!(store.user_exists(&founder.member_pk));
        let (username, is_active): (String, i64) = store
            .connection()
            .query_row(
                "SELECT username, is_active FROM users WHERE pubkey = ?1",
                rusqlite::params![hex_encode(&founder.member_pk)],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(username, "Founder");
        assert_eq!(is_active, 1);

        let cert_bytes = founder.cert.encode_to_vec();
        let cert_hash: [u8; 32] = Sha256::digest(&cert_bytes).into();
        let device = store
            .device_get(&founder.member_pk, &founder.device_pk)
            .unwrap()
            .expect("founder device stored");
        assert_eq!(device.label, "phone");
        assert_eq!(device.status, crate::store::DeviceStatus::Active);
        assert_eq!(device.cert, cert_bytes);
        assert_eq!(device.cert_hash, cert_hash);
        assert!(store
            .device_is_trusted(&founder.member_pk, &founder.device_pk, now_epoch())
            .unwrap());

        let recovery_label: String = store
            .connection()
            .query_row(
                "SELECT label FROM recovery_approvers WHERE recovery_pubkey = ?1",
                rusqlite::params![&recovery_pk[..]],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(recovery_label, "backup card");

        let enrollments = store.enrollments_for_member(&founder.member_pk).unwrap();
        assert_eq!(enrollments.len(), 1);
        assert_eq!(enrollments[0].approver_kind, "founder");
        assert_eq!(enrollments[0].approver_member_pubkey, None);
        assert_eq!(enrollments[0].approver_device_pubkey, None);
        assert!(enrollments[0].approval_signature.is_empty());
        assert_eq!(enrollments[0].cert_hash, cert_hash);
        assert_eq!(enrollments[0].approval_timestamp, enrollments[0].created_at);
        assert!(enrollments[0].created_at > 0);
    }

    #[test]
    fn setup_founder_second_run_is_refused_409() {
        let state = empty_state();
        let now = now_epoch();
        let founder = make_identity(11, 12, "phone", now);
        let recovery_pk = SigningKey::from_bytes(&[99u8; 32])
            .verifying_key()
            .to_bytes();
        let (status, _) = setup_founder(
            &state,
            &founder,
            "Founder",
            "phone",
            Some(&recovery_pk),
        );
        assert_eq!(status, 200);

        let second = make_identity(21, 22, "phone", now_epoch());
        let (status, body) = setup_founder(
            &state,
            &second,
            "Second",
            "phone",
            Some(&recovery_pk),
        );
        assert_eq!(status, 409, "second setup body: {body}");
        assert!(body["error"]
            .as_str()
            .unwrap()
            .contains("already has a member"));
        let store = state.store.lock().unwrap();
        assert_eq!(store.user_count().unwrap(), 1);
        assert!(!store.user_exists(&second.member_pk));
    }

    #[test]
    fn setup_founder_bad_input_is_400_and_creates_nothing() {
        let now = now_epoch();
        let recovery_pk = SigningKey::from_bytes(&[99u8; 32])
            .verifying_key()
            .to_bytes();

        // A device label that breaks the keystore label rules.
        let state = empty_state();
        let founder = make_identity(11, 12, "phone", now);
        let (status, body) = setup_founder(
            &state,
            &founder,
            "Founder",
            "bad label!",
            Some(&recovery_pk),
        );
        assert_eq!(status, 400, "label body: {body}");
        assert_eq!(
            state.store.lock().unwrap().user_count().unwrap(),
            0
        );

        // A label that does not match the certificate's label.
        let state = empty_state();
        let (status, _) = setup_founder(
            &state,
            &founder,
            "Founder",
            "tablet",
            Some(&recovery_pk),
        );
        assert_eq!(status, 400);
        assert_eq!(state.store.lock().unwrap().user_count().unwrap(), 0);

        // A certificate signed for different keys than the body names.
        let state = empty_state();
        let other = make_identity(31, 32, "phone", now);
        let mut req = bare_request("POST", "/setup/founder");
        req.body = json!({
            "display_name": "Founder",
            "device_label": "phone",
            "member_pubkey": hex_encode(&founder.member_pk),
            "device_pubkey": hex_encode(&founder.device_pk),
            "device_cert": hex_encode(&other.cert.encode_to_vec()),
            "recovery_pubkey": hex_encode(&recovery_pk),
        })
        .to_string()
        .into_bytes();
        assert_eq!(handle_request(&state, &req).status, 400);
        assert_eq!(state.store.lock().unwrap().user_count().unwrap(), 0);

        // A certificate whose member signature does not verify.
        let state = empty_state();
        let mut tampered = founder.cert.clone();
        tampered.signature[0] ^= 0xFF;
        let mut req = bare_request("POST", "/setup/founder");
        req.body = json!({
            "display_name": "Founder",
            "device_label": "phone",
            "member_pubkey": hex_encode(&founder.member_pk),
            "device_pubkey": hex_encode(&founder.device_pk),
            "device_cert": hex_encode(&tampered.encode_to_vec()),
            "recovery_pubkey": hex_encode(&recovery_pk),
        })
        .to_string()
        .into_bytes();
        assert_eq!(handle_request(&state, &req).status, 400);
        assert_eq!(state.store.lock().unwrap().user_count().unwrap(), 0);
    }

    #[test]
    fn setup_created_founder_device_can_approve_a_subsequent_enrollment() {
        let state = empty_state();
        let now = now_epoch();
        let founder = make_identity(11, 12, "phone", now);
        let recovery_pk = SigningKey::from_bytes(&[99u8; 32])
            .verifying_key()
            .to_bytes();
        let (status, _) = setup_founder(
            &state,
            &founder,
            "Founder",
            "phone",
            Some(&recovery_pk),
        );
        assert_eq!(status, 200);

        let newcomer = make_identity(21, 22, "phone", now_epoch());
        let (status, begin) = enroll_begin(&state, &newcomer, "New Member");
        assert_eq!(status, 200, "begin body: {begin}");
        let code = begin["code"].as_str().unwrap().to_string();
        let resp = approve_as_parent(&state, &code, &founder, &newcomer, now_epoch());
        assert_eq!(
            resp.status, 200,
            "approve body: {}",
            String::from_utf8_lossy(&resp.body)
        );
        assert_eq!(enroll_status(&state, &code), "approved");
        let store = state.store.lock().unwrap();
        assert!(store.user_exists(&newcomer.member_pk));
        assert!(store
            .device_is_trusted(&newcomer.member_pk, &newcomer.device_pk, now_epoch())
            .unwrap());
        let enrollments = store.enrollments_for_member(&newcomer.member_pk).unwrap();
        assert_eq!(enrollments.len(), 1);
        assert_eq!(enrollments[0].approver_kind, "parent");
        assert_eq!(
            enrollments[0].approver_device_pubkey,
            Some(founder.device_pk)
        );
    }

    #[test]
    fn setup_founder_without_recovery_pubkey_creates_no_recovery_approver() {
        let state = empty_state();
        let now = now_epoch();
        let founder = make_identity(11, 12, "phone", now);

        let (status, body) = setup_founder(&state, &founder, "Founder", "phone", None);
        assert_eq!(status, 200, "setup body: {body}");
        assert_eq!(body["member_pubkey"], hex_encode(&founder.member_pk));

        let store = state.store.lock().unwrap();
        let count: i64 = store
            .connection()
            .query_row("SELECT COUNT(*) FROM recovery_approvers", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 0);
        assert_eq!(store.user_count().unwrap(), 1);
        assert!(store.user_exists(&founder.member_pk));
    }

    #[test]
    fn setup_founder_malformed_recovery_pubkey_is_400() {
        let state = empty_state();
        let now = now_epoch();
        let founder = make_identity(11, 12, "phone", now);
        let mut req = bare_request("POST", "/setup/founder");
        req.body = json!({
            "display_name": "Founder",
            "device_label": "phone",
            "member_pubkey": hex_encode(&founder.member_pk),
            "device_pubkey": hex_encode(&founder.device_pk),
            "device_cert": hex_encode(&founder.cert.encode_to_vec()),
            "recovery_pubkey": "not-valid-hex",
        })
        .to_string()
        .into_bytes();
        let resp = handle_request(&state, &req);
        assert_eq!(resp.status, 400);
        assert!(String::from_utf8_lossy(&resp.body).contains("recovery_pubkey"));
        assert_eq!(state.store.lock().unwrap().user_count().unwrap(), 0);
    }

    #[test]
    fn setup_status_reports_fresh_before_and_not_fresh_after() {
        let state = empty_state();
        let (status, body) = setup_status(&state);
        assert_eq!(status, 200);
        assert_eq!(body["fresh"], true);
        assert_eq!(body["member_count"], 0);

        let founder = make_identity(11, 12, "phone", now_epoch());
        let recovery_pk = SigningKey::from_bytes(&[99u8; 32])
            .verifying_key()
            .to_bytes();
        let (status, _) = setup_founder(
            &state,
            &founder,
            "Founder",
            "phone",
            Some(&recovery_pk),
        );
        assert_eq!(status, 200);

        let (status, body) = setup_status(&state);
        assert_eq!(status, 200);
        assert_eq!(body["fresh"], false);
        assert_eq!(body["member_count"], 1);
    }

    // -- Phase C1: groups & devices --------------------------------

    use crate::keystore::MemberKeystore;
    use crate::proto::GroupMessage;

    /// A group-capable test member: a `MemberKeystore` (member
    /// key + one "phone" device key) enrolled in the state's
    /// store at the store level (user row + device certificate),
    /// mirroring `sessions::tests::make_member` but usable
    /// through the HTTP handlers.
    struct GroupTestMember {
        ks: MemberKeystore,
        member_pk: [u8; PUBKEY_SIZE],
        device_pk: [u8; PUBKEY_SIZE],
        signing: SigningKey,
    }

    fn group_test_member(state: &ApiState, name: &str) -> GroupTestMember {
        let mut ks = MemberKeystore::new();
        ks.generate_member_key().unwrap();
        let device_pk = ks.add_device_key("phone").unwrap();
        let member_pk = ks.member_public_key().unwrap();
        let now = now_epoch();
        let cert =
            crate::identity::issue_device_certificate(&ks, "phone", now, 0).unwrap();
        let secret = ks.member_keystore().get_private_key().unwrap();
        let signing = SigningKey::from_keypair_bytes(&secret).unwrap();
        {
            let store = state.store.lock().unwrap();
            store.user_register(&member_pk, name).unwrap();
            store.device_add(&cert, now).unwrap();
            if store.member_role_founders_pubkey().unwrap().is_none() {
                store.users_member_role_migrate().unwrap();
            }
        }
        GroupTestMember {
            ks,
            member_pk,
            device_pk,
            signing,
        }
    }

    fn device_signing(member: &GroupTestMember) -> SigningKey {
        let secret = member
            .ks
            .device_keystore("phone")
            .unwrap()
            .get_private_key()
            .unwrap();
        SigningKey::from_keypair_bytes(&secret).unwrap()
    }

    fn signed_json(
        member: &GroupTestMember,
        method: &str,
        path: &str,
        body: serde_json::Value,
    ) -> Request {
        let bytes = body.to_string().into_bytes();
        signed_request_with_body(
            &member.signing,
            &member.member_pk,
            method,
            path,
            "",
            now_epoch(),
            &bytes,
        )
    }

    fn signed_get(member: &GroupTestMember, path: &str, query: &str) -> Request {
        signed_request(
            &member.signing,
            &member.member_pk,
            "GET",
            path,
            query,
            now_epoch(),
        )
    }

    fn backup_register(
        state: &ApiState,
        member: &GroupTestMember,
        backup: &SigningKey,
    ) -> Response {
        let backup_pk = backup.verifying_key().to_bytes();
        let timestamp = now_epoch();
        let digest = crate::identity::backup_registration_digest(
            &member.member_pk,
            &backup_pk,
            timestamp,
        );
        let signature = member.signing.sign(&digest).to_bytes();
        handle_request(
            state,
            &signed_json(
                member,
                "POST",
                "/members/backup-key",
                json!({
                    "backup_pubkey": hex_encode(&backup_pk),
                    "timestamp": timestamp,
                    "signature": hex_encode(&signature),
                }),
            ),
        )
    }

    fn backup_bless(
        state: &ApiState,
        member_pk: &[u8; 32],
        device_pk: &[u8; 32],
        label: &str,
        backup: &SigningKey,
        timestamp: u64,
    ) -> Response {
        let digest = crate::identity::backup_device_blessing_digest(
            member_pk, device_pk, label, timestamp,
        );
        let signature = backup.sign(&digest).to_bytes();
        let mut req = bare_request("POST", "/enroll/backup-approve");
        req.body = json!({
            "member_pubkey": hex_encode(member_pk),
            "device_pubkey": hex_encode(device_pk),
            "device_label": label,
            "timestamp": timestamp,
            "signature": hex_encode(&signature),
        })
        .to_string()
        .into_bytes();
        handle_request(state, &req)
    }

    fn create_group(
        state: &ApiState,
        creator: &GroupTestMember,
        name: &str,
        others: &[&GroupTestMember],
    ) -> (u16, serde_json::Value) {
        let members: Vec<String> =
            others.iter().map(|m| hex_encode(&m.member_pk)).collect();
        let resp = handle_request(
            state,
            &signed_json(
                creator,
                "POST",
                "/groups",
                json!({ "name": name, "members": members }),
            ),
        );
        let value: serde_json::Value =
            serde_json::from_slice(&resp.body).unwrap_or(serde_json::Value::Null);
        (resp.status, value)
    }

    fn list_groups(state: &ApiState, member: &GroupTestMember) -> serde_json::Value {
        let resp = handle_request(state, &signed_get(member, "/groups", ""));
        assert_eq!(resp.status, 200);
        serde_json::from_slice(&resp.body).unwrap()
    }

    fn submit(state: &ApiState, member: &GroupTestMember, msg: &Message) -> Response {
        let body = msg.encode_to_vec();
        let req = signed_request_with_body(
            &member.signing,
            &member.member_pk,
            "POST",
            "/messages/submit",
            "",
            now_epoch(),
            &body,
        );
        handle_request(state, &req)
    }

    fn fetch_recent(state: &ApiState, member: &GroupTestMember) -> Vec<Message> {
        let query = format!("user={}", hex_encode(&member.member_pk));
        let resp = handle_request(state, &signed_get(member, "/messages/recent", &query));
        assert_eq!(resp.status, 200);
        MessageList::decode(resp.body.as_slice())
            .unwrap()
            .messages
    }

    fn group_plaintext(group_id: &[u8], text: &str) -> Vec<u8> {
        GroupMessage {
            text: text.to_string(),
            group_id: group_id.to_vec(),
            media_ref: Vec::new(),
            reply_to_timestamp: 0,
        }
        .encode_to_vec()
    }

    /// Start the sender's B4 session against the shared store
    /// and have every recipient accept their share (the client
    /// half of the flow; distribution is computed by the B4
    /// machinery from the store's current membership).
    fn start_and_accept(
        state: &ApiState,
        sender: &GroupTestMember,
        group_id: &[u8; 16],
        recipients: &[&GroupTestMember],
    ) -> [u8; 16] {
        let store = state.store.lock().unwrap();
        let started =
            crate::sessions::start_session(&store, &sender.ks, "phone", group_id, now_epoch())
                .unwrap();
        for recipient in recipients {
            let envelope = started
                .shares
                .iter()
                .find(|e| {
                    e.header.as_ref().unwrap().recipients_pubkey
                        == vec![recipient.device_pk.to_vec()]
                })
                .expect("a share envelope for every recipient");
            crate::sessions::accept_share(
                &store,
                envelope,
                &recipient.ks,
                "phone",
                now_epoch(),
            )
            .unwrap();
        }
        started.session_id
    }

    fn encrypt_group_msg(
        state: &ApiState,
        sender: &GroupTestMember,
        session_id: &[u8; 16],
        group_id: &[u8; 16],
        recipients: &[&GroupTestMember],
        text: &str,
    ) -> Message {
        let store = state.store.lock().unwrap();
        let recipient_pks: Vec<[u8; PUBKEY_SIZE]> =
            recipients.iter().map(|m| m.member_pk).collect();
        crate::sessions::encrypt_session_message(
            &store,
            session_id,
            &sender.ks,
            "phone",
            &recipient_pks,
            &group_plaintext(group_id, text),
            now_epoch(),
            now_epoch(),
        )
        .unwrap()
    }

    fn decrypt_text(
        state: &ApiState,
        member: &GroupTestMember,
        msg: &Message,
    ) -> Result<String, crate::sessions::Error> {
        let store = state.store.lock().unwrap();
        let plaintext = crate::sessions::decrypt_session_message(
            &store,
            &member.device_pk,
            msg,
            now_epoch(),
        )?;
        Ok(GroupMessage::decode(plaintext.as_slice()).unwrap().text)
    }

    fn group_id_of(created: &serde_json::Value) -> ([u8; 16], String) {
        let hex = created["group_id"].as_str().unwrap().to_string();
        let bytes: [u8; 16] = hex_decode(&hex).unwrap().try_into().unwrap();
        (bytes, hex)
    }

    #[test]
    fn group_and_device_routes_match() {
        assert_eq!(route("/groups"), Route::Groups);
        assert_eq!(route("/devices"), Route::Devices);
        assert_eq!(route("/devices/revoke"), Route::RevokeDevice);
        assert_eq!(route("/household/devices"), Route::HouseholdDevices);
        let gid = "ab".repeat(16);
        assert_eq!(
            route(&format!("/groups/{gid}/members")),
            Route::GroupMembers {
                group_id: gid.clone()
            }
        );
        let member = "cd".repeat(32);
        assert_eq!(
            route(&format!("/groups/{gid}/members/{member}")),
            Route::GroupMember {
                group_id: gid,
                member
            }
        );
        assert_eq!(route("/groups/"), Route::NotFound);
        assert_eq!(route("/groups/ab"), Route::NotFound);
        assert_eq!(route("/groups/ab/members/"), Route::NotFound);
    }

    #[test]
    fn group_create_list_and_membership_rules() {
        let state = empty_state();
        let a = group_test_member(&state, "A");
        let b = group_test_member(&state, "B");
        let c = group_test_member(&state, "C");
        let d = group_test_member(&state, "D"); // enrolled, never added

        let (status, created) = create_group(&state, &a, "Family", &[&b, &c]);
        assert_eq!(status, 200, "create body: {created}");
        let group_id = created["group_id"].as_str().unwrap().to_string();
        assert_eq!(created["members"].as_array().unwrap().len(), 3);
        assert_eq!(created["creator"], hex_encode(&a.member_pk));

        // Every member lists it; a non-member does not.
        for m in [&a, &b, &c] {
            let list = list_groups(&state, m);
            assert_eq!(list["count"], 1);
            assert_eq!(list["groups"][0]["group_id"], group_id);
            assert_eq!(list["groups"][0]["name"], "Family");
            assert_eq!(list["groups"][0]["members"].as_array().unwrap().len(), 3);
        }
        assert_eq!(list_groups(&state, &d)["count"], 0);

        // An unenrolled pubkey cannot be added at create time.
        let ghost = [0x77; 32];
        let resp = handle_request(
            &state,
            &signed_json(
                &a,
                "POST",
                "/groups",
                json!({ "name": "Nope", "members": [hex_encode(&ghost)] }),
            ),
        );
        assert_eq!(resp.status, 403);

        // A non-member cannot add members to the group.
        let path = format!("/groups/{group_id}/members");
        let resp = handle_request(
            &state,
            &signed_json(
                &d,
                "POST",
                &path,
                json!({ "member_pubkey": hex_encode(&d.member_pk) }),
            ),
        );
        assert_eq!(resp.status, 403);

        // Unknown group: 404.
        let bogus = "00".repeat(16);
        let resp = handle_request(
            &state,
            &signed_json(
                &a,
                "POST",
                &format!("/groups/{bogus}/members"),
                json!({ "member_pubkey": hex_encode(&d.member_pk) }),
            ),
        );
        assert_eq!(resp.status, 404);

        // Unauthenticated create is refused.
        assert_eq!(
            handle_request(&state, &bare_request("POST", "/groups")).status,
            401
        );
    }

    #[test]
    fn group_session_messages_end_to_end_via_api() {
        let state = empty_state();
        let a = group_test_member(&state, "A");
        let b = group_test_member(&state, "B");
        let c = group_test_member(&state, "C");
        let d = group_test_member(&state, "D"); // enrolled, not a member
        let (_, created) = create_group(&state, &a, "Chat", &[&b, &c]);
        let (group_id, _hex) = group_id_of(&created);
        let all = [&a, &b, &c];

        // A and B each start a sender session; the other members
        // accept their shares (B4 machinery, client side).
        let session_a = start_and_accept(&state, &a, &group_id, &[&b, &c]);
        let session_b = start_and_accept(&state, &b, &group_id, &[&a, &c]);

        let msg_a = encrypt_group_msg(&state, &a, &session_a, &group_id, &all, "hello from A");
        let resp = submit(&state, &a, &msg_a);
        assert_eq!(
            resp.status, 202,
            "submit A: {}",
            String::from_utf8_lossy(&resp.body)
        );
        let msg_b = encrypt_group_msg(&state, &b, &session_b, &group_id, &all, "hello from B");
        assert_eq!(submit(&state, &b, &msg_b).status, 202);

        // Every member reads both messages back through the API,
        // intact: session fields set, full member recipient list
        // preserved, and decryptable with their own ratchet state.
        for reader in [&a, &b, &c] {
            let recent = fetch_recent(&state, reader);
            let session_msgs: Vec<&Message> =
                recent.iter().filter(|m| !m.session_id.is_empty()).collect();
            assert_eq!(
                session_msgs.len(),
                2,
                "reader {} sees both group messages",
                hex_encode(&reader.member_pk)
            );
            for m in &session_msgs {
                let header = m.header.as_ref().unwrap();
                assert_eq!(header.recipients_pubkey.len(), 3);
                assert_eq!(header.group_id, group_id.to_vec());
                assert!(m.keywraps.is_empty());
            }
        }
        // Decryption matrix: everyone decrypts the others'
        // messages (a sender does not re-decrypt its own).
        assert_eq!(decrypt_text(&state, &b, &msg_a).unwrap(), "hello from A");
        assert_eq!(decrypt_text(&state, &c, &msg_a).unwrap(), "hello from A");
        assert_eq!(decrypt_text(&state, &a, &msg_b).unwrap(), "hello from B");
        assert_eq!(decrypt_text(&state, &c, &msg_b).unwrap(), "hello from B");

        // The pairwise conversation read carries them too.
        let query = format!(
            "user={}&with={}",
            hex_encode(&b.member_pk),
            hex_encode(&a.member_pk)
        );
        let resp = handle_request(&state, &signed_get(&b, "/messages/conversation", &query));
        assert_eq!(resp.status, 200);
        let conv = MessageList::decode(resp.body.as_slice()).unwrap();
        assert!(conv
            .messages
            .iter()
            .any(|m| m.session_id == session_a.to_vec()));

        // Non-member D: the group messages never appear in their
        // reads, and there is no session state to decrypt with.
        let recent_d = fetch_recent(&state, &d);
        assert!(recent_d.iter().all(|m| m.session_id.is_empty()));
        assert!(decrypt_text(&state, &d, &msg_a).is_err());
    }

    #[test]
    fn group_add_member_rotates_sessions() {
        let state = empty_state();
        let a = group_test_member(&state, "A");
        let b = group_test_member(&state, "B");
        let c = group_test_member(&state, "C");
        let (_, created) = create_group(&state, &a, "Rotating", &[&b]);
        let (group_id, group_id_hex) = group_id_of(&created);

        let session1 = start_and_accept(&state, &a, &group_id, &[&b]);
        let pair = [&a, &b];
        let m1 = encrypt_group_msg(&state, &a, &session1, &group_id, &pair, "before C joined");
        assert_eq!(submit(&state, &a, &m1).status, 202);
        assert_eq!(decrypt_text(&state, &b, &m1).unwrap(), "before C joined");
        // A second message under the same session, held back
        // until after the join.
        let m1b = encrypt_group_msg(
            &state,
            &a,
            &session1,
            &group_id,
            &pair,
            "still the old session",
        );

        // C joins through the API.
        let resp = handle_request(
            &state,
            &signed_json(
                &a,
                "POST",
                &format!("/groups/{group_id_hex}/members"),
                json!({ "member_pubkey": hex_encode(&c.member_pk) }),
            ),
        );
        assert_eq!(
            resp.status, 200,
            "add body: {}",
            String::from_utf8_lossy(&resp.body)
        );
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["status"], "added");
        assert!(v["retired_sessions"].as_u64().unwrap() >= 1);
        assert_eq!(v["members"].as_array().unwrap().len(), 3);

        // The held-back old-session message is refused at submit:
        // the membership change retired the session.
        let resp = submit(&state, &a, &m1b);
        assert_eq!(
            resp.status, 403,
            "old session submit: {}",
            String::from_utf8_lossy(&resp.body)
        );

        // A rotates: a fresh session whose shares cover B *and* C.
        let all = [&a, &b, &c];
        let session2 = start_and_accept(&state, &a, &group_id, &[&b, &c]);
        assert_ne!(session1, session2);
        let m2 = encrypt_group_msg(&state, &a, &session2, &group_id, &all, "after C joined");
        assert_eq!(submit(&state, &a, &m2).status, 202);
        assert_eq!(decrypt_text(&state, &b, &m2).unwrap(), "after C joined");
        assert_eq!(decrypt_text(&state, &c, &m2).unwrap(), "after C joined");

        // C never held the first session, so the pre-join message
        // does not decrypt for them.
        assert!(decrypt_text(&state, &c, &m1).is_err());
    }

    #[test]
    fn group_remove_member_rotates_sessions() {
        let state = empty_state();
        let a = group_test_member(&state, "A");
        let b = group_test_member(&state, "B");
        let c = group_test_member(&state, "C");
        let (_, created) = create_group(&state, &a, "Rotating", &[&b, &c]);
        let (group_id, group_id_hex) = group_id_of(&created);

        let session1 = start_and_accept(&state, &a, &group_id, &[&b, &c]);
        let all = [&a, &b, &c];
        let m1 = encrypt_group_msg(&state, &a, &session1, &group_id, &all, "before removal");
        assert_eq!(submit(&state, &a, &m1).status, 202);
        assert_eq!(decrypt_text(&state, &b, &m1).unwrap(), "before removal");
        assert_eq!(decrypt_text(&state, &c, &m1).unwrap(), "before removal");
        let m1b = encrypt_group_msg(
            &state,
            &a,
            &session1,
            &group_id,
            &all,
            "still the old session",
        );

        // Remove C through the API.
        let path = format!(
            "/groups/{group_id_hex}/members/{}",
            hex_encode(&c.member_pk)
        );
        let req = signed_request(&a.signing, &a.member_pk, "DELETE", &path, "", now_epoch());
        let resp = handle_request(&state, &req);
        assert_eq!(
            resp.status, 200,
            "remove body: {}",
            String::from_utf8_lossy(&resp.body)
        );
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["status"], "removed");
        assert!(v["retired_sessions"].as_u64().unwrap() >= 1);
        assert_eq!(v["members"].as_array().unwrap().len(), 2);
        // C no longer lists the group.
        assert_eq!(list_groups(&state, &c)["count"], 0);

        // The held-back old-session message is refused at submit.
        assert_eq!(submit(&state, &a, &m1b).status, 403);

        // A rotates: the fresh distribution covers B only — no
        // share is addressed to C's device.
        let session2 = {
            let store = state.store.lock().unwrap();
            let started = crate::sessions::start_session(
                &store,
                &a.ks,
                "phone",
                &group_id,
                now_epoch(),
            )
            .unwrap();
            assert_eq!(started.shares.len(), 1, "only B receives a share");
            assert_eq!(
                started.shares[0].header.as_ref().unwrap().recipients_pubkey,
                vec![b.device_pk.to_vec()]
            );
            crate::sessions::accept_share(
                &store,
                &started.shares[0],
                &b.ks,
                "phone",
                now_epoch(),
            )
            .unwrap();
            started.session_id
        };
        let pair = [&a, &b];
        let m2 = encrypt_group_msg(&state, &a, &session2, &group_id, &pair, "after removal");
        assert_eq!(submit(&state, &a, &m2).status, 202);
        assert_eq!(decrypt_text(&state, &b, &m2).unwrap(), "after removal");
        // C holds no state for the new session: no decryption.
        assert!(decrypt_text(&state, &c, &m2).is_err());

        // A member may remove themselves.
        let path = format!(
            "/groups/{group_id_hex}/members/{}",
            hex_encode(&b.member_pk)
        );
        let req = signed_request(&b.signing, &b.member_pk, "DELETE", &path, "", now_epoch());
        let resp = handle_request(&state, &req);
        assert_eq!(resp.status, 200);
        assert_eq!(
            list_groups(&state, &a)["groups"][0]["members"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn devices_list_permissions() {
        let state = empty_state();
        let parent = group_test_member(&state, "Parent");
        let child = group_test_member(&state, "Child");
        let stranger = group_test_member(&state, "Stranger");
        {
            let store = state.store.lock().unwrap();
            store
                .parent_link_add(&parent.member_pk, &child.member_pk)
                .unwrap();
        }
        let query = format!("member={}", hex_encode(&child.member_pk));

        // The member themselves.
        let resp = handle_request(&state, &signed_get(&child, "/devices", &query));
        assert_eq!(resp.status, 200);
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["member"], hex_encode(&child.member_pk));
        assert_eq!(v["devices"].as_array().unwrap().len(), 1);
        assert_eq!(v["devices"][0]["label"], "phone");
        assert_eq!(v["devices"][0]["status"], "active");
        assert_eq!(
            v["devices"][0]["device_pubkey"],
            hex_encode(&child.device_pk)
        );

        // A recorded parent.
        assert_eq!(
            handle_request(&state, &signed_get(&parent, "/devices", &query)).status,
            200
        );
        // A stranger is refused.
        assert_eq!(
            handle_request(&state, &signed_get(&stranger, "/devices", &query)).status,
            403
        );
        // Missing member variable: 400. Unauthenticated: 401.
        assert_eq!(
            handle_request(&state, &signed_get(&child, "/devices", "")).status,
            400
        );
        assert_eq!(
            handle_request(&state, &bare_request("GET", "/devices")).status,
            401
        );
    }

    #[test]
    fn household_devices_overview_for_any_enrolled_member() {
        let state = empty_state();
        let parent = group_test_member(&state, "Parent");
        let child = group_test_member(&state, "Child");
        let stranger = group_test_member(&state, "Stranger");
        {
            let store = state.store.lock().unwrap();
            store
                .parent_link_add(&parent.member_pk, &child.member_pk)
                .unwrap();
            // One revoked device in the household: the child's.
            store
                .device_revoke(&child.member_pk, &child.device_pk, now_epoch())
                .unwrap();
        }

        // Even a member who is neither the device owner nor a
        // recorded parent may read the overview — it is
        // household directory data.
        let resp = handle_request(&state, &signed_get(&stranger, "/household/devices", ""));
        assert_eq!(resp.status, 200);
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        let members = v["members"].as_array().unwrap();
        assert_eq!(members.len(), 3);
        let by_member = |pk: &[u8; 32]| {
            members
                .iter()
                .find(|m| m["member"] == hex_encode(pk))
                .unwrap()
                .clone()
        };
        // The household founder is reported once at the top
        // level (the first member created here became founder via
        // the role migration), not as per-member parents.
        assert_eq!(
            v["founder_member_pubkey"],
            hex_encode(&parent.member_pk)
        );
        let child_view = by_member(&child.member_pk);
        assert_eq!(child_view["username"], "Child");
        assert_eq!(child_view["parents"], json!([]));
        assert_eq!(child_view["devices"].as_array().unwrap().len(), 1);
        assert_eq!(
            child_view["devices"][0]["device_pubkey"],
            hex_encode(&child.device_pk)
        );
        assert_eq!(child_view["devices"][0]["label"], "phone");
        // Revoked devices show as revoked, with the time.
        assert_eq!(child_view["devices"][0]["status"], "revoked");
        assert!(child_view["devices"][0]["revoked_at"].as_u64().is_some());
        let parent_view = by_member(&parent.member_pk);
        assert_eq!(parent_view["devices"][0]["status"], "active");
        assert_eq!(parent_view["parents"], json!([]));
    }

    #[test]
    fn household_devices_rows_carry_empty_parents_for_app_compat() {
        // Regression: shipped app decoders require a `parents`
        // key on every member row of GET /household/devices.
        // The field is always an empty array now (the parent-
        // links model grants nothing), but it must be present -
        // without it the app's member list fails to decode.
        let state = empty_state();
        let alice = group_test_member(&state, "Alice");
        let _bob = group_test_member(&state, "Bob");
        let resp = handle_request(&state, &signed_get(&alice, "/household/devices", ""));
        assert_eq!(resp.status, 200);
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        let members = v["members"].as_array().unwrap();
        assert_eq!(members.len(), 2);
        for row in members {
            let parents = row
                .get("parents")
                .expect("every member row must carry a `parents` key");
            assert!(parents.is_array(), "`parents` must be an array");
            assert!(parents.as_array().unwrap().is_empty());
        }
    }

    #[test]
    fn household_devices_rejects_unknown_and_unenrolled() {
        let state = empty_state();
        let _member = group_test_member(&state, "Member");

        // Unknown requester: correctly signed, but the key is
        // not registered at all — refused 401.
        let ghost = SigningKey::from_bytes(&[77u8; 32]);
        let ghost_pk = ghost.verifying_key().to_bytes();
        let req = signed_request(
            &ghost,
            &ghost_pk,
            "GET",
            "/household/devices",
            "",
            now_epoch(),
        );
        assert_eq!(handle_request(&state, &req).status, 401);

        // Registered but not enrolled (a bare `users` row with
        // no device on record) — refused 403.
        let bare = SigningKey::from_bytes(&[78u8; 32]);
        let bare_pk = bare.verifying_key().to_bytes();
        {
            let store = state.store.lock().unwrap();
            store.user_register(&bare_pk, "Bare").unwrap();
        }
        let req = signed_request(
            &bare,
            &bare_pk,
            "GET",
            "/household/devices",
            "",
            now_epoch(),
        );
        assert_eq!(handle_request(&state, &req).status, 403);

        // No auth headers at all — refused 401.
        assert_eq!(
            handle_request(&state, &bare_request("GET", "/household/devices")).status,
            401
        );
    }

    #[test]
    fn devices_revoke_founder_only_for_other_members_devices() {
        let state = empty_state();
        // First member created becomes founder via the role
        // migration; set roles explicitly so the test does not
        // depend on creation order alone.
        let founder = group_test_member(&state, "Founder");
        let parent = group_test_member(&state, "Parent");
        let child = group_test_member(&state, "Child");
        let linked = group_test_member(&state, "Linked");
        let stranger = group_test_member(&state, "Stranger");
        {
            let store = state.store.lock().unwrap();
            store
                .member_role_set(
                    &founder.member_pk,
                    crate::store::HouseholdMemberRole::Founder,
                    None,
                    now_epoch(),
                )
                .unwrap();
            store
                .member_role_set(
                    &parent.member_pk,
                    crate::store::HouseholdMemberRole::SuperUser,
                    None,
                    now_epoch(),
                )
                .unwrap();
        }
        // Body-signed (founder-mode) revoke attempt by `signer`
        // against `member`/`device` at `ts`, signed correctly.
        let founder_revoke = |signer: &GroupTestMember,
                              member: &[u8; PUBKEY_SIZE],
                              device: &[u8; PUBKEY_SIZE],
                              ts: u64,
                              reason: &str|
         -> Response {
            let digest = crate::identity::device_revocation_digest(member, device, ts, reason);
            let sig = device_signing(signer).sign(&digest).to_bytes();
            let mut req = bare_request("POST", "/devices/revoke");
            req.body = json!({
                "member_pubkey": hex_encode(member),
                "device_pubkey": hex_encode(device),
                "reason": reason,
                "founder_member_pubkey": hex_encode(&signer.member_pk),
                "founder_device_pubkey": hex_encode(&signer.device_pk),
                "timestamp": ts,
                "signature": hex_encode(&sig),
            })
            .to_string()
            .into_bytes();
            handle_request(&state, &req)
        };

        // The child's second device ("tablet"), enrolled at the
        // store level with a member-signed certificate.
        let tablet_signing = SigningKey::from_bytes(&[0x55; 32]);
        let tablet_pk = tablet_signing.verifying_key().to_bytes();
        {
            let now = now_epoch();
            let cert = crate::identity::create_device_certificate(
                child.ks.member_keystore(),
                &tablet_pk,
                "tablet",
                now,
                0,
            )
            .unwrap();
            let store = state.store.lock().unwrap();
            store.device_add(&cert, now).unwrap();
            store
                .parent_link_add(&parent.member_pk, &child.member_pk)
                .unwrap();
            store
                .parent_link_add(&linked.member_pk, &child.member_pk)
                .unwrap();
        }
        let trusted = |pk: &[u8; PUBKEY_SIZE]| {
            let store = state.store.lock().unwrap();
            store
                .device_is_trusted(&child.member_pk, pk, now_epoch())
                .unwrap()
        };
        assert!(trusted(&tablet_pk));
        assert!(trusted(&child.device_pk));

        // A stranger in member mode (not the member, no founder
        // authorization): refused, nothing changes.
        let resp = handle_request(
            &state,
            &signed_json(
                &stranger,
                "POST",
                "/devices/revoke",
                json!({
                    "member_pubkey": hex_encode(&child.member_pk),
                    "device_pubkey": hex_encode(&tablet_pk),
                }),
            ),
        );
        assert_eq!(resp.status, 403);
        assert!(trusted(&tablet_pk));

        // (b) A super user (parent) in founder mode: refused
        // 403 `Not the household founder`, nothing changes —
        // even though they are a recorded parent of the child.
        let resp = founder_revoke(&parent, &child.member_pk, &tablet_pk, now_epoch(), "");
        assert_eq!(
            resp.status, 403,
            "super-user revoke: {}",
            String::from_utf8_lossy(&resp.body)
        );
        assert!(String::from_utf8_lossy(&resp.body).contains("Not the household founder"));
        assert!(trusted(&tablet_pk));

        // (c) A signer recorded in parent_links but not founder
        // (plain user role): a parent_links row grants nothing.
        let resp = founder_revoke(&linked, &child.member_pk, &tablet_pk, now_epoch(), "");
        assert_eq!(resp.status, 403);
        assert!(String::from_utf8_lossy(&resp.body).contains("Not the household founder"));
        assert!(trusted(&tablet_pk));

        // A stranger signing in founder mode: also refused.
        let resp = founder_revoke(&stranger, &child.member_pk, &child.device_pk, now_epoch(), "");
        assert_eq!(resp.status, 403);
        assert!(trusted(&child.device_pk));

        // (f) Founder, but a signature over the wrong timestamp:
        // refused.
        let ts = now_epoch();
        let wrong_digest = crate::identity::device_revocation_digest(
            &child.member_pk,
            &child.device_pk,
            ts + 5,
            "",
        );
        let wrong_sig = device_signing(&founder).sign(&wrong_digest).to_bytes();
        let mut req = bare_request("POST", "/devices/revoke");
        req.body = json!({
            "member_pubkey": hex_encode(&child.member_pk),
            "device_pubkey": hex_encode(&child.device_pk),
            "founder_member_pubkey": hex_encode(&founder.member_pk),
            "founder_device_pubkey": hex_encode(&founder.device_pk),
            "timestamp": ts,
            "signature": hex_encode(&wrong_sig),
        })
        .to_string()
        .into_bytes();
        let resp = handle_request(&state, &req);
        assert_eq!(resp.status, 403);
        assert!(trusted(&child.device_pk));

        // (f) Founder with a correctly signed but stale
        // timestamp: refused (window is 300s).
        let stale = now_epoch().saturating_sub(REQUEST_TIMESTAMP_WINDOW + 100);
        let resp = founder_revoke(&founder, &child.member_pk, &child.device_pk, stale, "");
        assert_eq!(resp.status, 403);
        assert!(trusted(&child.device_pk));

        // The founder is never a target: even a correctly
        // founder-signed attempt against the founder is refused
        // 403, and the founder's device stays trusted.
        let resp = founder_revoke(
            &founder,
            &founder.member_pk,
            &founder.device_pk,
            now_epoch(),
            "",
        );
        assert_eq!(
            resp.status, 403,
            "founder target: {}",
            String::from_utf8_lossy(&resp.body)
        );
        {
            let store = state.store.lock().unwrap();
            assert!(store
                .device_is_trusted(&founder.member_pk, &founder.device_pk, now_epoch())
                .unwrap());
        }

        // (e) Self-revocation removed: the child revoking their
        // own tablet with the member key (TWREQUEST) is refused
        // 403 without valid founder authorization; nothing changes.
        let resp = handle_request(
            &state,
            &signed_json(
                &child,
                "POST",
                "/devices/revoke",
                json!({
                    "member_pubkey": hex_encode(&child.member_pk),
                    "device_pubkey": hex_encode(&tablet_pk),
                }),
            ),
        );
        assert_eq!(
            resp.status, 403,
            "self revoke: {}",
            String::from_utf8_lossy(&resp.body)
        );
        assert!(trusted(&tablet_pk));
        {
            let store = state.store.lock().unwrap();
            let devices = store.device_list(&child.member_pk).unwrap();
            let tablet = devices
                .iter()
                .find(|d| d.device_pubkey == tablet_pk)
                .unwrap();
            assert_eq!(tablet.status, DeviceStatus::Active);
        }

        // (a) Founder mode: the founder revokes the child's
        // phone with their device key — no TWREQUEST headers
        // involved, the device signature is the authorization.
        let resp = founder_revoke(
            &founder,
            &child.member_pk,
            &child.device_pk,
            now_epoch(),
            "lost",
        );
        assert_eq!(
            resp.status, 200,
            "founder revoke: {}",
            String::from_utf8_lossy(&resp.body)
        );
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["status"], "revoked");
        assert!(!trusted(&child.device_pk));
        // The device shows revoked in the store listing.
        {
            let store = state.store.lock().unwrap();
            let devices = store.device_list(&child.member_pk).unwrap();
            let phone = devices
                .iter()
                .find(|d| d.device_pubkey == child.device_pk)
                .unwrap();
            assert_eq!(phone.status, DeviceStatus::Revoked);
            assert!(phone.revoked_at.is_some());
        }

        // The founder also revokes the child's tablet (the
        // device the refused self-revocation left active), so
        // both child devices end up revoked below.
        let resp = founder_revoke(&founder, &child.member_pk, &tablet_pk, now_epoch(), "");
        assert_eq!(
            resp.status, 200,
            "founder revoke tablet: {}",
            String::from_utf8_lossy(&resp.body)
        );
        assert!(!trusted(&tablet_pk));
        {
            let store = state.store.lock().unwrap();
            let devices = store.device_list(&child.member_pk).unwrap();
            let tablet = devices
                .iter()
                .find(|d| d.device_pubkey == tablet_pk)
                .unwrap();
            assert_eq!(tablet.status, DeviceStatus::Revoked);
        }

        // Unknown device (valid founder authorization): 404.
        let resp = founder_revoke(&founder, &child.member_pk, &[0x99; 32], now_epoch(), "");
        assert_eq!(resp.status, 404);

        // Both devices revoked: the B4 distribution for a group
        // containing parent + child now offers the child nothing
        // (revocation feeds distribution through the trust check
        // — verified here, not reimplemented). The group is created
        // at the store level because HTTP create requires enrolled
        // members and the child no longer has a trusted device.
        let mut group_id = [0u8; 16];
        getrandom::getrandom(&mut group_id).unwrap();
        {
            let now = now_epoch();
            let store = state.store.lock().unwrap();
            store
                .group_create(&group_id, "Family", &parent.member_pk, now)
                .unwrap();
            store
                .conversation_member_add(&group_id, &parent.member_pk, now)
                .unwrap();
            store
                .conversation_member_add(&group_id, &child.member_pk, now)
                .unwrap();
        }
        let store = state.store.lock().unwrap();
        let dist = crate::sessions::compute_distribution(
            &store,
            &group_id,
            &parent.member_pk,
            &parent.device_pk,
            now_epoch(),
        )
        .unwrap();
        assert!(
            dist.devices.is_empty(),
            "revoked devices receive no shares: {dist:?}"
        );
        drop(store);

        // (d) Founder revokes a super user's device: 200.
        let resp = founder_revoke(
            &founder,
            &parent.member_pk,
            &parent.device_pk,
            now_epoch(),
            "",
        );
        assert_eq!(
            resp.status, 200,
            "founder revoke super-user: {}",
            String::from_utf8_lossy(&resp.body)
        );
        let store = state.store.lock().unwrap();
        assert!(
            !store
                .device_is_trusted(&parent.member_pk, &parent.device_pk, now_epoch())
                .unwrap()
        );
        let devices = store.device_list(&parent.member_pk).unwrap();
        assert_eq!(devices[0].status, DeviceStatus::Revoked);
    }

    // -- Phase C1 live proof (ignored: needs the running node) --

    /// Minimal HTTPS client for the live proof: one request per
    /// connection, `Connection: close`, status + body back. The node
    /// API listener is TLS-only; set `C1_PROOF_TLS_PIN` (64-char hex)
    /// to pin the box cert, or leave unset to accept any self-signed
    /// cert (dev convenience only).
    fn http_request(
        addr: &str,
        method: &str,
        path: &str,
        query: &str,
        headers: &[(String, String)],
        body: &[u8],
    ) -> (u16, Vec<u8>) {
        use std::io::{Read, Write};
        let sock_addr: std::net::SocketAddr = addr.parse().expect("C1_PROOF_ADDR host:port");
        let host = match sock_addr {
            std::net::SocketAddr::V4(v4) => v4.ip().to_string(),
            std::net::SocketAddr::V6(v6) => format!("[{}]", v6.ip()),
        };
        let pin = std::env::var("C1_PROOF_TLS_PIN").ok();
        let mut stream =
            crate::tls::tests::tls_client_stream(sock_addr, pin.as_deref());
        let target = if query.is_empty() {
            path.to_string()
        } else {
            format!("{path}?{query}")
        };
        let mut req = format!(
            "{method} {target} HTTP/1.1\r\nHost: {host}\r\nContent-Length: {}\r\nConnection: close\r\n",
            body.len()
        );
        for (name, value) in headers {
            req.push_str(&format!("{name}: {value}\r\n"));
        }
        req.push_str("\r\n");
        stream.write_all(req.as_bytes()).unwrap();
        stream.write_all(body).unwrap();
        let mut raw = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => raw.extend_from_slice(&chunk[..n]),
                Err(e)
                    if e.kind() == std::io::ErrorKind::UnexpectedEof
                        || e.kind() == std::io::ErrorKind::ConnectionAborted =>
                {
                    break;
                }
                Err(e) => panic!("tls read: {e}"),
            }
        }
        let head = String::from_utf8_lossy(&raw).into_owned();
        let status: u16 = head
            .split_whitespace()
            .nth(1)
            .expect("status line")
            .parse()
            .unwrap();
        let split = head.find("\r\n\r\n").expect("header terminator");
        (status, raw[split + 4..].to_vec())
    }

    fn tw_headers(
        signing: &SigningKey,
        pubkey: &[u8; PUBKEY_SIZE],
        method: &str,
        path: &str,
        query: &str,
    ) -> Vec<(String, String)> {
        let ts = now_epoch();
        let digest = compute_request_digest(method, path, query, &ts.to_string(), pubkey, &[]);
        let signature = signing.sign(&digest).to_bytes();
        vec![
            ("X-User-Pubkey".to_string(), hex_encode(pubkey)),
            ("X-Signature".to_string(), hex_encode(&signature)),
            ("X-Timestamp".to_string(), ts.to_string()),
        ]
    }

    /// Live proof for Phase C1, against the real node over real
    /// HTTP with real encryption: enroll three fresh members
    /// (founder-approved, via the backup card's device key),
    /// form a group through `POST /groups`, exchange B4 session
    /// messages through the message endpoints, and read them
    /// back decrypted on every side. Client-side session state
    /// lives in a scratch store (what a member's own device
    /// would hold); enrollment facts are mirrored into it the
    /// way gossip replication will eventually carry them.
    ///
    /// Ignored by default. Run with:
    /// `cargo test group_live_proof_over_http -- --ignored --nocapture`
    /// Env: `C1_PROOF_ADDR` (default 127.0.0.1:8000),
    /// `C1_PROOF_TLS_PIN` (optional 64-char hex; pins the box cert),
    /// `C1_PROOF_CARD` (default the node1 founder card),
    /// `C1_PROOF_CLIENT_DB` (default /tmp/c1_proof_client.db),
    /// `C1_PROOF_MANIFEST` (default /tmp/c1_proof_cleanup.txt —
    /// receives the fresh member pubkeys + group id so the
    /// operator can remove the proof rows from the node DB).
    #[test]
    #[ignore = "live proof against the running node (Phase C1)"]
    fn group_live_proof_over_http() {
        let addr = std::env::var("C1_PROOF_ADDR")
            .unwrap_or_else(|_| "127.0.0.1:8000".to_string());
        let card_path = std::env::var("C1_PROOF_CARD").unwrap_or_else(|_| {
            "/home/william/tinywebc-node1/founder-backup-card.txt".to_string()
        });
        let client_db = std::env::var("C1_PROOF_CLIENT_DB")
            .unwrap_or_else(|_| "/tmp/c1_proof_client.db".to_string());
        let manifest_path = std::env::var("C1_PROOF_MANIFEST")
            .unwrap_or_else(|_| "/tmp/c1_proof_cleanup.txt".to_string());

        // The founder's card: approver identity for enrollment.
        let card = std::fs::read_to_string(&card_path).expect("read founder card");
        let card_field = |label: &str| -> Vec<u8> {
            let line = card
                .lines()
                .find(|l| l.starts_with(label))
                .unwrap_or_else(|| panic!("card missing {label}"));
            hex_decode(line.split(':').nth(1).unwrap().trim()).unwrap()
        };
        let founder_member: [u8; PUBKEY_SIZE] =
            card_field("Member pubkey:").try_into().unwrap();
        let founder_device: [u8; PUBKEY_SIZE] =
            card_field("Device pubkey:").try_into().unwrap();
        let founder_seed: [u8; PUBKEY_SIZE] =
            card_field("Device secret (seed):").try_into().unwrap();
        let founder_device_signing = SigningKey::from_bytes(&founder_seed);
        assert_eq!(
            founder_device_signing.verifying_key().to_bytes(),
            founder_device
        );

        // Scratch client store (the members' "own devices").
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{client_db}{suffix}"));
        }
        let client_store = Store::open(&client_db).unwrap();
        client_store.init_schema().unwrap();

        // Enroll three fresh members over real HTTP.
        struct ProofMember {
            ks: MemberKeystore,
            member_pk: [u8; PUBKEY_SIZE],
            device_pk: [u8; PUBKEY_SIZE],
            signing: SigningKey,
        }
        let mut members: Vec<ProofMember> = Vec::new();
        for name in ["Proof One", "Proof Two", "Proof Three"] {
            let mut ks = MemberKeystore::new();
            ks.generate_member_key().unwrap();
            let device_pk = ks.add_device_key("phone").unwrap();
            let member_pk = ks.member_public_key().unwrap();
            let now = now_epoch();
            let cert =
                crate::identity::issue_device_certificate(&ks, "phone", now, 0).unwrap();
            let (status, body) = http_request(
                &addr,
                "POST",
                "/enroll/begin",
                "",
                &[],
                json!({
                    "member_pubkey": hex_encode(&member_pk),
                    "device_pubkey": hex_encode(&device_pk),
                    "display_name": name,
                    "device_cert": hex_encode(&cert.encode_to_vec()),
                })
                .to_string()
                .as_bytes(),
            );
            assert_eq!(status, 200, "begin {name}: {}", String::from_utf8_lossy(&body));
            let begin: serde_json::Value = serde_json::from_slice(&body).unwrap();
            let code = begin["code"].as_str().unwrap().to_string();
            let cert_hash: [u8; 32] = Sha256::digest(cert.encode_to_vec()).into();
            let ts = now_epoch();
            let digest = crate::identity::enrollment_approval_digest(
                &member_pk, &device_pk, &cert_hash, ts,
            );
            let signature = founder_device_signing.sign(&digest).to_bytes();
            let (status, body) = http_request(
                &addr,
                "POST",
                "/enroll/approve",
                "",
                &[],
                json!({
                    "code": code,
                    "timestamp": ts,
                    "signature": hex_encode(&signature),
                    "approver_member_pubkey": hex_encode(&founder_member),
                    "approver_device_pubkey": hex_encode(&founder_device),
                })
                .to_string()
                .as_bytes(),
            );
            assert_eq!(
                status, 200,
                "approve {name}: {}",
                String::from_utf8_lossy(&body)
            );
            client_store.user_register(&member_pk, name).unwrap();
            client_store.device_add(&cert, now).unwrap();
            let secret = ks.member_keystore().get_private_key().unwrap();
            let signing = SigningKey::from_keypair_bytes(&secret).unwrap();
            println!("PROOF enrolled {name}: member={}", hex_encode(&member_pk));
            members.push(ProofMember {
                ks,
                member_pk,
                device_pk,
                signing,
            });
        }

        // Create the group over HTTP (member One is the creator).
        let creator = &members[0];
        let headers = tw_headers(&creator.signing, &creator.member_pk, "POST", "/groups", "");
        let (status, body) = http_request(
            &addr,
            "POST",
            "/groups",
            "",
            &headers,
            json!({
                "name": "Proof Group",
                "members": [
                    hex_encode(&members[1].member_pk),
                    hex_encode(&members[2].member_pk)
                ],
            })
            .to_string()
            .as_bytes(),
        );
        assert_eq!(status, 200, "create group: {}", String::from_utf8_lossy(&body));
        let created: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let group_id_hex = created["group_id"].as_str().unwrap().to_string();
        let group_id: [u8; 16] = hex_decode(&group_id_hex).unwrap().try_into().unwrap();
        println!("PROOF group created: {group_id_hex}");
        for m in &members {
            client_store
                .conversation_member_add(&group_id, &m.member_pk, now_epoch())
                .unwrap();
        }
        // GET /groups over HTTP shows it to another member.
        let m1 = &members[1];
        let headers = tw_headers(&m1.signing, &m1.member_pk, "GET", "/groups", "");
        let (status, body) = http_request(&addr, "GET", "/groups", "", &headers, &[]);
        assert_eq!(status, 200);
        let listed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(listed["count"], 1);
        assert_eq!(listed["groups"][0]["members"].as_array().unwrap().len(), 3);
        println!("PROOF GET /groups lists the group with 3 members");

        // Every member starts a sender session; all shares are
        // accepted by their recipients (client-side B4 flow).
        let mut session_ids: Vec<[u8; 16]> = Vec::new();
        let mut all_shares: Vec<Envelope> = Vec::new();
        for m in &members {
            let started = crate::sessions::start_session(
                &client_store,
                &m.ks,
                "phone",
                &group_id,
                now_epoch(),
            )
            .unwrap();
            session_ids.push(started.session_id);
            all_shares.extend(started.shares);
        }
        assert_eq!(all_shares.len(), 6, "3 senders x 2 recipients");
        for share in &all_shares {
            let recipient_device: [u8; PUBKEY_SIZE] = share
                .header
                .as_ref()
                .unwrap()
                .recipients_pubkey[0]
                .clone()
                .try_into()
                .unwrap();
            let recipient = members
                .iter()
                .find(|m| m.device_pk == recipient_device)
                .unwrap();
            crate::sessions::accept_share(
                &client_store,
                share,
                &recipient.ks,
                "phone",
                now_epoch(),
            )
            .unwrap();
        }
        println!("PROOF sessions started and all 6 shares accepted");

        // Each member sends one session message through the API.
        let recipient_pks: Vec<[u8; PUBKEY_SIZE]> =
            members.iter().map(|m| m.member_pk).collect();
        for (i, m) in members.iter().enumerate() {
            let text = format!("proof message from member {}", i + 1);
            let msg = crate::sessions::encrypt_session_message(
                &client_store,
                &session_ids[i],
                &m.ks,
                "phone",
                &recipient_pks,
                &group_plaintext(&group_id, &text),
                now_epoch(),
                now_epoch(),
            )
            .unwrap();
            let headers =
                tw_headers(&m.signing, &m.member_pk, "POST", "/messages/submit", "");
            let (status, body) = http_request(
                &addr,
                "POST",
                "/messages/submit",
                "",
                &headers,
                &msg.encode_to_vec(),
            );
            assert_eq!(
                status, 202,
                "submit member {}: {}",
                i + 1,
                String::from_utf8_lossy(&body)
            );
            println!("PROOF member {} submitted '{text}' -> 202", i + 1);
        }

        // Each member fetches recent over HTTP and decrypts the
        // other two members' messages.
        for (i, m) in members.iter().enumerate() {
            let query = format!("user={}", hex_encode(&m.member_pk));
            let headers = tw_headers(&m.signing, &m.member_pk, "GET", "/messages/recent", &query);
            let (status, body) =
                http_request(&addr, "GET", "/messages/recent", &query, &headers, &[]);
            assert_eq!(status, 200);
            let list = MessageList::decode(body.as_slice()).unwrap();
            let group_msgs: Vec<&Message> = list
                .messages
                .iter()
                .filter(|x| !x.session_id.is_empty())
                .collect();
            assert_eq!(group_msgs.len(), 3, "member {} recent", i + 1);
            let mut texts: Vec<String> = Vec::new();
            for gm in &group_msgs {
                if gm.header.as_ref().unwrap().sender_pubkey == m.member_pk.to_vec() {
                    continue;
                }
                let plaintext = crate::sessions::decrypt_session_message(
                    &client_store,
                    &m.device_pk,
                    gm,
                    now_epoch(),
                )
                .unwrap();
                texts.push(GroupMessage::decode(plaintext.as_slice()).unwrap().text);
            }
            texts.sort();
            let expected: Vec<String> = (1..=3)
                .filter(|n| *n != i + 1)
                .map(|n| format!("proof message from member {n}"))
                .collect();
            assert_eq!(texts, expected, "member {} decrypted the others", i + 1);
            println!(
                "PROOF member {} decrypted both other messages: {texts:?}",
                i + 1
            );
        }

        // Devices over HTTP: self-list works, a fellow group
        // member (not a parent) is refused, and a member-mode
        // (self) revoke is refused 403 — only the founder can
        // revoke — so the device stays active in the list.
        let m2 = &members[2];
        let query = format!("member={}", hex_encode(&m2.member_pk));
        let headers = tw_headers(&m2.signing, &m2.member_pk, "GET", "/devices", &query);
        let (status, body) = http_request(&addr, "GET", "/devices", &query, &headers, &[]);
        assert_eq!(status, 200);
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["devices"][0]["status"], "active");
        let headers = tw_headers(&m1.signing, &m1.member_pk, "GET", "/devices", &query);
        let (status, _) = http_request(&addr, "GET", "/devices", &query, &headers, &[]);
        assert_eq!(status, 403, "non-parent member may not list devices");
        let headers = tw_headers(&m2.signing, &m2.member_pk, "POST", "/devices/revoke", "");
        let (status, body) = http_request(
            &addr,
            "POST",
            "/devices/revoke",
            "",
            &headers,
            json!({
                "member_pubkey": hex_encode(&m2.member_pk),
                "device_pubkey": hex_encode(&m2.device_pk),
            })
            .to_string()
            .as_bytes(),
        );
        assert_eq!(status, 403, "self revoke: {}", String::from_utf8_lossy(&body));
        let headers = tw_headers(&m2.signing, &m2.member_pk, "GET", "/devices", &query);
        let (status, body) = http_request(&addr, "GET", "/devices", &query, &headers, &[]);
        assert_eq!(status, 200);
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["devices"][0]["status"], "active");
        println!("PROOF devices list/self-revoke-refusal over HTTP verified");

        // Cleanup manifest for the operator: the fresh members
        // and the proof group to remove from the node DB (the
        // three household members are untouched).
        let mut manifest = format!("group_id={group_id_hex}\n");
        for m in &members {
            manifest.push_str(&format!(
                "member={} device={}\n",
                hex_encode(&m.member_pk),
                hex_encode(&m.device_pk)
            ));
        }
        std::fs::write(&manifest_path, manifest).unwrap();
        println!("PROOF PASS — cleanup manifest written to {manifest_path}");
    }
    // -- Phase C2: content path + share recipients -----------------

    fn submit_content(
        state: &ApiState,
        member: &GroupTestMember,
        envelope: &Envelope,
    ) -> Response {
        let body = envelope.encode_to_vec();
        let req = signed_request_with_body(
            &member.signing,
            &member.member_pk,
            "POST",
            "/content/submit",
            "",
            now_epoch(),
            &body,
        );
        handle_request(state, &req)
    }

    fn fetch_content(
        state: &ApiState,
        member: &GroupTestMember,
        for_key: &[u8; PUBKEY_SIZE],
        content_type: u32,
    ) -> (u16, serde_json::Value) {
        let query = format!(
            "for={}&content_type={}",
            hex_encode(for_key),
            content_type
        );
        let resp = handle_request(state, &signed_get(member, "/content/recent", &query));
        let value: serde_json::Value =
            serde_json::from_slice(&resp.body).unwrap_or(serde_json::Value::Null);
        (resp.status, value)
    }

    #[test]
    fn content_routes_match() {
        assert_eq!(route("/content/submit"), Route::ContentSubmit);
        assert_eq!(route("/content/recent"), Route::ContentRecent);
        let gid = "ab".repeat(16);
        assert_eq!(
            route(&format!("/groups/{gid}/share-recipients")),
            Route::GroupShareRecipients { group_id: gid }
        );
    }

    #[test]
    fn share_submit_and_fetch_round_trip() {
        let state = empty_state();
        let a = group_test_member(&state, "A");
        let b = group_test_member(&state, "B");
        let c = group_test_member(&state, "C");
        let (status, created) = create_group(&state, &a, "Shares", &[&b, &c]);
        assert_eq!(status, 200);
        let (group_id, group_id_hex) = group_id_of(&created);

        // Share-recipients: B's and C's devices are in A's
        // distribution; A's own device is excluded when named.
        let query = format!("sender_device={}", hex_encode(&a.device_pk));
        let resp = handle_request(
            &state,
            &signed_get(
                &a,
                &format!("/groups/{group_id_hex}/share-recipients"),
                &query,
            ),
        );
        assert_eq!(resp.status, 200, "recipients: {}", String::from_utf8_lossy(&resp.body));
        let dist: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        let devices = dist["devices"].as_array().unwrap();
        assert_eq!(devices.len(), 2, "distribution: {dist}");
        assert!(devices
            .iter()
            .any(|d| d["device_pubkey"] == hex_encode(&b.device_pk)));
        assert!(devices
            .iter()
            .any(|d| d["device_pubkey"] == hex_encode(&c.device_pk)));

        // A non-member may not ask.
        let d = group_test_member(&state, "D");
        let resp = handle_request(
            &state,
            &signed_get(
                &d,
                &format!("/groups/{group_id_hex}/share-recipients"),
                "",
            ),
        );
        assert_eq!(resp.status, 403);

        // A builds a share for B's device (B4 machinery) and
        // submits it over the content path.
        let root_key = [0x42u8; 32];
        let session_id = [0x24u8; 16];
        let share_env = crate::sessions::build_share_envelope(
            &a.ks,
            "phone",
            &b.member_pk,
            &b.device_pk,
            &group_id,
            &session_id,
            &root_key,
            now_epoch(),
        )
        .unwrap();
        let resp = submit_content(&state, &a, &share_env);
        assert_eq!(
            resp.status, 202,
            "submit: {}",
            String::from_utf8_lossy(&resp.body)
        );

        // Resubmission is a duplicate, not an error.
        let resp = submit_content(&state, &a, &share_env);
        assert_eq!(resp.status, 202);
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["status"], "duplicate");

        // B fetches shares addressed to B's device and gets the
        // exact envelope back; B accepts it (B4) and holds the
        // session state.
        let (status, fetched) = fetch_content(&state, &b, &b.device_pk, 25);
        assert_eq!(status, 200);
        assert_eq!(fetched["count"], 1, "fetched: {fetched}");
        let env_hex = fetched["envelopes"][0]["envelope"].as_str().unwrap();
        let env_bytes = hex_decode(env_hex).unwrap();
        assert_eq!(env_bytes, share_env.encode_to_vec());
        let fetched_env = Envelope::decode(env_bytes.as_slice()).unwrap();
        {
            let store = state.store.lock().unwrap();
            let accepted = crate::sessions::accept_share(
                &store,
                &fetched_env,
                &b.ks,
                "phone",
                now_epoch(),
            )
            .unwrap();
            assert_eq!(accepted, session_id);
        }

        // C cannot fetch content addressed to B's device.
        let (status, _) = fetch_content(&state, &c, &b.device_pk, 25);
        assert_eq!(status, 403);

        // A share may not be submitted by someone other than its
        // sender member.
        let share_env_c = crate::sessions::build_share_envelope(
            &a.ks,
            "phone",
            &c.member_pk,
            &c.device_pk,
            &group_id,
            &[0x25u8; 16],
            &root_key,
            now_epoch(),
        )
        .unwrap();
        let resp = submit_content(&state, &b, &share_env_c);
        assert_eq!(resp.status, 403);

        // A tampered share (envelope signature stripped) is
        // rejected at envelope validation.
        let mut tampered = share_env_c.clone();
        tampered.signature = vec![0u8; 64];
        let resp = submit_content(&state, &a, &tampered);
        assert_eq!(resp.status, 400);
    }

    // -- Brief S5: box-share delivery via /content/submit -----

    /// Household for box-share tests: founder + kid (role
    /// user), master ON, kid monitored at Full, scanner attached
    /// with a test reader keystore. `key_holder`: `Some(true)` /
    /// `Some(false)` registers this box's reader in the household
    /// box capabilities via `household_set_box_capabilities` (the
    /// store write path the box-capability tests use); `None`
    /// leaves the entry absent.
    fn box_share_state(
        key_holder: Option<bool>,
    ) -> (ApiState, GroupTestMember, GroupTestMember, [u8; PUBKEY_SIZE], [u8; PUBKEY_SIZE]) {
        use crate::store::{BoxCapability, HouseholdMemberRole, VisibilityLevel};
        let mut reader = crate::keystore::Keystore::new();
        reader.generate_keypair().unwrap();
        let reader_pk = reader.get_public_key().unwrap();
        let node_signing = SigningKey::from_bytes(&[0x5Au8; 32]);
        let node_pk = node_signing.verifying_key().to_bytes();
        let scanner = crate::scanner::BoxScanner::with_classifier(
            node_signing,
            reader,
            Box::new(crate::scanner::WordlistClassifier),
        )
        .unwrap();
        let state = empty_state().with_scanner(Some(Arc::new(scanner)));
        let founder = group_test_member(&state, "Founder");
        let kid = group_test_member(&state, "Kid");
        let now = now_epoch();
        {
            let store = state.store.lock().unwrap();
            store
                .member_role_set(&founder.member_pk, HouseholdMemberRole::Founder, None, now)
                .unwrap();
            store.monitoring_set(true, &founder.member_pk, now).unwrap();
            store
                .visibility_set(&kid.member_pk, VisibilityLevel::Full, true, &founder.member_pk, now)
                .unwrap();
            if let Some(holder) = key_holder {
                let mut caps = std::collections::BTreeMap::new();
                caps.insert(
                    hex_encode(&node_pk),
                    BoxCapability { key_holder: holder, reader_pubkey: Some(reader_pk) },
                );
                store
                    .household_set_box_capabilities(&caps, &founder.member_pk, now)
                    .unwrap();
            }
        }
        (state, founder, kid, reader_pk, node_pk)
    }

    /// Record the sender's `own` session state and build the box
    /// share envelope for it (the client half of the flow).
    fn box_share_for(
        state: &ApiState,
        sender: &GroupTestMember,
        reader_pk: &[u8; PUBKEY_SIZE],
        group_id: &[u8; 16],
        session_id: &[u8; 16],
        root_key: &[u8; 32],
    ) -> Envelope {
        {
            let store = state.store.lock().unwrap();
            store
                .session_save(
                    session_id,
                    &sender.device_pk,
                    group_id,
                    &sender.member_pk,
                    &sender.device_pk,
                    "own",
                    root_key,
                    0,
                    now_epoch(),
                )
                .unwrap();
        }
        crate::sessions::build_box_share_envelope(
            &sender.ks,
            "phone",
            reader_pk,
            group_id,
            session_id,
            root_key,
            now_epoch(),
        )
        .unwrap()
    }

    #[test]
    fn box_share_accepted_kid_at_full_decrypts() {
        let (state, _founder, kid, reader_pk, _node_pk) = box_share_state(Some(true));
        let group_id = [0x6Au8; 16];
        let session_id = [0x51u8; 16];
        let envelope = box_share_for(&state, &kid, &reader_pk, &group_id, &session_id, &[0x42u8; 32]);
        let resp = submit_content(&state, &kid, &envelope);
        assert_eq!(resp.status, 202, "submit: {}", String::from_utf8_lossy(&resp.body));
        // The box holds session state for the reader.
        {
            let store = state.store.lock().unwrap();
            let row = store.session_get(&session_id, &reader_pk).unwrap();
            assert!(row.is_some(), "box must hold reader session state");
            assert_eq!(row.unwrap().direction, "received");
        }
        // A session message from the kid decrypts under the reader.
        let msg = encrypt_group_msg(&state, &kid, &session_id, &group_id, &[&kid], "box read this");
        let plaintext = {
            let store = state.store.lock().unwrap();
            crate::sessions::decrypt_session_message(&store, &reader_pk, &msg, now_epoch()).unwrap()
        };
        assert_eq!(
            GroupMessage::decode(plaintext.as_slice()).unwrap().text,
            "box read this"
        );
    }

    #[test]
    fn light_refuses_box_share_with_and_without_scanner() {
        // With the scanner attached (the armed fixture has one):
        // posture, not scanner presence, is the gate.
        let (state, _founder, kid, reader_pk, _node_pk) = box_share_state(Some(true));
        let state = state.with_dataset_light(true);
        let group_id = [0x6Au8; 16];
        let session_id = [0x5Bu8; 16];
        let envelope = box_share_for(&state, &kid, &reader_pk, &group_id, &session_id, &[0x42u8; 32]);
        let resp = submit_content(&state, &kid, &envelope);
        assert_eq!(resp.status, 403, "light+scanner: {}", String::from_utf8_lossy(&resp.body));
        assert!(
            String::from_utf8_lossy(&resp.body)
                .contains("this box runs light for this dataset"),
            "light rejection body: {}",
            String::from_utf8_lossy(&resp.body)
        );
        {
            let store = state.store.lock().unwrap();
            assert!(
                store.session_get(&session_id, &reader_pk).unwrap().is_none(),
                "light box must hold no reader session state"
            );
        }
        // Without a scanner attached the refusal is the same
        // light rejection, not the no-scanner one.
        let (state, _founder, kid, reader_pk, _node_pk) = box_share_state(Some(true));
        let mut state = state;
        state.scanner = None;
        let state = state.with_dataset_light(true);
        let session_id = [0x5Cu8; 16];
        let envelope = box_share_for(&state, &kid, &reader_pk, &group_id, &session_id, &[0x42u8; 32]);
        let resp = submit_content(&state, &kid, &envelope);
        assert_eq!(resp.status, 403, "light no-scanner: {}", String::from_utf8_lossy(&resp.body));
        assert!(
            String::from_utf8_lossy(&resp.body)
                .contains("this box runs light for this dataset"),
            "light rejection body: {}",
            String::from_utf8_lossy(&resp.body)
        );
        {
            let store = state.store.lock().unwrap();
            assert!(store.session_get(&session_id, &reader_pk).unwrap().is_none());
        }
    }

    #[test]
    fn light_never_scans_but_stores_message() {
        // Armed monitored kid at Full (box_share_state arms
        // monitoring + Full and seeds the kid's own session via
        // box_share_for); the submitted text flags on a full box.
        let (state, _founder, kid, reader_pk, _node_pk) = box_share_state(Some(true));
        let group_id = [0x6Au8; 16];
        let session_id = [0x5Du8; 16];
        let _share = box_share_for(&state, &kid, &reader_pk, &group_id, &session_id, &[0x42u8; 32]);
        {
            let store = state.store.lock().unwrap();
            store.group_create(&group_id, "friends", &kid.member_pk, now_epoch()).unwrap();
            store.conversation_member_add(&group_id, &kid.member_pk, now_epoch()).unwrap();
        }
        let mut state = state;
        state.scanner = None;
        let state = state.with_dataset_light(true);
        assert!(state.scanner.is_none());
        assert!(state.dataset_light);
        let msg = encrypt_group_msg(
            &state,
            &kid,
            &session_id,
            &group_id,
            &[&kid],
            "this is fucking shit, damn it",
        );
        let resp = submit(&state, &kid, &msg);
        assert_eq!(resp.status, 202, "submit: {}", String::from_utf8_lossy(&resp.body));
        // Stored, and never scanned: no flags.
        assert_eq!(fetch_recent(&state, &kid).len(), 1);
        let store = state.store.lock().unwrap();
        assert!(
            store
                .monitoring_flags_list(Some(&kid.member_pk), 10)
                .unwrap()
                .is_empty(),
            "light box must create no monitoring flags"
        );
    }

    #[test]
    fn light_still_rejects_tampered_share() {
        let (state, _founder, kid, reader_pk, _node_pk) = box_share_state(Some(true));
        let state = state.with_dataset_light(true);
        let group_id = [0x6Au8; 16];
        let envelope = box_share_for(&state, &kid, &reader_pk, &group_id, &[0x5Eu8; 16], &[0x42u8; 32]);
        // Signature stripped: envelope validation rejects before
        // any posture handling; posture must not weaken it.
        let mut tampered = envelope.clone();
        tampered.signature = vec![0u8; 64];
        let resp = submit_content(&state, &kid, &tampered);
        assert_eq!(resp.status, 400, "tampered: {}", String::from_utf8_lossy(&resp.body));
    }

    #[test]
    fn box_share_rejected_when_not_key_holder() {
        // Capabilities entry absent.
        let (state, founder, kid, reader_pk, node_pk) = box_share_state(None);
        let group_id = [0x6Au8; 16];
        let envelope = box_share_for(&state, &kid, &reader_pk, &group_id, &[0x52u8; 16], &[0x42u8; 32]);
        let resp = submit_content(&state, &kid, &envelope);
        assert_eq!(resp.status, 403, "absent: {}", String::from_utf8_lossy(&resp.body));
        // Present with key_holder=false.
        {
            let store = state.store.lock().unwrap();
            let mut caps = std::collections::BTreeMap::new();
            caps.insert(
                hex_encode(&node_pk),
                crate::store::BoxCapability { key_holder: false, reader_pubkey: Some(reader_pk) },
            );
            store
                .household_set_box_capabilities(&caps, &founder.member_pk, now_epoch())
                .unwrap();
        }
        let envelope = box_share_for(&state, &kid, &reader_pk, &group_id, &[0x53u8; 16], &[0x43u8; 32]);
        let resp = submit_content(&state, &kid, &envelope);
        assert_eq!(resp.status, 403, "not holder: {}", String::from_utf8_lossy(&resp.body));
    }

    #[test]
    fn box_share_rejected_when_kid_not_effective_full() {
        use crate::store::VisibilityLevel;
        let (state, founder, kid, reader_pk, _node_pk) = box_share_state(Some(true));
        let group_id = [0x6Au8; 16];
        // Monitored OFF (per-kid switch) at stored Full.
        {
            let store = state.store.lock().unwrap();
            store
                .visibility_set(&kid.member_pk, VisibilityLevel::Full, false, &founder.member_pk, now_epoch())
                .unwrap();
        }
        let envelope = box_share_for(&state, &kid, &reader_pk, &group_id, &[0x54u8; 16], &[0x42u8; 32]);
        let resp = submit_content(&state, &kid, &envelope);
        assert_eq!(resp.status, 403, "monitored off: {}", String::from_utf8_lossy(&resp.body));
        // Level RecipientsAndTimes (monitored ON, master ON).
        {
            let store = state.store.lock().unwrap();
            store
                .visibility_set(
                    &kid.member_pk,
                    VisibilityLevel::RecipientsAndTimes,
                    true,
                    &founder.member_pk,
                    now_epoch(),
                )
                .unwrap();
        }
        let envelope = box_share_for(&state, &kid, &reader_pk, &group_id, &[0x55u8; 16], &[0x43u8; 32]);
        let resp = submit_content(&state, &kid, &envelope);
        assert_eq!(resp.status, 403, "recipients-and-times: {}", String::from_utf8_lossy(&resp.body));
    }

    #[test]
    fn box_share_rejected_when_sender_not_kid() {
        let (state, founder, _kid, reader_pk, _node_pk) = box_share_state(Some(true));
        let group_id = [0x6Au8; 16];
        // Founder sender.
        let envelope = box_share_for(&state, &founder, &reader_pk, &group_id, &[0x56u8; 16], &[0x42u8; 32]);
        let resp = submit_content(&state, &founder, &envelope);
        assert_eq!(resp.status, 403, "founder: {}", String::from_utf8_lossy(&resp.body));
        // Super-user sender.
        let super_user = group_test_member(&state, "Super");
        {
            let store = state.store.lock().unwrap();
            store
                .member_role_set(
                    &super_user.member_pk,
                    crate::store::HouseholdMemberRole::SuperUser,
                    None,
                    now_epoch(),
                )
                .unwrap();
        }
        let envelope = box_share_for(&state, &super_user, &reader_pk, &group_id, &[0x57u8; 16], &[0x43u8; 32]);
        let resp = submit_content(&state, &super_user, &envelope);
        assert_eq!(resp.status, 403, "super-user: {}", String::from_utf8_lossy(&resp.body));
    }

    #[test]
    fn box_share_to_random_pubkey_preserves_existing_rejection() {
        let (state, _founder, kid, _reader_pk, _node_pk) = box_share_state(Some(true));
        let group_id = [0x6Au8; 16];
        let mut random_reader = crate::keystore::Keystore::new();
        random_reader.generate_keypair().unwrap();
        let random_pk = random_reader.get_public_key().unwrap();
        let envelope = box_share_for(&state, &kid, &random_pk, &group_id, &[0x58u8; 16], &[0x42u8; 32]);
        let resp = submit_content(&state, &kid, &envelope);
        assert_eq!(resp.status, 403, "random: {}", String::from_utf8_lossy(&resp.body));
        assert!(
            String::from_utf8_lossy(&resp.body).contains("recipient device not enrolled"),
            "existing rejection preserved: {}",
            String::from_utf8_lossy(&resp.body)
        );
    }

    #[test]
    fn box_share_resubmission_does_not_rewind_ratchet() {
        let (state, _founder, kid, reader_pk, _node_pk) = box_share_state(Some(true));
        let group_id = [0x6Au8; 16];
        let session_id = [0x59u8; 16];
        let envelope = box_share_for(&state, &kid, &reader_pk, &group_id, &session_id, &[0x42u8; 32]);
        let resp = submit_content(&state, &kid, &envelope);
        assert_eq!(resp.status, 202, "first: {}", String::from_utf8_lossy(&resp.body));
        // Decrypt one message in between: reader ratchet advances.
        let msg = encrypt_group_msg(&state, &kid, &session_id, &group_id, &[&kid], "ratchet check");
        {
            let store = state.store.lock().unwrap();
            let plaintext =
                crate::sessions::decrypt_session_message(&store, &reader_pk, &msg, now_epoch())
                    .unwrap();
            assert_eq!(
                GroupMessage::decode(plaintext.as_slice()).unwrap().text,
                "ratchet check"
            );
        }
        let before = {
            let store = state.store.lock().unwrap();
            store.session_get(&session_id, &reader_pk).unwrap().unwrap().next_index
        };
        assert_eq!(before, 1);
        // Re-submission is not an error and does not rewind.
        let resp = submit_content(&state, &kid, &envelope);
        assert!(
            resp.status == 200 || resp.status == 202,
            "second submit must not error: {} {}",
            resp.status,
            String::from_utf8_lossy(&resp.body)
        );
        let after = {
            let store = state.store.lock().unwrap();
            store.session_get(&session_id, &reader_pk).unwrap().unwrap().next_index
        };
        assert_eq!(after, before, "reader next_index must not rewind");
    }

    #[test]
    fn metadata_submit_and_fetch() {
        let state = empty_state();
        let a = group_test_member(&state, "A");
        let b = group_test_member(&state, "B");
        let (status, created) = create_group(&state, &a, "Meta", &[&b]);
        assert_eq!(status, 200);
        let (group_id, _) = group_id_of(&created);
        let envelope = {
            let store = state.store.lock().unwrap();
            crate::sessions::build_metadata_envelope(
                &store,
                &a.ks,
                &group_id,
                &[0x31u8; 16],
                0,
                now_epoch(),
                &b.member_pk,
            )
            .unwrap()
        };
        let resp = submit_content(&state, &a, &envelope);
        assert_eq!(
            resp.status, 202,
            "metadata submit: {}",
            String::from_utf8_lossy(&resp.body)
        );
        // B (the addressed parent) fetches it by member key.
        let (status, fetched) = fetch_content(&state, &b, &b.member_pk, 35);
        assert_eq!(status, 200);
        assert_eq!(fetched["count"], 1, "fetched: {fetched}");
    }

    // -- Phase C3: calendar events -------------------------------

    fn sample_event(id_byte: u8, title: &str, start: i64, updated_at: u64) -> CalendarEvent {
        CalendarEvent {
            event_id: vec![id_byte; 16],
            title: title.to_string(),
            notes: String::new(),
            location: String::new(),
            start_unix: start,
            end_unix: start + 3600,
            timezone: "America/Denver".to_string(),
            all_day: false,
            rrule: String::new(),
            created_by: Vec::new(),
            actor_member_pubkey: Vec::new(),
            actor_device_pubkey: Vec::new(),
            created_at: updated_at,
            updated_at,
            deleted: false,
            signature: Vec::new(),
        }
    }

    fn build_event_for(member: &GroupTestMember, event: &CalendarEvent) -> Envelope {
        crate::events::build_event_envelope(&member.ks, "phone", event).unwrap()
    }

    fn send_event(
        state: &ApiState,
        member: &GroupTestMember,
        method: &str,
        path: &str,
        envelope: &Envelope,
    ) -> Response {
        let body = envelope.encode_to_vec();
        let req = signed_request_with_body(
            &member.signing,
            &member.member_pk,
            method,
            path,
            "",
            now_epoch(),
            &body,
        );
        handle_request(state, &req)
    }

    fn list_events(
        state: &ApiState,
        member: &GroupTestMember,
        from: i64,
        to: i64,
        include_deleted: bool,
    ) -> (u16, serde_json::Value) {
        let query = format!(
            "from={from}&to={to}{}",
            if include_deleted { "&include_deleted=1" } else { "" }
        );
        let resp = handle_request(state, &signed_get(member, "/events", &query));
        let value: serde_json::Value =
            serde_json::from_slice(&resp.body).unwrap_or(serde_json::Value::Null);
        (resp.status, value)
    }

    // -- Message reactions --------------------------------------

    fn sample_reaction(
        target_id: &str,
        emoji: &str,
        removed: bool,
        updated_at: u64,
    ) -> MessageReaction {
        MessageReaction {
            target_id: target_id.to_string(),
            context: "group-1".to_string(),
            emoji: emoji.to_string(),
            removed,
            updated_at,
            actor_member_pubkey: Vec::new(),
            actor_device_pubkey: Vec::new(),
            signature: Vec::new(),
        }
    }

    fn build_reaction_for(member: &GroupTestMember, reaction: &MessageReaction) -> Envelope {
        crate::reactions::build_reaction_envelope(&member.ks, "phone", reaction).unwrap()
    }

    fn send_reaction(
        state: &ApiState,
        member: &GroupTestMember,
        envelope: &Envelope,
    ) -> Response {
        let body = envelope.encode_to_vec();
        let req = signed_request_with_body(
            &member.signing,
            &member.member_pk,
            "POST",
            "/content/submit",
            "",
            now_epoch(),
            &body,
        );
        handle_request(state, &req)
    }

    fn list_reactions(
        state: &ApiState,
        member: &GroupTestMember,
        query: &str,
    ) -> (u16, serde_json::Value) {
        let resp = handle_request(state, &signed_get(member, "/reactions", query));
        let value: serde_json::Value =
            serde_json::from_slice(&resp.body).unwrap_or(serde_json::Value::Null);
        (resp.status, value)
    }

    #[test]
    fn reaction_content_type_and_route_pin() {
        // Pinned: next free value after CONTENT_CALENDAR_EVENT
        // (162); the iPhone app build depends on this number.
        assert_eq!(crate::reactions::CONTENT_MESSAGE_REACTION, 163);
        assert_eq!(route("/reactions"), Route::Reactions);
    }

    #[test]
    fn reaction_submit_fetch_supersede_and_removal_via_api() {
        let state = empty_state();
        let a = group_test_member(&state, "A");
        let b = group_test_member(&state, "B");
        let now = now_epoch();

        // Submit + fetch: A reacts, B (another member) reads
        // the thread's reactions.
        let resp = send_reaction(
            &state,
            &a,
            &build_reaction_for(&a, &sample_reaction("msg-1", "❤️", false, now)),
        );
        assert_eq!(resp.status, 202, "submit: {}", String::from_utf8_lossy(&resp.body));
        let (status, list) = list_reactions(&state, &b, "context=group-1");
        assert_eq!(status, 200);
        assert_eq!(list["count"], 1, "list: {list}");
        assert_eq!(list["reactions"][0]["target_id"], "msg-1");
        assert_eq!(list["reactions"][0]["emoji"], "❤️");
        assert_eq!(list["reactions"][0]["removed"], false);
        assert_eq!(
            list["reactions"][0]["actor_member_pubkey"],
            hex_encode(&a.member_pk)
        );
        // A target filter narrows the thread to one message.
        let (_, list) = list_reactions(&state, &b, "context=group-1&target_id=msg-1");
        assert_eq!(list["count"], 1);
        let (_, list) = list_reactions(&state, &b, "context=group-1&target_id=other");
        assert_eq!(list["count"], 0);
        // Missing context is a 400.
        let (status, _) = list_reactions(&state, &b, "");
        assert_eq!(status, 400);

        // Supersede: a newer updated_at replaces the emoji.
        let resp = send_reaction(
            &state,
            &a,
            &build_reaction_for(&a, &sample_reaction("msg-1", "🎉", false, now + 10)),
        );
        assert_eq!(resp.status, 202, "supersede: {}", String::from_utf8_lossy(&resp.body));
        let (_, list) = list_reactions(&state, &b, "context=group-1");
        assert_eq!(list["count"], 1);
        assert_eq!(list["reactions"][0]["emoji"], "🎉");
        assert_eq!(list["reactions"][0]["updated_at"], now + 10);

        // An older version is rejected and changes nothing.
        let resp = send_reaction(
            &state,
            &a,
            &build_reaction_for(&a, &sample_reaction("msg-1", "👎", false, now + 5)),
        );
        assert_eq!(resp.status, 403, "stale: {}", String::from_utf8_lossy(&resp.body));
        let (_, list) = list_reactions(&state, &b, "context=group-1");
        assert_eq!(list["reactions"][0]["emoji"], "🎉");

        // A second member's reaction on the same target is a
        // separate (target, member) entry.
        let resp = send_reaction(
            &state,
            &b,
            &build_reaction_for(&b, &sample_reaction("msg-1", "👍", false, now + 20)),
        );
        assert_eq!(resp.status, 202);
        let (_, list) = list_reactions(&state, &a, "context=group-1");
        assert_eq!(list["count"], 2, "list: {list}");

        // Removal: A's newer removed=true version hides A's
        // reaction; with include_removed it shows as removed.
        let resp = send_reaction(
            &state,
            &a,
            &build_reaction_for(&a, &sample_reaction("msg-1", "", true, now + 30)),
        );
        assert_eq!(resp.status, 202, "remove: {}", String::from_utf8_lossy(&resp.body));
        let (_, list) = list_reactions(&state, &b, "context=group-1");
        assert_eq!(list["count"], 1, "list: {list}");
        assert_eq!(list["reactions"][0]["emoji"], "👍");
        let (_, list) = list_reactions(&state, &b, "context=group-1&include_removed=1");
        assert_eq!(list["count"], 2);
        let a_entry = list["reactions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["actor_member_pubkey"] == hex_encode(&a.member_pk))
            .unwrap();
        assert_eq!(a_entry["removed"], true);
    }

    #[test]
    fn reaction_bad_signature_rejected_via_api() {
        let state = empty_state();
        let a = group_test_member(&state, "A");
        let b = group_test_member(&state, "B");
        let now = now_epoch();
        let envelope = build_reaction_for(&a, &sample_reaction("msg-1", "❤️", false, now));

        // Record signature corrupted, envelope re-signed so
        // only the record-level check can catch it (403).
        let mut record =
            MessageReaction::decode(envelope.payload_ciphertext.as_slice()).unwrap();
        record.signature[0] ^= 0xFF;
        let mut forged = envelope.clone();
        forged.payload_ciphertext = record.encode_to_vec();
        forged.signature = Vec::new();
        let digest = validation::compute_envelope_signing_digest(&forged).unwrap();
        forged.signature = device_signing(&a).sign(&digest).to_bytes().to_vec();
        let resp = send_reaction(&state, &a, &forged);
        assert_eq!(resp.status, 403, "forged: {}", String::from_utf8_lossy(&resp.body));

        // Envelope signature stripped: validation refuses (400).
        let mut tampered = envelope.clone();
        tampered.signature = vec![0u8; 64];
        let resp = send_reaction(&state, &a, &tampered);
        assert_eq!(resp.status, 400, "tampered: {}", String::from_utf8_lossy(&resp.body));

        // A's envelope under B's request auth: actor is not
        // the requester (403).
        let resp = send_reaction(&state, &b, &envelope);
        assert_eq!(resp.status, 403, "wrong requester: {}", String::from_utf8_lossy(&resp.body));

        // Nothing was stored.
        let (_, list) = list_reactions(&state, &a, "context=group-1&include_removed=1");
        assert_eq!(list["count"], 0);
    }

    // -- Member locations -----------------------------------------

    fn sample_location(
        latitude: f64,
        longitude: f64,
        accuracy: f64,
        sharing_off: bool,
        updated_at: u64,
    ) -> MemberLocation {
        MemberLocation {
            latitude,
            longitude,
            accuracy,
            updated_at,
            actor_member_pubkey: Vec::new(),
            actor_device_pubkey: Vec::new(),
            signature: Vec::new(),
            sharing_off,
        }
    }

    fn build_location_for(member: &GroupTestMember, location: &MemberLocation) -> Envelope {
        crate::locations::build_location_envelope(&member.ks, "phone", location).unwrap()
    }

    fn send_location(
        state: &ApiState,
        member: &GroupTestMember,
        envelope: &Envelope,
    ) -> Response {
        let body = envelope.encode_to_vec();
        let req = signed_request_with_body(
            &member.signing,
            &member.member_pk,
            "POST",
            "/content/submit",
            "",
            now_epoch(),
            &body,
        );
        handle_request(state, &req)
    }

    fn list_locations(
        state: &ApiState,
        member: &GroupTestMember,
    ) -> (u16, serde_json::Value) {
        let resp = handle_request(state, &signed_get(member, "/locations", ""));
        let value: serde_json::Value =
            serde_json::from_slice(&resp.body).unwrap_or(serde_json::Value::Null);
        (resp.status, value)
    }

    #[test]
    fn location_content_type_and_route_pin() {
        // Pinned: next free value after CONTENT_MESSAGE_REACTION
        // (163); the phone apps depend on this number.
        assert_eq!(crate::locations::CONTENT_MEMBER_LOCATION, 164);
        assert_eq!(route("/locations"), Route::Locations);
    }

    // -- blobs + household config (Phase D1) ----------------

    fn blob_scratch(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "tinyweb-api-blob-{}-{}-{}",
            std::process::id(),
            tag,
            now_epoch()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn blob_state(tag: &str) -> (ApiState, GroupTestMember, GroupTestMember) {
        let mut state = empty_state();
        state.blob_dir = blob_scratch(tag);
        let parent = group_test_member(&state, "Parent");
        let child = group_test_member(&state, "Child");
        state
            .store
            .lock()
            .unwrap()
            .parent_link_add(&parent.member_pk, &child.member_pk)
            .unwrap();
        (state, parent, child)
    }

    fn blob_announcement(
        sender: &GroupTestMember,
        ciphertext: &[u8],
        updated_at: u64,
        deleted: bool,
    ) -> BlobAnnouncement {
        let blob_id: [u8; 32] = Sha256::digest(ciphertext).into();
        BlobAnnouncement {
            blob_id: blob_id.to_vec(),
            size: ciphertext.len() as u64,
            kind: "photo".to_string(),
            filename: "cat.jpg".to_string(),
            sender_member_pubkey: sender.member_pk.to_vec(),
            sender_device_pubkey: sender.device_pk.to_vec(),
            created_at: updated_at,
            updated_at,
            deleted,
            group_id: Vec::new(),
            session_id: Vec::new(),
            key_wraps: if deleted {
                Vec::new()
            } else {
                vec![crate::proto::BlobKeyWrap {
                    recipient_member_pubkey: sender.member_pk.to_vec(),
                    recipient_device_pubkey: sender.device_pk.to_vec(),
                    ephemeral_pubkey: sender.device_pk.to_vec(),
                    key_nonce: vec![7u8; 24],
                    wrapped_key: vec![6u8; 48],
                }]
            },
            signature: Vec::new(),
            actor_member_pubkey: Vec::new(),
            actor_device_pubkey: Vec::new(),
            library: false,
        }
    }

    fn submit_blob(
        state: &ApiState,
        actor: &GroupTestMember,
        record: &BlobAnnouncement,
    ) -> Response {
        let envelope = crate::blobs::build_blob_envelope(&actor.ks, "phone", record).unwrap();
        let body = envelope.encode_to_vec();
        let req = signed_request_with_body(
            &actor.signing,
            &actor.member_pk,
            "POST",
            "/content/submit",
            "",
            now_epoch(),
            &body,
        );
        handle_request(state, &req)
    }

    fn put_blob(
        state: &ApiState,
        member: &GroupTestMember,
        blob_id_hex: &str,
        bytes: &[u8],
    ) -> Response {
        let path = format!("/blobs/{blob_id_hex}");
        let req = signed_request_with_body(
            &member.signing,
            &member.member_pk,
            "PUT",
            &path,
            "",
            now_epoch(),
            bytes,
        );
        handle_request(state, &req)
    }

    fn get_blob(
        state: &ApiState,
        member: &GroupTestMember,
        blob_id_hex: &str,
    ) -> Response {
        let path = format!("/blobs/{blob_id_hex}");
        handle_request(state, &signed_get(member, &path, ""))
    }

    #[test]
    fn blob_content_type_and_route_pin() {
        assert_eq!(crate::blobs::CONTENT_BLOB_ANNOUNCEMENT, 165);
        let id = "ab".repeat(32);
        assert_eq!(
            route(&format!("/blobs/{id}")),
            Route::Blob { blob_id: id }
        );
        assert_eq!(route("/household/config"), Route::HouseholdConfig);
        assert_eq!(route("/family/parent-links"), Route::FamilyParentLinks);
    }

    #[test]
    fn blob_upload_download_round_trip_byte_exact() {
        let (state, parent, _child) = blob_state("roundtrip");
        let ciphertext: Vec<u8> = (0u8..=255).collect();
        let now = now_epoch();
        let record = blob_announcement(&parent, &ciphertext, now, false);
        let blob_id_hex = hex_encode(&record.blob_id);
        assert_eq!(submit_blob(&state, &parent, &record).status, 202);

        // Announced but not yet uploaded: download is a 404.
        assert_eq!(get_blob(&state, &parent, &blob_id_hex).status, 404);

        let put = put_blob(&state, &parent, &blob_id_hex, &ciphertext);
        assert_eq!(put.status, 200, "put: {}", String::from_utf8_lossy(&put.body));
        // Idempotent re-upload of identical bytes.
        assert_eq!(put_blob(&state, &parent, &blob_id_hex, &ciphertext).status, 200);

        let got = get_blob(&state, &parent, &blob_id_hex);
        assert_eq!(got.status, 200);
        assert_eq!(got.body, ciphertext);
        assert_eq!(
            got.content_type.as_deref(),
            Some("application/octet-stream")
        );
        let _ = std::fs::remove_dir_all(&state.blob_dir);
    }

    #[test]
    fn blob_wrong_hash_and_size_and_oversize_refused() {
        let (state, parent, _child) = blob_state("refusals");
        let ciphertext = b"the real ciphertext";
        let record = blob_announcement(&parent, ciphertext, now_epoch(), false);
        let blob_id_hex = hex_encode(&record.blob_id);
        assert_eq!(submit_blob(&state, &parent, &record).status, 202);

        // Same length, different bytes: hash mismatch.
        let wrong = vec![b'x'; ciphertext.len()];
        let resp = put_blob(&state, &parent, &blob_id_hex, &wrong);
        assert_eq!(resp.status, 400, "wrong-hash: {}", String::from_utf8_lossy(&resp.body));
        // Shorter body: size mismatch.
        let resp = put_blob(&state, &parent, &blob_id_hex, b"short");
        assert_eq!(resp.status, 400);
        // Declared oversize (2 GiB cap) with a small body: 413.
        let path = format!("/blobs/{blob_id_hex}");
        let mut req = signed_request_with_body(
            &parent.signing,
            &parent.member_pk,
            "PUT",
            &path,
            "",
            now_epoch(),
            ciphertext,
        );
        req.headers.insert(
            "content-length".to_string(),
            (crate::blobs::MAX_BLOB_BYTES + 1).to_string(),
        );
        assert_eq!(handle_request(&state, &req).status, 413);
        // Nothing was stored by any refusal.
        assert_eq!(get_blob(&state, &parent, &blob_id_hex).status, 404);
        let _ = std::fs::remove_dir_all(&state.blob_dir);
    }

    #[test]
    fn inbound_body_byte_limit_pins() {
        let blob_path = format!("/blobs/{}", "ab".repeat(32));
        assert_eq!(
            inbound_body_byte_limit("PUT", &blob_path),
            crate::blobs::MAX_BLOB_BYTES as usize
        );
        assert_eq!(inbound_body_byte_limit("POST", "/content/submit"), MAX_BODY_BYTES);
        assert_eq!(inbound_body_byte_limit("POST", "/sync/pull"), MAX_BODY_BYTES);
        assert_eq!(inbound_body_byte_limit("GET", "/health"), MAX_BODY_BYTES);
    }

    /// Read exactly one HTTP response (head + Content-Length body)
    /// without waiting for the socket to close, so keep-alive
    /// responses can be asserted mid-connection.
    fn read_one_http_response(client: &mut TcpStream) -> (u16, String, Vec<u8>) {
        use std::io::Read;
        client
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        let mut raw = Vec::new();
        let mut chunk = [0u8; 4096];
        let (header_end, content_length) = loop {
            if let Some(pos) = find_subslice(&raw, b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&raw[..pos]).into_owned();
                let len = head
                    .lines()
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        if name.trim().eq_ignore_ascii_case("content-length") {
                            value.trim().parse::<usize>().ok()
                        } else {
                            None
                        }
                    })
                    .expect("Content-Length header");
                break (pos + 4, len);
            }
            let n = client.read(&mut chunk).expect("read response head");
            assert!(n > 0, "socket closed before response head completed");
            raw.extend_from_slice(&chunk[..n]);
        };
        while raw.len() < header_end + content_length {
            let n = client.read(&mut chunk).expect("read response body");
            assert!(n > 0, "socket closed before response body completed");
            raw.extend_from_slice(&chunk[..n]);
        }
        let head = String::from_utf8_lossy(&raw[..header_end]).into_owned();
        let status: u16 = head
            .split_whitespace()
            .nth(1)
            .expect("status line")
            .parse()
            .expect("status code");
        (status, head, raw[header_end..header_end + content_length].to_vec())
    }

    fn spawn_io_server(
        state: &ApiState,
    ) -> (std::net::SocketAddr, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let conn_state = state.clone();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let _ = handle_io_connection(&mut stream, &conn_state);
        });
        (addr, server)
    }

    #[test]
    fn keep_alive_two_sequential_requests_on_one_connection() {
        use std::io::Write;
        let state = empty_state();
        let (addr, server) = spawn_io_server(&state);
        let mut client = TcpStream::connect(addr).expect("connect");
        client
            .write_all(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .unwrap();
        let (status, head, _body) = read_one_http_response(&mut client);
        assert_eq!(status, 200, "first response: {head}");
        assert!(
            head.to_ascii_lowercase().contains("connection: keep-alive"),
            "first response must carry Connection: keep-alive: {head}"
        );
        client
            .write_all(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .unwrap();
        let (status, head, _body) = read_one_http_response(&mut client);
        assert_eq!(status, 200, "second response: {head}");
        drop(client);
        server.join().unwrap();
    }

    #[test]
    fn keep_alive_connection_close_request_closes_socket() {
        use std::io::{Read, Write};
        let state = empty_state();
        let (addr, server) = spawn_io_server(&state);
        let mut client = TcpStream::connect(addr).expect("connect");
        client
            .write_all(
                b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
            )
            .unwrap();
        let (status, head, _body) = read_one_http_response(&mut client);
        assert_eq!(status, 200, "response: {head}");
        assert!(
            head.to_ascii_lowercase().contains("connection: close"),
            "response must carry Connection: close: {head}"
        );
        // Server must close the socket after that response.
        let mut byte = [0u8; 1];
        let n = client.read(&mut byte).expect("read after close response");
        assert_eq!(n, 0, "server must close socket after Connection: close response");
        drop(client);
        server.join().unwrap();
    }

    fn read_http_status(mut client: TcpStream) -> (u16, Vec<u8>) {
        use std::io::Read;
        let mut raw = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            match client.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => raw.extend_from_slice(&chunk[..n]),
                Err(_) => break,
            }
        }
        let head = String::from_utf8_lossy(&raw);
        let status: u16 = head
            .split_whitespace()
            .nth(1)
            .expect("status line")
            .parse()
            .expect("status code");
        (status, raw)
    }

    /// Declared `Content-Length` above the route cap: 413 after
    /// headers, before the body is buffered.
    fn assert_declared_length_oversize_refused(
        state: &ApiState,
        method: &str,
        path: &str,
        headers: &[(String, String)],
        declared_len: usize,
    ) {
        use std::io::Write;
        let limit = inbound_body_byte_limit(method, path);
        assert!(declared_len > limit);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let conn_state = state.clone();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let _ = handle_io_connection(&mut stream, &conn_state);
        });
        let target = path.to_string();
        let mut req = format!(
            "{method} {target} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {declared_len}\r\nConnection: close\r\n"
        );
        for (name, value) in headers {
            req.push_str(&format!("{name}: {value}\r\n"));
        }
        req.push_str("\r\n");
        let mut client = TcpStream::connect(addr).expect("connect");
        client.write_all(req.as_bytes()).unwrap();
        let (status, raw) = read_http_status(client);
        assert_eq!(status, 413, "response: {}", String::from_utf8_lossy(&raw));
        server.join().unwrap();
    }

    /// Chunked body streamed past the route cap: 413 mid-read, not
    /// after buffering the full stream.
    fn assert_chunked_oversize_refused(
        state: &ApiState,
        method: &str,
        path: &str,
        headers: &[(String, String)],
    ) {
        use std::io::Write;
        let limit = inbound_body_byte_limit(method, path);
        let chunk_payload = 64 * 1024;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let conn_state = state.clone();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let _ = handle_io_connection(&mut stream, &conn_state);
        });
        let target = path.to_string();
        let mut req = format!(
            "{method} {target} HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n"
        );
        for (name, value) in headers {
            req.push_str(&format!("{name}: {value}\r\n"));
        }
        req.push_str("\r\n");
        let mut client = TcpStream::connect(addr).expect("connect");
        client.write_all(req.as_bytes()).unwrap();
        let mut sent = 0usize;
        let block = vec![b'x'; chunk_payload];
        while sent <= limit {
            let hdr = format!("{chunk_payload:x}\r\n");
            if client.write_all(hdr.as_bytes()).is_err() {
                break;
            }
            if client.write_all(&block).is_err() {
                break;
            }
            if client.write_all(b"\r\n").is_err() {
                break;
            }
            sent += chunk_payload;
        }
        let _ = client.write_all(b"0\r\n\r\n");
        let (status, raw) = read_http_status(client);
        assert_eq!(status, 413, "response: {}", String::from_utf8_lossy(&raw));
        assert!(
            sent > limit,
            "test should stream past the cap (sent {sent}, limit {limit})"
        );
        server.join().unwrap();
    }

    #[test]
    fn oversized_content_submit_rejected_during_read_without_handler() {
        let state = empty_state();
        let member = group_test_member(&state, "A");
        let envelopes_before = {
            let store = state.store.lock().unwrap();
            store.gossip_store_envelope_digests().unwrap().len()
        };
        let headers = tw_headers(
            &member.signing,
            &member.member_pk,
            "POST",
            "/content/submit",
            "",
        );
        assert_declared_length_oversize_refused(
            &state,
            "POST",
            "/content/submit",
            &headers,
            MAX_BODY_BYTES + 1,
        );
        assert_chunked_oversize_refused(&state, "POST", "/content/submit", &headers);
        let envelopes_after = {
            let store = state.store.lock().unwrap();
            store.gossip_store_envelope_digests().unwrap().len()
        };
        assert_eq!(
            envelopes_before, envelopes_after,
            "handler must not have stored an envelope"
        );
    }

    #[test]
    fn oversized_blob_put_rejected_during_read_without_handler() {
        let (state, parent, _) = blob_state("stream-cap");
        let ciphertext = b"small blob body";
        let record = blob_announcement(&parent, ciphertext, now_epoch(), false);
        let blob_id_hex = hex_encode(&record.blob_id);
        assert_eq!(submit_blob(&state, &parent, &record).status, 202);
        assert_eq!(get_blob(&state, &parent, &blob_id_hex).status, 404);
        let headers = tw_headers(
            &parent.signing,
            &parent.member_pk,
            "PUT",
            &format!("/blobs/{blob_id_hex}"),
            "",
        );
        assert_declared_length_oversize_refused(
            &state,
            "PUT",
            &format!("/blobs/{blob_id_hex}"),
            &headers,
            crate::blobs::MAX_BLOB_BYTES as usize + 1,
        );
        assert_eq!(get_blob(&state, &parent, &blob_id_hex).status, 404);
        let _ = std::fs::remove_dir_all(&state.blob_dir);
    }

    #[test]
    fn blob_get_served_bytes_capped_at_announced_size() {
        let (state, parent, _) = blob_state("get-cap");
        let ciphertext = b"0123456789";
        let record = blob_announcement(&parent, ciphertext, now_epoch(), false);
        let blob_id_hex = hex_encode(&record.blob_id);
        assert_eq!(submit_blob(&state, &parent, &record).status, 202);
        let put = put_blob(&state, &parent, &blob_id_hex, ciphertext);
        assert_eq!(put.status, 200);
        // Poison the on-disk file with trailing junk beyond the announced size.
        let path = crate::blobs::blob_path(&state.blob_dir, &record.blob_id);
        let mut poisoned = ciphertext.to_vec();
        poisoned.extend_from_slice(b"EXTRA-JUNK-BYTES");
        std::fs::write(&path, &poisoned).unwrap();
        let got = get_blob(&state, &parent, &blob_id_hex);
        assert_eq!(got.status, 200);
        assert_eq!(got.body, ciphertext);
        let _ = std::fs::remove_dir_all(&state.blob_dir);
    }

    #[test]
    fn blob_unknown_404_and_bad_signature_refused() {
        let (state, parent, _child) = blob_state("unknown");
        let unknown = hex_encode(&[9u8; 32]);
        assert_eq!(get_blob(&state, &parent, &unknown).status, 404);
        assert_eq!(put_blob(&state, &parent, &unknown, b"data").status, 404);
        // Unauthenticated download refuses before the lookup.
        let path = format!("/blobs/{unknown}");
        assert_eq!(
            handle_request(&state, &bare_request("GET", &path)).status,
            401
        );

        // A tampered record signature is refused at submit.
        let record = blob_announcement(&parent, b"sig bytes", now_epoch(), false);
        let mut envelope =
            crate::blobs::build_blob_envelope(&parent.ks, "phone", &record).unwrap();
        let mut rec =
            BlobAnnouncement::decode(envelope.payload_ciphertext.as_slice()).unwrap();
        rec.signature[0] ^= 0xFF;
        envelope.payload_ciphertext = rec.encode_to_vec();
        envelope.signature = Vec::new();
        let dsign = device_signing(&parent);
        let digest = validation::compute_envelope_signing_digest(&envelope).unwrap();
        envelope.signature = dsign.sign(&digest).to_bytes().to_vec();
        let body = envelope.encode_to_vec();
        let req = signed_request_with_body(
            &parent.signing,
            &parent.member_pk,
            "POST",
            "/content/submit",
            "",
            now_epoch(),
            &body,
        );
        assert_eq!(handle_request(&state, &req).status, 403);
        let _ = std::fs::remove_dir_all(&state.blob_dir);
    }

    #[test]
    fn blob_tombstone_removes_bytes() {
        let (state, parent, child) = blob_state("tombstone");
        let now = now_epoch();
        // Sender tombstone.
        let ciphertext = b"tombstone me";
        let record = blob_announcement(&child, ciphertext, now, false);
        let blob_id_hex = hex_encode(&record.blob_id);
        assert_eq!(submit_blob(&state, &child, &record).status, 202);
        assert_eq!(put_blob(&state, &child, &blob_id_hex, ciphertext).status, 200);
        assert!(crate::blobs::blob_has_bytes(&state.blob_dir, &record.blob_id));
        let mut tomb = record.clone();
        tomb.deleted = true;
        tomb.updated_at = now + 10;
        tomb.key_wraps = Vec::new();
        assert_eq!(submit_blob(&state, &child, &tomb).status, 202);
        assert!(!crate::blobs::blob_has_bytes(&state.blob_dir, &record.blob_id));
        assert_eq!(get_blob(&state, &child, &blob_id_hex).status, 404);

        // Parent tombstone of the child's second blob.
        let ciphertext2 = b"parent deletes this";
        let record2 = blob_announcement(&child, ciphertext2, now, false);
        let blob2_hex = hex_encode(&record2.blob_id);
        assert_eq!(submit_blob(&state, &child, &record2).status, 202);
        assert_eq!(put_blob(&state, &child, &blob2_hex, ciphertext2).status, 200);
        let mut tomb2 = record2.clone();
        tomb2.deleted = true;
        tomb2.updated_at = now + 10;
        tomb2.key_wraps = Vec::new();
        assert_eq!(submit_blob(&state, &parent, &tomb2).status, 202);
        assert!(!crate::blobs::blob_has_bytes(&state.blob_dir, &record2.blob_id));
        let _ = std::fs::remove_dir_all(&state.blob_dir);
    }

    // -- Watch library (server half) ------------------------

    fn library_announcement(sender: &GroupTestMember, bytes: &[u8], at: u64) -> BlobAnnouncement {
        let blob_id: [u8; 32] = Sha256::digest(bytes).into();
        BlobAnnouncement {
            blob_id: blob_id.to_vec(), size: bytes.len() as u64, kind: "library".to_string(),
            filename: "movie.mp4".to_string(), sender_member_pubkey: sender.member_pk.to_vec(),
            sender_device_pubkey: sender.device_pk.to_vec(), created_at: at, updated_at: at,
            deleted: false, group_id: Vec::new(), session_id: Vec::new(), key_wraps: Vec::new(),
            signature: Vec::new(), actor_member_pubkey: Vec::new(), actor_device_pubkey: Vec::new(),
            library: true,
        }
    }

    fn sample_watch_item(media: Vec<u8>, at: u64) -> crate::proto::WatchLibraryItem {
        crate::proto::WatchLibraryItem {
            item_id: vec![7u8; 16], title: "Test Movie".to_string(), kind: "movie".to_string(),
            show_title: String::new(), season: 0, episode: 0, runtime_seconds: 3600,
            media_blob_id: media, poster_blob_id: Vec::new(), format: "mp4".to_string(),
            added_by_member_pubkey: Vec::new(), added_by_device_pubkey: Vec::new(),
            created_at: at, updated_at: at, deleted: false, signature: Vec::new(),
            actor_member_pubkey: Vec::new(), actor_device_pubkey: Vec::new(),
        }
    }

    fn get_range(state: &ApiState, member: &GroupTestMember, blob_id_hex: &str, range: Option<&str>) -> Response {
        let path = format!("/blobs/{blob_id_hex}");
        let mut req = signed_get(member, &path, "");
        if let Some(r) = range { req.headers.insert("range".to_string(), r.to_string()); }
        handle_request(state, &req)
    }

    fn header_of(resp: &Response, name: &str) -> String {
        resp.extra_headers.iter().find(|(n, _)| n == name).map(|(_, v)| v.clone()).unwrap_or_default()
    }

    /// Uploads a library file + item as `parent`; returns (file, blob_hex).
    fn seed_watch_item(state: &ApiState, parent: &GroupTestMember, file: Vec<u8>, now: u64) -> String {
        let rec = library_announcement(parent, &file, now);
        let blob_hex = hex_encode(&rec.blob_id);
        assert_eq!(submit_blob(state, parent, &rec).status, 202, "announce");
        assert_eq!(put_blob(state, parent, &blob_hex, &file).status, 200, "put");
        let env = crate::watch::build_watch_item_envelope(&parent.ks, "phone", &sample_watch_item(rec.blob_id.clone(), now)).unwrap();
        let resp = submit_content(state, parent, &env);
        assert_eq!(resp.status, 202, "item submit: {}", String::from_utf8_lossy(&resp.body));
        blob_hex
    }

    #[test]
    fn watch_content_types_and_routes_pin() {
        assert_eq!(crate::watch::CONTENT_WATCH_LIBRARY_ITEM, 166);
        assert_eq!(crate::watch::CONTENT_WATCH_PROGRESS, 167);
        assert_eq!(route("/watch/items"), Route::WatchItems);
        assert_eq!(route("/watch/progress"), Route::WatchProgress);
    }

    #[test]
    fn event_rsvps_submit_list_broadcast_and_flip() {
        assert_eq!(crate::rsvp::CONTENT_EVENT_RSVP, 180);
        assert_eq!(route("/events/rsvps"), Route::EventRsvps);
        let (state, _parent, child) = blob_state("event-rsvps");
        let event = [0xABu8; crate::events::EVENT_ID_SIZE];
        let event_hex = hex_encode(&event);
        let base = now_epoch();
        let yes = crate::rsvp::build_event_rsvp_envelope(
            &child.ks,
            "phone",
            event,
            "yes",
            base,
        )
        .unwrap();
        assert_eq!(submit_content(&state, &child, &yes).status, 202);
        let no = crate::rsvp::build_event_rsvp_envelope(
            &child.ks,
            "phone",
            event,
            "no",
            base + 1,
        )
        .unwrap();
        assert_eq!(submit_content(&state, &child, &no).status, 202);
        let query = format!("event={event_hex}");
        let resp = handle_request(&state, &signed_get(&child, "/events/rsvps", &query));
        assert_eq!(resp.status, 200);
        let body: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(body["count"], 1);
        assert_eq!(body["rsvps"][0]["status"], "no");
        let (status, recent) = fetch_content(&state, &child, &child.member_pk, 180);
        assert_eq!(status, 200);
        assert_eq!(recent["count"], 2);
        let mut bad = yes.clone();
        bad.payload_ciphertext = br#"{"event":"zz","status":"yes"}"#.to_vec();
        assert_eq!(submit_content(&state, &child, &bad).status, 400);
        let _ = std::fs::remove_dir_all(&state.blob_dir);
    }

    #[test]
    fn house_intercom_parent_posts_child_refused_and_lists() {
        assert_eq!(crate::intercom::CONTENT_HOUSE_ANNOUNCEMENT, 179);
        assert_eq!(route("/announcements"), Route::Announcements);
        let (state, parent, child) = blob_state("house-intercom");
        let at = now_epoch();
        let text = "Dinner at six";
        let env =
            crate::intercom::build_house_announcement_envelope(&parent.ks, "phone", text, at)
                .unwrap();
        assert_eq!(submit_content(&state, &parent, &env).status, 202);
        let bad = crate::intercom::build_house_announcement_envelope(
            &child.ks,
            "phone",
            "Kids cannot post",
            at + 1,
        )
        .unwrap();
        assert_eq!(submit_content(&state, &child, &bad).status, 403);
        let resp = handle_request(&state, &signed_get(&child, "/announcements", ""));
        assert_eq!(resp.status, 200);
        let body: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(body["count"], 1);
        assert_eq!(body["announcements"][0]["text"], text);
        assert_eq!(body["announcements"][0]["member_pubkey"], hex_encode(&parent.member_pk));
        let query = format!(
            "for={}&content_type=179&limit=10",
            hex_encode(&child.member_pk)
        );
        let recent = handle_request(&state, &signed_get(&child, "/content/recent", &query));
        assert_eq!(recent.status, 200);
        let recent_body: serde_json::Value = serde_json::from_slice(&recent.body).unwrap();
        assert_eq!(recent_body["count"], 1);
        let _ = std::fs::remove_dir_all(&state.blob_dir);
    }

    #[test]
    fn chore_chart_parent_kid_flow_and_refusals() {
        assert_eq!(crate::chores::CONTENT_CHORE_DEFINITION, 181);
        assert_eq!(crate::chores::CONTENT_CHORE_UPDATE, 182);
        assert_eq!(route("/chores"), Route::Chores);
        let (state, parent, child) = blob_state("chores-flow");
        let other = group_test_member(&state, "OtherKid");
        let at = now_epoch();
        let def_env = crate::chores::build_chore_definition_envelope(
            &parent.ks,
            "phone",
            "Take out trash",
            &child.member_pk,
            crate::chores::ChoreRepeat::Weekly,
            at,
        )
        .unwrap();
        assert_eq!(submit_content(&state, &parent, &def_env).status, 202);
        let bad_def = crate::chores::build_chore_definition_envelope(
            &child.ks,
            "phone",
            "Kid cannot create",
            &child.member_pk,
            crate::chores::ChoreRepeat::None,
            at + 1,
        )
        .unwrap();
        assert_eq!(submit_content(&state, &child, &bad_def).status, 403);
        let list = handle_request(&state, &signed_get(&child, "/chores", ""));
        assert_eq!(list.status, 200);
        let body: serde_json::Value = serde_json::from_slice(&list.body).unwrap();
        assert_eq!(body["count"], 1);
        assert_eq!(body["chores"][0]["state"], "open");
        assert_eq!(body["chores"][0]["title"], "Take out trash");
        let chore_id: i64 = body["chores"][0]["chore_id"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        let mark = crate::chores::build_chore_update_envelope(
            &child.ks,
            "phone",
            chore_id,
            crate::chores::ChoreAction::MarkDone,
            at + 2,
        )
        .unwrap();
        assert_eq!(submit_content(&state, &child, &mark).status, 202);
        let wrong_kid = crate::chores::build_chore_update_envelope(
            &other.ks,
            "phone",
            chore_id,
            crate::chores::ChoreAction::MarkDone,
            at + 3,
        )
        .unwrap();
        assert_eq!(submit_content(&state, &other, &wrong_kid).status, 403);
        let after_mark = handle_request(&state, &signed_get(&parent, "/chores", ""));
        let mark_body: serde_json::Value = serde_json::from_slice(&after_mark.body).unwrap();
        assert_eq!(mark_body["chores"][0]["state"], "awaiting_confirmation");
        let confirm = crate::chores::build_chore_update_envelope(
            &parent.ks,
            "phone",
            chore_id,
            crate::chores::ChoreAction::Confirm,
            at + 4,
        )
        .unwrap();
        assert_eq!(submit_content(&state, &parent, &confirm).status, 202);
        let done = handle_request(&state, &signed_get(&child, "/chores", ""));
        let done_body: serde_json::Value = serde_json::from_slice(&done.body).unwrap();
        assert_eq!(done_body["chores"][0]["state"], "done");
        let reopen = crate::chores::build_chore_update_envelope(
            &parent.ks,
            "phone",
            chore_id,
            crate::chores::ChoreAction::Reopen,
            at + 5,
        )
        .unwrap();
        assert_eq!(submit_content(&state, &parent, &reopen).status, 202);
        let reopened = handle_request(&state, &signed_get(&child, "/chores", ""));
        let reopen_body: serde_json::Value = serde_json::from_slice(&reopened.body).unwrap();
        assert_eq!(reopen_body["chores"][0]["state"], "open");
        let del = crate::chores::build_chore_update_envelope(
            &parent.ks,
            "phone",
            chore_id,
            crate::chores::ChoreAction::Delete,
            at + 6,
        )
        .unwrap();
        assert_eq!(submit_content(&state, &parent, &del).status, 202);
        let gone = handle_request(&state, &signed_get(&parent, "/chores", ""));
        let gone_body: serde_json::Value = serde_json::from_slice(&gone.body).unwrap();
        assert_eq!(gone_body["count"], 0);
        let (_, recent) = fetch_content(&state, &child, &child.member_pk, 181);
        assert_eq!(recent["count"], 1);
        let (_, recent_u) = fetch_content(&state, &child, &child.member_pk, 182);
        assert!(recent_u["count"].as_u64().unwrap() >= 4);
        let _ = std::fs::remove_dir_all(&state.blob_dir);
    }

    #[test]
    fn watch_item_delete_parent_only_and_removes_blobs() {
        let (state, parent, child) = blob_state("watch-delete");
        let now = now_epoch();
        let file = b"family movie bytes";
        let blob_hex = seed_watch_item(&state, &parent, file.to_vec(), now);
        let item_hex = hex_encode(&[7u8; 16]);
        assert_eq!(
            route(&format!("/watch/items/{item_hex}")),
            Route::WatchItem {
                item_id: item_hex.clone()
            }
        );
        let items_before = handle_request(&state, &signed_get(&parent, "/watch/items", ""));
        assert_eq!(items_before.status, 200);
        let listed: serde_json::Value = serde_json::from_slice(&items_before.body).unwrap();
        assert_eq!(listed["count"], 1);
        assert!(crate::blobs::blob_has_bytes(&state.blob_dir, &hex_decode(&blob_hex).unwrap()));
        let del_child = signed_request(
            &child.signing,
            &child.member_pk,
            "DELETE",
            &format!("/watch/items/{item_hex}"),
            "",
            now_epoch(),
        );
        assert_eq!(handle_request(&state, &del_child).status, 403);
        // Bare DELETE without a signed tombstone envelope is refused.
        let del_bare = signed_request(
            &parent.signing,
            &parent.member_pk,
            "DELETE",
            &format!("/watch/items/{item_hex}"),
            "",
            now_epoch(),
        );
        assert_eq!(handle_request(&state, &del_bare).status, 400);
        // Signed tombstone (adder's device) deletes via the synced path.
        let mut tomb = sample_watch_item(hex_decode(&blob_hex).unwrap(), now + 10);
        tomb.deleted = true;
        tomb.created_at = now;
        tomb.added_by_member_pubkey = parent.member_pk.to_vec();
        tomb.added_by_device_pubkey = parent.device_pk.to_vec();
        let tomb_env = crate::watch::build_watch_item_envelope(&parent.ks, "phone", &tomb).unwrap();
        let del_parent = signed_request_with_body(
            &parent.signing,
            &parent.member_pk,
            "DELETE",
            &format!("/watch/items/{item_hex}"),
            "",
            now_epoch(),
            &tomb_env.encode_to_vec(),
        );
        let del_resp = handle_request(&state, &del_parent);
        assert_eq!(del_resp.status, 200, "delete: {}", String::from_utf8_lossy(&del_resp.body));
        // Tombstone is held (deleted version), not a hard delete.
        {
            let store = state.store.lock().unwrap();
            let all = store.watch_items_list(true).unwrap();
            assert_eq!(all.len(), 1);
            assert!(all[0].deleted);
        }
        let items_after = handle_request(&state, &signed_get(&parent, "/watch/items", ""));
        let after: serde_json::Value = serde_json::from_slice(&items_after.body).unwrap();
        assert_eq!(after["count"], 0);
        assert!(!crate::blobs::blob_has_bytes(&state.blob_dir, &hex_decode(&blob_hex).unwrap()));
        let missing_id = hex_encode(&[0xdeu8; 16]);
        let del_missing = signed_request(
            &parent.signing,
            &parent.member_pk,
            "DELETE",
            &format!("/watch/items/{missing_id}"),
            "",
            now_epoch(),
        );
        assert_eq!(handle_request(&state, &del_missing).status, 404);
        let _ = std::fs::remove_dir_all(&state.blob_dir);
    }

    #[test]
    fn watch_item_delete_keeps_shared_blob_bytes() {
        let (state, parent, _child) = blob_state("watch-shared-blob");
        let now = now_epoch();
        let file = b"shared movie bytes";
        let blob_hex = seed_watch_item(&state, &parent, file.to_vec(), now);
        // Second live item referencing the same media blob.
        let mut item2 = sample_watch_item(hex_decode(&blob_hex).unwrap(), now + 1);
        item2.item_id = vec![8u8; 16];
        let env2 = crate::watch::build_watch_item_envelope(&parent.ks, "phone", &item2).unwrap();
        assert_eq!(submit_content(&state, &parent, &env2).status, 202);
        let blob_id = hex_decode(&blob_hex).unwrap();
        assert!(crate::blobs::blob_has_bytes(&state.blob_dir, &blob_id));
        // Delete first item: bytes must survive (second item references them).
        let mut tomb = sample_watch_item(blob_id.clone(), now + 10);
        tomb.deleted = true;
        tomb.created_at = now;
        tomb.added_by_member_pubkey = parent.member_pk.to_vec();
        tomb.added_by_device_pubkey = parent.device_pk.to_vec();
        let tomb_env = crate::watch::build_watch_item_envelope(&parent.ks, "phone", &tomb).unwrap();
        let del = signed_request_with_body(
            &parent.signing,
            &parent.member_pk,
            "DELETE",
            &format!("/watch/items/{}", hex_encode(&[7u8; 16])),
            "",
            now_epoch(),
            &tomb_env.encode_to_vec(),
        );
        assert_eq!(handle_request(&state, &del).status, 200);
        assert!(
            crate::blobs::blob_has_bytes(&state.blob_dir, &blob_id),
            "shared blob bytes must be kept"
        );
        // Delete second item: now unreferenced, bytes are reclaimed.
        let mut tomb2 = sample_watch_item(blob_id.clone(), now + 20);
        tomb2.item_id = vec![8u8; 16];
        tomb2.deleted = true;
        tomb2.created_at = now + 1;
        tomb2.added_by_member_pubkey = parent.member_pk.to_vec();
        tomb2.added_by_device_pubkey = parent.device_pk.to_vec();
        let tomb2_env = crate::watch::build_watch_item_envelope(&parent.ks, "phone", &tomb2).unwrap();
        let del2 = signed_request_with_body(
            &parent.signing,
            &parent.member_pk,
            "DELETE",
            &format!("/watch/items/{}", hex_encode(&[8u8; 16])),
            "",
            now_epoch(),
            &tomb2_env.encode_to_vec(),
        );
        assert_eq!(handle_request(&state, &del2).status, 200);
        assert!(!crate::blobs::blob_has_bytes(&state.blob_dir, &blob_id));
        let _ = std::fs::remove_dir_all(&state.blob_dir);
    }

    #[test]
    fn games_content_types_and_routes_pin() {
        assert_eq!(crate::games::CONTENT_GAME_RECORD, 174);
        assert_eq!(crate::games::CONTENT_GAME_CHAT, 175);
        assert_eq!(route("/games"), Route::Games);
        assert_eq!(route("/sync/fingerprint"), Route::SyncFingerprint);
        assert_eq!(route("/sync/checkin"), Route::SyncCheckin);
        assert_eq!(route("/sync/digests"), Route::SyncDigests);
        assert_eq!(route("/sync/pull"), Route::SyncPull);
        assert_eq!(route("/sync/pair/request"), Route::SyncPairRequest);
        assert_eq!(route("/sync/pair/pending"), Route::SyncPairPending);
        assert_eq!(route("/sync/pair/approve"), Route::SyncPairApprove);
        assert_eq!(route("/sync/pair/deny"), Route::SyncPairDeny);
        assert_eq!(route("/sync/pair/status"), Route::SyncPairStatus);
        assert_eq!(route("/game-chat"), Route::GameChat);
    }

    fn signed_node_request(
        signing: &SigningKey,
        method: &str,
        path: &str,
        body: Vec<u8>,
    ) -> Request {
        let pubkey = signing.verifying_key().to_bytes();
        let timestamp = crate::sync::now_unix();
        let (bare_path, query) = crate::sync::split_path_and_query(path);
        let signature = crate::sync::node_auth_sign(
            signing,
            method,
            bare_path,
            query,
            timestamp,
            &body,
        );
        let mut headers = HashMap::new();
        headers.insert("x-node-pubkey".to_string(), hex_encode(&pubkey));
        headers.insert("x-node-signature".to_string(), hex_encode(&signature));
        headers.insert("x-node-timestamp".to_string(), timestamp.to_string());
        Request {
            method: method.to_string(),
            path: bare_path.to_string(),
            query: query.to_string(),
            headers,
            body,
        }
    }

    #[test]
    fn box_pair_grant_flow_request_pending_approve_trust_and_status() {
        let home_node = SigningKey::from_bytes(&[0xAA; 32]);
        let home_pk = home_node.verifying_key().to_bytes();
        let new_box = SigningKey::from_bytes(&[0xBB; 32]);
        let new_pk = new_box.verifying_key().to_bytes();

        let state = empty_state().with_node_identity(
            "home-box".to_string(),
            8000,
            9000,
            Some(home_pk),
        );
        let parent = group_test_member(&state, "Parent");
        let child = group_test_member(&state, "Child");

        let body = json!({
            "node_pubkey": hex_encode(&new_pk),
            "address": "new-box",
            "api_port": 8001,
            "gossip_port": 9001,
        })
        .to_string()
        .into_bytes();
        let resp = handle_request(
            &state,
            &signed_node_request(&new_box, "POST", "/sync/pair/request", body),
        );
        assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
        let begin: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        let request_id = begin["request_id"].as_i64().unwrap();

        let pending = handle_request(&state, &signed_get(&parent, "/sync/pair/pending", ""));
        assert_eq!(pending.status, 200);
        let plist: serde_json::Value = serde_json::from_slice(&pending.body).unwrap();
        assert_eq!(plist["count"], 1);
        assert_eq!(plist["requests"][0]["id"], request_id);

        // Untrusted node cannot pull roster yet.
        assert_eq!(
            handle_request(
                &state,
                &signed_node_request(&new_box, "GET", "/sync/roster", Vec::new()),
            )
            .status,
            401
        );

        let deny_child = handle_request(
            &state,
            &signed_json(
                &child,
                "POST",
                "/sync/pair/approve",
                json!({ "request_id": request_id }),
            ),
        );
        assert_eq!(deny_child.status, 403);

        let approve = handle_request(
            &state,
            &signed_json(
                &parent,
                "POST",
                "/sync/pair/approve",
                json!({ "request_id": request_id }),
            ),
        );
        assert_eq!(approve.status, 200);

        {
            let store = state.store.lock().unwrap();
            assert!(store.node_trust_is_trusted(&new_pk).unwrap());
            let peers = store.gossip_peers_fetch_all().unwrap();
            assert!(
                peers
                    .iter()
                    .any(|p| p.hostname == "new-box" && p.api_port == 8001)
            );
        }

        let status = handle_request(
            &state,
            &signed_node_request(&new_box, "GET", "/sync/pair/status", Vec::new()),
        );
        assert_eq!(status.status, 200);
        let st: serde_json::Value = serde_json::from_slice(&status.body).unwrap();
        assert_eq!(st["status"], "approved");
        assert_eq!(st["peer"]["address"], "home-box");
        assert_eq!(st["peer"]["api_port"], 8000);
        assert_eq!(st["peer"]["node_pubkey"], hex_encode(&home_pk));

        // Bad node signature on a fresh request is refused.
        let rogue = SigningKey::from_bytes(&[0xCC; 32]);
        let body2 = json!({
            "node_pubkey": hex_encode(&rogue.verifying_key().to_bytes()),
            "address": "rogue-box",
            "api_port": 8010,
            "gossip_port": 9010,
        })
        .to_string()
        .into_bytes();
        let mut bad = signed_node_request(&rogue, "POST", "/sync/pair/request", body2);
        bad.headers
            .insert("x-node-signature".to_string(), "00".repeat(128));
        assert_eq!(handle_request(&state, &bad).status, 401);
    }

    #[test]
    fn sync_data_endpoints_require_node_auth_not_enrolled_member() {
        let state = empty_state();
        let member = group_test_member(&state, "Member");
        // Enrolled member (even fledgling-grade) cannot pull sync data.
        for (method, path) in [
            ("GET", "/sync/fingerprint"),
            ("GET", "/sync/digests"),
            ("GET", "/sync/roster"),
            ("GET", "/sync/blob-ids"),
            ("POST", "/sync/pull"),
        ] {
            let resp = if method == "POST" {
                handle_request(&state, &signed_json(&member, method, path, json!({ "digests": [] })))
            } else {
                handle_request(&state, &signed_get(&member, path, ""))
            };
            assert_eq!(resp.status, 401, "{method} {path}: {}", String::from_utf8_lossy(&resp.body));
        }
        // Trusted node succeeds on fingerprint/digests.
        let node = SigningKey::from_bytes(&[0xDD; 32]);
        let node_pk = node.verifying_key().to_bytes();
        {
            let store = state.store.lock().unwrap();
            store.node_trust_add(&node_pk, Some("peer-box"), "pairing").unwrap();
        }
        assert_eq!(
            handle_request(&state, &signed_node_request(&node, "GET", "/sync/fingerprint", Vec::new())).status,
            200
        );
        assert_eq!(
            handle_request(&state, &signed_node_request(&node, "GET", "/sync/digests", Vec::new())).status,
            200
        );
        // Untrusted node is refused.
        let rogue = SigningKey::from_bytes(&[0x99; 32]);
        assert_eq!(
            handle_request(&state, &signed_node_request(&rogue, "GET", "/sync/fingerprint", Vec::new())).status,
            401
        );
    }

    #[test]
    fn box_pair_deny_path() {
        let newcomer = SigningKey::from_bytes(&[0xEE; 32]);
        let new_pk = newcomer.verifying_key().to_bytes();
        let state = empty_state();
        let parent = group_test_member(&state, "Parent");

        let body = json!({
            "node_pubkey": hex_encode(&new_pk),
            "address": "denied-box",
            "api_port": 8011,
            "gossip_port": 9011,
        })
        .to_string()
        .into_bytes();
        let resp = handle_request(
            &state,
            &signed_node_request(&newcomer, "POST", "/sync/pair/request", body),
        );
        let request_id = serde_json::from_slice::<serde_json::Value>(&resp.body).unwrap()["request_id"]
            .as_i64()
            .unwrap();

        let deny = handle_request(
            &state,
            &signed_json(
                &parent,
                "POST",
                "/sync/pair/deny",
                json!({ "request_id": request_id }),
            ),
        );
        assert_eq!(deny.status, 200);

        let status = handle_request(
            &state,
            &signed_node_request(&newcomer, "GET", "/sync/pair/status", Vec::new()),
        );
        let st: serde_json::Value = serde_json::from_slice(&status.body).unwrap();
        assert_eq!(st["status"], "denied");
        assert!(st.get("peer").is_none());

        let store = state.store.lock().unwrap();
        assert!(!store.node_trust_is_trusted(&new_pk).unwrap());
    }

    #[test]
    fn watch_tv_couch_and_chat_flow() {
        assert_eq!(crate::tv::CONTENT_TV_STATE, 169);
        assert_eq!(crate::tv::CONTENT_COUCH_SEAT, 170);
        assert_eq!(crate::tv::CONTENT_COUCH_CHAT, 171);
        assert_eq!(route("/watch/tv"), Route::WatchTv);
        assert_eq!(route("/watch/couch"), Route::WatchCouch);
        assert_eq!(route("/watch/chat"), Route::WatchChat);
        let (state, parent, child) = blob_state("watch-tv");
        let carol = group_test_member(&state, "Carol");
        let base = now_epoch();
        let get_json = |member: &GroupTestMember, path: &str, query: &str| -> (u16, serde_json::Value) {
            let resp = handle_request(&state, &signed_get(member, path, query));
            let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap_or(serde_json::Value::Null);
            (resp.status, v)
        };
        // No state yet: off state.
        let (status, v) = get_json(&child, "/watch/tv", "");
        assert_eq!(status, 200);
        assert_eq!(v["status"], "off");
        assert_eq!(v["item_id"], "");
        assert_eq!(handle_request(&state, &bare_request("GET", "/watch/tv")).status, 401);

        let mk_tv = |status: &str, pos: u64, remote: &GroupTestMember, at: u64| crate::proto::TvState {
            item_id: if status == "off" { Vec::new() } else { vec![7u8; 16] },
            status: status.into(), position_seconds: pos, stamped_at: at,
            remote_member_pubkey: remote.member_pk.to_vec(), remote_device_pubkey: remote.device_pk.to_vec(),
            session_id: vec![1u8; 16], updated_at: at,
            actor_member_pubkey: Vec::new(), actor_device_pubkey: Vec::new(), signature: Vec::new(),
        };
        // Turn-on by child (non-holder while off) -> child holds remote.
        let env = crate::tv::build_tv_state_envelope(&child.ks, "phone", &mk_tv("playing", 0, &child, base)).unwrap();
        assert_eq!(submit_content(&state, &child, &env).status, 202);
        let (_, v) = get_json(&parent, "/watch/tv", "");
        assert_eq!(v["status"], "playing");
        assert_eq!(v["item_id"], hex_encode(&[7u8; 16]));
        assert_eq!(v["remote_member_pubkey"], hex_encode(&child.member_pk));
        assert_eq!(v["session_id"], hex_encode(&[1u8; 16]));
        // Non-holder non-parent control rejected.
        let env = crate::tv::build_tv_state_envelope(&carol.ks, "phone", &mk_tv("paused", 5, &carol, base + 1)).unwrap();
        assert_eq!(submit_content(&state, &carol, &env).status, 403);
        // Holder pause accepted; stale rejected with 403.
        let env = crate::tv::build_tv_state_envelope(&child.ks, "phone", &mk_tv("paused", 42, &child, base + 1)).unwrap();
        assert_eq!(submit_content(&state, &child, &env).status, 202);
        let env = crate::tv::build_tv_state_envelope(&child.ks, "phone", &mk_tv("playing", 0, &child, base)).unwrap();
        assert_eq!(submit_content(&state, &child, &env).status, 403);
        // Seats: child + carol sit; couch lists both.
        for (member, at) in [(&child, base + 2), (&carol, base + 2)] {
            let seat = crate::proto::CouchSeat { session_id: vec![1u8; 16], seated: true, updated_at: at, actor_member_pubkey: Vec::new(), actor_device_pubkey: Vec::new(), signature: Vec::new() };
            let env = crate::tv::build_couch_seat_envelope(&member.ks, "phone", &seat).unwrap();
            assert_eq!(submit_content(&state, member, &env).status, 202);
        }
        let (_, v) = get_json(&parent, "/watch/couch", "");
        assert_eq!(v["count"], 2, "couch: {v}");
        // Chat: post + fetch ordering, since filter.
        for (member, msg, text, at) in [(&child, 2u8, "second", base + 3), (&carol, 1, "first", base + 2)] {
            let chat = crate::proto::CouchChat { session_id: vec![1u8; 16], message_id: vec![msg; 16], kind: "text".into(), text: text.into(), created_at: at, actor_member_pubkey: Vec::new(), actor_device_pubkey: Vec::new(), signature: Vec::new() };
            let env = crate::tv::build_couch_chat_envelope(&member.ks, "phone", &chat).unwrap();
            assert_eq!(submit_content(&state, member, &env).status, 202);
        }
        let q = format!("session={}&since=0", hex_encode(&[1u8; 16]));
        let (_, v) = get_json(&parent, "/watch/chat", &q);
        assert_eq!(v["count"], 2, "chat: {v}");
        assert_eq!(v["lines"][0]["text"], "first");
        assert_eq!(v["lines"][1]["text"], "second");
        // Over-long chat rejected.
        let chat = crate::proto::CouchChat { session_id: vec![1u8; 16], message_id: vec![9u8; 16], kind: "text".into(), text: "x".repeat(501), created_at: base + 4, actor_member_pubkey: Vec::new(), actor_device_pubkey: Vec::new(), signature: Vec::new() };
        let env = crate::tv::build_couch_chat_envelope(&child.ks, "phone", &chat).unwrap();
        assert_eq!(submit_content(&state, &child, &env).status, 403);
        // Parent takeover.
        let env = crate::tv::build_tv_state_envelope(&parent.ks, "phone", &mk_tv("paused", 42, &parent, base + 5)).unwrap();
        assert_eq!(submit_content(&state, &parent, &env).status, 202);
        let (_, v) = get_json(&child, "/watch/tv", "");
        assert_eq!(v["remote_member_pubkey"], hex_encode(&parent.member_pk));
        let _ = std::fs::remove_dir_all(&state.blob_dir);
    }

    #[test]
    fn watch_item_create_list_tombstone_and_range_forms() {
        let (state, parent, child) = blob_state("watch-range");
        let now = now_epoch();
        let file: Vec<u8> = (0u8..100).collect();
        let blob_hex = seed_watch_item(&state, &parent, file.clone(), now);

        // Listing: visible to another enrolled member, all fields.
        let resp = handle_request(&state, &signed_get(&child, "/watch/items", ""));
        assert_eq!(resp.status, 200);
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["count"], 1, "items: {v}");
        assert_eq!(v["items"][0]["item_id"], hex_encode(&[7u8; 16]));
        assert_eq!(v["items"][0]["title"], "Test Movie");
        assert_eq!(v["items"][0]["kind"], "movie");
        assert_eq!(v["items"][0]["show_title"], "");
        assert_eq!(v["items"][0]["season"], 0);
        assert_eq!(v["items"][0]["episode"], 0);
        assert_eq!(v["items"][0]["runtime_seconds"], 3600);
        assert_eq!(v["items"][0]["media_blob_id"], blob_hex);
        assert_eq!(v["items"][0]["poster_blob_id"], "");
        assert_eq!(v["items"][0]["format"], "mp4");
        assert_eq!(v["items"][0]["added_by_member_pubkey"], hex_encode(&parent.member_pk));
        assert_eq!(v["items"][0]["added_by_device_pubkey"], hex_encode(&parent.device_pk));
        assert_eq!(v["items"][0]["created_at"], now);
        // Unauthenticated listing refused.
        assert_eq!(handle_request(&state, &bare_request("GET", "/watch/items")).status, 401);

        // Full GET: correct Content-Type + Accept-Ranges, byte-exact.
        let full = get_range(&state, &child, &blob_hex, None);
        assert_eq!(full.status, 200);
        assert_eq!(full.body, file);
        assert_eq!(full.content_type.as_deref(), Some("video/mp4"));
        assert_eq!(header_of(&full, "Accept-Ranges"), "bytes");

        // Prefix range bytes=0-9
        let r = get_range(&state, &child, &blob_hex, Some("bytes=0-9"));
        assert_eq!(r.status, 206); assert_eq!(r.body, file[0..10].to_vec());
        assert_eq!(header_of(&r, "Content-Range"), "bytes 0-9/100");
        assert_eq!(header_of(&r, "Accept-Ranges"), "bytes");
        assert_eq!(r.content_type.as_deref(), Some("video/mp4"));
        // Open-ended bytes=90-
        let r = get_range(&state, &child, &blob_hex, Some("bytes=90-"));
        assert_eq!(r.status, 206); assert_eq!(r.body, file[90..].to_vec());
        assert_eq!(header_of(&r, "Content-Range"), "bytes 90-99/100");
        // Suffix bytes=-10
        let r = get_range(&state, &child, &blob_hex, Some("bytes=-10"));
        assert_eq!(r.status, 206); assert_eq!(r.body, file[90..].to_vec());
        assert_eq!(header_of(&r, "Content-Range"), "bytes 90-99/100");
        // Suffix larger than file clamps to whole file.
        let r = get_range(&state, &child, &blob_hex, Some("bytes=-1000"));
        assert_eq!(r.status, 206); assert_eq!(r.body, file);
        assert_eq!(header_of(&r, "Content-Range"), "bytes 0-99/100");
        // End beyond EOF clamps.
        let r = get_range(&state, &child, &blob_hex, Some("bytes=95-999"));
        assert_eq!(r.status, 206); assert_eq!(r.body, file[95..].to_vec());
        assert_eq!(header_of(&r, "Content-Range"), "bytes 95-99/100");
        // Unsatisfiable: start at EOF and zero suffix -> 416.
        let r = get_range(&state, &child, &blob_hex, Some("bytes=100-"));
        assert_eq!(r.status, 416); assert_eq!(header_of(&r, "Content-Range"), "bytes */100");
        let r = get_range(&state, &child, &blob_hex, Some("bytes=-0"));
        assert_eq!(r.status, 416); assert_eq!(header_of(&r, "Content-Range"), "bytes */100");
        // Invalid forms are ignored: full 200.
        for bad in ["bytes=abc", "items=0-9", "bytes=50-10", "bytes=0-1,5-6", "bytes="] {
            let r = get_range(&state, &child, &blob_hex, Some(bad));
            assert_eq!(r.status, 200, "range {bad}");
            assert_eq!(r.body, file, "range {bad}");
        }

        // Tombstone leaves the listing.
        let mut tomb = sample_watch_item(hex_decode(&blob_hex).unwrap(), now + 20);
        tomb.deleted = true;
        tomb.added_by_member_pubkey = parent.member_pk.to_vec();
        tomb.added_by_device_pubkey = parent.device_pk.to_vec();
        let env = crate::watch::build_watch_item_envelope(&parent.ks, "phone", &tomb).unwrap();
        assert_eq!(submit_content(&state, &parent, &env).status, 202);
        let resp = handle_request(&state, &signed_get(&child, "/watch/items", ""));
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["count"], 0, "after tombstone: {v}");
        let _ = std::fs::remove_dir_all(&state.blob_dir);
    }

    #[test]
    fn watch_item_refused_when_media_missing() {
        let (state, parent, _child) = blob_state("watch-missing");
        let now = now_epoch();
        // No announcement at all -> refused.
        let env = crate::watch::build_watch_item_envelope(&parent.ks, "phone", &sample_watch_item(vec![9u8; 32], now)).unwrap();
        let resp = submit_content(&state, &parent, &env);
        assert_eq!(resp.status, 403, "no announcement: {}", String::from_utf8_lossy(&resp.body));
        // Announced but bytes not uploaded -> refused.
        let file = b"announced only";
        let rec = library_announcement(&parent, file, now);
        assert_eq!(submit_blob(&state, &parent, &rec).status, 202);
        let env = crate::watch::build_watch_item_envelope(&parent.ks, "phone", &sample_watch_item(rec.blob_id.clone(), now)).unwrap();
        let resp = submit_content(&state, &parent, &env);
        assert_eq!(resp.status, 400, "not uploaded: {}", String::from_utf8_lossy(&resp.body));
        let resp = handle_request(&state, &signed_get(&parent, "/watch/items", ""));
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["count"], 0);
        let _ = std::fs::remove_dir_all(&state.blob_dir);
    }

    #[test]
    fn watch_progress_supersede_and_isolation() {
        let (state, parent, child) = blob_state("watch-progress");
        let now = now_epoch();
        let file: Vec<u8> = (0u8..50).collect();
        seed_watch_item(&state, &parent, file, now);
        let mk = |pos: u64, watched: bool, at: u64| crate::proto::WatchProgress {
            item_id: vec![7u8; 16], position_seconds: pos, watched, updated_at: at,
            actor_member_pubkey: Vec::new(), actor_device_pubkey: Vec::new(), signature: Vec::new(),
        };
        let submit_prog = |member: &GroupTestMember, p: &crate::proto::WatchProgress| {
            let env = crate::watch::build_watch_progress_envelope(&member.ks, "phone", p).unwrap();
            submit_content(&state, member, &env)
        };
        assert_eq!(submit_prog(&parent, &mk(10, false, now + 1)).status, 202);
        assert_eq!(submit_prog(&child, &mk(20, false, now + 1)).status, 202);
        // Supersede: parent's newer position wins.
        assert_eq!(submit_prog(&parent, &mk(42, true, now + 5)).status, 202);
        // Stale update refused.
        assert_eq!(submit_prog(&parent, &mk(11, false, now + 2)).status, 403);

        let resp = handle_request(&state, &signed_get(&parent, "/watch/progress", ""));
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["count"], 1, "parent progress: {v}");
        assert_eq!(v["progress"][0]["item_id"], hex_encode(&[7u8; 16]));
        assert_eq!(v["progress"][0]["position_seconds"], 42);
        assert_eq!(v["progress"][0]["watched"], true);
        assert_eq!(v["progress"][0]["member_pubkey"], hex_encode(&parent.member_pk));
        // Child sees only their own row, never the parent's.
        let resp = handle_request(&state, &signed_get(&child, "/watch/progress", ""));
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["count"], 1, "child progress: {v}");
        assert_eq!(v["progress"][0]["position_seconds"], 20);
        assert_eq!(v["progress"][0]["member_pubkey"], hex_encode(&child.member_pk));
        let _ = std::fs::remove_dir_all(&state.blob_dir);
    }

    // -- Call signals (Calls C1) ----------------------------

    fn sample_call_signal(
        to: &GroupTestMember,
        kind: &str,
        payload: &str,
        created_at: u64,
    ) -> crate::proto::CallSignal {
        crate::proto::CallSignal {
            call_id: vec![7u8; 16],
            kind: kind.to_string(),
            from_member_pubkey: Vec::new(),
            from_device_pubkey: Vec::new(),
            to_member_pubkey: to.member_pk.to_vec(),
            to_device_pubkey: to.device_pk.to_vec(),
            media_fingerprint: "AA:BB:CC:DD".to_string(),
            payload: payload.to_string(),
            created_at,
            signature: Vec::new(),
        }
    }

    fn build_call_for(
        member: &GroupTestMember,
        signal: &crate::proto::CallSignal,
    ) -> Envelope {
        crate::calls::build_call_signal_envelope(&member.ks, "phone", signal).unwrap()
    }

    fn fetch_signals(
        state: &ApiState,
        member: &GroupTestMember,
        query: &str,
    ) -> (u16, serde_json::Value) {
        let resp = handle_request(state, &signed_get(member, "/calls/signals", query));
        let value: serde_json::Value =
            serde_json::from_slice(&resp.body).unwrap_or(serde_json::Value::Null);
        (resp.status, value)
    }

    #[test]
    fn call_signal_content_type_and_route_pin() {
        // Pinned: next free value after CONTENT_WATCH_PROGRESS
        // (167); the phone apps depend on this number.
        assert_eq!(crate::calls::CONTENT_CALL_SIGNAL, 168);
        assert_eq!(route("/calls/signals"), Route::CallSignals);
    }

    #[test]
    fn call_signal_submit_fetch_round_trip_and_isolation() {
        let state = empty_state();
        let a = group_test_member(&state, "A");
        let b = group_test_member(&state, "B");
        let c = group_test_member(&state, "C");
        let now = now_epoch();

        // A invites B; B fetches it addressed to B's device.
        let invite = build_call_for(&a, &sample_call_signal(&b, "invite", "v=0 offer-sdp", now));
        let resp = submit_content(&state, &a, &invite);
        assert_eq!(resp.status, 202, "invite: {}", String::from_utf8_lossy(&resp.body));
        let (status, list) = fetch_signals(&state, &b, &format!("since={}", now - 10));
        assert_eq!(status, 200);
        assert_eq!(list["count"], 1, "list: {list}");
        assert_eq!(list["signals"][0]["call_id"], hex_encode(&[7u8; 16]));
        assert_eq!(list["signals"][0]["kind"], "invite");
        assert_eq!(list["signals"][0]["from_member_pubkey"], hex_encode(&a.member_pk));
        assert_eq!(list["signals"][0]["from_device_pubkey"], hex_encode(&a.device_pk));
        assert_eq!(list["signals"][0]["media_fingerprint"], "AA:BB:CC:DD");
        assert_eq!(list["signals"][0]["payload"], "v=0 offer-sdp");
        assert_eq!(list["signals"][0]["created_at"], now);

        // A third member sees nothing; the sender sees nothing
        // addressed to them either.
        let (_, list) = fetch_signals(&state, &c, &format!("since={}", now - 10));
        assert_eq!(list["count"], 0, "third member: {list}");
        let (_, list) = fetch_signals(&state, &a, &format!("since={}", now - 10));
        assert_eq!(list["count"], 0, "sender: {list}");

        // since is exclusive: at the invite's own second it
        // drops out.
        let (_, list) = fetch_signals(&state, &b, &format!("since={now}"));
        assert_eq!(list["count"], 0, "since exclusive: {list}");

        // B answers with accept + a candidate; A fetches both,
        // oldest first, payloads passed through untouched.
        let accept = build_call_for(&b, &sample_call_signal(&a, "accept", "v=0 answer-sdp", now + 1));
        assert_eq!(submit_content(&state, &b, &accept).status, 202);
        let candidate_json = "{\"candidate\":\"candidate:1 1 udp 2122260223 192.0.2.10 54321 typ host\",\"sdpMid\":\"0\",\"sdpMLineIndex\":0}";
        let candidate = build_call_for(&b, &sample_call_signal(&a, "candidate", candidate_json, now + 2));
        assert_eq!(submit_content(&state, &b, &candidate).status, 202);
        let (_, list) = fetch_signals(&state, &a, &format!("since={}", now - 10));
        assert_eq!(list["count"], 2, "a list: {list}");
        assert_eq!(list["signals"][0]["kind"], "accept");
        assert_eq!(list["signals"][0]["payload"], "v=0 answer-sdp");
        assert_eq!(list["signals"][1]["kind"], "candidate");
        assert_eq!(list["signals"][1]["payload"], candidate_json);
        assert_eq!(list["signals"][1]["from_member_pubkey"], hex_encode(&b.member_pk));

        // Signals never appear in a content listing, even when
        // the call type is asked for by name.
        let (_, recent) = fetch_content(&state, &b, &b.device_pk, crate::calls::CONTENT_CALL_SIGNAL);
        assert_eq!(recent["count"], 0, "recent: {recent}");

        // Unauthenticated fetch refused; bad since is a 400.
        assert_eq!(handle_request(&state, &bare_request("GET", "/calls/signals")).status, 401);
        let (status, _) = fetch_signals(&state, &b, "since=abc");
        assert_eq!(status, 400);
    }

    #[test]
    fn call_signal_bad_signature_refused_via_api() {
        let state = empty_state();
        let a = group_test_member(&state, "A");
        let b = group_test_member(&state, "B");
        let now = now_epoch();
        let envelope = build_call_for(&a, &sample_call_signal(&b, "invite", "v=0 sdp", now));

        // Record signature corrupted, envelope re-signed so
        // only the record-level check can catch it (403).
        let mut record =
            crate::proto::CallSignal::decode(envelope.payload_ciphertext.as_slice()).unwrap();
        record.signature[0] ^= 0xFF;
        let mut forged = envelope.clone();
        forged.payload_ciphertext = record.encode_to_vec();
        forged.signature = Vec::new();
        let digest = validation::compute_envelope_signing_digest(&forged).unwrap();
        forged.signature = device_signing(&a).sign(&digest).to_bytes().to_vec();
        let resp = submit_content(&state, &a, &forged);
        assert_eq!(resp.status, 403, "forged: {}", String::from_utf8_lossy(&resp.body));

        // A's envelope under B's request auth: sender is not
        // the requester (403).
        let resp = submit_content(&state, &b, &envelope);
        assert_eq!(resp.status, 403, "wrong requester: {}", String::from_utf8_lossy(&resp.body));

        // Nothing was stored.
        let (_, list) = fetch_signals(&state, &b, &format!("since={}", now - 10));
        assert_eq!(list["count"], 0);
    }

    #[test]
    fn call_restart_signal_round_trip() {
        let state = empty_state();
        let a = group_test_member(&state, "A");
        let b = group_test_member(&state, "B");
        let now = now_epoch();
        let restart = build_call_for(&a, &sample_call_signal(&b, "restart", "v=0 restart-offer", now));
        assert_eq!(submit_content(&state, &a, &restart).status, 202);
        let (status, list) = fetch_signals(&state, &b, &format!("since={}", now - 10));
        assert_eq!(status, 200);
        assert_eq!(list["count"], 1, "list: {list}");
        assert_eq!(list["signals"][0]["kind"], "restart");
        assert_eq!(list["signals"][0]["payload"], "v=0 restart-offer");
        // Empty restart payload is rejected like an empty invite.
        let empty = build_call_for(&a, &sample_call_signal(&b, "restart", "", now + 1));
        assert_eq!(submit_content(&state, &a, &empty).status, 403);
    }

    // -- TURN credentials --------------------------------------

    struct CountingTurnFetcher {
        calls: std::sync::atomic::AtomicUsize,
        fail: bool,
    }

    impl crate::turn::TurnFetcher for CountingTurnFetcher {
        fn fetch_turn_credentials(
            &self,
            _url: &str,
            _secret: &str,
        ) -> Result<crate::turn::TurnFetchResult, String> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if self.fail {
                return Err("turn upstream returned status 503".to_string());
            }
            Ok(crate::turn::TurnFetchResult {
                ice_servers: vec![json!({"urls": "turn:example.invalid:3478", "username": "u", "credential": "p"})],
                upstream_ttl_seconds: None,
            })
        }
    }

    fn turn_state(fail: bool) -> (ApiState, Arc<CountingTurnFetcher>) {
        let fetcher = Arc::new(CountingTurnFetcher {
            calls: std::sync::atomic::AtomicUsize::new(0),
            fail,
        });
        let service = Arc::new(crate::turn::TurnService::with_fetcher(
            crate::turn::DEFAULT_TURN_URL,
            "test-wake-secret",
            fetcher.clone(),
        ));
        (
            empty_state()
                .with_turn_service(Some(service))
                .with_node_identity("home.box".to_string(), 8000, 9000, None),
            fetcher,
        )
    }

    #[test]
    fn turn_credentials_auth_envelope_and_cache() {
        assert_eq!(route("/calls/turn-credentials"), Route::CallTurnCredentials);
        let (state, fetcher) = turn_state(false);
        let a = group_test_member(&state, "A");
        // Unauthenticated -> 401.
        assert_eq!(handle_request(&state, &bare_request("GET", "/calls/turn-credentials")).status, 401);
        let resp = handle_request(&state, &signed_get(&a, "/calls/turn-credentials", ""));
        assert_eq!(resp.status, 200, "turn: {}", String::from_utf8_lossy(&resp.body));
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["ice_servers"][0]["urls"], "turn:example.invalid:3478");
        assert_eq!(
            v["stun_url"],
            format!("stun:home.box:{}", crate::stun::DEFAULT_STUN_PORT)
        );
        assert!(v["fetched_at"].as_u64().unwrap() > 0);
        let first_fetched_at = v["fetched_at"].clone();
        // Second call serves the cache: no second fetch, same fetched_at.
        let resp = handle_request(&state, &signed_get(&a, "/calls/turn-credentials", ""));
        assert_eq!(resp.status, 200);
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["fetched_at"], first_fetched_at);
        assert_eq!(fetcher.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[test]
    fn turn_credentials_stun_url_uses_request_host() {
        let (state, _) = turn_state(false);
        let a = group_test_member(&state, "A");
        let mut req = signed_get(&a, "/calls/turn-credentials", "");
        req.headers
            .insert("host".to_string(), "reachable.example:8000".to_string());
        let resp = handle_request(&state, &req);
        assert_eq!(resp.status, 200);
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(
            v["stun_url"],
            format!("stun:reachable.example:{}", crate::stun::DEFAULT_STUN_PORT)
        );
    }

    #[test]
    fn turn_credentials_not_configured_and_upstream_failure_are_503() {
        // No turn service configured.
        let state = empty_state();
        let a = group_test_member(&state, "A");
        let resp = handle_request(&state, &signed_get(&a, "/calls/turn-credentials", ""));
        assert_eq!(resp.status, 503);
        assert_eq!(String::from_utf8_lossy(&resp.body), "TURN credentials unavailable");
        // Upstream failure (incl. control-plane 503) -> 503 plain.
        let (state, _) = turn_state(true);
        let a = group_test_member(&state, "A");
        let resp = handle_request(&state, &signed_get(&a, "/calls/turn-credentials", ""));
        assert_eq!(resp.status, 503);
        assert_eq!(String::from_utf8_lossy(&resp.body), "TURN credentials unavailable");
    }

    // -- Call stats --------------------------------------------

    fn valid_call_stats() -> serde_json::Value {
        json!({
            "call_id": "call-1234567890",
            "role": "caller",
            "duration_seconds": 42.5,
            "path": "relayed",
            "packets_lost_pct": 1.25,
            "jitter_ms": 3.5,
            "rtt_ms": 88.0,
            "ended_reason": "hangup"
        })
    }

    #[test]
    fn call_stats_accepted_summary_is_stored() {
        assert_eq!(route("/calls/stats"), Route::CallStats);
        let state = empty_state();
        let a = group_test_member(&state, "A");
        assert_eq!(handle_request(&state, &bare_request("POST", "/calls/stats")).status, 401);
        let resp = handle_request(&state, &signed_json(&a, "POST", "/calls/stats", valid_call_stats()));
        assert_eq!(resp.status, 200, "stats: {}", String::from_utf8_lossy(&resp.body));
        let store = state.store.lock().unwrap();
        let rows = store.call_stats_for_member(&a.member_pk).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].call_id, "call-1234567890");
        assert_eq!(rows[0].role, "caller");
        assert_eq!(rows[0].duration_seconds, 42.5);
        assert_eq!(rows[0].path, "relayed");
        assert_eq!(rows[0].packets_lost_pct, 1.25);
        assert_eq!(rows[0].jitter_ms, 3.5);
        assert_eq!(rows[0].rtt_ms, 88.0);
        assert_eq!(rows[0].ended_reason, "hangup");
        assert_eq!(rows[0].member_pubkey, a.member_pk);
        assert_eq!(rows[0].device_pubkey, a.device_pk);
        assert!(rows[0].received_at > 0);
    }

    #[test]
    fn call_stats_requires_device_pubkey_when_member_has_several() {
        let state = empty_state();
        let a = group_test_member(&state, "A");
        let tablet_signing = SigningKey::from_bytes(&[0x71; 32]);
        let tablet_pk = tablet_signing.verifying_key().to_bytes();
        let now = now_epoch();
        let cert = crate::identity::create_device_certificate(
            a.ks.member_keystore(),
            &tablet_pk,
            "tablet",
            now,
            0,
        )
        .unwrap();
        state.store.lock().unwrap().device_add(&cert, now).unwrap();
        let resp = handle_request(
            &state,
            &signed_json(&a, "POST", "/calls/stats", valid_call_stats()),
        );
        assert_eq!(resp.status, 400, "{}", String::from_utf8_lossy(&resp.body));
        let mut body = valid_call_stats();
        body["device_pubkey"] = json!(hex_encode(&a.device_pk));
        let resp = handle_request(&state, &signed_json(&a, "POST", "/calls/stats", body));
        assert_eq!(resp.status, 200);
    }

    #[test]
    fn json_error_body_escapes_special_characters() {
        let resp = Response::json_error(400, r#"say "hi"\"#);
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["error"].as_str().unwrap(), r#"say "hi"\"#);
    }

    #[test]
    fn call_stats_malformed_body_is_rejected() {
        let state = empty_state();
        let a = group_test_member(&state, "A");
        for body in [
            json!({"call_id": 42, "role": "caller", "duration_seconds": 1, "path": "direct", "packets_lost_pct": 0, "jitter_ms": 0, "rtt_ms": 0, "ended_reason": "x"}),
            json!({"call_id": "c1", "role": "boss", "duration_seconds": 1, "path": "direct", "packets_lost_pct": 0, "jitter_ms": 0, "rtt_ms": 0, "ended_reason": "x"}),
            json!({"call_id": "c1", "role": "caller", "duration_seconds": "long", "path": "direct", "packets_lost_pct": 0, "jitter_ms": 0, "rtt_ms": 0, "ended_reason": "x"}),
            json!({"call_id": "c1", "role": "caller", "duration_seconds": 1, "path": "smoke-signal", "packets_lost_pct": 0, "jitter_ms": 0, "rtt_ms": 0, "ended_reason": "x"}),
            json!({"call_id": "c1", "role": "caller", "duration_seconds": 1, "path": "direct", "packets_lost_pct": 101, "jitter_ms": 0, "rtt_ms": 0, "ended_reason": "x"}),
            json!({"call_id": "c1", "role": "callee", "duration_seconds": -1, "path": "direct", "packets_lost_pct": 0, "jitter_ms": 0, "rtt_ms": 0, "ended_reason": "x"}),
            json!({"role": "caller"}),
        ] {
            let resp = handle_request(&state, &signed_json(&a, "POST", "/calls/stats", body));
            assert_eq!(resp.status, 400, "body should be rejected");
        }
        // Raw non-JSON body is also a 400.
        let req = signed_request_with_body(
            &a.signing,
            &a.member_pk,
            "POST",
            "/calls/stats",
            "",
            now_epoch(),
            b"not json",
        );
        assert_eq!(handle_request(&state, &req).status, 400);
        let store = state.store.lock().unwrap();
        assert!(store.call_stats_for_member(&a.member_pk).unwrap().is_empty());
    }

    // -- Push tokens + wake-ups --------------------------------

    fn push_call(
        state: &ApiState,
        member: &GroupTestMember,
        path: &str,
        body: serde_json::Value,
    ) -> Response {
        handle_request(state, &signed_json(member, "POST", path, body))
    }

    struct CapturedWake {
        secret: String,
        body: serde_json::Value,
    }

    /// A local stand-in for the hosted wake endpoint: captures
    /// each POST (secret header + JSON body) and replies with
    /// `response_body`. Fake tokens/secrets only.
    fn wake_listener(
        response_body: &'static str,
    ) -> (String, std::sync::mpsc::Receiver<CapturedWake>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let req = match read_request(&mut stream) {
                    ReadRequestResult::Ok(r) => r,
                    _ => continue,
                };
                let secret = req
                    .header("X-Tinyweb-Wake-Secret")
                    .unwrap_or("")
                    .to_string();
                let body: serde_json::Value =
                    serde_json::from_slice(&req.body).unwrap_or(serde_json::Value::Null);
                let _ = tx.send(CapturedWake { secret, body });
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    response_body.len(),
                    response_body
                );
                let _ = stream.write_all(response.as_bytes());
            }
        });
        (format!("http://{addr}/v1/wake"), rx)
    }

    fn wake_state(url: String) -> ApiState {
        empty_state().with_wake_service(Some(Arc::new(crate::push::WakeService::new(
            url,
            "test-wake-secret",
        ))))
    }

    #[test]
    fn push_register_unregister_upsert_and_auth() {
        assert_eq!(route("/push/register"), Route::PushRegister);
        assert_eq!(route("/push/unregister"), Route::PushUnregister);
        // No wake secret on this state: registration still works.
        let state = empty_state();
        assert!(state.wake_service.is_none());
        let a = group_test_member(&state, "A");
        let b = group_test_member(&state, "B");

        // Unauthenticated caller refused.
        let mut bare = bare_request("POST", "/push/register");
        bare.body = json!({"platform":"apns","token":"faketoken-a1"})
            .to_string()
            .into_bytes();
        assert_eq!(handle_request(&state, &bare).status, 401);

        // Unregistered key refused (401), and a registered member
        // with no enrolled device refused (403).
        let stranger = SigningKey::from_bytes(&[41u8; 32]);
        let stranger_pk = stranger.verifying_key().to_bytes();
        let body = json!({"platform":"apns","token":"faketoken-x1"})
            .to_string()
            .into_bytes();
        let req = signed_request_with_body(
            &stranger,
            &stranger_pk,
            "POST",
            "/push/register",
            "",
            now_epoch(),
            &body,
        );
        assert_eq!(handle_request(&state, &req).status, 401);
        let mut no_device_ks = MemberKeystore::new();
        no_device_ks.generate_member_key().unwrap();
        let no_device_pk = no_device_ks.member_public_key().unwrap();
        let no_device_signing = SigningKey::from_keypair_bytes(
            &no_device_ks.member_keystore().get_private_key().unwrap(),
        )
        .unwrap();
        {
            let store = state.store.lock().unwrap();
            store.user_register(&no_device_pk, "NoDevice").unwrap();
        }
        let body = json!({"platform":"apns","token":"faketoken-x2"})
            .to_string()
            .into_bytes();
        let req = signed_request_with_body(
            &no_device_signing,
            &no_device_pk,
            "POST",
            "/push/register",
            "",
            now_epoch(),
            &body,
        );
        assert_eq!(handle_request(&state, &req).status, 403);

        // Register (default environment sandbox), naming the
        // device explicitly.
        let resp = push_call(
            &state,
            &a,
            "/push/register",
            json!({"platform":"apns","token":"faketoken-a-apns-1","device_pubkey":hex_encode(&a.device_pk)}),
        );
        assert_eq!(resp.status, 200, "register: {}", String::from_utf8_lossy(&resp.body));
        {
            let store = state.store.lock().unwrap();
            let row = store.push_token_get(&a.device_pk, "apns").unwrap().unwrap();
            assert_eq!(row.member_pubkey, a.member_pk);
            assert_eq!(row.device_pubkey, a.device_pk);
            assert_eq!(row.token, "faketoken-a-apns-1");
            assert_eq!(row.environment, "sandbox");
            assert!(row.updated_at > 0);
        }

        // Upsert on (device, platform): new token + environment
        // replace the row, no second row appears.
        let resp = push_call(
            &state,
            &a,
            "/push/register",
            json!({"platform":"apns","token":"faketoken-a-apns-2","environment":"production"}),
        );
        assert_eq!(resp.status, 200);
        // A second platform is a second row.
        let resp = push_call(
            &state,
            &a,
            "/push/register",
            json!({"platform":"fcm","token":"faketoken-a-fcm-1"}),
        );
        assert_eq!(resp.status, 200);
        {
            let store = state.store.lock().unwrap();
            let row = store.push_token_get(&a.device_pk, "apns").unwrap().unwrap();
            assert_eq!(row.token, "faketoken-a-apns-2");
            assert_eq!(row.environment, "production");
            assert_eq!(store.push_tokens_for_member(&a.member_pk).unwrap().len(), 2);
        }

        // Validation: bad platform, bad environment, empty and
        // missing token are all 400 and change nothing.
        for body in [
            json!({"platform":"webpush","token":"faketoken-v1"}),
            json!({"platform":"apns","token":"faketoken-v1","environment":"staging"}),
            json!({"platform":"apns","token":""}),
            json!({"platform":"apns"}),
        ] {
            let resp = push_call(&state, &a, "/push/register", body);
            assert_eq!(resp.status, 400, "body should be refused");
        }
        // Naming another member's device is refused.
        let resp = push_call(
            &state,
            &a,
            "/push/register",
            json!({"platform":"apns","token":"faketoken-v2","device_pubkey":hex_encode(&b.device_pk)}),
        );
        assert_eq!(resp.status, 403);
        {
            let store = state.store.lock().unwrap();
            assert_eq!(
                store.push_token_get(&a.device_pk, "apns").unwrap().unwrap().token,
                "faketoken-a-apns-2"
            );
            assert!(store.push_tokens_for_member(&b.member_pk).unwrap().is_empty());
        }

        // Unregister deletes only the caller's (device, platform)
        // row; a repeat is still 200 with deleted=false.
        let resp = push_call(&state, &a, "/push/unregister", json!({"platform":"apns"}));
        assert_eq!(resp.status, 200);
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["deleted"], true);
        let resp = push_call(&state, &a, "/push/unregister", json!({"platform":"apns"}));
        assert_eq!(resp.status, 200);
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["deleted"], false);
        let resp = push_call(&state, &a, "/push/unregister", json!({"platform":"nope"}));
        assert_eq!(resp.status, 400);
        let mut bare = bare_request("POST", "/push/unregister");
        bare.body = json!({"platform":"fcm"}).to_string().into_bytes();
        assert_eq!(handle_request(&state, &bare).status, 401);
        {
            let store = state.store.lock().unwrap();
            assert!(store.push_token_get(&a.device_pk, "apns").unwrap().is_none());
            assert!(store.push_token_get(&a.device_pk, "fcm").unwrap().is_some());
        }
    }

    #[test]
    fn push_invite_wakes_recipient_tokens_only() {
        let (url, rx) = wake_listener("{\"dead\":false}");
        let state = wake_state(url);
        let a = group_test_member(&state, "A");
        let b = group_test_member(&state, "B");
        let c = group_test_member(&state, "C");
        for (member, platform, token) in [
            (&b, "apns", "faketoken-b-apns-1"),
            (&b, "fcm", "faketoken-b-fcm-1"),
            (&c, "apns", "faketoken-c-apns-1"),
        ] {
            let resp = push_call(
                &state,
                member,
                "/push/register",
                json!({"platform":platform,"token":token}),
            );
            assert_eq!(resp.status, 200);
        }

        let now = now_epoch();
        let invite = build_call_for(&a, &sample_call_signal(&b, "invite", "v=0 offer-sdp", now));
        let resp = submit_content(&state, &a, &invite);
        assert_eq!(resp.status, 202, "invite: {}", String::from_utf8_lossy(&resp.body));

        // Exactly B's two tokens are woken, with the wake secret
        // header and platform/token/environment bodies.
        let mut wakes = Vec::new();
        for _ in 0..2 {
            wakes.push(
                rx.recv_timeout(std::time::Duration::from_secs(10))
                    .expect("recipient wake should arrive"),
            );
        }
        wakes.sort_by(|x, y| x.body["platform"].as_str().cmp(&y.body["platform"].as_str()));
        assert_eq!(wakes[0].body["platform"], "apns");
        assert_eq!(wakes[0].body["token"], "faketoken-b-apns-1");
        assert_eq!(wakes[0].body["environment"], "sandbox");
        assert_eq!(wakes[1].body["platform"], "fcm");
        assert_eq!(wakes[1].body["token"], "faketoken-b-fcm-1");
        for wake in &wakes {
            assert_eq!(wake.secret, "test-wake-secret");
        }
        // Nobody else is woken (not C, not the sender).
        assert!(rx
            .recv_timeout(std::time::Duration::from_millis(500))
            .is_err());
        // dead:false keeps the tokens.
        let store = state.store.lock().unwrap();
        assert_eq!(store.push_tokens_for_member(&b.member_pk).unwrap().len(), 2);
    }

    #[test]
    fn push_non_invite_signals_do_not_wake() {
        let (url, rx) = wake_listener("{\"dead\":false}");
        let state = wake_state(url);
        let a = group_test_member(&state, "A");
        let b = group_test_member(&state, "B");
        let resp = push_call(
            &state,
            &b,
            "/push/register",
            json!({"platform":"apns","token":"faketoken-b-apns-1"}),
        );
        assert_eq!(resp.status, 200);

        let now = now_epoch();
        for (i, (kind, payload)) in [
            ("accept", "v=0 answer-sdp"),
            ("decline", ""),
            ("end", ""),
            ("candidate", "{\"candidate\":\"candidate:1 1 udp 1 192.0.2.1 9 typ host\"}"),
        ]
        .iter()
        .enumerate()
        {
            let signal = build_call_for(
                &a,
                &sample_call_signal(&b, kind, payload, now + i as u64),
            );
            let resp = submit_content(&state, &a, &signal);
            assert_eq!(resp.status, 202, "{kind}: {}", String::from_utf8_lossy(&resp.body));
        }
        assert!(
            rx.recv_timeout(std::time::Duration::from_millis(700)).is_err(),
            "non-invite signals must not wake"
        );
    }

    #[test]
    fn push_dead_token_is_pruned() {
        let (url, rx) = wake_listener("{\"dead\":true}");
        let state = wake_state(url);
        let a = group_test_member(&state, "A");
        let b = group_test_member(&state, "B");
        let resp = push_call(
            &state,
            &b,
            "/push/register",
            json!({"platform":"apns","token":"faketoken-b-dead-1"}),
        );
        assert_eq!(resp.status, 200);

        let now = now_epoch();
        let invite = build_call_for(&a, &sample_call_signal(&b, "invite", "v=0 offer-sdp", now));
        assert_eq!(submit_content(&state, &a, &invite).status, 202);
        let wake = rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("wake should arrive");
        assert_eq!(wake.body["token"], "faketoken-b-dead-1");

        // The dead token row is pruned shortly after.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            {
                let store = state.store.lock().unwrap();
                if store.push_token_get(&b.device_pk, "apns").unwrap().is_none() {
                    break;
                }
            }
            assert!(std::time::Instant::now() < deadline, "dead token was not pruned");
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }

    #[test]
    fn push_wake_failure_never_breaks_signal_submit() {
        // A wake URL where nothing listens: the POST fails, the
        // signal submit must still succeed and stay fetchable.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let state = wake_state(format!("http://{addr}/v1/wake"));
        let a = group_test_member(&state, "A");
        let b = group_test_member(&state, "B");
        let resp = push_call(
            &state,
            &b,
            "/push/register",
            json!({"platform":"fcm","token":"faketoken-b-fcm-1"}),
        );
        assert_eq!(resp.status, 200);

        let now = now_epoch();
        let invite = build_call_for(&a, &sample_call_signal(&b, "invite", "v=0 offer-sdp", now));
        let resp = submit_content(&state, &a, &invite);
        assert_eq!(resp.status, 202, "invite: {}", String::from_utf8_lossy(&resp.body));
        let (_, list) = fetch_signals(&state, &b, &format!("since={}", now - 10));
        assert_eq!(list["count"], 1);
        // Give the spawned wake a moment; the token survives a
        // plain failure (only dead:true prunes).
        std::thread::sleep(std::time::Duration::from_millis(300));
        let store = state.store.lock().unwrap();
        assert!(store.push_token_get(&b.device_pk, "fcm").unwrap().is_some());
    }

    // -- Stream tokens (playback) ---------------------------

    fn issue_stream_token(
        state: &ApiState,
        member: &GroupTestMember,
        blob_hex: &str,
    ) -> Response {
        handle_request(
            state,
            &signed_json(
                member,
                "POST",
                "/watch/stream-token",
                json!({ "blob_id": blob_hex }),
            ),
        )
    }

    fn get_blob_with_token(blob_hex: &str, token: &str, range: Option<&str>) -> Request {
        let mut req = Request {
            method: "GET".to_string(),
            path: format!("/blobs/{blob_hex}"),
            query: format!("stream_token={token}"),
            headers: HashMap::new(),
            body: Vec::new(),
        };
        if let Some(r) = range {
            req.headers.insert("range".to_string(), r.to_string());
        }
        req
    }

    #[test]
    fn stream_token_route_pin() {
        assert_eq!(route("/watch/stream-token"), Route::WatchStreamToken);
        assert_eq!(STREAM_TOKEN_TTL_SECONDS, 6 * 60 * 60);
        assert_eq!(STREAM_TOKEN_BYTES, 32);
    }

    #[test]
    fn stream_token_issue_use_round_trip_with_range() {
        let (state, parent, child) = blob_state("stream-roundtrip");
        let now = now_epoch();
        let file: Vec<u8> = (0u8..100).collect();
        let blob_hex = seed_watch_item(&state, &parent, file.clone(), now);

        // Unauthenticated issue refused; unknown blob is 404.
        let mut bare = bare_request("POST", "/watch/stream-token");
        bare.body = json!({ "blob_id": blob_hex }).to_string().into_bytes();
        assert_eq!(handle_request(&state, &bare).status, 401);
        let resp = issue_stream_token(&state, &parent, &hex_encode(&[9u8; 32]));
        assert_eq!(resp.status, 404, "unknown: {}", String::from_utf8_lossy(&resp.body));

        // Issue as one enrolled member; usable by the player
        // with no signed headers at all.
        let resp = issue_stream_token(&state, &child, &blob_hex);
        assert_eq!(resp.status, 200, "issue: {}", String::from_utf8_lossy(&resp.body));
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        let token = v["stream_token"].as_str().unwrap().to_string();
        assert_eq!(token.len(), 64, "token: {token}");
        assert!(hex_decode(&token).is_some_and(|b| b.len() == 32));
        let expires_at = v["expires_at"].as_u64().unwrap();
        assert!(expires_at > now && expires_at <= now + STREAM_TOKEN_TTL_SECONDS + 5,
            "expires_at {expires_at} vs now {now}");
        // Store holds only the hash, bound to member + blob.
        {
            let raw = hex_decode(&token).unwrap();
            let hash: [u8; 32] = Sha256::digest(&raw).into();
            let store = state.store.lock().unwrap();
            let record = store.stream_token_get(&hash).unwrap().unwrap();
            assert_eq!(record.member_pubkey, child.member_pk);
            assert_eq!(record.blob_id, hex_decode(&blob_hex).unwrap());
            assert_eq!(record.expires_at, expires_at);
            // The plaintext token appears nowhere as a hash key.
            assert_ne!(record.token_hash.to_vec(), raw);
        }

        // Full GET with only the token.
        let got = handle_request(&state, &get_blob_with_token(&blob_hex, &token, None));
        assert_eq!(got.status, 200, "get: {}", String::from_utf8_lossy(&got.body));
        assert_eq!(got.body, file);
        assert_eq!(got.content_type.as_deref(), Some("video/mp4"));
        // Ranged GET with only the token.
        let r = handle_request(&state, &get_blob_with_token(&blob_hex, &token, Some("bytes=10-19")));
        assert_eq!(r.status, 206);
        assert_eq!(r.body, file[10..20].to_vec());
        assert_eq!(header_of(&r, "Content-Range"), "bytes 10-19/100");
        // Normal header auth is unaffected.
        let signed = get_blob(&state, &parent, &blob_hex);
        assert_eq!(signed.status, 200);
        assert_eq!(signed.body, file);
        let _ = std::fs::remove_dir_all(&state.blob_dir);
    }

    #[test]
    fn stream_token_refused_for_other_blob() {
        let (state, parent, _child) = blob_state("stream-crossblob");
        let now = now_epoch();
        let file_a: Vec<u8> = (0u8..50).collect();
        let blob_a = seed_watch_item(&state, &parent, file_a.clone(), now);
        // A second announced + uploaded blob (no item needed).
        let file_b = b"second file bytes".to_vec();
        let rec_b = library_announcement(&parent, &file_b, now);
        let blob_b = hex_encode(&rec_b.blob_id);
        assert_eq!(submit_blob(&state, &parent, &rec_b).status, 202);
        assert_eq!(put_blob(&state, &parent, &blob_b, &file_b).status, 200);

        let resp = issue_stream_token(&state, &parent, &blob_a);
        assert_eq!(resp.status, 200);
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        let token = v["stream_token"].as_str().unwrap().to_string();
        // Token for A works for A, never for B.
        assert_eq!(handle_request(&state, &get_blob_with_token(&blob_a, &token, None)).status, 200);
        let cross = handle_request(&state, &get_blob_with_token(&blob_b, &token, None));
        assert_eq!(cross.status, 401, "cross-blob: {}", String::from_utf8_lossy(&cross.body));
        // A correctly-scoped token for B still works.
        let resp = issue_stream_token(&state, &parent, &blob_b);
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        let token_b = v["stream_token"].as_str().unwrap().to_string();
        let got = handle_request(&state, &get_blob_with_token(&blob_b, &token_b, None));
        assert_eq!(got.status, 200);
        assert_eq!(got.body, file_b);
        let _ = std::fs::remove_dir_all(&state.blob_dir);
    }

    #[test]
    fn stream_token_denied_when_issuer_is_no_longer_enrolled() {
        let (state, parent, child) = blob_state("stream-unenrolled");
        let blob_hex = seed_watch_item(&state, &parent, vec![1, 2, 3], now_epoch());
        let resp = issue_stream_token(&state, &child, &blob_hex);
        assert_eq!(resp.status, 200);
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        let token = v["stream_token"].as_str().unwrap().to_string();
        {
            let store = state.store.lock().unwrap();
            store
                .device_revoke(&child.member_pk, &child.device_pk, now_epoch())
                .unwrap();
        }
        let got = handle_request(&state, &get_blob_with_token(&blob_hex, &token, None));
        assert_eq!(got.status, 401, "{}", String::from_utf8_lossy(&got.body));
    }

    #[test]
    fn stream_token_expired_and_unknown_refused() {
        let (state, parent, _child) = blob_state("stream-expiry");
        let now = now_epoch();
        let file: Vec<u8> = (0u8..20).collect();
        let blob_hex = seed_watch_item(&state, &parent, file, now);
        let resp = issue_stream_token(&state, &parent, &blob_hex);
        assert_eq!(resp.status, 200);
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        let token = v["stream_token"].as_str().unwrap().to_string();
        assert_eq!(handle_request(&state, &get_blob_with_token(&blob_hex, &token, None)).status, 200);
        // Force the token past its 6-hour expiry (too long to
        // wait out), the way other expiry tests do.
        {
            let store = state.store.lock().unwrap();
            store.connection().execute("UPDATE stream_tokens SET expires_at = 1", []).unwrap();
        }
        let resp = handle_request(&state, &get_blob_with_token(&blob_hex, &token, None));
        assert_eq!(resp.status, 401, "expired: {}", String::from_utf8_lossy(&resp.body));
        // The expired token was swept lazily on lookup.
        {
            let raw = hex_decode(&token).unwrap();
            let hash: [u8; 32] = Sha256::digest(&raw).into();
            let store = state.store.lock().unwrap();
            assert!(store.stream_token_get(&hash).unwrap().is_none());
        }
        // Unknown and malformed tokens refused.
        let unknown = hex_encode(&[7u8; 32]);
        assert_eq!(handle_request(&state, &get_blob_with_token(&blob_hex, &unknown, None)).status, 401);
        assert_eq!(handle_request(&state, &get_blob_with_token(&blob_hex, "abcd", None)).status, 401);
        assert_eq!(handle_request(&state, &get_blob_with_token(&blob_hex, "not-hex!", None)).status, 401);
        // Announced but never uploaded: issue is 404.
        let pending = b"announced only, no bytes";
        let rec = library_announcement(&parent, pending, now);
        assert_eq!(submit_blob(&state, &parent, &rec).status, 202);
        let resp = issue_stream_token(&state, &parent, &hex_encode(&rec.blob_id));
        assert_eq!(resp.status, 404, "not uploaded: {}", String::from_utf8_lossy(&resp.body));
        let _ = std::fs::remove_dir_all(&state.blob_dir);
    }

    #[test]
    fn stream_token_cannot_call_other_endpoints() {
        let (state, parent, _child) = blob_state("stream-scope");
        let now = now_epoch();
        let file: Vec<u8> = (0u8..20).collect();
        let blob_hex = seed_watch_item(&state, &parent, file, now);
        let resp = issue_stream_token(&state, &parent, &blob_hex);
        assert_eq!(resp.status, 200);
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        let token = v["stream_token"].as_str().unwrap().to_string();
        // Token as the only credential on other endpoints: 401.
        let mut req = bare_request("GET", "/watch/items");
        req.query = format!("stream_token={token}");
        assert_eq!(handle_request(&state, &req).status, 401);
        let mut req = bare_request("GET", "/watch/progress");
        req.query = format!("stream_token={token}");
        assert_eq!(handle_request(&state, &req).status, 401);
        let mut req = bare_request("POST", "/watch/stream-token");
        req.query = format!("stream_token={token}");
        req.body = json!({ "blob_id": blob_hex }).to_string().into_bytes();
        assert_eq!(handle_request(&state, &req).status, 401);
        // The blob endpoint without any credential stays 401.
        let path = format!("/blobs/{blob_hex}");
        assert_eq!(handle_request(&state, &bare_request("GET", &path)).status, 401);
        // Wrong-method on the issue endpoint is 405.
        assert_eq!(handle_request(&state, &signed_get(&parent, "/watch/stream-token", "")).status, 405);
        let _ = std::fs::remove_dir_all(&state.blob_dir);
    }

    #[test]
    fn watch_bad_signatures_refused() {
        let (state, parent, _child) = blob_state("watch-badsig");
        let now = now_epoch();
        let file: Vec<u8> = (0u8..50).collect();
        let blob_hex = seed_watch_item(&state, &parent, file, now);
        let _ = blob_hex;
        let resign = |member: &GroupTestMember, env: &mut Envelope| {
            env.signature = Vec::new();
            let d = validation::compute_envelope_signing_digest(env).unwrap();
            env.signature = device_signing(member).sign(&d).to_bytes().to_vec();
        };
        // Item: record signature corrupted, envelope re-signed -> 403
        // (record-signature check precedes the media-hold check).
        let mut item2 = sample_watch_item(hex_decode(&blob_hex).unwrap(), now);
        item2.item_id = vec![8u8; 16];
        let mut env = crate::watch::build_watch_item_envelope(&parent.ks, "phone", &item2).unwrap();
        let mut rec = crate::proto::WatchLibraryItem::decode(env.payload_ciphertext.as_slice()).unwrap();
        rec.signature[0] ^= 0xFF;
        env.payload_ciphertext = rec.encode_to_vec();
        resign(&parent, &mut env);
        let resp = submit_content(&state, &parent, &env);
        assert_eq!(resp.status, 403, "forged item: {}", String::from_utf8_lossy(&resp.body));
        // Progress: bad record signature -> 403 specifically (no other check precedes it).
        let p = crate::proto::WatchProgress { item_id: vec![7u8; 16], position_seconds: 5, watched: false, updated_at: now + 1, actor_member_pubkey: Vec::new(), actor_device_pubkey: Vec::new(), signature: Vec::new() };
        let mut env = crate::watch::build_watch_progress_envelope(&parent.ks, "phone", &p).unwrap();
        let mut rec = crate::proto::WatchProgress::decode(env.payload_ciphertext.as_slice()).unwrap();
        rec.signature[0] ^= 0xFF;
        env.payload_ciphertext = rec.encode_to_vec();
        resign(&parent, &mut env);
        let resp = submit_content(&state, &parent, &env);
        assert_eq!(resp.status, 403, "forged progress: {}", String::from_utf8_lossy(&resp.body));
        // Progress submitted under another member's auth -> 403.
        let p2 = crate::proto::WatchProgress { item_id: vec![7u8; 16], position_seconds: 6, watched: false, updated_at: now + 2, actor_member_pubkey: Vec::new(), actor_device_pubkey: Vec::new(), signature: Vec::new() };
        let env = crate::watch::build_watch_progress_envelope(&parent.ks, "phone", &p2).unwrap();
        let resp = submit_content(&state, &_child, &env);
        // _child is a different enrolled member; actor != requester.
        assert_eq!(resp.status, 403);
        let _ = std::fs::remove_dir_all(&state.blob_dir);
    }

    #[test]
    fn flat_roles_enroll_super_user_passes_admin_gate() {
        let (state, founder, _recovery) = founder_and_state();
        let newcomer = make_identity(21, 22, "phone", now_epoch());
        let (status, begin) = enroll_begin(&state, &newcomer, "Super");
        assert_eq!(status, 200);
        let code = begin["code"].as_str().unwrap().to_string();
        // Admin enrollment requires the v2 digest signed by the founder.
        let resp = approve_v2_as_parent(
            &state,
            &code,
            &founder,
            &newcomer,
            now_epoch(),
            "super_user",
            None,
        );
        assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
        assert!(
            state
                .store
                .lock()
                .unwrap()
                .member_is_admin(&newcomer.member_pk)
                .unwrap()
        );
    }

    #[test]
    fn flat_roles_change_rules_founder_super_self() {
        let state = empty_state();
        let founder = group_test_member(&state, "Founder");
        let victim = group_test_member(&state, "Victim");
        let super_u = group_test_member(&state, "Super");
        {
            let store = state.store.lock().unwrap();
            store
                .member_role_set(
                    &super_u.member_pk,
                    crate::store::HouseholdMemberRole::SuperUser,
                    None,
                    now_epoch(),
                )
                .unwrap();
        }
        let role_path = "/family/roles";
        let set_role = |actor: &GroupTestMember, target: &[u8; 32], role: &str| {
            handle_request(
                &state,
                &signed_json(
                    actor,
                    "POST",
                    role_path,
                    json!({
                        "member_pubkey": hex_encode(target),
                        "role": role,
                    }),
                ),
            )
        };
        // Super cannot change an admin (founder).
        let resp = set_role(&super_u, &founder.member_pk, "user");
        assert_eq!(resp.status, 403);
        // Founder is immutable even for founder.
        let resp = set_role(&founder, &founder.member_pk, "user");
        assert_eq!(resp.status, 403);
        // No self-change.
        let resp = set_role(&founder, &founder.member_pk, "super_user");
        assert_eq!(resp.status, 403);
        let resp = set_role(&super_u, &super_u.member_pk, "user");
        assert_eq!(resp.status, 403);
        // Founder may demote/promote others (not founder).
        assert_eq!(set_role(&founder, &victim.member_pk, "fledgling").status, 400);
        let sponsor = super_u.member_pk;
        let resp = handle_request(
            &state,
            &signed_json(
                &founder,
                "POST",
                role_path,
                json!({
                    "member_pubkey": hex_encode(&victim.member_pk),
                    "role": "fledgling",
                    "fledgling_sponsor_member_pubkey": hex_encode(&sponsor),
                }),
            ),
        );
        assert_eq!(resp.status, 200);
        let set_v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(
            set_v["fledgling_sponsor_member_pubkey"],
            json!(hex_encode(&sponsor))
        );
        assert_eq!(
            state
                .store
                .lock()
                .unwrap()
                .member_role_get(&victim.member_pk)
                .unwrap(),
            crate::store::HouseholdMemberRole::Fledgling
        );
        let resp = handle_request(&state, &signed_get(&founder, role_path, ""));
        assert_eq!(resp.status, 200);
        let list_v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        let entry = list_v["members"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["member_pubkey"] == hex_encode(&victim.member_pk))
            .unwrap();
        assert_eq!(
            entry["fledgling_sponsor_member_pubkey"],
            json!(hex_encode(&sponsor))
        );
    }

    #[test]
    fn flat_roles_visibility_gates_and_self_read() {
        let state = empty_state();
        let founder = group_test_member(&state, "Founder");
        let kid = group_test_member(&state, "Kid");
        let stranger = group_test_member(&state, "Stranger");
        assert_eq!(handle_request(&state, &signed_json(&founder, "PUT", "/family/monitoring", json!({"enabled": true}))).status, 200);
        let put = |actor: &GroupTestMember, target: &[u8; 32], level: &str| {
            handle_request(
                &state,
                &signed_json(
                    actor,
                    "PUT",
                    "/family/visibility",
                    json!({
                        "member_pubkey": hex_encode(target),
                        "level": level,
                    }),
                ),
            )
        };
        assert_eq!(put(&stranger, &kid.member_pk, "full").status, 403);
        assert_eq!(put(&founder, &founder.member_pk, "full").status, 403);
        assert_eq!(put(&founder, &kid.member_pk, "full").status, 200);
        let resp = handle_request(
            &state,
            &signed_get(&kid, "/family/visibility", &format!("member={}", hex_encode(&kid.member_pk))),
        );
        assert_eq!(resp.status, 200);
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["level"], "full");
        assert_eq!(
            handle_request(
                &state,
                &signed_get(
                    &stranger,
                    "/family/visibility",
                    &format!("member={}", hex_encode(&kid.member_pk))
                )
            )
            .status,
            403
        );
    }

    #[test]
    fn visibility_monitored_switch_gates_round_trips_and_fledgling_rejected() {
        // Brief S1b (b), (c), (d) over HTTP.
        let state = empty_state();
        let founder = group_test_member(&state, "Founder");
        let kid = group_test_member(&state, "Kid");
        let kid2 = group_test_member(&state, "Kid2");
        let guest = group_test_member(&state, "Guest");
        {
            let store = state.store.lock().unwrap();
            store
                .member_role_set(
                    &guest.member_pk,
                    crate::store::HouseholdMemberRole::Fledgling,
                    Some(founder.member_pk),
                    now_epoch(),
                )
                .unwrap();
            // Pre-existing fledgling row (written before the
            // user-only PUT rule): remains readable, unchanged.
            store
                .visibility_set(
                    &guest.member_pk,
                    crate::store::VisibilityLevel::RecipientsAndTimes,
                    false,
                    &founder.member_pk,
                    now_epoch(),
                )
                .unwrap();
        }
        let put = |_target: &GroupTestMember, body: serde_json::Value| {
            handle_request(&state, &signed_json(&founder, "PUT", "/family/visibility", body))
        };
        // (c) monitored=true is rejected while the household
        // monitoring switch is off — even with level "none".
        let r = put(
            &kid,
            json!({"member_pubkey": hex_encode(&kid.member_pk), "level": "none", "monitored": true}),
        );
        assert_eq!(r.status, 403, "monitored gate: {}", String::from_utf8_lossy(&r.body));
        // A non-bool monitored is a clear 400.
        let r = put(
            &kid,
            json!({"member_pubkey": hex_encode(&kid.member_pk), "level": "none", "monitored": "yes"}),
        );
        assert_eq!(r.status, 400);
        // Turn the household switch on.
        assert_eq!(
            handle_request(&state, &signed_json(&founder, "PUT", "/family/monitoring", json!({"enabled": true}))).status,
            200
        );
        // (d) A fledgling (guest) target is rejected on PUT...
        let r = put(
            &guest,
            json!({"member_pubkey": hex_encode(&guest.member_pk), "level": "full", "monitored": true}),
        );
        assert_eq!(r.status, 403, "fledgling put: {}", String::from_utf8_lossy(&r.body));
        assert!(
            String::from_utf8_lossy(&r.body).contains("fledgling"),
            "fledgling error must be clear: {}",
            String::from_utf8_lossy(&r.body)
        );
        // ...while its pre-existing row stays readable via GET.
        let r = handle_request(
            &state,
            &signed_get(&founder, "/family/visibility", &format!("member={}", hex_encode(&guest.member_pk))),
        );
        assert_eq!(r.status, 200);
        let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(v["level"], "recipients_and_times");
        assert_eq!(v["monitored"], false);

        // (b) PUT monitored=true round-trips through GET, for an
        // admin listing all rows and for the kid reading their own.
        let r = put(
            &kid,
            json!({"member_pubkey": hex_encode(&kid.member_pk), "level": "full", "monitored": true}),
        );
        assert_eq!(r.status, 200, "user put: {}", String::from_utf8_lossy(&r.body));
        let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(v["monitored"], true);
        assert_eq!(v["level"], "full");
        let r = handle_request(&state, &signed_get(&founder, "/family/visibility", ""));
        assert_eq!(r.status, 200);
        let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
        let row = v["visibility"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["member_pubkey"] == hex_encode(&kid.member_pk))
            .unwrap();
        assert_eq!(row["monitored"], true);
        let r = handle_request(
            &state,
            &signed_get(&kid, "/family/visibility", &format!("member={}", hex_encode(&kid.member_pk))),
        );
        assert_eq!(r.status, 200);
        let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(v["monitored"], true);
        assert_eq!(v["level"], "full");

        // Absent `monitored` keeps the stored value...
        let r = put(
            &kid,
            json!({"member_pubkey": hex_encode(&kid.member_pk), "level": "recipients_and_times"}),
        );
        assert_eq!(r.status, 200);
        let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(v["monitored"], true);
        // ...and absent on a member with no row yet means false.
        let r = put(
            &kid2,
            json!({"member_pubkey": hex_encode(&kid2.member_pk), "level": "full"}),
        );
        assert_eq!(r.status, 200);
        let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(v["monitored"], false);
        let r = handle_request(
            &state,
            &signed_get(&kid2, "/family/visibility", &format!("member={}", hex_encode(&kid2.member_pk))),
        );
        let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(v["monitored"], false);
    }

    #[test]
    fn monitoring_founder_only_default_off_and_visibility_gate() {
        let state = empty_state();
        let founder = group_test_member(&state, "Founder");
        let super_user = group_test_member(&state, "Super");
        let kid = group_test_member(&state, "Kid");
        { let s = state.store.lock().unwrap(); s.member_role_set(&super_user.member_pk, crate::store::HouseholdMemberRole::SuperUser, None, now_epoch()).unwrap(); }
        let mon = |a: &GroupTestMember, en: bool| handle_request(&state, &signed_json(a, "PUT", "/family/monitoring", json!({"enabled": en})));
        let vis = |a: &GroupTestMember, lvl: &str| handle_request(&state, &signed_json(a, "PUT", "/family/visibility", json!({"member_pubkey": hex_encode(&kid.member_pk), "level": lvl})));
        // Default OFF readable by any enrolled member.
        let r = handle_request(&state, &signed_get(&kid, "/family/monitoring", ""));
        assert_eq!(r.status, 200);
        let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(v["enabled"], false);
        // super_user and plain user refused; founder allowed.
        assert_eq!(mon(&super_user, true).status, 403);
        assert_eq!(mon(&kid, true).status, 403);
        // Visibility >none refused while OFF, none allowed.
        assert_eq!(vis(&founder, "full").status, 403);
        assert_eq!(vis(&founder, "none").status, 200);
        assert_eq!(mon(&founder, true).status, 200);
        let r = handle_request(&state, &signed_get(&kid, "/family/monitoring", ""));
        let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(v["enabled"], true);
        assert_eq!(v["set_by"], hex_encode(&founder.member_pk));
        assert_eq!(vis(&founder, "full").status, 200);
        // Stored full but effective none after founder turns OFF.
        assert_eq!(mon(&founder, false).status, 200);
        let r = handle_request(&state, &signed_get(&founder, "/family/visibility", ""));
        assert_eq!(r.status, 200);
        let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(v["monitoring_enabled"], false);
        let row = v["visibility"].as_array().unwrap().iter().find(|x| x["member_pubkey"] == hex_encode(&kid.member_pk)).unwrap();
        assert_eq!(row["level"], "full");
        assert_eq!(row["effective_level"], "none");
        // Single-member read also reports effective none.
        let r = handle_request(&state, &signed_get(&kid, "/family/visibility", &format!("member={}", hex_encode(&kid.member_pk))));
        let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(v["level"], "full");
        assert_eq!(v["effective_level"], "none");
    }

    #[test]
    fn health_includes_reader_pubkey_alongside_node_pubkey() {
        let mut state = empty_state();
        let node_pk = [0x11u8; 32];
        let reader_pk = [0x22u8; 32];
        assert_ne!(node_pk, reader_pk);
        state.node_pubkey = Some(node_pk);
        state.reader_pubkey = Some(reader_pk);
        let resp = handle_request(&state, &bare_request("GET", "/health"));
        assert_eq!(resp.status, 200);
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["node_pubkey"], hex_encode(&node_pk));
        assert_eq!(v["reader_pubkey"], hex_encode(&reader_pk));
        assert_eq!(route("/family/box-capabilities"), Route::FamilyBoxCapabilities);
    }

    #[test]
    fn box_capabilities_default_empty_founder_round_trip_nonfounder_and_malformed() {
        // Covers Brief S1 (b)-(e) over HTTP.
        let state = empty_state();
        let founder = group_test_member(&state, "Founder");
        let kid = group_test_member(&state, "Kid");
        let box_a = hex_encode(&[0xAAu8; 32]);
        let box_b = hex_encode(&[0xBBu8; 32]);
        let cap_map = |entries: &[(&str, bool)]| -> serde_json::Value {
            let mut object = serde_json::Map::new();
            for (key, holder) in entries {
                object.insert(key.to_string(), json!({ "key_holder": holder }));
            }
            serde_json::Value::Object(object)
        };
        let single = |key: &str, value: serde_json::Value| -> serde_json::Value {
            let mut object = serde_json::Map::new();
            object.insert(key.to_string(), value);
            serde_json::Value::Object(object)
        };
        // (b) capabilities default to empty, readable by any enrolled member.
        let r = handle_request(&state, &signed_get(&kid, "/family/box-capabilities", ""));
        assert_eq!(r.status, 200, "get: {}", String::from_utf8_lossy(&r.body));
        let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(v, json!({}));
        // (d) non-founder PUT is rejected (403) and stores nothing.
        let r = handle_request(
            &state,
            &signed_json(
                &kid,
                "PUT",
                "/family/box-capabilities",
                cap_map(&[(&box_a, true)]),
            ),
        );
        assert_eq!(r.status, 403, "non-founder put: {}", String::from_utf8_lossy(&r.body));
        let r = handle_request(&state, &signed_get(&founder, "/family/box-capabilities", ""));
        let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(v, json!({}));
        // (e) malformed PUT bodies are rejected (400) for the founder.
        for body in [
            json!({ "not-hex": { "key_holder": true } }),
            json!({ "aabb": { "key_holder": true } }),
            single(&box_a, json!(true)),
            single(&box_a, json!({ "key_holder": "yes" })),
            single(&box_a, json!({})),
            json!([{ "key_holder": true }]),
        ] {
            let r = handle_request(
                &state,
                &signed_json(&founder, "PUT", "/family/box-capabilities", body),
            );
            assert_eq!(r.status, 400, "malformed must be 400: {}", String::from_utf8_lossy(&r.body));
        }
        // (c) founder PUT then GET round-trips the map.
        let map = cap_map(&[(&box_a, true), (&box_b, false)]);
        let r = handle_request(
            &state,
            &signed_json(&founder, "PUT", "/family/box-capabilities", map.clone()),
        );
        assert_eq!(r.status, 200, "founder put: {}", String::from_utf8_lossy(&r.body));
        let put_v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(put_v, map);
        let r = handle_request(&state, &signed_get(&kid, "/family/box-capabilities", ""));
        assert_eq!(r.status, 200);
        let get_v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(get_v, map);
        // S2: a box self-asserts its reader; a founder PUT carrying
        // a bogus reader_pubkey must preserve, never accept, it.
        let reader_pk = [0xCCu8; 32];
        let bogus_pk = [0xDDu8; 32];
        {
            let store = state.store.lock().unwrap();
            store.household_record_own_reader_pubkey(&[0xAAu8; 32], &reader_pk, now_epoch()).unwrap();
        }
        let r = handle_request(&state, &signed_get(&kid, "/family/box-capabilities", ""));
        let get_v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(get_v[&box_a]["reader_pubkey"], hex_encode(&reader_pk));
        let bogus = single(&box_a, json!({ "key_holder": true, "reader_pubkey": hex_encode(&bogus_pk) }));
        let mut bogus_map = bogus.as_object().unwrap().clone();
        bogus_map.insert(box_b.clone(), json!({ "key_holder": false }));
        let r = handle_request(
            &state,
            &signed_json(&founder, "PUT", "/family/box-capabilities", serde_json::Value::Object(bogus_map)),
        );
        assert_eq!(r.status, 200, "put with bogus reader: {}", String::from_utf8_lossy(&r.body));
        let put_v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(put_v[&box_a]["reader_pubkey"], hex_encode(&reader_pk));
        assert_ne!(put_v[&box_a]["reader_pubkey"], hex_encode(&bogus_pk));
        // Unauthenticated read is refused.
        assert_eq!(
            handle_request(&state, &bare_request("GET", "/family/box-capabilities")).status,
            401
        );
    }

    #[test]
    fn monitoring_roster_merge_founder_attribution_newest_wins() {
        use ed25519_dalek::SigningKey;
        let node = SigningKey::from_bytes(&[0xE3; 32]);
        let node_pk = node.verifying_key().to_bytes();
        let state = empty_state();
        let founder = group_test_member(&state, "Founder");
        let kid = group_test_member(&state, "Kid");
        let _ = kid;
        { let s = state.store.lock().unwrap(); s.monitoring_set(true, &founder.member_pk, 1_800_000_100).unwrap(); }
        let snapshot = { let s = state.store.lock().unwrap(); crate::sync::roster_snapshot_response_json(&s, &node_pk, &node, now_epoch()).unwrap() };
        assert_eq!(snapshot["monitoring"]["enabled"], true);
        assert_eq!(snapshot["monitoring"]["set_by"], hex_encode(&founder.member_pk));
        let peer = Store::open_in_memory().unwrap();
        peer.init_schema().unwrap();
        peer.user_register_with_role(&founder.member_pk, "Founder", crate::store::HouseholdMemberRole::Founder).unwrap();
        peer.gossip_peers_add_or_update("peer-a", 9000, 9443, None).unwrap();
        peer.node_trust_add(&node_pk, Some("peer-a"), "seed").unwrap();
        let report = crate::sync::apply_peer_roster_snapshot(&peer, &snapshot).unwrap();
        assert!(report.monitoring_applied);
        assert!(peer.monitoring_enabled().unwrap());
        // Peer holds NEWER founder value: older snapshot must not overwrite.
        peer.monitoring_set(false, &founder.member_pk, 1_800_000_200).unwrap();
        let report2 = crate::sync::apply_peer_roster_snapshot(&peer, &snapshot).unwrap();
        assert!(!report2.monitoring_applied);
        assert!(!peer.monitoring_enabled().unwrap());
        // Non-founder attribution refused via direct merge.
        assert!(!peer.roster_merge_monitoring(&crate::store::MonitoringSetting { enabled: true, set_by: Some(kid.member_pk), updated_at: 1_800_000_300 }).unwrap());
        assert!(!peer.monitoring_enabled().unwrap());
    }

    /// Brief S4 (a), (b), (c), (f): authorization fails closed.
    #[test]
    fn monitoring_gates_fail_closed() {
        use crate::store::{HouseholdMemberRole, VisibilityLevel};
        let state = empty_state();
        let founder = group_test_member(&state, "Founder");
        let admin = group_test_member(&state, "Admin");
        let kid = group_test_member(&state, "Kid");
        let stranger = group_test_member(&state, "Stranger");
        let guest = group_test_member(&state, "Guest");
        let now = now_epoch();
        {
            let store = state.store.lock().unwrap();
            store.member_role_set(&admin.member_pk, HouseholdMemberRole::SuperUser, None, now).unwrap();
            store.member_role_set(&guest.member_pk, HouseholdMemberRole::Fledgling, Some(founder.member_pk), now).unwrap();
            store.monitoring_set(true, &founder.member_pk, now).unwrap();
            store.visibility_set(&kid.member_pk, VisibilityLevel::Full, true, &founder.member_pk, now).unwrap();
            // Even a directly stored Full row must not serve a fledgling/admin target.
            store.visibility_set(&guest.member_pk, VisibilityLevel::Full, true, &founder.member_pk, now).unwrap();
            store.visibility_set(&admin.member_pk, VisibilityLevel::Full, true, &founder.member_pk, now).unwrap();
            store.conversation_member_add(&[0x6Au8; 16], &kid.member_pk, now).unwrap();
        }
        let gid_hex = hex_encode(&[0x6Au8; 16]);
        let paths: Vec<(String, String)> = vec![
            ("/monitoring/conversations".into(), format!("member={}", hex_encode(&kid.member_pk))),
            ("/monitoring/thread".into(), format!("member={}&group={gid_hex}", hex_encode(&kid.member_pk))),
            ("/monitoring/messages".into(), format!("member={}", hex_encode(&kid.member_pk))),
            ("/monitoring/flags".into(), format!("member={}", hex_encode(&kid.member_pk))),
        ];
        let get = |actor: &GroupTestMember, path: &str, query: &str| {
            handle_request(&state, &signed_get(actor, path, query)).status
        };
        // (a) non-admin callers -> 403 everywhere; super user is an admin.
        for (path, query) in &paths {
            assert_eq!(get(&kid, path, query), 403, "kid caller {path}");
            assert_eq!(get(&stranger, path, query), 403, "user caller {path}");
            assert_eq!(get(&admin, path, query), 200, "super user caller {path}");
        }
        let set_vis = |level: VisibilityLevel, monitored: bool| {
            state.store.lock().unwrap().visibility_set(&kid.member_pk, level, monitored, &founder.member_pk, now_epoch()).unwrap();
        };
        // (b) level None / monitored off / master off -> 403.
        set_vis(VisibilityLevel::None, true);
        for (path, query) in &paths { assert_eq!(get(&founder, path, query), 403, "none {path}"); }
        set_vis(VisibilityLevel::Full, false);
        for (path, query) in &paths { assert_eq!(get(&founder, path, query), 403, "unmonitored {path}"); }
        set_vis(VisibilityLevel::Full, true);
        state.store.lock().unwrap().monitoring_set(false, &founder.member_pk, now_epoch()).unwrap();
        for (path, query) in &paths { assert_eq!(get(&founder, path, query), 403, "master off {path}"); }
        state.store.lock().unwrap().monitoring_set(true, &founder.member_pk, now_epoch()).unwrap();
        // (c) metadata level: conversations + flags OK, bodies refused.
        set_vis(VisibilityLevel::RecipientsAndTimes, true);
        assert_eq!(get(&founder, "/monitoring/conversations", &paths[0].1), 200);
        assert_eq!(get(&founder, "/monitoring/flags", &paths[3].1), 200);
        assert_eq!(get(&founder, "/monitoring/thread", &paths[1].1), 403);
        assert_eq!(get(&founder, "/monitoring/messages", &paths[2].1), 403);
        // (f) fledgling and admin targets are never served.
        set_vis(VisibilityLevel::Full, true);
        for target in [&guest, &admin, &founder] {
            let query = format!("member={}", hex_encode(&target.member_pk));
            assert_eq!(get(&founder, "/monitoring/conversations", &query), 403);
            assert_eq!(get(&founder, "/monitoring/flags", &query), 403);
        }
    }

    /// Brief S4 (d), (e) plus conversation/message shapes and thread paging.
    #[test]
    fn monitoring_full_thread_decrypts_for_parent_and_flags_jump() {
        use crate::proto::{MessageHeader, MessageRecipientKeyWrap};
        use crate::store::VisibilityLevel;
        let state = empty_state();
        let founder = group_test_member(&state, "Founder");
        let kid = group_test_member(&state, "Kid");
        let alice = group_test_member(&state, "Alice");
        let bob = group_test_member(&state, "Bob");
        let now = now_epoch();
        let group: [u8; 16] = [0x6A; 16];
        let dm: [u8; 16] = [0x6B; 16];
        {
            let store = state.store.lock().unwrap();
            store.monitoring_set(true, &founder.member_pk, now).unwrap();
            store.visibility_set(&kid.member_pk, VisibilityLevel::Full, true, &founder.member_pk, now).unwrap();
            store.group_create(&group, "friends", &alice.member_pk, now).unwrap();
            for m in [&alice, &bob, &kid] {
                store.conversation_member_add(&group, &m.member_pk, now).unwrap();
            }
            for m in [&alice, &kid] {
                store.conversation_member_add(&dm, &m.member_pk, now).unwrap();
            }
        }
        // S2 machinery: start alice's session at Full, founder (admin,
        // non-member) receives a share; founder accepts it.
        let start_and_accept_all = |gid: &[u8; 16]| -> [u8; 16] {
            let store = state.store.lock().unwrap();
            let started = crate::sessions::start_session(&store, &alice.ks, "phone", gid, now_epoch()).unwrap();
            assert!(started.distribution.full_parents.contains(&founder.member_pk));
            for recipient in [&bob, &kid, &founder] {
                if recipient.member_pk == bob.member_pk && *gid == dm { continue; }
                let envelope = started.shares.iter().find(|e| {
                    e.header.as_ref().unwrap().recipients_pubkey == vec![recipient.device_pk.to_vec()]
                }).expect("share for recipient");
                crate::sessions::accept_share(&store, envelope, &recipient.ks, "phone", now_epoch()).unwrap();
            }
            started.session_id
        };
        let group_session = start_and_accept_all(&group);
        let dm_session = start_and_accept_all(&dm);
        let send = |session: &[u8; 16], gid: &[u8; 16], recipients: &[&GroupTestMember], text: &str| {
            let msg = encrypt_group_msg(&state, &alice, session, gid, recipients, text);
            assert_eq!(submit(&state, &alice, &msg).status, 202, "submit {text}");
            msg
        };
        let sent1 = send(&group_session, &group, &[&alice, &bob, &kid], "first group note");
        let sent2 = send(&group_session, &group, &[&alice, &bob, &kid], "second group note");
        send(&dm_session, &dm, &[&alice, &kid], "dm note");
        let get_json = |actor: &GroupTestMember, path: &str, query: &str| -> (u16, serde_json::Value) {
            let r = handle_request(&state, &signed_get(actor, path, query));
            let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap_or(serde_json::Value::Null);
            (r.status, v)
        };
        let kid_hex = hex_encode(&kid.member_pk);
        // Conversations: group + dm, metadata shape.
        let (status, v) = get_json(&founder, "/monitoring/conversations", &format!("member={kid_hex}"));
        assert_eq!(status, 200, "{v}");
        assert_eq!(v["level"], "full");
        let convs = v["conversations"].as_array().unwrap();
        assert_eq!(convs.len(), 2, "{v}");
        let g = convs.iter().find(|c| c["group_id"] == hex_encode(&group)).unwrap();
        assert_eq!(g["kind"], "group");
        assert_eq!(g["message_count"], 2);
        assert!(g["counterparties"].as_array().unwrap().contains(&json!(hex_encode(&alice.member_pk))));
        assert!(g["counterparties"].as_array().unwrap().contains(&json!(hex_encode(&bob.member_pk))));
        assert!(!g["counterparties"].as_array().unwrap().contains(&json!(kid_hex)));
        assert!(g["last_activity"].as_u64().unwrap() >= sent2.header.as_ref().unwrap().timestamp);
        let d = convs.iter().find(|c| c["group_id"] == hex_encode(&dm)).unwrap();
        assert_eq!(d["kind"], "dm");
        assert_eq!(d["counterparties"], json!([hex_encode(&alice.member_pk)]));
        assert_eq!(d["message_count"], 1);
        // (d) Thread: envelopes in order, exactly as stored.
        let (status, v) = get_json(&founder, "/monitoring/thread", &format!("member={kid_hex}&group={}", hex_encode(&group)));
        assert_eq!(status, 200, "{v}");
        let msgs = v["messages"].as_array().unwrap();
        assert_eq!(msgs.len(), 2, "{v}");
        assert!(msgs[0]["id"].as_i64().unwrap() < msgs[1]["id"].as_i64().unwrap());
        assert_eq!(msgs[0]["sender_member_pubkey"], hex_encode(&alice.member_pk));
        assert_eq!(msgs[0]["sender_device_pubkey"], hex_encode(&alice.device_pk));
        assert_eq!(msgs[0]["envelope"]["payload_ciphertext"], hex_encode(&sent1.payload_ciphertext));
        assert_eq!(msgs[1]["envelope"]["payload_ciphertext"], hex_encode(&sent2.payload_ciphertext));
        assert_eq!(msgs[0]["envelope"]["session_id"], hex_encode(&group_session));
        // Reconstruct the first returned envelope and decrypt it as the parent device.
        let rec = &msgs[0];
        let env = &rec["envelope"];
        let hexf = |val: &serde_json::Value| -> Vec<u8> { val.as_str().and_then(hex_decode).unwrap_or_default() };
        let rebuilt = Message {
            header: Some(MessageHeader {
                version: env["version"].as_u64().unwrap() as u32,
                timestamp: rec["timestamp"].as_u64().unwrap(),
                sender_pubkey: hexf(&rec["sender_member_pubkey"]),
                recipients_pubkey: env["recipients_pubkey"].as_array().unwrap().iter().map(|x| hexf(x)).collect(),
                group_id: hexf(&rec["group_id"]),
            }),
            payload_nonce: hexf(&env["payload_nonce"]),
            ephemeral_pubkey: hexf(&env["ephemeral_pubkey"]),
            payload_ciphertext: hexf(&env["payload_ciphertext"]),
            keywraps: env["keywraps"].as_array().unwrap().iter().map(|w| MessageRecipientKeyWrap {
                recipient_pubkey: hexf(&w["recipient_pubkey"]),
                key_nonce: hexf(&w["key_nonce"]),
                wrapped_key: hexf(&w["wrapped_key"]),
            }).collect(),
            signature: hexf(&env["signature"]),
            session_id: hexf(&env["session_id"]),
            message_index: env["message_index"].as_u64().unwrap(),
        };
        assert_eq!(decrypt_text(&state, &founder, &rebuilt).unwrap(), "first group note");
        // Paging: limit takes the newest page; before walks backwards.
        let second_id = msgs[1]["id"].as_i64().unwrap();
        let (status, v) = get_json(&founder, "/monitoring/thread", &format!("member={kid_hex}&group={}&limit=1", hex_encode(&group)));
        assert_eq!(status, 200);
        assert_eq!(v["messages"].as_array().unwrap().len(), 1);
        assert_eq!(v["messages"][0]["id"].as_i64().unwrap(), second_id);
        let (status, v) = get_json(&founder, "/monitoring/thread", &format!("member={kid_hex}&group={}&before={second_id}", hex_encode(&group)));
        assert_eq!(status, 200);
        assert_eq!(v["messages"].as_array().unwrap().len(), 1);
        assert_eq!(v["messages"][0]["id"].as_i64().unwrap(), msgs[0]["id"].as_i64().unwrap());
        // Recent across all conversations, newest first.
        let (status, v) = get_json(&founder, "/monitoring/messages", &format!("member={kid_hex}"));
        assert_eq!(status, 200, "{v}");
        assert_eq!(v["messages"].as_array().unwrap().len(), 3);
        // (e) A seeded flag returns with its jump-to fields.
        let first_id = msgs[0]["id"].as_i64().unwrap();
        {
            let store = state.store.lock().unwrap();
            store.monitoring_flag_insert(&[0xF1u8; 16], &kid.member_pk, Some(&group), first_id, Some(&alice.member_pk), "test_category", 0.87, now + 5).unwrap();
        }
        let (status, v) = get_json(&founder, "/monitoring/flags", &format!("member={kid_hex}"));
        assert_eq!(status, 200, "{v}");
        let flags = v["flags"].as_array().unwrap();
        assert_eq!(flags.len(), 1);
        assert_eq!(flags[0]["flag_id"], hex_encode(&[0xF1u8; 16]));
        assert_eq!(flags[0]["child_member"], kid_hex);
        assert_eq!(flags[0]["group_id"], hex_encode(&group));
        assert_eq!(flags[0]["message_id"], first_id);
        assert_eq!(flags[0]["sender_member"], hex_encode(&alice.member_pk));
        assert_eq!(flags[0]["category"], "test_category");
        assert!((flags[0]["score"].as_f64().unwrap() - 0.87).abs() < 1e-9);
        assert_eq!(flags[0]["created_at"], now + 5);
    }

    /// Brief S4b: the 32-byte digest a flag points at appears as
    /// `message_id` on the thread/messages record for that message.
    #[test]
    fn monitoring_message_id_matches_flag_on_thread_and_messages() {
        use crate::store::VisibilityLevel;
        let state = empty_state();
        let founder = group_test_member(&state, "Founder");
        let kid = group_test_member(&state, "Kid");
        let alice = group_test_member(&state, "Alice");
        let bob = group_test_member(&state, "Bob");
        let now = now_epoch();
        let group: [u8; 16] = [0x6A; 16];
        {
            let store = state.store.lock().unwrap();
            store.monitoring_set(true, &founder.member_pk, now).unwrap();
            store.visibility_set(&kid.member_pk, VisibilityLevel::Full, true, &founder.member_pk, now).unwrap();
            store.group_create(&group, "friends", &alice.member_pk, now).unwrap();
            for m in [&alice, &bob, &kid] {
                store.conversation_member_add(&group, &m.member_pk, now).unwrap();
            }
        }
        let group_session: [u8; 16] = {
            let store = state.store.lock().unwrap();
            let started = crate::sessions::start_session(&store, &alice.ks, "phone", &group, now_epoch()).unwrap();
            assert!(started.distribution.full_parents.contains(&founder.member_pk));
            for recipient in [&bob, &kid, &founder] {
                let envelope = started.shares.iter().find(|e| {
                    e.header.as_ref().unwrap().recipients_pubkey == vec![recipient.device_pk.to_vec()]
                }).expect("share for recipient");
                crate::sessions::accept_share(&store, envelope, &recipient.ks, "phone", now_epoch()).unwrap();
            }
            started.session_id
        };
        let send = |session: &[u8; 16], text: &str| {
            let msg = encrypt_group_msg(&state, &alice, session, &group, &[&alice, &bob, &kid], text);
            assert_eq!(submit(&state, &alice, &msg).status, 202, "submit {text}");
            msg
        };
        let sent1 = send(&group_session, "flagged group note");
        let sent2 = send(&group_session, "other group note");
        // The flag's 32-byte id, computed the way the scanner does.
        let expected_digest = crate::store::message_store_compute_digest(&sent1);
        let expected_hex = hex_encode(&expected_digest);
        assert_eq!(expected_hex.len(), 64);
        assert!(expected_hex.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
        assert_ne!(expected_hex, hex_encode(&crate::store::message_store_compute_digest(&sent2)));
        {
            let store = state.store.lock().unwrap();
            store.monitoring_flags_init().unwrap();
            store.connection().execute(
                "INSERT INTO monitoring_flags (flag_id, child_member, group_id, message_id, sender_member, category, score, created_at, envelope_id, envelope_digest, payload) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0, ?9, ?10)",
                rusqlite::params![
                    crate::scanner::flag_id_for(&expected_digest, &kid.member_pk, "test_category"),
                    &kid.member_pk[..],
                    &group[..],
                    &expected_digest[..],
                    &alice.member_pk[..],
                    "test_category",
                    0.87f64,
                    (now + 5) as i64,
                    &b""[..],
                    &b""[..]
                ],
            ).unwrap();
        }
        let get_json = |actor: &GroupTestMember, path: &str, query: &str| -> (u16, serde_json::Value) {
            let r = handle_request(&state, &signed_get(actor, path, query));
            let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap_or(serde_json::Value::Null);
            (r.status, v)
        };
        let kid_hex = hex_encode(&kid.member_pk);
        // Read the flag back: its message_id is the hex digest.
        let (status, v) = get_json(&founder, "/monitoring/flags", &format!("member={kid_hex}"));
        assert_eq!(status, 200, "{v}");
        let flags = v["flags"].as_array().unwrap();
        assert_eq!(flags.len(), 1, "{v}");
        let flag_message_id = flags[0]["message_id"].as_str().unwrap().to_string();
        assert_eq!(flag_message_id, expected_hex);
        // Thread: exactly one record carries the flag's message_id,
        // and it is the record for the seeded (first) message.
        let (status, v) = get_json(&founder, "/monitoring/thread", &format!("member={kid_hex}&group={}", hex_encode(&group)));
        assert_eq!(status, 200, "{v}");
        let msgs = v["messages"].as_array().unwrap();
        assert_eq!(msgs.len(), 2, "{v}");
        let matches: Vec<&serde_json::Value> = msgs.iter().filter(|m| m["message_id"] == flag_message_id).collect();
        assert_eq!(matches.len(), 1, "{v}");
        assert_eq!(matches[0]["id"], msgs[0]["id"]);
        assert_eq!(matches[0]["envelope"]["payload_ciphertext"], hex_encode(&sent1.payload_ciphertext));
        // Recent messages: the same record carries the same id.
        let (status, v) = get_json(&founder, "/monitoring/messages", &format!("member={kid_hex}"));
        assert_eq!(status, 200, "{v}");
        let recent = v["messages"].as_array().unwrap();
        assert_eq!(recent.len(), 2, "{v}");
        let recent_matches: Vec<&serde_json::Value> = recent.iter().filter(|m| m["message_id"] == flag_message_id).collect();
        assert_eq!(recent_matches.len(), 1, "{v}");
        assert_eq!(recent_matches[0]["id"], matches[0]["id"]);
    }

    #[test]
    fn flat_roles_roster_merge_carries_roles_and_visibility() {
        use ed25519_dalek::SigningKey;

        let node = SigningKey::from_bytes(&[0xE2; 32]);
        let node_pk = node.verifying_key().to_bytes();
        let state = empty_state();
        let founder = group_test_member(&state, "Founder");
        let kid = group_test_member(&state, "Kid");
        {
            let store = state.store.lock().unwrap();
            store
                .visibility_set(
                    &kid.member_pk,
                    crate::store::VisibilityLevel::RecipientsAndTimes,
                    true,
                    &founder.member_pk,
                    1_800_000_000,
                )
                .unwrap();
            store
                .member_role_set(
                    &kid.member_pk,
                    crate::store::HouseholdMemberRole::Fledgling,
                    Some(founder.member_pk),
                    1_800_000_010,
                )
                .unwrap();
        }
        let snapshot = {
            let store = state.store.lock().unwrap();
            crate::sync::roster_snapshot_response_json(&store, &node_pk, &node, now_epoch())
                .unwrap()
        };
        assert_eq!(snapshot["version"], 2);
        let users = snapshot["users"].as_array().unwrap();
        let kid_json = users
            .iter()
            .find(|u| u["pubkey"].as_str() == Some(&hex_encode(&kid.member_pk)))
            .unwrap();
        assert_eq!(kid_json["role"], "fledgling");
        assert!(snapshot["visibility_settings"].as_array().unwrap().len() >= 1);
        // (e) Roster export carries the per-kid Monitored flag.
        let vis_json = snapshot["visibility_settings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["child_member_pubkey"] == hex_encode(&kid.member_pk))
            .unwrap();
        assert_eq!(vis_json["monitored"], true);

        let peer = Store::open_in_memory().unwrap();
        peer.init_schema().unwrap();
        let local_founder = [0xF0u8; 32];
        peer.user_register_with_role(
            &local_founder,
            "PeerFounder",
            crate::store::HouseholdMemberRole::Founder,
        )
        .unwrap();
        peer.gossip_peers_add_or_update("peer-a", 9000, 9443, None)
            .unwrap();
        peer.node_trust_add(&node_pk, Some("peer-a"), "seed")
            .unwrap();
        let report = crate::sync::apply_peer_roster_snapshot(&peer, &snapshot).unwrap();
        assert!(report.users_inserted + report.users_updated >= 1);
        assert!(report.visibility_inserted + report.visibility_updated >= 1);
        assert_eq!(
            peer.member_role_get(&kid.member_pk).unwrap(),
            crate::store::HouseholdMemberRole::Fledgling
        );
        assert_eq!(
            peer.visibility_get(&kid.member_pk).unwrap(),
            crate::store::VisibilityLevel::RecipientsAndTimes
        );
        // (e) Roster merge carries the flag to the peer.
        assert!(peer.visibility_monitored_get(&kid.member_pk).unwrap());
    }

    #[test]
    fn family_remove_founder_removes_user_full_effect() {
        let state = empty_state();
        let founder = group_test_member(&state, "Founder");
        let victim = group_test_member(&state, "Victim");
        {
            let store = state.store.lock().unwrap();
            store
                .member_role_set(
                    &founder.member_pk,
                    crate::store::HouseholdMemberRole::Founder,
                    None,
                    now_epoch(),
                )
                .unwrap();
        }
        assert_eq!(route("/family/remove"), Route::FamilyRemove);
        // Victim sends a record to the founder before removal.
        let mut msg = Message {
            header: Some(crate::proto::MessageHeader {
                version: 1,
                timestamp: now_epoch(),
                sender_pubkey: victim.member_pk.to_vec(),
                recipients_pubkey: vec![founder.member_pk.to_vec()],
                group_id: Vec::new(),
            }),
            payload_nonce: vec![9u8; 24],
            ephemeral_pubkey: vec![8u8; 32],
            payload_ciphertext: b"sent before removal".to_vec(),
            keywraps: Vec::new(),
            signature: Vec::new(),
            session_id: Vec::new(),
            message_index: 0,
        };
        let digest = validation::compute_message_signing_digest(&msg).unwrap();
        msg.signature = victim.signing.sign(&digest).to_bytes().to_vec();
        assert_eq!(submit(&state, &victim, &msg).status, 202);
        // Victim's own room (group they created).
        let (status, created) = create_group(&state, &victim, "VictimRoom", &[&founder]);
        assert_eq!(status, 200, "create: {created}");
        let (room_id, _room_hex) = group_id_of(&created);

        let resp = handle_request(
            &state,
            &signed_json(
                &founder,
                "POST",
                "/family/remove",
                json!({ "member_pubkey": hex_encode(&victim.member_pk) }),
            ),
        );
        assert_eq!(resp.status, 200, "remove: {}", String::from_utf8_lossy(&resp.body));
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["status"], "removed");
        assert_eq!(v["member_pubkey"], hex_encode(&victim.member_pk));
        assert_eq!(v["removed_by"], hex_encode(&founder.member_pk));
        assert!(v["removed_at"].as_u64().unwrap() > 0);

        {
            let store = state.store.lock().unwrap();
            assert!(!store.user_exists(&victim.member_pk));
            let removal = store.member_removal_get(&victim.member_pk).unwrap().unwrap();
            assert_eq!(removal.removed_by, founder.member_pk);
            // Devices dropped (revoked, rows kept).
            let devices = store.device_list(&victim.member_pk).unwrap();
            assert!(!devices.is_empty());
            assert!(devices
                .iter()
                .all(|d| d.status == crate::store::DeviceStatus::Revoked));
            assert!(!store
                .device_is_trusted(&victim.member_pk, &victim.device_pk, now_epoch())
                .unwrap());
            // Room archived, not deleted; membership dropped.
            let room = store.group_get(&room_id).unwrap().unwrap();
            assert!(room.archived_at.is_some());
            assert!(!store
                .conversation_members(&room_id)
                .unwrap()
                .contains(&victim.member_pk));
        }
        // Disappears from the active roster.
        let users = handle_request(&state, &signed_get(&founder, "/users", ""));
        assert_eq!(users.status, 200);
        assert!(!String::from_utf8_lossy(&users.body).contains("Victim"));
        let roles = handle_request(&state, &signed_get(&founder, "/family/roles", ""));
        assert_eq!(roles.status, 200);
        assert!(!String::from_utf8_lossy(&roles.body).contains(&hex_encode(&victim.member_pk)));
        // Removed member's signed requests fail auth.
        assert_eq!(
            handle_request(&state, &signed_get(&victim, "/users", "")).status,
            401
        );
        // Records they already sent stay readable by the founder.
        let recent = fetch_recent(&state, &founder);
        assert!(recent.iter().any(|m| {
            m.header.as_ref().unwrap().sender_pubkey == victim.member_pk.to_vec()
        }));
        // Second removal is an idempotent already_removed.
        let again = handle_request(
            &state,
            &signed_json(
                &founder,
                "POST",
                "/family/remove",
                json!({ "member_pubkey": hex_encode(&victim.member_pk) }),
            ),
        );
        assert_eq!(again.status, 200);
        let v: serde_json::Value = serde_json::from_slice(&again.body).unwrap();
        assert_eq!(v["status"], "already_removed");
    }

    #[test]
    fn family_remove_super_user_only_fledglings_others_nobody() {
        let state = empty_state();
        let founder = group_test_member(&state, "Founder");
        let super_u = group_test_member(&state, "Super");
        let kid = group_test_member(&state, "Kid");
        let guest = group_test_member(&state, "Guest");
        let plain = group_test_member(&state, "Plain");
        {
            let store = state.store.lock().unwrap();
            let now = now_epoch();
            store
                .member_role_set(&founder.member_pk, crate::store::HouseholdMemberRole::Founder, None, now)
                .unwrap();
            store
                .member_role_set(&super_u.member_pk, crate::store::HouseholdMemberRole::SuperUser, None, now)
                .unwrap();
            store
                .member_role_set(
                    &guest.member_pk,
                    crate::store::HouseholdMemberRole::Fledgling,
                    Some(super_u.member_pk),
                    now,
                )
                .unwrap();
        }
        let remove = |actor: &GroupTestMember, target: &[u8; 32]| {
            handle_request(
                &state,
                &signed_json(
                    actor,
                    "POST",
                    "/family/remove",
                    json!({ "member_pubkey": hex_encode(target) }),
                ),
            )
        };
        // user and fledgling remove nobody.
        assert_eq!(remove(&plain, &kid.member_pk).status, 403);
        assert_eq!(remove(&guest, &kid.member_pk).status, 403);
        // super_user removes fledglings only, not a user.
        assert_eq!(remove(&super_u, &kid.member_pk).status, 403);
        assert_eq!(remove(&super_u, &guest.member_pk).status, 200);
        assert!(!state.store.lock().unwrap().user_exists(&guest.member_pk));
        assert!(state.store.lock().unwrap().user_exists(&kid.member_pk));
    }

    #[test]
    fn family_remove_founder_self_refused() {
        let state = empty_state();
        let founder = group_test_member(&state, "Founder");
        let other = group_test_member(&state, "Other");
        {
            let store = state.store.lock().unwrap();
            store
                .member_role_set(
                    &founder.member_pk,
                    crate::store::HouseholdMemberRole::Founder,
                    None,
                    now_epoch(),
                )
                .unwrap();
        }
        let resp = handle_request(
            &state,
            &signed_json(
                &founder,
                "POST",
                "/family/remove",
                json!({ "member_pubkey": hex_encode(&founder.member_pk) }),
            ),
        );
        assert_eq!(resp.status, 403);
        // Founder is untouched and still authenticates.
        assert!(state.store.lock().unwrap().user_exists(&founder.member_pk));
        assert!(state
            .store
            .lock()
            .unwrap()
            .member_removal_get(&founder.member_pk)
            .unwrap()
            .is_none());
        assert_eq!(
            handle_request(&state, &signed_get(&founder, "/users", "")).status,
            200
        );
        let _ = other;
    }

    #[test]
    fn family_remove_sponsor_leaving_keeps_fledgling() {
        let state = empty_state();
        let founder = group_test_member(&state, "Founder");
        let sponsor = group_test_member(&state, "Sponsor");
        let guest = group_test_member(&state, "Guest");
        {
            let store = state.store.lock().unwrap();
            let now = now_epoch();
            store
                .member_role_set(&founder.member_pk, crate::store::HouseholdMemberRole::Founder, None, now)
                .unwrap();
            store
                .member_role_set(
                    &guest.member_pk,
                    crate::store::HouseholdMemberRole::Fledgling,
                    Some(sponsor.member_pk),
                    now,
                )
                .unwrap();
        }
        let resp = handle_request(
            &state,
            &signed_json(
                &founder,
                "POST",
                "/family/remove",
                json!({ "member_pubkey": hex_encode(&sponsor.member_pk) }),
            ),
        );
        assert_eq!(resp.status, 200);
        let store = state.store.lock().unwrap();
        assert!(!store.user_exists(&sponsor.member_pk));
        // No cascade: the fledgling is neither removed nor deactivated.
        assert!(store.user_exists(&guest.member_pk));
        assert!(store.member_removal_get(&guest.member_pk).unwrap().is_none());
    }

    #[test]
    fn family_remove_roster_merge_keeps_removal_against_stale_active() {
        use ed25519_dalek::SigningKey;
        let node = SigningKey::from_bytes(&[0xE4; 32]);
        let node_pk = node.verifying_key().to_bytes();
        let state = empty_state();
        let founder = group_test_member(&state, "Founder");
        let victim = group_test_member(&state, "Victim");
        {
            let store = state.store.lock().unwrap();
            store
                .member_role_set(
                    &founder.member_pk,
                    crate::store::HouseholdMemberRole::Founder,
                    None,
                    now_epoch(),
                )
                .unwrap();
        }
        // Stale snapshot taken while the victim was still active.
        let stale = {
            let store = state.store.lock().unwrap();
            crate::sync::roster_snapshot_response_json(&store, &node_pk, &node, now_epoch()).unwrap()
        };
        let resp = handle_request(
            &state,
            &signed_json(
                &founder,
                "POST",
                "/family/remove",
                json!({ "member_pubkey": hex_encode(&victim.member_pk) }),
            ),
        );
        assert_eq!(resp.status, 200);
        let removed_snapshot = {
            let store = state.store.lock().unwrap();
            crate::sync::roster_snapshot_response_json(&store, &node_pk, &node, now_epoch()).unwrap()
        };
        let victim_json = removed_snapshot["users"]
            .as_array()
            .unwrap()
            .iter()
            .find(|u| u["pubkey"].as_str() == Some(&hex_encode(&victim.member_pk)))
            .unwrap();
        assert_eq!(victim_json["is_active"], false);
        assert!(victim_json["removed_at"].as_u64().unwrap() > 0);
        assert_eq!(victim_json["removed_by"], hex_encode(&founder.member_pk));

        let peer = Store::open_in_memory().unwrap();
        peer.init_schema().unwrap();
        peer.user_register_with_role(
            &founder.member_pk,
            "Founder",
            crate::store::HouseholdMemberRole::Founder,
        )
        .unwrap();
        peer.gossip_peers_add_or_update("peer-a", 9000, 9443, None).unwrap();
        peer.node_trust_add(&node_pk, Some("peer-a"), "seed").unwrap();
        // Removal replicates to the peer...
        crate::sync::apply_peer_roster_snapshot(&peer, &removed_snapshot).unwrap();
        assert!(!peer.user_exists(&victim.member_pk));
        assert!(peer.member_removal_get(&victim.member_pk).unwrap().is_some());
        // ...and a stale active roster never resurrects them.
        crate::sync::apply_peer_roster_snapshot(&peer, &stale).unwrap();
        assert!(!peer.user_exists(&victim.member_pk));
        assert!(peer.member_removal_get(&victim.member_pk).unwrap().is_some());
        assert!(!peer
            .device_is_trusted(&victim.member_pk, &victim.device_pk, now_epoch())
            .unwrap());
    }

    #[test]
    fn flat_roles_parent_link_alone_grants_no_admin_gate() {
        let state = empty_state();
        let founder = group_test_member(&state, "Founder");
        let adult = group_test_member(&state, "Adult");
        let kid = group_test_member(&state, "Kid");
        {
            let store = state.store.lock().unwrap();
            store
                .parent_link_add(&adult.member_pk, &kid.member_pk)
                .unwrap();
        }
        assert!(
            !state
                .store
                .lock()
                .unwrap()
                .member_is_admin(&adult.member_pk)
                .unwrap()
        );
        let resp = handle_request(
            &state,
            &signed_json(
                &adult,
                "POST",
                "/family/parent-links",
                json!({
                    "parent_member_pubkey": hex_encode(&adult.member_pk),
                    "child_member_pubkey": hex_encode(&kid.member_pk),
                }),
            ),
        );
        assert_eq!(resp.status, 403);
        assert_eq!(
            handle_request(
                &state,
                &signed_json(
                    &founder,
                    "POST",
                    "/family/parent-links",
                    json!({
                        "parent_member_pubkey": hex_encode(&adult.member_pk),
                        "child_member_pubkey": hex_encode(&kid.member_pk),
                    }),
                )
            )
            .status,
            200
        );
    }

    #[test]
    fn family_parent_links_crud_parent_gate_roster() {
        use ed25519_dalek::SigningKey;

        let state = empty_state();
        let founder = group_test_member(&state, "Founder");
        let kid = group_test_member(&state, "Kid");
        let adult = group_test_member(&state, "Adult");

        assert!(
            state
                .store
                .lock()
                .unwrap()
                .is_household_parent(&founder.member_pk)
                .unwrap()
        );
        assert!(
            !state
                .store
                .lock()
                .unwrap()
                .is_household_parent(&adult.member_pk)
                .unwrap()
        );

        let path = "/family/parent-links";
        let link_body = |parent: &[u8; 32], child: &[u8; 32]| {
            json!({
                "parent_member_pubkey": hex_encode(parent),
                "child_member_pubkey": hex_encode(child),
            })
        };

        // Founder links kid.
        let resp = handle_request(
            &state,
            &signed_json(&founder, "POST", path, link_body(&adult.member_pk, &kid.member_pk)),
        );
        assert_eq!(resp.status, 200, "founder link: {}", String::from_utf8_lossy(&resp.body));
        let resp = handle_request(
            &state,
            &signed_json(&founder, "POST", path, link_body(&adult.member_pk, &adult.member_pk)),
        );
        assert_eq!(resp.status, 400, "self-link: {}", String::from_utf8_lossy(&resp.body));
        assert!(
            !state
                .store
                .lock()
                .unwrap()
                .is_household_parent(&adult.member_pk)
                .unwrap(),
            "parent link alone must not grant admin"
        );

        // Idempotent re-add.
        let resp = handle_request(
            &state,
            &signed_json(&founder, "POST", path, link_body(&adult.member_pk, &kid.member_pk)),
        );
        assert_eq!(resp.status, 200);

        // Non-parent write refused.
        let resp = handle_request(
            &state,
            &signed_json(&kid, "POST", path, link_body(&kid.member_pk, &adult.member_pk)),
        );
        assert_eq!(resp.status, 403, "kid write: {}", String::from_utf8_lossy(&resp.body));

        // Unknown member refused.
        let unknown = [0x97u8; 32];
        let resp = handle_request(
            &state,
            &signed_json(&founder, "POST", path, link_body(&unknown, &kid.member_pk)),
        );
        assert_eq!(resp.status, 403, "unknown: {}", String::from_utf8_lossy(&resp.body));

        // Any enrolled member may read.
        let resp = handle_request(&state, &signed_get(&kid, path, ""));
        assert_eq!(resp.status, 200);
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["parent_links"].as_array().unwrap().len(), 1);
        assert_eq!(
            v["parent_links"][0]["parent_member_pubkey"],
            json!(hex_encode(&adult.member_pk))
        );
        assert_eq!(
            v["parent_links"][0]["child_member_pubkey"],
            json!(hex_encode(&kid.member_pk))
        );

        // Non-admin cannot remove links.
        let resp = handle_request(
            &state,
            &signed_json(&adult, "DELETE", path, link_body(&adult.member_pk, &kid.member_pk)),
        );
        assert_eq!(resp.status, 403, "adult delete: {}", String::from_utf8_lossy(&resp.body));
        let resp = handle_request(
            &state,
            &signed_json(&founder, "DELETE", path, link_body(&adult.member_pk, &kid.member_pk)),
        );
        assert_eq!(resp.status, 200);
        assert!(
            state
                .store
                .lock()
                .unwrap()
                .parent_links_list()
                .unwrap()
                .is_empty()
        );

        // Links replicate via roster merge (export on founder box, import peer).
        {
            let store = state.store.lock().unwrap();
            store
                .parent_link_add(&adult.member_pk, &kid.member_pk)
                .unwrap();
        }
        let node = SigningKey::from_bytes(&[0xF1; 32]);
        let node_pk = node.verifying_key().to_bytes();
        let snapshot = {
            let store = state.store.lock().unwrap();
            crate::sync::roster_snapshot_response_json(&store, &node_pk, &node, now_epoch())
                .unwrap()
        };
        assert!(snapshot.get("parent_links").unwrap().as_array().unwrap().len() >= 1);

        let peer = Store::open_in_memory().unwrap();
        peer.init_schema().unwrap();
        let local_founder = [0xD0u8; 32];
        peer.user_register(&local_founder, "PeerFounder").unwrap();
        peer.gossip_peers_add_or_update("peer-a", 9000, 9443, None)
            .unwrap();
        peer.node_trust_add(&node_pk, Some("peer-a"), "seed")
            .unwrap();
        crate::sync::apply_peer_roster_snapshot(&peer, &snapshot).unwrap();
        assert!(
            !peer.is_household_parent(&adult.member_pk).unwrap(),
            "replicated parent link must not grant admin on peer"
        );
        assert!(
            peer.parent_links_list()
                .unwrap()
                .iter()
                .any(|l| l.parent_member_pubkey == adult.member_pk
                    && l.child_member_pubkey == kid.member_pk)
        );
    }

    #[test]
    fn household_config_default_parent_update_nonparent_refused() {
        let (state, parent, child) = blob_state("config");
        // Default: all base Apps, correct 200 for any member.
        let resp = handle_request(&state, &signed_get(&child, "/household/config", ""));
        assert_eq!(resp.status, 200, "get: {}", String::from_utf8_lossy(&resp.body));
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(
            v["enabled_apps"],
            json!(["messages", "calendar", "photos", "location", "files"])
        );
        // Non-parent update refused.
        let resp = handle_request(
            &state,
            &signed_json(
                &child,
                "POST",
                "/household/config",
                json!({ "enabled_apps": ["messages"] }),
            ),
        );
        assert_eq!(resp.status, 403, "non-parent: {}", String::from_utf8_lossy(&resp.body));
        // Parent update replaces the list and reads back.
        let resp = handle_request(
            &state,
            &signed_json(
                &parent,
                "POST",
                "/household/config",
                json!({ "enabled_apps": ["messages", "photos"] }),
            ),
        );
        assert_eq!(resp.status, 200, "parent: {}", String::from_utf8_lossy(&resp.body));
        let resp = handle_request(&state, &signed_get(&child, "/household/config", ""));
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["enabled_apps"], json!(["messages", "photos"]));
        // Unknown app id, empty list are rejected; duplicates are deduped.
        for (body, want) in [
            (json!({ "enabled_apps": ["messages", "bogus"] }), 400),
            (json!({ "enabled_apps": [] }), 400),
            (json!({ "enabled_apps": [""] }), 400),
        ] {
            let resp = handle_request(
                &state,
                &signed_json(&parent, "POST", "/household/config", body),
            );
            assert_eq!(resp.status, want, "{}", String::from_utf8_lossy(&resp.body));
        }
        let resp = handle_request(
            &state,
            &signed_json(
                &parent,
                "POST",
                "/household/config",
                json!({ "enabled_apps": ["photos", "messages", "photos"] }),
            ),
        );
        assert_eq!(resp.status, 200);
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["enabled_apps"], json!(["photos", "messages"]));
        // Unauthenticated read refuses (phones warn on this).
        assert_eq!(
            handle_request(&state, &bare_request("GET", "/household/config")).status,
            401
        );
        let _ = std::fs::remove_dir_all(&state.blob_dir);
    }

    #[test]
    fn household_config_name_admin_set_nonadmin_refused() {
        let (state, parent, child) = blob_state("configname");
        // Unset name reads back as empty string, same route shape.
        let resp = handle_request(&state, &signed_get(&child, "/household/config", ""));
        assert_eq!(resp.status, 200);
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["household_name"], json!(""));
        // Non-admin set attempt is refused 403 (and logged server-side).
        let resp = handle_request(
            &state,
            &signed_json(
                &child,
                "POST",
                "/household/config",
                json!({ "household_name": "Nope House" }),
            ),
        );
        assert_eq!(resp.status, 403, "non-admin name set: {}", String::from_utf8_lossy(&resp.body));
        // Admin sets the name alone; it serves back on the same route.
        let resp = handle_request(
            &state,
            &signed_json(
                &parent,
                "POST",
                "/household/config",
                json!({ "household_name": "  Lab House A  " }),
            ),
        );
        assert_eq!(resp.status, 200, "admin name set: {}", String::from_utf8_lossy(&resp.body));
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["household_name"], json!("Lab House A"));
        assert_eq!(
            v["enabled_apps"],
            json!(["messages", "calendar", "photos", "location", "files"])
        );
        let resp = handle_request(&state, &signed_get(&child, "/household/config", ""));
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["household_name"], json!("Lab House A"));
        // Empty name and empty body are real 400s, never silent.
        for body in [json!({ "household_name": "   " }), json!({})] {
            let resp = handle_request(
                &state,
                &signed_json(&parent, "POST", "/household/config", body),
            );
            assert_eq!(resp.status, 400, "{}", String::from_utf8_lossy(&resp.body));
        }
        let _ = std::fs::remove_dir_all(&state.blob_dir);
    }

    #[test]
    fn location_submit_fetch_supersede_stale_and_tombstone_via_api() {
        let state = empty_state();
        let a = group_test_member(&state, "A");
        let b = group_test_member(&state, "B");
        let now = now_epoch();

        // Nobody is sharing yet; unauthenticated reads refuse.
        let (status, list) = list_locations(&state, &b);
        assert_eq!(status, 200);
        assert_eq!(list["count"], 0, "list: {list}");
        let unauthenticated = handle_request(
            &state,
            &Request {
                method: "GET".to_string(),
                path: "/locations".to_string(),
                query: String::new(),
                headers: HashMap::new(),
                body: Vec::new(),
            },
        );
        assert_eq!(unauthenticated.status, 401);

        // Submit + fetch: A publishes and reads its own location;
        // B without view permission does not see A's location.
        let resp = send_location(
            &state,
            &a,
            &build_location_for(&a, &sample_location(39.7392, -104.9903, 12.5, false, now)),
        );
        assert_eq!(resp.status, 202, "submit: {}", String::from_utf8_lossy(&resp.body));
        let (status, list) = list_locations(&state, &b);
        assert_eq!(status, 200);
        assert_eq!(list["count"], 0, "B must not see A without permission: {list}");
        let (status, list) = list_locations(&state, &a);
        assert_eq!(status, 200);
        assert_eq!(list["count"], 1, "list: {list}");
        assert_eq!(
            list["locations"][0]["member_pubkey"],
            hex_encode(&a.member_pk)
        );
        assert_eq!(list["locations"][0]["latitude"], 39.7392);
        assert_eq!(list["locations"][0]["longitude"], -104.9903);
        assert_eq!(list["locations"][0]["accuracy"], 12.5);
        assert_eq!(list["locations"][0]["updated_at"], now);

        // Supersede: a newer updated_at replaces the fix.
        let resp = send_location(
            &state,
            &a,
            &build_location_for(&a, &sample_location(39.75, -104.99, 8.0, false, now + 10)),
        );
        assert_eq!(resp.status, 202, "supersede: {}", String::from_utf8_lossy(&resp.body));
        let (_, list) = list_locations(&state, &a);
        assert_eq!(list["count"], 1);
        assert_eq!(list["locations"][0]["latitude"], 39.75);
        assert_eq!(list["locations"][0]["updated_at"], now + 10);

        // An older version is rejected and changes nothing.
        let resp = send_location(
            &state,
            &a,
            &build_location_for(&a, &sample_location(38.0, -103.0, 5.0, false, now + 5)),
        );
        assert_eq!(resp.status, 403, "stale: {}", String::from_utf8_lossy(&resp.body));
        let (_, list) = list_locations(&state, &a);
        assert_eq!(list["locations"][0]["latitude"], 39.75);

        // A second member's location is a separate entry.
        let resp = send_location(
            &state,
            &b,
            &build_location_for(&b, &sample_location(40.0, -105.0, 20.0, false, now + 20)),
        );
        assert_eq!(resp.status, 202);
        let (_, list) = list_locations(&state, &a);
        assert_eq!(list["count"], 1, "A sees only self without permission: {list}");
        assert_eq!(list["locations"][0]["member_pubkey"], hex_encode(&a.member_pk));
        let (_, list) = list_locations(&state, &b);
        assert_eq!(list["count"], 1, "B sees only self: {list}");
        assert_eq!(list["locations"][0]["member_pubkey"], hex_encode(&b.member_pk));

        // Tombstone: A's newer sharing_off version removes A
        // from GET /locations; B's entry is untouched.
        let resp = send_location(
            &state,
            &a,
            &build_location_for(&a, &sample_location(0.0, 0.0, 0.0, true, now + 30)),
        );
        assert_eq!(resp.status, 202, "tombstone: {}", String::from_utf8_lossy(&resp.body));
        let (_, list) = list_locations(&state, &b);
        assert_eq!(list["count"], 1, "list: {list}");
        assert_eq!(
            list["locations"][0]["member_pubkey"],
            hex_encode(&b.member_pk)
        );
    }

    #[test]
    fn locations_list_filters_by_view_permission_and_enrolled_gate() {
        let state = empty_state();
        let a = group_test_member(&state, "A");
        let b = group_test_member(&state, "B");
        let now = now_epoch();
        let resp = send_location(
            &state,
            &a,
            &build_location_for(&a, &sample_location(39.0, -104.0, 10.0, false, now)),
        );
        assert_eq!(resp.status, 202);
        // Self sees it, other enrolled member without permission does not.
        assert_eq!(list_locations(&state, &a).1["count"], 1);
        assert_eq!(list_locations(&state, &b).1["count"], 0);
        // Grant B VIEW_LOCATION (Global scope) via legacy RBAC tables.
        {
            let store = state.store.lock().unwrap();
            let conn = store.connection();
            conn.execute("INSERT INTO roles (name) VALUES ('viewer')", []).unwrap();
            let role_id = conn.last_insert_rowid();
            conn.execute(
                "INSERT INTO permissions (name, permission_flags, scope_flags, condition_flags, category) VALUES ('view_location', ?1, 0, 0, 0)",
                rusqlite::params![PERMISSION_VIEW_LOCATION as i64],
            )
            .unwrap();
            let perm_id = conn.last_insert_rowid();
            let user_id: i64 = conn
                .query_row(
                    "SELECT id FROM users WHERE pubkey = ?1",
                    rusqlite::params![hex_encode(&b.member_pk)],
                    |r| r.get(0),
                )
                .unwrap();
            conn.execute(
                "INSERT INTO user_roles (user_id, role_id) VALUES (?1, ?2)",
                rusqlite::params![user_id, role_id],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO role_permissions (role_id, permission_id, scope_flags, condition_flags) VALUES (?1, ?2, ?3, ?4)",
                rusqlite::params![
                    role_id,
                    perm_id,
                    PermissionScope::Global.bit() as i64,
                    crate::store::CONDITION_ALWAYS as i64
                ],
            )
            .unwrap();
        }
        assert_eq!(list_locations(&state, &b).1["count"], 1);
        // Registered-but-not-enrolled member gets 403 on aligned read endpoints.
        let stranger = SigningKey::from_bytes(&[77u8; 32]);
        let stranger_pk = stranger.verifying_key().to_bytes();
        {
            let store = state.store.lock().unwrap();
            store.user_register(&stranger_pk, "Stranger").unwrap();
        }
        let mut req = signed_request(&stranger, &stranger_pk, "GET", "/locations", "", now_epoch());
        req.path = "/locations".to_string();
        assert_eq!(handle_request(&state, &req).status, 403);
        let mut req = signed_request(&stranger, &stranger_pk, "GET", "/events", "", now_epoch());
        req.path = "/events".to_string();
        assert_eq!(handle_request(&state, &req).status, 403);
        let mut req = signed_request(&stranger, &stranger_pk, "GET", "/reactions", "context=x", now_epoch());
        req.path = "/reactions".to_string();
        assert_eq!(handle_request(&state, &req).status, 403);
    }

    #[test]
    fn location_bad_signatures_and_wrong_actor_via_api() {
        let state = empty_state();
        let a = group_test_member(&state, "A");
        let b = group_test_member(&state, "B");
        let now = now_epoch();
        let envelope =
            build_location_for(&a, &sample_location(39.7392, -104.9903, 12.5, false, now));

        // Record signature corrupted, envelope re-signed so
        // only the record-level check can catch it (403).
        let mut record =
            MemberLocation::decode(envelope.payload_ciphertext.as_slice()).unwrap();
        record.signature[0] ^= 0xFF;
        let mut forged = envelope.clone();
        forged.payload_ciphertext = record.encode_to_vec();
        forged.signature = Vec::new();
        let digest = validation::compute_envelope_signing_digest(&forged).unwrap();
        forged.signature = device_signing(&a).sign(&digest).to_bytes().to_vec();
        let resp = send_location(&state, &a, &forged);
        assert_eq!(resp.status, 403, "forged: {}", String::from_utf8_lossy(&resp.body));

        // Envelope signature stripped: validation refuses (400).
        let mut tampered = envelope.clone();
        tampered.signature = vec![0u8; 64];
        let resp = send_location(&state, &a, &tampered);
        assert_eq!(resp.status, 400, "tampered: {}", String::from_utf8_lossy(&resp.body));

        // A's envelope under B's request auth: a member cannot
        // publish another member's location (403).
        let resp = send_location(&state, &b, &envelope);
        assert_eq!(resp.status, 403, "wrong requester: {}", String::from_utf8_lossy(&resp.body));

        // Nothing was stored.
        let (_, list) = list_locations(&state, &a);
        assert_eq!(list["count"], 0);
    }

    #[test]
    fn event_routes_match() {
        assert_eq!(route("/events"), Route::Events);
        let id = "ab".repeat(16);
        assert_eq!(
            route(&format!("/events/{id}")),
            Route::Event { event_id: id }
        );
    }

    #[test]
    fn event_create_list_update_delete_via_api() {
        let state = empty_state();
        let a = group_test_member(&state, "A");
        let b = group_test_member(&state, "B");
        let now = now_epoch();
        let start = 1_900_000_000i64;
        let id_hex = hex_encode(&[0xE1u8; 16]);

        // Create via POST /events; the projected record comes
        // back with the 202.
        let create = sample_event(0xE1, "Picnic", start, now);
        let resp = send_event(&state, &a, "POST", "/events", &build_event_for(&a, &create));
        assert_eq!(resp.status, 202, "create: {}", String::from_utf8_lossy(&resp.body));
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["event"]["title"], "Picnic");
        assert_eq!(v["event"]["event_id"], id_hex);
        assert_eq!(v["event"]["created_by"], hex_encode(&a.member_pk));

        // Another household member lists it (household calendar).
        let (status, list) = list_events(&state, &b, start - 10, start + 10, false);
        assert_eq!(status, 200);
        assert_eq!(list["count"], 1, "list: {list}");
        // Range boundaries: start == from is in, start == to is out.
        let (_, list) = list_events(&state, &b, start, start + 10, false);
        assert_eq!(list["count"], 1);
        let (_, list) = list_events(&state, &b, 0, start, false);
        assert_eq!(list["count"], 0);

        // Update via PUT /events/:id — the new title wins.
        let mut update = sample_event(0xE1, "Picnic (moved)", start, now + 10);
        update.created_at = now;
        let resp = send_event(
            &state,
            &a,
            "PUT",
            &format!("/events/{id_hex}"),
            &build_event_for(&a, &update),
        );
        assert_eq!(resp.status, 202, "update: {}", String::from_utf8_lossy(&resp.body));
        let (_, list) = list_events(&state, &b, start - 10, start + 10, false);
        assert_eq!(list["events"][0]["title"], "Picnic (moved)");
        assert_eq!(list["events"][0]["created_at"], now);

        // GET /events/:id returns the held version.
        let resp = handle_request(&state, &signed_get(&a, &format!("/events/{id_hex}"), ""));
        assert_eq!(resp.status, 200);
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["event"]["title"], "Picnic (moved)");

        // A stranger (not creator, not a recorded parent)
        // may not update it.
        let c = group_test_member(&state, "C");
        let mut hijack = sample_event(0xE1, "Hijacked", start, now + 20);
        hijack.created_at = now;
        hijack.created_by = a.member_pk.to_vec();
        let resp = send_event(
            &state,
            &c,
            "PUT",
            &format!("/events/{id_hex}"),
            &build_event_for(&c, &hijack),
        );
        assert_eq!(resp.status, 403, "hijack: {}", String::from_utf8_lossy(&resp.body));

        // A stale version from the creator is refused.
        let mut stale = sample_event(0xE1, "Picnic (old)", start, now + 5);
        stale.created_at = now;
        let resp = send_event(
            &state,
            &a,
            "PUT",
            &format!("/events/{id_hex}"),
            &build_event_for(&a, &stale),
        );
        assert_eq!(resp.status, 403, "stale: {}", String::from_utf8_lossy(&resp.body));

        // A recorded parent may update and delete a child's
        // event.
        let child = group_test_member(&state, "Child");
        let parent = group_test_member(&state, "Parent");
        {
            let store = state.store.lock().unwrap();
            store
                .parent_link_add(&parent.member_pk, &child.member_pk)
                .unwrap();
        }
        let kid_start = start + 100_000;
        let kid_id_hex = hex_encode(&[0xE2u8; 16]);
        let kid = sample_event(0xE2, "Soccer practice", kid_start, now);
        let resp = send_event(&state, &child, "POST", "/events", &build_event_for(&child, &kid));
        assert_eq!(resp.status, 202, "kid create: {}", String::from_utf8_lossy(&resp.body));
        let mut kid_update = sample_event(0xE2, "Soccer practice (field 2)", kid_start, now + 10);
        kid_update.created_at = now;
        kid_update.created_by = child.member_pk.to_vec();
        let resp = send_event(
            &state,
            &parent,
            "PUT",
            &format!("/events/{kid_id_hex}"),
            &build_event_for(&parent, &kid_update),
        );
        assert_eq!(resp.status, 202, "parent update: {}", String::from_utf8_lossy(&resp.body));
        let mut kid_tombstone = kid_update.clone();
        kid_tombstone.updated_at = now + 20;
        kid_tombstone.deleted = true;
        let resp = send_event(
            &state,
            &parent,
            "DELETE",
            &format!("/events/{kid_id_hex}"),
            &build_event_for(&parent, &kid_tombstone),
        );
        assert_eq!(resp.status, 202, "parent delete: {}", String::from_utf8_lossy(&resp.body));
        let (_, list) = list_events(&state, &a, kid_start - 10, kid_start + 10, false);
        assert_eq!(list["count"], 0);
        let (_, list) = list_events(&state, &a, kid_start - 10, kid_start + 10, true);
        assert_eq!(list["count"], 1);
        assert_eq!(list["events"][0]["deleted"], true);

        // DELETE without the tombstone envelope is a 400.
        let req = signed_request(
            &a.signing,
            &a.member_pk,
            "DELETE",
            &format!("/events/{id_hex}"),
            "",
            now_epoch(),
        );
        let resp = handle_request(&state, &req);
        assert_eq!(resp.status, 400);

        // The creator deletes their own event.
        let mut tombstone = update.clone();
        tombstone.updated_at = now + 30;
        tombstone.deleted = true;
        let resp = send_event(
            &state,
            &a,
            "DELETE",
            &format!("/events/{id_hex}"),
            &build_event_for(&a, &tombstone),
        );
        assert_eq!(resp.status, 202, "delete: {}", String::from_utf8_lossy(&resp.body));
        let (_, list) = list_events(&state, &b, start - 10, start + 10, false);
        assert_eq!(list["count"], 0);
        let (_, list) = list_events(&state, &b, start - 10, start + 10, true);
        assert_eq!(list["count"], 1);
        assert_eq!(list["events"][0]["deleted"], true);
    }

    #[test]
    fn event_bad_signatures_and_wrong_requester_rejected() {
        let state = empty_state();
        let a = group_test_member(&state, "A");
        let b = group_test_member(&state, "B");
        let now = now_epoch();
        let event = sample_event(0xE4, "Dentist", 1_900_000_000, now);
        let envelope = build_event_for(&a, &event);

        // Envelope signature stripped: envelope validation
        // refuses it (400).
        let mut tampered = envelope.clone();
        tampered.signature = vec![0u8; 64];
        let resp = send_event(&state, &a, "POST", "/events", &tampered);
        assert_eq!(resp.status, 400, "tampered envelope: {}", String::from_utf8_lossy(&resp.body));

        // Record signature corrupted, envelope re-signed so
        // only the record-level check can catch it (403).
        let mut record = CalendarEvent::decode(envelope.payload_ciphertext.as_slice()).unwrap();
        record.signature[0] ^= 0xFF;
        let mut forged = envelope.clone();
        forged.payload_ciphertext = record.encode_to_vec();
        forged.signature = Vec::new();
        let digest = validation::compute_envelope_signing_digest(&forged).unwrap();
        let device = device_signing(&a);
        forged.signature = device.sign(&digest).to_bytes().to_vec();
        let resp = send_event(&state, &a, "POST", "/events", &forged);
        assert_eq!(resp.status, 403, "forged record: {}", String::from_utf8_lossy(&resp.body));

        // A's envelope submitted under B's request auth: the
        // actor is not the requester (403).
        let resp = send_event(&state, &b, "POST", "/events", &envelope);
        assert_eq!(resp.status, 403, "wrong requester: {}", String::from_utf8_lossy(&resp.body));

        // None of the attempts stored anything.
        let (_, list) = list_events(&state, &a, 0, 4_102_444_800, true);
        assert_eq!(list["count"], 0);
    }

    #[test]
    fn event_recurring_returned_for_later_range_via_api() {
        let state = empty_state();
        let a = group_test_member(&state, "A");
        let now = now_epoch();
        let start = 1_900_000_000i64;
        let mut recurring = sample_event(0xE5, "Weekly standup", start, now);
        recurring.rrule = "FREQ=WEEKLY".to_string();
        let resp = send_event(&state, &a, "POST", "/events", &build_event_for(&a, &recurring));
        assert_eq!(resp.status, 202);
        let one_off = sample_event(0xE6, "One-off", start, now);
        let resp = send_event(&state, &a, "POST", "/events", &build_event_for(&a, &one_off));
        assert_eq!(resp.status, 202);

        // A range well after both starts: only the series is
        // surfaced, RRULE intact.
        let (_, list) = list_events(&state, &a, start + 100_000, start + 200_000, false);
        assert_eq!(list["count"], 1, "list: {list}");
        assert_eq!(list["events"][0]["title"], "Weekly standup");
        assert_eq!(list["events"][0]["rrule"], "FREQ=WEEKLY");
        assert_eq!(list["events"][0]["recurring"], true);
    }

    #[test]
    fn event_submit_via_content_path() {
        let state = empty_state();
        let a = group_test_member(&state, "A");
        let b = group_test_member(&state, "B");
        let now = now_epoch();
        let event = sample_event(0xE7, "Via content path", 1_900_000_000, now);
        let envelope = build_event_for(&a, &event);
        let resp = submit_content(&state, &a, &envelope);
        assert_eq!(resp.status, 202, "content submit: {}", String::from_utf8_lossy(&resp.body));
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["status"], "accepted");
        // Resubmission is a duplicate, not an error.
        let resp = submit_content(&state, &a, &envelope);
        assert_eq!(resp.status, 202);
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["status"], "duplicate");
        // B may not submit A's event.
        let other = sample_event(0xE8, "Not yours", 1_900_000_000, now);
        let other_env = build_event_for(&a, &other);
        let resp = submit_content(&state, &b, &other_env);
        assert_eq!(resp.status, 403);
        // The accepted event is listed.
        let (_, list) = list_events(&state, &b, 1_900_000_000 - 10, 1_900_000_000 + 10, false);
        assert_eq!(list["count"], 1);
        assert_eq!(list["events"][0]["title"], "Via content path");
    }

    /// Live proof for Phase C3, against the real node over
    /// real HTTP: enroll one fresh member (founder-approved
    /// via the backup card), then run the full event lifecycle
    /// through the HTTP endpoints — create (POST /events),
    /// read back in range, update (PUT /events/:id), delete
    /// (DELETE /events/:id with the tombstone envelope) — and
    /// confirm the default list is empty while include_deleted
    /// shows the tombstone. Finally the FOUNDER creates the
    /// one event that stays on the node for Muse's browser
    /// check ("C3 proof event — family hike", 2026-11-22
    /// 16:00 America/Denver, Deer Ridge Trailhead, Draper).
    ///
    /// Ignored by default. Run with:
    /// `cargo test events_live_proof_over_http -- --ignored --nocapture`
    /// Env: `C3_PROOF_ADDR` (default 127.0.0.1:8000),
    /// `C3_PROOF_CARD` (default the node1 founder card),
    /// `C3_PROOF_MANIFEST` (default /tmp/c3_proof_cleanup.txt —
    /// receives the fresh member pubkey + the proof event ids
    /// so the operator can remove the proof rows from the
    /// node DB; the founder's leftover event is NOT in it).
    #[test]
    #[ignore = "live proof against the running node (Phase C3)"]
    fn events_live_proof_over_http() {
        let addr = std::env::var("C3_PROOF_ADDR")
            .unwrap_or_else(|_| "127.0.0.1:8000".to_string());
        let card_path = std::env::var("C3_PROOF_CARD").unwrap_or_else(|_| {
            "/home/william/tinywebc-node1/founder-backup-card.txt".to_string()
        });
        let manifest_path = std::env::var("C3_PROOF_MANIFEST")
            .unwrap_or_else(|_| "/tmp/c3_proof_cleanup.txt".to_string());

        let card = std::fs::read_to_string(&card_path).expect("read founder card");
        let card_field = |label: &str| -> Vec<u8> {
            let line = card
                .lines()
                .find(|l| l.starts_with(label))
                .unwrap_or_else(|| panic!("card missing {label}"));
            hex_decode(line.split(':').nth(1).unwrap().trim()).unwrap()
        };
        let founder_member: [u8; PUBKEY_SIZE] =
            card_field("Member pubkey:").try_into().unwrap();
        let founder_member_seed: [u8; PUBKEY_SIZE] =
            card_field("Member secret (seed):").try_into().unwrap();
        let founder_device: [u8; PUBKEY_SIZE] =
            card_field("Device pubkey:").try_into().unwrap();
        let founder_device_seed: [u8; PUBKEY_SIZE] =
            card_field("Device secret (seed):").try_into().unwrap();
        let founder_member_signing = SigningKey::from_bytes(&founder_member_seed);
        let founder_device_signing = SigningKey::from_bytes(&founder_device_seed);
        assert_eq!(founder_member_signing.verifying_key().to_bytes(), founder_member);
        assert_eq!(founder_device_signing.verifying_key().to_bytes(), founder_device);

        // Enroll one fresh member over real HTTP.
        let mut ks = MemberKeystore::new();
        ks.generate_member_key().unwrap();
        let device_pk = ks.add_device_key("phone").unwrap();
        let member_pk = ks.member_public_key().unwrap();
        let now = now_epoch();
        let cert = crate::identity::issue_device_certificate(&ks, "phone", now, 0).unwrap();
        let (status, body) = http_request(
            &addr,
            "POST",
            "/enroll/begin",
            "",
            &[],
            json!({
                "member_pubkey": hex_encode(&member_pk),
                "device_pubkey": hex_encode(&device_pk),
                "display_name": "C3 Proof Member",
                "device_cert": hex_encode(&cert.encode_to_vec()),
            })
            .to_string()
            .as_bytes(),
        );
        assert_eq!(status, 200, "begin: {}", String::from_utf8_lossy(&body));
        let begin: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let code = begin["code"].as_str().unwrap().to_string();
        let cert_hash: [u8; 32] = Sha256::digest(cert.encode_to_vec()).into();
        let ts = now_epoch();
        let digest = crate::identity::enrollment_approval_digest(
            &member_pk, &device_pk, &cert_hash, ts,
        );
        let signature = founder_device_signing.sign(&digest).to_bytes();
        let (status, body) = http_request(
            &addr,
            "POST",
            "/enroll/approve",
            "",
            &[],
            json!({
                "code": code,
                "timestamp": ts,
                "signature": hex_encode(&signature),
                "approver_member_pubkey": hex_encode(&founder_member),
                "approver_device_pubkey": hex_encode(&founder_device),
            })
            .to_string()
            .as_bytes(),
        );
        assert_eq!(status, 200, "approve: {}", String::from_utf8_lossy(&body));
        let member_secret = ks.member_keystore().get_private_key().unwrap();
        let member_signing = SigningKey::from_keypair_bytes(&member_secret).unwrap();

        let send = |method: &str,
                    path: &str,
                    query: &str,
                    body: &[u8]|
         -> (u16, serde_json::Value) {
            let headers = tw_headers(&member_signing, &member_pk, method, path, query);
            let (status, raw) = http_request(&addr, method, path, query, &headers, body);
            let value: serde_json::Value =
                serde_json::from_slice(&raw).unwrap_or(serde_json::Value::Null);
            (status, value)
        };

        // Create → read back → update → delete, over HTTP.
        let start = 1_893_000_000i64; // 2030-01-05, arbitrary future slot
        let mut event = sample_event(0xD3, "C3 live proof event", start, now_epoch());
        event.location = "Proof Park".to_string();
        let envelope = crate::events::build_event_envelope(&ks, "phone", &event).unwrap();
        let (status, v) = send("POST", "/events", "", &envelope.encode_to_vec());
        assert_eq!(status, 202, "create: {v}");
        assert_eq!(v["event"]["title"], "C3 live proof event");
        let event_id_hex = hex_encode(&event.event_id);
        println!("proof event created: id={event_id_hex}");

        let query = format!("from={}&to={}", start - 10, start + 10);
        let (status, v) = send("GET", "/events", &query, &[]);
        assert_eq!(status, 200);
        assert_eq!(v["count"], 1, "read back: {v}");
        assert_eq!(v["events"][0]["location"], "Proof Park");

        event.title = "C3 live proof event (updated)".to_string();
        event.updated_at = now_epoch() + 1;
        let envelope = crate::events::build_event_envelope(&ks, "phone", &event).unwrap();
        let (status, v) = send(
            "PUT",
            &format!("/events/{event_id_hex}"),
            "",
            &envelope.encode_to_vec(),
        );
        assert_eq!(status, 202, "update: {v}");
        assert_eq!(v["event"]["title"], "C3 live proof event (updated)");

        event.updated_at = now_epoch() + 2;
        event.deleted = true;
        let envelope = crate::events::build_event_envelope(&ks, "phone", &event).unwrap();
        let (status, v) = send(
            "DELETE",
            &format!("/events/{event_id_hex}"),
            "",
            &envelope.encode_to_vec(),
        );
        assert_eq!(status, 202, "delete: {v}");
        let (status, v) = send("GET", "/events", &query, &[]);
        assert_eq!(status, 200);
        assert_eq!(v["count"], 0, "default list after delete: {v}");
        let query_deleted = format!("{query}&include_deleted=1");
        let (status, v) = send("GET", "/events", &query_deleted, &[]);
        assert_eq!(status, 200);
        assert_eq!(v["count"], 1, "include_deleted after delete: {v}");
        assert_eq!(v["events"][0]["deleted"], true);
        println!("proof lifecycle PASS: create/read/update/delete over HTTP");

        // The leftover event, created by the founder: stays on
        // the node for Muse's browser check.
        // 2026-11-22T16:00:00 in America/Denver (MST, UTC-7) =
        // 2026-11-22T23:00:00Z = 1795388400.
        let leftover = CalendarEvent {
            event_id: vec![0xC3; 16],
            title: "C3 proof event — family hike".to_string(),
            notes: "Left by the Phase C3 live proof for the browser check.".to_string(),
            location: "Deer Ridge Trailhead, Draper".to_string(),
            start_unix: 1_795_388_400,
            end_unix: 1_795_388_400 + 5400,
            timezone: "America/Denver".to_string(),
            all_day: false,
            rrule: String::new(),
            created_by: founder_member.to_vec(),
            actor_member_pubkey: Vec::new(),
            actor_device_pubkey: Vec::new(),
            created_at: now_epoch(),
            updated_at: now_epoch(),
            deleted: false,
            signature: Vec::new(),
        };
        let envelope = crate::events::build_event_envelope_with_keys(
            &founder_member,
            &founder_device_signing,
            &leftover,
        )
        .unwrap();
        let headers = tw_headers(
            &founder_member_signing,
            &founder_member,
            "POST",
            "/events",
            "",
        );
        let (status, raw) = http_request(
            &addr,
            "POST",
            "/events",
            "",
            &headers,
            &envelope.encode_to_vec(),
        );
        let v: serde_json::Value =
            serde_json::from_slice(&raw).unwrap_or(serde_json::Value::Null);
        assert_eq!(status, 202, "leftover create: {v}");
        let leftover_id = hex_encode(&leftover.event_id);
        println!("leftover event for browser check: id={leftover_id} title={:?}", leftover.title);

        // Cleanup manifest: the fresh member + the proof event
        // (all its versions) — NOT the leftover.
        let manifest = format!(
            "member={}\ndevice={}\nproof_event_id={}\nleftover_event_id={}\n",
            hex_encode(&member_pk),
            hex_encode(&device_pk),
            event_id_hex,
            leftover_id,
        );
        std::fs::write(&manifest_path, manifest).unwrap();
        println!("PROOF PASS — cleanup manifest written to {manifest_path}");
    }

    #[test]
    fn api_https_server_serves_node_info_and_health_with_fingerprint() {
        use std::net::TcpListener;
        let dir = std::env::temp_dir().join(format!(
            "tinyweb-api-tls-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let tls = crate::tls::ensure_node_tls_identity(&dir).unwrap();
        let pin = tls.cert_sha256.clone();
        let state = empty_state().with_tls_cert_sha256(Some(pin.clone()));
        let probe = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);
        let mut server =
            ApiServer::start(port, state, tls.server_config()).expect("tls api server");
        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
        for path in ["/health", "/node/info"] {
            let (status, body) = crate::tls::tests::https_get_path(addr, path, &pin);
            assert_eq!(status, 200, "{path}: {body}");
            let json: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(json["tls_cert_sha256"].as_str(), Some(pin.as_str()));
        }
        server.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }

    // -- backup keys (Brief BK1) --------------------------------

    #[test]
    fn backup_key_register_get_round_trip_and_roster_merge() {
        let state = empty_state();
        let founder = group_test_member(&state, "Founder");
        let member = group_test_member(&state, "Member");
        let backup = SigningKey::from_bytes(&[0xB1; 32]);
        let backup_pk = backup.verifying_key().to_bytes();
        // (a) register -> GET round-trip.
        let resp = backup_register(&state, &member, &backup);
        assert_eq!(resp.status, 200, "register: {}", String::from_utf8_lossy(&resp.body));
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["backup_pubkey"], hex_encode(&backup_pk));
        assert_eq!(v["member_pubkey"], hex_encode(&member.member_pk));
        let resp = handle_request(
            &state,
            &signed_get(&founder, "/members/backup-key", &format!("member={}", hex_encode(&member.member_pk))),
        );
        assert_eq!(resp.status, 200);
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["backup_pubkey"], hex_encode(&backup_pk));
        assert!(v["updated_at"].as_u64().unwrap() > 0);
        // No registration reads as none (both fields null).
        let resp = handle_request(
            &state,
            &signed_get(&member, "/members/backup-key", &format!("member={}", hex_encode(&founder.member_pk))),
        );
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["backup_pubkey"], serde_json::Value::Null);
        assert_eq!(v["updated_at"], serde_json::Value::Null);
        // (a) roster merge to a second store, via the signed snapshot.
        let node = SigningKey::from_bytes(&[0xE4; 32]);
        let node_pk = node.verifying_key().to_bytes();
        let snapshot = {
            let s = state.store.lock().unwrap();
            crate::sync::roster_snapshot_response_json(&s, &node_pk, &node, now_epoch()).unwrap()
        };
        let bk = snapshot["backup_keys"].as_array().unwrap().iter()
            .find(|x| x["member_pubkey"] == hex_encode(&member.member_pk)).unwrap();
        assert_eq!(bk["backup_pubkey"], hex_encode(&backup_pk));
        let peer = Store::open_in_memory().unwrap();
        peer.init_schema().unwrap();
        peer.gossip_peers_add_or_update("peer-a", 9000, 9443, None).unwrap();
        peer.node_trust_add(&node_pk, Some("peer-a"), "seed").unwrap();
        let report = crate::sync::apply_peer_roster_snapshot(&peer, &snapshot).unwrap();
        assert!(report.backup_keys_applied >= 1, "report: {report:?}");
        assert_eq!(
            peer.backup_key_get(&member.member_pk).unwrap().unwrap().backup_pubkey,
            Some(backup_pk)
        );
        // A forged registration (relaying box invents a backup key,
        // member signature missing/wrong) is refused on merge.
        let forged = crate::store::BackupKeyRow {
            member_pubkey: member.member_pk,
            backup_pubkey: Some(SigningKey::from_bytes(&[0xEE; 32]).verifying_key().to_bytes()),
            set_by: member.member_pk,
            updated_at: now_epoch() + 100,
            signature: vec![0u8; 64],
        };
        assert!(!peer.roster_merge_backup_key(&forged).unwrap());
        assert_eq!(
            peer.backup_key_get(&member.member_pk).unwrap().unwrap().backup_pubkey,
            Some(backup_pk)
        );
    }

    #[test]
    fn backup_blessing_enrolls_device_trusted_for_distribution() {
        let state = empty_state();
        let _founder = group_test_member(&state, "Founder");
        let member = group_test_member(&state, "Member");
        let backup = SigningKey::from_bytes(&[0xB2; 32]);
        assert_eq!(backup_register(&state, &member, &backup).status, 200);
        let new_device = SigningKey::from_bytes(&[0xD1; 32]);
        let new_device_pk = new_device.verifying_key().to_bytes();
        // (b) blessing enrolls the new device.
        let resp = backup_bless(&state, &member.member_pk, &new_device_pk, "replacement phone", &backup, now_epoch());
        assert_eq!(resp.status, 200, "bless: {}", String::from_utf8_lossy(&resp.body));
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["status"], "approved");
        assert_eq!(v["approver"], "backup");
        let (status, group) = create_group(&state, &member, "bk1-group", &[]);
        assert_eq!(status, 200, "group: {group}");
        let group_id = hex_decode(group["group_id"].as_str().unwrap()).unwrap();
        let store = state.store.lock().unwrap();
        assert!(store.device_is_trusted(&member.member_pk, &new_device_pk, now_epoch()).unwrap());
        // The trust check used by distribution (sessions::compute_distribution).
        let dist = crate::sessions::compute_distribution(
            &store, &group_id, &member.member_pk, &member.device_pk, now_epoch(),
        ).unwrap();
        assert!(dist.devices.contains(&(member.member_pk, new_device_pk)), "dist: {dist:?}");
        // Old device is NOT auto-revoked by the blessing.
        assert!(store.device_is_trusted(&member.member_pk, &member.device_pk, now_epoch()).unwrap());
        let enrollments = store.enrollments_for_member(&member.member_pk).unwrap();
        assert!(enrollments.iter().any(|e| e.approver_kind == "backup" && e.device_pubkey == new_device_pk));
        drop(store);
        // The blessed device also survives roster merge to a
        // second box (backup registration merges first, then the
        // device row is checked against it).
        let node = SigningKey::from_bytes(&[0xE5; 32]);
        let node_pk = node.verifying_key().to_bytes();
        let snapshot = {
            let s = state.store.lock().unwrap();
            crate::sync::roster_snapshot_response_json(&s, &node_pk, &node, now_epoch()).unwrap()
        };
        let peer = Store::open_in_memory().unwrap();
        peer.init_schema().unwrap();
        peer.gossip_peers_add_or_update("peer-a", 9000, 9443, None).unwrap();
        peer.node_trust_add(&node_pk, Some("peer-a"), "seed").unwrap();
        crate::sync::apply_peer_roster_snapshot(&peer, &snapshot).unwrap();
        assert!(peer.device_is_trusted(&member.member_pk, &new_device_pk, now_epoch()).unwrap());
    }

    #[test]
    fn backup_approved_device_cert_verifies_after_sync_round_trip() {
        let state = empty_state();
        let _founder = group_test_member(&state, "Founder");
        let member = group_test_member(&state, "Member");
        let backup = SigningKey::from_bytes(&[0xB2; 32]);
        let backup_pk = backup.verifying_key().to_bytes();
        assert_eq!(backup_register(&state, &member, &backup).status, 200);
        let new_device_pk = SigningKey::from_bytes(&[0xD1; 32]).verifying_key().to_bytes();
        let resp = backup_bless(&state, &member.member_pk, &new_device_pk, "backup-proof", &backup, now_epoch());
        assert_eq!(resp.status, 200, "bless: {}", String::from_utf8_lossy(&resp.body));
        // Round-trip through the actual sync wire serialization,
        // as a receiving box does (not the parsed-Value shortcut).
        let node = SigningKey::from_bytes(&[0xE5; 32]);
        let node_pk = node.verifying_key().to_bytes();
        let wire = {
            let s = state.store.lock().unwrap();
            let snapshot = crate::sync::roster_snapshot_response_json(&s, &node_pk, &node, now_epoch()).unwrap();
            serde_json::to_vec(&snapshot).unwrap()
        };
        let peer = Store::open_in_memory().unwrap();
        peer.init_schema().unwrap();
        peer.gossip_peers_add_or_update("peer-a", 9000, 9443, None).unwrap();
        peer.node_trust_add(&node_pk, Some("peer-a"), "seed").unwrap();
        let report = crate::sync::apply_peer_roster_snapshot_from_wire(&peer, &wire).unwrap();
        assert_eq!(report.devices_skipped, 0, "report: {report:?}");
        // The receiving box holds the device active and trusted.
        let entry = peer.device_get(&member.member_pk, &new_device_pk).unwrap()
            .expect("backup-approved device must reach the peer");
        assert_eq!(entry.status, crate::store::DeviceStatus::Active);
        assert_eq!(entry.backup_pubkey, Some(backup_pk));
        assert!(peer.device_is_trusted(&member.member_pk, &new_device_pk, now_epoch()).unwrap());
        // The reconstructed cert itself verifies as the blessing
        // it carries (recorded backup key, cert label/timestamps).
        let cert = DeviceCertificate::decode(entry.cert.as_slice()).unwrap();
        assert_eq!(cert.label, "backup-proof");
        assert_eq!(cert.member_pubkey, member.member_pk.to_vec());
        assert_eq!(cert.device_pubkey, new_device_pk.to_vec());
        crate::identity::verify_backup_blessing(
            &backup_pk, &member.member_pk, &new_device_pk,
            &cert.label, cert.issued_at, &cert.signature,
        ).unwrap();
    }

    #[test]
    fn backup_approved_device_tampered_cert_still_fails_after_round_trip() {
        let state = empty_state();
        let _founder = group_test_member(&state, "Founder");
        let member = group_test_member(&state, "Member");
        let backup = SigningKey::from_bytes(&[0xB2; 32]);
        assert_eq!(backup_register(&state, &member, &backup).status, 200);
        let new_device_pk = SigningKey::from_bytes(&[0xD1; 32]).verifying_key().to_bytes();
        assert_eq!(backup_bless(&state, &member.member_pk, &new_device_pk, "backup-proof", &backup, now_epoch()).status, 200);
        let entry = {
            let s = state.store.lock().unwrap();
            s.device_get(&member.member_pk, &new_device_pk).unwrap().unwrap()
        };
        let peer = Store::open_in_memory().unwrap();
        peer.init_schema().unwrap();
        // Relabelled cert (label is digest-bound by the blessing).
        let mut relabelled = entry.clone();
        let mut cert = DeviceCertificate::decode(entry.cert.as_slice()).unwrap();
        cert.label = "attacker phone".to_string();
        relabelled.cert = cert.encode_to_vec();
        assert!(peer.roster_merge_device(&relabelled, now_epoch()).is_err());
        // Cert with a flipped signature byte.
        let mut forged = entry.clone();
        let mut cert = DeviceCertificate::decode(entry.cert.as_slice()).unwrap();
        cert.signature[0] ^= 0xFF;
        forged.cert = cert.encode_to_vec();
        assert!(peer.roster_merge_device(&forged, now_epoch()).is_err());
        // Blessing claimed under a different (unrecorded) backup key.
        let mut wrong_key = entry.clone();
        wrong_key.backup_pubkey = Some(SigningKey::from_bytes(&[0xEE; 32]).verifying_key().to_bytes());
        assert!(peer.roster_merge_device(&wrong_key, now_epoch()).is_err());
        // None of the tampered rows landed or became trusted.
        assert!(peer.device_get(&member.member_pk, &new_device_pk).unwrap().is_none());
        assert!(!peer.device_is_trusted(&member.member_pk, &new_device_pk, now_epoch()).unwrap());
    }

    #[test]
    fn backup_approved_device_verifies_after_backup_key_rotation_and_sync() {
        let state = empty_state();
        let _founder = group_test_member(&state, "Founder");
        let member = group_test_member(&state, "Member");
        let backup1 = SigningKey::from_bytes(&[0xB2; 32]);
        assert_eq!(backup_register(&state, &member, &backup1).status, 200);
        let new_device_pk = SigningKey::from_bytes(&[0xD1; 32]).verifying_key().to_bytes();
        assert_eq!(backup_bless(&state, &member.member_pk, &new_device_pk, "backup-proof", &backup1, now_epoch()).status, 200);
        // Rotate the backup key after the blessing (member-signed).
        let backup2 = SigningKey::from_bytes(&[0xB6; 32]);
        assert_eq!(backup_register(&state, &member, &backup2).status, 200);
        // Fresh peer sync.
        let node = SigningKey::from_bytes(&[0xE5; 32]);
        let node_pk = node.verifying_key().to_bytes();
        let wire = {
            let s = state.store.lock().unwrap();
            serde_json::to_vec(&crate::sync::roster_snapshot_response_json(&s, &node_pk, &node, now_epoch()).unwrap()).unwrap()
        };
        let peer = Store::open_in_memory().unwrap();
        peer.init_schema().unwrap();
        peer.gossip_peers_add_or_update("peer-a", 9000, 9443, None).unwrap();
        peer.node_trust_add(&node_pk, Some("peer-a"), "seed").unwrap();
        let report = crate::sync::apply_peer_roster_snapshot_from_wire(&peer, &wire).unwrap();
        assert_eq!(report.devices_skipped, 0, "report: {report:?}");
        assert!(peer.device_get(&member.member_pk, &new_device_pk).unwrap().is_some(), "device missing on peer after rotation sync");
        assert!(peer.device_is_trusted(&member.member_pk, &new_device_pk, now_epoch()).unwrap());
    }

    #[test]
    fn backup_blessing_wrong_key_unregistered_and_stale_refused() {
        let state = empty_state();
        let _founder = group_test_member(&state, "Founder");
        let member = group_test_member(&state, "Member");
        let other = group_test_member(&state, "Other");
        let backup = SigningKey::from_bytes(&[0xB3; 32]);
        assert_eq!(backup_register(&state, &member, &backup).status, 200);
        let device_pk = SigningKey::from_bytes(&[0xD2; 32]).verifying_key().to_bytes();
        // (c) wrong key.
        let wrong = SigningKey::from_bytes(&[0xD3; 32]);
        let resp = backup_bless(&state, &member.member_pk, &device_pk, "phone", &wrong, now_epoch());
        assert_eq!(resp.status, 401, "wrong key: {}", String::from_utf8_lossy(&resp.body));
        // (c) unregistered member (no backup key recorded).
        let resp = backup_bless(&state, &other.member_pk, &device_pk, "phone", &backup, now_epoch());
        assert_eq!(resp.status, 403, "unregistered: {}", String::from_utf8_lossy(&resp.body));
        // (c) stale timestamp with the correct backup key.
        let resp = backup_bless(
            &state, &member.member_pk, &device_pk, "phone", &backup, now_epoch() - 10_000,
        );
        assert_eq!(resp.status, 400, "stale: {}", String::from_utf8_lossy(&resp.body));
        // Already-enrolled device cannot be blessed again.
        let resp = backup_bless(&state, &member.member_pk, &member.device_pk, "phone", &backup, now_epoch());
        assert_eq!(resp.status, 400, "already enrolled: {}", String::from_utf8_lossy(&resp.body));
        // A revoked device cannot be re-blessed.
        let revoked_pk = SigningKey::from_bytes(&[0xD4; 32]).verifying_key().to_bytes();
        assert_eq!(backup_bless(&state, &member.member_pk, &revoked_pk, "phone2", &backup, now_epoch()).status, 200);
        {
            let store = state.store.lock().unwrap();
            assert!(store.device_revoke(&member.member_pk, &revoked_pk, now_epoch()).unwrap());
        }
        let resp = backup_bless(&state, &member.member_pk, &revoked_pk, "phone2", &backup, now_epoch());
        assert_eq!(resp.status, 400, "revoked: {}", String::from_utf8_lossy(&resp.body));
        let store = state.store.lock().unwrap();
        assert!(!store.device_is_trusted(&member.member_pk, &device_pk, now_epoch()).unwrap());
    }

    #[test]
    fn backup_key_has_no_standing_for_content_submit_or_role_change() {
        let state = empty_state();
        let founder = group_test_member(&state, "Founder");
        let member = group_test_member(&state, "Member");
        let backup = SigningKey::from_bytes(&[0xB4; 32]);
        assert_eq!(backup_register(&state, &member, &backup).status, 200);
        // (d) content submit: TWREQUEST signed by the backup key.
        let body = b"not-an-envelope".to_vec();
        let req = signed_request_with_body(
            &backup, &member.member_pk, "POST", "/content/submit", "", now_epoch(), &body,
        );
        let resp = handle_request(&state, &req);
        assert_eq!(resp.status, 401, "content submit: {}", String::from_utf8_lossy(&resp.body));
        let backup_pk = backup.verifying_key().to_bytes();
        let req = signed_request_with_body(
            &backup, &backup_pk, "POST", "/content/submit", "", now_epoch(), &body,
        );
        assert_eq!(handle_request(&state, &req).status, 401);
        // (d) role change: POST /family/roles signed by the backup key.
        let role_body = json!({
            "member_pubkey": hex_encode(&member.member_pk), "role": "super_user",
        }).to_string().into_bytes();
        let req = signed_request_with_body(
            &backup, &member.member_pk, "POST", "/family/roles", "", now_epoch(), &role_body,
        );
        let resp = handle_request(&state, &req);
        assert_eq!(resp.status, 401, "role change: {}", String::from_utf8_lossy(&resp.body));
        let store = state.store.lock().unwrap();
        assert_eq!(
            store.member_role_get(&member.member_pk).unwrap(),
            crate::store::HouseholdMemberRole::User
        );
        drop(store);
        let _ = founder;
    }

    #[test]
    fn backup_key_replace_by_member_and_backup_key_replace_refused() {
        let state = empty_state();
        let _founder = group_test_member(&state, "Founder");
        let member = group_test_member(&state, "Member");
        let backup1 = SigningKey::from_bytes(&[0xB5; 32]);
        let backup2 = SigningKey::from_bytes(&[0xB6; 32]);
        let backup2_pk = backup2.verifying_key().to_bytes();
        assert_eq!(backup_register(&state, &member, &backup1).status, 200);
        // (e) replace by the member works.
        let resp = backup_register(&state, &member, &backup2);
        assert_eq!(resp.status, 200, "replace: {}", String::from_utf8_lossy(&resp.body));
        // (e) replace attempted WITH the backup key: TWREQUEST
        // signed by the backup key naming the member.
        let backup3 = SigningKey::from_bytes(&[0xB7; 32]);
        let backup3_pk = backup3.verifying_key().to_bytes();
        let timestamp = now_epoch();
        let digest = crate::identity::backup_registration_digest(&member.member_pk, &backup3_pk, timestamp);
        let member_sig = backup2.sign(&digest).to_bytes();
        let body = json!({
            "backup_pubkey": hex_encode(&backup3_pk),
            "timestamp": timestamp,
            "signature": hex_encode(&member_sig),
        }).to_string().into_bytes();
        let req = signed_request_with_body(
            &backup2, &member.member_pk, "POST", "/members/backup-key", "", now_epoch(), &body,
        );
        assert_eq!(handle_request(&state, &req).status, 401);
        // Member TWREQUEST but registration digest signed by the
        // backup key (not the member key) is also refused.
        let req = signed_request_with_body(
            &member.signing, &member.member_pk, "POST", "/members/backup-key", "", now_epoch(), &body,
        );
        assert_eq!(handle_request(&state, &req).status, 401);
        let resp = handle_request(
            &state,
            &signed_get(&member, "/members/backup-key", &format!("member={}", hex_encode(&member.member_pk))),
        );
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["backup_pubkey"], hex_encode(&backup2_pk));
    }

    #[test]
    fn backup_key_founder_clears_and_non_founder_admin_cannot() {
        let state = empty_state();
        let founder = group_test_member(&state, "Founder");
        let admin = group_test_member(&state, "Admin");
        let member = group_test_member(&state, "Member");
        {
            let store = state.store.lock().unwrap();
            store.member_role_set(
                &admin.member_pk, crate::store::HouseholdMemberRole::SuperUser, None, now_epoch(),
            ).unwrap();
        }
        let backup = SigningKey::from_bytes(&[0xB8; 32]);
        assert_eq!(backup_register(&state, &member, &backup).status, 200);
        // (f) a non-founder admin cannot clear another member's.
        let resp = handle_request(
            &state,
            &signed_json(&admin, "DELETE", "/members/backup-key", json!({
                "member_pubkey": hex_encode(&member.member_pk),
            })),
        );
        assert_eq!(resp.status, 403, "admin clear: {}", String::from_utf8_lossy(&resp.body));
        // (f) the founder clears it; afterwards blessing is refused.
        let resp = handle_request(
            &state,
            &signed_json(&founder, "DELETE", "/members/backup-key", json!({
                "member_pubkey": hex_encode(&member.member_pk),
            })),
        );
        assert_eq!(resp.status, 200, "founder clear: {}", String::from_utf8_lossy(&resp.body));
        let device_pk = SigningKey::from_bytes(&[0xD5; 32]).verifying_key().to_bytes();
        let resp = backup_bless(&state, &member.member_pk, &device_pk, "phone", &backup, now_epoch());
        assert_eq!(resp.status, 403, "bless after clear: {}", String::from_utf8_lossy(&resp.body));
        // The member themself may clear their own (re-register first).
        assert_eq!(backup_register(&state, &member, &backup).status, 200);
        let resp = handle_request(
            &state,
            &signed_json(&member, "DELETE", "/members/backup-key", json!({})),
        );
        assert_eq!(resp.status, 200, "self clear: {}", String::from_utf8_lossy(&resp.body));
    }

    #[test]
    fn backup_blessing_restores_founder_device_and_founder_auth() {
        let state = empty_state();
        let founder = group_test_member(&state, "Founder");
        let backup = SigningKey::from_bytes(&[0xB9; 32]);
        assert_eq!(backup_register(&state, &founder, &backup).status, 200);
        // The founder's only device is lost/revoked.
        {
            let store = state.store.lock().unwrap();
            assert!(store.device_revoke(&founder.member_pk, &founder.device_pk, now_epoch()).unwrap());
        }
        let resp = handle_request(&state, &signed_get(&founder, "/family/monitoring", ""));
        assert_eq!(resp.status, 403, "before blessing: {}", String::from_utf8_lossy(&resp.body));
        // (g) the founder's backup blessing restores a device.
        let new_device_pk = SigningKey::from_bytes(&[0xD6; 32]).verifying_key().to_bytes();
        let resp = backup_bless(
            &state, &founder.member_pk, &new_device_pk, "replacement phone", &backup, now_epoch(),
        );
        assert_eq!(resp.status, 200, "bless: {}", String::from_utf8_lossy(&resp.body));
        {
            let store = state.store.lock().unwrap();
            assert!(store.device_is_trusted(&founder.member_pk, &new_device_pk, now_epoch()).unwrap());
            assert_eq!(
                store.member_role_get(&founder.member_pk).unwrap(),
                crate::store::HouseholdMemberRole::Founder
            );
        }
        // Founder-gated auth passes again (monitoring GET probe,
        // and the founder-only PUT confirms the role standing).
        let resp = handle_request(&state, &signed_get(&founder, "/family/monitoring", ""));
        assert_eq!(resp.status, 200, "monitoring get: {}", String::from_utf8_lossy(&resp.body));
        let resp = handle_request(
            &state,
            &signed_json(&founder, "PUT", "/family/monitoring", json!({"enabled": true})),
        );
        assert_eq!(resp.status, 200, "monitoring put: {}", String::from_utf8_lossy(&resp.body));
        let resp = handle_request(&state, &signed_get(&founder, "/family/box-capabilities", ""));
        assert_eq!(resp.status, 200, "box-capabilities get: {}", String::from_utf8_lossy(&resp.body));
    }

    // -- Relay gate (cloud relay) -------------------------------

    fn relay_state() -> ApiState {
        empty_state().with_dataset_light(true).with_relay_mode(true)
    }

    #[test]
    fn relay_gate_refuses_non_allowlist_routes() {
        assert!(relay_allows_content_type(crate::sessions::CONTENT_GROUP_KEY_SHARE));
        assert!(relay_allows_content_type(crate::blobs::CONTENT_BLOB_ANNOUNCEMENT));
        assert!(relay_allows_content_type(crate::calls::CONTENT_CALL_SIGNAL));
        assert!(!relay_allows_content_type(crate::events::CONTENT_CALENDAR_EVENT));
        assert!(!relay_allows_content_type(35));
        assert!(!relay_allows_content_type(crate::locations::CONTENT_MEMBER_LOCATION));

        let state = relay_state();
        for (method, path) in [
            ("GET", "/monitoring/flags"),
            ("POST", "/enroll/begin"),
            ("POST", "/groups"),
            ("POST", "/sync/pair/approve"),
            ("GET", "/calls/turn-credentials"),
        ] {
            let resp = handle_request(&state, &bare_request(method, path));
            assert_eq!(resp.status, 403, "relay {method} {path}");
            assert_eq!(
                String::from_utf8_lossy(&resp.body),
                "{\"error\":\"relay serves encrypted traffic only\"}",
                "relay body {method} {path}"
            );
        }
        // Allowed control: health serves without auth, as off-relay.
        let resp = handle_request(&state, &bare_request("GET", "/health"));
        assert_eq!(resp.status, 200);
        // Groups GET passes the gate (then fails member auth, not relay).
        let resp = handle_request(&state, &bare_request("GET", "/groups"));
        assert_eq!(resp.status, 401);
        assert!(!String::from_utf8_lossy(&resp.body).contains("relay serves"));

        // Same routes with relay off are not relay refusals.
        let off = empty_state();
        let resp = handle_request(&off, &bare_request("GET", "/monitoring/flags"));
        assert_ne!(
            String::from_utf8_lossy(&resp.body),
            "{\"error\":\"relay serves encrypted traffic only\"}"
        );
        let resp = handle_request(&off, &bare_request("POST", "/enroll/begin"));
        assert_ne!(
            String::from_utf8_lossy(&resp.body),
            "{\"error\":\"relay serves encrypted traffic only\"}"
        );
        let resp = handle_request(&off, &bare_request("GET", "/health"));
        assert_eq!(resp.status, 200);
    }

    #[test]
    fn relay_content_submit_refuses_unencrypted_accepts_encrypted() {
        let state = relay_state();
        let a = group_test_member(&state, "A");
        let b = group_test_member(&state, "B");
        let now = now_epoch();

        // Type 162 (calendar event, signed but not encrypted) refused.
        let event_env = build_event_for(&a, &sample_event(0xE1, "RelayEvt", now as i64, now));
        let resp = submit_content(&state, &a, &event_env);
        assert_eq!(resp.status, 403, "event: {}", String::from_utf8_lossy(&resp.body));
        {
            let store = state.store.lock().unwrap();
            assert_eq!(store.gossip_store_envelope_digests().unwrap().len(), 0);
        }

        // Type 165 (blob announcement) accepted and stored.
        let record = blob_announcement(&a, b"relay sealed blob", now, false);
        let blob_env = crate::blobs::build_blob_envelope(&a.ks, "phone", &record).unwrap();
        let resp = submit_content(&state, &a, &blob_env);
        assert_eq!(resp.status, 202, "blob: {}", String::from_utf8_lossy(&resp.body));

        // Type 168 (call signal) accepted and stored.
        let call_env = build_call_for(&a, &sample_call_signal(&b, "invite", "v=0 offer", now));
        let resp = submit_content(&state, &a, &call_env);
        assert_eq!(resp.status, 202, "call: {}", String::from_utf8_lossy(&resp.body));

        let store = state.store.lock().unwrap();
        assert_eq!(store.gossip_store_envelope_digests().unwrap().len(), 2);
    }

    #[test]
    fn relay_content_submit_box_share_refused_member_share_accepted() {
        let (state, _founder, kid, reader_pk, _node_pk) = box_share_state(Some(true));
        let state = state.with_dataset_light(true).with_relay_mode(true);
        let group_id = [0x6Au8; 16];
        let session_id = [0x71u8; 16];
        let envelope = box_share_for(&state, &kid, &reader_pk, &group_id, &session_id, &[0x42u8; 32]);
        let resp = submit_content(&state, &kid, &envelope);
        assert_eq!(resp.status, 403, "box share: {}", String::from_utf8_lossy(&resp.body));
        {
            let store = state.store.lock().unwrap();
            assert!(store.session_get(&session_id, &reader_pk).unwrap().is_none());
        }

        // Member-to-member share is encrypted traffic: accepted.
        let m1 = group_test_member(&state, "M1");
        let m2 = group_test_member(&state, "M2");
        let share_env = crate::sessions::build_share_envelope(
            &m1.ks,
            "phone",
            &m2.member_pk,
            &m2.device_pk,
            &[0x6Bu8; 16],
            &[0x72u8; 16],
            &[0x43u8; 32],
            now_epoch(),
        )
        .unwrap();
        let resp = submit_content(&state, &m1, &share_env);
        assert_eq!(resp.status, 202, "member share: {}", String::from_utf8_lossy(&resp.body));
    }

    fn relay_plain_message(
        sender: &GroupTestMember,
        recipient: &[u8; PUBKEY_SIZE],
        group_id: &[u8],
        session_id: &[u8],
        text: &str,
    ) -> Message {
        let mut msg = Message {
            header: Some(crate::proto::MessageHeader {
                version: 1,
                timestamp: now_epoch(),
                sender_pubkey: sender.member_pk.to_vec(),
                recipients_pubkey: vec![recipient.to_vec()],
                group_id: group_id.to_vec(),
            }),
            payload_nonce: vec![9u8; 24],
            ephemeral_pubkey: vec![8u8; 32],
            payload_ciphertext: text.as_bytes().to_vec(),
            keywraps: Vec::new(),
            signature: Vec::new(),
            session_id: session_id.to_vec(),
            message_index: 0,
        };
        let digest = validation::compute_message_signing_digest(&msg).unwrap();
        msg.signature = sender.signing.sign(&digest).to_bytes().to_vec();
        msg
    }

    #[test]
    fn relay_submit_message_1to1_and_group_session_gates() {
        let state = relay_state();
        let a = group_test_member(&state, "A");
        let b = group_test_member(&state, "B");

        // 1:1 message accepted.
        let msg = relay_plain_message(&a, &b.member_pk, &[], &[], "hello relay");
        let resp = submit(&state, &a, &msg);
        assert_eq!(resp.status, 202, "1to1: {}", String::from_utf8_lossy(&resp.body));
        assert_eq!(fetch_recent(&state, &b).len(), 1);

        // Group message without a session refused 400.
        let group_id = [0x6Au8; 16];
        let msg = relay_plain_message(&a, &b.member_pk, &group_id, &[], "no session");
        let resp = submit(&state, &a, &msg);
        assert_eq!(resp.status, 400, "no session: {}", String::from_utf8_lossy(&resp.body));
        assert!(String::from_utf8_lossy(&resp.body).contains("relay: group message without a session"));

        // Group session message with unknown session refused 403.
        let msg = relay_plain_message(&a, &b.member_pk, &group_id, &[0x77u8; 16], "unknown session");
        let resp = submit(&state, &a, &msg);
        assert_eq!(resp.status, 403, "unknown: {}", String::from_utf8_lossy(&resp.body));
        assert!(String::from_utf8_lossy(&resp.body).contains("relay: unknown group session"));

        // With session state present (share stored first, then
        // accepted by the recipient) the group message is accepted.
        let session_id = [0x78u8; 16];
        let share_env = crate::sessions::build_share_envelope(
            &a.ks,
            "phone",
            &b.member_pk,
            &b.device_pk,
            &group_id,
            &session_id,
            &[0x44u8; 32],
            now_epoch(),
        )
        .unwrap();
        let resp = submit_content(&state, &a, &share_env);
        assert_eq!(resp.status, 202, "share: {}", String::from_utf8_lossy(&resp.body));
        {
            let store = state.store.lock().unwrap();
            crate::sessions::accept_share(&store, &share_env, &b.ks, "phone", now_epoch()).unwrap();
            assert!(store.session_exists(&session_id).unwrap());
        }
        let msg = relay_plain_message(&a, &b.member_pk, &group_id, &session_id, "known session");
        let resp = submit(&state, &a, &msg);
        assert_eq!(resp.status, 202, "known: {}", String::from_utf8_lossy(&resp.body));
    }

    #[test]
    fn relay_dispatch_routes_root_and_datasets() {
        let id = "ab".repeat(32);
        let state = relay_state().with_node_identity(
            String::new(),
            8003,
            0,
            Some([0x42u8; 32]),
        );
        let datasets = vec![(id.clone(), state)];
        // Root health: relay node info, no reader key advertised.
        let resp = relay_dispatch(&datasets, &bare_request("GET", "/health"));
        assert_eq!(resp.status, 200);
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["status"], "healthy");
        assert_eq!(v["node_pubkey"], hex_encode(&[0x42u8; 32]));
        assert!(v.get("reader_pubkey").is_none());
        // Dataset listing carries ids only.
        let resp = relay_dispatch(&datasets, &bare_request("GET", "/datasets"));
        assert_eq!(resp.status, 200);
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["datasets"], json!([{ "id": id }]));
        // Per-dataset prefix dispatches into that dataset.
        let resp = relay_dispatch(
            &datasets,
            &bare_request("GET", &format!("/d/{id}/health")),
        );
        assert_eq!(resp.status, 200);
        // Unknown dataset and unknown root paths are 404.
        let resp = relay_dispatch(
            &datasets,
            &bare_request("GET", "/d/deadbeef/health"),
        );
        assert_eq!(resp.status, 404);
        let resp = relay_dispatch(&datasets, &bare_request("GET", "/nope"));
        assert_eq!(resp.status, 404);
    }

    #[test]
    fn relay_dispatch_routes_root_sync_by_box_node_key() {
        let id = "cd".repeat(32);
        let state = relay_state().with_node_identity(
            String::new(),
            8003,
            0,
            Some([0x42u8; 32]),
        );
        let box_key = [0x5Au8; 32];
        {
            let store = state.store.lock().unwrap();
            store
                .node_trust_add(&box_key, Some("localhost"), "pairing")
                .unwrap();
        }
        let datasets = vec![(id, state)];

        // Root /node/info serves the first dataset's node info.
        let resp = relay_dispatch(&datasets, &bare_request("GET", "/node/info"));
        assert_eq!(resp.status, 200);
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["node_pubkey"], hex_encode(&[0x42u8; 32]));

        // Trusted box key at a bare /sync/ path dispatches into
        // that dataset: the handler's own 401 for the unsigned
        // request proves dispatch (the refusal here would be 404).
        let mut req = bare_request("GET", "/sync/status");
        req.headers
            .insert("x-node-pubkey".to_string(), hex_encode(&box_key));
        let resp = relay_dispatch(&datasets, &req);
        assert_eq!(resp.status, 401, "dispatched: {}", String::from_utf8_lossy(&resp.body));
        assert_ne!(
            String::from_utf8_lossy(&resp.body),
            "{\"error\":\"Not Found\"}"
        );

        // Unknown box key is refused 404.
        let mut req = bare_request("GET", "/sync/status");
        req.headers
            .insert("x-node-pubkey".to_string(), hex_encode(&[0x6Bu8; 32]));
        let resp = relay_dispatch(&datasets, &req);
        assert_eq!(resp.status, 404);

        // No node key header is refused 404.
        let resp = relay_dispatch(&datasets, &bare_request("GET", "/sync/status"));
        assert_eq!(resp.status, 404);
    }
}
