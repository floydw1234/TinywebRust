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

pub(crate) mod bench;
pub(crate) mod datasets;
pub(crate) mod server;
pub(crate) mod paths;
pub(crate) mod auth;
pub(crate) mod http;

pub use self::auth::{
    compute_request_digest, compute_request_digest_legacy, compute_request_digest_with_nonce,
    parse_nonce, REQUEST_FUTURE_SKEW, REQUEST_TIMESTAMP_WINDOW, RequestAuthResult,
    RequestReplayCache, validate_request_auth, validate_request_auth_at,
};
pub use self::bench::{BenchConfig, validate_dev_bench_dir};
pub use self::datasets::{
    BoxIdentity, dataset_founder_id, dataset_posture, DatasetBuildPolicy, DatasetPosture,
    DatasetRouter, extra_dataset_posture, NeighborhoodStorage, validator_enabled_for_dataset,
};
pub use self::http::{inbound_body_byte_limit, MAX_BODY_BYTES, Request, Response};
pub use self::paths::{route, Route};
pub use self::server::{ApiServer, RelayServer};

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use prost::Message as _;
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::content::{Here, Then};
use crate::gossip::GossipService;
use crate::proto::{ConversationList, DeviceCertificate, Message};
use crate::store::{DatasetKind, PermissionScope, Store, PUBKEY_SIZE};
use crate::household::tables::DEFAULT_ENABLED_APPS;
use crate::enroll::tables::PairingRecord;
use crate::groups::tables::GroupRecord;
use crate::validation::GossipValidationConfig;
use crate::events::routes::{
    handle_create_event, handle_delete_event, handle_get_event, handle_list_events,
    handle_update_event,
};
use crate::reactions::routes::handle_list_reactions;
use crate::locations::routes::{
    handle_get_location, handle_get_location_history, handle_list_locations,
    handle_submit_location_update,
};
use crate::blobs::routes::{blob_bytes_response, handle_blob_get, handle_blob_put};
use crate::watch::routes::{
    handle_watch_item_delete, handle_watch_items, handle_watch_progress, handle_watch_stream_token,
};
use crate::calls::routes::{handle_call_signals, handle_call_stats, handle_turn_credentials};
use crate::push::routes::{handle_push_register, handle_push_unregister};
use crate::tv::routes::{handle_watch_chat, handle_watch_couch, handle_watch_tv};
use crate::missed::routes::handle_missed_notes;
use crate::photocomments::routes::handle_photo_comments;
use crate::photoposts::routes::handle_photo_posts;
use crate::rsvp::routes::handle_event_rsvps;
use crate::lobby::routes::{handle_lobby_presence, handle_lobby_signals};
use crate::intercom::routes::handle_announcements;
use crate::chores::routes::handle_chores;
use crate::api::paths::{allowed_methods_for, neighborhood_refuses_route, relay_allows_route};
use crate::api::auth::{
    authenticate, authenticate_enrolled, enforce, has_auth_headers, hood_pair_bootstrap_open,
    load_person,
};
use crate::api::datasets::{
    family_roster_json, hood_home_founder_authorized, may_found_neighborhood,
    parse_family_roster_body, record_family_home, replicate_hood_family_devices_from_home,
};
use crate::enroll::routes::{
    enroll_key_prefix, enroll_kind_byte, enroll_role_byte, EnrollBeginThrottle,
    handle_enroll_approve, handle_enroll_begin, handle_enroll_pending,
    handle_enroll_presence_challenge, handle_enroll_status, is_valid_invite_id,
};
use crate::messages::routes::{
    handle_get_conversation, handle_get_conversations, handle_get_recent, handle_get_users,
    handle_gossip_message, handle_submit_message,
};
use crate::backupkeys::routes::{
    handle_backup_key_delete, handle_backup_key_get, handle_backup_key_register,
    handle_enroll_backup_approve,
};
use crate::remoteinvites::routes::{
    handle_family_remote_add_get, handle_family_remote_add_put, handle_remote_invite_cancel,
    handle_remote_invite_get, handle_remote_invite_issue, handle_remote_redeem,
    REMOTE_INVITE_MAX_FAILED_ATTEMPTS, REMOTE_INVITE_TTL_SECONDS,
};
use crate::enroll::setup::{handle_setup_founder, handle_setup_status};
use crate::groups::routes::{
    handle_add_group_member, handle_create_group, handle_group_share_recipients, handle_list_groups,
    handle_remove_group_member,
};
use crate::devices::routes::{handle_household_devices, handle_list_devices, handle_revoke_device};
use crate::content::routes::{handle_content_recent, handle_content_submit};
use crate::household::routes::{
    handle_family_box_capabilities_get, handle_family_box_capabilities_put,
    handle_household_config_get, handle_household_config_set,
};
use crate::family::routes::{
    handle_family_parent_links_add, handle_family_parent_links_get,
    handle_family_parent_links_remove, handle_family_remove, handle_family_roles_get,
    handle_family_roles_set,
};
use crate::visibility::routes::{handle_family_visibility_get, handle_family_visibility_put};
use crate::monitoring::routes::{
    handle_family_monitoring_get, handle_family_monitoring_put, handle_monitoring_conversations,
    handle_monitoring_flags, handle_monitoring_messages, handle_monitoring_thread,
};

pub(crate) fn now_epoch() -> u64 {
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

pub(crate) fn hex_decode_32(hex: &str) -> Option<[u8; 32]> {
    <[u8; 32]>::try_from(hex_decode(hex)?.as_slice()).ok()
}

// ---------------------------------------------------------------------------
// Shared API state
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

pub(crate) fn tls_pin_field(state: &ApiState) -> serde_json::Value {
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

// ---------------------------------------------------------------------------
// Route dispatch and endpoint handlers
// ---------------------------------------------------------------------------

/// Whether the relay carries this envelope content type: only
/// encrypted traffic (group key shares, blob announcements for
/// sealed blobs, and call signals) is ever stored or forwarded.
pub fn relay_allows_content_type(content_type: u32) -> bool {
    crate::content::kind(content_type).is_some_and(|k| k.rules().relayed)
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

pub(crate) fn query_pubkey(request: &Request, name: &str) -> Option<[u8; PUBKEY_SIZE]> {
    let value = request.query_var(name)?;
    hex_decode_32(&value)
}

pub(crate) fn query_limit(request: &Request, default: u32) -> u32 {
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

pub(crate) fn json_body(request: &Request) -> Option<serde_json::Value> {
    serde_json::from_slice(&request.body).ok()
}

pub(crate) fn json_hex_32(body: &serde_json::Value, field: &str) -> Option<[u8; PUBKEY_SIZE]> {
    hex_decode_32(body.get(field)?.as_str()?)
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
        enroll_role_byte(crate::family::tables::HouseholdMemberRole::User),
        &invite.neighborhood_founder_pubkey,
        enroll_kind_byte(crate::family::tables::MembershipKind::Resident),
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

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests;
