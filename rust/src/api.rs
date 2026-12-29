//! HTTP API handlers.
//!
//! Rust counterpart of the C HTTP API in `src/packages/comm/`
//! (`gossipApi.c`, `messagesApi.c`, `userMessagesApi.c`,
//! `locationApi.c`, `authApi.c` and `request_auth.c`): the
//! TCP/8000 client-facing endpoints.
//!
//! The wire behaviour mirrors the C Mongoose server: same paths,
//! methods, JSON/protobuf response shapes, status codes and CORS
//! headers. The server itself is hand-rolled on
//! `std::net::TcpListener` (one thread per connection) to keep
//! the port dependency-light; no HTTP crate is used.
//!
//! Messages go to the `user_messages` projection via the store
//! module.

pub(crate) mod applinks;
pub(crate) mod bench;
pub(crate) mod datasets;
pub(crate) mod server;
pub(crate) mod paths;
pub(crate) mod auth;
pub(crate) mod http;
pub(crate) mod intake;

pub use self::auth::{RequestReplayCache, validate_request_auth_at};
#[cfg(test)]
pub use self::auth::{
    compute_request_digest, compute_request_digest_legacy, compute_request_digest_with_nonce,
    REQUEST_FUTURE_SKEW, REQUEST_TIMESTAMP_WINDOW, RequestAuthResult,
};
pub use self::bench::validate_dev_bench_dir;
pub use self::datasets::{
    BoxIdentity, dataset_founder_id, dataset_posture, DatasetBuildPolicy, DatasetPosture,
    DatasetRouter, extra_dataset_posture, validator_enabled_for_dataset,
};
pub use self::http::{inbound_body_byte_limit, FileBody, MAX_BODY_BYTES, Request, Response};
pub use self::paths::{route, Route};
pub use self::server::{ApiServer, RelayServer};

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::json;

use crate::store::{DatasetKind, Store, PUBKEY_SIZE};
use crate::validation::GossipValidationConfig;
use crate::events::routes::{
    handle_create_event, handle_delete_event, handle_get_event, handle_list_events,
    handle_update_event,
};
use crate::reactions::routes::handle_list_reactions;
use crate::locations::routes::handle_list_locations;
use crate::blobs::routes::{handle_blob_get, handle_blob_put};
use crate::watch::routes::{
    handle_watch_item_delete, handle_watch_items, handle_watch_progress, handle_watch_stream_token,
};
use crate::calls::routes::{handle_call_signals, handle_call_stats, handle_turn_credentials};
use crate::push::routes::{
    handle_push_notices, handle_push_register,
    handle_push_unregister,
};
use crate::tv::routes::{handle_watch_chat, handle_watch_couch, handle_watch_tv};
use crate::missed::routes::handle_missed_notes;
use crate::photocomments::routes::handle_photo_comments;
use crate::photoposts::routes::handle_photo_posts;
use crate::rsvp::routes::handle_event_rsvps;
use crate::lobby::routes::{handle_lobby_presence, handle_lobby_signals};
use crate::intercom::routes::handle_announcements;
use crate::chores::routes::handle_chores;
use crate::api::paths::{allowed_methods_for, asks_who_lives_here, neighborhood_refuses_route, relay_allows_route};
use crate::api::auth::handle_login;
use crate::enroll::routes::{
    EnrollBeginThrottle, handle_enroll_approve, handle_enroll_begin, handle_enroll_pending,
    handle_enroll_presence_challenge, handle_enroll_status,
};
use crate::messages::routes::{
    handle_get_group,
    handle_get_conversation, handle_get_conversations, handle_get_recent, handle_get_users,
    handle_submit_message,
};
use crate::backupkeys::routes::{
    handle_backup_key_delete, handle_backup_key_get, handle_backup_key_register,
    handle_enroll_backup_approve,
};
use crate::remoteinvites::routes::{
    handle_family_remote_add_get, handle_family_remote_add_put, handle_remote_invite_cancel,
    handle_remote_invite_get, handle_remote_invite_issue, handle_remote_redeem,
};
use crate::enroll::setup::{handle_setup_founder, handle_setup_status};
use crate::groups::routes::{
    handle_add_group_member, handle_create_group, handle_group_share_recipients, handle_list_groups,
    handle_remove_group_member,
};
use crate::devices::routes::{handle_household_devices, handle_list_devices, handle_revoke_device};
use crate::content::routes::{handle_content_recent, handle_content_submit};
use crate::boxaddress::routes::{handle_box_address_get, handle_box_address_set};
use crate::household::routes::{
    handle_household_config_get, handle_household_config_set,
};
use crate::family::routes::{
    handle_family_id_get, handle_family_id_set, handle_family_neighborhoods, handle_family_remove, handle_family_roles_get,
    handle_family_roles_set,
};
use crate::visibility::routes::{handle_family_visibility_get, handle_family_visibility_put};
use crate::monitoring::routes::{
    handle_family_monitoring_get, handle_family_monitoring_put, handle_monitoring_conversations,
    handle_monitoring_flags, handle_monitoring_messages, handle_monitoring_thread,
};
use crate::sync::routes::{
    handle_sync_message_months,
    handle_sync_blob, handle_sync_blob_fingerprint, handle_sync_blob_ids,
    handle_sync_digests, handle_sync_fingerprint, handle_sync_message_digests,
    handle_sync_message_pull, handle_sync_pull, handle_sync_roster,
    handle_sync_status,
};
use crate::boxpairing::routes::{
    handle_sync_pair_request, handle_sync_pair_status,
};
use crate::neighborhood::routes::{
    handle_neighborhood_accept, handle_neighborhood_admit, handle_neighborhood_clan,
    handle_neighborhood_decline, handle_neighborhood_members,
    handle_neighborhood_remove, handle_neighborhood_family, handle_neighborhood_withdraw,
};
use crate::frontdoor::routes::{
    handle_frontdoor_accept, handle_frontdoor_decline, handle_frontdoor_declined,
    handle_frontdoor_deliver, handle_frontdoor_inbox,
    handle_neighborhood_invite,
};
use crate::visits::routes::{
    handle_neighborhood_visit_admit, handle_neighborhood_visit_deny,
    handle_neighborhood_visit_knock, handle_neighborhood_visits,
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

/// State shared by all API connections: the node store and the
/// validation limits from the node config.
#[derive(Clone)]
pub struct ApiState {
    pub store: Arc<Mutex<Store>>,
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
    /// The key this box signs with, when it is not the one loaded for
    /// the whole process ([`Self::node_key`]).
    pub node_signing_key: Option<ed25519_dalek::SigningKey>,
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
    /// How often each address used the routes open to strangers.
    pub open_doors: Arc<crate::api::intake::OpenDoors>,
    /// What a phone must send to found this box; `None` once it is
    /// founded, on neighborhoods, and where the operator turned it off.
    pub setup_code: Option<Arc<crate::enroll::setup_code::SetupCode>>,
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
    /// When this dataset should next sync ahead of its interval, in
    /// unix seconds; 0 when nothing asked for it.
    pub sync_due: Arc<AtomicU64>,
    /// What this neighborhood dataset tells the other boxes and hears
    /// from them ([`crate::neighborhood::news`]).
    pub news: Arc<crate::neighborhood::news::News>,
    /// Where phones find this box, one record for every dataset on it.
    pub box_address: crate::boxaddress::BoxAddress,
}

impl ApiState {
    pub fn new(
        store: Arc<Mutex<Store>>,
        validation_config: GossipValidationConfig,
    ) -> Self {
        ApiState {
            store,
            validation_config,
            blob_dir: std::env::temp_dir()
                .join(format!("tinyweb-blobs-{}", std::process::id())),
            wake_service: None,
            turn_service: None,
            node_address: String::new(),
            node_api_port: 0,
            node_gossip_port: 0,
            node_pubkey: None,
            node_signing_key: None,
            reader_pubkey: None,
            scanner: None,
            dataset_light: false,
            validator_off: false,
            is_neighborhood: false,
            hood_homes: crate::hood_homes::HoodHomeStores::default(),
            relay_mode: false,
            request_replay_cache: Arc::new(RequestReplayCache::new()),
            node_auth_replay_cache: Arc::new(crate::sync::NodeAuthReplayCache::new()),
            open_doors: Arc::default(),
            setup_code: None,
            enroll_begin_throttle: Arc::new(EnrollBeginThrottle::new()),
            tls_cert_sha256: None,
            retired: Arc::new(AtomicBool::new(false)),
            sync_due: Arc::new(AtomicU64::new(0)),
            news: Arc::new(crate::neighborhood::news::News::default()),
            box_address: crate::boxaddress::BoxAddress::default(),
        }
    }

    /// [`ApiState::new`] with an explicit blob directory
    /// (the node binary's `state/blobs`).
    pub fn with_blob_dir(
        store: Arc<Mutex<Store>>,
        validation_config: GossipValidationConfig,
        blob_dir: std::path::PathBuf,
    ) -> Self {
        ApiState {
            store,
            validation_config,
            blob_dir,
            wake_service: None,
            turn_service: None,
            node_address: String::new(),
            node_api_port: 0,
            node_gossip_port: 0,
            node_pubkey: None,
            node_signing_key: None,
            reader_pubkey: None,
            scanner: None,
            dataset_light: false,
            validator_off: false,
            is_neighborhood: false,
            hood_homes: crate::hood_homes::HoodHomeStores::default(),
            relay_mode: false,
            request_replay_cache: Arc::new(RequestReplayCache::new()),
            node_auth_replay_cache: Arc::new(crate::sync::NodeAuthReplayCache::new()),
            open_doors: Arc::default(),
            setup_code: None,
            enroll_begin_throttle: Arc::new(EnrollBeginThrottle::new()),
            tls_cert_sha256: None,
            retired: Arc::new(AtomicBool::new(false)),
            sync_due: Arc::new(AtomicU64::new(0)),
            news: Arc::new(crate::neighborhood::news::News::default()),
            box_address: crate::boxaddress::BoxAddress::default(),
        }
    }

    /// This state asking for `setup_code` before it is founded.
    pub fn with_setup_code(
        mut self,
        setup_code: Option<Arc<crate::enroll::setup_code::SetupCode>>,
    ) -> Self {
        self.setup_code = setup_code;
        self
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
        {
            let mut store = crate::store::lock_store(&self.store);
            store.set_dataset_kind(if neighborhood { DatasetKind::Neighborhood } else { DatasetKind::Home });
            if neighborhood {
                if let Err(e) = store.drop_phone_tables() {
                    eprintln!("push: a neighborhood keeps its phone list: {e}");
                }
            }
        }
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

    /// The record of where this box is, shared by its datasets.
    pub fn with_box_address(mut self, address: crate::boxaddress::BoxAddress) -> Self {
        self.box_address = address;
        self
    }

    /// Where other boxes find this one, and at which port: the family's
    /// address when its founder set one, else as the box was configured.
    pub(crate) fn place(&self) -> (String, u16) {
        self.box_address
            .family_address()
            .and_then(|address| crate::frontdoor::routes::box_url_endpoint(&address))
            .unwrap_or_else(|| (self.node_address.clone(), self.node_api_port))
    }

    /// Sign with this key instead of the one loaded for the process.
    pub fn with_node_signing_key(mut self, key: Option<ed25519_dalek::SigningKey>) -> Self {
        self.node_signing_key = key;
        self
    }

    /// This box's node key, public and signing, when it has one.
    pub(crate) fn node_key(&self) -> Option<([u8; PUBKEY_SIZE], ed25519_dalek::SigningKey)> {
        match &self.node_signing_key {
            Some(key) => Some((key.verifying_key().to_bytes(), key.clone())),
            None => crate::sync::own_node_key(),
        }
    }

    /// Have the member families say who lives in them, if they have not
    /// just done so (`crate::neighborhood::people`).
    pub(crate) fn ask_families(&self) {
        let node = self.node_key();
        crate::neighborhood::people::ask_families(&self.store, &self.hood_homes, node.as_ref());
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

    /// Ask this dataset's sync loop for a round `in_seconds` from now.
    pub fn request_sync(&self, in_seconds: u64) {
        self.sync_due
            .store(now_epoch().saturating_add(in_seconds), Ordering::SeqCst);
    }

    /// Whether an early round is due. Answers yes once per request.
    pub fn take_due_sync(&self) -> bool {
        let due = self.sync_due.load(Ordering::SeqCst);
        due != 0
            && now_epoch() >= due
            && self
                .sync_due
                .compare_exchange(due, 0, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
    }

    pub fn mark_retired(&self) {
        self.retired.store(true, Ordering::SeqCst);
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
                "Content-Type, X-User-Pubkey, X-Signature, X-Timestamp, X-Nonce, X-Web-Pass, X-Body-SHA256".to_string(),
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

    // A browser let in from a phone reaches only the routes a pass can
    // cover; every other route (letting people or devices in, keys,
    // backup, approving browsers, messages) is refused here, before
    // any handler, whatever pass it holds.
    if crate::api::auth::has_web_pass_header(request)
        && !crate::webpass::Scope::Household.covers_route(&route(&request.path), &request.method)
    {
        eprintln!(
            "api web pass: refused {} {} (no browser reaches this route)",
            request.method, request.path
        );
        return Response::json_error(403, "This browser's sign-in does not cover that");
    }

    if state.is_neighborhood && asks_who_lives_here(&route(&request.path)) {
        state.ask_families();
    }

    match route(&request.path) {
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
        Route::GroupMessages => match request.method.as_str() {
            "GET" => handle_get_group(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::SavedGroupKeys => match request.method.as_str() {
            "GET" => crate::sessions::saved::handle_saved_group_keys(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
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
        Route::WebSigninBegin => match request.method.as_str() {
            "POST" => crate::webpass::routes::handle_signin_begin(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::WebSigninStatus => match request.method.as_str() {
            "GET" => crate::webpass::routes::handle_signin_status(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::WebSigninApprove => match request.method.as_str() {
            "POST" => crate::webpass::routes::handle_signin_approve(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::WebPasses => match request.method.as_str() {
            "GET" => crate::webpass::routes::handle_list_passes(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::WebPassRevoke => match request.method.as_str() {
            "POST" => crate::webpass::routes::handle_revoke_pass(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::WebMe => match request.method.as_str() {
            "GET" => crate::webpass::routes::handle_web_me(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::WebSignout => match request.method.as_str() {
            "POST" => crate::webpass::routes::handle_web_signout(state, request),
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
        Route::BoxAddress => match request.method.as_str() {
            "GET" => handle_box_address_get(state),
            "POST" => handle_box_address_set(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::HouseholdConfig => match request.method.as_str() {
            "GET" => handle_household_config_get(state, request),
            "POST" => handle_household_config_set(state, request),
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
        Route::FamilyRemove => match request.method.as_str() {
            "POST" => handle_family_remove(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::FamilyId => match request.method.as_str() {
            "GET" => handle_family_id_get(state, request),
            "POST" => handle_family_id_set(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::FamilyNeighborhoods => match request.method.as_str() {
            "GET" => handle_family_neighborhoods(state, request, on_box),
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
        Route::PushNotices => match request.method.as_str() {
            "POST" => handle_push_notices(state, request),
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
        Route::WorldTicket => crate::world::handle_ticket(state, request),
        Route::WorldInfo => crate::world::handle_info(state, request),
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
        Route::SyncRoster => match request.method.as_str() {
            "GET" => handle_sync_roster(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::SyncPairRequest => match request.method.as_str() {
            "POST" => handle_sync_pair_request(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::SyncPairStatus => match request.method.as_str() {
            "GET" => handle_sync_pair_status(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::SyncMessageMonths => match request.method.as_str() {
            "GET" => handle_sync_message_months(state, request),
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
        Route::NeighborhoodFamily => match request.method.as_str() {
            "GET" => handle_neighborhood_family(state, request, on_box),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::NeighborhoodBox => match request.method.as_str() {
            "POST" => crate::neighborhood::boxes::handle_neighborhood_box(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::NeighborhoodNews => match request.method.as_str() {
            "POST" => crate::neighborhood::news::handle_neighborhood_news(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::NeighborhoodNotice => match request.method.as_str() {
            "POST" => crate::neighborhood::notices::handle_neighborhood_notice(state, request, on_box),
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
        Route::NeighborhoodVisits => match request.method.as_str() {
            "GET" => handle_neighborhood_visits(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::FrontdoorDeliver => match request.method.as_str() {
            "POST" => handle_frontdoor_deliver(state, request, on_box),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::FrontdoorInbox => match request.method.as_str() {
            "GET" => handle_frontdoor_inbox(state, request, on_box),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::FrontdoorAccept => match request.method.as_str() {
            "POST" => handle_frontdoor_accept(state, request, on_box),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::FrontdoorDecline => match request.method.as_str() {
            "POST" => handle_frontdoor_decline(state, request, on_box),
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

pub(crate) fn json_body(request: &Request) -> Option<serde_json::Value> {
    serde_json::from_slice(&request.body).ok()
}

pub(crate) fn json_hex_32(body: &serde_json::Value, field: &str) -> Option<[u8; PUBKEY_SIZE]> {
    hex_decode_32(body.get(field)?.as_str()?)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests;
