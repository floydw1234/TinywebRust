//! tinyweb-relay — the cloud relay (standalone light validator).
//!
//! Serves one or more household datasets for basic-tier families:
//! if a family's box goes down, the family keeps communicating
//! through this relay. The relay validates signatures against the
//! datasets' public rosters, store-and-forwards encrypted traffic
//! only, holds no reading keys, and runs no classifier.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use ed25519_dalek::SigningKey;
use prost::Message as _;
use tinyweb::api::{ApiState, RelayServer};
use tinyweb::gossip::{GossipService, IngestPipeline};
use tinyweb::proto::GroupKeyShare;
use tinyweb::store::Store;
use tinyweb::sync::{DirBlobStore, HttpSyncTransport, SyncTransport};
use tinyweb::validation::GossipValidationConfig;

// ---------------------------------------------------------------------------
// Config (`<home>/relay.json`)
// ---------------------------------------------------------------------------

/// One household box the relay syncs with for a dataset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoxConfig {
    pub address: String,
    pub api_port: u16,
    pub gossip_port: u16,
    pub node_pubkey: [u8; 32],
}

/// One household dataset served by the relay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DatasetConfig {
    /// Founder member pubkey, lowercase hex.
    pub id: String,
    pub box_config: BoxConfig,
}

/// The relay config file shape.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayConfig {
    pub api_port: u16,
    pub sync_interval_seconds: u64,
    /// Address the relay advertises in pair requests for the box to
    /// reach it at afterwards; defaults to `"localhost"`.
    pub advertise_address: String,
    pub datasets: Vec<DatasetConfig>,
}

fn config_port(value: &serde_json::Value, field: &str) -> Result<u16, String> {
    let port = value
        .get(field)
        .and_then(|v| v.as_u64())
        .ok_or_else(|| format!("relay config missing or invalid {field}"))?;
    if !(1..=65535).contains(&port) {
        return Err(format!("relay config {field} out of range: {port}"));
    }
    Ok(port as u16)
}

fn config_hex_32(value: &serde_json::Value, field: &str, what: &str) -> Result<[u8; 32], String> {
    let text = value
        .get(field)
        .and_then(|v| v.as_str())
        .ok_or_else(|| format!("relay config missing {what} ({field})"))?;
    let bytes = tinyweb::api::hex_decode(text)
        .filter(|b| b.len() == 32)
        .ok_or_else(|| format!("relay config {what} is not a 32-byte hex pubkey"))?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Pure parse of the relay config JSON text.
pub fn parse_relay_config(text: &str) -> Result<RelayConfig, String> {
    let value: serde_json::Value =
        serde_json::from_str(text).map_err(|e| format!("relay config is not valid JSON: {e}"))?;
    let api_port = config_port(&value, "api_port")?;
    let sync_interval_seconds = match value.get("sync_interval_seconds") {
        None => 30,
        Some(v) => v
            .as_u64()
            .ok_or_else(|| "relay config sync_interval_seconds is invalid".to_string())?,
    };
    let advertise_address = match value.get("advertise_address") {
        None => "localhost".to_string(),
        Some(v) => v
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "relay config advertise_address is invalid".to_string())?
            .to_string(),
    };
    let datasets = value
        .get("datasets")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "relay config missing datasets".to_string())?;
    if datasets.is_empty() {
        return Err("relay config must list at least one dataset".to_string());
    }
    let mut out = Vec::new();
    for entry in datasets {
        let id_bytes = config_hex_32(entry, "id", "dataset id")?;
        let id = tinyweb::api::hex_encode(&id_bytes);
        let box_value = entry
            .get("box")
            .ok_or_else(|| "relay config dataset missing box".to_string())?;
        let address = box_value
            .get("address")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "relay config dataset box missing address".to_string())?
            .to_string();
        let box_config = BoxConfig {
            address,
            api_port: config_port(box_value, "api_port")?,
            gossip_port: config_port(box_value, "gossip_port")?,
            node_pubkey: config_hex_32(box_value, "node_pubkey", "box node pubkey")?,
        };
        out.push(DatasetConfig { id, box_config });
    }
    Ok(RelayConfig {
        api_port,
        sync_interval_seconds,
        advertise_address,
        datasets: out,
    })
}

/// Load `<home>/relay.json`.
pub fn load_relay_config(home: &Path) -> Result<RelayConfig, String> {
    let path = home.join("relay.json");
    let text = std::fs::read_to_string(&path)
        .map_err(|e| format!("cannot read relay config {}: {e}", path.display()))?;
    parse_relay_config(&text)
}

// ---------------------------------------------------------------------------
// Signals
// ---------------------------------------------------------------------------

static RUNNING: AtomicBool = AtomicBool::new(true);

extern "C" fn handle_signal(_sig: i32) {
    RUNNING.store(false, Ordering::SeqCst);
}

type SigHandler = extern "C" fn(i32);
extern "C" {
    fn signal(signum: i32, handler: SigHandler) -> SigHandler;
}

fn install_signal_handlers() {
    // SIGINT = 2, SIGTERM = 15 (Linux).
    unsafe {
        signal(2, handle_signal);
        signal(15, handle_signal);
    }
}

// ---------------------------------------------------------------------------
// Node identity (ONE signing identity; NO reader keypair)
// ---------------------------------------------------------------------------

fn ensure_keys_dir(keys_dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(keys_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(keys_dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn load_or_generate_node_key(keys_dir: &Path) -> Result<([u8; 32], SigningKey), String> {
    tinyweb::keystore::keystore_init().map_err(|e| e.to_string())?;
    let key_path = keys_dir.join("node_private.key");
    match std::fs::read(&key_path) {
        Ok(bytes) if bytes.len() == 64 => {
            let mut secret = [0u8; 64];
            secret.copy_from_slice(&bytes);
            tinyweb::keystore::keystore_load_raw_ed25519_keypair(&secret)
                .map_err(|e| e.to_string())?;
            println!("relay: loaded node keypair from {}", key_path.display());
        }
        Ok(bytes) => {
            return Err(format!(
                "invalid node key file {} (got {} bytes, expected 64)",
                key_path.display(),
                bytes.len()
            ));
        }
        Err(_) => {
            tinyweb::keystore::keystore_generate_keypair().map_err(|e| e.to_string())?;
            let secret = tinyweb::keystore::keystore_get_private_key()
                .map_err(|e| e.to_string())?;
            tinyweb::keystore::write_key_bytes(&key_path, &secret)
                .map_err(|e| e.to_string())?;
            println!("relay: generated node keypair at {}", key_path.display());
        }
    }
    let pubkey = tinyweb::keystore::keystore_get_public_key().map_err(|e| e.to_string())?;
    let secret = tinyweb::keystore::keystore_get_private_key().map_err(|e| e.to_string())?;
    let signing = SigningKey::from_keypair_bytes(&secret)
        .map_err(|_| "node key invalid".to_string())?;
    Ok((pubkey, signing))
}

// ---------------------------------------------------------------------------
// Sync rounds
// ---------------------------------------------------------------------------

fn request_pairing(
    transport: &HttpSyncTransport,
    dataset_id: &str,
    advertise_address: &str,
    relay_api_port: u16,
    relay_cert: &str,
) {
    // The relay has no gossip listener; the gossip port field is
    // required by the pair endpoint, so the API port's household
    // default stands in (box sync contacts the relay over HTTPS).
    match tinyweb::sync::send_pair_request(
        transport,
        advertise_address,
        relay_api_port,
        9000,
        relay_cert,
    ) {
        Ok(()) => println!(
            "relay: pairing requested for dataset {dataset_id} — waiting for the family box founder to approve"
        ),
        Err(e) => eprintln!("relay: pairing request for dataset {dataset_id} failed: {e}"),
    }
}

/// Whether a `GET /sync/pair/status` reply says this node is approved.
fn pair_status_approved(v: &serde_json::Value) -> bool {
    v.get("status").and_then(|s| s.as_str()) == Some("approved")
}

#[allow(clippy::too_many_arguments)]
fn run_sync_round(
    dataset_id: &str,
    box_config: &BoxConfig,
    store: &Arc<Mutex<Store>>,
    pipeline: &Arc<IngestPipeline>,
    blob_dir: &Path,
    relay_pubkey: &[u8; 32],
    signing_key: &SigningKey,
    advertise_address: &str,
    relay_api_port: u16,
    relay_cert: &str,
) {
    let pin = {
        let mut store = tinyweb::store::lock_store(&store);
        match tinyweb::sync::resolve_peer_tls_pin(&mut store, &box_config.address, box_config.api_port)
        {
            Ok(pin) => pin,
            Err(e) => {
                eprintln!("relay: dataset {dataset_id} sync round failed: {e}");
                return;
            }
        }
    };
    let transport = HttpSyncTransport::new_https(
        format!("https://{}:{}", box_config.address, box_config.api_port),
        &pin,
        *relay_pubkey,
        signing_key.clone(),
    );
    // Probe with /sync/pair/status — it authenticates the
    // requesting node by its TWNODE2 signature with no trust
    // required and reports this node's own pairing status
    // ("approved" | "pending" | "unknown"). sync_with_peer never
    // calls it, so the probe cannot replay-collide with the
    // round's own /sync/roster fetch. Unless the box says this
    // node is approved, ask for pairing and end the round.
    match transport.get_json("/sync/pair/status") {
        Ok(v) if pair_status_approved(&v) => {}
        _ => {
            request_pairing(
                &transport,
                dataset_id,
                advertise_address,
                relay_api_port,
                relay_cert,
            );
            return;
        }
    }
    let filter_store = store.clone();
    let mut ingest = |env: &tinyweb::proto::Envelope| -> Result<(), String> {
        let Some(header) = env.header.as_ref() else {
            return Err("envelope header missing".to_string());
        };
        let content_type = header.content_type;
        if !tinyweb::api::relay_allows_content_type(content_type) {
            eprintln!(
                "relay: refused record type {} ({}) from box — unencrypted records are not carried; not stored",
                content_type,
                tinyweb::gossip::envelope_content_type_name(content_type)
            );
            return Err(format!("relay refuses content type {content_type}"));
        }
        if content_type == tinyweb::sessions::CONTENT_GROUP_KEY_SHARE {
            if let Ok(share) = GroupKeyShare::decode(env.payload_ciphertext.as_slice()) {
                if share.recipient_member_pubkey.len() == 32
                    && share.recipient_member_pubkey == share.recipient_device_pubkey
                {
                    let mut key = [0u8; 32];
                    key.copy_from_slice(&share.recipient_member_pubkey);
                    let readers = {
                        let store = tinyweb::store::lock_store(&filter_store);
                        store.household_box_reader_pubkeys().unwrap_or_default()
                    };
                    if readers.contains(&key) {
                        eprintln!("relay: refused box share — the relay holds no reading keys");
                        return Err("relay refuses box shares".to_string());
                    }
                }
            }
        }
        pipeline
            .ingest_envelope(env, None)
            .map_err(|e| format!("{e}"))
    };
    let blob_store = DirBlobStore {
        dir: blob_dir.to_path_buf(),
    };
    match tinyweb::sync::sync_with_peer(store, &transport, &mut ingest, &blob_store) {
        Ok(report) => {
            if report.pulled > 0
                || report.failed > 0
                || report.blobs_pulled > 0
                || report.blobs_failed > 0
                || report.messages_pulled > 0
                || report.messages_failed > 0
            {
                println!(
                    "relay: dataset {} sync round — pulled {}, refused {}, blobs {}, blobs refused {}, messages {}, messages refused {}",
                    dataset_id,
                    report.pulled,
                    report.failed,
                    report.blobs_pulled,
                    report.blobs_failed,
                    report.messages_pulled,
                    report.messages_failed
                );
            }
        }
        Err(e) => {
            if e.contains("401") {
                request_pairing(
                    &transport,
                    dataset_id,
                    advertise_address,
                    relay_api_port,
                    relay_cert,
                );
            } else {
                eprintln!("relay: dataset {dataset_id} sync round failed: {e}");
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Startup
// ---------------------------------------------------------------------------

fn run() -> i32 {
    let home = std::env::var("TINYWEB_RELAY_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("."));
    let mut config = match load_relay_config(&home) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };
    if let Ok(v) = std::env::var("TINYWEB_RELAY_PORT") {
        if let Ok(p) = v.parse::<u16>() {
            if p != 0 {
                config.api_port = p;
            }
        }
    }
    let validation_config = GossipValidationConfig {
        max_clock_skew_seconds: 300,
        message_ttl_seconds: 60 * 60 * 24 * 30,
        max_payload_bytes: 1024 * 1024,
    };

    install_signal_handlers();

    // Key-storage guard: refuse to run with a designated key
    // directory repointed into the git-tracked tree. The write
    // guard enforces the same rule on the node key write below.
    if let Err(e) = tinyweb::keystore::validate_designated_keys_dir() {
        eprintln!("error: {e}");
        return 1;
    }

    let keys_dir = home.join("state/keys");
    if let Err(e) = ensure_keys_dir(&keys_dir) {
        eprintln!("error: failed to create keys directory: {e}");
        return 1;
    }
    let (relay_pubkey, signing_key) = match load_or_generate_node_key(&keys_dir) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: failed to load or create node keypair: {e}");
            return 1;
        }
    };
    let tls_identity = match tinyweb::tls::ensure_node_tls_identity(&keys_dir) {
        Ok(id) => id,
        Err(e) => {
            eprintln!("error: failed to load or create TLS identity: {e}");
            return 1;
        }
    };

    let mut api_datasets: Vec<(String, ApiState)> = Vec::new();
    let mut sync_jobs: Vec<(
        DatasetConfig,
        Arc<Mutex<Store>>,
        Arc<IngestPipeline>,
        PathBuf,
    )> = Vec::new();
    let mut services: Vec<GossipService> = Vec::new();
    for dataset in &config.datasets {
        let dataset_dir = home.join("state/datasets").join(&dataset.id);
        let storage_dir = dataset_dir.join("storage");
        let blobs_dir = dataset_dir.join("blobs");
        if let Err(e) = std::fs::create_dir_all(&storage_dir) {
            eprintln!("error: failed to create dataset storage: {e}");
            return 1;
        }
        if let Err(e) = std::fs::create_dir_all(&blobs_dir) {
            eprintln!("error: failed to create dataset blobs: {e}");
            return 1;
        }
        let store = match Store::open(storage_dir.join("tinyweb.db")) {
            Ok(s) => match s.init_schema() {
                Ok(()) => Arc::new(Mutex::new(s)),
                Err(e) => {
                    eprintln!("error: failed to initialise dataset store: {e}");
                    return 1;
                }
            },
            Err(e) => {
                eprintln!("error: failed to open dataset store: {e}");
                return 1;
            }
        };
        {
            let store = tinyweb::store::lock_store(&store);
            // Operator trust: the config is the trust root on the
            // relay side (pairing-grade, as box_pair_approve grants).
            if let Err(e) = store.node_trust_add(
                &dataset.box_config.node_pubkey,
                Some(&dataset.box_config.address),
                "pairing",
            ) {
                eprintln!("error: failed to trust box node: {e}");
                return 1;
            }
            if let Err(e) = store.gossip_peers_add_or_update(
                &dataset.box_config.address,
                dataset.box_config.gossip_port,
                dataset.box_config.api_port,
                None,
            ) {
                eprintln!("error: failed to record box peer: {e}");
                return 1;
            }
        }
        // Ingest pipeline over a gossip service that is never
        // started (no UDP): allowed record types never need
        // payload decryption, so no decryptor is attached.
        let mut service = GossipService::new(0, None, None);
        let pipeline = service.attach_ingest(store.clone(), validation_config, None);
        services.push(service);

        let state = ApiState::with_blob_dir(
            store.clone(),
            None,
            validation_config,
            blobs_dir.clone(),
        )
        .with_dataset_light(true)
        .with_relay_mode(true)
        .with_node_identity(String::new(), config.api_port, 0, Some(relay_pubkey))
        .with_tls_cert_sha256(Some(tls_identity.cert_sha256.clone()));
        println!(
            "relay: dataset {} served (encrypted traffic only; box {}:{})",
            dataset.id, dataset.box_config.address, dataset.box_config.api_port
        );
        api_datasets.push((dataset.id.clone(), state));
        sync_jobs.push((dataset.clone(), store, pipeline, blobs_dir));
    }
    println!(
        "relay: cloud relay up — {} dataset(s), no reading keys held, no unencrypted data carried",
        api_datasets.len()
    );

    let mut server = match RelayServer::start(
        config.api_port,
        api_datasets,
        tls_identity.server_config(),
    ) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: failed to start relay HTTPS API on port {}: {e}", config.api_port);
            return 1;
        }
    };

    let interval = config.sync_interval_seconds.max(5);
    let mut threads = Vec::new();
    for (dataset, store, pipeline, blobs_dir) in sync_jobs {
        let signing_key = signing_key.clone();
        let relay_cert = tls_identity.cert_sha256.clone();
        let advertise_address = config.advertise_address.clone();
        threads.push(std::thread::spawn(move || {
            let mut waited = 0u64;
            while RUNNING.load(Ordering::SeqCst) {
                std::thread::sleep(std::time::Duration::from_secs(1));
                waited += 1;
                if waited >= interval {
                    waited = 0;
                    run_sync_round(
                        &dataset.id,
                        &dataset.box_config,
                        &store,
                        &pipeline,
                        &blobs_dir,
                        &relay_pubkey,
                        &signing_key,
                        &advertise_address,
                        config.api_port,
                        &relay_cert,
                    );
                }
            }
        }));
    }

    let mut hold_log_waited = 0u32;
    while RUNNING.load(Ordering::SeqCst) {
        std::thread::sleep(std::time::Duration::from_millis(200));
        // S0: store-mutex hold histogram, one structured line per
        // site every ~60 s (same shared owner as the node binary).
        hold_log_waited += 1;
        if hold_log_waited >= 300 {
            hold_log_waited = 0;
            tinyweb::mutex_hold::emit_periodic_log();
        }
    }
    println!("\nReceived shutdown signal. Stopping relay...");
    server.stop();
    for thread in threads {
        let _ = thread.join();
    }
    // Keep the never-started gossip services alive until here.
    drop(services);
    tinyweb::keystore::keystore_cleanup();
    println!("Shutdown complete. Goodbye!");
    0
}

fn main() {
    std::process::exit(run());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_config_text() -> String {
        let id = "ab".repeat(32);
        let node = "cd".repeat(32);
        format!(
            r#"{{"api_port": 8003, "sync_interval_seconds": 30, "datasets": [{{"id": "{id}", "box": {{"address": "localhost", "api_port": 8001, "gossip_port": 9001, "node_pubkey": "{node}"}}}}]}}"#
        )
    }

    #[test]
    fn relay_config_valid_file_parses() {
        let config = parse_relay_config(&valid_config_text()).unwrap();
        assert_eq!(config.api_port, 8003);
        assert_eq!(config.sync_interval_seconds, 30);
        assert_eq!(config.datasets.len(), 1);
        assert_eq!(config.datasets[0].id, "ab".repeat(32));
        assert_eq!(config.datasets[0].box_config.address, "localhost");
        assert_eq!(config.datasets[0].box_config.api_port, 8001);
        assert_eq!(config.datasets[0].box_config.gossip_port, 9001);
        assert_eq!(
            config.datasets[0].box_config.node_pubkey,
            [0xCDu8; 32]
        );
    }

    #[test]
    fn relay_config_advertise_address_defaults_to_localhost() {
        let config = parse_relay_config(&valid_config_text()).unwrap();
        assert_eq!(config.advertise_address, "localhost");
    }

    #[test]
    fn relay_config_advertise_address_configured() {
        let id = "ab".repeat(32);
        let node = "cd".repeat(32);
        let text = format!(
            r#"{{"api_port": 8003, "advertise_address": "relay.example.com", "datasets": [{{"id": "{id}", "box": {{"address": "localhost", "api_port": 8001, "gossip_port": 9001, "node_pubkey": "{node}"}}}}]}}"#
        );
        let config = parse_relay_config(&text).unwrap();
        assert_eq!(config.advertise_address, "relay.example.com");
    }

    #[test]
    fn relay_config_advertise_address_empty_is_error() {
        let id = "ab".repeat(32);
        let node = "cd".repeat(32);
        let text = format!(
            r#"{{"api_port": 8003, "advertise_address": "", "datasets": [{{"id": "{id}", "box": {{"address": "localhost", "api_port": 8001, "gossip_port": 9001, "node_pubkey": "{node}"}}}}]}}"#
        );
        let err = parse_relay_config(&text).unwrap_err();
        assert!(err.contains("advertise_address"), "err: {err}");
    }

    #[test]
    fn relay_config_advertise_address_non_string_is_error() {
        let id = "ab".repeat(32);
        let node = "cd".repeat(32);
        let text = format!(
            r#"{{"api_port": 8003, "advertise_address": 123, "datasets": [{{"id": "{id}", "box": {{"address": "localhost", "api_port": 8001, "gossip_port": 9001, "node_pubkey": "{node}"}}}}]}}"#
        );
        let err = parse_relay_config(&text).unwrap_err();
        assert!(err.contains("advertise_address"), "err: {err}");
    }

    #[test]
    fn relay_config_bad_hex_id_is_clear_error() {
        let node = "cd".repeat(32);
        let text = format!(
            r#"{{"api_port": 8003, "datasets": [{{"id": "not-hex", "box": {{"address": "localhost", "api_port": 8001, "gossip_port": 9001, "node_pubkey": "{node}"}}}}]}}"#
        );
        let err = parse_relay_config(&text).unwrap_err();
        assert!(err.contains("dataset id"), "err: {err}");
    }

    #[test]
    fn relay_config_missing_box_pubkey_is_clear_error() {
        let id = "ab".repeat(32);
        let text = format!(
            r#"{{"api_port": 8003, "datasets": [{{"id": "{id}", "box": {{"address": "localhost", "api_port": 8001, "gossip_port": 9001}}}}]}}"#
        );
        let err = parse_relay_config(&text).unwrap_err();
        assert!(err.contains("box node pubkey"), "err: {err}");
    }

    #[test]
    fn pair_status_approved_only_for_approved() {
        assert!(pair_status_approved(
            &serde_json::json!({"status": "approved"})
        ));
        assert!(!pair_status_approved(
            &serde_json::json!({"status": "pending"})
        ));
        assert!(!pair_status_approved(
            &serde_json::json!({"status": "unknown"})
        ));
        assert!(!pair_status_approved(&serde_json::json!({})));
        assert!(!pair_status_approved(
            &serde_json::json!({"status": 1})
        ));
    }

    #[test]
    fn relay_config_empty_datasets_is_clear_error() {
        let err = parse_relay_config(r#"{"api_port": 8003, "datasets": []}"#).unwrap_err();
        assert!(err.contains("at least one dataset"), "err: {err}");
    }
}
