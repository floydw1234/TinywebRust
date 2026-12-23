pub mod api;
pub mod backupkeys;
pub mod blobs;
pub mod boxpairing;
pub mod calls;
pub mod chores;
pub mod content;
pub mod devices;
pub mod discovery;
pub mod encryption;
pub mod enroll;
pub mod events;
pub mod family;
pub mod frontdoor;
pub mod games;
pub mod gossip;
pub mod groupcalls;
pub mod groups;
pub mod hood_homes;
pub mod household;
pub mod identity;
pub mod intercom;
pub mod keystore;
pub mod lobby;
pub mod locations;
pub mod membership;
pub mod messages;
pub mod missed;
pub mod monitoring;
pub mod mutex_hold;
pub mod neighborhood;
pub mod photocomments;
pub mod photoposts;
pub mod policy;
pub mod proto;
pub mod push;
pub mod reactions;
pub mod remoteinvites;
pub mod rsvp;
pub mod scanner;
pub mod sessions;
pub mod store;
pub mod stun;
pub mod sync;
pub mod tls;
pub mod tls_ureq;
pub mod turn;
pub mod tv;
pub mod validation;
pub mod visibility;
pub mod visits;
pub mod watch;
// TinyWeb (Rust port) — node library.
//
// Startup wiring mirroring the C node's `src/main.c`: argument
// parsing, config (defaults + `TINYWEB_*` environment
// overrides), state paths, store/keystore initialisation,
// envelope dispatcher init (inside the gossip ingest pipeline),
// discovery, gossip service start with the `main.c` ingest
// handlers, node announcement, HTTP API start, and
// signal-driven clean shutdown.
//
// Simplification versus C, as sanctioned for this port: the
// database-backed node-config layer (`nodes_get_by_id` /
// `nodes_insert_or_update` in `main.c`, populated during C
// initialisation) is not replayed — configuration here is
// defaults, then environment, then command-line flags, which
// are also the layers an operator can actually observe. The
// `nodes` table itself is still created by the store schema.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signer, SigningKey};
use prost::Message as _;

use crate::api::DatasetPosture;
use crate::discovery::{discover_peers, DiscoveryConfig};
use crate::gossip::GossipService;
use crate::proto::{Envelope, EnvelopeHeader, NodeRegistration};
use sha2::{Digest, Sha256};
use crate::stun::StunServer;
use crate::store::Store;
use crate::validation::GossipValidationConfig;

// ---------------------------------------------------------------------------
// Config (`config.c`: defaults + `config_load_from_env`)
// ---------------------------------------------------------------------------

/// Node configuration: the subset of C `NodeConfig` this binary
/// consumes (validation limits, ports, identity, discovery).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeConfig {
    pub node_id: String,
    pub node_name: String,
    pub hostname: String,
    pub gossip_port: u16,
    pub api_port: u16,
    pub discovery_mode: String,
    pub hostname_prefix: String,
    pub dns_domain: String,
    pub max_clock_skew_seconds: u64,
    pub message_ttl_seconds: u64,
    pub max_payload_bytes: usize,
    pub debug_mode: bool,
    pub log_level: String,
    /// Control-plane wake endpoint (`TINYWEB_WAKE_URL`).
    pub wake_url: String,
    /// Shared secret for the wake endpoint
    /// (`TINYWEB_WAKE_SECRET`); `None` disables wake-ups.
    pub wake_secret: Option<String>,
    /// Control-plane TURN credentials endpoint
    /// (`TINYWEB_TURN_URL`); shares `wake_secret`, so `None`
    /// there disables TURN credentials too.
    pub turn_url: String,
    /// Box classifier / auto-scan switch (`TINYWEB_CLASSIFIER`);
    /// `false` skips scanner construction entirely (no ONNX init).
    pub classifier_enabled: bool,
    /// Datasets (founder member pubkeys, lowercase hex) this box
    /// serves LIGHT (`TINYWEB_LIGHT_DATASETS`): no box-share
    /// reading keys held and no classification for them.
    pub light_datasets: Vec<String>,
    /// Datasets (founder member pubkeys, lowercase hex) granted
    /// FULL on this box even when foreign-founded
    /// (`TINYWEB_FULL_DATASETS`); the opt-in counterpart to the
    /// neighborhood LIGHT default.
    pub full_datasets: Vec<String>,
    /// Additional dataset names served by this box under
    /// `/d/<name>/` (`TINYWEB_DATASETS`); the primary dataset is
    /// always served and never listed here. After operator config
    /// is parsed this always contains the structural `hood`
    /// dataset (see [`ensure_structural_hood_dataset`]).
    pub datasets: Vec<String>,
    /// Extra dataset names that are neighborhood spaces (P5,
    /// `TINYWEB_NEIGHBORHOOD_DATASETS`, subset of `datasets`).
    /// After operator config is parsed this always contains the
    /// structural `hood` dataset.
    pub neighborhood_datasets: Vec<String>,
    /// Neighborhood dataset names this box does NOT validate
    /// (`TINYWEB_VALIDATOR_OFF_DATASETS`): no sync pull, ingest,
    /// store, or relay for them. Empty (the default) means every
    /// neighborhood dataset is validator-ON. Box-local config
    /// only — never replicated, never founder-signed.
    pub validator_off_datasets: Vec<String>,
    /// `TINYWEB_VALIDATOR_OFF_DATASETS` entries rejected by
    /// [`parse_datasets`], kept so startup can log each one.
    pub validator_off_rejected: Vec<String>,
    /// `TINYWEB_DATASETS` entries rejected by
    /// [`parse_datasets`], kept so startup can log each one.
    pub datasets_rejected: Vec<String>,
    /// Dev bench dir (`TINYWEB_BENCH_DIR`, `--bench-dir`);
    /// `None` disables bench serving + the dev gate entirely.
    pub bench_dir: Option<PathBuf>,
    /// Dev gate key (`TINYWEB_DEV_KEY`, env only — never a flag);
    /// `None` with a bench dir fails closed.
    pub dev_key: Option<String>,
}

impl Default for NodeConfig {
    /// C `config_set_defaults` (ports/node id filled in later,
    /// as in C `parse_arguments` / `load_node_config`).
    fn default() -> Self {
        NodeConfig {
            node_id: "node_01".to_string(),
            node_name: String::new(),
            hostname: String::new(),
            gossip_port: 9000,
            api_port: 8000,
            discovery_mode: "static".to_string(),
            hostname_prefix: String::new(),
            dns_domain: String::new(),
            max_clock_skew_seconds: 300,
            message_ttl_seconds: 60 * 60 * 24 * 30,
            max_payload_bytes: 1024 * 1024,
            debug_mode: false,
            log_level: "INFO".to_string(),
            wake_url: push::DEFAULT_WAKE_URL.to_string(),
            wake_secret: None,
            turn_url: turn::DEFAULT_TURN_URL.to_string(),
            classifier_enabled: true,
            light_datasets: Vec::new(),
            full_datasets: Vec::new(),
            datasets: Vec::new(),
            neighborhood_datasets: Vec::new(),
            validator_off_datasets: Vec::new(),
            validator_off_rejected: Vec::new(),
            datasets_rejected: Vec::new(),
            bench_dir: None,
            dev_key: None,
        }
    }
}

impl NodeConfig {
    fn validation_config(&self) -> GossipValidationConfig {
        GossipValidationConfig {
            max_clock_skew_seconds: self.max_clock_skew_seconds,
            message_ttl_seconds: self.message_ttl_seconds,
            max_payload_bytes: self.max_payload_bytes,
        }
    }

    /// C `config_validate`: ports in range, non-zero limits.
    fn validate(&self) -> Result<(), String> {
        if !(1024..=65535).contains(&self.gossip_port) {
            return Err(format!(
                "Invalid gossip_port: {} (must be 1024-65535)",
                self.gossip_port
            ));
        }
        if !(1024..=65535).contains(&self.api_port) {
            return Err(format!(
                "Invalid api_port: {} (must be 1024-65535)",
                self.api_port
            ));
        }
        if self.max_clock_skew_seconds == 0 {
            return Err("max_clock_skew_seconds must be > 0".to_string());
        }
        if self.message_ttl_seconds == 0 {
            return Err("message_ttl_seconds must be > 0".to_string());
        }
        if self.max_payload_bytes == 0 {
            return Err("max_payload_bytes must be > 0".to_string());
        }
        Ok(())
    }
}

/// Pure parse of the `TINYWEB_LIGHT_DATASETS` value:
/// comma-separated dataset identifiers (founder member pubkeys),
/// each trimmed and ASCII-lowercased, empties dropped.
fn parse_light_datasets(value: Option<&str>) -> Vec<String> {
    match value {
        None => Vec::new(),
        Some(v) => v
            .split(',')
            .map(|entry| entry.trim().to_ascii_lowercase())
            .filter(|entry| !entry.is_empty())
            .collect(),
    }
}

/// A dataset name is valid when it matches `[a-z0-9-]{1,32}`
/// (checked after trim + ASCII lowercase).
pub fn dataset_name_valid(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Pure parse of the `TINYWEB_DATASETS` value: comma-separated
/// names of ADDITIONAL datasets, each trimmed and
/// ASCII-lowercased, empties dropped. Returns `(valid, rejected)`:
/// valid names match `[a-z0-9-]{1,32}`, duplicates collapse
/// (first occurrence wins), and the reserved name `primary` is
/// rejected; every rejected non-empty entry is returned in order
/// so startup can log it by name.
fn parse_datasets(value: Option<&str>) -> (Vec<String>, Vec<String>) {
    let mut valid: Vec<String> = Vec::new();
    let mut rejected: Vec<String> = Vec::new();
    if let Some(v) = value {
        for entry in v.split(',') {
            let name = entry.trim().to_ascii_lowercase();
            if name.is_empty() {
                continue;
            }
            if name == "primary" || !dataset_name_valid(&name) {
                rejected.push(name);
            } else if !valid.contains(&name) {
                valid.push(name);
            }
        }
    }
    (valid, rejected)
}

/// Whether this box validates `dataset_name`: ON by default for
/// every neighborhood dataset, OFF only when the owner listed the
/// name in `TINYWEB_VALIDATOR_OFF_DATASETS`. Non-neighborhood
/// datasets are never opted out (the primary home always serves).
/// The rule itself lives in `api.rs` next to dataset-state
/// construction; this wrapper only reads the names out of config.
pub fn validator_enabled_for(config: &NodeConfig, dataset_name: &str) -> bool {
    let is_neighborhood = config
        .neighborhood_datasets
        .iter()
        .any(|n| n == dataset_name);
    api::validator_enabled_for_dataset(
        is_neighborhood,
        dataset_name,
        &config.validator_off_datasets,
    )
}

/// Opt-out names that match no served neighborhood dataset: a
/// served neighborhood dataset is one this box both serves
/// (`datasets`) and marks as a neighborhood
/// (`neighborhood_datasets`). Such a name can never take effect
/// (see [`validator_enabled_for`]), so startup logs it instead of
/// dropping it silently — a mistyped name must not leave the box
/// validating against the owner's instruction.
pub fn validator_off_unmatched_datasets(config: &NodeConfig) -> Vec<String> {
    config
        .validator_off_datasets
        .iter()
        .filter(|name| {
            let is_neighborhood = config.neighborhood_datasets.iter().any(|n| n == *name);
            let is_served = config.datasets.is_empty()
                || config.datasets.iter().any(|n| n == *name);
            !(is_neighborhood && is_served)
        })
        .cloned()
        .collect()
}

/// Arm a dataset ingest pipeline with the box's computed
/// validator posture at dataset setup, so OFF refuses ingest on
/// the pipeline the server actually runs.
fn arm_dataset_pipeline(pipeline: &gossip::IngestPipeline, validator_off: bool) {
    pipeline.set_validator_off(validator_off);
}

/// The structural neighborhood dataset name. Every box serves
/// this dataset as a neighborhood dataset out of the box, with no
/// operator config required (William, Dec 14, 2026).
pub const STRUCTURAL_HOOD_DATASET: &str = "hood";

/// Ensure the structural `hood` dataset is registered as a
/// neighborhood dataset: add it to `datasets` and to
/// `neighborhood_datasets` when absent. Never removes or
/// duplicates an operator-configured entry, so `TINYWEB_DATASETS`
/// and `TINYWEB_NEIGHBORHOOD_DATASETS` keep working exactly as
/// configured, with `hood` present in addition. Idempotent.
fn ensure_structural_hood_dataset(config: &mut NodeConfig) {
    if !config
        .datasets
        .iter()
        .any(|n| n == STRUCTURAL_HOOD_DATASET)
    {
        config.datasets.push(STRUCTURAL_HOOD_DATASET.to_string());
    }
    if !config
        .neighborhood_datasets
        .iter()
        .any(|n| n == STRUCTURAL_HOOD_DATASET)
    {
        config
            .neighborhood_datasets
            .push(STRUCTURAL_HOOD_DATASET.to_string());
    }
}

/// Pure parse of the `TINYWEB_CLASSIFIER` value: `off`, `0`,
/// and `false` (ASCII case-insensitive, trimmed) disable the
/// classifier; unset and every other value leave it enabled.
fn classifier_setting_enabled(value: Option<&str>) -> bool {
    match value {
        None => true,
        Some(v) => {
            let trimmed = v.trim();
            !(trimmed.eq_ignore_ascii_case("off")
                || trimmed == "0"
                || trimmed.eq_ignore_ascii_case("false"))
        }
    }
}

/// Apply the `TINYWEB_*` environment overrides (C
/// `config_load_from_env` merged by `config_merge`: only
/// non-empty / non-zero values override).
pub fn apply_env_overrides(config: &mut NodeConfig) {
    if let Ok(v) = std::env::var("TINYWEB_NODE_ID") {
        if !v.is_empty() {
            // Numeric ids take the `node_%02u` shape of C
            // `load_node_config`; anything else is used verbatim,
            // as the raw string merge in C does.
            match v.parse::<u32>() {
                Ok(n) if n > 0 => config.node_id = format!("node_{n:02}"),
                Ok(_) => {}
                Err(_) => config.node_id = v,
            }
        }
    }
    if let Ok(v) = std::env::var("TINYWEB_GOSSIP_PORT") {
        if let Ok(p) = v.parse::<u16>() {
            if p != 0 {
                config.gossip_port = p;
            }
        }
    }
    if let Ok(v) = std::env::var("TINYWEB_API_PORT") {
        if let Ok(p) = v.parse::<u16>() {
            if p != 0 {
                config.api_port = p;
            }
        }
    }
    if let Ok(v) = std::env::var("TINYWEB_DISCOVERY_MODE") {
        if !v.is_empty() {
            config.discovery_mode = v;
        }
    }
    if let Ok(v) = std::env::var("TINYWEB_HOSTNAME_PREFIX") {
        if !v.is_empty() {
            config.hostname_prefix = v;
        }
    }
    if let Ok(v) = std::env::var("TINYWEB_DNS_DOMAIN") {
        if !v.is_empty() {
            config.dns_domain = v;
        }
    }
    if let Ok(v) = std::env::var("TINYWEB_MAX_CLOCK_SKEW") {
        if let Ok(n) = v.parse::<u64>() {
            if n != 0 {
                config.max_clock_skew_seconds = n;
            }
        }
    }
    if let Ok(v) = std::env::var("TINYWEB_MESSAGE_TTL") {
        if let Ok(n) = v.parse::<u64>() {
            if n != 0 {
                config.message_ttl_seconds = n;
            }
        }
    }
    if let Ok(v) = std::env::var("TINYWEB_DEBUG") {
        config.debug_mode = v.parse::<i64>().map(|n| n != 0).unwrap_or(false);
    }
    if let Ok(v) = std::env::var("TINYWEB_WAKE_URL") {
        if !v.is_empty() {
            config.wake_url = v;
        }
    }
    if let Ok(v) = std::env::var("TINYWEB_WAKE_SECRET") {
        if !v.is_empty() {
            config.wake_secret = Some(v);
        }
    }
    if let Ok(v) = std::env::var("TINYWEB_TURN_URL") {
        if !v.is_empty() {
            config.turn_url = v;
        }
    }
    if let Ok(v) = std::env::var("TINYWEB_CLASSIFIER") {
        config.classifier_enabled = classifier_setting_enabled(Some(&v));
    }
    if let Ok(v) = std::env::var("TINYWEB_LIGHT_DATASETS") {
        config.light_datasets = parse_light_datasets(Some(&v));
    }
    if let Ok(v) = std::env::var("TINYWEB_FULL_DATASETS") {
        config.full_datasets = parse_light_datasets(Some(&v));
    }
    if let Ok(v) = std::env::var("TINYWEB_NEIGHBORHOOD_DATASETS") {
        let (valid, _) = parse_datasets(Some(&v));
        config.neighborhood_datasets = valid;
    }
    if let Ok(v) = std::env::var("TINYWEB_DATASETS") {
        let (valid, rejected) = parse_datasets(Some(&v));
        config.datasets = valid;
        config.datasets_rejected = rejected;
    }
    if let Ok(v) = std::env::var("TINYWEB_VALIDATOR_OFF_DATASETS") {
        let (valid, rejected) = parse_datasets(Some(&v));
        config.validator_off_datasets = valid;
        config.validator_off_rejected = rejected;
    }
    if let Ok(v) = std::env::var("TINYWEB_BENCH_DIR") {
        if !v.is_empty() {
            config.bench_dir = Some(PathBuf::from(v));
        }
    }
    if let Ok(v) = std::env::var("TINYWEB_DEV_KEY") {
        if !v.is_empty() {
            config.dev_key = Some(v);
        }
    }
    if let Ok(v) = std::env::var("TINYWEB_LOG_LEVEL") {
        if v.eq_ignore_ascii_case("ERROR") {
            config.log_level = "ERROR".to_string();
        } else if v.eq_ignore_ascii_case("INFO") {
            config.log_level = "INFO".to_string();
        }
    }
    // The neighborhood dataset is structural: every box is
    // neighborhood-ready out of the box, whether or not the
    // operator named any dataset in the env vars above.
    ensure_structural_hood_dataset(config);
}

// ---------------------------------------------------------------------------
// Argument parsing (`parse_arguments` in main.c)
// ---------------------------------------------------------------------------

/// Outcome of parsing: run with this config, or `--help` was shown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseResult {
    Run(NodeConfig),
    Help,
}

fn print_usage(program: &str) {
    println!("Usage: {program} [OPTIONS]");
    println!("Options:");
    println!("  -i, --id <node_id>       Node identifier (default: 0)");
    println!("  -g, --gossip-port <port> Gossip UDP port (default: 9000)");
    println!("  -p, --api-port <port>    HTTP API port (default: 8000)");
    println!("  -d, --debug              Enable debug logging");
    println!("  --bench-dir <path>       Serve the dev bench from <path> (or TINYWEB_BENCH_DIR)");
    println!("  -h, --help               Show this help message");
    println!();
    println!("Subcommands:");
    println!("  bootstrap-founder [--household <family name>] [--name <display name>] [--label <device label>]");
    println!("                           Set up the founding member + first device +");
    println!("                           backup-card recovery key on an empty node");
    println!("                           (setup-time only; refuses once a member exists)");
}

/// Parse C-style flags over `config` (already carrying defaults
/// and environment overrides; command-line values win). Both
/// short and long forms are accepted, exactly as in C.
pub fn parse_args(args: &[String], mut config: NodeConfig) -> Result<ParseResult, String> {
    let mut node_id: u32 = 0;
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        match arg.as_str() {
            "-i" | "--id" => {
                let Some(value) = args.get(i + 1) else {
                    return Err(format!("Unknown option: {arg}"));
                };
                // C `atoi`: a non-numeric value reads as 0.
                node_id = value.parse::<u32>().unwrap_or(0);
                i += 2;
            }
            "-g" | "--gossip-port" => {
                let Some(value) = args.get(i + 1) else {
                    return Err(format!("Unknown option: {arg}"));
                };
                let port: u32 = value.parse().unwrap_or(0);
                if !(1024..=65535).contains(&port) {
                    return Err("gossip port must be between 1024 and 65535".to_string());
                }
                config.gossip_port = port as u16;
                i += 2;
            }
            "-p" | "--api-port" => {
                let Some(value) = args.get(i + 1) else {
                    return Err(format!("Unknown option: {arg}"));
                };
                let port: u32 = value.parse().unwrap_or(0);
                if !(1024..=65535).contains(&port) {
                    return Err("API port must be between 1024 and 65535".to_string());
                }
                config.api_port = port as u16;
                i += 2;
            }
            "-d" | "--debug" => {
                config.debug_mode = true;
                i += 1;
            }
            "--bench-dir" => {
                let Some(value) = args.get(i + 1) else {
                    return Err(format!("Unknown option: {arg}"));
                };
                if value.is_empty() {
                    return Err("--bench-dir requires a non-empty path".to_string());
                }
                config.bench_dir = Some(PathBuf::from(value));
                i += 2;
            }
            "-h" | "--help" => return Ok(ParseResult::Help),
            _ => return Err(format!("Unknown option: {arg}")),
        }
    }
    if node_id > 0 {
        config.node_id = format!("node_{node_id:02}");
    }
    if config.gossip_port == 0 {
        config.gossip_port = 9000;
    }
    if config.api_port == 0 {
        config.api_port = 8000;
    }
    Ok(ParseResult::Run(config))
}

// ---------------------------------------------------------------------------
// State paths (`statePaths.c`, relative to the working directory)
// ---------------------------------------------------------------------------

/// `state/storage/tinyweb.db`
pub fn database_path() -> PathBuf {
    PathBuf::from("state/storage/tinyweb.db")
}

/// `state/keys/node_private.key`
pub fn private_key_path() -> PathBuf {
    PathBuf::from("state/keys/node_private.key")
}

/// `state/keys/reader_private.key` — the reader (encryption)
/// keypair file, a SEPARATE keypair from the node signing key.
pub fn reader_key_path() -> PathBuf {
    PathBuf::from("state/keys").join(keystore::READER_KEY_FILENAME)
}

/// `state/blobs/` — blob ciphertext files, named by blob id
/// (Phase D1; the node's data dir for out-of-band bytes).
pub fn blob_dir() -> PathBuf {
    PathBuf::from("state/blobs")
}

/// Root of an additional dataset: `state/datasets/<name>/`.
pub fn dataset_root(name: &str) -> PathBuf {
    PathBuf::from("state/datasets").join(name)
}

/// `state/datasets/<name>/storage/tinyweb.db` — mirrors the
/// primary's `state/storage/tinyweb.db` shape.
pub fn dataset_database_path(name: &str) -> PathBuf {
    dataset_root(name).join("storage/tinyweb.db")
}

/// `state/datasets/<name>/blobs/` — mirrors the primary's
/// `state/blobs/`.
pub fn dataset_blob_dir(name: &str) -> PathBuf {
    dataset_root(name).join("blobs")
}

/// Create an additional dataset's `storage/` and `blobs/` dirs.
pub fn ensure_dataset_directories(name: &str) -> std::io::Result<()> {
    std::fs::create_dir_all(dataset_root(name).join("storage"))?;
    std::fs::create_dir_all(dataset_blob_dir(name))?;
    Ok(())
}

/// `state/neighborhood_datasets.json` — the node's own record of
/// neighborhood datasets created on demand (multiple-neighborhoods
/// slice). Startup merges it back into the served set so a restart
/// restores every created neighborhood with no env vars.
pub fn neighborhood_manifest_path() -> PathBuf {
    PathBuf::from("state/neighborhood_datasets.json")
}

/// Derive an additional neighborhood's dataset name from its
/// stable identity: SHA-256 over (founder pubkey || name ||
/// founded_at LE), first 12 hex chars, as `hood-<id>`. Never from
/// the human-typed name alone.
pub fn derive_neighborhood_dataset_name(
    founder_pubkey: &[u8; 32],
    neighborhood_name: &str,
    founded_at: u64,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(founder_pubkey);
    hasher.update(neighborhood_name.as_bytes());
    hasher.update(founded_at.to_le_bytes());
    let digest: [u8; 32] = hasher.finalize().into();
    format!("hood-{}", hex_encode(&digest[..6]))
}

/// Derive a local dataset name for a joined (replicated)
/// neighborhood when the remote name is taken: same derivation
/// over the remote founder key, name, and household id.
pub fn derive_joined_neighborhood_dataset_name(
    neighborhood_founder_pubkey: &[u8; 32],
    neighborhood_name: &str,
    neighborhood_household_id: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(neighborhood_founder_pubkey);
    hasher.update(neighborhood_name.as_bytes());
    hasher.update(neighborhood_household_id.as_bytes());
    let digest: [u8; 32] = hasher.finalize().into();
    format!("hood-{}", hex_encode(&digest[..6]))
}

/// Whether `name` is a neighborhood dataset name (`hood` or `hood-*`).
pub fn is_neighborhood_dataset_name(name: &str) -> bool {
    name == STRUCTURAL_HOOD_DATASET
        || (name.starts_with("hood-") && dataset_name_valid(name))
}

/// Load created neighborhood dataset names from the manifest.
/// Missing/corrupt manifest yields an empty list; invalid,
/// reserved, and duplicate entries are dropped.
pub fn load_created_neighborhood_datasets(path: &std::path::Path) -> Vec<String> {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    let Ok(value) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return Vec::new();
    };
    let Some(items) = value.as_array() else {
        return Vec::new();
    };
    let mut out: Vec<String> = Vec::new();
    for item in items {
        let Some(name) = item.as_str() else { continue };
        let name = name.trim().to_ascii_lowercase();
        if name == "primary" || !dataset_name_valid(&name) {
            continue;
        }
        if !out.contains(&name) {
            out.push(name);
        }
    }
    out
}

/// Persist the full created-neighborhood list (atomic tmp + rename).
pub fn save_created_neighborhood_datasets(
    path: &std::path::Path,
    names: &[String],
) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let body = serde_json::to_string(&names).unwrap_or_else(|_| "[]".to_string());
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, body)?;
    std::fs::rename(&tmp, path)
}

/// Record one created neighborhood dataset in the manifest.
pub fn persist_created_neighborhood_dataset(
    path: &std::path::Path,
    name: &str,
) -> std::io::Result<()> {
    let mut names = load_created_neighborhood_datasets(path);
    let name = name.trim().to_ascii_lowercase();
    if !names.contains(&name) {
        names.push(name);
        save_created_neighborhood_datasets(path, &names)?;
    }
    Ok(())
}

/// Remove one created neighborhood dataset from the manifest.
/// Missing manifest / absent name is a no-op success.
pub fn remove_created_neighborhood_dataset(
    path: &std::path::Path,
    name: &str,
) -> std::io::Result<()> {
    let name = name.trim().to_ascii_lowercase();
    let names: Vec<String> = load_created_neighborhood_datasets(path)
        .into_iter()
        .filter(|n| n != &name)
        .collect();
    save_created_neighborhood_datasets(path, &names)
}

/// Move a neighborhood dataset directory aside, recoverably:
/// `root/<name>` becomes `root/<name>.retired-<retired_at>` (with a
/// numeric suffix on collision). Never deletes. The retired name
/// contains a dot, so it fails `dataset_name_valid` /
/// `is_neighborhood_dataset_name` and a restart scan cannot revive
/// it. Returns the retired path, or `None` when there was no
/// directory to move (in-memory dataset).
pub fn retire_neighborhood_dataset_dir(
    root: &std::path::Path,
    name: &str,
    retired_at: u64,
) -> Option<std::path::PathBuf> {
    let src = root.join(name);
    if !src.is_dir() {
        return None;
    }
    let mut dest = root.join(format!("{name}.retired-{retired_at}"));
    let mut n = 1u32;
    while dest.exists() {
        dest = root.join(format!("{name}.retired-{retired_at}-{n}"));
        n += 1;
    }
    std::fs::rename(&src, &dest).ok()?;
    Some(dest)
}

/// Scan a datasets root (`state/datasets/`) for neighborhood
/// dataset directories, as restart recovery alongside the manifest.
pub fn discover_neighborhood_dataset_dirs(root: &std::path::Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(root) else {
        return Vec::new();
    };
    let mut out: Vec<String> = Vec::new();
    for entry in entries.flatten() {
        if !entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if is_neighborhood_dataset_name(&name) && !out.contains(&name) {
            out.push(name);
        }
    }
    out.sort();
    out
}

/// Merge created neighborhood names into `config`: each becomes a
/// served dataset and a neighborhood dataset. Never removes or
/// duplicates operator-configured entries. Idempotent.
pub fn merge_created_neighborhood_datasets(config: &mut NodeConfig, created: &[String]) {
    for name in created {
        let name = name.trim().to_ascii_lowercase();
        if name == "primary" || !dataset_name_valid(&name) {
            continue;
        }
        if !config.datasets.iter().any(|n| n == &name) {
            config.datasets.push(name.clone());
        }
        if !config.neighborhood_datasets.iter().any(|n| n == &name) {
            config.neighborhood_datasets.push(name);
        }
    }
}

/// Founder member pubkey (lowercase hex) of the household in
/// `store`, or `None` when no founder row exists yet. Primary
/// dataset only; additional datasets derive their posture founder
/// via `api::dataset_founder_id` (the Store founder resolver for
/// neighborhoods, the home founder row otherwise).
fn founder_pubkey_hex(store: &Store) -> Option<String> {
    match store.roster_users_list() {
        Ok(rows) => rows
            .iter()
            .find(|r| r.role == crate::family::tables::HouseholdMemberRole::Founder)
            .map(|r| hex_encode(&r.pubkey)),
        Err(_) => None,
    }
}

/// Create `state/`, `state/storage/` and `state/keys/`
/// (C `state_paths_ensure_directories`). The keys directory is
/// owner-only (`0700`), matching C `ensure_directory_exists`.
pub fn ensure_state_directories() -> std::io::Result<()> {
    std::fs::create_dir_all("state/storage")?;
    ensure_keys_dir()?;
    std::fs::create_dir_all(blob_dir())?;
    Ok(())
}

/// Ensure `state/keys/` exists at mode `0700`; tighten if looser.
pub fn ensure_keys_dir() -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        const MODE: u32 = 0o700;
        let path = std::path::Path::new("state/keys");
        if path.is_dir() {
            let current = std::fs::metadata(path)?.permissions().mode() & 0o777;
            if current & !MODE != 0 {
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(MODE))?;
            }
            return Ok(());
        }
        std::fs::create_dir_all("state")?;
        std::fs::DirBuilder::new().mode(MODE).create(path)?;
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all("state/keys")?;
    }
    Ok(())
}

pub(crate) fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

// ---------------------------------------------------------------------------
// Founding bootstrap (`bootstrap-founder`, Phase B3)
// ---------------------------------------------------------------------------

/// The credentials a founding bootstrap creates. The private
/// halves exist only in this struct and in the one printout the
/// CLI makes from it — the node stores public keys, the device
/// certificate, and the recovery *pubkey* only. Whoever runs the
/// bootstrap moves the member/device secrets onto the founding
/// phone and prints the recovery secret as the backup card.
pub struct FounderBootstrap {
    pub display_name: String,
    pub device_label: String,
    pub member_pubkey: [u8; 32],
    /// 64-byte keypair bytes (seed || pubkey), as the keystore
    /// returns them; the seed half is what a client rebuilds
    /// its signing key from.
    pub member_secret: [u8; 64],
    pub device_pubkey: [u8; 32],
    pub device_secret: [u8; 64],
    pub recovery_pubkey: [u8; 32],
    pub recovery_secret: [u8; 64],
}

/// Create the founding member, their first device, and the
/// household recovery key record directly in `store`
/// (DESIGN.md §3.2 first-boot: the setup path is the
/// authorization. This CLI and the phone-driven HTTP counterpart,
/// `POST /setup/founder`, share the one writer,
/// `Store::founder_setup`; this function only generates the keys
/// and prints the secrets.)
/// Refuses when the household already has any member — after
/// the founder exists, every join goes through the pairing
/// flow with an approver's signature.
pub fn bootstrap_founder_in_store(
    store: &Store,
    display_name: &str,
    device_label: &str,
    now: u64,
) -> Result<FounderBootstrap, String> {
    let mut member = keystore::MemberKeystore::new();
    member.generate_member_key().map_err(|e| e.to_string())?;
    let device_pubkey = member.add_device_key(device_label).map_err(|e| e.to_string())?;
    let member_pubkey = member.member_public_key().map_err(|e| e.to_string())?;
    let cert = identity::issue_device_certificate(&member, device_label, now, 0)
        .map_err(|e| e.to_string())?;
    let mut recovery = keystore::Keystore::new();
    recovery.generate_keypair().map_err(|e| e.to_string())?;
    let recovery_pubkey = recovery.get_public_key().map_err(|e| e.to_string())?;

    let cert_bytes = cert.encode_to_vec();
    let cert_hash: [u8; 32] = Sha256::digest(&cert_bytes).into();
    store
        .founder_setup(
            &member_pubkey,
            display_name,
            &cert,
            &cert_bytes,
            &cert_hash,
            Some(&recovery_pubkey),
            now,
        )
        .map_err(|e| match e {
            crate::store::Error::FounderHouseholdNotEmpty { count } => format!(
                "household already has {count} member(s); founding bootstrap only runs on an empty node"
            ),
            other => other.to_string(),
        })?;

    let member_secret = member
        .member_keystore()
        .get_private_key()
        .map_err(|e| e.to_string())?;
    let device_secret = member
        .device_keystore(device_label)
        .ok_or_else(|| "device keystore missing after generation".to_string())?
        .get_private_key()
        .map_err(|e| e.to_string())?;
    let recovery_secret = recovery.get_private_key().map_err(|e| e.to_string())?;
    Ok(FounderBootstrap {
        display_name: display_name.to_string(),
        device_label: device_label.to_string(),
        member_pubkey,
        member_secret,
        device_pubkey,
        device_secret,
        recovery_pubkey,
        recovery_secret,
    })
}

/// `tinyweb bootstrap-founder [--household H] [--name N] [--label L]`: the
/// setup-time-only founding path. Runs against the same
/// `state/storage/tinyweb.db` the node serves (run it from the
/// node's home directory, with the node stopped or running —
/// the store is WAL and the write is one short burst).
fn bootstrap_founder(args: &[String]) -> i32 {
    let mut household: Option<String> = None;
    let mut name = "Founder".to_string();
    let mut label = "phone".to_string();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--name" => {
                let Some(value) = args.get(i + 1) else {
                    eprintln!("error: --name needs a value");
                    return 1;
                };
                name = value.clone();
                i += 2;
            }
            "--household" => {
                let Some(value) = args.get(i + 1).map(|v| v.trim()).filter(|v| !v.is_empty()) else {
                    eprintln!("error: --household needs a value");
                    return 1;
                };
                // Before anything is founded.
                if let Err(e) = household::routes::HOUSEHOLD_NAME.check(value) {
                    eprintln!("error: {e}");
                    return 1;
                }
                household = Some(value.to_string());
                i += 2;
            }
            "--label" => {
                let Some(value) = args.get(i + 1) else {
                    eprintln!("error: --label needs a value");
                    return 1;
                };
                label = value.clone();
                i += 2;
            }
            "-h" | "--help" => {
                println!("Usage: tinyweb bootstrap-founder [--household <family name>] [--name <display name>] [--label <device label>]");
                println!("Creates the founding member, their first device, and the backup-card");
                println!("recovery key on an empty node. Prints the secrets ONCE; the node");
                println!("stores only public keys. Refuses if any member already exists.");
                return 0;
            }
            other => {
                eprintln!("error: unknown bootstrap option: {other}");
                return 1;
            }
        }
    }
    if let Err(e) = ensure_state_directories() {
        eprintln!("error: failed to create state directories: {e}");
        return 1;
    }
    let db_path = database_path();
    let store = match Store::open(&db_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!(
                "error: failed to open database at {}: {e}",
                db_path.display()
            );
            return 1;
        }
    };
    if let Err(e) = store.init_schema() {
        eprintln!("error: failed to initialise store schema: {e}");
        return 1;
    }
    let boot = match bootstrap_founder_in_store(&store, &name, &label, now_epoch()) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("error: founding bootstrap refused: {e}");
            return 1;
        }
    };
    if let Some(household) = household {
        match store.household_set_name(&household, &boot.member_pubkey, now_epoch()) {
            Ok(()) => println!("Family name:           {household}"),
            // The secrets below are shown once, so carry on to them.
            Err(e) => eprintln!("error: the family name was not saved ({e}); set it in the app"),
        }
    }
    println!("=================================================================");
    println!("FOUNDING MEMBER CREATED");
    println!("The secrets below are shown ONCE and are not stored on this node.");
    println!("Move the member + device secrets onto the founding phone now.");
    println!("=================================================================");
    println!("Display name:          {}", boot.display_name);
    println!("Member pubkey:         {}", hex_encode(&boot.member_pubkey));
    println!(
        "Member secret (seed):  {}",
        hex_encode(&boot.member_secret[..32])
    );
    println!("Device label:          {}", boot.device_label);
    println!("Device pubkey:         {}", hex_encode(&boot.device_pubkey));
    println!(
        "Device secret (seed):  {}",
        hex_encode(&boot.device_secret[..32])
    );
    println!("-----------------------------------------------------------------");
    println!("BACKUP CARD — print this and keep it in the box:");
    println!("Recovery pubkey:       {}", hex_encode(&boot.recovery_pubkey));
    println!(
        "Recovery secret (seed): {}",
        hex_encode(&boot.recovery_secret[..32])
    );
    println!("The recovery secret can approve a replacement phone or member");
    println!("even if every phone is lost. Anyone holding it can approve a");
    println!("join — keep the card somewhere safe.");
    println!("=================================================================");
    0
}

// ---------------------------------------------------------------------------
// Node announcement (`send_node_announcement` in main.c)
// ---------------------------------------------------------------------------

/// Build, encrypt (for self, as in C), sign and broadcast the
/// `NodeRegistration` announcement. Only called when a node key
/// is loaded; failures are non-fatal in C and here.
fn send_node_announcement(
    service: &GossipService,
    config: &NodeConfig,
) -> Result<(), String> {
    let node_pubkey = keystore::keystore_get_public_key()
        .map_err(|e| format!("failed to get node public key: {e}"))?;
    let node_address = if !config.hostname.is_empty() {
        config.hostname.clone()
    } else if !config.node_id.is_empty() {
        config.node_id.clone()
    } else {
        "unknown".to_string()
    };
    let registration = NodeRegistration {
        node_pubkey: node_pubkey.to_vec(),
        node_address: node_address.clone(),
        node_port: config.gossip_port as u32,
        api_port: config.api_port as u32,
        node_version: "1.0".to_string(),
        stake_proof: Vec::new(),
    };
    let content = registration.encode_to_vec();
    let mut envelope = Envelope {
        header: Some(EnvelopeHeader {
            version: 1,
            content_type: gossip::CONTENT_NODE_REGISTRATION,
            schema_version: 1,
            timestamp: now_epoch(),
            sender_pubkey: node_pubkey.to_vec(),
            recipients_pubkey: vec![node_pubkey.to_vec()],
            group_id: Vec::new(),
        }),
        payload_nonce: Vec::new(),
        ephemeral_pubkey: Vec::new(),
        payload_ciphertext: Vec::new(),
        keywraps: Vec::new(),
        signature: Vec::new(),
    };
    encryption::encrypt_envelope_payload_global(&content, &[node_pubkey], &mut envelope)
        .map_err(|e| format!("failed to encrypt node announcement: {e}"))?;
    let digest = validation::compute_envelope_signing_digest(&envelope)
        .ok_or_else(|| "failed to compute announcement digest".to_string())?;
    let secret = keystore::keystore_get_private_key()
        .map_err(|e| format!("failed to get node private key: {e}"))?;
    // libsodium secret keys are seed||pubkey; the seed signs.
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&secret[..32]);
    let signing = SigningKey::from_bytes(&seed);
    envelope.signature = signing.sign(&digest).to_bytes().to_vec();
    service
        .broadcast_envelope(&envelope)
        .map_err(|e| format!("failed to broadcast node announcement: {e}"))?;
    println!(
        "Sent node announcement: {} (port {})",
        node_address, config.gossip_port
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Signals (C `handle_signal` on SIGINT/SIGTERM)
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
    // SIGINT = 2, SIGTERM = 15 (Linux, as targeted by the C build).
    unsafe {
        signal(2, handle_signal);
        signal(15, handle_signal);
    }
}

// ---------------------------------------------------------------------------
// Startup (`main` in main.c)
// ---------------------------------------------------------------------------

/// An additional dataset opened at startup, awaiting its
/// `ApiState` (built once the shared services exist).
#[derive(Clone)]
struct ExtraDataset {
    name: String,
    store: Arc<Mutex<Store>>,
    blob_dir: PathBuf,
}

/// Box-owned values startup hands to dataset construction:
/// wake/TURN Arcs, node identity fields and the TLS fingerprint
/// (box identity — one physical box, one listener, one cert;
/// recorded on every dataset from this record, never copied from
/// a sibling dataset), plus the **primary** dataset's own reader
/// pubkey. Extra datasets never read that field: the one builder
/// derives each extra's own reader identity (shim-pin-lifecycle).
struct SharedApiServices {
    wake_service: Option<Arc<push::WakeService>>,
    turn_service: Option<Arc<turn::TurnService>>,
    primary_reader_pubkey: Option<[u8; 32]>,
    node_address: String,
    api_port: u16,
    gossip_port: u16,
    node_pubkey: Option<[u8; 32]>,
    tls_cert_sha256: String,
}

fn posture_label(posture: DatasetPosture) -> &'static str {
    match posture {
        DatasetPosture::Full => "full",
        DatasetPosture::Light => "light",
    }
}

/// The req-6 startup line for one dataset.
fn log_dataset_line(name: &str, db_path: &std::path::Path, founder_id: Option<&str>, posture: DatasetPosture, reason: &str) {
    println!(
        "dataset \"{name}\": db={} founder={} posture={} ({reason})",
        db_path.display(),
        founder_id.unwrap_or("not set up"),
        posture_label(posture),
    );
}

/// Build the router `run()` serves: the primary dataset plus one
/// `ApiState` per extra dataset, each marked as a neighborhood
/// dataset when its name is in `config.neighborhood_datasets`.
/// Because `config` has passed through
/// [`ensure_structural_hood_dataset`] by this point, the `hood`
/// dataset is always among the extras on a normally started box.
/// The primary state is built here (it is the only dataset with a
/// gossip service; its reader identity is the designated keys
/// directory keypair); every extra is built by the one
/// [`api::DatasetRouter::build_dataset_state`] — the same builder
/// runtime hood creation uses — which derives the extra's own
/// reader keypair/scanner and records box identity from the
/// router's box record, never from the primary sibling
/// (shim-pin-lifecycle). A dataset identity failure is fatal:
/// startup must not serve half-configured.
#[allow(clippy::too_many_arguments)]
fn build_dataset_router(
    shared: &SharedApiServices,
    config: &NodeConfig,
    primary_store: Arc<Mutex<Store>>,
    gossip: Option<Arc<Mutex<GossipService>>>,
    validation_config: GossipValidationConfig,
    primary_posture: DatasetPosture,
    primary_scanner: Option<Arc<scanner::BoxScanner>>,
    box_signing_key: Option<ed25519_dalek::SigningKey>,
    shared_classifier: Option<Arc<dyn scanner::TextClassifier>>,
    dataset_keys_root: Option<PathBuf>,
    extra_datasets: Vec<ExtraDataset>,
) -> Result<api::DatasetRouter, String> {
    let hood_homes =
        hood_homes::HoodHomeStores::register(primary_store.clone(), primary_scanner.clone());
    let tls_pin = if shared.tls_cert_sha256.is_empty() {
        None
    } else {
        Some(shared.tls_cert_sha256.clone())
    };
    let api_state = api::ApiState::with_blob_dir(primary_store, gossip, validation_config, blob_dir())
        .with_wake_service(shared.wake_service.clone())
        .with_turn_service(shared.turn_service.clone())
        .with_reader_pubkey(shared.primary_reader_pubkey)
        .with_node_identity(
            shared.node_address.clone(),
            shared.api_port,
            shared.gossip_port,
            shared.node_pubkey,
        )
        .with_tls_cert_sha256(tls_pin.clone())
        .with_scanner(primary_scanner)
        .with_dataset_light(primary_posture == DatasetPosture::Light)
        .with_neighborhood(false)
        .with_validator_off(false);
    let box_identity = api::BoxIdentity {
        tls_cert_sha256: tls_pin,
        node_address: shared.node_address.clone(),
        node_api_port: shared.api_port,
        node_gossip_port: shared.gossip_port,
        node_pubkey: shared.node_pubkey,
        wake_service: shared.wake_service.clone(),
        turn_service: shared.turn_service.clone(),
    };
    let dataset_policy = api::DatasetBuildPolicy {
        classifier_enabled: config.classifier_enabled,
        light_datasets: config.light_datasets.clone(),
        full_datasets: config.full_datasets.clone(),
        validator_off_datasets: config.validator_off_datasets.clone(),
        box_signing_key,
        shared_classifier,
        dataset_keys_root,
    };
    let mut router = api::DatasetRouter::new(api_state)
        .with_hood_homes(hood_homes)
        .with_dataset_policy(dataset_policy)
        .with_box_identity(box_identity);
    for extra in extra_datasets {
        let is_neighborhood = config
            .neighborhood_datasets
            .iter()
            .any(|n| n == &extra.name);
        let extra_state = router.build_dataset_state(
            &extra.name,
            extra.store,
            extra.blob_dir,
            is_neighborhood,
            None,
        )?;
        router = router.with_dataset(extra.name, extra_state);
    }
    Ok(router
        .with_neighborhood_storage(
            PathBuf::from("state/datasets"),
            neighborhood_manifest_path(),
        )
        .with_dev_bench(config.bench_dir.clone(), config.dev_key.clone()))
}

/// Sync one dataset with its own peers until the box stops or the
/// dataset is retired: every interval, and early when asked
/// ([`api::ApiState::request_sync`]). Its ingest pipeline is its own,
/// with no UDP gossip.
fn start_dataset_sync_loop(
    name: String,
    state: api::ApiState,
    validation_config: GossipValidationConfig,
    decryptor: gossip::EnvelopeDecryptor,
    hostname: String,
    running: Arc<AtomicBool>,
) {
    if state.validator_off {
        println!("sync: dataset \"{name}\" sync loop skipped (validator off on this box)");
        return;
    }
    let mut service = GossipService::new(0, None, None);
    let pipeline = service.attach_ingest(state.store.clone(), validation_config, Some(decryptor));
    arm_dataset_pipeline(&pipeline, false);
    // Set only when this box reads the dataset (FULL).
    if let Some(scanner) = state.scanner.clone() {
        pipeline.set_scanner(scanner);
    }
    println!("sync: dataset \"{name}\" sync loop started (/d/{name})");
    std::thread::spawn(move || {
        let interval = std::env::var("TINYWEB_SYNC_INTERVAL_SECONDS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|n| *n >= 5)
            .unwrap_or(300);
        let mut waited = 0u64;
        while running.load(Ordering::SeqCst) && !state.is_retired() {
            std::thread::sleep(std::time::Duration::from_secs(1));
            // Retired while asleep: another loop may already have its place.
            if state.is_retired() {
                break;
            }
            waited += 1;
            if waited < interval && !state.take_due_sync() {
                // A neighborhood just joined comes with the founder's
                // approval, which the other box cannot announce.
                let expecting = waited % 30 == 0 && {
                    let store = crate::store::lock_store(&state.store);
                    store.clan_config_get().is_none()
                        && store.neighborhood_join_get().is_ok_and(|joined| joined.is_some())
                };
                if !expecting {
                    continue;
                }
            }
            waited = 0;
            let prefix = {
                let store = crate::store::lock_store(&state.store);
                crate::sync::dataset_sync_prefix(&store, &name)
            };
            let prefix = match prefix {
                Ok(prefix) => prefix,
                Err(e) => {
                    eprintln!("sync: dataset \"{name}\" round skipped: {e}");
                    continue;
                }
            };
            crate::sync::run_dataset_sync_rounds_with_home_validator(
                &state.store,
                state.hood_homes.clone(),
                &pipeline,
                &hostname,
                state.blob_dir.clone(),
                &prefix,
                true,
            );
            crate::neighborhood::routes::resume_joins(&state);
            crate::neighborhood::boxes::tell_neighbors(&state);
        }
    });
}

/// STUN is optional (calls fall back to TURN/direct): try to start
/// it, and on bind failure warn and continue without it (`None`)
/// instead of aborting startup. The success path is unchanged.
fn start_stun_optional(port: u16) -> Option<StunServer> {
    match StunServer::start(port) {
        Ok(server) => Some(server),
        Err(e) => {
            eprintln!(
                "stun: unavailable on port {port}: {e}; continuing without it (calls fall back to TURN/direct)"
            );
            None
        }
    }
}

pub fn run() -> i32 {
    let argv: Vec<String> = std::env::args().collect();
    let program = argv.first().cloned().unwrap_or_else(|| "tinyweb".to_string());

    // Setup-time subcommand (Phase B3 founding bootstrap): not
    // a node flag, and it must not fall through to the C-style
    // flag parser below.
    if argv.get(1).map(|s| s.as_str()) == Some("bootstrap-founder") {
        return bootstrap_founder(&argv[2.min(argv.len())..]);
    }

    let mut config = NodeConfig::default();
    apply_env_overrides(&mut config);
    // Structural hood again after parsing (idempotent): a config
    // built without the env path still ends up neighborhood-ready.
    ensure_structural_hood_dataset(&mut config);
    let mut config = match parse_args(&argv[1.min(argv.len())..], config) {
        Ok(ParseResult::Run(c)) => c,
        Ok(ParseResult::Help) => {
            print_usage(&program);
            return 0;
        }
        Err(e) => {
            eprintln!("error: {e}");
            print_usage(&program);
            return 1;
        }
    };
    // Restore neighborhoods created on demand in earlier runs:
    // the node's own manifest plus a scan of state/datasets/ as
    // recovery. No env vars are involved (box-setup coherence).
    {
        let mut created = load_created_neighborhood_datasets(&neighborhood_manifest_path());
        for name in discover_neighborhood_dataset_dirs(std::path::Path::new("state/datasets")) {
            if !created.contains(&name) {
                created.push(name);
            }
        }
        if !created.is_empty() {
            println!(
                "neighborhoods: restoring {} created dataset(s) from node state: {}",
                created.len(),
                created.join(", ")
            );
            merge_created_neighborhood_datasets(&mut config, &created);
        }
    }
    if let Err(e) = config.validate() {
        eprintln!("error: configuration validation failed: {e}");
        return 1;
    }
    if let Some(dir) = &config.bench_dir {
        if let Err(e) = api::validate_dev_bench_dir(dir) {
            eprintln!("error: {e}");
            return 1;
        }
        println!(
            "bench: serving {} (gate: {})",
            dir.display(),
            if config.dev_key.is_some() {
                "enabled"
            } else {
                "fail-closed (no key)"
            }
        );
    }
    println!(
        "dataset \"{}\": structural neighborhood dataset always-on (served under /d/{}/)",
        STRUCTURAL_HOOD_DATASET, STRUCTURAL_HOOD_DATASET
    );
    let validation_config = config.validation_config();

    install_signal_handlers();

    // Key-storage guard: refuse to run with a designated key
    // directory repointed into the git-tracked tree (see
    // keystore::validate_designated_keys_dir). The write guard
    // enforces the same rule, but startup refuses before any
    // state directory is created.
    if let Err(e) = keystore::validate_designated_keys_dir() {
        eprintln!("error: {e}");
        return 1;
    }

    // State paths + store (`initialize_storage`).
    if let Err(e) = ensure_state_directories() {
        eprintln!("error: failed to create state directories: {e}");
        return 1;
    }
    let tls_identity = match tls::ensure_node_tls_identity(std::path::Path::new("state/keys")) {
        Ok(id) => id,
        Err(e) => {
            eprintln!("error: failed to load or create TLS identity: {e}");
            return 1;
        }
    };
    let db_path = database_path();
    let store = match Store::open(&db_path) {
        Ok(s) => match s.init_schema() {
            Ok(()) => Arc::new(Mutex::new(s)),
            Err(e) => {
                eprintln!("error: failed to initialise store schema: {e}");
                return 1;
            }
        },
        Err(e) => {
            eprintln!(
                "error: failed to initialise database at {}: {e}",
                db_path.display()
            );
            return 1;
        }
    };

    // Additional datasets (`TINYWEB_DATASETS`): rejected entries
    // are named, never dropped silently. Each extra dataset gets
    // its own store under state/datasets/<name>/; a store that
    // cannot be opened or initialised is fatal — the box must
    // not serve half-configured.
    for rejected in &config.datasets_rejected {
        eprintln!(
            "warning: ignoring invalid TINYWEB_DATASETS entry \"{rejected}\" (names must match [a-z0-9-]{{1,32}}; \"primary\" is reserved)"
        );
    }
    for rejected in &config.validator_off_rejected {
        eprintln!(
            "warning: ignoring invalid TINYWEB_VALIDATOR_OFF_DATASETS entry \"{rejected}\" (names must match [a-z0-9-]{{1,32}}; \"primary\" is reserved)"
        );
    }
    for unmatched in validator_off_unmatched_datasets(&config) {
        eprintln!(
            "warning: TINYWEB_VALIDATOR_OFF_DATASETS entry \"{unmatched}\" matches no served neighborhood dataset on this box; it has no effect and the validator stays ON for every served dataset (check for a typo)"
        );
    }
    let primary_founder_id: Option<String> = {
        let s = crate::store::lock_store(&store);
        founder_pubkey_hex(&s)
    };
    let mut extra_datasets: Vec<ExtraDataset> = Vec::new();
    let mut any_full = false;
    for name in &config.datasets {
        if let Err(e) = ensure_dataset_directories(name) {
            eprintln!("error: failed to create directories for dataset \"{name}\": {e}");
            return 1;
        }
        let extra_db_path = dataset_database_path(name);
        let extra_store = match Store::open(&extra_db_path) {
            Ok(s) => match s.init_schema() {
                Ok(()) => Arc::new(Mutex::new(s)),
                Err(e) => {
                    eprintln!(
                        "error: failed to initialise store schema for dataset \"{name}\" at {}: {e}",
                        extra_db_path.display()
                    );
                    return 1;
                }
            },
            Err(e) => {
                eprintln!(
                    "error: failed to open database for dataset \"{name}\" at {}: {e}",
                    extra_db_path.display()
                );
                return 1;
            }
        };
        let founder_id = {
            let s = crate::store::lock_store(&extra_store);
            let is_neighborhood = config
                .neighborhood_datasets
                .iter()
                .any(|n| n == name);
            api::dataset_founder_id(&s, is_neighborhood)
        };
        let (posture, posture_reason) = api::extra_dataset_posture(
            config.classifier_enabled,
            &config.light_datasets,
            &config.full_datasets,
            founder_id.as_deref(),
            primary_founder_id.as_deref(),
        );
        log_dataset_line(name, &extra_db_path, founder_id.as_deref(), posture, posture_reason);
        any_full |= posture == DatasetPosture::Full;
        let validator_off = !validator_enabled_for(&config, name);
        if validator_off {
            println!(
                "dataset \"{name}\": validator OFF on this box (TINYWEB_VALIDATOR_OFF_DATASETS); no sync, ingest, or relay for this dataset"
            );
        } else {
            println!("dataset \"{name}\": per-dataset box sync enabled (P2) under /d/{name}/");
        }
        extra_datasets.push(ExtraDataset {
            name: name.clone(),
            store: extra_store,
            blob_dir: dataset_blob_dir(name),
        });
    }

    // Keystore + this box's own signing identity, created on first
    // start. Without it the box cannot scan messages or pair with
    // another box, so a failure is said plainly; the rest still runs.
    if let Err(e) = keystore::keystore_init() {
        eprintln!("error: failed to initialise keystore: {e}");
        return 1;
    }
    let key_path = private_key_path();
    let key_loaded = match keystore::ensure_node_keypair(&key_path) {
        Ok(created) => {
            let how = if created { "Generated" } else { "Loaded" };
            println!("{how} node keypair: {}", key_path.display());
            true
        }
        Err(e) => {
            eprintln!(
                "error: node keypair unavailable ({}): {e}. This box cannot scan messages or connect to other boxes until that is fixed.",
                key_path.display()
            );
            false
        }
    };

    // Reader (box encryption) keypair: a SEPARATE Ed25519 keypair
    // from the node signing key, loaded from the state dir or
    // generated + persisted (0600) on first startup. Failure is
    // fatal and logged — the node must not run without the
    // identity peers seal wrapped keys to.
    let reader_keystore =
        match keystore::ensure_reader_keypair(std::path::Path::new("state/keys")) {
        Ok(ks) => ks,
        Err(e) => {
            eprintln!("error: failed to load or create reader keypair: {e}");
            return 1;
        }
    };
    let reader_pubkey = match reader_keystore.get_public_key() {
        Ok(pk) => {
            println!(
                "Reader keypair ready (reader_pubkey={})",
                hex_encode(&pk)
            );
            Some(pk)
        }
        Err(e) => {
            eprintln!("error: reader keypair not loaded after startup: {e}");
            return 1;
        }
    };
    // Dataset posture: this box's own dataset is identified by
    // its founder member pubkey (lowercase hex), computed from
    // the roster copy every serving box holds. No founder row
    // means no dataset founded yet. The posture is always logged
    // plainly, never silent.
    let dataset_id: Option<String> = {
        let s = crate::store::lock_store(&store);
        founder_pubkey_hex(&s)
    };
    let (posture, posture_reason) = api::dataset_posture(
        config.classifier_enabled,
        &config.light_datasets,
        dataset_id.as_deref(),
    );
    log_dataset_line("primary", &db_path, dataset_id.as_deref(), posture, posture_reason);
    match (&dataset_id, posture) {
        (Some(id), DatasetPosture::Light) => {
            println!("posture: dataset {id} runs LIGHT on this box ({posture_reason})");
        }
        (Some(id), DatasetPosture::Full) => {
            println!("posture: dataset {id} runs FULL on this box (default)");
        }
        (None, DatasetPosture::Light) => {
            println!(
                "posture: no dataset founded yet on this box; running LIGHT ({posture_reason})"
            );
        }
        (None, DatasetPosture::Full) => {
            println!("posture: no dataset founded yet on this box; running FULL by default");
        }
    }

    // Box auto-scan inputs (Brief S3, shim-pin-lifecycle): each
    // Full dataset gets its OWN scanner — its own reader keypair
    // (dataset identity) plus the box node signing key (box
    // identity, cloned per scanner; it signs flag records) over
    // ONE shared classifier instance. The classifier is box
    // compute; sharing it moves no key material. It is built only
    // when at least one dataset runs Full (a Light-only box, e.g.
    // TINYWEB_CLASSIFIER=off, never pays ONNX init). Without a node
    // key there is nothing to sign flags with, so scanning stays
    // off and the node says so once, plainly. No message content
    // is ever logged.
    any_full |= posture == DatasetPosture::Full;
    let mut box_signing_key: Option<SigningKey> = None;
    let mut shared_classifier: Option<Arc<dyn scanner::TextClassifier>> = None;
    if !any_full {
        if posture_reason == "TINYWEB_CLASSIFIER=off" {
            println!("classifier: disabled by config");
        } else {
            println!("classifier: disabled for light dataset");
        }
    } else if key_loaded {
        match keystore::keystore_get_private_key() {
            Ok(secret) => {
                let mut seed = [0u8; 32];
                seed.copy_from_slice(&secret[..32]);
                let classifier: Arc<dyn scanner::TextClassifier> =
                    Arc::from(scanner::default_classifier());
                println!(
                    "Box auto-scan ready (classifier={})",
                    classifier.name()
                );
                box_signing_key = Some(SigningKey::from_bytes(&seed));
                shared_classifier = Some(classifier);
            }
            Err(e) => {
                eprintln!("error: box auto-scan unavailable: node key not loaded: {e}");
            }
        }
    } else {
        println!("Box auto-scan disabled (no node keypair loaded)");
    }
    // The primary dataset's own scanner (gossip pipeline + its
    // ApiState): primary reader keypair + box signing key over the
    // shared classifier, only when primary is Full. Extra datasets'
    // scanners are built by `DatasetRouter::build_dataset_state`
    // from the same box signing key + classifier over each extra's
    // own reader keypair.
    let box_scanner: Option<Arc<scanner::BoxScanner>> =
        if posture == DatasetPosture::Full {
            match (&box_signing_key, &shared_classifier) {
                (Some(signing), Some(classifier)) => {
                    match scanner::BoxScanner::with_shared_classifier(
                        signing.clone(),
                        reader_keystore,
                        classifier.clone(),
                    ) {
                        Ok(scanner) => Some(Arc::new(scanner)),
                        Err(e) => {
                            eprintln!("error: box auto-scan unavailable: {e}");
                            None
                        }
                    }
                }
                _ => None,
            }
        } else {
            None
        };

    // Self-assert the primary dataset's own reader pubkey in its
    // own box_capabilities entry (founder controls only
    // key_holder). Extra datasets self-assert their own reader
    // pubkeys inside `build_dataset_state` — no startup loop
    // stamps one dataset's key into another's store.
    if key_loaded {
        if let (Ok(node_pubkey), Some(reader_pk)) =
            (keystore::keystore_get_public_key(), reader_pubkey)
        {
            let s = crate::store::lock_store(&store);
            if let Err(e) = s.household_record_own_reader_pubkey(
                &node_pubkey,
                &reader_pk,
                now_epoch(),
            ) {
                eprintln!("error: failed to record own reader pubkey: {e}");
            }
        }
    }

    // Gossip service with the `main.c` ingest handlers; attaching
    // the ingest pipeline also initialises the envelope
    // dispatcher with its default content handlers (C
    // `envelope_dispatcher_init`).
    let decryptor: gossip::EnvelopeDecryptor = Arc::new(|envelope| {
        encryption::decrypt_envelope_payload_global(envelope).ok()
    });
    let mut service = GossipService::new(config.gossip_port, None, None);
    let _pipeline = service.attach_ingest(
        store.clone(),
        validation_config,
        Some(decryptor.clone()),
    );
    if let Some(scanner) = &box_scanner {
        _pipeline.set_scanner(scanner.clone());
    }
    let service = Arc::new(Mutex::new(service));
    {
        let mut svc = service.lock().unwrap();
        if let Err(e) = svc.start() {
            eprintln!("error: failed to start gossip service: {e}");
            return 1;
        }
    }

    // Push wake-ups: without a wake secret they are disabled
    // (registration endpoints still work); say so once, plainly.
    let wake_config = push::WakeConfig {
        url: config.wake_url.clone(),
        secret: config.wake_secret.clone(),
    };
    let wake_service = wake_config.service();
    if wake_service.is_none() {
        println!("push: wake-ups disabled (TINYWEB_WAKE_SECRET not set); push token registration still available");
    }
    // TURN credentials share the wake secret; without it the
    // endpoint replies 503 (not configured).
    let turn_config = turn::TurnConfig {
        url: config.turn_url.clone(),
        secret: config.wake_secret.clone(),
    };
    let turn_service = turn_config.service();
    if turn_service.is_none() {
        println!("turn: credentials disabled (TINYWEB_WAKE_SECRET not set)");
    }

    // HTTP API state (C `start_http_api` / `gossip_api_start`): one
    // ApiState per dataset over the box-owned record. Built before
    // the sync loops below so each extra dataset's ingest pipeline
    // takes that dataset's own scanner from its built state
    // (`build_dataset_state` derives it); extras get no gossip
    // service (P1: API only).
    let shared_api = SharedApiServices {
        wake_service,
        turn_service,
        primary_reader_pubkey: reader_pubkey,
        node_address: if !config.hostname.is_empty() {
            config.hostname.clone()
        } else if !config.node_id.is_empty() {
            config.node_id.clone()
        } else {
            String::new()
        },
        api_port: config.api_port,
        gossip_port: config.gossip_port,
        node_pubkey: keystore::keystore_get_public_key().ok(),
        tls_cert_sha256: tls_identity.cert_sha256.clone(),
    };
    let router = match build_dataset_router(
        &shared_api,
        &config,
        store.clone(),
        Some(service.clone()),
        validation_config,
        posture,
        box_scanner.clone(),
        box_signing_key,
        shared_classifier,
        Some(keystore::designated_keys_dir().join("datasets")),
        extra_datasets,
    ) {
        Ok(router) => router,
        Err(e) => {
            eprintln!("error: failed to build dataset router: {e}");
            return 1;
        }
    };

    // Discovery (C `discover_peers` inside `start_gossip_service`,
    // mode from config, default static). For static mode C first
    // loads DB peers into `config->peers`, skipping self.
    {
        let mut peers: Vec<String> = Vec::new();
        if config.discovery_mode.eq_ignore_ascii_case("static") {
            let db_peers = {
                let s = crate::store::lock_store(&store);
                s.gossip_peers_fetch_all()
            };
            if let Ok(db_peers) = db_peers {
                for peer in &db_peers {
                    if peer.hostname.is_empty() || peer.gossip_port == 0 {
                        continue;
                    }
                    if !config.hostname.is_empty() && peer.hostname == config.hostname {
                        continue;
                    }
                    peers.push(format!("{}:{}", peer.hostname, peer.gossip_port));
                }
            }
        }
        let discovery_config = DiscoveryConfig {
            discovery_mode: config.discovery_mode.clone(),
            hostname: config.hostname.clone(),
            hostname_prefix: config.hostname_prefix.clone(),
            dns_domain: config.dns_domain.clone(),
            peers,
        };
        let mut sink = {
            let svc = service.lock().unwrap();
            svc.peer_sink(Some(store.clone()))
        };
        match discover_peers(&mut sink, &discovery_config) {
            Ok(found) => {
                if !found.is_empty() {
                    println!("Discovery found {} peer(s)", found.len());
                }
            }
            Err(e) => {
                // Non-fatal in C: fall back to database peers only.
                println!("Discovery failed ({e}), falling back to database peers only");
            }
        }
    }

    // Bootstrap known peers from the database (C
    // `bootstrap_known_peers`).
    {
        let db_peers = {
            let s = crate::store::lock_store(&store);
            s.gossip_peers_fetch_all()
        };
        if let Ok(db_peers) = db_peers {
            let svc = service.lock().unwrap();
            let mut added = 0usize;
            for peer in &db_peers {
                if peer.hostname.is_empty() || peer.gossip_port == 0 {
                    continue;
                }
                if svc.add_peer(&peer.hostname, peer.gossip_port).is_ok() {
                    added += 1;
                }
            }
            if added > 0 {
                println!("Loaded {added} bootstrap peers from database");
            }
        }
    }

    // Node announcement (only with a loaded key, as in C).
    if key_loaded {
        let svc = service.lock().unwrap();
        if let Err(e) = send_node_announcement(&svc, &config) {
            println!("Failed to send node announcement (non-fatal): {e}");
        }
    }

    // Expired-row cleanup loop (C `cleanup_loop`, every 60s).
    let cleanup_running = Arc::new(AtomicBool::new(true));
    let cleanup_thread = {
        let cleanup_running = cleanup_running.clone();
        let cleanup_store = store.clone();
        std::thread::spawn(move || {
            let mut waited = 0u32;
            while cleanup_running.load(Ordering::SeqCst) {
                std::thread::sleep(std::time::Duration::from_secs(1));
                waited += 1;
                if waited >= 60 {
                    waited = 0;
                    {
                        let s = crate::store::lock_store(&cleanup_store);
                        let _ = s.gossip_store_cleanup(now_epoch());
                    }
                    // S0: store-mutex hold histogram, one structured
                    // line per site (after the cleanup guard releases).
                    crate::mutex_hold::emit_periodic_log();
                }
            }
        })
    };

    // Digest flush loop (push, BRIEF-notifdigest): every
    // DIGEST_FLUSH_INTERVAL, drain each served dataset's digest
    // queue through the existing wake service — one wake per
    // member with queued rows, rows drained only on a wake
    // actually handed to the transport. On the same shutdown
    // flag and beside the other background loops; the router is
    // re-snapshotted each tick so runtime-created datasets are
    // flushed too. A dataset with no wake service stays queued.
    {
        let digest_running = cleanup_running.clone();
        let digest_router = router.clone();
        std::thread::spawn(move || {
            let interval = push::DIGEST_FLUSH_INTERVAL.as_secs();
            let mut waited = 0u64;
            while digest_running.load(Ordering::SeqCst) {
                std::thread::sleep(std::time::Duration::from_secs(1));
                waited += 1;
                if waited < interval {
                    continue;
                }
                waited = 0;
                for (name, state) in digest_router.all_dataset_states() {
                    // A neighborhood's notifications wait with the families.
                    if state.is_retired() || state.is_neighborhood {
                        continue;
                    }
                    let drained = push::flush_digest_queue(
                        state.wake_service.as_ref(),
                        &state.store,
                        store::now_epoch(),
                        push::local_minute_of_day(),
                    );
                    if drained > 0 {
                        println!("push: digest flush dataset \"{name}\" drained {drained} row(s)");
                    }
                }
            }
        });
        println!(
            "push: digest flush loop started (every {}s)",
            push::DIGEST_FLUSH_INTERVAL.as_secs()
        );
    }

    // Box-to-box sync loop: when this box has a node key, it
    // checks in with the peer boxes it trusts on an interval
    // and pulls what it lacks through the verified ingest
    // pipeline (crate::sync). Untrusted boxes are never
    // contacted; with no trusted peers the loop is quiet.
    if key_loaded {
        let sync_store = store.clone();
        let sync_pipeline = _pipeline.clone();
        let sync_running = cleanup_running.clone();
        let sync_hostname = config.hostname.clone();
        std::thread::spawn(move || {
            let interval = std::env::var("TINYWEB_SYNC_INTERVAL_SECONDS")
                .ok()
                .and_then(|v| v.parse::<u64>().ok())
                .filter(|n| *n >= 5)
                .unwrap_or(300);
            let mut waited = 0u64;
            while sync_running.load(Ordering::SeqCst) {
                std::thread::sleep(std::time::Duration::from_secs(1));
                waited += 1;
                if waited >= interval {
                    waited = 0;
                    crate::sync::run_sync_rounds(
                        &sync_store,
                        &sync_pipeline,
                        &sync_hostname,
                        blob_dir(),
                    );
                }
            }
        });
        println!("sync: box-to-box sync loop started");
        // Per-dataset sync loops (P2): each additional dataset
        // gets its own ingest pipeline (no UDP gossip) and sync
        // loop over its own store/blob dir under its `/d/<name>`
        // prefix. LIGHT datasets sync without a scanner.
        let ds_running = cleanup_running.clone();
        let ds_hostname = config.hostname.clone();
        router.start_dataset_sync(Arc::new(move |name, state| {
            start_dataset_sync_loop(
                name,
                state,
                validation_config,
                decryptor.clone(),
                ds_hostname.clone(),
                ds_running.clone(),
            );
        }));
    }

    // HTTP API (C `start_http_api` / `gossip_api_start`): the
    // router built above, serving the primary at the root and each
    // extra dataset under `/d/<name>/`.
    let mut api_server = match api::ApiServer::start_with_router(
        config.api_port,
        router,
        tls_identity.server_config(),
    ) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: failed to start HTTPS API on port {}: {e}", config.api_port);
            cleanup_running.store(false, Ordering::SeqCst);
            let _ = cleanup_thread.join();
            service.lock().unwrap().stop();
            return 1;
        }
    };

    // STUN is optional: a bind failure (e.g. a sibling node on the
    // same host already holds 3478) warns and continues without
    // it rather than killing the node.
    let mut stun_server = start_stun_optional(stun::DEFAULT_STUN_PORT);

    println!("=================================================================");
    println!("TinyWeb Gossip Node Online");
    println!("=================================================================");
    println!("  Node ID:           {}", config.node_id);
    println!("  Node Name:         {}", config.node_name);
    println!("  Gossip UDP Port:   {}", config.gossip_port);
    println!("  HTTPS API Port:    {}", config.api_port);
    println!("  TLS cert SHA-256:  {}", tls_identity.cert_sha256);
    match &stun_server {
        Some(server) => println!("  STUN UDP Port:     {}", server.port()),
        None => println!("  STUN UDP Port:     disabled (unavailable)"),
    }
    println!("  Storage Path:      {}", db_path.display());
    println!("-----------------------------------------------------------------");
    println!("Waiting for gossip traffic... Press Ctrl+C to exit.");

    while RUNNING.load(Ordering::SeqCst) {
        std::thread::sleep(std::time::Duration::from_millis(200));
    }

    println!("\nReceived shutdown signal. Stopping services...");
    if let Some(server) = &mut stun_server {
        server.stop();
    }
    api_server.stop();
    cleanup_running.store(false, Ordering::SeqCst);
    let _ = cleanup_thread.join();
    service.lock().unwrap().stop();
    keystore::keystore_cleanup();
    {
        let s = crate::store::lock_store(&store);
        let _ = s.gossip_store_cleanup(now_epoch());
    }
    println!("Shutdown complete. Goodbye!");
    0
}


#[cfg(test)]
mod tests {
    use super::*;

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn defaults_are_c_defaults() {
        let cfg = match parse_args(&args(&[]), NodeConfig::default()).unwrap() {
            ParseResult::Run(c) => c,
            ParseResult::Help => panic!("unexpected help"),
        };
        assert_eq!(cfg.node_id, "node_01");
        assert_eq!(cfg.gossip_port, 9000);
        assert_eq!(cfg.api_port, 8000);
        assert_eq!(cfg.discovery_mode, "static");
        assert!(!cfg.debug_mode);
    }

    #[test]
    fn short_and_long_flags() {
        let cfg = match parse_args(
            &args(&["--id", "1", "--gossip-port", "9001", "--api-port", "8001", "--debug"]),
            NodeConfig::default(),
        )
        .unwrap()
        {
            ParseResult::Run(c) => c,
            ParseResult::Help => panic!("unexpected help"),
        };
        assert_eq!(cfg.node_id, "node_01");
        assert_eq!(cfg.gossip_port, 9001);
        assert_eq!(cfg.api_port, 8001);
        assert!(cfg.debug_mode);

        let cfg = match parse_args(
            &args(&["-i", "12", "-g", "9100", "-p", "8100", "-d"]),
            NodeConfig::default(),
        )
        .unwrap()
        {
            ParseResult::Run(c) => c,
            ParseResult::Help => panic!("unexpected help"),
        };
        assert_eq!(cfg.node_id, "node_12");
        assert_eq!(cfg.gossip_port, 9100);
        assert_eq!(cfg.api_port, 8100);
        assert!(cfg.debug_mode);
    }

    #[test]
    fn help_and_errors() {
        assert_eq!(
            parse_args(&args(&["-h"]), NodeConfig::default()).unwrap(),
            ParseResult::Help
        );
        assert_eq!(
            parse_args(&args(&["--help"]), NodeConfig::default()).unwrap(),
            ParseResult::Help
        );
        assert!(parse_args(&args(&["--bogus"]), NodeConfig::default()).is_err());
        assert!(parse_args(&args(&["-g"]), NodeConfig::default()).is_err());
        assert!(parse_args(&args(&["-g", "80"]), NodeConfig::default()).is_err());
        assert!(parse_args(&args(&["-p", "70000"]), NodeConfig::default()).is_err());
        // id 0 keeps the default node_01, as in C.
        let cfg = match parse_args(&args(&["-i", "0"]), NodeConfig::default()).unwrap() {
            ParseResult::Run(c) => c,
            ParseResult::Help => panic!("unexpected help"),
        };
        assert_eq!(cfg.node_id, "node_01");
    }

    #[test]
    fn bench_config_disabled_by_default_and_flag_sets_dir() {
        let cfg = NodeConfig::default();
        assert_eq!(cfg.bench_dir, None);
        assert_eq!(cfg.dev_key, None);
        let cfg = match parse_args(&args(&["--bench-dir", "state/bench"]), NodeConfig::default())
            .unwrap()
        {
            ParseResult::Run(c) => c,
            ParseResult::Help => panic!("unexpected help"),
        };
        assert_eq!(cfg.bench_dir, Some(PathBuf::from("state/bench")));
        // No CLI flag supplies the dev key (flags leak via ps/history).
        assert!(parse_args(&args(&["--dev-key", "x"]), NodeConfig::default()).is_err());
        assert!(parse_args(&args(&["--bench-dir"]), NodeConfig::default()).is_err());
    }

    #[test]
    fn wake_config_defaults_to_hosted_endpoint_without_secret() {
        let cfg = NodeConfig::default();
        assert_eq!(cfg.wake_url, "https://tinyweb.win/v1/wake");
        assert_eq!(cfg.wake_secret, None);
        // No secret -> no service (wake-ups disabled).
        let wake = push::WakeConfig {
            url: cfg.wake_url.clone(),
            secret: cfg.wake_secret.clone(),
        };
        assert!(wake.service().is_none());
        let wake = push::WakeConfig {
            url: cfg.wake_url.clone(),
            secret: Some("test-secret".to_string()),
        };
        assert!(wake.service().is_some());
    }

    #[test]
    fn turn_url_env_override_replaces_default_only_when_non_empty() {
        // This single test owns the TINYWEB_TURN_URL mutation
        // and restores the ambient value afterwards.
        let previous = std::env::var("TINYWEB_TURN_URL").ok();
        // Unset: default unchanged.
        std::env::remove_var("TINYWEB_TURN_URL");
        let mut cfg = NodeConfig::default();
        apply_env_overrides(&mut cfg);
        assert_eq!(cfg.turn_url, turn::DEFAULT_TURN_URL);
        // Set: the override replaces the default.
        std::env::set_var(
            "TINYWEB_TURN_URL",
            "https://relay.example.test/v1/turn/credentials",
        );
        let mut cfg = NodeConfig::default();
        apply_env_overrides(&mut cfg);
        assert_eq!(
            cfg.turn_url,
            "https://relay.example.test/v1/turn/credentials"
        );
        // Empty: same non-empty rule as TINYWEB_WAKE_URL, so the
        // default is unchanged.
        std::env::set_var("TINYWEB_TURN_URL", "");
        let mut cfg = NodeConfig::default();
        apply_env_overrides(&mut cfg);
        assert_eq!(cfg.turn_url, turn::DEFAULT_TURN_URL);
        match previous {
            Some(v) => std::env::set_var("TINYWEB_TURN_URL", v),
            None => std::env::remove_var("TINYWEB_TURN_URL"),
        }
    }

    #[test]
    fn turn_url_defaults_to_hosted_endpoint_without_secret() {
        let cfg = NodeConfig::default();
        assert_eq!(cfg.turn_url, "https://tinyweb.win/v1/turn/credentials");
        assert_eq!(cfg.turn_url, turn::DEFAULT_TURN_URL);
        assert_eq!(cfg.wake_secret, None);
        // No shared secret -> no service (credentials disabled:
        // the startup condition for the
        // `turn: credentials disabled (TINYWEB_WAKE_SECRET not
        // set)` line, exactly as the wake path gates on None).
        let turn_config = turn::TurnConfig {
            url: cfg.turn_url.clone(),
            secret: cfg.wake_secret.clone(),
        };
        assert!(turn_config.service().is_none());
        // An override alone does not enable the service.
        let turn_config = turn::TurnConfig {
            url: "https://relay.example.test/v1/turn/credentials".to_string(),
            secret: cfg.wake_secret.clone(),
        };
        assert!(turn_config.service().is_none());
        let turn_config = turn::TurnConfig {
            url: cfg.turn_url.clone(),
            secret: Some("test-secret".to_string()),
        };
        assert!(turn_config.service().is_some());
    }

    #[test]
    fn turn_service_fetches_from_configured_turn_url() {
        struct CapturingFetcher {
            url: Mutex<Option<String>>,
        }

        impl turn::TurnFetcher for CapturingFetcher {
            fn fetch_turn_credentials(
                &self,
                url: &str,
                _secret: &str,
            ) -> Result<turn::TurnFetchResult, String> {
                *self.url.lock().unwrap() = Some(url.to_string());
                Ok(turn::TurnFetchResult {
                    ice_servers: vec![
                        serde_json::json!({"urls": "turn:example.invalid:3478"}),
                    ],
                    upstream_ttl_seconds: None,
                })
            }
        }

        let mut cfg = NodeConfig::default();
        cfg.turn_url = "https://relay.example.test/v1/turn/credentials".to_string();
        cfg.wake_secret = Some("test-secret".to_string());
        let fetcher = Arc::new(CapturingFetcher {
            url: Mutex::new(None),
        });
        // The construction TurnConfig::service() performs (via
        // TurnService::new), with the fetcher seam it delegates
        // to so the fetch URL is observable.
        let service = turn::TurnService::with_fetcher(
            cfg.turn_url.clone(),
            cfg.wake_secret.clone().unwrap(),
            fetcher.clone(),
        );
        service.credentials(1_700_000_000).unwrap();
        assert_eq!(
            fetcher.url.lock().unwrap().as_deref(),
            Some("https://relay.example.test/v1/turn/credentials")
        );
    }

    #[test]
    fn classifier_setting_enabled_parses_off_values() {
        // Unset leaves the classifier enabled.
        assert!(classifier_setting_enabled(None));
        // Disabling values, ASCII case-insensitive and trimmed.
        assert!(!classifier_setting_enabled(Some("off")));
        assert!(!classifier_setting_enabled(Some("OFF")));
        assert!(!classifier_setting_enabled(Some("0")));
        assert!(!classifier_setting_enabled(Some("false")));
        assert!(!classifier_setting_enabled(Some(" False ")));
        // Any other value leaves it enabled.
        assert!(classifier_setting_enabled(Some("on")));
        assert!(classifier_setting_enabled(Some("")));
        assert!(classifier_setting_enabled(Some("anything-else")));
        // Default config keeps the classifier enabled.
        assert!(NodeConfig::default().classifier_enabled);
    }

    #[test]
    fn parse_light_datasets_trims_lowercases_and_drops_empties() {
        // Unset / empty -> no light datasets.
        assert_eq!(parse_light_datasets(None), Vec::<String>::new());
        assert_eq!(parse_light_datasets(Some("")), Vec::<String>::new());
        assert_eq!(parse_light_datasets(Some(" , ,")), Vec::<String>::new());
        // Single.
        assert_eq!(parse_light_datasets(Some("abcdef")), vec!["abcdef".to_string()]);
        // Multiple with spaces and mixed case -> trimmed/lowercased.
        assert_eq!(
            parse_light_datasets(Some(" AB12 , cd34 ,, EF56 ")),
            vec!["ab12".to_string(), "cd34".to_string(), "ef56".to_string()]
        );
        // Default config holds none.
        assert!(NodeConfig::default().light_datasets.is_empty());
    }

    #[test]
    fn parse_datasets_trims_lowercases_drops_empties_and_collapses_dupes() {
        assert_eq!(parse_datasets(None), (Vec::new(), Vec::new()));
        assert_eq!(parse_datasets(Some("")), (Vec::new(), Vec::new()));
        assert_eq!(parse_datasets(Some(" , ,")), (Vec::new(), Vec::new()));
        assert_eq!(
            parse_datasets(Some(" Smith ,JONES-2,, smith ,a1")),
            (vec!["smith".to_string(), "jones-2".to_string(), "a1".to_string()], Vec::new())
        );
        assert!(NodeConfig::default().datasets.is_empty());
    }

    #[test]
    fn parse_datasets_rejects_invalid_and_reserved_names() {
        // `primary` is reserved; bad chars and overlong names drop.
        let long = "a".repeat(33);
        let (valid, rejected) = parse_datasets(Some(&format!(
            "primary, bad_name, has space, -ok-, {long}, PRIMARY, ok1"
        )));
        assert_eq!(valid, vec!["-ok-".to_string(), "ok1".to_string()]);
        assert_eq!(
            rejected,
            vec![
                "primary".to_string(),
                "bad_name".to_string(),
                "has space".to_string(),
                long,
                "primary".to_string(),
            ]
        );
        // Boundary: exactly 32 chars is valid, 1 char is valid.
        let (valid, rejected) = parse_datasets(Some(&format!("{},x", "b".repeat(32))));
        assert_eq!(valid.len(), 2);
        assert!(rejected.is_empty());
    }

    fn bare_api_request(method: &str, path: &str) -> api::Request {
        api::Request {
            method: method.to_string(),
            path: path.to_string(),
            query: String::new(),
            headers: std::collections::HashMap::new(),
            body: Vec::new(),
        }
    }

    /// Build the router the way `run()` does, over fresh
    /// in-memory stores (one per dataset in `config.datasets`).
    fn built_router(config: &NodeConfig) -> api::DatasetRouter {
        let shared = SharedApiServices {
            wake_service: None,
            turn_service: None,
            primary_reader_pubkey: None,
            node_address: String::new(),
            api_port: 8000,
            gossip_port: 9000,
            node_pubkey: None,
            tls_cert_sha256: String::new(),
        };
        let fresh_store = || {
            let s = Store::open_in_memory().unwrap();
            s.init_schema().unwrap();
            Arc::new(Mutex::new(s))
        };
        let extras = config
            .datasets
            .iter()
            .map(|name| ExtraDataset {
                name: name.clone(),
                store: fresh_store(),
                blob_dir: dataset_blob_dir(name),
            })
            .collect();
        build_dataset_router(
            &shared,
            config,
            fresh_store(),
            None,
            GossipValidationConfig {
                max_clock_skew_seconds: 300,
                message_ttl_seconds: 30 * 24 * 60 * 60,
                max_payload_bytes: 1024 * 1024,
            },
            DatasetPosture::Full,
            None,
            None,
            None,
            None,
            extras,
        )
        .expect("test router builds (ephemeral dataset identities)")
    }

    fn datasets_listing(router: &api::DatasetRouter) -> serde_json::Value {
        let resp = router.handle(&bare_api_request("GET", "/datasets"));
        assert_eq!(resp.status, 200);
        serde_json::from_slice(&resp.body).unwrap()
    }

    #[test]
    fn ensure_structural_hood_dataset_adds_hood_and_preserves_operator_config() {
        // No operator config at all -> hood appears in both lists.
        let mut cfg = NodeConfig::default();
        ensure_structural_hood_dataset(&mut cfg);
        assert_eq!(cfg.datasets, vec![STRUCTURAL_HOOD_DATASET.to_string()]);
        assert_eq!(
            cfg.neighborhood_datasets,
            vec![STRUCTURAL_HOOD_DATASET.to_string()]
        );
        // Idempotent: a second pass adds nothing.
        ensure_structural_hood_dataset(&mut cfg);
        assert_eq!(cfg.datasets.len(), 1);
        assert_eq!(cfg.neighborhood_datasets.len(), 1);
        // Operator datasets are never removed or reordered.
        let mut cfg = NodeConfig::default();
        cfg.datasets = vec!["foo".to_string()];
        ensure_structural_hood_dataset(&mut cfg);
        assert_eq!(
            cfg.datasets,
            vec!["foo".to_string(), STRUCTURAL_HOOD_DATASET.to_string()]
        );
        assert_eq!(
            cfg.neighborhood_datasets,
            vec![STRUCTURAL_HOOD_DATASET.to_string()]
        );
        // Operator already named hood in one list only -> the
        // other list gains it, with no duplicates anywhere.
        let mut cfg = NodeConfig::default();
        cfg.neighborhood_datasets = vec![STRUCTURAL_HOOD_DATASET.to_string()];
        ensure_structural_hood_dataset(&mut cfg);
        assert_eq!(cfg.datasets, vec![STRUCTURAL_HOOD_DATASET.to_string()]);
        assert_eq!(cfg.neighborhood_datasets.len(), 1);
        let mut cfg = NodeConfig::default();
        cfg.datasets = vec![STRUCTURAL_HOOD_DATASET.to_string()];
        ensure_structural_hood_dataset(&mut cfg);
        assert_eq!(cfg.datasets.len(), 1);
        assert_eq!(
            cfg.neighborhood_datasets,
            vec![STRUCTURAL_HOOD_DATASET.to_string()]
        );
    }

    #[test]
    fn structural_hood_served_with_no_dataset_env() {
        // (a) No TINYWEB_DATASETS / TINYWEB_NEIGHBORHOOD_DATASETS:
        // the default config plus the structural ensure is what
        // apply_env_overrides produces on such a box.
        let mut cfg = NodeConfig::default();
        ensure_structural_hood_dataset(&mut cfg);
        // An empty hood dataset initializes cleanly on a fresh
        // store (this is the run() per-dataset init path, in
        // memory): no members, no clan config needed to serve.
        let hood_store = Store::open_in_memory().unwrap();
        hood_store.init_schema().unwrap();
        assert!(hood_store.neighborhood_members_list().unwrap().is_empty());

        let router = built_router(&cfg);
        // Founding is auth-gated (401), NOT a router 404.
        let resp = router.handle(&bare_api_request(
            "POST",
            "/d/hood/neighborhood/found",
        ));
        assert_eq!(resp.status, 401, "found: {}", String::from_utf8_lossy(&resp.body));
        // The listing names hood as a neighborhood dataset.
        let listing = datasets_listing(&router);
        let hood = listing
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["id"] == STRUCTURAL_HOOD_DATASET)
            .expect("hood must be listed");
        assert_eq!(hood["kind"], "neighborhood");
    }

    #[test]
    fn structural_hood_served_alongside_operator_dataset() {
        // (b) Operator config TINYWEB_DATASETS=foo: hood is still
        // served and foo still works.
        let (valid, rejected) = parse_datasets(Some("foo"));
        assert!(rejected.is_empty());
        let mut cfg = NodeConfig::default();
        cfg.datasets = valid;
        ensure_structural_hood_dataset(&mut cfg);
        assert_eq!(
            cfg.datasets,
            vec!["foo".to_string(), STRUCTURAL_HOOD_DATASET.to_string()]
        );

        let router = built_router(&cfg);
        let resp = router.handle(&bare_api_request(
            "POST",
            "/d/hood/neighborhood/found",
        ));
        assert_eq!(resp.status, 401, "hood found: {}", String::from_utf8_lossy(&resp.body));
        // foo dispatches to its own dataset: a protected route is
        // auth-gated there (401), not a router 404.
        let resp = router.handle(&bare_api_request("GET", "/d/foo/users"));
        assert_eq!(resp.status, 401, "foo users: {}", String::from_utf8_lossy(&resp.body));
        // Both datasets are listed, hood as the neighborhood.
        let listing = datasets_listing(&router);
        let ids: Vec<&str> = listing
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, vec!["primary", "foo", "hood"]);
        let kinds: Vec<&str> = listing
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["kind"].as_str().unwrap())
            .collect();
        assert_eq!(kinds, vec!["home", "home", "neighborhood"]);
    }

    #[test]
    fn neighborhood_dataset_name_derives_from_stable_identity_not_name_alone() {
        let founder = [7u8; 32];
        let a = derive_neighborhood_dataset_name(&founder, "Birch Clan", 100);
        let b = derive_neighborhood_dataset_name(&founder, "Birch Clan", 101);
        let c = derive_neighborhood_dataset_name(&[8u8; 32], "Birch Clan", 100);
        assert!(a.starts_with("hood-") && a.len() == 17, "name: {a}");
        assert!(dataset_name_valid(&a));
        assert_ne!(a, b, "founded_at is part of the founding identity");
        assert_ne!(a, c, "founder key is part of the stable identity");
        assert_ne!(a, "birch-clan", "never the human-typed name alone");
        assert!(is_neighborhood_dataset_name("hood"));
        assert!(is_neighborhood_dataset_name(&a));
        assert!(!is_neighborhood_dataset_name("foo"));
    }

    #[test]
    fn neighborhood_manifest_round_trip_and_merge_restores_created() {
        let base = std::env::temp_dir().join(format!(
            "tinyweb-neighborhood-manifest-{}-{}",
            std::process::id(),
            now_epoch()
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let manifest = base.join("state/neighborhood_datasets.json");
        assert!(load_created_neighborhood_datasets(&manifest).is_empty());
        persist_created_neighborhood_dataset(&manifest, "hood-abc123abc123").unwrap();
        persist_created_neighborhood_dataset(&manifest, "hood-abc123abc123").unwrap();
        persist_created_neighborhood_dataset(&manifest, "hood-def456def456").unwrap();
        assert_eq!(
            load_created_neighborhood_datasets(&manifest),
            vec!["hood-abc123abc123".to_string(), "hood-def456def456".to_string()]
        );
        // Directory scan recovers a dataset whose manifest entry was lost.
        let datasets_root = base.join("state/datasets");
        std::fs::create_dir_all(datasets_root.join("hood-fff000fff000/storage")).unwrap();
        std::fs::create_dir_all(datasets_root.join("foo/storage")).unwrap();
        assert_eq!(
            discover_neighborhood_dataset_dirs(&datasets_root),
            vec!["hood-fff000fff000".to_string()]
        );
        let mut cfg = NodeConfig::default();
        ensure_structural_hood_dataset(&mut cfg);
        merge_created_neighborhood_datasets(
            &mut cfg,
            &["hood-abc123abc123".to_string(), "hood".to_string(), "primary".to_string(), "BAD NAME".to_string()],
        );
        assert_eq!(
            cfg.datasets,
            vec!["hood".to_string(), "hood-abc123abc123".to_string()]
        );
        assert_eq!(cfg.neighborhood_datasets, cfg.datasets);
        // Idempotent second merge.
        merge_created_neighborhood_datasets(&mut cfg, &["hood-abc123abc123".to_string()]);
        assert_eq!(cfg.datasets.len(), 2);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn dataset_layout_mirrors_primary_shape() {
        assert_eq!(
            dataset_database_path("smith"),
            PathBuf::from("state/datasets/smith/storage/tinyweb.db")
        );
        assert_eq!(dataset_blob_dir("smith"), PathBuf::from("state/datasets/smith/blobs"));
        // Primary paths are unchanged.
        assert_eq!(database_path(), PathBuf::from("state/storage/tinyweb.db"));
        assert_eq!(blob_dir(), PathBuf::from("state/blobs"));
    }

    #[test]
    fn dataset_posture_defaults_full_and_honours_light_inputs() {
        let id = "ab".repeat(32);
        let other = "cd".repeat(32);
        // Default -> Full.
        let cfg = NodeConfig::default();
        assert_eq!(
            api::dataset_posture(cfg.classifier_enabled, &cfg.light_datasets, Some(&id)),
            (DatasetPosture::Full, "default")
        );
        assert_eq!(
            api::dataset_posture(cfg.classifier_enabled, &cfg.light_datasets, None),
            (DatasetPosture::Full, "default")
        );
        // Listed id -> Light with the list reason.
        let mut cfg = NodeConfig::default();
        cfg.light_datasets = vec![id.clone()];
        assert_eq!(
            api::dataset_posture(cfg.classifier_enabled, &cfg.light_datasets, Some(&id)),
            (DatasetPosture::Light, "TINYWEB_LIGHT_DATASETS")
        );
        // Unlisted id -> Full.
        assert_eq!(
            api::dataset_posture(cfg.classifier_enabled, &cfg.light_datasets, Some(&other)),
            (DatasetPosture::Full, "default")
        );
        // Classifier off -> Light with the flag reason, even
        // with no dataset founded yet.
        let mut cfg = NodeConfig::default();
        cfg.classifier_enabled = false;
        assert_eq!(
            api::dataset_posture(cfg.classifier_enabled, &cfg.light_datasets, Some(&id)),
            (DatasetPosture::Light, "TINYWEB_CLASSIFIER=off")
        );
        assert_eq!(
            api::dataset_posture(cfg.classifier_enabled, &cfg.light_datasets, None),
            (DatasetPosture::Light, "TINYWEB_CLASSIFIER=off")
        );
    }

    #[test]
    fn extra_dataset_posture_defaults_light_for_foreign_founder() {
        let primary = "ab".repeat(32);
        let foreign = "cd".repeat(32);
        let cfg = NodeConfig::default();
        // Foreign-founded (joined neighborhood) -> Light by default.
        assert_eq!(
            api::extra_dataset_posture(
                cfg.classifier_enabled,
                &cfg.light_datasets,
                &cfg.full_datasets,
                Some(&foreign),
                Some(&primary),
            ),
            (DatasetPosture::Light, "neighborhood default (foreign-founded)")
        );
        // Same founder as primary (hosted home) -> Full.
        assert_eq!(
            api::extra_dataset_posture(
                cfg.classifier_enabled,
                &cfg.light_datasets,
                &cfg.full_datasets,
                Some(&primary),
                Some(&primary),
            ),
            (DatasetPosture::Full, "default")
        );
        // No primary yet -> Full default.
        assert_eq!(
            api::extra_dataset_posture(
                cfg.classifier_enabled,
                &cfg.light_datasets,
                &cfg.full_datasets,
                Some(&foreign),
                None,
            ),
            (DatasetPosture::Full, "default")
        );
        // FULL grant overrides the neighborhood default.
        let mut cfg = NodeConfig::default();
        cfg.full_datasets = vec![foreign.clone()];
        assert_eq!(
            api::extra_dataset_posture(
                cfg.classifier_enabled,
                &cfg.light_datasets,
                &cfg.full_datasets,
                Some(&foreign),
                Some(&primary),
            ),
            (DatasetPosture::Full, "TINYWEB_FULL_DATASETS")
        );
        // LIGHT list still forces Light even for the primary founder.
        let mut cfg = NodeConfig::default();
        cfg.light_datasets = vec![primary.clone()];
        assert_eq!(
            api::extra_dataset_posture(
                cfg.classifier_enabled,
                &cfg.light_datasets,
                &cfg.full_datasets,
                Some(&primary),
                Some(&primary),
            ),
            (DatasetPosture::Light, "TINYWEB_LIGHT_DATASETS")
        );
    }

    #[test]
    fn validator_posture_defaults_on_and_opts_out_per_neighborhood() {
        // Default: every neighborhood dataset is validator-ON.
        let mut cfg = NodeConfig::default();
        ensure_structural_hood_dataset(&mut cfg);
        assert!(cfg.validator_off_datasets.is_empty());
        assert!(validator_enabled_for(&cfg, STRUCTURAL_HOOD_DATASET));
        // Opt-out is per neighborhood and box-local.
        cfg.validator_off_datasets = vec![STRUCTURAL_HOOD_DATASET.to_string()];
        assert!(!validator_enabled_for(&cfg, STRUCTURAL_HOOD_DATASET));
        // A second neighborhood stays ON, and a non-neighborhood
        // dataset name can never be opted out.
        cfg.neighborhood_datasets.push("otherhood".to_string());
        assert!(validator_enabled_for(&cfg, "otherhood"));
        cfg.validator_off_datasets.push("foo".to_string());
        assert!(validator_enabled_for(&cfg, "foo"));
        // The env list parses with the dataset-name rules.
        let (valid, _) = parse_datasets(Some("Hood, otherhood,, Hood"));
        assert_eq!(valid, vec!["hood".to_string(), "otherhood".to_string()]);
    }

    #[test]
    fn validator_off_router_refuses_dataset_but_lists_posture() {
        let mut cfg = NodeConfig::default();
        ensure_structural_hood_dataset(&mut cfg);
        cfg.validator_off_datasets = vec![STRUCTURAL_HOOD_DATASET.to_string()];
        let router = built_router(&cfg);
        // Sync relay and client reads/writes refuse while OFF.
        for (method, path) in [
            ("GET", "/d/hood/sync/fingerprint"),
            ("POST", "/d/hood/sync/pull"),
            ("GET", "/d/hood/messages/recent"),
            ("POST", "/d/hood/messages/submit"),
        ] {
            let resp = router.handle(&bare_api_request(method, path));
            assert_eq!(resp.status, 403, "{method} {path}: {}", String::from_utf8_lossy(&resp.body));
        }
        // The node-level listing still answers while OFF.
        let listing = datasets_listing(&router);
        let hood = listing
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["id"] == STRUCTURAL_HOOD_DATASET)
            .expect("hood must be listed");
        assert_eq!(hood["kind"], "neighborhood");
    }

    #[test]
    fn startup_hood_state_carries_policy_light_and_validator_off() {
        // Startup extras are built by the one
        // `DatasetRouter::build_dataset_state` from the router
        // policy seeded from this config: classifier off makes the
        // hood LIGHT (listing posture agrees) and the name opt-out
        // makes it validator-off, exactly as a runtime-created hood
        // with the same policy is built.
        let mut cfg = NodeConfig::default();
        ensure_structural_hood_dataset(&mut cfg);
        cfg.classifier_enabled = false;
        cfg.validator_off_datasets = vec![STRUCTURAL_HOOD_DATASET.to_string()];
        let router = built_router(&cfg);
        let hood = router.dataset_state(STRUCTURAL_HOOD_DATASET).unwrap();
        assert!(hood.is_neighborhood);
        assert!(hood.dataset_light, "classifier off must build the hood LIGHT");
        assert!(hood.scanner.is_none(), "LIGHT hood carries no scanner");
        assert!(hood.validator_off, "listed hood name must be validator-off");
        let listing = datasets_listing(&router);
        let entry = listing
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["id"] == STRUCTURAL_HOOD_DATASET)
            .expect("hood must be listed");
        assert_eq!(entry["posture"], "light");
    }

    #[test]
    fn dataset_pipeline_arming_uses_computed_validator_posture() {
        // Production dataset setup arms the ingest pipeline with
        // the computed posture, not a default-on assumption.
        let mut cfg = NodeConfig::default();
        ensure_structural_hood_dataset(&mut cfg);
        cfg.validator_off_datasets = vec![STRUCTURAL_HOOD_DATASET.to_string()];
        let fresh_store = || {
            let s = Store::open_in_memory().unwrap();
            s.init_schema().unwrap();
            Arc::new(Mutex::new(s))
        };
        let validation = GossipValidationConfig {
            max_clock_skew_seconds: 300,
            message_ttl_seconds: 30 * 24 * 60 * 60,
            max_payload_bytes: 1024 * 1024,
        };
        // OFF dataset: the pipeline the server runs is armed off.
        let mut off_service = GossipService::new(0, None, None);
        let off_pipeline = off_service.attach_ingest(fresh_store(), validation, None);
        arm_dataset_pipeline(&off_pipeline, !validator_enabled_for(&cfg, STRUCTURAL_HOOD_DATASET));
        assert!(off_pipeline.validator_off());
        // ON dataset: the same arming leaves the pipeline on.
        cfg.neighborhood_datasets.push("otherhood".to_string());
        cfg.datasets.push("otherhood".to_string());
        let mut on_service = GossipService::new(0, None, None);
        let on_pipeline = on_service.attach_ingest(fresh_store(), validation, None);
        arm_dataset_pipeline(&on_pipeline, !validator_enabled_for(&cfg, "otherhood"));
        assert!(!on_pipeline.validator_off());
    }

    #[test]
    fn validator_off_mistyped_names_are_rejected_or_unmatched() {
        // Invalid and reserved names are kept for the startup log,
        // mirroring TINYWEB_DATASETS, not dropped silently.
        let (valid, rejected) = parse_datasets(Some("hood, bad_name, primary, hod"));
        assert_eq!(valid, vec!["hood".to_string(), "hod".to_string()]);
        assert_eq!(rejected, vec!["bad_name".to_string(), "primary".to_string()]);
        let mut cfg = NodeConfig::default();
        ensure_structural_hood_dataset(&mut cfg);
        cfg.validator_off_datasets = valid;
        cfg.validator_off_rejected = rejected;
        assert_eq!(
            cfg.validator_off_rejected,
            vec!["bad_name".to_string(), "primary".to_string()]
        );
        // A valid but mistyped name ("hod" for "hood") matches no
        // served neighborhood dataset and is surfaced for the log.
        assert_eq!(
            validator_off_unmatched_datasets(&cfg),
            vec!["hod".to_string()]
        );
        // A correctly spelled opt-out matches and is not warned.
        cfg.validator_off_datasets = vec![STRUCTURAL_HOOD_DATASET.to_string()];
        assert!(validator_off_unmatched_datasets(&cfg).is_empty());
        // A non-neighborhood name also matches nothing served.
        cfg.validator_off_datasets = vec!["foo".to_string()];
        assert_eq!(
            validator_off_unmatched_datasets(&cfg),
            vec!["foo".to_string()]
        );
    }

    #[test]
    fn config_validation_rejects_bad_limits() {
        let mut cfg = NodeConfig::default();
        assert!(cfg.validate().is_ok());
        cfg.max_clock_skew_seconds = 0;
        assert!(cfg.validate().is_err());
    }

    #[test]
    #[cfg(unix)]
    fn ensure_keys_dir_creates_and_tightens_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let base = std::env::temp_dir().join(format!(
            "tinyweb-keys-{}-{}",
            std::process::id(),
            now_epoch()
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let prev = std::env::current_dir().unwrap();
        std::env::set_current_dir(&base).unwrap();

        ensure_keys_dir().unwrap();
        let mode = std::fs::metadata("state/keys")
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700);

        let loose = std::fs::Permissions::from_mode(0o755);
        std::fs::set_permissions("state/keys", loose).unwrap();
        ensure_keys_dir().unwrap();
        let mode = std::fs::metadata("state/keys")
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700);

        std::env::set_current_dir(prev).unwrap();
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn bootstrap_founder_creates_founder_and_refuses_a_second_run() {
        let store = Store::open_in_memory().unwrap();
        store.init_schema().unwrap();
        let now = 1_700_000_000;
        let boot = bootstrap_founder_in_store(&store, "Founder", "phone", now).unwrap();
        // The founder is fully enrolled: active member, trusted
        // device, recovery key registered, audit record written.
        assert!(store.user_exists(&boot.member_pubkey).unwrap());
        assert!(store
            .device_is_trusted(&boot.member_pubkey, &boot.device_pubkey, now)
            .unwrap());
        let recovery_rows: i64 = store
            .connection()
            .query_row(
                "SELECT COUNT(*) FROM recovery_approvers WHERE recovery_pubkey = ?1",
                rusqlite::params![&boot.recovery_pubkey[..]],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(recovery_rows, 1);
        let enrollments = store.enrollments_for_member(&boot.member_pubkey).unwrap();
        assert_eq!(enrollments.len(), 1);
        assert_eq!(enrollments[0].approver_kind, "founder");
        assert!(enrollments[0].approval_signature.is_empty());
        // The returned secrets correspond to the stored pubkeys
        // (seed || pubkey keypair bytes).
        assert_eq!(&boot.member_secret[32..], &boot.member_pubkey[..]);
        assert_eq!(&boot.device_secret[32..], &boot.device_pubkey[..]);
        assert_eq!(&boot.recovery_secret[32..], &boot.recovery_pubkey[..]);
        // A second bootstrap is refused and changes nothing.
        let again = bootstrap_founder_in_store(&store, "Second", "phone", now);
        assert!(again.is_err());
        assert_eq!(store.user_count().unwrap(), 1);
    }

    #[test]
    fn stun_optional_start_succeeds_on_free_port() {
        let mut server = start_stun_optional(0).expect("free port must bind");
        assert_ne!(server.port(), 0);
        server.stop();
    }

    #[test]
    fn stun_optional_start_tolerates_occupied_port() {
        // Occupy a UDP port, then the optional start must degrade
        // to None (node continues) instead of an error/exit.
        let blocker = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let occupied = blocker.local_addr().unwrap().port();
        assert!(start_stun_optional(occupied).is_none());
        drop(blocker);
    }
}
