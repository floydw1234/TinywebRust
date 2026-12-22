//! Every dataset a box serves, and the router that sends each request to
//! the right one.

use serde_json::json;
use std::sync::{Arc, Mutex, OnceLock, RwLock};

use crate::api::{
    ApiState, handle_box_request, hex_decode, hex_decode_32, hex_encode, json_body, json_hex_32,
    now_epoch,
};
use crate::neighborhood::routes::neighborhood_reject;
use crate::neighborhood::routes::neighborhood_member_json;
use crate::neighborhood::routes::hood_retirement_due;
use crate::neighborhood::tables::NeighborhoodIdentity;
use crate::store::{PUBKEY_SIZE, Store};
use crate::api::http::{Request, Response};
use crate::api::bench::{
    bench_serve, bench_serve_file, BenchConfig, BenchServe, constant_time_eq, cookie_value,
    dev_gate_unauthorized, has_twrequest_headers, is_blob_path, is_static_candidate,
    percent_encode_component, strip_api_prefix,
};
use crate::api::paths::{route, Route};
use crate::api::auth::{authenticate, enforce, load_person};

/// Founder member pubkey (lowercase hex) of the household in
/// `state`'s store, or `None` when no founder row exists yet.
pub(crate) fn dataset_founder_pubkey(state: &ApiState) -> Option<String> {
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
pub(crate) fn may_found_neighborhood(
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
pub(crate) fn hood_home_founder_authorized(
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

pub(crate) fn family_roster_json(roster: &crate::neighborhood::tables::NeighborhoodFamilyRoster) -> serde_json::Value {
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
pub(crate) fn parse_family_roster_body(
    body: &serde_json::Value,
    household_founder: &[u8; PUBKEY_SIZE],
) -> std::result::Result<Option<crate::neighborhood::tables::NeighborhoodFamilyRoster>, Response> {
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
    Ok(Some(crate::neighborhood::tables::NeighborhoodFamilyRoster {
        household_founder_pubkey: *household_founder,
        member_pubkeys,
        updated_at,
        signature,
    }))
}

/// The resident member pubkeys of a family's primary dataset:
/// active, non-removed resident rows (helpers never propagate
/// to a neighborhood).
pub(crate) fn primary_family_member_pubkeys(store: &Store) -> Vec<[u8; PUBKEY_SIZE]> {
    match store.roster_users_list() {
        Ok(rows) => rows
            .iter()
            .filter(|r| {
                r.is_active
                    && r.removed_at.is_none()
                    && r.membership_kind == crate::family::tables::MembershipKind::Resident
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
pub(crate) fn record_family_home(
    state: &ApiState,
    store: &Store,
    household_founder: &[u8; PUBKEY_SIZE],
    household_name: &str,
    supplied: Option<crate::neighborhood::tables::NeighborhoodFamilyRoster>,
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
            crate::neighborhood::tables::NeighborhoodFamilyRoster {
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
pub(crate) fn replicate_hood_family_devices_from_home(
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
            .or_else(|| {
                // Joined, record still on its way: foreign all the same.
                let joined = store.neighborhood_join_get().ok().flatten()?;
                Some(joined.founder_pubkey)
            })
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

/// Which neighborhood `state` holds, if any. A store that cannot say is
/// logged and reads as none; [`dataset_unclaimed`] refuses instead.
fn dataset_identity(state: &ApiState) -> Option<NeighborhoodIdentity> {
    crate::store::lock_store(&state.store)
        .neighborhood_identity()
        .unwrap_or_else(|e| {
            eprintln!("api neighborhoods: reading a dataset's neighborhood failed: {e}");
            None
        })
}

fn dataset_unclaimed(state: &ApiState) -> Result<bool, Response> {
    crate::store::lock_store(&state.store)
        .neighborhood_identity()
        .map(|held| held.is_none())
        .map_err(|_| Response::json_error(500, "Store error"))
}

fn write_join(
    store: &Arc<Mutex<Store>>,
    joining: Option<&NeighborhoodIdentity>,
) -> Result<(), String> {
    let store = crate::store::lock_store(store);
    match joining {
        Some(joining) => store.neighborhood_join_set(joining, now_epoch()),
        None => store.neighborhood_join_clear(),
    }
    .map_err(|e| format!("join record: {e}"))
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
    /// Starts one dataset's sync loop; unset until the box syncs.
    dataset_sync: Arc<OnceLock<DatasetSyncStarter>>,
    /// One join at a time, so two cannot claim the same dataset.
    joining: Arc<Mutex<()>>,
}

/// Starts the sync loop of the dataset with this name and state.
pub type DatasetSyncStarter = Arc<dyn Fn(String, ApiState) + Send + Sync>;

/// The dataset a join settled on, and what undoing it takes.
pub(crate) struct JoinedDataset {
    pub name: String,
    change: JoinChange,
}

enum JoinChange {
    /// Already this neighborhood's.
    None,
    /// An empty dataset was taken over.
    Claimed,
    Created,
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
            dataset_sync: Arc::new(OnceLock::new()),
            joining: Arc::new(Mutex::new(())),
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
        extras.push((name.clone(), state.clone()));
        drop(extras);
        self.sync_dataset(name, state);
        true
    }

    /// Serve `state` in place of the dataset now called `name`.
    fn replace_dataset(&self, name: &str, state: ApiState) {
        {
            let mut extras = self.extras.write().unwrap();
            let Some(slot) = extras.iter_mut().find(|(n, _)| n == name) else {
                return;
            };
            // Ends the old state's sync loop.
            slot.1.mark_retired();
            slot.1 = state.clone();
        }
        self.sync_dataset(name.to_string(), state);
    }

    /// Sync every dataset served now, and each one added later.
    pub fn start_dataset_sync(&self, starter: DatasetSyncStarter) {
        if self.dataset_sync.set(starter).is_err() {
            return;
        }
        let serving: Vec<(String, ApiState)> = self.extras.read().unwrap().clone();
        for (name, state) in serving {
            crate::neighborhood::routes::resume_joins(&state);
            self.sync_dataset(name, state);
        }
    }

    pub(crate) fn syncs_datasets(&self) -> bool {
        self.dataset_sync.get().is_some()
    }

    fn sync_dataset(&self, name: String, state: ApiState) {
        if let Some(start) = self.dataset_sync.get() {
            start(name, state);
        }
    }

    /// The dataset a request addresses, and its name here. Boxes may
    /// each call their copy of a neighborhood something else, so a
    /// neighborhood also answers to the name they share
    /// ([`NeighborhoodIdentity::shared_dataset_name`]).
    fn addressed_dataset(&self, name: &str) -> Option<(String, ApiState)> {
        if let Some(state) = self.dataset_state(name) {
            return Some((name.to_string(), state));
        }
        if !name.starts_with("hood-") {
            return None;
        }
        self.neighborhoods().into_iter().find(|(_, state)| {
            dataset_identity(state).is_some_and(|held| held.shared_dataset_name() == name)
        })
    }

    /// The dataset here that holds `wanted`, synced or still joining.
    pub(crate) fn held_neighborhood(
        &self,
        wanted: &NeighborhoodIdentity,
    ) -> Option<(String, ApiState)> {
        self.neighborhoods()
            .into_iter()
            .find(|(_, state)| dataset_identity(state).as_ref() == Some(wanted))
    }

    fn neighborhoods(&self) -> Vec<(String, ApiState)> {
        self.extras
            .read()
            .unwrap()
            .iter()
            .filter(|(_, state)| state.is_neighborhood)
            .cloned()
            .collect()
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

    /// The local dataset for a neighborhood this family is joining:
    /// the one that already holds it, else the founding box's own name
    /// for it when that is free here, else the name every box shares.
    pub(crate) fn join_neighborhood(
        &self,
        joining: &NeighborhoodIdentity,
        remote_dataset: &str,
    ) -> Result<JoinedDataset, Response> {
        // The remote name is untrusted: the rule for local names, before
        // any filesystem or store use.
        let remote = remote_dataset.trim().to_ascii_lowercase();
        if remote == "primary" || !crate::dataset_name_valid(&remote) {
            return Err(Response::json_error(400, "Missing or invalid neighborhood_dataset"));
        }
        let _one_at_a_time = self
            .joining
            .lock()
            .map_err(|_| Response::json_error(500, "Internal error"))?;
        if let Some((name, _)) = self.held_neighborhood(joining) {
            self.persist_joined(&name);
            return Ok(JoinedDataset { name, change: JoinChange::None });
        }
        for name in [remote, joining.shared_dataset_name()] {
            match self.dataset_state(&name) {
                None => {
                    self.create_joined(&name, joining)?;
                    self.persist_joined(&name);
                    return Ok(JoinedDataset { name, change: JoinChange::Created });
                }
                Some(state) if state.is_neighborhood && dataset_unclaimed(&state)? => {
                    self.claim_for_join(&name, &state, Some(joining))?;
                    self.persist_joined(&name);
                    return Ok(JoinedDataset { name, change: JoinChange::Claimed });
                }
                Some(_) => {}
            }
        }
        Err(Response::json_error(
            409,
            "Neighborhood dataset already exists for a different neighborhood",
        ))
    }

    /// Put things back when the founding box did not take the family.
    pub(crate) fn undo_join(&self, joined: &JoinedDataset) {
        match joined.change {
            JoinChange::None => {}
            JoinChange::Claimed => {
                let Some(state) = self.dataset_state(&joined.name) else {
                    return;
                };
                if self.claim_for_join(&joined.name, &state, None).is_err() {
                    eprintln!("api neighborhoods: undoing the join in {} failed", joined.name);
                }
                self.forget_created(&joined.name);
            }
            JoinChange::Created => {
                if let Some(state) = self.unregister_dataset(&joined.name) {
                    state.mark_retired();
                }
                self.forget_created(&joined.name);
                self.discard_neighborhood_files(&joined.name);
            }
        }
    }

    fn create_joined(&self, name: &str, joining: &NeighborhoodIdentity) -> Result<(), Response> {
        let (store, blob_dir) = self.open_created_neighborhood_store(name)?;
        let state = write_join(&store, Some(joining)).and_then(|()| {
            self.build_dataset_state(
                name,
                store,
                blob_dir,
                true,
                Some(&hex_encode(&joining.founder_pubkey)),
            )
        });
        let state = match state {
            Ok(state) => state,
            Err(e) => {
                eprintln!("api neighborhoods: joining in {name} failed: {e}");
                self.discard_neighborhood_files(name);
                return Err(Response::json_error(500, "Dataset identity failed"));
            }
        };
        if !self.register_dataset(name, state) {
            return Err(Response::json_error(409, "Neighborhood dataset already exists"));
        }
        Ok(())
    }

    /// Mark an empty dataset as `joining`'s, or as nobody's again. Its
    /// state is rebuilt: whether this box may hold reading keys depends
    /// on whose neighborhood it is.
    fn claim_for_join(
        &self,
        name: &str,
        state: &ApiState,
        joining: Option<&NeighborhoodIdentity>,
    ) -> Result<(), Response> {
        let rebuilt = write_join(&state.store, joining).and_then(|()| {
            self.build_dataset_state(name, state.store.clone(), state.blob_dir.clone(), true, None)
        });
        match rebuilt {
            Ok(rebuilt) => {
                self.replace_dataset(name, rebuilt);
                Ok(())
            }
            Err(e) => {
                eprintln!("api neighborhoods: claiming {name} failed: {e}");
                if joining.is_some() {
                    if let Err(e) = write_join(&state.store, None) {
                        eprintln!("api neighborhoods: releasing {name} failed: {e}");
                    }
                }
                Err(Response::json_error(500, "Dataset identity failed"))
            }
        }
    }

    /// Remember a joined dataset across restarts; the structural one is
    /// always served.
    fn persist_joined(&self, name: &str) {
        if name != crate::STRUCTURAL_HOOD_DATASET {
            self.persist_created(name);
        }
    }

    fn forget_created(&self, name: &str) {
        if name == crate::STRUCTURAL_HOOD_DATASET {
            return;
        }
        if let Some(path) = &self.neighborhood_storage.manifest_path {
            if let Err(e) = crate::remove_created_neighborhood_dataset(path, name) {
                eprintln!("api neighborhoods: manifest removal failed for {name}: {e}");
            }
        }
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

    /// Every dataset this box serves (primary first, named
    /// `"primary"`, then each extra under its name): the work
    /// list for box-wide per-dataset background passes such as
    /// the digest flush, snapshot fresh on each call so
    /// runtime-created datasets are included.
    pub fn all_dataset_states(&self) -> Vec<(String, ApiState)> {
        let mut out = vec![("primary".to_string(), self.primary.clone())];
        out.extend(
            self.extras
                .read()
                .unwrap()
                .iter()
                .map(|(n, s)| (n.clone(), s.clone())),
        );
        out
    }

    /// Every home dataset this box serves (primary first, then
    /// non-neighborhood extras): the datasets that can hold a
    /// family's Front Door inbox. Neighborhood datasets serve no
    /// Front Door and are never candidates.
    pub(crate) fn home_dataset_states(&self) -> Vec<ApiState> {
        let mut out = vec![self.primary.clone()];
        out.extend(
            self.extras
                .read()
                .unwrap()
                .iter()
                .filter(|(_, state)| !state.is_neighborhood)
                .map(|(_, state)| state.clone()),
        );
        out
    }

    /// Whether `state` is this router's primary dataset (root
    /// addressing), as opposed to a dataset a request addressed
    /// explicitly under `/d/<name>/`.
    pub(crate) fn is_primary_state(&self, state: &ApiState) -> bool {
        Arc::ptr_eq(&state.store, &self.primary.store)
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
            return match self.addressed_dataset(name) {
                Some((name, state)) => {
                    let name = name.as_str();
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
    pub(crate) fn neighborhood_founder(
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
        let config = crate::neighborhood::tables::ClanConfig {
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
        // Founding the same one again, as after a reply that got lost,
        // answers with it. A twin would share its name between boxes.
        let founding = NeighborhoodIdentity {
            founder_pubkey: *requester,
            name: neighborhood_name.clone(),
            household_id: household_id.clone(),
        };
        if let Some((name, state)) = self.held_neighborhood(&founding) {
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
                    let unclaimed = match dataset_unclaimed(&hood) {
                        Ok(unclaimed) => unclaimed,
                        Err(r) => return r,
                    };
                    if unclaimed {
                        (crate::STRUCTURAL_HOOD_DATASET.to_string(), hood, false)
                    } else {
                        let name = crate::derive_neighborhood_dataset_name(
                            requester,
                            &neighborhood_name,
                            founded_at,
                        );
                        if let Some(existing) = self.dataset_state(&name) {
                            let unclaimed = match dataset_unclaimed(&existing) {
                                Ok(unclaimed) => unclaimed,
                                Err(r) => return r,
                            };
                            if !unclaimed {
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
            let result = (|| -> Result<crate::neighborhood::tables::NeighborhoodMember, Response> {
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
                let progress = store
                    .neighborhood_member_accept(&crate::neighborhood::tables::NeighborhoodAcceptance::new(
                        requester,
                        &founding_household_name,
                        requester,
                        founded_at,
                        &accept_signature,
                    ))
                    .and_then(|()| store.neighborhood_member_try_complete(requester))
                    .and_then(|progress| {
                        store.neighborhood_acceptance_delete(requester, founded_at)?;
                        Ok(progress)
                    })
                    .map_err(|_| Response::json_error(500, "Store error"))?;
                if progress != crate::neighborhood::tables::JoinProgress::Completed {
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
        let joining = NeighborhoodIdentity {
            founder_pubkey: neighborhood_founder,
            name: neighborhood_name,
            household_id: neighborhood_household_id,
        };
        match self.join_neighborhood(&joining, &remote_dataset) {
            Ok(joined) => Response::json(
                200,
                json!({
                    "neighborhood_dataset": joined.name,
                    "dataset": joined.name,
                })
                .to_string(),
            ),
            Err(r) => r,
        }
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
