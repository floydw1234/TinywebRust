use super::*;
use sha2::{Digest, Sha256};

use crate::proto::{
    CalendarEvent, ClientRequest, ClientRequestHeader, ClientRequestKeyWrap, DeviceCertificate,
    EnvelopeHeader, Message, MessageHeader, MessageRecipientKeyWrap, RecipientKeyWrap,
};
use crate::household::tables::{BoxCapabilitiesSetting, BoxCapability, DEFAULT_ENABLED_APPS};
use crate::family::tables::{HouseholdMemberRole, MembershipKind};
use crate::visibility::tables::{VisibilityLevel, VisibilitySettingRow};
use crate::messages::tables::message_store_compute_digest;
use crate::devices::tables::DeviceStatus;
use crate::enroll::tables::{EnrollMemberRole, PairingApproval, PairingCompleteOutcome};
use crate::monitoring::tables::MonitoringSetting;
use crate::neighborhood::tables::{ClanConfig, NeighborhoodFamilyRoster};
use crate::store::peers::{NodeRecord, NodeTrustEntry};
use crate::store::permissions::{
    CONDITION_ALWAYS, CONDITION_TIME_RESTRICTED, PERMISSION_FORWARD_MESSAGE,
    PERMISSION_READ_MESSAGE, PERMISSION_SEND_MESSAGE, PermissionScope,
};
use crate::sync::tables::RosterUserRow;

fn test_store() -> Store {
    let store = Store::open_in_memory().expect("open in-memory");
    store.init_schema().expect("init schema");
    store
}

// --- lock_store: a panic while holding the store never wedges it ---

fn lock_probe_store() -> (std::sync::Arc<std::sync::Mutex<Store>>, std::path::PathBuf) {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let path = std::env::temp_dir()
        .join(format!("tinyweb-lockstore-{}-{nanos}.db", std::process::id()));
    let store = Store::open(&path).expect("open");
    store
        .connection()
        .execute_batch("CREATE TABLE lock_probe (v INTEGER NOT NULL)")
        .expect("probe table");
    (std::sync::Arc::new(std::sync::Mutex::new(store)), path)
}

fn probe_values_on_disk(path: &std::path::Path) -> Vec<i64> {
    // A separate connection sees only committed rows.
    let other = Store::open(path).expect("reopen");
    let mut stmt = other
        .connection()
        .prepare("SELECT v FROM lock_probe ORDER BY v")
        .unwrap();
    stmt.query_map([], |r| r.get(0)).unwrap().map(|v| v.unwrap()).collect()
}

/// Panic on another thread while holding the store lock.
fn panic_while_holding(
    store: &std::sync::Arc<std::sync::Mutex<Store>>,
    during: impl FnOnce(&Store) + Send + 'static,
) {
    let held = store.clone();
    let result = std::thread::spawn(move || {
        let guard = held.lock().unwrap();
        during(&guard);
        panic!("simulated handler panic while holding the store lock");
    })
    .join();
    assert!(result.is_err(), "the holder thread panicked");
    assert!(store.is_poisoned(), "the panic poisoned the store lock");
}

#[test]
fn lock_store_recovers_after_a_panic_while_held() {
    let (store, path) = lock_probe_store();
    panic_while_holding(&store, |_| {});
    {
        let guard = lock_store(&store);
        guard
            .connection()
            .execute("INSERT INTO lock_probe (v) VALUES (1)", [])
            .expect("store usable after recovery");
    }
    assert!(!store.is_poisoned(), "recovery clears the poison");
    assert!(store.lock().is_ok(), "plain locking works again too");
    assert_eq!(probe_values_on_disk(&path), vec![1]);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn lock_store_rolls_back_a_write_left_open_by_the_panic() {
    let (store, path) = lock_probe_store();
    {
        let guard = lock_store(&store);
        guard
            .connection()
            .execute("INSERT INTO lock_probe (v) VALUES (1)", [])
            .unwrap();
    }
    // The manual-BEGIN shape some store writes use: the panic
    // lands after BEGIN and an insert, before COMMIT.
    panic_while_holding(&store, |s| {
        s.connection().execute_batch("BEGIN IMMEDIATE").unwrap();
        s.connection()
            .execute("INSERT INTO lock_probe (v) VALUES (2)", [])
            .unwrap();
    });
    {
        let guard = lock_store(&store);
        assert!(
            guard.connection().is_autocommit(),
            "recovery left no transaction open"
        );
        guard
            .connection()
            .execute("INSERT INTO lock_probe (v) VALUES (3)", [])
            .expect("later write works");
    }
    // 2 was never committed and is gone; 3 is committed, not
    // swallowed into the abandoned transaction.
    assert_eq!(probe_values_on_disk(&path), vec![1, 3]);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn lock_store_site_recovers_too() {
    let (store, path) = lock_probe_store();
    panic_while_holding(&store, |_| {});
    {
        let guard = crate::mutex_hold::lock_store_site(&store, "test");
        guard
            .connection()
            .execute("INSERT INTO lock_probe (v) VALUES (5)", [])
            .expect("site-tagged lock recovers");
    }
    assert!(!store.is_poisoned());
    assert_eq!(probe_values_on_disk(&path), vec![5]);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn clan_config_parse_rejects_malformed_founder_hex_without_panicking() {
    // B3: `neighborhood_founder_pubkey` arrives from a paired
    // peer's signed roster snapshot (`ClanConfig::from_json_value`
    // in sync), so a crafted value must fail closed to `None`,
    // never panic the sync round and never be accepted under a
    // looser rule than the byte-wise decoders it replaced.
    let clan_with_founder = |founder: &str| {
        serde_json::json!({
            "neighborhood_name": "Maple Clan",
            "neighborhood_founder_pubkey": founder,
            "household_id": "household-1",
            "founding_household_name": "Founding Household",
            "founded_at": 1_700_000_000u64,
            "signature": ""
        })
    };
    // Valid lowercase and uppercase hex still parse.
    assert_eq!(
        ClanConfig::from_json_value(&clan_with_founder(&"ab".repeat(32))),
        Some(ClanConfig {
            neighborhood_name: "Maple Clan".to_string(),
            neighborhood_founder_pubkey: [0xab; PUBKEY_SIZE],
            household_id: "household-1".to_string(),
            founding_household_name: "Founding Household".to_string(),
            founded_at: 1_700_000_000,
            signature: Vec::new(),
        })
    );
    assert_eq!(
        ClanConfig::from_json_value(&clan_with_founder(&"AB".repeat(32)))
            .map(|c| c.neighborhood_founder_pubkey),
        Some([0xab; PUBKEY_SIZE])
    );
    // 64-byte non-ASCII founder strings (€ is 3 bytes): the old
    // string-slicing decoder panicked on these char boundaries.
    for founder in [
        format!("€{}", "a".repeat(61)),
        format!("{}€", "a".repeat(61)),
        format!("{}€{}", "a".repeat(30), "b".repeat(31)),
    ] {
        assert_eq!(
            founder.len(),
            PUBKEY_SIZE * 2,
            "fixture must be 64 bytes: {founder:?}"
        );
        assert_eq!(
            hex_text_to_pubkey(&founder),
            None,
            "helper must not panic/accept: {founder:?}"
        );
        assert_eq!(
            ClanConfig::from_json_value(&clan_with_founder(&founder)),
            None,
            "clan parse must fail closed: {founder:?}"
        );
    }
    // `+f` pairs: `u8::from_str_radix` accepts a leading `+`;
    // strict hex decoding must reject them.
    let plus = "+f".repeat(32);
    assert_eq!(hex_text_to_pubkey(&plus), None);
    assert_eq!(ClanConfig::from_json_value(&clan_with_founder(&plus)), None);
    // Other malformed shapes fail closed at the same owner.
    for founder in ["".to_string(), "ab".repeat(31), "ab".repeat(33), "zz".repeat(32)] {
        assert_eq!(hex_text_to_pubkey(&founder), None, "{founder:?}");
        assert_eq!(
            ClanConfig::from_json_value(&clan_with_founder(&founder)),
            None,
            "{founder:?}"
        );
    }
    assert_eq!(hex_text_to_pubkey(&"ab".repeat(32)), Some([0xab; PUBKEY_SIZE]));
}

#[test]
fn clan_config_json_round_trips_through_the_one_serializer_and_parser() {
    // `to_json_value` (the sole serializer) and
    // `from_json_value`/`from_json_str` (the sole parse) are
    // exact inverses over the typed record: what
    // `clan_config_set` stores is what `clan_config_get`,
    // sync emission, and the founding responses all read.
    let config = ClanConfig {
        neighborhood_name: "Maple Clan".to_string(),
        neighborhood_founder_pubkey: [0xab; PUBKEY_SIZE],
        household_id: "household-1".to_string(),
        founding_household_name: "Founding Household".to_string(),
        founded_at: 1_700_000_000,
        signature: vec![7u8; 64],
    };
    let value = config.to_json_value();
    assert_eq!(ClanConfig::from_json_value(&value), Some(config.clone()));
    assert_eq!(
        ClanConfig::from_json_str(&value.to_string()),
        Some(config.clone())
    );
    // The stored row round-trips through the typed writer/reader.
    let store = test_store();
    assert_eq!(store.clan_config_get(), None);
    store.clan_config_set(&config).unwrap();
    assert_eq!(store.clan_config_get(), Some(config.clone()));
    store.clan_config_clear().unwrap();
    assert_eq!(store.clan_config_get(), None);
}

fn make_message(sender: &[u8; 32], recipient: &[u8; 32], timestamp: u64) -> Message {
    Message {
        header: Some(MessageHeader {
            version: 1,
            timestamp,
            sender_pubkey: sender.to_vec(),
            recipients_pubkey: vec![recipient.to_vec()],
            group_id: Vec::new(),
        }),
        payload_nonce: vec![0x01; 24],
        ephemeral_pubkey: vec![0x02; 32],
        payload_ciphertext: vec![0x03; 16],
        keywraps: vec![MessageRecipientKeyWrap {
            recipient_pubkey: recipient.to_vec(),
            key_nonce: vec![0x04; 24],
            wrapped_key: vec![0x05; 32],
        }],
        signature: vec![0x06; 64],
        session_id: Vec::new(),
        message_index: 0,
    }
}

fn make_envelope(sender: &[u8; 32], recipient: &[u8; 32], timestamp: u64) -> Envelope {
    Envelope {
        header: Some(EnvelopeHeader {
            version: 1,
            content_type: 100,
            schema_version: 1,
            timestamp,
            sender_pubkey: sender.to_vec(),
            recipients_pubkey: vec![recipient.to_vec()],
            group_id: Vec::new(),
        }),
        payload_nonce: vec![0x01; 24],
        ephemeral_pubkey: vec![0x02; 32],
        payload_ciphertext: vec![0x03; 16],
        keywraps: vec![RecipientKeyWrap {
            recipient_pubkey: recipient.to_vec(),
            key_nonce: vec![0x04; 24],
            wrapped_key: vec![0x05; 32],
        }],
        signature: vec![0x06; 64],
    }
}

fn make_client_request(sender: &[u8; 32], recipient: &[u8; 32], timestamp: u64) -> ClientRequest {
    ClientRequest {
        header: Some(ClientRequestHeader {
            version: 1,
            content_type: CONTENT_LOCATION_UPDATE,
            schema_version: 1,
            timestamp,
            sender_pubkey: sender.to_vec(),
            recipients_pubkey: vec![recipient.to_vec()],
            group_id: Vec::new(),
        }),
        payload_nonce: vec![0x01; 24],
        ephemeral_pubkey: vec![0x02; 32],
        payload_ciphertext: vec![0x03; 16],
        keywraps: vec![ClientRequestKeyWrap {
            recipient_pubkey: recipient.to_vec(),
            key_nonce: vec![0x04; 24],
            wrapped_key: vec![0x05; 32],
        }],
        signature: vec![0x06; 64],
    }
}

fn table_exists(store: &Store, name: &str) -> bool {
    let mut stmt = store
        .connection()
        .prepare("SELECT name FROM sqlite_master WHERE type='table' AND name=?")
        .unwrap();
    let mut rows = stmt.query(params![name]).unwrap();
    rows.next().unwrap().is_some()
}

#[test]
fn sha256_known_vectors() {
    // FIPS 180-4 examples.
    assert_eq!(
        hex_encode_for_test(&sha256(b"")),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        hex_encode_for_test(&sha256(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

fn hex_encode_for_test(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn old_shaped_db_self_heals_on_init_schema() {
    // Minimal old-shaped DB: a `users` table with none of the
    // later columns, and no household_config / nodes / etc.
    let store = Store::open_in_memory().unwrap();
    store
        .connection()
        .execute_batch(
            "CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, pubkey TEXT NOT NULL UNIQUE, username TEXT NOT NULL, is_active INTEGER DEFAULT 1, created_at INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL DEFAULT 0);\
             INSERT INTO users (pubkey, username, is_active) VALUES ('aa', 'Old', 1);",
        )
        .unwrap();
    assert!(!table_exists(&store, "household_config"));
    store.init_schema().unwrap();
    store.init_schema().unwrap(); // idempotent
    assert!(table_exists(&store, "household_config"));
    assert!(table_exists(&store, "nodes"));
    assert!(table_exists(&store, "box_pair_requests"));
    assert!(table_exists(&store, "devices"));
    // Accessors that hard-failed with "no such table" on the Pi.
    let apps = store.household_enabled_apps().unwrap();
    assert!(!apps.is_empty());
    store
        .household_set_enabled_apps(&apps, &[0xAA; 32], 100)
        .unwrap();
    assert_eq!(store.household_enabled_apps().unwrap(), apps);
    assert_eq!(store.user_count().unwrap(), 1);
    assert!(store.nodes_get_by_id("nope").unwrap().is_none());
    let digests = store.gossip_store_envelope_digests().unwrap();
    assert!(digests.is_empty());
}

#[test]
fn membership_storage_failure_is_not_not_a_member() {
    // CS-4 taxonomy: a backend failure surfaces as its own
    // error (Error::Sqlite), never as genuine absence.
    let home = Store::open_in_memory().unwrap();
    home.init_schema().unwrap();
    home.connection().execute_batch("DROP TABLE users;").unwrap();
    let key = [0xAAu8; PUBKEY_SIZE];
    assert!(
        matches!(home.user_exists(&key), Err(Error::Sqlite(_))),
        "home storage failure must be Err(Sqlite), not Ok(false)"
    );
    assert!(matches!(
        home.membership().is_member_or_guest(&key, 100),
        Err(Error::Sqlite(_))
    ));
    assert!(
        matches!(home.check_actor(&key, &key, 100), Err(Error::Sqlite(_))),
        "check_actor must not report a storage failure as not registered"
    );
    assert!(matches!(
        home.check_actor_member(&key),
        Err(Error::Sqlite(_))
    ));

    let mut hood = Store::open_in_memory().unwrap();
    hood.init_schema().unwrap();
    hood.set_dataset_kind(DatasetKind::Neighborhood);
    // Replace the members table with an incompatible view so
    // the self-healing init cannot recreate it.
    hood.connection()
        .execute_batch(
            "DROP TABLE neighborhood_members;\
             CREATE VIEW neighborhood_members AS SELECT 1 AS x;",
        )
        .unwrap();
    assert!(
        matches!(hood.hood_member_role(&key), Err(Error::Sqlite(_))),
        "hood storage failure must be Err(Sqlite), not Ok(None)"
    );
    assert!(matches!(
        hood.hood_family_member_authorized(&key),
        Err(Error::Sqlite(_))
    ));
    assert!(matches!(
        hood.membership().is_member_or_guest(&key, 100),
        Err(Error::Sqlite(_))
    ));
    assert!(matches!(
        hood.check_actor(&key, &key, 100),
        Err(Error::Sqlite(_))
    ));
}

#[test]
fn config_read_failure_fails_closed_not_unrestricted() {
    // CS-4 taxonomy: malformed stored config is Err, never the
    // unrestricted defaults. Only an absent row (no config ever
    // published) reads as the defaults.
    let store = Store::open_in_memory().unwrap();
    store.init_schema().unwrap();
    let defaults: Vec<String> =
        DEFAULT_ENABLED_APPS.iter().map(|s| s.to_string()).collect();
    assert_eq!(store.household_enabled_apps().unwrap(), defaults);
    store
        .connection()
        .execute(
            "INSERT INTO household_config (key, value, updated_by, updated_at) VALUES ('enabled_apps', 'not [[json', NULL, 0)",
            [],
        )
        .unwrap();
    match store.household_enabled_apps() {
        Err(Error::InvalidArgument(m)) => {
            assert!(m.contains("does not parse"), "unexpected message: {m}");
        }
        other => panic!("malformed enabled_apps must fail closed with Err, got {other:?}"),
    }

    // Malformed clan config attests no founder (restrictive):
    // with no members or rosters, the role read is genuine None.
    let mut hood = Store::open_in_memory().unwrap();
    hood.init_schema().unwrap();
    hood.set_dataset_kind(DatasetKind::Neighborhood);
    // Corruption injection (disk-state simulation, not a
    // production writer): the raw clan writer is retired, so
    // plant the malformed blob with direct SQL.
    hood.connection()
        .execute(
            "INSERT INTO household_config (key, value, updated_by, updated_at) VALUES ('clan_config', 'not json', NULL, 0)",
            [],
        )
        .unwrap();
    assert_eq!(
        hood.hood_member_role(&[0xBB; PUBKEY_SIZE]).unwrap(),
        None,
        "malformed clan config must grant no role"
    );
}

#[test]
fn genuine_not_a_member_stays_not_a_member() {
    // CS-4 taxonomy: on a healthy store, absence is absence.
    let store = Store::open_in_memory().unwrap();
    store.init_schema().unwrap();
    let alice = [0xA1u8; PUBKEY_SIZE];
    store.user_register(&alice, "alice").unwrap();
    let mallory = [0xCDu8; PUBKEY_SIZE];
    assert_eq!(store.user_exists(&alice).unwrap(), true);
    assert_eq!(store.user_exists(&mallory).unwrap(), false);
    assert_eq!(store.membership().is_member_or_guest(&mallory, 100).unwrap(), false);
    match store.check_actor(&mallory, &mallory, 100) {
        Err(Error::InvalidArgument(m)) => {
            assert!(m.contains("is not registered"), "unexpected message: {m}");
        }
        other => panic!("genuine absence must stay not-registered, got {other:?}"),
    }
    match store.check_actor_member(&mallory) {
        Err(Error::InvalidArgument(m)) => {
            assert!(m.contains("is not registered"), "unexpected message: {m}");
        }
        other => panic!("genuine absence must stay not-registered, got {other:?}"),
    }

    let mut hood = Store::open_in_memory().unwrap();
    hood.init_schema().unwrap();
    hood.set_dataset_kind(DatasetKind::Neighborhood);
    let founder = [0xF0u8; PUBKEY_SIZE];
    let nfounder = [0x1Fu8; PUBKEY_SIZE];
    hood.seed_active_member(&founder, "Household", &nfounder, 100);
    assert_eq!(
        hood.hood_member_role(&founder).unwrap(),
        Some(HouseholdMemberRole::Founder)
    );
    assert_eq!(hood.hood_family_member_authorized(&founder).unwrap(), true);
    assert_eq!(hood.hood_member_role(&mallory).unwrap(), None);
    assert_eq!(hood.hood_family_member_authorized(&mallory).unwrap(), false);
    assert_eq!(
        hood.hood_household_founder_for_member(&founder).unwrap(),
        Some(founder)
    );
    assert_eq!(hood.hood_household_founder_for_member(&mallory).unwrap(), None);
}

#[test]
fn is_parent_class_member_dataset_aware_founder_only_on_hood() {
    use ed25519_dalek::Signer as _;
    // Home dataset: household admins (founder/super_user) pass,
    // plain users and strangers do not.
    let home = Store::open_in_memory().unwrap();
    home.init_schema().unwrap();
    let founder = [0xF0u8; PUBKEY_SIZE];
    let super_user = [0xF2u8; PUBKEY_SIZE];
    let user = [0xF3u8; PUBKEY_SIZE];
    let stranger = [0xF4u8; PUBKEY_SIZE];
    home.user_register_with_role(&founder, "founder", HouseholdMemberRole::Founder)
        .unwrap();
    home.user_register_with_role(&super_user, "super", HouseholdMemberRole::SuperUser)
        .unwrap();
    home.user_register(&user, "user").unwrap();
    assert!(home.membership().is_parent_class(&founder).unwrap());
    assert!(home.membership().is_parent_class(&super_user).unwrap());
    assert!(!home.membership().is_parent_class(&user).unwrap());
    assert!(!home.membership().is_parent_class(&stranger).unwrap());

    // Hood dataset: only founders hold parent-class standing —
    // an ordinary roster member (hood role User) and a stranger
    // are refused. This is the intersection the converged
    // presence-challenge mint handler now relies on.
    let nf = ed25519_dalek::SigningKey::from_bytes(&[0x1F; 32]);
    let nf_pk = nf.verifying_key().to_bytes();
    let hf = ed25519_dalek::SigningKey::from_bytes(&[0xF0; 32]);
    let hf_pk = hf.verifying_key().to_bytes();
    let member_pk = ed25519_dalek::SigningKey::from_bytes(&[0xF1; 32])
        .verifying_key()
        .to_bytes();
    let mut hood = Store::open_in_memory().unwrap();
    hood.init_schema().unwrap();
    hood.set_dataset_kind(DatasetKind::Neighborhood);
    hood.seed_active_member(&hf_pk, "Household B", &nf_pk, 100);
    let roster_sig = hf
        .sign(&crate::identity::neighborhood_roster_digest(
            &hf_pk,
            &[hf_pk, member_pk],
            102,
        ))
        .to_bytes()
        .to_vec();
    hood.neighborhood_family_roster_set(&NeighborhoodFamilyRoster {
        household_founder_pubkey: hf_pk,
        member_pubkeys: vec![hf_pk, member_pk],
        updated_at: 102,
        signature: roster_sig,
    })
    .unwrap();
    assert_eq!(
        hood.hood_member_role(&member_pk).unwrap(),
        Some(HouseholdMemberRole::User)
    );
    assert!(hood.membership().is_parent_class(&hf_pk).unwrap());
    assert!(!hood.membership().is_parent_class(&member_pk).unwrap());
    assert!(!hood.membership().is_parent_class(&stranger).unwrap());
}

#[test]
fn hood_withdrawn_flag_gates_and_purge_predicate() {
    use ed25519_dalek::Signer as _;
    // Real keys: the signed-roster gate verifies under them.
    let nf = ed25519_dalek::SigningKey::from_bytes(&[0x1F; 32]);
    let nf_pk = nf.verifying_key().to_bytes();
    let hf = ed25519_dalek::SigningKey::from_bytes(&[0xF0; 32]);
    let hf_pk = hf.verifying_key().to_bytes();
    let member_pk = ed25519_dalek::SigningKey::from_bytes(&[0xF1; 32])
        .verifying_key()
        .to_bytes();
    let mut hood = Store::open_in_memory().unwrap();
    hood.init_schema().unwrap();
    hood.set_dataset_kind(DatasetKind::Neighborhood);
    // Clan names nf as neighborhood founder.
    hood.clan_config_set(&ClanConfig {
        neighborhood_name: "Maple Clan".to_string(),
        neighborhood_founder_pubkey: nf_pk,
        household_id: hex_encode_pubkey(&nf_pk),
        founding_household_name: "Founding Household".to_string(),
        founded_at: 90,
        signature: vec![1u8; 64],
    })
    .unwrap();
    hood.seed_active_member(&hf_pk, "Household B", &nf_pk, 100);
    let roster_sig = hf
        .sign(&crate::identity::neighborhood_roster_digest(
            &hf_pk,
            &[hf_pk, member_pk],
            102,
        ))
        .to_bytes()
        .to_vec();
    let signed_roster = NeighborhoodFamilyRoster {
        household_founder_pubkey: hf_pk,
        member_pubkeys: vec![hf_pk, member_pk],
        updated_at: 102,
        signature: roster_sig,
    };
    hood.neighborhood_family_roster_set(&signed_roster).unwrap();
    assert_eq!(hood.hood_member_role(&hf_pk).unwrap(), Some(HouseholdMemberRole::Founder));
    assert_eq!(hood.hood_member_role(&member_pk).unwrap(), Some(HouseholdMemberRole::User));
    // Self-withdrawal lands through the single tombstone
    // writer: member row flagged withdrawn, roster copy
    // deleted by the same gate.
    let mut tomb = hood.neighborhood_member_get(&hf_pk).unwrap().unwrap();
    tomb.status = "withdrawn".to_string();
    tomb.removed_at = Some(110);
    tomb.removed_signature = vec![2u8; 64];
    assert!(hood.neighborhood_household_remove_safe(&tomb).unwrap().member_tombstoned);
    assert!(hood.hood_withdrawn_household_founder(&hf_pk).unwrap());
    assert!(!hood.hood_withdrawn_household_founder(&nf_pk).unwrap());
    // Withdrawn grants no access — even if a stale signed
    // roster copy re-lands after the tombstone, both roster
    // gates refuse the founder and its roster member.
    hood.neighborhood_family_roster_set(&signed_roster).unwrap();
    assert!(!hood.hood_replicated_household_founder_authorized(&hf_pk).unwrap());
    assert_eq!(hood.hood_member_role(&hf_pk).unwrap(), None);
    assert_eq!(hood.hood_member_role(&member_pk).unwrap(), None);
    assert!(!hood.hood_family_member_authorized(&hf_pk).unwrap());
    // Purge predicate: local self-withdrawal never purges.
    assert_eq!(hood.hood_purge_due(&[hf_pk]).unwrap(), None);
    // Clan-founder path: nf's own household row withdrawn
    // refuses nf too, despite the clan config naming it.
    hood.seed_active_member(&nf_pk, "Founding Household", &nf_pk, 100);
    assert_eq!(hood.hood_member_role(&nf_pk).unwrap(), Some(HouseholdMemberRole::Founder));
    let mut ftomb = hood.neighborhood_member_get(&nf_pk).unwrap().unwrap();
    ftomb.status = "withdrawn".to_string();
    ftomb.removed_at = Some(115);
    assert!(hood.neighborhood_household_remove_safe(&ftomb).unwrap().member_tombstoned);
    assert_eq!(hood.hood_member_role(&nf_pk).unwrap(), None);
    // Founder tombstoned on a non-founder box purges; on the
    // founder's own box the self-withdrawal keeps the copy.
    assert_eq!(hood.hood_purge_due(&[hf_pk]).unwrap(), Some(115));
    assert_eq!(hood.hood_purge_due(&[nf_pk]).unwrap(), None);
    // Removal of the local household purges (untouched path).
    let mut rtomb = hood.neighborhood_member_get(&hf_pk).unwrap().unwrap();
    rtomb.status = "removed".to_string();
    rtomb.removed_at = Some(120);
    // Newer tombstone over an already-tombstoned row lands
    // (member_tombstoned stays false: that flag means the
    // row was live/absent before the call).
    hood.neighborhood_household_remove_safe(&rtomb).unwrap();
    assert_eq!(
        hood.neighborhood_member_get(&hf_pk).unwrap().unwrap().status,
        "removed"
    );
    assert_eq!(hood.hood_purge_due(&[hf_pk]).unwrap(), Some(120));
    assert!(!hood.hood_withdrawn_household_founder(&hf_pk).unwrap());
}

#[test]
fn b1_touched_reads_storage_failure_is_err_not_absent() {
    // B1 taxonomy at the Store owner: every read a handler
    // gate touches surfaces a backend failure as
    // Err(Error::Sqlite), never as the genuine-absent value
    // (User/false/empty/None) an `unwrap_or` would collapse
    // it into. Each table is replaced by an incompatible
    // view on a fresh store so the self-healing init cannot
    // recreate it (the hood-members pattern above).
    fn broken_store(table: &str) -> Store {
        let store = Store::open_in_memory().unwrap();
        store.init_schema().unwrap();
        store
            .connection()
            .execute_batch(&format!(
                "DROP TABLE {table}; CREATE VIEW {table} AS SELECT 1 AS x;"
            ))
            .unwrap();
        store
    }
    let key = [0xAAu8; PUBKEY_SIZE];
    // Genuine absence on a healthy store first (the Ok side
    // of every gate this test breaks).
    let healthy = Store::open_in_memory().unwrap();
    healthy.init_schema().unwrap();
    assert_eq!(healthy.member_role_get(&key).unwrap(), HouseholdMemberRole::User);
    assert_eq!(healthy.remote_add_enabled().unwrap(), false);
    assert!(healthy.device_list(&key).unwrap().is_empty());
    assert_eq!(healthy.device_is_trusted(&key, &key, 100).unwrap(), false);
    assert!(healthy.parents_of(&key).unwrap().is_empty());
    assert_eq!(healthy.visibility_effective_get(&key).unwrap(), VisibilityLevel::None);
    assert_eq!(healthy.message_store_has_seen(&[7u8; 32]).unwrap(), false);
    // Storage failure on each touched read.
    assert!(
        matches!(broken_store("users").member_role_get(&key), Err(Error::Sqlite(_))),
        "member_role_get storage failure must be Err, not Ok(User)"
    );
    assert!(
        matches!(broken_store("household_config").remote_add_enabled(), Err(Error::Sqlite(_))),
        "remote_add_enabled storage failure must be Err, not Ok(false)"
    );
    let devices_down = broken_store("devices");
    assert!(
        matches!(devices_down.device_list(&key), Err(Error::Sqlite(_))),
        "device_list storage failure must be Err, not Ok(empty)"
    );
    assert!(
        matches!(devices_down.device_is_trusted(&key, &key, 100), Err(Error::Sqlite(_))),
        "device_is_trusted storage failure must be Err, not Ok(false)"
    );
    assert!(
        matches!(broken_store("parent_links").parents_of(&key), Err(Error::Sqlite(_))),
        "parents_of storage failure must be Err, not Ok(empty)"
    );
    // visibility_effective_get reads the settings table only
    // past the master monitoring switch, so switch it on
    // before breaking the table.
    let visibility_down = broken_store("visibility_settings");
    visibility_down.monitoring_set(true, &key, 100).unwrap();
    assert!(visibility_down.monitoring_enabled().unwrap());
    assert!(
        matches!(visibility_down.visibility_effective_get(&key), Err(Error::Sqlite(_))),
        "visibility_effective_get storage failure must be Err, not Ok(None)"
    );
    assert!(
        matches!(broken_store("gossip_seen").message_store_has_seen(&[7u8; 32]), Err(Error::Sqlite(_))),
        "message_store_has_seen storage failure must be Err, not Ok(false)"
    );
}

#[test]
fn box_capabilities_default_empty_and_round_trip() {
    let store = Store::open_in_memory().unwrap();
    store.init_schema().unwrap();
    // (b) capabilities default to empty.
    assert!(store.household_box_capabilities().unwrap().is_empty());
    let mut caps = std::collections::BTreeMap::new();
    caps.insert(
        hex_encode_pubkey(&[0xAA; 32]),
        BoxCapability { key_holder: true, reader_pubkey: None },
    );
    caps.insert(
        hex_encode_pubkey(&[0xBB; 32]),
        BoxCapability { key_holder: false, reader_pubkey: None },
    );
    store
        .household_set_box_capabilities(&caps, &[0xAA; 32], 100)
        .unwrap();
    assert_eq!(store.household_box_capabilities().unwrap(), caps);
    // Stored value is the documented JSON object shape.
    let raw: String = store
        .connection()
        .query_row(
            "SELECT value FROM household_config WHERE key = 'box_capabilities'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let stored: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(
        stored[hex_encode_pubkey(&[0xAA; 32])]["key_holder"],
        serde_json::json!(true)
    );
    // A non-hex key is refused at the store layer too.
    let mut bad = std::collections::BTreeMap::new();
    bad.insert("not-hex".to_string(), BoxCapability { key_holder: true, reader_pubkey: None });
    assert!(store
        .household_set_box_capabilities(&bad, &[0xAA; 32], 101)
        .is_err());
}

#[test]
fn box_capabilities_reader_preserved_and_sync_founder_newest_wins() {
    let store = Store::open_in_memory().unwrap();
    store.init_schema().unwrap();
    let founder = [0xF1u8; 32];
    let other = [0xF2u8; 32];
    let node = [0xAAu8; 32];
    let reader = [0xCCu8; 32];
    store.user_register_with_role(&founder, "Founder", HouseholdMemberRole::Founder).unwrap();
    store.household_record_own_reader_pubkey(&node, &reader, 100).unwrap();
    let mut caps = std::collections::BTreeMap::new();
    caps.insert(hex_encode_pubkey(&node), BoxCapability { key_holder: true, reader_pubkey: None });
    store.household_set_box_capabilities(&caps, &founder, 100).unwrap();
    assert_eq!(store.household_box_reader_pubkeys().unwrap(), vec![reader]);
    // Non-founder sync refused; older founder refused; newer applies.
    let mut incoming_caps = std::collections::BTreeMap::new();
    incoming_caps.insert(hex_encode_pubkey(&node), BoxCapability { key_holder: false, reader_pubkey: None });
    assert!(!store.roster_merge_box_capabilities(&BoxCapabilitiesSetting { caps: incoming_caps.clone(), updated_by: Some(other), updated_at: 200 }).unwrap());
    assert!(store.household_box_reader_pubkeys().unwrap() == vec![reader]);
    assert!(!store.roster_merge_box_capabilities(&BoxCapabilitiesSetting { caps: incoming_caps.clone(), updated_by: Some(founder), updated_at: 50 }).unwrap());
    assert!(store.roster_merge_box_capabilities(&BoxCapabilitiesSetting { caps: incoming_caps, updated_by: Some(founder), updated_at: 300 }).unwrap());
    // key_holder now false; local reader survived (incoming had none).
    assert!(store.household_box_reader_pubkeys().unwrap().is_empty());
    assert_eq!(store.household_box_capabilities().unwrap()[&hex_encode_pubkey(&node)].reader_pubkey, Some(reader));
}

#[test]
fn nodes_insert_and_get() {
    let store = test_store();
    let node = NodeRecord {
        node_id: "node1".to_string(),
        node_name: "Node One".to_string(),
        hostname: "host1".to_string(),
        gossip_port: 9000,
        api_port: 8000,
        discovery_mode: "static".to_string(),
        hostname_prefix: String::new(),
        dns_domain: String::new(),
    };
    store.nodes_insert_or_update(&node).unwrap();
    let got = store.nodes_get_by_id("node1").unwrap().expect("node found");
    assert_eq!(got, node);
    assert!(store.nodes_get_by_id("missing").unwrap().is_none());
    let mut updated = node.clone();
    updated.api_port = 8001;
    store.nodes_insert_or_update(&updated).unwrap();
    assert_eq!(
        store.nodes_get_by_id("node1").unwrap().unwrap().api_port,
        8001
    );
}
#[test]
fn message_insert_recent_and_conversation() {
    let mut store = test_store();
    let alice = [0x11u8; 32];
    let bob = [0x22u8; 32];
    let carol = [0x33u8; 32];
    store
        .message_store_save(&make_message(&alice, &bob, 100), 9_999_999_999)
        .unwrap();
    store
        .message_store_save(&make_message(&bob, &alice, 200), 9_999_999_999)
        .unwrap();
    store
        .message_store_save(&make_message(&alice, &carol, 300), 9_999_999_999)
        .unwrap();

    // Recent for bob: the two alice<->bob messages, newest first.
    let recent = store.message_store_fetch_recent(&bob, 10).unwrap();
    assert_eq!(recent.len(), 2);
    assert_eq!(recent[0].header.as_ref().unwrap().timestamp, 200);
    assert_eq!(recent[1].header.as_ref().unwrap().timestamp, 100);
    assert_eq!(
        recent[1].header.as_ref().unwrap().sender_pubkey,
        alice.to_vec()
    );
    assert_eq!(
        recent[1].header.as_ref().unwrap().recipients_pubkey,
        vec![bob.to_vec()]
    );
    assert_eq!(recent[1].keywraps.len(), 1);

    // Conversation alice<->bob excludes the carol message.
    let conv = store
        .message_store_fetch_conversation(&alice, &bob, 10)
        .unwrap();
    assert_eq!(conv.len(), 2);
    // Limit is honored.
    assert_eq!(
        store
            .message_store_fetch_conversation(&alice, &bob, 1)
            .unwrap()
            .len(),
        1
    );

    // Conversation partner list for alice: bob and carol.
    let list = store.message_store_fetch_conversations(&alice, 10).unwrap();
    assert_eq!(list.total_count, 2);
    assert_eq!(list.conversations.len(), 2);
    assert_eq!(list.conversations[0].partner_pubkey, carol.to_vec());
    assert_eq!(list.conversations[0].last_message_timestamp, 300);

    // Invalid messages are rejected (bad nonce length, no header).
    let mut bad = make_message(&alice, &bob, 400);
    bad.payload_nonce = vec![0u8; 10];
    assert!(store.message_store_save(&bad, 9_999_999_999).is_err());
    let mut no_header = make_message(&alice, &bob, 400);
    no_header.header = None;
    assert!(store.message_store_save(&no_header, 9_999_999_999).is_err());
    // Failed saves stored nothing new.
    assert_eq!(store.message_store_fetch_recent(&bob, 10).unwrap().len(), 2);
}

fn signed_multi_recipient_message(recipients: &[[u8; 32]]) -> Message {
    use ed25519_dalek::{Signer, SigningKey};
    let key = SigningKey::from_bytes(&[7u8; 32]);
    let sender = key.verifying_key().to_bytes();
    let mut msg = Message {
        header: Some(MessageHeader {
            version: 1,
            timestamp: now_epoch(),
            sender_pubkey: sender.to_vec(),
            recipients_pubkey: recipients.iter().map(|r| r.to_vec()).collect(),
            group_id: Vec::new(),
        }),
        payload_nonce: vec![0x01; 24],
        ephemeral_pubkey: vec![0x02; 32],
        payload_ciphertext: vec![0x03; 16],
        keywraps: recipients
            .iter()
            .map(|r| MessageRecipientKeyWrap {
                recipient_pubkey: r.to_vec(),
                key_nonce: vec![0x04; 24],
                wrapped_key: vec![0x05; 32],
            })
            .collect(),
        signature: Vec::new(),
        session_id: Vec::new(),
        message_index: 0,
    };
    let digest = crate::validation::compute_message_signing_digest(&msg).unwrap();
    msg.signature = key.sign(&digest).to_bytes().to_vec();
    msg
}

#[test]
fn message_recipient_order_preserved_through_store() {
    let low = [0x01u8; 32];
    let high = [0xFFu8; 32];
    // Signed order [high, low] is NOT pubkey-sorted; sorted
    // control is [low, high].
    for recipients in [[high, low], [low, high]] {
        let mut store = test_store();
        let msg = signed_multi_recipient_message(&recipients);
        store.message_store_save(&msg, 9_999_999_999).unwrap();
        let all = store.message_store_all_messages().unwrap();
        let reloaded = all
            .iter()
            .find(|m| m.encode_to_vec().len() == msg.encode_to_vec().len()
                && m.header.as_ref().unwrap().timestamp
                    == msg.header.as_ref().unwrap().timestamp)
            .expect("reloaded message");
        assert_eq!(reloaded.encode_to_vec(), msg.encode_to_vec());
        assert_eq!(
            reloaded.header.as_ref().unwrap().recipients_pubkey,
            recipients.iter().map(|r| r.to_vec()).collect::<Vec<_>>()
        );
        assert_eq!(
            reloaded.keywraps.iter().map(|w| w.recipient_pubkey.clone()).collect::<Vec<_>>(),
            reloaded.header.as_ref().unwrap().recipients_pubkey
        );
        assert_eq!(
            crate::validation::message_validate_stored(reloaded),
            Ok(())
        );
        // Other reconstruction paths share reconstruct_message.
        let recent = store
            .message_store_fetch_recent(&high, 10)
            .unwrap();
        assert!(recent.iter().any(|m| m.encode_to_vec() == msg.encode_to_vec()));
        let conv = store
            .message_store_fetch_conversation(
                &msg.header.as_ref().unwrap().sender_pubkey.clone().try_into().unwrap(),
                &high,
                10,
            )
            .unwrap();
        assert!(conv.iter().any(|m| m.encode_to_vec() == msg.encode_to_vec()));
    }
}

#[test]
fn message_recipient_legacy_null_ord_healed_to_rowid_order() {
    // Rows NULLed back to the legacy shape are healed by the
    // upgrade: their rowid order
    // is the insertion (signed) order, not pubkey order.
    let mut store = test_store();
    let low = [0x01u8; 32];
    let high = [0xFFu8; 32];
    let msg = signed_multi_recipient_message(&[high, low]);
    store.message_store_save(&msg, 9_999_999_999).unwrap();
    store
        .connection()
        .execute("UPDATE message_recipients SET ord = NULL", [])
        .unwrap();
    store.upgrade_from_start();
    let all = store.message_store_all_messages().unwrap();
    assert_eq!(all.len(), 1);
    assert_eq!(
        all[0].header.as_ref().unwrap().recipients_pubkey,
        vec![high.to_vec(), low.to_vec()]
    );
    assert_eq!(
        crate::validation::message_validate_stored(&all[0]),
        Ok(())
    );
}

#[test]
fn message_recipient_legacy_rows_backfilled_from_rowid_order_on_reopen() {
    fn ord_snapshot(store: &Store) -> Vec<(Vec<u8>, Option<i64>)> {
        let mut stmt = store
            .connection()
            .prepare(
                "SELECT recipient_pubkey, ord FROM message_recipients ORDER BY rowid",
            )
            .unwrap();
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, Option<i64>>(1)?,
                ))
            })
            .unwrap();
        rows.collect::<std::result::Result<Vec<_>, _>>().unwrap()
    }

    let path = std::env::temp_dir().join(format!(
        "tinyweb_store_recipient_backfill_test_{}_{}.db",
        std::process::id(),
        now_epoch()
    ));
    let _ = std::fs::remove_file(&path);
    let low = [0x01u8; 32];
    let high = [0xFFu8; 32];
    // Signed order [high, low] is NOT pubkey-sorted.
    let msg = signed_multi_recipient_message(&[high, low]);
    let header = msg.header.as_ref().unwrap().clone();
    // Legacy shape: message_recipients without `ord`, rows
    // inserted in signed header order (the old save path's
    // rowid order), exactly as a pre-fix store holds them.
    {
        let store = Store::open(&path).unwrap();
        store
            .connection()
            .execute_batch(
                "CREATE TABLE user_messages (id INTEGER PRIMARY KEY AUTOINCREMENT,version INTEGER NOT NULL,timestamp INTEGER NOT NULL,sender_pubkey BLOB NOT NULL,recipient_pubkey BLOB NOT NULL,group_id BLOB,payload_nonce BLOB NOT NULL,ephemeral_pubkey BLOB NOT NULL,encrypted_payload BLOB NOT NULL,signature BLOB NOT NULL,expires_at INTEGER NOT NULL,created_at INTEGER NOT NULL DEFAULT (strftime('%s','now')));\
                 CREATE TABLE message_recipients (message_id INTEGER NOT NULL,recipient_pubkey BLOB NOT NULL,key_nonce BLOB NOT NULL,wrapped_key BLOB NOT NULL,PRIMARY KEY (message_id, recipient_pubkey),FOREIGN KEY (message_id) REFERENCES user_messages(id) ON DELETE CASCADE);",
            )
            .unwrap();
        store
            .connection()
            .execute(
                "INSERT INTO user_messages(version, timestamp, sender_pubkey, recipient_pubkey, group_id, payload_nonce, ephemeral_pubkey, encrypted_payload, signature, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);",
                params![
                    header.version as i64,
                    header.timestamp as i64,
                    &header.sender_pubkey[..],
                    &header.recipients_pubkey[0][..],
                    Option::<&[u8]>::None,
                    &msg.payload_nonce[..],
                    &msg.ephemeral_pubkey[..],
                    &msg.payload_ciphertext[..],
                    &msg.signature[..],
                    9_999_999_999i64,
                ],
            )
            .unwrap();
        let message_id = store.connection().last_insert_rowid();
        for wrap in &msg.keywraps {
            store
                .connection()
                .execute(
                    "INSERT INTO message_recipients(message_id, recipient_pubkey, key_nonce, wrapped_key) VALUES (?, ?, ?, ?);",
                    params![
                        message_id,
                        &wrap.recipient_pubkey[..],
                        &wrap.key_nonce[..],
                        &wrap.wrapped_key[..]
                    ],
                )
                .unwrap();
        }
    }
    let expected_ords = vec![(high.to_vec(), Some(0i64)), (low.to_vec(), Some(1i64))];
    // Store open/migration path heals the legacy rows.
    {
        let store = Store::open(&path).unwrap();
        store.init_schema().unwrap();
        assert_eq!(ord_snapshot(&store), expected_ords);
        let all = store.message_store_all_messages().unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].encode_to_vec(), msg.encode_to_vec());
        assert_eq!(
            all[0].header.as_ref().unwrap().recipients_pubkey,
            vec![high.to_vec(), low.to_vec()]
        );
        assert_eq!(
            crate::validation::message_validate_stored(&all[0]),
            Ok(())
        );
        // A partial backfill heals only the NULL row.
        store
            .connection()
            .execute(
                "UPDATE message_recipients SET ord = NULL WHERE recipient_pubkey = ?",
                params![&low[..]],
            )
            .unwrap();
        store.upgrade_from_start();
        assert_eq!(ord_snapshot(&store), expected_ords);
    }
    // A second open does not disturb ord values.
    {
        let store = Store::open(&path).unwrap();
        store.init_schema().unwrap();
        assert_eq!(ord_snapshot(&store), expected_ords);
        let all = store.message_store_all_messages().unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!(
            all[0].header.as_ref().unwrap().recipients_pubkey,
            vec![high.to_vec(), low.to_vec()]
        );
        assert_eq!(
            crate::validation::message_validate_stored(&all[0]),
            Ok(())
        );
    }
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(format!("{}-wal", path.display()));
    let _ = std::fs::remove_file(format!("{}-shm", path.display()));
}

#[test]
fn seen_digest_deduplication() {
    let store = test_store();
    let alice = [0x11u8; 32];
    let bob = [0x22u8; 32];
    let msg = make_message(&alice, &bob, 100);
    let digest = message_store_compute_digest(&msg);
    // Deterministic, and distinct for a distinct message.
    assert_eq!(digest, message_store_compute_digest(&msg));
    assert_ne!(
        digest,
        message_store_compute_digest(&make_message(&alice, &bob, 101))
    );
    assert!(!store.message_store_has_seen(&digest).unwrap());
    store.message_store_mark_seen(&digest, 9_999_999_999).unwrap();
    assert!(store.message_store_has_seen(&digest).unwrap());
    // The gossip/location views share the same table, as in C.
    assert!(store.gossip_store_has_seen(&digest).unwrap());
    assert!(store.location_store_has_seen(&digest).unwrap());
}

#[test]
fn recent_by_type_sees_other_senders_broadcast_records() {
    let store = test_store();
    let alice = [0xAAu8; 32];
    let bob = [0xBBu8; 32];
    // A group call note: a broadcast record - no
    // recipients, no keywraps.
    let mut note = make_envelope(&alice, &bob, 700);
    note.header.as_mut().unwrap().content_type =
        crate::groupcalls::CONTENT_GROUP_CALL_NOTE;
    note.header.as_mut().unwrap().recipients_pubkey = Vec::new();
    note.keywraps = Vec::new();
    store.gossip_store_save_envelope(&note, 9_999_999_999).unwrap();

    // The for-user fetch is sender/recipient based: Bob
    // did not send the note and holds no keywrap, so it
    // is invisible to him there - the gap the by-type
    // fetch closes.
    let for_bob = store
        .gossip_store_fetch_recent_envelopes_for_user(&bob, 10)
        .unwrap();
    assert!(for_bob
        .iter()
        .all(|e| e.content_type != crate::groupcalls::CONTENT_GROUP_CALL_NOTE));

    // The by-type fetch is household-wide: the note is
    // there, from Alice.
    let by_type = store
        .gossip_store_fetch_recent_envelopes_by_type(
            crate::groupcalls::CONTENT_GROUP_CALL_NOTE,
            10,
        )
        .unwrap();
    assert_eq!(by_type.len(), 1);
    assert_eq!(by_type[0].sender, alice.to_vec());
}

#[test]
fn envelope_save_and_fetch() {
    let store = test_store();
    let alice = [0xAAu8; 32];
    let bob = [0xBBu8; 32];
    let env = make_envelope(&alice, &bob, 500);
    store.gossip_store_save_envelope(&env, 9_999_999_999).unwrap();

    let recent = store.gossip_store_fetch_recent_envelopes(10).unwrap();
    assert_eq!(recent.len(), 1);
    assert_eq!(recent[0].version, 1);
    assert_eq!(recent[0].content_type, 100);
    assert_eq!(recent[0].timestamp, 500);
    assert_eq!(recent[0].sender, alice.to_vec());
    // C quirk: plain fetch returns only the encrypted payload.
    assert_eq!(recent[0].envelope, vec![0x03u8; 16]);

    // For-user fetch (recipient side) returns a serialized envelope.
    let for_bob = store
        .gossip_store_fetch_recent_envelopes_for_user(&bob, 10)
        .unwrap();
    assert_eq!(for_bob.len(), 1);
    let decoded = Envelope::decode(&for_bob[0].envelope[..]).unwrap();
    assert_eq!(decoded.header.as_ref().unwrap().sender_pubkey, alice.to_vec());
    assert_eq!(
        decoded.header.as_ref().unwrap().recipients_pubkey,
        vec![bob.to_vec()]
    );
    assert_eq!(decoded.payload_ciphertext, vec![0x03u8; 16]);
    assert_eq!(decoded.keywraps.len(), 1);
    // Sender side matches too; strangers see nothing.
    assert_eq!(
        store
            .gossip_store_fetch_recent_envelopes_for_user(&alice, 10)
            .unwrap()
            .len(),
        1
    );
    assert!(
        store
            .gossip_store_fetch_recent_envelopes_for_user(&[0x99u8; 32], 10)
            .unwrap()
            .is_empty()
    );
    // Invalid envelope (missing header) is rejected.
    let mut bad = make_envelope(&alice, &bob, 600);
    bad.header = None;
    assert!(store.gossip_store_save_envelope(&bad, 9_999_999_999).is_err());
}

#[test]
fn location_update_latest_and_history() {
    let mut store = test_store();
    let alice = [0x11u8; 32];
    let bob = [0x22u8; 32];
    store
        .location_store_save(&make_client_request(&alice, &bob, 100), 9_999_999_999)
        .unwrap();
    store
        .location_store_save(&make_client_request(&alice, &bob, 200), 9_999_999_999)
        .unwrap();
    store
        .location_store_save_envelope(&make_envelope(&alice, &bob, 300), 9_999_999_999)
        .unwrap();

    // Latest is the envelope update at t=300.
    let latest = store.location_store_get_latest(&alice).unwrap().unwrap();
    assert!(latest.is_envelope);
    let env = Envelope::decode(&latest.data[..]).unwrap();
    assert_eq!(env.header.as_ref().unwrap().timestamp, 300);
    assert_eq!(
        env.header.as_ref().unwrap().content_type,
        CONTENT_LOCATION_UPDATE
    );

    // History is newest-first with per-row envelope flags.
    let history = store.location_store_get_history(&alice, 10, 0).unwrap();
    assert_eq!(history.len(), 3);
    assert!(history[0].is_envelope);
    assert!(!history[1].is_envelope);
    let req = ClientRequest::decode(&history[1].data[..]).unwrap();
    assert_eq!(req.header.as_ref().unwrap().timestamp, 200);
    assert_eq!(
        req.header.as_ref().unwrap().recipients_pubkey,
        vec![bob.to_vec()]
    );
    // Limit/offset page through history.
    let page = store.location_store_get_history(&alice, 1, 2).unwrap();
    assert_eq!(page.len(), 1);
    let oldest = ClientRequest::decode(&page[0].data[..]).unwrap();
    assert_eq!(oldest.header.as_ref().unwrap().timestamp, 100);
    // Unknown user: no latest, empty history.
    assert!(store.location_store_get_latest(&bob).unwrap().is_none());
}

#[test]
fn ttl_cleanup_removes_expired_keeps_fresh() {
    let mut store = test_store();
    let alice = [0x11u8; 32];
    let bob = [0x22u8; 32];
    // Expiring exactly at the cleanup instant is removed (<=).
    store
        .gossip_store_save_envelope(&make_envelope(&alice, &bob, 100), 1_000)
        .unwrap();
    store
        .gossip_store_save_envelope(&make_envelope(&alice, &bob, 200), 9_999_999_999)
        .unwrap();
    store
        .message_store_save(&make_message(&alice, &bob, 100), 500)
        .unwrap();
    store
        .message_store_save(&make_message(&alice, &bob, 200), 9_999_999_999)
        .unwrap();
    let expired_digest = [0x01u8; 32];
    let fresh_digest = [0x02u8; 32];
    store.gossip_store_mark_seen(&expired_digest, 999).unwrap();
    store.gossip_store_mark_seen(&fresh_digest, 9_999_999_999).unwrap();

    store.gossip_store_cleanup(1_000).unwrap();

    let envelopes = store.gossip_store_fetch_recent_envelopes(10).unwrap();
    assert_eq!(envelopes.len(), 1);
    assert_eq!(envelopes[0].timestamp, 200);
    let messages = store.message_store_fetch_recent(&bob, 10).unwrap();
    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0].header.as_ref().unwrap().timestamp, 200);
    assert!(!store.gossip_store_has_seen(&expired_digest).unwrap());
    assert!(store.gossip_store_has_seen(&fresh_digest).unwrap());
    // Default-TTL helper: 30 days, as configured in config.c.
    assert_eq!(DEFAULT_TTL_SECS, 2_592_000);
    assert_eq!(default_expires_at(1_000), 1_000 + 2_592_000);
}
#[test]
fn gossip_peer_add_list_remove() {
    let store = test_store();
    store
        .gossip_peers_add_or_update("host-b", 9000, 8000, Some("beta"))
        .unwrap();
    store
        .gossip_peers_add_or_update("host-a", 9001, 8001, None)
        .unwrap();

    // Ordered by hostname. Address rows carry no key on
    // their own: node_pubkey is zero until trust is granted
    // for that hostname.
    let peers = store.gossip_peers_fetch_all().unwrap();
    assert_eq!(peers.len(), 2);
    assert_eq!(peers[0].hostname, "host-a");
    assert_eq!(peers[0].gossip_port, 9001);
    assert_eq!(peers[0].node_pubkey, [0u8; 32]);
    assert_eq!(peers[0].tags, "");
    assert_eq!(peers[1].tags, "beta");
    assert!(peers[0].first_seen > 0);

    // Update keeps first_seen, replaces ports/tags.
    let first_seen = peers[0].first_seen;
    store
        .gossip_peers_add_or_update("host-a", 9100, 8100, Some("alpha"))
        .unwrap();
    let peers = store.gossip_peers_fetch_all().unwrap();
    assert_eq!(peers[0].gossip_port, 9100);
    assert_eq!(peers[0].tags, "alpha");
    assert_eq!(peers[0].first_seen, first_seen);

    // Touch on an unknown host inserts a zero-port placeholder.
    store.gossip_peers_touch("host-c").unwrap();
    let peers = store.gossip_peers_fetch_all().unwrap();
    assert_eq!(peers.len(), 3);
    assert_eq!(peers[2].hostname, "host-c");
    assert_eq!(peers[2].gossip_port, 0);

    // Remove: first removal reports true, second false.
    assert!(store.gossip_peers_remove("host-c").unwrap());
    assert!(!store.gossip_peers_remove("host-c").unwrap());
    assert_eq!(store.gossip_peers_fetch_all().unwrap().len(), 2);

    // Empty hostname is rejected, as in C.
    assert!(store.gossip_peers_add_or_update("", 1, 1, None).is_err());
}

#[test]
fn box_pair_request_upsert_approve_and_deny() {
    let store = test_store();
    let key = [0x77u8; 32];
    let id = store
        .box_pair_upsert_request(&key, "box-new", 9001, 8001, None, 100)
        .unwrap();
    assert!(id > 0);
    let req = store.box_pair_get_by_id(id).unwrap().unwrap();
    assert_eq!(req.status, "pending");
    assert_eq!(req.address, "box-new");

    let id2 = store
        .box_pair_upsert_request(&key, "box-new-2", 9002, 8002, None, 101)
        .unwrap();
    assert_eq!(id2, id);
    assert_eq!(
        store.box_pair_get_by_id(id).unwrap().unwrap().address,
        "box-new-2"
    );

    assert!(!store.box_pair_approve(999, 200).unwrap());
    assert!(store.box_pair_approve(id, 200).unwrap());
    assert!(store.node_trust_is_trusted(&key).unwrap());
    let peers = store.gossip_peers_fetch_all().unwrap();
    assert!(peers.iter().any(|p| p.hostname == "box-new-2" && p.api_port == 8002));

    let newcomer_pin = "a".repeat(64);
    let key2 = [0x99u8; 32];
    let id_pin = store
        .box_pair_upsert_request(&key2, "pinned-box", 9005, 8005, Some(&newcomer_pin), 105)
        .unwrap();
    assert!(store.box_pair_approve(id_pin, 106).unwrap());
    assert_eq!(
        store.gossip_peers_tls_pin_get("pinned-box").unwrap(),
        Some(newcomer_pin)
    );
    assert!(!store.box_pair_approve(id, 201).unwrap());

    let other = [0x88u8; 32];
    let id3 = store
        .box_pair_upsert_request(&other, "box-c", 9003, 8003, None, 102)
        .unwrap();
    assert!(store.box_pair_deny(id3, 103).unwrap());
    assert_eq!(
        store.box_pair_get_by_id(id3).unwrap().unwrap().status,
        "denied"
    );
    let id4 = store
        .box_pair_upsert_request(&other, "box-c", 9003, 8003, None, 104)
        .unwrap();
    assert_eq!(id4, id3);
    assert_eq!(
        store.box_pair_get_by_id(id3).unwrap().unwrap().status,
        "pending"
    );
}

#[test]
fn box_pair_approve_records_node_pubkey_in_gossip_peers() {
    let store = test_store();
    let key = [0xabu8; 32];
    let other = [0xcdu8; 32];
    let id = store
        .box_pair_upsert_request(&key, "relay-box", 9001, 8001, None, 100)
        .unwrap();
    assert!(store.box_pair_approve(id, 200).unwrap());

    // (a) The raw gossip_peers row carries the request's pubkey.
    let raw: Option<Vec<u8>> = store
        .connection()
        .query_row(
            "SELECT node_pubkey FROM gossip_peers WHERE hostname = ?1",
            params!["relay-box"],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(raw.as_deref(), Some(&key[..]));

    // (b) The paired-peer predicate sync uses: pairing-trusted
    // in node_trust AND a gossip_peers row with that pubkey.
    let paired = |k: &[u8; 32]| -> bool {
        store.node_trust_is_pairing_trusted(k).unwrap()
            && store
                .connection()
                .query_row(
                    "SELECT COUNT(*) FROM gossip_peers WHERE node_pubkey = ?1",
                    params![&k[..]],
                    |row| row.get::<_, i64>(0),
                )
                .unwrap()
                > 0
    };
    assert!(paired(&key));
    assert!(!paired(&other));

    // ON CONFLICT path: a pre-existing address-book row for the
    // hostname gets its node_pubkey set on approve.
    let key2 = [0xefu8; 32];
    store
        .gossip_peers_add_or_update("conflict-box", 9002, 8002, None)
        .unwrap();
    let id2 = store
        .box_pair_upsert_request(&key2, "conflict-box", 9002, 8002, None, 101)
        .unwrap();
    assert!(store.box_pair_approve(id2, 201).unwrap());
    let raw2: Option<Vec<u8>> = store
        .connection()
        .query_row(
            "SELECT node_pubkey FROM gossip_peers WHERE hostname = ?1",
            params!["conflict-box"],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(raw2.as_deref(), Some(&key2[..]));
    assert!(paired(&key2));
}

#[test]
fn node_trust_add_get_list_remove() {
    let store = test_store();
    let key1 = [0x01u8; 32];
    let key2 = [0x02u8; 32];
    assert!(!store.node_trust_is_trusted(&key1).unwrap());
    assert!(store.node_trust_get(&key1).unwrap().is_none());

    store
        .node_trust_add(&key1, Some("host-a"), "seed")
        .unwrap();
    store.node_trust_add(&key2, None, "enrollment").unwrap();
    assert!(store.node_trust_is_trusted(&key1).unwrap());
    assert!(store.node_trust_is_trusted(&key2).unwrap());

    let entry = store.node_trust_get(&key1).unwrap().unwrap();
    assert_eq!(entry.hostname, "host-a");
    assert_eq!(entry.source, "seed");
    assert!(entry.trusted_at > 0);
    // A grant without an address records an empty hint.
    assert_eq!(store.node_trust_get(&key2).unwrap().unwrap().hostname, "");

    // The peer list surfaces the trusted key for its hostname.
    store
        .gossip_peers_add_or_update("host-a", 9000, 8000, None)
        .unwrap();
    let peers = store.gossip_peers_fetch_all().unwrap();
    assert_eq!(peers[0].node_pubkey, key1);

    let list = store.node_trust_list().unwrap();
    assert_eq!(list.len(), 2);

    // Re-grant refreshes the source but keeps trusted_at.
    let before = store.node_trust_get(&key1).unwrap().unwrap();
    store
        .node_trust_add(&key1, Some("host-a2"), "enrollment")
        .unwrap();
    let after = store.node_trust_get(&key1).unwrap().unwrap();
    assert_eq!(after.trusted_at, before.trusted_at);
    assert_eq!(after.hostname, "host-a2");
    assert_eq!(after.source, "enrollment");

    // Revocation: first remove reports true, second false.
    assert!(store.node_trust_remove(&key1).unwrap());
    assert!(!store.node_trust_is_trusted(&key1).unwrap());
    assert!(!store.node_trust_remove(&key1).unwrap());
}

#[test]
fn node_trust_for_hostname_finds_peer_record_or_none() {
    let store = test_store();
    let key = [0x07u8; 32];
    assert!(store.node_trust_for_hostname("host-a").unwrap().is_none());
    store
        .node_trust_add(&key, Some("host-a"), "pairing")
        .unwrap();
    let entry = store.node_trust_for_hostname("host-a").unwrap().unwrap();
    assert_eq!(entry.node_pubkey, key);
    assert_eq!(entry.source, "pairing");
    assert!(store.node_trust_for_hostname("other-host").unwrap().is_none());
}

#[test]
fn node_trust_for_hostname_ignores_non_pairing_sources() {
    let store = test_store();
    let roster_key = [0x08u8; 32];
    store
        .node_trust_add(&roster_key, Some("host-a"), "roster")
        .unwrap();
    assert!(store.node_trust_for_hostname("host-a").unwrap().is_none());
    let enrollment_key = [0x09u8; 32];
    store
        .node_trust_add(&enrollment_key, Some("host-b"), "enrollment")
        .unwrap();
    assert!(store.node_trust_for_hostname("host-b").unwrap().is_none());
    for source in ["seed", "migrated"] {
        let key = [0x0Au8; 32];
        let host = format!("host-{source}");
        store.node_trust_add(&key, Some(&host), source).unwrap();
        let entry = store.node_trust_for_hostname(&host).unwrap().unwrap();
        assert_eq!(entry.source, source);
    }
}

#[test]
fn roster_imported_trust_is_filtered_and_never_pairing_grade() {
    let store = test_store();
    let member = [0x71u8; 32];
    let arbitrary = [0x72u8; 32];
    store.user_register(&member, "Member").unwrap();
    let mk = |k: [u8; 32]| NodeTrustEntry {
        node_pubkey: k,
        hostname: String::new(),
        trusted_at: 500,
        source: "pairing".to_string(), // spoofed wire source
    };
    let report = store
        .roster_merge(&[], &[], &[mk(member), mk(arbitrary)], &[], &[], 1000)
        .unwrap();
    assert_eq!(report.trust_inserted, 1);
    assert_eq!(report.trust_skipped, 1);
    assert!(store.node_trust_is_trusted(&member).unwrap());
    assert!(!store.node_trust_is_trusted(&arbitrary).unwrap());
    let entry = store.node_trust_get(&member).unwrap().unwrap();
    assert_eq!(entry.source, Store::ROSTER_TRUST_SOURCE);
    assert!(!store.node_trust_is_pairing_trusted(&member).unwrap());
    // A direct merge with spoofed source is likewise re-tagged.
    let other = [0x73u8; 32];
    store.user_register(&other, "Other").unwrap();
    store.node_trust_merge(&mk(other)).unwrap();
    assert_eq!(
        store.node_trust_get(&other).unwrap().unwrap().source,
        Store::ROSTER_TRUST_SOURCE
    );
    assert!(!store.node_trust_is_pairing_trusted(&other).unwrap());
    // Local pairing-grade trust is never downgraded by an import.
    let paired = [0x74u8; 32];
    store.node_trust_add(&paired, None, "pairing").unwrap();
    store.roster_merge(&[], &[], &[mk(paired)], &[], &[], 1000).unwrap();
    assert!(store.node_trust_is_pairing_trusted(&paired).unwrap());
}

/// Sync needs a peer's API port to survive the address-
/// book writes that don't know it (discovery touches,
/// peer-sink persistence): an update carrying api_port 0
/// means "unknown", never "none".
#[test]
fn gossip_peers_api_port_survives_zero_updates() {
    let store = test_store();
    store
        .gossip_peers_add_or_update("host-a", 9000, 8003, None)
        .unwrap();
    store
        .gossip_peers_add_or_update("host-a", 9000, 0, None)
        .unwrap();
    let peers = store.gossip_peers_fetch_all().unwrap();
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].api_port, 8003);
    // A real port still replaces the old one.
    store
        .gossip_peers_add_or_update("host-a", 9000, 8004, None)
        .unwrap();
    let peers = store.gossip_peers_fetch_all().unwrap();
    assert_eq!(peers[0].api_port, 8004);
}

/// Regression test for DESIGN.md §10: discovery/bootstrap
/// persistence (the exact `gossip_peers_add_or_update` call
/// the peer sink performs, plus touch) must never erase a
/// trusted key.
#[test]
fn node_trust_survives_discovery_upserts() {
    let store = test_store();
    let key = [0x42u8; 32];
    store.node_trust_add(&key, Some("host-a"), "seed").unwrap();

    // Address-book writes of every flavour discovery makes.
    store
        .gossip_peers_add_or_update("host-a", 9000, 8000, None)
        .unwrap();
    store
        .gossip_peers_add_or_update("host-a", 9000, 0, None)
        .unwrap();
    store.gossip_peers_touch("host-a").unwrap();

    assert!(store.node_trust_is_trusted(&key).unwrap());
    let entry = store.node_trust_get(&key).unwrap().unwrap();
    assert_eq!(entry.hostname, "host-a");
    // ... and the address row still displays the trusted key.
    let peers = store.gossip_peers_fetch_all().unwrap();
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].node_pubkey, key);
}

/// A database written by the pre-fix code (pubkey in the
/// peers table) keeps its trust after the split: the
/// upgrade copies the legacy values.
#[test]
fn node_trust_migrates_legacy_peer_pubkeys() {
    let store = test_store();
    let key = [0x24u8; 32];
    store
        .connection()
        .execute(
            "INSERT INTO gossip_peers (hostname, gossip_port, api_port, node_pubkey, first_seen, last_seen, tags) VALUES ('legacy', 9000, 8000, ?1, 100, 100, NULL)",
            params![&key[..]],
        )
        .unwrap();
    store.upgrade_from_start();
    assert!(store.node_trust_is_trusted(&key).unwrap());
    let entry = store.node_trust_get(&key).unwrap().unwrap();
    assert_eq!(entry.source, "migrated");
    assert_eq!(entry.hostname, "legacy");
    assert_eq!(entry.trusted_at, 100);
    assert!(
        !store.gossip_ingest_sender_is_authorized(&key).unwrap(),
        "migrated discovery peer must not authorize gossip ingest"
    );
}

const TEST_TLS_PIN: &str =
    "abcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcd";

/// Legacy `gossip_peers` rows that carried a pairing TLS pin
/// migrate as `pairing` and satisfy the gossip sender-trust view.
#[test]
fn node_trust_migrates_pinned_peer_pubkeys_as_pairing() {
    let store = test_store();
    let key = [0x25u8; 32];
    store
        .connection()
        .execute(
            "INSERT INTO gossip_peers (hostname, gossip_port, api_port, node_pubkey, first_seen, last_seen, tags, tls_cert_sha256) VALUES ('paired-box', 9000, 8000, ?1, 200, 200, NULL, ?2)",
            params![&key[..], TEST_TLS_PIN],
        )
        .unwrap();
    store.upgrade_from_start();
    assert!(store.node_trust_is_trusted(&key).unwrap());
    let entry = store.node_trust_get(&key).unwrap().unwrap();
    assert_eq!(entry.source, "pairing");
    assert_eq!(entry.hostname, "paired-box");
    assert_eq!(entry.trusted_at, 200);
    assert!(
        store.gossip_ingest_sender_is_authorized(&key).unwrap(),
        "pinned legacy pairing peer must authorize gossip ingest"
    );
}

/// A row left as `migrated` by the old migration is upgraded when
/// its `gossip_peers` row has a TLS pin (production fix path).
#[test]
fn node_trust_upgrades_migrated_to_pairing_when_tls_pinned() {
    let store = test_store();
    let key = [0x26u8; 32];
    store
        .connection()
        .execute(
            "INSERT INTO gossip_peers (hostname, gossip_port, api_port, node_pubkey, first_seen, last_seen, tags, tls_cert_sha256) VALUES ('was-stranded', 9000, 8000, ?1, 300, 300, NULL, ?2)",
            params![&key[..], TEST_TLS_PIN],
        )
        .unwrap();
    store
        .connection()
        .execute(
            "INSERT INTO node_trust (node_pubkey, hostname, trusted_at, source) VALUES (?1, 'was-stranded', 300, 'migrated')",
            params![&key[..]],
        )
        .unwrap();
    let pre: String = store
        .connection()
        .query_row(
            "SELECT source FROM node_trust WHERE node_pubkey = ?1",
            params![&key[..]],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(pre, "migrated");
    store.upgrade_from_start();
    let entry = store.node_trust_get(&key).unwrap().unwrap();
    assert_eq!(entry.source, "pairing");
    assert!(store.gossip_ingest_sender_is_authorized(&key).unwrap());
}

/// A box dropped from the neighborhood stays dropped.
#[test]
fn a_dropped_box_is_no_longer_trusted() {
    let store = test_store();
    let key = [0x27u8; 32];
    let id = store
        .box_pair_upsert_request(&key, "dropped-box", 9000, 8000, Some(TEST_TLS_PIN), 100)
        .unwrap();
    assert!(store.box_pair_approve(id, 200).unwrap());
    assert!(store.node_trust_is_pairing_trusted(&key).unwrap());
    store.neighborhood_drop_mesh_peer(&key).unwrap();
    assert!(!store.node_trust_is_trusted(&key).unwrap());
    assert!(store.gossip_peers_fetch_all().unwrap().is_empty());
}

/// Lingering pairing trust for a box whose peer row is already
/// gone is dropped on startup; every other trust row is kept.
#[test]
fn pairing_trust_without_a_peer_row_is_dropped_on_init() {
    let store = test_store();
    let orphan = [0x29u8; 32];
    let matched = [0x2au8; 32];
    let legacy_matched = [0x2bu8; 32];
    store
        .node_trust_add(&orphan, Some("gone-box"), "pairing")
        .unwrap();
    store
        .node_trust_add(&matched, Some("live-box"), "pairing")
        .unwrap();
    store
        .gossip_peers_add_or_update("live-box", 9000, 8000, None)
        .unwrap();
    // A peer row that still carries the key in its legacy
    // `node_pubkey` column also matches, even when the trust
    // row's hostname hint names another address.
    store
        .node_trust_add(&legacy_matched, Some("old-name"), "pairing")
        .unwrap();
    store
        .connection()
        .execute(
            "INSERT INTO gossip_peers (hostname, gossip_port, api_port, node_pubkey, first_seen, last_seen, tags) VALUES ('renamed-box', 9000, 8000, ?1, 100, 100, NULL)",
            params![&legacy_matched[..]],
        )
        .unwrap();
    // Non-pairing rows are kept regardless of any peer row.
    let kept_sources = ["seed", "migrated", "roster", "enrollment"];
    let mut kept_keys = Vec::new();
    for (i, source) in kept_sources.iter().enumerate() {
        let key = [0x30u8 + i as u8; 32];
        store.node_trust_add(&key, Some("gone-box"), source).unwrap();
        kept_keys.push(key);
    }

    store.init_schema().unwrap();

    assert!(
        !store.node_trust_is_trusted(&orphan).unwrap(),
        "pairing trust with no peer row must be dropped"
    );
    assert!(store.node_trust_is_trusted(&matched).unwrap());
    assert!(store.node_trust_is_trusted(&legacy_matched).unwrap());
    for key in &kept_keys {
        assert!(store.node_trust_is_trusted(key).unwrap());
    }

    // The reconciliation itself reports its drop and, run
    // again, drops nothing.
    store
        .node_trust_add(&orphan, Some("gone-box"), "pairing")
        .unwrap();
    assert_eq!(store.node_trust_drop_pairing_without_peer().unwrap(), 1);
    assert_eq!(store.node_trust_drop_pairing_without_peer().unwrap(), 0);

    // Idempotent: a second startup run drops nothing more.
    let before = store.node_trust_list().unwrap();
    store.init_schema().unwrap();
    assert_eq!(store.node_trust_list().unwrap(), before);
}

/// Taking trust away lasts, even while the box is still listed as
/// a peer.
#[test]
fn removed_trust_does_not_come_back() {
    let store = test_store();
    let key = [0x28u8; 32];
    let id = store
        .box_pair_upsert_request(&key, "listed-box", 9000, 8000, Some(TEST_TLS_PIN), 100)
        .unwrap();
    assert!(store.box_pair_approve(id, 200).unwrap());
    assert!(store.node_trust_remove(&key).unwrap());
    assert_eq!(store.gossip_peers_fetch_all().unwrap().len(), 1);
    store.init_schema().unwrap();
    assert!(!store.node_trust_is_trusted(&key).unwrap());
}

/// The Wave 2 smoke scenario at store level (DESIGN.md
/// §10): trust is applied, the store is reopened (node
/// restart), startup bootstrap persists the peer's address
/// again — and the key must still be trusted.
#[test]
fn node_trust_survives_reopen_and_bootstrap() {
    let path = std::env::temp_dir().join(format!(
        "tinyweb_store_trust_test_{}.db",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    let key = [0x33u8; 32];
    {
        let store = Store::open(&path).unwrap();
        store.init_schema().unwrap();
        store
            .node_trust_add(&key, Some("peer-node"), "seed")
            .unwrap();
        store
            .gossip_peers_add_or_update("peer-node", 9000, 8000, None)
            .unwrap();
    }
    // "Restart": reopen, re-init, re-run bootstrap's
    // address persistence for the already-known peer.
    let store = Store::open(&path).unwrap();
    store.init_schema().unwrap();
    store
        .gossip_peers_add_or_update("peer-node", 9000, 0, None)
        .unwrap();
    assert!(store.node_trust_is_trusted(&key).unwrap());
    drop(store);
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(format!("{}-wal", path.display()));
    let _ = std::fs::remove_file(format!("{}-shm", path.display()));
}

/// A member keystore with a member key and one device key
/// labelled `label`, plus the certificate issued for that
/// device at `issued_at` with no expiry.
fn member_with_cert(
    label: &str,
    issued_at: u64,
) -> (
    crate::keystore::MemberKeystore,
    DeviceCertificate,
    [u8; PUBKEY_SIZE],
    [u8; PUBKEY_SIZE],
) {
    let mut member = crate::keystore::MemberKeystore::new();
    member.generate_member_key().unwrap();
    let device_pubkey = member.add_device_key(label).unwrap();
    let cert = crate::identity::issue_device_certificate(&member, label, issued_at, 0).unwrap();
    let member_pubkey = member.member_public_key().unwrap();
    (member, cert, member_pubkey, device_pubkey)
}

#[test]
fn device_add_get_list_and_trust() {
    const NOW: u64 = 1_700_000_000;
    let store = test_store();
    let (_member, cert, member_pk, device_pk) = member_with_cert("phone", NOW);

    // Unknown pairs are not trusted and not found.
    assert!(!store.device_is_trusted(&member_pk, &device_pk, NOW).unwrap());
    assert!(store.device_get(&member_pk, &device_pk).unwrap().is_none());
    assert!(store.device_list(&member_pk).unwrap().is_empty());

    store.device_add(&cert, NOW).unwrap();
    assert!(store.device_is_trusted(&member_pk, &device_pk, NOW).unwrap());
    // No-expiry certificates stay trusted.
    assert!(store
        .device_is_trusted(&member_pk, &device_pk, NOW + 10_000_000)
        .unwrap());
    // ... but only for the member who vouched for the device.
    assert!(!store
        .device_is_trusted(&[0xEE; 32], &device_pk, NOW)
        .unwrap());

    let entry = store.device_get(&member_pk, &device_pk).unwrap().unwrap();
    assert_eq!(entry.label, "phone");
    assert_eq!(entry.status, DeviceStatus::Active);
    assert_eq!(entry.issued_at, NOW);
    assert_eq!(entry.expires_at, 0);
    assert_eq!(entry.revoked_at, None);
    let cert_bytes = cert.encode_to_vec();
    assert_eq!(entry.cert, cert_bytes);
    let expected_hash: [u8; 32] = Sha256::digest(&cert_bytes).into();
    assert_eq!(entry.cert_hash, expected_hash);

    let list = store.device_list(&member_pk).unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0], entry);
}

#[test]
fn device_add_rejects_tampered_and_expired_certificates() {
    const NOW: u64 = 1_700_000_000;
    let store = test_store();
    let (member, cert, member_pk, device_pk) = member_with_cert("phone", NOW);

    // A certificate whose label was changed after signing
    // does not verify and is never stored.
    let mut tampered = cert.clone();
    tampered.label = "forged".to_string();
    assert!(store.device_add(&tampered, NOW).is_err());
    assert!(store.device_get(&member_pk, &device_pk).unwrap().is_none());

    // An already-expired certificate is rejected at add
    // time, not stored to fail later.
    let expired = crate::identity::create_device_certificate(
        member.member_keystore(),
        &device_pk,
        "phone",
        NOW - 100,
        NOW - 50,
    )
    .unwrap();
    assert!(store.device_add(&expired, NOW).is_err());
    assert!(store.device_get(&member_pk, &device_pk).unwrap().is_none());
    assert!(!store.device_is_trusted(&member_pk, &device_pk, NOW).unwrap());
}

#[test]
fn device_revoke_flips_status_and_keeps_the_row() {
    const NOW: u64 = 1_700_000_000;
    let store = test_store();
    let (_member, cert, member_pk, device_pk) = member_with_cert("phone", NOW);
    store.device_add(&cert, NOW).unwrap();

    assert!(store.device_revoke(&member_pk, &device_pk, NOW + 5).unwrap());
    assert!(!store.device_is_trusted(&member_pk, &device_pk, NOW + 6).unwrap());
    // The row remains as an audit trail.
    let entry = store.device_get(&member_pk, &device_pk).unwrap().unwrap();
    assert_eq!(entry.status, DeviceStatus::Revoked);
    assert_eq!(entry.revoked_at, Some(NOW + 5));
    assert_eq!(store.device_list(&member_pk).unwrap().len(), 1);
    // Revoking again (or an unknown pair) changes nothing.
    assert!(!store.device_revoke(&member_pk, &device_pk, NOW + 7).unwrap());
    assert!(!store.device_revoke(&member_pk, &[0x99; 32], NOW + 7).unwrap());

    // A fresh certificate from the member re-activates the
    // device (re-issuance).
    store.device_add(&cert, NOW + 10).unwrap();
    let entry = store.device_get(&member_pk, &device_pk).unwrap().unwrap();
    assert_eq!(entry.status, DeviceStatus::Active);
    assert_eq!(entry.revoked_at, None);
    assert!(store.device_is_trusted(&member_pk, &device_pk, NOW + 10).unwrap());
}

#[test]
fn revoke_and_remove_delete_trust_and_trust_view_excludes_revoked() {
    const NOW: u64 = 1_700_000_000;
    let store = test_store();
    let (_m, cert, member_pk, device_pk) = member_with_cert("phone", NOW);
    store.user_register(&member_pk, "Member").unwrap();
    store.device_add(&cert, NOW).unwrap();
    store.node_trust_add(&device_pk, None, "enrollment").unwrap();
    store.node_trust_add(&member_pk, None, "enrollment").unwrap();
    assert!(store
        .roster_sender_trust_list()
        .unwrap()
        .iter()
        .any(|e| e.node_pubkey == device_pk));
    assert!(store.gossip_ingest_sender_is_authorized(&device_pk).unwrap());

    assert!(store.device_revoke(&member_pk, &device_pk, NOW + 5).unwrap());
    assert!(!store.node_trust_is_trusted(&device_pk).unwrap());
    assert!(!store
        .roster_sender_trust_list()
        .unwrap()
        .iter()
        .any(|e| e.node_pubkey == device_pk));

    // Re-activate + re-trust, then revoke-all via member removal.
    store.device_add(&cert, NOW + 10).unwrap();
    store.node_trust_add(&device_pk, None, "enrollment").unwrap();
    store.member_remove(&member_pk, &[0xAA; 32], NOW + 20).unwrap();
    assert!(!store.node_trust_is_trusted(&device_pk).unwrap());
    assert!(!store.node_trust_is_trusted(&member_pk).unwrap());
    assert!(!store
        .roster_sender_trust_list()
        .unwrap()
        .iter()
        .any(|e| e.node_pubkey == device_pk || e.node_pubkey == member_pk));
}

#[test]
fn device_apply_revocation_verifies_the_signature() {
    const NOW: u64 = 1_700_000_000;
    let store = test_store();
    let (member, cert, member_pk, device_pk) = member_with_cert("phone", NOW);
    store.device_add(&cert, NOW).unwrap();

    let revocation = crate::identity::create_device_revocation(
        member.member_keystore(),
        &device_pk,
        NOW + 5,
        "lost",
    )
    .unwrap();
    // A revocation whose reason was altered after signing
    // is rejected and changes nothing.
    let mut forged = revocation.clone();
    forged.reason = "forged".to_string();
    assert!(store.device_apply_revocation(&forged).is_err());
    assert!(store.device_is_trusted(&member_pk, &device_pk, NOW + 6).unwrap());

    assert!(store.device_apply_revocation(&revocation).unwrap());
    assert!(!store.device_is_trusted(&member_pk, &device_pk, NOW + 6).unwrap());
    let entry = store.device_get(&member_pk, &device_pk).unwrap().unwrap();
    assert_eq!(entry.status, DeviceStatus::Revoked);
    assert_eq!(entry.revoked_at, Some(NOW + 5));
}

#[test]
fn member_with_two_devices_has_independent_trust() {
    const NOW: u64 = 1_700_000_000;
    let store = test_store();
    let mut member = crate::keystore::MemberKeystore::new();
    member.generate_member_key().unwrap();
    let member_pk = member.member_public_key().unwrap();
    let phone = member.add_device_key("phone").unwrap();
    let laptop = member.add_device_key("laptop").unwrap();
    for label in ["phone", "laptop"] {
        let cert =
            crate::identity::issue_device_certificate(&member, label, NOW, 0).unwrap();
        store.device_add(&cert, NOW).unwrap();
    }
    assert!(store.device_is_trusted(&member_pk, &phone, NOW).unwrap());
    assert!(store.device_is_trusted(&member_pk, &laptop, NOW).unwrap());
    assert_eq!(store.device_list(&member_pk).unwrap().len(), 2);

    // Revoking one device leaves the other trusted.
    assert!(store.device_revoke(&member_pk, &phone, NOW + 1).unwrap());
    assert!(!store.device_is_trusted(&member_pk, &phone, NOW + 1).unwrap());
    assert!(store.device_is_trusted(&member_pk, &laptop, NOW + 1).unwrap());
    let list = store.device_list(&member_pk).unwrap();
    assert_eq!(list.len(), 2);
    let statuses: Vec<DeviceStatus> = list.iter().map(|d| d.status).collect();
    assert!(statuses.contains(&DeviceStatus::Revoked));
    assert!(statuses.contains(&DeviceStatus::Active));
}

#[test]
fn devices_survive_reopen() {
    const NOW: u64 = 1_700_000_000;
    let path = std::env::temp_dir().join(format!(
        "tinyweb_store_devices_test_{}.db",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    let (_member, cert, member_pk, device_pk) = member_with_cert("phone", NOW);
    {
        let store = Store::open(&path).unwrap();
        store.init_schema().unwrap();
        store.device_add(&cert, NOW).unwrap();
        assert!(store.device_revoke(&member_pk, &device_pk, NOW + 5).unwrap());
    }
    // "Restart": the enrollment record, including the
    // revocation, is still there and still decisive.
    let store = Store::open(&path).unwrap();
    store.init_schema().unwrap();
    let entry = store.device_get(&member_pk, &device_pk).unwrap().unwrap();
    assert_eq!(entry.status, DeviceStatus::Revoked);
    assert_eq!(entry.revoked_at, Some(NOW + 5));
    assert!(!store.device_is_trusted(&member_pk, &device_pk, NOW + 6).unwrap());
    drop(store);
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(format!("{}-wal", path.display()));
    let _ = std::fs::remove_file(format!("{}-shm", path.display()));
}

#[test]
fn permission_checks() {
    let store = test_store();
    let alice = [0xABu8; 32];
    let alice_hex = hex_encode_pubkey(&alice);
    let conn = store.connection();
    conn.execute(
        "INSERT INTO users (pubkey, username, is_active) VALUES (?1, 'alice', 1)",
        params![alice_hex],
    )
    .unwrap();
    let user_id = conn.last_insert_rowid();
    conn.execute("INSERT INTO roles (name) VALUES ('member')", params![])
        .unwrap();
    let role_id = conn.last_insert_rowid();
    // Two permission rows sharing one scope/conditions group are
    // OR-ed into a single set by load_role_permission_sets.
    conn.execute(
        "INSERT INTO permissions (name, permission_flags, scope_flags, condition_flags, category) VALUES ('send', ?1, 0, 0, 0)",
        params![PERMISSION_SEND_MESSAGE as i64],
    )
    .unwrap();
    let send_id = conn.last_insert_rowid();
    conn.execute(
        "INSERT INTO permissions (name, permission_flags, scope_flags, condition_flags, category) VALUES ('fwd', ?1, 0, 0, 0)",
        params![PERMISSION_FORWARD_MESSAGE as i64],
    )
    .unwrap();
    let fwd_id = conn.last_insert_rowid();
    conn.execute(
        "INSERT INTO user_roles (user_id, role_id) VALUES (?1, ?2)",
        params![user_id, role_id],
    )
    .unwrap();
    let direct = PermissionScope::Direct.bit() as i64;
    conn.execute(
        "INSERT INTO role_permissions (role_id, permission_id, scope_flags, condition_flags) VALUES (?1, ?2, ?3, ?4)",
        params![role_id, send_id, direct, CONDITION_ALWAYS as i64],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO role_permissions (role_id, permission_id, scope_flags, condition_flags) VALUES (?1, ?2, ?3, ?4)",
        params![role_id, fwd_id, direct, CONDITION_ALWAYS as i64],
    )
    .unwrap();
    // An expired time-restricted grant must not take effect.
    conn.execute(
        "INSERT INTO permissions (name, permission_flags, scope_flags, condition_flags, category) VALUES ('read', ?1, 0, 0, 0)",
        params![PERMISSION_READ_MESSAGE as i64],
    )
    .unwrap();
    let read_id = conn.last_insert_rowid();
    conn.execute(
        "INSERT INTO role_permissions (role_id, permission_id, scope_flags, condition_flags, time_start, time_end) VALUES (?1, ?2, ?3, ?4, 0, 1)",
        params![role_id, read_id, direct, CONDITION_TIME_RESTRICTED as i64],
    )
    .unwrap();

    assert!(store.user_exists(&alice).unwrap());
    assert!(!store.user_exists(&[0xCDu8; 32]).unwrap());

    let roles = store.load_user_roles(&alice).unwrap();
    assert_eq!(roles.len(), 1);
    assert_eq!(roles[0].role_name, "member");
    assert_eq!(roles[0].permission_sets.len(), 2);
    let grouped = roles[0]
        .permission_sets
        .iter()
        .find(|s| s.conditions == CONDITION_ALWAYS)
        .unwrap();
    assert_eq!(
        grouped.permissions,
        PERMISSION_SEND_MESSAGE | PERMISSION_FORWARD_MESSAGE
    );
    assert!(store.load_user_roles(&[0xCDu8; 32]).unwrap().is_empty());

    assert!(store.check_user_permission(
        &alice,
        PERMISSION_SEND_MESSAGE,
        PermissionScope::Direct
    ));
    assert!(!store.check_user_permission(
        &alice,
        PERMISSION_SEND_MESSAGE,
        PermissionScope::Community
    ));
    assert!(!store.check_user_permission(
        &alice,
        PERMISSION_READ_MESSAGE,
        PermissionScope::Direct
    ));
    assert!(!store.check_user_permission(
        &[0xCDu8; 32],
        PERMISSION_SEND_MESSAGE,
        PermissionScope::Direct
    ));

    // Inactive users do not exist, as in C.
    let mallory = [0xEFu8; 32];
    conn.execute(
        "INSERT INTO users (pubkey, username, is_active) VALUES (?1, 'mallory', 0)",
        params![hex_encode_pubkey(&mallory)],
    )
    .unwrap();
    assert!(!store.user_exists(&mallory).unwrap());
}

#[test]
fn heal_blob_pubkeys_rewrites_blob_users_to_hex_text() {
    let store = test_store();
    let founder = [0x51u8; 32];
    let sponsor = [0x52u8; 32];
    let correct = [0x53u8; 32];
    let conn = store.connection();
    // A founding-written hood row: raw bytes bound into the
    // TEXT pubkey column, so SQLite stores a blob.
    conn.execute(
        "INSERT INTO users (pubkey, username, is_active) VALUES (?1, 'founder', 1)",
        params![&founder[..]],
    )
    .unwrap();
    // A correctly-typed primary-style row that must not move.
    conn.execute(
        "INSERT INTO users (pubkey, username, is_active) VALUES (?1, 'correct', 1)",
        params![hex_encode_pubkey(&correct)],
    )
    .unwrap();
    // A blob sponsor on the blob-pubkey row.
    conn.execute(
        "UPDATE users SET fledgling_sponsor_pubkey = ?1 WHERE username = 'founder'",
        params![&sponsor[..]],
    )
    .unwrap();
    let typeof_of = |username: &str| -> String {
        conn.query_row(
            "SELECT typeof(pubkey) FROM users WHERE username = ?1",
            params![username],
            |row| row.get(0),
        )
        .unwrap()
    };
    assert_eq!(typeof_of("founder"), "blob");
    assert_eq!(typeof_of("correct"), "text");
    assert!(!store.user_exists(&founder).unwrap(), "blob row is invisible before heal");
    assert!(store.user_exists(&correct).unwrap());

    // The load-time heal (also run by init_schema) rewrites it.
    assert_eq!(store.heal_blob_pubkeys().unwrap(), 2);
    assert_eq!(typeof_of("founder"), "text");
    assert_eq!(typeof_of("correct"), "text");
    assert!(store.user_exists(&founder).unwrap());
    let sponsor_type: String = conn
        .query_row(
            "SELECT typeof(fledgling_sponsor_pubkey) FROM users WHERE username = 'founder'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(sponsor_type, "text");

    // Idempotent: a second heal (and a full schema re-init, the
    // load path) rewrites nothing and keeps the rows.
    assert_eq!(store.heal_blob_pubkeys().unwrap(), 0);
    store.init_schema().unwrap();
    assert!(store.user_exists(&founder).unwrap());
    assert!(store.user_exists(&correct).unwrap());
    assert_eq!(store.user_count().unwrap(), 2);
}

#[test]
fn file_backed_store_round_trip() {
    let path = std::env::temp_dir().join(format!(
        "tinyweb_store_test_{}.db",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    let alice = [0x11u8; 32];
    let bob = [0x22u8; 32];
    {
        let mut store = Store::open(&path).unwrap();
        store.init_schema().unwrap();
        store
            .message_store_save(&make_message(&alice, &bob, 42), 9_999_999_999)
            .unwrap();
    }
    // Reopening the same file sees the row (WAL file database).
    let store = Store::open(&path).unwrap();
    store.init_schema().unwrap();
    assert_eq!(store.message_store_fetch_recent(&bob, 10).unwrap().len(), 1);
    drop(store);
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(format!("{}-wal", path.display()));
    let _ = std::fs::remove_file(format!("{}-shm", path.display()));
}

fn parent_approval() -> PairingApproval {
    PairingApproval {
        approver_kind: "parent".to_string(),
        approver_member_pubkey: Some([0xAA; 32]),
        approver_device_pubkey: Some([0xBB; 32]),
        approval_signature: vec![0x0A; 64],
        approval_timestamp: 1_700_000_000,
    }
}

fn default_enroll_role() -> EnrollMemberRole {
    EnrollMemberRole::plain_user()
}

#[test]
fn pairing_create_get_and_fresh_begin_retires_prior_code() {
    const NOW: u64 = 1_700_000_000;
    let store = test_store();
    let (_member, cert, member_pk, device_pk) = member_with_cert("phone", NOW);
    let hash_a = [0xA1; 32];
    let hash_b = [0xB2; 32];

    assert!(store.pairing_get(&hash_a).unwrap().is_none());
    store
        .pairing_create(
            &hash_a,
            &cert,
            "New Member",
            NOW,
            NOW + 600,
            Some("0123456789abcdef0123456789abcdef"),
            false,
            None,
        )
        .unwrap();
    let record = store.pairing_get(&hash_a).unwrap().unwrap();
    assert_eq!(record.member_pubkey, member_pk);
    assert_eq!(record.device_pubkey, device_pk);
    assert_eq!(record.display_name, "New Member");
    assert_eq!(record.status, "pending");
    assert_eq!(record.expires_at, NOW + 600);
    assert_eq!(record.used_at, None);
    assert_eq!(
        record.invite_id.as_deref(),
        Some("0123456789abcdef0123456789abcdef")
    );
    let cert_bytes = cert.encode_to_vec();
    assert_eq!(record.cert, cert_bytes);
    let expected_hash: [u8; 32] = Sha256::digest(&cert_bytes).into();
    assert_eq!(record.cert_hash, expected_hash);

    // A fresh begin for the same (member, device) retires
    // the earlier pending code: only the newest can complete.
    store
        .pairing_create(&hash_b, &cert, "New Member", NOW + 1, NOW + 601, None, false, None)
        .unwrap();
    assert_eq!(
        store.pairing_get(&hash_a).unwrap().unwrap().status,
        "expired"
    );
    assert_eq!(
        store.pairing_complete(&hash_a, &parent_approval(), default_enroll_role(), NOW + 2)
            .unwrap(),
        PairingCompleteOutcome::Expired
    );
    assert_eq!(
        store.pairing_get(&hash_b).unwrap().unwrap().status,
        "pending"
    );

    // A tampered certificate is rejected at create and
    // never stored.
    let mut forged = cert.clone();
    forged.label = "forged".to_string();
    assert!(store
        .pairing_create(&[0xC3; 32], &forged, "Forged", NOW, NOW + 600, None, false, None)
        .is_err());
    assert!(store.pairing_get(&[0xC3; 32]).unwrap().is_none());
}

#[test]
fn pairing_on_pre_invite_schema_migrates_and_defaults_to_none() {
    const NOW: u64 = 1_700_000_000;
    let store = test_store();
    // Simulate a database created before invite_id existed
    // (init_schema already created the current table, so drop
    // it and recreate the old shape).
    store
        .connection()
        .execute_batch(
            "DROP TABLE pairing_codes; CREATE TABLE pairing_codes ( code_hash BLOB PRIMARY KEY, member_pubkey BLOB NOT NULL, device_pubkey BLOB NOT NULL, display_name TEXT NOT NULL DEFAULT '', cert BLOB NOT NULL, cert_hash BLOB NOT NULL, status TEXT NOT NULL DEFAULT 'pending', created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, used_at INTEGER);",
        )
        .unwrap();
    store.upgrade_from_start();
    let (_member, cert, _member_pk, _device_pk) = member_with_cert("phone", NOW);
    let code_hash = [0xF6; 32];
    store
        .pairing_create(&code_hash, &cert, "Old DB", NOW, NOW + 600, None, false, None)
        .unwrap();
    let record = store.pairing_get(&code_hash).unwrap().unwrap();
    assert_eq!(record.invite_id, None);
    // And a tagged pairing can be written on the migrated DB.
    let hash_b = [0xF7; 32];
    store
        .pairing_create(
            &hash_b,
            &cert,
            "Old DB",
            NOW + 1,
            NOW + 601,
            Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            false,
            None,
        )
        .unwrap();
    assert_eq!(
        store.pairing_get(&hash_b).unwrap().unwrap().invite_id.as_deref(),
        Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
    );
}

#[test]
fn pairing_complete_enrolls_atomically_and_only_once() {
    const NOW: u64 = 1_700_000_000;
    let store = test_store();
    let (_member, cert, member_pk, device_pk) = member_with_cert("phone", NOW);
    let code_hash = [0xD4; 32];
    store
        .pairing_create(&code_hash, &cert, "New Member", NOW, NOW + 600, None, false, None)
        .unwrap();

    // Unknown codes complete nothing.
    assert_eq!(
        store
            .pairing_complete(&[0xFF; 32], &parent_approval(), default_enroll_role(), NOW + 1)
            .unwrap(),
        PairingCompleteOutcome::UnknownCode
    );
    assert!(!store.user_exists(&member_pk).unwrap());

    assert_eq!(
        store
            .pairing_complete(&code_hash, &parent_approval(), default_enroll_role(), NOW + 1)
            .unwrap(),
        PairingCompleteOutcome::Completed
    );
    // Everything landed together: user row, trusted device,
    // audit record, pairing marked used.
    assert!(store.user_exists(&member_pk).unwrap());
    assert!(store.device_is_trusted(&member_pk, &device_pk, NOW + 1).unwrap());
    let record = store.pairing_get(&code_hash).unwrap().unwrap();
    assert_eq!(record.status, "used");
    assert_eq!(record.used_at, Some(NOW + 1));
    let enrollments = store.enrollments_for_member(&member_pk).unwrap();
    assert_eq!(enrollments.len(), 1);
    assert_eq!(enrollments[0].approver_kind, "parent");
    assert_eq!(
        enrollments[0].approver_member_pubkey,
        Some([0xAA; 32])
    );
    assert_eq!(
        enrollments[0].approver_device_pubkey,
        Some([0xBB; 32])
    );
    assert_eq!(enrollments[0].cert_hash, record.cert_hash);

    // The same code never completes twice.
    assert_eq!(
        store
            .pairing_complete(&code_hash, &parent_approval(), default_enroll_role(), NOW + 2)
            .unwrap(),
        PairingCompleteOutcome::AlreadyUsed
    );
    assert_eq!(store.enrollments_for_member(&member_pk).unwrap().len(), 1);
}

#[test]
fn pairing_complete_second_device_keeps_existing_role() {
    const NOW: u64 = 1_700_000_000;
    let store = test_store();
    let (_member, cert, member_pk, _device_pk) = member_with_cert("phone", NOW);
    let hash_a = [0xD5; 32];
    store
        .pairing_create(&hash_a, &cert, "Admin", NOW, NOW + 600, None, false, None)
        .unwrap();
    let admin_role = EnrollMemberRole {
        role: HouseholdMemberRole::SuperUser,
        membership_kind: MembershipKind::Resident,
        fledgling_sponsor_member_pubkey: None,
    };
    assert_eq!(
        store
            .pairing_complete(&hash_a, &parent_approval(), admin_role, NOW + 1)
            .unwrap(),
        PairingCompleteOutcome::Completed
    );
    assert_eq!(
        store.member_role_get(&member_pk).unwrap(),
        HouseholdMemberRole::SuperUser
    );
    // Second device for the same member, approved with the
    // default plain-user role: the existing role must survive.
    let hash_b = [0xD6; 32];
    store
        .pairing_create(&hash_b, &cert, "Admin", NOW + 2, NOW + 602, None, false, None)
        .unwrap();
    assert_eq!(
        store
            .pairing_complete(&hash_b, &parent_approval(), default_enroll_role(), NOW + 3)
            .unwrap(),
        PairingCompleteOutcome::Completed
    );
    assert_eq!(
        store.member_role_get(&member_pk).unwrap(),
        HouseholdMemberRole::SuperUser,
        "second-device enrollment must not demote an existing member"
    );
}

#[test]
fn pairing_complete_after_expiry_enrolls_nothing() {
    const NOW: u64 = 1_700_000_000;
    let store = test_store();
    let (_member, cert, member_pk, device_pk) = member_with_cert("phone", NOW);
    let code_hash = [0xE5; 32];
    store
        .pairing_create(&code_hash, &cert, "Late Member", NOW, NOW + 600, None, false, None)
        .unwrap();
    assert_eq!(
        store
            .pairing_complete(&code_hash, &parent_approval(), default_enroll_role(), NOW + 600)
            .unwrap(),
        PairingCompleteOutcome::Expired
    );
    assert!(!store.user_exists(&member_pk).unwrap());
    assert!(!store.device_is_trusted(&member_pk, &device_pk, NOW).unwrap());
    assert!(store.enrollments_for_member(&member_pk).unwrap().is_empty());
    assert_eq!(
        store.pairing_get(&code_hash).unwrap().unwrap().status,
        "expired"
    );
}

#[test]
fn founder_setup_refuses_nonempty_household_and_writes_nothing() {
    const NOW: u64 = 1_700_000_000;
    let store = test_store();
    let existing = [0xEE; 32];
    store
        .user_register_with_role(&existing, "Existing", HouseholdMemberRole::User)
        .unwrap();
    let (_member, cert, member_pk, device_pk) = member_with_cert("phone", NOW);
    let cert_bytes = cert.encode_to_vec();
    let cert_hash: [u8; 32] = Sha256::digest(&cert_bytes).into();
    let recovery_pk = [0x42; 32];
    let err = store
        .founder_setup(
            &member_pk,
            "Founder",
            &cert,
            &cert_bytes,
            &cert_hash,
            Some(&recovery_pk),
            NOW,
        )
        .unwrap_err();
    assert!(
        matches!(err, Error::FounderHouseholdNotEmpty { count: 1 }),
        "expected FounderHouseholdNotEmpty, got {err:?}"
    );
    // Nothing of the refused founding landed.
    assert_eq!(store.user_count().unwrap(), 1);
    assert!(!store.user_exists(&member_pk).unwrap());
    assert!(store.device_get(&member_pk, &device_pk).unwrap().is_none());
    assert!(store.enrollments_for_member(&member_pk).unwrap().is_empty());
    let recovery_rows: i64 = store
        .connection()
        .query_row("SELECT COUNT(*) FROM recovery_approvers", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(recovery_rows, 0);
}

#[test]
fn founder_setup_rolls_back_when_recovery_insert_conflicts() {
    const NOW: u64 = 1_700_000_000;
    let store = test_store();
    // A pre-existing recovery row (e.g. left by a legacy
    // partial founding) makes the writer's recovery insert
    // conflict; the whole founding must roll back with it.
    let recovery_pk = [0x42; 32];
    store.recovery_approver_add(&recovery_pk, "backup card", NOW).unwrap();
    let (_member, cert, member_pk, device_pk) = member_with_cert("phone", NOW);
    let cert_bytes = cert.encode_to_vec();
    let cert_hash: [u8; 32] = Sha256::digest(&cert_bytes).into();
    assert!(store
        .founder_setup(
            &member_pk,
            "Founder",
            &cert,
            &cert_bytes,
            &cert_hash,
            Some(&recovery_pk),
            NOW,
        )
        .is_err());
    assert_eq!(store.user_count().unwrap(), 0);
    assert!(store.device_get(&member_pk, &device_pk).unwrap().is_none());
    assert!(store.enrollments_for_member(&member_pk).unwrap().is_empty());
    // The pre-existing row is untouched.
    let recovery_rows: i64 = store
        .connection()
        .query_row("SELECT COUNT(*) FROM recovery_approvers", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(recovery_rows, 1);
}

#[test]
fn founder_setup_refuses_cert_for_another_member() {
    const NOW: u64 = 1_700_000_000;
    let store = test_store();
    let (_member, cert, member_pk, _device_pk) = member_with_cert("phone", NOW);
    let cert_bytes = cert.encode_to_vec();
    let cert_hash: [u8; 32] = Sha256::digest(&cert_bytes).into();
    let other_member = [0x99; 32];
    let err = store
        .founder_setup(
            &other_member,
            "Founder",
            &cert,
            &cert_bytes,
            &cert_hash,
            None,
            NOW,
        )
        .unwrap_err();
    assert!(
        matches!(err, Error::InvalidArgument(_)),
        "expected InvalidArgument, got {err:?}"
    );
    assert_eq!(store.user_count().unwrap(), 0);
    assert!(!store.user_exists(&member_pk).unwrap());
    assert!(store.enrollments_for_member(&member_pk).unwrap().is_empty());
}

#[test]
fn pairing_complete_refuses_founder_role_and_leaves_pairing_pending() {
    const NOW: u64 = 1_700_000_000;
    let store = test_store();
    let (_member, cert, member_pk, device_pk) = member_with_cert("phone", NOW);
    let code_hash = [0xE6; 32];
    store
        .pairing_create(&code_hash, &cert, "New Member", NOW, NOW + 600, None, false, None)
        .unwrap();
    let founder_role = EnrollMemberRole {
        role: HouseholdMemberRole::Founder,
        membership_kind: MembershipKind::Resident,
        fledgling_sponsor_member_pubkey: None,
    };
    let err = store
        .pairing_complete(&code_hash, &parent_approval(), founder_role, NOW + 1)
        .unwrap_err();
    assert!(
        matches!(err, Error::InvalidArgument(_)),
        "expected InvalidArgument, got {err:?}"
    );
    // The refusal wrote nothing and did not burn the pairing:
    // the same code still completes as a plain user.
    assert!(!store.user_exists(&member_pk).unwrap());
    assert!(store.device_get(&member_pk, &device_pk).unwrap().is_none());
    assert!(store.enrollments_for_member(&member_pk).unwrap().is_empty());
    assert_eq!(
        store.pairing_get(&code_hash).unwrap().unwrap().status,
        "pending"
    );
    assert_eq!(
        store
            .pairing_complete(&code_hash, &parent_approval(), default_enroll_role(), NOW + 2)
            .unwrap(),
        PairingCompleteOutcome::Completed
    );
    assert_eq!(
        store.member_role_get(&member_pk).unwrap(),
        HouseholdMemberRole::User
    );
}

#[test]
fn recovery_approver_record_is_written_at_setup() {
    // Founder setup still records the recovery key (the
    // follow-up setup pass owns removing that record); this
    // only pins the write. Nothing reads it back to approve.
    let store = test_store();
    let key = [0x42; 32];
    let count = |k: &[u8; 32]| -> i64 {
        store
            .connection()
            .query_row(
                "SELECT COUNT(*) FROM recovery_approvers WHERE recovery_pubkey = ?1",
                params![&k[..]],
                |row| row.get(0),
            )
            .unwrap_or(0)
    };
    assert_eq!(count(&key), 0);
    store.recovery_approver_add(&key, "backup card", 1_700_000_000).unwrap();
    assert_eq!(count(&key), 1);
    assert_eq!(count(&[0x43; 32]), 0);
    // Re-adding is a no-op, not an error.
    store.recovery_approver_add(&key, "backup card", 1_700_000_100).unwrap();
    assert_eq!(count(&key), 1);
}

// -- Phase B4: sessions, visibility, membership -----------------

#[test]
fn session_state_round_trip_and_skipped_keys() {
    const NOW: u64 = 1_700_000_000;
    let store = test_store();
    let session_id = vec![0x51; 16];
    let group_id = vec![0x61; 16];
    let owner = [0x01; 32];
    let member = [0x02; 32];
    let device = [0x03; 32];

    assert!(store.session_get(&session_id, &owner).unwrap().is_none());
    store
        .session_save(
            &session_id,
            &owner,
            &group_id,
            &member,
            &device,
            "received",
            &[0xAA; 32],
            0,
            NOW,
        )
        .unwrap();
    let rec = store.session_get(&session_id, &owner).unwrap().unwrap();
    assert_eq!(rec.group_id, group_id);
    assert_eq!(rec.sender_member_pubkey, member);
    assert_eq!(rec.sender_device_pubkey, device);
    assert_eq!(rec.direction, "received");
    assert_eq!(rec.chain_key, vec![0xAA; 32]);
    assert_eq!(rec.next_index, 0);
    // Another device holds no state for this session.
    assert!(store.session_get(&session_id, &[0x09; 32]).unwrap().is_none());

    // Advancing replaces the chain state, never the identity.
    assert!(store
        .session_update_state(&session_id, &owner, &[0xBB; 32], 3, NOW + 5)
        .unwrap());
    let rec = store.session_get(&session_id, &owner).unwrap().unwrap();
    assert_eq!(rec.chain_key, vec![0xBB; 32]);
    assert_eq!(rec.next_index, 3);
    assert!(!store
        .session_update_state(&session_id, &[0x09; 32], &[0xBB; 32], 3, NOW)
        .unwrap());

    // Skipped keys: put, get, count, consume.
    assert_eq!(store.session_skipped_key_count(&session_id, &owner).unwrap(), 0);
    store
        .session_skipped_key_put(&session_id, &owner, 1, &[0xCC; 32])
        .unwrap();
    store
        .session_skipped_key_put(&session_id, &owner, 2, &[0xDD; 32])
        .unwrap();
    assert_eq!(store.session_skipped_key_count(&session_id, &owner).unwrap(), 2);
    assert_eq!(
        store.session_skipped_key_get(&session_id, &owner, 1).unwrap(),
        Some(vec![0xCC; 32])
    );
    store.session_skipped_key_remove(&session_id, &owner, 1).unwrap();
    assert_eq!(
        store.session_skipped_key_get(&session_id, &owner, 1).unwrap(),
        None
    );
    assert_eq!(store.session_skipped_key_count(&session_id, &owner).unwrap(), 1);
}

#[test]
fn session_state_survives_reopen() {
    const NOW: u64 = 1_700_000_000;
    let dir = std::env::temp_dir().join(format!(
        "tinyweb-b4-store-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("sessions.db");
    let session_id = vec![0x52; 16];
    let owner = [0x01; 32];
    {
        let store = Store::open(&path).unwrap();
        store.init_schema().unwrap();
        store
            .session_save(
                &session_id,
                &owner,
                &[0x62; 16],
                &[0x02; 32],
                &[0x03; 32],
                "own",
                &[0xAA; 32],
                7,
                NOW,
            )
            .unwrap();
        store
            .session_skipped_key_put(&session_id, &owner, 4, &[0xCC; 32])
            .unwrap();
    }
    {
        let store = Store::open(&path).unwrap();
        store.init_schema().unwrap();
        let rec = store.session_get(&session_id, &owner).unwrap().unwrap();
        assert_eq!(rec.direction, "own");
        assert_eq!(rec.next_index, 7);
        assert_eq!(
            store.session_skipped_key_get(&session_id, &owner, 4).unwrap(),
            Some(vec![0xCC; 32])
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn users_member_role_migration_assigns_founder_and_is_idempotent() {
    let store = test_store();
    let first = [0x11u8; 32];
    let second = [0x22u8; 32];
    let fledgling = [0x33u8; 32];
    let sponsor = [0x44u8; 32];
    store.user_register(&first, "First").unwrap();
    store
        .connection()
        .execute(
            "UPDATE users SET created_at = 100 WHERE pubkey = ?",
            params![hex_encode_pubkey(&first)],
        )
        .unwrap();
    store.user_register(&second, "Second").unwrap();
    store.user_register(&fledgling, "Guest").unwrap();
    store.member_set_fledgling(&fledgling, &sponsor).unwrap();
    store.users_member_role_migrate().unwrap();
    assert_eq!(
        store.member_role_get(&first).unwrap(),
        HouseholdMemberRole::Founder
    );
    assert_eq!(
        store.member_role_get(&second).unwrap(),
        HouseholdMemberRole::User
    );
    assert_eq!(
        store.member_role_get(&fledgling).unwrap(),
        HouseholdMemberRole::Fledgling
    );
    store.users_member_role_migrate().unwrap();
    assert_eq!(
        store.member_role_get(&first).unwrap(),
        HouseholdMemberRole::Founder
    );
}

#[test]
fn parent_links_visibility_and_conversation_members() {
    const NOW: u64 = 1_700_000_000;
    let store = test_store();
    let parent = [0x0A; 32];
    let other_parent = [0x0B; 32];
    let child = [0x0C; 32];
    let group_id = vec![0x63; 16];

    // No link, no setting: no parents, visibility none.
    assert!(store.parents_of(&child).unwrap().is_empty());
    assert_eq!(store.visibility_get(&child).unwrap(), VisibilityLevel::None);

    store.parent_link_add(&parent, &child).unwrap();
    store.parent_link_add(&other_parent, &child).unwrap();
    store.parent_link_add(&parent, &child).unwrap(); // idempotent
    assert_eq!(store.parents_of(&child).unwrap(), vec![parent, other_parent]);

    store
        .visibility_set(&child, VisibilityLevel::RecipientsAndTimes, false, &parent, NOW)
        .unwrap();
    assert_eq!(
        store.visibility_get(&child).unwrap(),
        VisibilityLevel::RecipientsAndTimes
    );
    store
        .visibility_set(&child, VisibilityLevel::Full, false, &other_parent, NOW + 1)
        .unwrap();
    assert_eq!(store.visibility_get(&child).unwrap(), VisibilityLevel::Full);

    // Membership: join order preserved, removal works.
    assert!(store.conversation_members(&group_id).unwrap().is_empty());
    store.conversation_member_add(&group_id, &child, NOW).unwrap();
    store.conversation_member_add(&group_id, &parent, NOW + 1).unwrap();
    store.conversation_member_add(&group_id, &child, NOW + 2).unwrap(); // no dup
    assert_eq!(
        store.conversation_members(&group_id).unwrap(),
        vec![child, parent]
    );
    assert!(store.conversation_member_remove(&group_id, &child).unwrap());
    assert!(!store.conversation_member_remove(&group_id, &child).unwrap());
    assert_eq!(store.conversation_members(&group_id).unwrap(), vec![parent]);
}

#[test]
fn visibility_monitored_migrates_existing_rows_to_false_and_round_trips() {
    // (a) A row written on the pre-S1b schema (no `monitored`
    // column) migrates in place to monitored=false.
    let store = test_store();
    let founder = [0x0D; 32];
    let child = [0x0E; 32];
    store
        .connection()
        .execute_batch(
            "DROP TABLE visibility_settings; CREATE TABLE visibility_settings ( child_member_pubkey BLOB PRIMARY KEY, level TEXT NOT NULL DEFAULT 'none', set_by BLOB NOT NULL, updated_at INTEGER NOT NULL DEFAULT (strftime('%s','now')));",
        )
        .unwrap();
    store
        .connection()
        .execute(
            "INSERT INTO visibility_settings (child_member_pubkey, level, set_by, updated_at) VALUES (?, 'full', ?, 100)",
            params![&child[..], &founder[..]],
        )
        .unwrap();
    store.upgrade_from_start();
    assert_eq!(store.visibility_get(&child).unwrap(), VisibilityLevel::Full);
    assert!(!store.visibility_monitored_get(&child).unwrap());
    let rows = store.visibility_settings_list().unwrap();
    assert_eq!(rows.len(), 1);
    assert!(!rows[0].monitored);
    assert_eq!(rows[0].level, VisibilityLevel::Full);
    // No row at all also fails closed.
    assert!(!store.visibility_monitored_get(&[0x0F; 32]).unwrap());
    assert!(store.visibility_setting_get(&[0x0F; 32]).unwrap().is_none());

    // The flag round-trips through the setter/getters.
    store
        .visibility_set(&child, VisibilityLevel::Full, true, &founder, 200)
        .unwrap();
    assert!(store.visibility_monitored_get(&child).unwrap());
    let row = store.visibility_setting_get(&child).unwrap().unwrap();
    assert!(row.monitored);
    assert_eq!(row.level, VisibilityLevel::Full);
    assert_eq!(row.set_by, founder);
    assert_eq!(row.updated_at, 200);

    // (e, store level) Roster merge carries the flag with the
    // row under the updated_at-wins rule.
    let peer = test_store();
    assert!(peer
        .roster_merge_visibility(&VisibilitySettingRow {
            child_member_pubkey: child,
            level: VisibilityLevel::Full,
            monitored: true,
            set_by: founder,
            updated_at: 200,
        })
        .unwrap());
    assert!(peer.visibility_monitored_get(&child).unwrap());
    // An older row does not overwrite the newer flag.
    assert!(!peer
        .roster_merge_visibility(&VisibilitySettingRow {
            child_member_pubkey: child,
            level: VisibilityLevel::None,
            monitored: false,
            set_by: founder,
            updated_at: 150,
        })
        .unwrap());
    assert!(peer.visibility_monitored_get(&child).unwrap());
    assert_eq!(peer.visibility_get(&child).unwrap(), VisibilityLevel::Full);
}

#[test]
fn member_removal_tombstone_wins_over_stale_active_merge() {
    let store = test_store();
    let founder = [0xD1u8; 32];
    let victim = [0xD2u8; 32];
    store
        .user_register_with_role(&founder, "Founder", HouseholdMemberRole::Founder)
        .unwrap();
    store.user_register(&victim, "Victim").unwrap();
    let row = |active: bool, updated: u64, removed_at: Option<u64>| RosterUserRow {
        pubkey: victim,
        username: "Victim".to_string(),
        is_active: active,
        created_at: 10,
        updated_at: updated,
        is_fledgling: false,
        fledgling_sponsor_member_pubkey: None,
        role: HouseholdMemberRole::User,
        membership_kind: MembershipKind::Resident,
        removed_at,
        removed_by: removed_at.map(|_| founder),
    };
    // An older removal still applies to an active local member.
    assert!(store.roster_merge_user(&row(false, 50, Some(50))).unwrap());
    assert!(!store.user_exists(&victim).unwrap());
    let removal = store.member_removal_get(&victim).unwrap().unwrap();
    assert_eq!(removal.removed_at, 50);
    assert_eq!(removal.removed_by, founder);
    // A stale (even newer-stamped) active row never resurrects.
    assert!(!store.roster_merge_user(&row(true, 999_999, None)).unwrap());
    assert!(!store.user_exists(&victim).unwrap());
    assert!(store.member_is_removed(&victim).unwrap());
    // Direct removal records the tombstone and drops devices.
    let other = [0xD3u8; 32];
    store.user_register(&other, "Other").unwrap();
    let rec = store.member_remove(&other, &founder, 700).unwrap();
    assert_eq!(rec.removed_at, 700);
    assert!(!store.user_exists(&other).unwrap());
    // Idempotent: the first removal stands.
    let again = store.member_remove(&other, &founder, 800).unwrap();
    assert_eq!(again.removed_at, 700);
}

#[test]
fn monitoring_default_off_and_merge_founder_newest_wins() {
    let store = test_store();
    let founder = [0xF1u8; 32];
    let other = [0xF2u8; 32];
    let child = [0xF3u8; 32];
    store.user_register_with_role(&founder, "Founder", HouseholdMemberRole::Founder).unwrap();
    store.user_register(&other, "Other").unwrap();
    // Default OFF, absent = off.
    assert!(!store.monitoring_get().unwrap().enabled);
    assert_eq!(store.monitoring_get().unwrap().set_by, None);
    store.visibility_set(&child, VisibilityLevel::Full, false, &founder, 100).unwrap();
    assert_eq!(store.visibility_effective_get(&child).unwrap(), VisibilityLevel::None);
    store.monitoring_set(true, &founder, 100).unwrap();
    // v2: master ON alone is not enough — the per-kid monitored flag gates too.
    assert_eq!(store.visibility_effective_get(&child).unwrap(), VisibilityLevel::None);
    store.visibility_set(&child, VisibilityLevel::Full, true, &founder, 101).unwrap();
    assert_eq!(store.visibility_effective_get(&child).unwrap(), VisibilityLevel::Full);
    // Non-founder attribution refused.
    assert!(!store.roster_merge_monitoring(&MonitoringSetting { enabled: false, set_by: Some(other), updated_at: 200 }).unwrap());
    assert!(store.monitoring_enabled().unwrap());
    // Older founder value refused (newer local kept).
    assert!(!store.roster_merge_monitoring(&MonitoringSetting { enabled: false, set_by: Some(founder), updated_at: 50 }).unwrap());
    assert!(store.monitoring_enabled().unwrap());
    // Newer founder value applies.
    assert!(store.roster_merge_monitoring(&MonitoringSetting { enabled: false, set_by: Some(founder), updated_at: 300 }).unwrap());
    assert!(!store.monitoring_enabled().unwrap());
}

#[test]
fn group_records_and_session_retirement() {
    const NOW: u64 = 1_700_000_000;
    let mut store = Store::open_in_memory().unwrap();
    store.init_schema().unwrap();
    let creator = [0xA1; PUBKEY_SIZE];
    let member = [0xB2; PUBKEY_SIZE];
    let group_id = vec![0x6A; 16];
    let session_id = vec![0x51; 16];

    // No group yet.
    assert!(store.group_get(&group_id).unwrap().is_none());
    assert!(store.groups_for_member(&creator).unwrap().is_empty());

    store.group_create(&group_id, "Family", &creator, NOW).unwrap();
    store
        .conversation_member_add(&group_id, &creator, NOW)
        .unwrap();
    store
        .conversation_member_add(&group_id, &member, NOW)
        .unwrap();
    let record = store.group_get(&group_id).unwrap().unwrap();
    assert_eq!(record.name, "Family");
    assert_eq!(record.creator_pubkey, creator);
    assert_eq!(
        store.groups_for_member(&member).unwrap(),
        vec![record.clone()]
    );
    assert!(store.groups_for_member(&[0xEE; PUBKEY_SIZE]).unwrap().is_empty());

    // A sender session + a recipient session for the group,
    // plus a submitted message recorded under the session.
    store
        .session_save(
            &session_id,
            &creator,
            &group_id,
            &creator,
            &creator,
            "own",
            &[7u8; 32],
            1,
            NOW,
        )
        .unwrap();
    store
        .session_save(
            &session_id,
            &member,
            &group_id,
            &creator,
            &creator,
            "received",
            &[7u8; 32],
            1,
            NOW,
        )
        .unwrap();
    assert_eq!(
        store.group_own_senders(&group_id).unwrap(),
        vec![(creator, creator)]
    );
    assert!(!store.group_session_is_retired(&session_id).unwrap());

    // Retirement: the session id is registered, the sender's
    // own row is gone, the recipient's received row survives.
    let retired = store.group_retire_sessions(&group_id, NOW + 10).unwrap();
    assert_eq!(retired, vec![session_id.clone()]);
    assert!(store.group_session_is_retired(&session_id).unwrap());
    assert!(store.session_get(&session_id, &creator).unwrap().is_none());
    assert!(store.session_get(&session_id, &member).unwrap().is_some());
    // A second retirement retires nothing new.
    assert!(store
        .group_retire_sessions(&group_id, NOW + 20)
        .unwrap()
        .is_empty());

    // Session recipients round-trip through the message
    // store: a session message saved with three recipients
    // reads back with all three (and no keywraps).
    let msg = Message {
        header: Some(MessageHeader {
            version: 1,
            timestamp: NOW,
            sender_pubkey: creator.to_vec(),
            recipients_pubkey: vec![creator.to_vec(), member.to_vec(), vec![0xC3; 32]],
            group_id: group_id.clone(),
        }),
        payload_nonce: vec![1u8; 24],
        ephemeral_pubkey: creator.to_vec(),
        payload_ciphertext: vec![9u8; 8],
        keywraps: Vec::new(),
        signature: vec![3u8; 64],
        session_id: session_id.clone(),
        message_index: 0,
    };
    store.message_store_save(&msg, NOW + 1000).unwrap();
    let recent = store.message_store_fetch_recent(&member, 10).unwrap();
    assert_eq!(recent.len(), 1);
    assert_eq!(
        recent[0]
            .header
            .as_ref()
            .unwrap()
            .recipients_pubkey
            .len(),
        3
    );
    assert_eq!(recent[0].session_id, session_id);
    // The third recipient finds it too, via the side table.
    let third = [0xC3; PUBKEY_SIZE];
    assert_eq!(store.message_store_fetch_recent(&third, 10).unwrap().len(), 1);
    let conv = store
        .message_store_fetch_conversation(&member, &creator, 10)
        .unwrap();
    assert_eq!(conv.len(), 1);
}

#[test]
fn message_session_fields_round_trip() {
    let store = test_store();
    let sender = [0x21; 32];
    let recipient = [0x22; 32];
    let mut store = store;

    // A legacy message stores and reads back with no
    // session fields.
    let legacy = make_message(&sender, &recipient, 1_700_000_000);
    store.message_store_save(&legacy, 1_700_100_000).unwrap();

    // A session message keeps its session id + index.
    let mut session_msg = make_message(&sender, &recipient, 1_700_000_100);
    session_msg.session_id = vec![0x53; 16];
    session_msg.message_index = 42;
    store.message_store_save(&session_msg, 1_700_100_000).unwrap();

    let recent = store
        .message_store_fetch_recent(&recipient, 10)
        .unwrap();
    assert_eq!(recent.len(), 2);
    let by_ts: std::collections::HashMap<u64, &Message> = recent
        .iter()
        .map(|m| (m.header.as_ref().unwrap().timestamp, m))
        .collect();
    let legacy_back = by_ts[&1_700_000_000];
    assert!(legacy_back.session_id.is_empty());
    assert_eq!(legacy_back.message_index, 0);
    let session_back = by_ts[&1_700_000_100];
    assert_eq!(session_back.session_id, vec![0x53; 16]);
    assert_eq!(session_back.message_index, 42);
}

#[test]
fn message_digests_are_stable_and_fetchable_by_digest() {
    let mut store = test_store();
    let alice = [0x31u8; 32];
    let bob = [0x32u8; 32];

    // Plain 1:1 message with a keywrap.
    let plain = make_message(&alice, &bob, 1_700_000_000);
    // Session message with two recipients and keywraps for both
    // (wraps listed in ascending recipient order, the order the
    // store reconstructs them in).
    let mut session_msg = make_message(&alice, &bob, 1_700_000_100);
    session_msg.header.as_mut().unwrap().recipients_pubkey =
        vec![alice.to_vec(), bob.to_vec()];
    session_msg.header.as_mut().unwrap().group_id = vec![0x6A; 16];
    session_msg.keywraps = vec![
        MessageRecipientKeyWrap {
            recipient_pubkey: alice.to_vec(),
            key_nonce: vec![0x04; 24],
            wrapped_key: vec![0x05; 32],
        },
        MessageRecipientKeyWrap {
            recipient_pubkey: bob.to_vec(),
            key_nonce: vec![0x04; 24],
            wrapped_key: vec![0x05; 32],
        },
    ];
    session_msg.session_id = vec![0x53; 16];
    session_msg.message_index = 7;

    // Digests computed at save time.
    let plain_digest = message_store_compute_digest(&plain);
    let session_digest = message_store_compute_digest(&session_msg);
    assert_ne!(plain_digest, session_digest);
    store.message_store_save(&plain, 1_700_100_000).unwrap();
    store.message_store_save(&session_msg, 1_700_100_000).unwrap();

    // Listed digests equal the save-time digests, oldest first.
    let listed = store.message_store_all_digests().unwrap();
    assert_eq!(listed, vec![plain_digest, session_digest]);

    // Fetch by digest round-trips the exact messages.
    let fetched = store.message_store_fetch_by_digests(&[session_digest]).unwrap();
    assert_eq!(fetched.len(), 1);
    assert_eq!(fetched[0].encode_to_vec(), session_msg.encode_to_vec());
    assert_eq!(fetched[0].session_id, vec![0x53; 16]);
    assert_eq!(fetched[0].message_index, 7);
    let both = store
        .message_store_fetch_by_digests(&[plain_digest, session_digest])
        .unwrap();
    assert_eq!(both.len(), 2);
    assert_eq!(both[0].encode_to_vec(), plain.encode_to_vec());
    // Unknown digest fetches nothing.
    assert!(store
        .message_store_fetch_by_digests(&[[0xEE; 32]])
        .unwrap()
        .is_empty());
}

// -- calendar events (Phase C3) ------------------------------

fn event_test_member(store: &Store, name: &str) -> crate::keystore::MemberKeystore {
    let mut ks = crate::keystore::MemberKeystore::new();
    ks.generate_member_key().unwrap();
    ks.add_device_key("phone").unwrap();
    let member_pk = ks.member_public_key().unwrap();
    let now = 1_700_000_000;
    let cert = crate::identity::issue_device_certificate(&ks, "phone", now, 0).unwrap();
    store.user_register(&member_pk, name).unwrap();
    store.device_add(&cert, now).unwrap();
    ks
}

fn calendar_event(
    id_byte: u8,
    title: &str,
    start: i64,
    updated_at: u64,
) -> CalendarEvent {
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

fn store_event_version(
    store: &Store,
    ks: &crate::keystore::MemberKeystore,
    event: &CalendarEvent,
) {
    let envelope = crate::events::build_event_envelope(ks, "phone", event).unwrap();
    store
        .gossip_store_save_envelope(&envelope, u64::MAX / 2)
        .unwrap();
}

#[test]
fn events_projection_latest_wins_tombstone_and_rebuild() {
    let store = test_store();
    let alice = event_test_member(&store, "Alice");
    let alice_pk = alice.member_public_key().unwrap();

    // Create + update + tombstone, all as envelopes in the
    // gossip store; the projection folds them in order.
    store_event_version(&store, &alice, &calendar_event(0xE1, "Hike", 1_800_000_000, 100));
    let mut update = calendar_event(0xE1, "Hike (longer)", 1_800_000_000, 200);
    update.created_at = 100;
    store_event_version(&store, &alice, &update);

    let list = store
        .events_list_range(1_800_000_000, 1_800_100_000, false)
        .unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].title, "Hike (longer)");
    assert_eq!(list[0].created_by, alice_pk);
    assert_eq!(list[0].created_at, 100);
    assert_eq!(list[0].updated_at, 200);
    assert!(!list[0].deleted);

    // An older version arriving late changes nothing.
    let mut stale = calendar_event(0xE1, "Hike (stale)", 1_800_000_000, 150);
    stale.created_at = 100;
    store_event_version(&store, &alice, &stale);
    let list = store
        .events_list_range(1_800_000_000, 1_800_100_000, false)
        .unwrap();
    assert_eq!(list[0].title, "Hike (longer)");

    // The tombstone hides the event by default and shows
    // with include_deleted.
    let mut tombstone = calendar_event(0xE1, "Hike (longer)", 1_800_000_000, 300);
    tombstone.created_at = 100;
    tombstone.deleted = true;
    store_event_version(&store, &alice, &tombstone);
    assert!(store
        .events_list_range(1_800_000_000, 1_800_100_000, false)
        .unwrap()
        .is_empty());
    let with_deleted = store
        .events_list_range(1_800_000_000, 1_800_100_000, true)
        .unwrap();
    assert_eq!(with_deleted.len(), 1);
    assert!(with_deleted[0].deleted);

    // The projection is rebuildable: wipe it and the
    // watermark, and the same calendar comes back from
    // the envelope store alone.
    store
        .connection()
        .execute_batch("DELETE FROM events; DELETE FROM events_meta;")
        .unwrap();
    let rebuilt = store
        .events_list_range(1_800_000_000, 1_800_100_000, true)
        .unwrap();
    assert_eq!(rebuilt.len(), 1);
    assert_eq!(rebuilt[0].title, "Hike (longer)");
    assert!(rebuilt[0].deleted);
}

#[test]
fn neighborhood_household_remove_safe_drops_roster_and_hood_users() {
    let store = test_store();
    let founder: [u8; 32] = [0xF1; 32];
    let member: [u8; 32] = [0xF2; 32];
    store
        .user_register_with_role(&member, "Kid", HouseholdMemberRole::User)
        .unwrap();
    assert!(store.user_exists(&member).unwrap());
    store.seed_active_member(&founder, "Family B", &founder, 100);
    store
        .neighborhood_family_roster_set(&NeighborhoodFamilyRoster {
            household_founder_pubkey: founder,
            member_pubkeys: vec![founder, member],
            updated_at: 102,
            signature: Vec::new(),
        })
        .unwrap();
    let mut tomb = store.neighborhood_member_get(&founder).unwrap().unwrap();
    tomb.status = "removed".to_string();
    tomb.removed_at = Some(200);
    let report = store.neighborhood_household_remove_safe(&tomb).unwrap();
    assert!(report.member_tombstoned);
    assert!(report.roster_deleted);
    assert_eq!(report.hood_users_deleted, 1);
    assert!(!store.user_exists(&member).unwrap());
    let row = store.neighborhood_member_get(&founder).unwrap().unwrap();
    assert_eq!(row.status, "removed");
    assert!(store.neighborhood_family_roster_get(&founder).unwrap().is_none());
    let again = store.neighborhood_household_remove_safe(&tomb).unwrap();
    assert!(!again.member_tombstoned);
    assert!(!again.roster_deleted);
}

#[test]
fn neighborhood_household_remove_safe_refuses_stale_tombstone_after_readmission() {
    let store = test_store();
    let founder: [u8; 32] = [0xF3; 32];
    let member: [u8; 32] = [0xF4; 32];
    store
        .user_register_with_role(&member, "Kid", HouseholdMemberRole::User)
        .unwrap();
    store.seed_active_member(&founder, "Family C", &founder, 100);
    store
        .neighborhood_family_roster_set(&NeighborhoodFamilyRoster {
            household_founder_pubkey: founder,
            member_pubkeys: vec![founder, member],
            updated_at: 102,
            signature: Vec::new(),
        })
        .unwrap();
    let mut tomb = store.neighborhood_member_get(&founder).unwrap().unwrap();
    tomb.status = "removed".to_string();
    tomb.removed_at = Some(200);
    assert!(store
        .neighborhood_household_remove_safe(&tomb)
        .unwrap()
        .member_tombstoned);
    assert!(!store.user_exists(&member).unwrap());
    // Re-admission: a fresh pending row (admitted_at reset),
    // roster and hood user re-established.
    store
        .neighborhood_member_admit(&founder, "Family C", &founder, 300, &[])
        .unwrap();
    store
        .user_register_with_role(&member, "Kid", HouseholdMemberRole::User)
        .unwrap();
    store
        .neighborhood_family_roster_set(&NeighborhoodFamilyRoster {
            household_founder_pubkey: founder,
            member_pubkeys: vec![founder, member],
            updated_at: 301,
            signature: Vec::new(),
        })
        .unwrap();
    // The pre-readmission tombstone (removed_at 200 < 300) is
    // stale: typed refusal, and nothing written or cleaned.
    let err = store.neighborhood_household_remove_safe(&tomb).unwrap_err();
    assert!(
        matches!(err, Error::NeighborhoodStaleTombstone),
        "stale tombstone must be the typed error, got {err:?}"
    );
    let row = store.neighborhood_member_get(&founder).unwrap().unwrap();
    assert_eq!(row.status, "pending");
    assert_eq!(row.admitted_at, 300);
    assert!(store.neighborhood_family_roster_get(&founder).unwrap().is_some());
    assert!(store.user_exists(&member).unwrap());
    // A fresh tombstone at/after the new admission lands and
    // cleans up, and a non-tombstone status is the typed
    // invalid-end-status error (no message-text contract).
    let mut fresh = store.neighborhood_member_get(&founder).unwrap().unwrap();
    fresh.status = "removed".to_string();
    fresh.removed_at = Some(400);
    let report = store.neighborhood_household_remove_safe(&fresh).unwrap();
    assert!(report.member_tombstoned);
    assert!(report.roster_deleted);
    assert!(!store.user_exists(&member).unwrap());
    let mut bad = fresh.clone();
    bad.status = "active".to_string();
    let err = store.neighborhood_household_remove_safe(&bad).unwrap_err();
    assert!(
        matches!(err, Error::NeighborhoodInvalidEndStatus),
        "invalid end status must be the typed error, got {err:?}"
    );
}

#[test]
fn events_range_boundaries_and_recurring() {
    let store = test_store();
    let alice = event_test_member(&store, "Alice");
    // One-off at exactly 1000..4600; range is [2000, 3000).
    store_event_version(&store, &alice, &calendar_event(0xE2, "One-off", 1000, 100));
    let in_range = store.events_list_range(1000, 1001, false).unwrap();
    assert_eq!(in_range.len(), 1, "start == from is included");
    assert!(store.events_list_range(0, 1000, false).unwrap().is_empty(), "start == to is excluded");
    assert!(store.events_list_range(1001, 2000, false).unwrap().is_empty(), "start < from is excluded");

    // A recurring series that started before the range is
    // surfaced for a later range, RRULE intact; the one-off
    // is not.
    let mut recurring = calendar_event(0xE3, "Weekly standup", 1000, 100);
    recurring.rrule = "FREQ=WEEKLY".to_string();
    store_event_version(&store, &alice, &recurring);
    let later = store.events_list_range(5000, 6000, false).unwrap();
    assert_eq!(later.len(), 1);
    assert_eq!(later[0].title, "Weekly standup");
    assert_eq!(later[0].rrule, "FREQ=WEEKLY");
}

#[test]
fn active_users_list_filters_helpers_and_inactive() {
    let store = test_store();
    let insert = |pk: u8, name: &str, age: Option<i64>, active: i64, kind: &str| {
        store
            .connection()
            .execute(
                "INSERT INTO users (pubkey, username, age, is_active, membership_kind) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![hex_encode_pubkey(&[pk; 32]), name, age, active, kind],
            )
            .unwrap();
    };
    insert(0xA1, "zoe", None, 1, "resident");
    insert(0xA2, "amy", Some(9), 1, "resident");
    insert(0xA3, "hal", Some(40), 1, "helper");
    insert(0xA4, "ivy", Some(7), 0, "resident");
    let residents = store.active_users_list(false).unwrap();
    assert_eq!(
        residents.iter().map(|u| u.username.as_str()).collect::<Vec<_>>(),
        vec!["amy", "zoe"],
        "residents only, by username; inactive and helpers excluded"
    );
    assert_eq!(residents[0].pubkey, [0xA2; 32]);
    assert_eq!(residents[0].age, Some(9));
    assert_eq!(residents[1].age, None);
    let everyone = store.active_users_list(true).unwrap();
    assert_eq!(
        everyone.iter().map(|u| u.username.as_str()).collect::<Vec<_>>(),
        vec!["amy", "hal", "zoe"],
        "whole-household directory includes helpers, still no inactive"
    );
}

#[test]
fn neighborhood_rollback_unfounded_clears_clan_member_and_roster() {
    let store = test_store();
    let founder: [u8; 32] = [0xB1; 32];
    let other: [u8; 32] = [0xB2; 32];
    store
        .clan_config_set(&ClanConfig {
            neighborhood_name: "Maple".to_string(),
            neighborhood_founder_pubkey: founder,
            household_id: hex_encode_pubkey(&founder),
            founding_household_name: "Family A".to_string(),
            founded_at: 100,
            signature: vec![0u8; 64],
        })
        .unwrap();
    store
        .neighborhood_member_admit(&founder, "Family A", &founder, 100, &[])
        .unwrap();
    store
        .neighborhood_family_roster_set(&NeighborhoodFamilyRoster {
            household_founder_pubkey: founder,
            member_pubkeys: vec![founder],
            updated_at: 101,
            signature: Vec::new(),
        })
        .unwrap();
    store
        .neighborhood_member_admit(&other, "Family B", &founder, 100, &[])
        .unwrap();
    assert!(store.clan_config_get().is_some());

    store.neighborhood_rollback_unfounded(&founder).unwrap();

    assert!(store.clan_config_get().is_none());
    assert!(store.neighborhood_member_get(&founder).unwrap().is_none());
    assert!(store
        .neighborhood_family_roster_get(&founder)
        .unwrap()
        .is_none());
    assert!(
        store.neighborhood_member_get(&other).unwrap().is_some(),
        "another household's member row is untouched"
    );
    // Idempotent: a second rollback is a no-op success.
    store.neighborhood_rollback_unfounded(&founder).unwrap();
}

#[test]
fn missed_notes_any_voice_blob_tracks_references() {
    let store = test_store();
    let blob: [u8; 32] = [0xC1; 32];
    assert!(!store.missed_notes_any_voice_blob(&blob).unwrap());
    let call_id: [u8; 32] = [0xC2; 32];
    let caller: [u8; 32] = [0xC3; 32];
    let callee: [u8; 32] = [0xC4; 32];
    let digest: [u8; 32] = [0xC5; 32];
    store
        .connection()
        .execute(
            "INSERT INTO missed_notes (call_id, caller_member_pubkey, caller_device_pubkey, callee_member_pubkey, created_at, voice_blob_id, envelope_digest, payload_bytes) VALUES (?1, ?2, ?3, ?4, 1, ?5, ?6, X'')",
            params![
                &call_id[..],
                &caller[..],
                &caller[..],
                &callee[..],
                &blob[..],
                &digest[..]
            ],
        )
        .unwrap();
    assert!(store.missed_notes_any_voice_blob(&blob).unwrap());
    assert!(!store.missed_notes_any_voice_blob(&[0xC9; 32]).unwrap());
}

#[test]
fn member_role_founder_derivation_uses_derived_role() {
    let store = test_store();
    let fledgling_founder: [u8; 32] = [0xD1; 32];
    let founder: [u8; 32] = [0xD2; 32];
    let insert = |pk: &[u8; 32], name: &str, role: &str, fledgling: i64| {
        store
            .connection()
            .execute(
                "INSERT INTO users (pubkey, username, is_active, role, is_fledgling) VALUES (?1, ?2, 1, ?3, ?4)",
                params![hex_encode_pubkey(pk), name, role, fledgling],
            )
            .unwrap();
    };
    insert(&fledgling_founder, "Fled", "founder", 1);
    insert(&founder, "Real", "founder", 0);
    assert_eq!(
        store.member_role_founders_pubkey().unwrap(),
        Some(founder),
        "a fledgling row's derived role is never founder"
    );
    assert!(store.member_role_is_founder(&founder).unwrap());
    assert!(!store.member_role_is_founder(&fledgling_founder).unwrap());
    assert!(!store.member_role_is_founder(&[0xD9; 32]).unwrap());
}

/// The two founders of a join and their signed approvals.
struct Join {
    neighborhood: ed25519_dalek::SigningKey,
    household: ed25519_dalek::SigningKey,
}

impl Join {
    fn new() -> Self {
        Join {
            neighborhood: ed25519_dalek::SigningKey::from_bytes(&[0x41; 32]),
            household: ed25519_dalek::SigningKey::from_bytes(&[0x42; 32]),
        }
    }
    fn nf(&self) -> [u8; 32] {
        self.neighborhood.verifying_key().to_bytes()
    }
    fn hf(&self) -> [u8; 32] {
        self.household.verifying_key().to_bytes()
    }
    fn admit(&self, store: &Store, name: &str, at: u64) {
        use ed25519_dalek::Signer as _;
        let digest = crate::identity::neighborhood_admit_digest(&self.nf(), &self.hf(), at);
        let signature = self.neighborhood.sign(&digest).to_bytes();
        store.neighborhood_member_admit(&self.hf(), name, &self.nf(), at, &signature).unwrap();
    }
    fn accept(&self, store: &Store, name: &str, at: u64) {
        use ed25519_dalek::Signer as _;
        let digest = crate::identity::neighborhood_accept_digest(&self.nf(), &self.hf(), at);
        self.accept_signed(store, name, at, &self.household.sign(&digest).to_bytes());
    }
    fn accept_signed(&self, store: &Store, name: &str, at: u64, signature: &[u8]) {
        let acceptance = crate::neighborhood::tables::NeighborhoodAcceptance::new(
            &self.hf(), name, &self.nf(), at, signature,
        );
        store.neighborhood_member_accept(&acceptance).unwrap();
    }
    fn progress(&self, store: &Store) -> crate::neighborhood::tables::JoinProgress {
        store.neighborhood_member_try_complete(&self.hf()).unwrap()
    }
}

#[test]
fn a_join_completes_the_same_in_either_order() {
    use crate::neighborhood::tables::{JoinProgress, MissingApproval};
    let join = Join::new();

    let admit_first = test_store();
    assert_eq!(join.progress(&admit_first), JoinProgress::NotJoining);
    join.admit(&admit_first, "Family", 100);
    assert_eq!(join.progress(&admit_first), JoinProgress::Waiting(MissingApproval::Acceptance));
    join.accept(&admit_first, "Family", 101);
    // Recording alone never makes a member.
    assert_eq!(admit_first.neighborhood_member_get(&join.hf()).unwrap().unwrap().status, "pending");
    assert_eq!(join.progress(&admit_first), JoinProgress::Completed);

    let accept_first = test_store();
    join.accept(&accept_first, "Family", 101);
    assert_eq!(join.progress(&accept_first), JoinProgress::Waiting(MissingApproval::Admission));
    assert!(accept_first.neighborhood_members_list().unwrap().is_empty(), "on no list before the founder admits them");
    join.admit(&accept_first, "Family", 100);
    assert_eq!(join.progress(&accept_first), JoinProgress::Completed);

    let row = accept_first.neighborhood_member_get(&join.hf()).unwrap().unwrap();
    assert_eq!(row.status, "active");
    assert_eq!(Some(row), admit_first.neighborhood_member_get(&join.hf()).unwrap());
    assert_eq!(join.progress(&accept_first), JoinProgress::Active);
}

#[test]
fn a_join_waits_for_approvals_that_verify_and_agree() {
    use crate::neighborhood::tables::{JoinProgress, MissingApproval};
    let join = Join::new();
    let store = test_store();

    store.neighborhood_member_admit(&join.hf(), "Family", &join.nf(), 100, &[7; 64]).unwrap();
    join.accept(&store, "Family", 101);
    assert_eq!(join.progress(&store), JoinProgress::Waiting(MissingApproval::Admission));

    join.admit(&store, "Family", 102);
    join.accept_signed(&store, "Family", 103, &[7; 64]);
    assert_eq!(join.progress(&store), JoinProgress::Waiting(MissingApproval::Acceptance));

    join.accept(&store, "Renamed", 104);
    // An older acceptance does not replace a newer one.
    join.accept(&store, "Family", 101);
    // The family is called what it called itself, not what the founder did.
    assert_eq!(join.progress(&store), JoinProgress::Completed);
    let row = store.neighborhood_member_get(&join.hf()).unwrap().unwrap();
    assert_eq!((row.household_name.as_str(), row.accepted_at), ("Renamed", Some(104)));

    // Another box may not rename them.
    let mut renamed = row.clone();
    renamed.household_name = "Something Rude".to_string();
    store.neighborhood_member_merge(&renamed).unwrap();
    assert_eq!(store.neighborhood_member_get(&join.hf()).unwrap(), Some(row));
}

#[test]
fn an_ended_membership_needs_a_new_acceptance() {
    use crate::neighborhood::tables::{JoinProgress, MissingApproval};
    let join = Join::new();
    let store = test_store();
    join.admit(&store, "Family", 100);
    join.accept(&store, "Family", 101);
    assert_eq!(join.progress(&store), JoinProgress::Completed);
    let mut ended = store.neighborhood_member_get(&join.hf()).unwrap().unwrap();
    ended.status = "removed".to_string();
    ended.removed_at = Some(200);
    store.neighborhood_household_remove_safe(&ended).unwrap();
    assert_eq!(join.progress(&store), JoinProgress::NotJoining);
    // Admitting again must not revive the acceptance they gave before.
    join.admit(&store, "Family", 300);
    assert_eq!(join.progress(&store), JoinProgress::Waiting(MissingApproval::Acceptance));

    // Sync repeats a removal; an acceptance given since then outlives it.
    store.neighborhood_member_delete_pending(&join.hf()).unwrap();
    store.neighborhood_household_remove_safe(&ended).unwrap();
    join.accept(&store, "Family", 301);
    store.neighborhood_household_remove_safe(&ended).unwrap();
    assert_eq!(join.progress(&store), JoinProgress::Waiting(MissingApproval::Admission));
    assert_eq!(store.neighborhood_member_get(&join.hf()).unwrap().unwrap().status, "removed");
}
