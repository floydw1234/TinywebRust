//! The schema a database ends up with, whatever it started as.

use super::*;
use std::fmt::Write as _;
use sha2::{Digest, Sha256};

/// `schema.sql` is the schema of a new database. When a migration
/// changes it, run this with `TINYWEB_WRITE_SCHEMA=1` and review the
/// difference.
const WRITTEN: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/src/store/schema.sql");

fn rows(store: &Store, sql: &str) -> Vec<Vec<rusqlite::types::Value>> {
    let mut stmt = store.conn.prepare(sql).unwrap();
    let n = stmt.column_count();
    let rows = stmt.query_map([], |r| (0..n).map(|i| r.get(i)).collect()).unwrap();
    rows.map(|r| r.unwrap()).collect()
}

fn texts(store: &Store, sql: &str) -> Vec<String> {
    let mut stmt = store.conn.prepare(sql).unwrap();
    let rows = stmt.query_map([], |r| r.get(0)).unwrap();
    rows.map(|r| r.unwrap()).collect()
}

fn tables(store: &Store) -> Vec<String> {
    texts(
        store,
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
    )
}

fn as_written(store: &Store) -> String {
    texts(
        store,
        "SELECT sql FROM sqlite_master WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%' ORDER BY tbl_name, type DESC, name",
    )
    .iter()
    .map(|sql| format!("{sql};\n"))
    .collect()
}

/// Columns and indexes of every table. The order of the columns is left
/// out: it depends on when a column was added.
fn shape(store: &Store) -> String {
    let mut out = String::new();
    for table in tables(store) {
        writeln!(out, "{table}").unwrap();
        let mut columns = rows(
            store,
            &format!("SELECT name, type, \"notnull\", dflt_value, pk FROM pragma_table_info('{table}')"),
        )
        .iter()
        .map(|c| format!("  {c:?}\n"))
        .collect::<Vec<_>>();
        columns.sort();
        out.extend(columns);
    }
    for index in texts(store, "SELECT sql FROM sqlite_master WHERE type = 'index' AND sql IS NOT NULL ORDER BY name") {
        writeln!(out, "{index}").unwrap();
    }
    out
}

/// Every row of every table, by column name.
fn contents(store: &Store) -> String {
    let mut out = String::new();
    for table in tables(store).iter().filter(|t| *t != "schema_version") {
        let mut columns = texts(store, &format!("SELECT name FROM pragma_table_info('{table}')"));
        columns.sort();
        let columns = columns.iter().map(|c| format!("\"{c}\"")).collect::<Vec<_>>().join(", ");
        let mut held = rows(store, &format!("SELECT {columns} FROM \"{table}\""))
            .iter()
            .map(|r| format!("{r:?}"))
            .collect::<Vec<_>>();
        held.sort();
        let hash = Sha256::digest(held.join("\n"));
        let hash = hash.iter().map(|b| format!("{b:02x}")).collect::<String>();
        writeln!(out, "{table} {} rows {hash}", held.len()).unwrap();
    }
    out
}

/// Lines of one shape that the other lacks, each under its table.
fn differences(this: &str, new: &str) -> String {
    let lines = |text: &str| {
        let mut table = String::new();
        let mut out = std::collections::BTreeSet::new();
        for line in text.lines() {
            match line.strip_prefix("  ") {
                Some(column) => out.insert(format!("{table}: {column}")),
                None => {
                    table = line.to_string();
                    out.insert(table.clone())
                }
            };
        }
        out
    };
    let (this, new) = (lines(this), lines(new));
    let mut out = String::new();
    for line in new.difference(&this) {
        writeln!(out, "only in a new database: {line}").unwrap();
    }
    for line in this.difference(&new) {
        writeln!(out, "not in a new database: {line}").unwrap();
    }
    out
}

#[test]
fn a_new_database_has_the_written_schema() {
    let store = Store::open_in_memory().unwrap();
    store.init_schema().unwrap();
    let now = as_written(&store);
    if std::env::var_os("TINYWEB_WRITE_SCHEMA").is_some() {
        std::fs::write(WRITTEN, &now).unwrap();
    }
    assert_eq!(now, std::fs::read_to_string(WRITTEN).unwrap());
}

#[test]
fn shipped_version_2_database_without_household_founder_pubkey_pairs_after_reopen() {
    use crate::boxpairing::tables::FamilyBox;

    let path = std::env::temp_dir().join(format!(
        "tinyweb_hood_pairing_v2_{}_{}.db",
        std::process::id(),
        now_epoch()
    ));
    let _ = std::fs::remove_file(&path);

    // Production shape by hand: a file-backed store whose
    // box_pair_requests has tls_cert_sha256 but no
    // household_founder_pubkey, at the shipped user_version 2.
    {
        let store = Store::open(&path).unwrap();
        store.init_schema().unwrap();
        store
            .conn
            .execute_batch(
                "ALTER TABLE box_pair_requests DROP COLUMN household_founder_pubkey;",
            )
            .unwrap();
        store.conn.pragma_update(None, "user_version", 2).unwrap();
        let columns = texts(
            &store,
            "SELECT name FROM pragma_table_info('box_pair_requests') ORDER BY cid",
        );
        assert!(columns.iter().any(|c| c == "tls_cert_sha256"));
        assert!(!columns.iter().any(|c| c == "household_founder_pubkey"));
        let version: i64 = store
            .conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, 2);
    }

    // Reopen through the normal path, then exercise the pairing
    // owner end to end.
    let store = Store::open(&path).unwrap();
    store.init_schema().unwrap();

    let household_founder = [0xA1u8; PUBKEY_SIZE];
    let joining = FamilyBox {
        node_pubkey: [0xB2u8; PUBKEY_SIZE],
        address: "lab-box.local".to_string(),
        gossip_port: 9001,
        api_port: 9002,
        tls_cert_sha256: Some("ab".repeat(32)),
    };
    store
        .box_pair_for_family(&household_founder, &joining, 1_700_000_000)
        .unwrap();

    let paired = store
        .box_pair_of_family(&household_founder)
        .unwrap()
        .expect("the family's box is paired");
    assert_eq!(paired.node_pubkey, joining.node_pubkey);
    assert_eq!(paired.address, joining.address);
    assert_eq!(paired.status, "approved");

    let dropped = store
        .box_pair_drop_family(&household_founder, 1_700_000_001)
        .unwrap()
        .expect("the family's box is dropped");
    assert_eq!(dropped.id, paired.id);
    assert!(store.box_pair_of_family(&household_founder).unwrap().is_none());

    drop(store);
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(format!("{}-wal", path.display()));
    let _ = std::fs::remove_file(format!("{}-shm", path.display()));
}

/// Bring copies of real databases up to date and print what they hold:
/// `TINYWEB_DB_COPIES=<folder of .db files> cargo test -- --ignored
/// --nocapture copies_of_real_databases`. It changes the files.
#[test]
#[ignore]
fn copies_of_real_databases() {
    let folder = std::env::var("TINYWEB_DB_COPIES").expect("TINYWEB_DB_COPIES");
    let fresh = Store::open_in_memory().unwrap();
    fresh.init_schema().unwrap();
    let mut paths: Vec<_> = std::fs::read_dir(folder)
        .unwrap()
        .map(|f| f.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "db"))
        .collect();
    paths.sort();
    for path in paths {
        let store = Store::open(&path).unwrap();
        store.init_schema().unwrap();
        let once = contents(&store);
        store.init_schema().unwrap();
        assert_eq!(contents(&store), once, "a second run changed {path:?}");
        println!("== {}\n{once}", path.file_name().unwrap().to_string_lossy());
        print!("{}", differences(&shape(&store), &shape(&fresh)));
    }
}

/// A join in flight across the upgrade: the previous build's admit
/// statement wrote a `pending` row into a version 3 database. The new
/// build must read it as waiting for the family, and finish it on the
/// family's acceptance.
#[test]
fn pending_admission_written_by_the_previous_build_completes_after_reopen() {
    use crate::neighborhood::tables::{JoinProgress, MissingApproval, NeighborhoodAcceptance};
    use ed25519_dalek::{Signer as _, SigningKey};

    let path = std::env::temp_dir().join(format!(
        "tinyweb_hood_join_v3_{}_{}.db",
        std::process::id(),
        now_epoch()
    ));
    let _ = std::fs::remove_file(&path);
    let neighborhood = SigningKey::from_bytes(&[0x31; 32]);
    let nf = neighborhood.verifying_key().to_bytes();
    let household = SigningKey::from_bytes(&[0x32; 32]);
    let hf = household.verifying_key().to_bytes();
    let admit = neighborhood
        .sign(&crate::identity::neighborhood_admit_digest(&nf, &hf, 100))
        .to_bytes();
    {
        let store = Store::open(&path).unwrap();
        store.init_schema().unwrap();
        // From cb13243, minus its conflict clause.
        store
            .conn
            .execute_batch(
                "ALTER TABLE neighborhood_members ADD COLUMN household_name TEXT NOT NULL DEFAULT '';",
            )
            .unwrap();
        store
            .conn
            .execute(
                "INSERT INTO neighborhood_members (household_founder_pubkey, household_name, neighborhood_founder_pubkey, status, admitted_at, admit_signature) VALUES (?, 'Household', ?, 'pending', ?, ?)",
                rusqlite::params![&hf[..], &nf[..], 100i64, &admit[..]],
            )
            .unwrap();
        store.conn.execute_batch("DROP TABLE neighborhood_acceptances;").unwrap();
        store.conn.pragma_update(None, "user_version", 3).unwrap();
    }
    let store = Store::open(&path).unwrap();
    store.init_schema().unwrap();
    assert_eq!(
        store.neighborhood_member_try_complete(&hf).unwrap(),
        JoinProgress::Waiting(MissingApproval::Acceptance)
    );
    let accept = household
        .sign(&crate::identity::neighborhood_accept_digest(&nf, "", &hf, &[0xB0; 32], 101))
        .to_bytes();
    store.neighborhood_member_accept(&NeighborhoodAcceptance::new(&hf, &nf, &[0xB0; 32], 101, &accept)).unwrap();
    assert_eq!(store.neighborhood_member_try_complete(&hf).unwrap(), JoinProgress::Completed);
    drop(store);
    let _ = std::fs::remove_file(&path);
}

/// The invites that got stuck on December 22, 2026: the build of that day
/// saved an incoming invite with no name, because the family had none, or
/// with a name the family has since changed. Both read as this family's
/// now, so both can be accepted.
#[test]
fn invites_stranded_by_the_previous_build_name_the_family_after_reopen() {
    let path = std::env::temp_dir().join(format!(
        "tinyweb_hood_invite_v3_{}_{}.db",
        std::process::id(),
        now_epoch()
    ));
    let _ = std::fs::remove_file(&path);
    let founder = [0x32u8; PUBKEY_SIZE];
    {
        let store = Store::open(&path).unwrap();
        store.init_schema().unwrap();
        for (id, name) in [("a1", ""), ("a2", "The Old Name")] {
            store
                .conn
                .execute(
                    "INSERT INTO frontdoor_invites (invite_id, direction, neighborhood_name, neighborhood_dataset, neighborhood_founder_pubkey, neighborhood_household_id, founding_box_url, invited_household_founder_pubkey, invited_household_name, transport, status, verifier_hash, expires_at) VALUES (?, 'incoming', 'Maple', 'hood', ?, 'h', 'https://founding', ?, ?, 'direct', 'delivered', ?, 4000000000)",
                    rusqlite::params![id, &[0x31u8; 32][..], &founder[..], name, &[0u8; 32][..]],
                )
                .unwrap();
        }
        store.conn.execute_batch("DROP TABLE neighborhood_acceptances;").unwrap();
        store.conn.pragma_update(None, "user_version", 3).unwrap();
    }
    let store = Store::open(&path).unwrap();
    store.init_schema().unwrap();
    store.household_set_name("The New Name", &founder, 1).unwrap();
    for id in ["a1", "a2"] {
        let invite = store.founding_invite_get(id).unwrap().unwrap();
        assert_eq!(invite.invited_household_name, "The New Name");
        assert!(invite.is_unresolved() && !invite.is_expired(now_epoch()));
    }
    drop(store);
    let _ = std::fs::remove_file(&path);
}
