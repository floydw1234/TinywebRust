//! The schema a database ends up with, whatever it started as.

use super::*;
use std::fmt::Write as _;

/// `schema.sql` is the schema of a new database. When a migration
/// changes it, run this with `TINYWEB_WRITE_SCHEMA=1` and review the
/// difference.
const WRITTEN: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/src/store/schema.sql");

fn up_to_date(store: &Store) {
    store.init_schema().unwrap();
    store.neighborhood_family_rosters_init().unwrap();
    store.neighborhood_guest_visits_init().unwrap();
    store.frontdoor_invites_init().unwrap();
    store.backup_keys_init().unwrap();
    store.remote_invites_init().unwrap();
    store.users_remote_columns_init().unwrap();
}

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
    up_to_date(&store);
    let now = as_written(&store);
    if std::env::var_os("TINYWEB_WRITE_SCHEMA").is_some() {
        std::fs::write(WRITTEN, &now).unwrap();
    }
    assert_eq!(now, std::fs::read_to_string(WRITTEN).unwrap());
}

/// Bring copies of real databases up to date and print what they hold:
/// `TINYWEB_DB_COPIES=<folder of .db files> cargo test -- --ignored
/// --nocapture copies_of_real_databases`. It changes the files.
#[test]
#[ignore]
fn copies_of_real_databases() {
    let folder = std::env::var("TINYWEB_DB_COPIES").expect("TINYWEB_DB_COPIES");
    let fresh = Store::open_in_memory().unwrap();
    up_to_date(&fresh);
    let mut paths: Vec<_> = std::fs::read_dir(folder)
        .unwrap()
        .map(|f| f.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "db"))
        .collect();
    paths.sort();
    for path in paths {
        let store = Store::open(&path).unwrap();
        up_to_date(&store);
        let once = contents(&store);
        up_to_date(&store);
        assert_eq!(contents(&store), once, "a second run changed {path:?}");
        println!("== {}\n{once}", path.file_name().unwrap().to_string_lossy());
        print!("{}", differences(&shape(&store), &shape(&fresh)));
    }
}
