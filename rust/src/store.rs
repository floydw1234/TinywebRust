//! SQLite persistence.
//!
//! Rust counterpart of the C storage package `src/packages/sql/`
//! (`schema.c`, `database_gossip.c`, `message_store.c`,
//! `location_store.c`, `gossip_peers.c`, `permissions.c`): schema
//! creation/migration, storing and fetching envelopes/messages and
//! locations, seen-digest deduplication, peer records, and TTL
//! cleanup (default 30 days). Backed by `rusqlite` (bundled SQLite).
//!
//! The C package keeps one global `sqlite3*` handle
//! (`db_init_gossip`/`db_get_handle`/`db_close` in
//! `database_gossip.c`); the Rust port replaces that global with an
//! owned [`Store`] wrapping a `rusqlite::Connection`. Every other
//! public function mirrors the C header it ports (named in its doc
//! comment), with `Result<T, Error>` in place of `int` error codes
//! and owned structs in place of out-params. SQL text, table/column
//! names, index names and pragmas are copied verbatim from the C
//! sources so a database file created by either build is readable
//! by the other.

pub(crate) mod peers;
pub(crate) mod envelopes;
mod schema;

use std::fmt;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use prost::Message as _;
use rusqlite::{params, Connection};

use crate::proto::Envelope;

/// Ed25519 public key size (`PUBKEY_SIZE` in the C headers).
pub const PUBKEY_SIZE: usize = 32;
/// Seen-digest size (`GOSSIP_SEEN_DIGEST_SIZE` in the C headers).
pub const GOSSIP_SEEN_DIGEST_SIZE: usize = 32;
/// Default TTL in seconds: 30 days. This is the `NodeConfig`
/// default `message_ttl_seconds = 60*60*24*30` in
/// `src/packages/utils/config.c`, also written as `2592000` by
/// `scripts/init.c`. The sql package itself never computes a TTL:
/// callers pass `expires_at` explicitly and
/// [`Store::gossip_store_cleanup`] deletes rows at/past it.
pub const DEFAULT_TTL_SECS: u64 = 30 * 24 * 60 * 60;

/// Expiry instant for a payload created at `timestamp` under the
/// default 30-day TTL.
pub fn default_expires_at(timestamp: u64) -> u64 {
    timestamp.saturating_add(DEFAULT_TTL_SECS)
}

/// Error type for all store operations.
#[derive(Debug)]
pub enum Error {
    /// Underlying SQLite failure.
    Sqlite(rusqlite::Error),
    /// Caller supplied a structurally invalid protobuf (the cases
    /// where the C code returns `-1` before touching SQL).
    InvalidArgument(String),
    /// The database was last used by a newer build, whose schema this
    /// one does not know.
    DatabaseTooNew { version: usize, known: usize },
    /// More than 32 distinct permission groups for one role
    /// (`permissions.c` caps `PermissionGroup groups[32]`).
    TooManyPermissionGroups,
    /// Neighborhood removal gate called with a status other
    /// than `removed`/`withdrawn`.
    NeighborhoodInvalidEndStatus,
    /// Removal tombstone refused by timestamp precedence: it
    /// predates the local live row's admission (a stale snapshot
    /// must not kill a re-admitted household).
    NeighborhoodStaleTombstone,
    /// Local member row has a status that is neither live nor
    /// tombstoned, so the removal gate cannot end it.
    NeighborhoodHouseholdNotLive,
    /// Founder setup called on a household that already has
    /// members; founding runs exactly once, on an empty household.
    FounderHouseholdNotEmpty { count: u64 },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Sqlite(e) => write!(f, "sqlite error: {e}"),
            Error::InvalidArgument(m) => write!(f, "invalid argument: {m}"),
            Error::DatabaseTooNew { version, known } => write!(
                f,
                "the database is at schema version {version}, newer than this build knows ({known})"
            ),
            Error::TooManyPermissionGroups => {
                write!(f, "too many permission groups for one role")
            }
            Error::NeighborhoodInvalidEndStatus => {
                write!(f, "invalid neighborhood membership end status")
            }
            Error::NeighborhoodStaleTombstone => {
                write!(f, "stale neighborhood tombstone")
            }
            Error::NeighborhoodHouseholdNotLive => {
                write!(f, "household membership is not live")
            }
            Error::FounderHouseholdNotEmpty { count } => {
                write!(f, "household already has {count} member(s)")
            }
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Sqlite(e) => Some(e),
            _ => None,
        }
    }
}

impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self {
        Error::Sqlite(e)
    }
}

/// Map [`Store::check_actor`] failures into feature-module
/// `ActorNotEnrolled` text.
pub fn actor_gate_message(err: Error) -> String {
    match err {
        Error::InvalidArgument(m) => m,
        other => other.to_string(),
    }
}

/// Store result alias.
pub type Result<T> = std::result::Result<T, Error>;

/// Which membership table [`Store::check_actor`] consults on this
/// dataset: home stores use `users`; neighborhood stores hold no people
/// and ask the member families (`crate::neighborhood::people`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum DatasetKind {
    #[default]
    Home,
    Neighborhood,
}

pub(crate) fn invalid(msg: &str) -> Error {
    Error::InvalidArgument(msg.to_string())
}

pub(crate) fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Lowercase hex encoding of a 32-byte pubkey (`hex_encode_pubkey`
/// in `permissions.c`; users are keyed by hex text in the DB).
/// Byte-wise via [`hex_text_to_bytes`]: never slice a `&str` at byte
/// offsets (that panics on non-ASCII peer input, e.g. a crafted
/// clan-config founder), and never `from_str_radix` a pair (that
/// accepts a leading `+`). Any malformed input is `None`.
pub(crate) fn hex_text_to_pubkey(hex: &str) -> Option<[u8; PUBKEY_SIZE]> {
    if hex.len() != PUBKEY_SIZE * 2 {
        return None;
    }
    let bytes = hex_text_to_bytes(hex)?;
    <[u8; PUBKEY_SIZE]>::try_from(bytes.as_slice()).ok()
}

/// Strict hex decoding to bytes (odd length or a non-hex digit
/// is an error) — the variable-length companion of
/// [`hex_text_to_pubkey`], for hex-encoded signature fields.
pub(crate) fn hex_text_to_bytes(hex: &str) -> Option<Vec<u8>> {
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

pub(crate) fn hex_encode_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

pub(crate) fn hex_encode_pubkey(pubkey: &[u8; PUBKEY_SIZE]) -> String {
    hex_encode_bytes(pubkey)
}

// ---------------------------------------------------------------------------
// SHA-256 (minimal equivalent of OpenSSL `SHA256()`, used by the C
// `*_compute_digest` functions over the protobuf-c packed bytes; here
// over the prost encoding of the same message, which is byte-identical
// for these schemas). Implemented in-file so the port needs no extra
// crate for one hash.
// ---------------------------------------------------------------------------

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub(crate) fn sha256(data: &[u8]) -> [u8; GOSSIP_SEEN_DIGEST_SIZE] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = [0u8; GOSSIP_SEEN_DIGEST_SIZE];
    for (i, v) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&v.to_be_bytes());
    }
    out
}

/// `location_store_compute_digest_envelope`.
pub fn location_store_compute_digest_envelope(
    envelope: &Envelope,
) -> [u8; GOSSIP_SEEN_DIGEST_SIZE] {
    sha256(&envelope.encode_to_vec())
}

// ---------------------------------------------------------------------------
// Store (`database_gossip.c` global handle, as an owned connection)
// ---------------------------------------------------------------------------

/// SQLite store. Replaces the C global handle: [`Store::open`] is
/// `db_init_gossip`, dropping the store is `db_close`.
/// Lock a dataset store, recovering if an earlier holder panicked.
///
/// The one way production code takes a `Mutex<Store>`. A panic while
/// the lock is held poisons the mutex; with plain `.lock().unwrap()`
/// every later request on that dataset then panicked too, and the box
/// stayed wedged until restarted. Recovery here:
///
/// 1. If the panic left a write open (a manual `BEGIN IMMEDIATE`
///    whose `COMMIT` never ran), roll it back, so the database is
///    back at its last committed state and later writes are not
///    swallowed into the abandoned transaction. `rusqlite`
///    `Transaction` guards already roll back on unwind; this covers
///    the manual `BEGIN` paths.
/// 2. Clear the poison, so the next caller takes the fast path.
/// 3. Log once per recovery, so the panic stays visible.
pub fn lock_store(store: &std::sync::Mutex<Store>) -> std::sync::MutexGuard<'_, Store> {
    match store.lock() {
        Ok(guard) => guard,
        Err(poisoned) => {
            let guard = poisoned.into_inner();
            let rolled_back = guard.roll_back_open_write();
            store.clear_poison();
            eprintln!(
                "store: lock poisoned by an earlier panic; recovered ({})",
                match rolled_back {
                    Ok(true) => "rolled back an unfinished write".to_string(),
                    Ok(false) => "no unfinished write".to_string(),
                    Err(e) => format!("rollback of unfinished write failed: {e}"),
                }
            );
            guard
        }
    }
}

pub struct Store {
    /// For the SQL here and in each feature's own `tables` module, and
    /// nothing else.
    pub(crate) conn: Connection,
    dataset_kind: DatasetKind,
    /// What a neighborhood's member families last said about who lives in
    /// them. In memory only.
    pub(crate) answers: crate::neighborhood::people::Answers,
    /// See `has_shared_directs`. Forgotten when that may have changed.
    pub(crate) shared_directs: std::cell::Cell<Option<bool>>,
}

impl Store {
    /// Roll back a transaction left open on this connection (see
    /// [`lock_store`]). `Ok(true)` if one was open and is now rolled
    /// back, `Ok(false)` if the connection was already idle.
    fn roll_back_open_write(&self) -> Result<bool> {
        if self.conn.is_autocommit() {
            return Ok(false);
        }
        self.conn.execute_batch("ROLLBACK")?;
        Ok(true)
    }

    /// `db_init_gossip`: open (or create) a database file and switch
    /// it to WAL mode, exactly like the C code. Unlike C, opening a
    /// second store is fine; there is no global state.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let conn = Connection::open(path)?;
        // C: `PRAGMA journal_mode=WAL;` via sqlite3_exec, fatal on error.
        let _: String = conn.query_row("PRAGMA journal_mode=WAL;", [], |row| row.get(0))?;
        conn.execute_batch("PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000;")?;
        conn.set_prepared_statement_cache_capacity(64);
        Ok(Store {
            conn,
            dataset_kind: DatasetKind::Home,
            answers: Default::default(),
            shared_directs: Default::default(),
        })
    }

    /// In-memory database, for tests. No WAL pragma (meaningless for
    /// `:memory:`, which reports mode `memory`).
    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch("PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000;")?;
        conn.set_prepared_statement_cache_capacity(64);
        Ok(Store {
            conn,
            dataset_kind: DatasetKind::Home,
            answers: Default::default(),
            shared_directs: Default::default(),
        })
    }

    /// Membership gate dataset kind for this store (set on
    /// neighborhood datasets at router construction).
    pub fn dataset_kind(&self) -> DatasetKind {
        self.dataset_kind
    }

    pub fn set_dataset_kind(&mut self, kind: DatasetKind) {
        self.dataset_kind = kind;
    }

    /// Borrow the raw connection (`db_get_handle`) — test
    /// fixtures only, so they can seed/query tables this module
    /// only reads, such as `users`/`roles` for the permission
    /// checks. Production code goes through Store methods,
    /// which own all SQL.
    #[cfg(test)]
    pub fn connection(&self) -> &Connection {
        &self.conn
    }

    /// Make the database ready for use. Every [`Store::open`] is
    /// followed by this, before anything else.
    pub fn init_schema(&self) -> Result<()> {
        schema::upgrade(&self.conn)?;
        self.node_trust_drop_pairing_without_peer()?;
        self.users_member_role_bootstrap()?;
        self.heal_blob_pubkeys()?;
        self.messages_keep_for_good()?;
        self.message_digests_fill()?;
        Ok(())
    }

    /// Upgrade this database again from the very start, for tests that
    /// put it in an older shape by hand.
    #[cfg(test)]
    pub fn upgrade_from_start(&self) {
        self.conn.pragma_update(None, "user_version", 0).unwrap();
        self.init_schema().unwrap();
    }

    /// Heal pubkeys stored in the wrong SQLite storage class.
    ///
    /// `users.pubkey` (and the `fledgling_sponsor_pubkey` /
    /// `removed_by` columns) are hex TEXT by the primary-dataset
    /// convention every reader uses (`user_exists` binds hex text),
    /// but rows written into a neighborhood (hood) dataset by the
    /// founding/admission path landed as raw-byte BLOBs, so a
    /// blob-typed row is invisible to those readers even though it
    /// exists. Rewrite any 32-byte BLOB in those columns to its
    /// lowercase hex text form. Idempotent: correctly-typed rows
    /// are never touched, and running it again rewrites nothing.
    /// A blob row whose hex form already exists as a text row is a
    /// duplicate of that row and is dropped. Blobs that are not
    /// 32 bytes cannot be a pubkey and are left alone.
    ///
    /// The other founding-written pubkey columns were audited and
    /// already match their tables' conventions, so they need no
    /// heal: `devices.member_pubkey`/`device_pubkey`,
    /// and `neighborhood_members.household_founder_pubkey`/
    /// `neighborhood_founder_pubkey` are BLOB columns written with raw bytes,
    /// exactly as the primary dataset writes them.
    ///
    /// Returns how many values were rewritten (duplicates dropped
    /// count as rewritten: they no longer sit in the wrong class).
    pub fn heal_blob_pubkeys(&self) -> Result<usize> {
        let mut healed = 0usize;
        // users.pubkey is UNIQUE: if the hex text row already
        // exists, the blob row is a duplicate and is deleted
        // instead of updated into a constraint violation.
        let blob_pubkeys: Vec<(i64, Vec<u8>)> = {
            let mut stmt = self
                .conn
                .prepare("SELECT id, pubkey FROM users WHERE typeof(pubkey) = 'blob'")?;
            let rows = stmt.query_map([], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?))
            })?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r?);
            }
            out
        };
        for (id, blob) in blob_pubkeys {
            let Some(pubkey) = <[u8; PUBKEY_SIZE]>::try_from(blob.as_slice()).ok() else {
                continue;
            };
            let hex = hex_encode_pubkey(&pubkey);
            let text_exists: i64 = self.conn.query_row(
                "SELECT COUNT(*) FROM users WHERE pubkey = ? AND typeof(pubkey) = 'text'",
                params![hex],
                |row| row.get(0),
            )?;
            if text_exists > 0 {
                self.conn
                    .execute("DELETE FROM users WHERE id = ?", params![id])?;
            } else {
                self.conn.execute(
                    "UPDATE users SET pubkey = ? WHERE id = ?",
                    params![hex, id],
                )?;
            }
            healed += 1;
        }
        for column in ["fledgling_sponsor_pubkey", "removed_by"] {
            let sql = format!(
                "SELECT id, {column} FROM users WHERE typeof({column}) = 'blob'"
            );
            let blob_values: Vec<(i64, Vec<u8>)> = {
                let mut stmt = self.conn.prepare(&sql)?;
                let rows = stmt.query_map([], |row| {
                    Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?))
                })?;
                let mut out = Vec::new();
                for r in rows {
                    out.push(r?);
                }
                out
            };
            for (id, blob) in blob_values {
                let Some(pubkey) = <[u8; PUBKEY_SIZE]>::try_from(blob.as_slice()).ok()
                else {
                    continue;
                };
                let sql = format!("UPDATE users SET {column} = ? WHERE id = ?");
                self.conn
                    .execute(&sql, params![hex_encode_pubkey(&pubkey), id])?;
                healed += 1;
            }
        }
        Ok(healed)
    }
}

/// Copy a blob into a fixed-size array when its length matches
/// exactly; a wrong-length blob reads as zeroes (the
/// `device_from_row` idiom, factored out for the enrollment
/// row mappers).
pub(crate) fn blob_to_array<const N: usize>(blob: &[u8]) -> [u8; N] {
    let mut out = [0u8; N];
    if blob.len() == N {
        out.copy_from_slice(blob);
    }
    out
}

/// [`blob_to_array`] for nullable pubkey columns: NULL (or a
/// wrong-length blob) reads as `None`.
pub(crate) fn blob_to_opt_pubkey(blob: Option<Vec<u8>>) -> Option<[u8; PUBKEY_SIZE]> {
    let blob = blob?;
    if blob.len() == PUBKEY_SIZE {
        Some(blob_to_array(&blob))
    } else {
        None
    }
}

#[cfg(test)]
mod schema_tests;
#[cfg(test)]
mod tests;
