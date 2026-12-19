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

mod schema;

use std::fmt;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use prost::Message as _;
use rusqlite::{params, Connection};
use sha2::Digest;

use crate::proto::{
    ClientRequest, ConversationList, ConversationSummary, DeviceCertificate, Envelope,
    EnvelopeHeader, Message, MessageRecipientKeyWrap, RecipientKeyWrap, StoredEnvelope,
};
use crate::family::tables::{HouseholdMemberRole, MembershipKind, ParentLinkRow};
use crate::devices::tables::{device_from_row, DeviceEntry, DeviceStatus};
use crate::visibility::tables::VisibilitySettingRow;
use crate::monitoring::tables::MonitoringSetting;
use crate::backupkeys::tables::BackupKeyRow;
use crate::household::tables::BoxCapabilitiesSetting;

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
/// `CONTENT_LOCATION_UPDATE` from `envelope.proto`; hard-coded by
/// the C location store when reconstructing rows, because
/// `location_updates` has no content-type column.
pub const CONTENT_LOCATION_UPDATE: u32 = 33;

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
/// dataset: home stores use `users`; neighborhood stores use hood
/// roster tables only (no hood `users` rows).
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
fn hex_text_to_bytes(hex: &str) -> Option<Vec<u8>> {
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

fn hex_encode_bytes(bytes: &[u8]) -> String {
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
// Permission model (`src/structs/permission/permission.h`, consumed by
// `permissions.c`). Flag values are copied exactly.
// ---------------------------------------------------------------------------

pub const PERMISSION_SEND_MESSAGE: u64 = 1 << 0;
pub const PERMISSION_READ_MESSAGE: u64 = 1 << 1;
pub const PERMISSION_DELETE_MESSAGE: u64 = 1 << 2;
pub const PERMISSION_EDIT_MESSAGE: u64 = 1 << 3;
pub const PERMISSION_FORWARD_MESSAGE: u64 = 1 << 4;
pub const PERMISSION_SEND_EMERGENCY: u64 = 1 << 5;
pub const PERMISSION_CREATE_GROUP: u64 = 1 << 16;
pub const PERMISSION_DELETE_GROUP: u64 = 1 << 17;
pub const PERMISSION_EDIT_GROUP: u64 = 1 << 18;
pub const PERMISSION_INVITE_USERS: u64 = 1 << 19;
pub const PERMISSION_REMOVE_USERS: u64 = 1 << 20;
pub const PERMISSION_APPROVE_MEMBERS: u64 = 1 << 21;
pub const PERMISSION_MODERATE_GROUP: u64 = 1 << 22;
pub const PERMISSION_VIEW_STATUS: u64 = 1 << 32;
pub const PERMISSION_VIEW_LOCATION: u64 = 1 << 33;
pub const PERMISSION_TRACK_LOCATION: u64 = 1 << 34;
pub const PERMISSION_MANAGE_CONTACTS: u64 = 1 << 35;
pub const PERMISSION_APPROVE_CONTACTS: u64 = 1 << 36;
pub const PERMISSION_MONITOR_ACTIVITY: u64 = 1 << 37;
pub const PERMISSION_SET_BOUNDARIES: u64 = 1 << 38;
pub const PERMISSION_SET_CONTROLS: u64 = 1 << 48;
pub const PERMISSION_VIEW_CONTROLS: u64 = 1 << 49;
pub const PERMISSION_SET_CONTENT_FILTERS: u64 = 1 << 50;
pub const PERMISSION_VIEW_CONTENT_FILTERS: u64 = 1 << 51;
pub const PERMISSION_MANAGE_ROLES: u64 = 1 << 52;
pub const PERMISSION_VIEW_LOGS: u64 = 1 << 53;
pub const PERMISSION_MANAGE_SETTINGS: u64 = 1 << 54;
pub const PERMISSION_VIEW_SETTINGS: u64 = 1 << 55;

pub const CONDITION_ALWAYS: u64 = 1 << 0;
pub const CONDITION_TIME_RESTRICTED: u64 = 1 << 1;
pub const CONDITION_APPROVAL_REQUIRED: u64 = 1 << 2;
pub const CONDITION_EMERGENCY_ONLY: u64 = 1 << 3;

/// `permission_scope_t` from `permission.h`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PermissionScope {
    SelfScope = 0,
    Direct = 1,
    PrimaryGroup = 2,
    ExtendedGroup = 3,
    ContactGroup = 4,
    Community = 5,
    Organization = 6,
    Global = 7,
    SupervisedUsers = 8,
    PeerUsers = 9,
}

impl PermissionScope {
    /// Scope bitmask bit (`1 << scope` in C).
    pub fn bit(self) -> u32 {
        1u32 << (self as u32)
    }
}

/// C `PermissionSet`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PermissionSet {
    pub permissions: u64,
    pub scopes: u32,
    pub conditions: u64,
    pub time_start: u64,
    pub time_end: u64,
}

/// C `Role`. `permission_set_count` is `permission_sets.len()`;
/// the C `created/modified_timestamp` are always 0 for DB-loaded
/// roles ("Not stored in DB" in `permissions.c`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Role {
    pub role_name: String,
    pub permission_sets: Vec<PermissionSet>,
    pub created_timestamp: u64,
    pub modified_timestamp: u64,
}

/// `is_permission_set_active` from `permission.c`.
pub fn is_permission_set_active(set: &PermissionSet, current_time: u64) -> bool {
    if set.conditions & CONDITION_TIME_RESTRICTED == 0 {
        return true;
    }
    if set.time_start > 0 && current_time < set.time_start {
        return false;
    }
    if set.time_end > 0 && current_time > set.time_end {
        return false;
    }
    true
}

/// `has_permission_in_scope` from `permission.c`, over a set list.
pub fn has_permission_in_scope(
    sets: &[PermissionSet],
    permission: u64,
    scope: PermissionScope,
    current_time: u64,
) -> bool {
    sets.iter().any(|s| {
        s.permissions & permission != 0
            && s.scopes & scope.bit() != 0
            && is_permission_set_active(s, current_time)
    })
}

/// C `GossipPeerInfo` (`gossip_peers.h`). The address-book row;
/// `node_pubkey` is display-only and is filled from the
/// `node_trust` table (see [`NodeTrustEntry`]), never stored in
/// `gossip_peers` anymore (DESIGN.md §10).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GossipPeerInfo {
    pub hostname: String,
    pub gossip_port: u16,
    pub api_port: u16,
    pub node_pubkey: [u8; PUBKEY_SIZE],
    pub first_seen: u64,
    pub last_seen: u64,
    pub tags: String,
    /// SHA-256 fingerprint (hex) of this peer box's HTTPS certificate,
    /// learned at pairing or bootstrap. Empty when not yet known.
    pub tls_cert_sha256: String,
}

/// One row of the `node_trust` table: a node/member public key
/// whose gossip this node accepts (the ingest whitelist).
/// Trust lives apart from the `gossip_peers` address book
/// (DESIGN.md §10): discovery/bootstrap write addresses only and
/// can never modify trust; trust rows are written only by
/// explicit trust operations (enrollment, seeding).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeTrustEntry {
    pub node_pubkey: [u8; PUBKEY_SIZE],
    /// Address hint recorded when trust was granted (may be
    /// empty when the grant was not tied to an address).
    pub hostname: String,
    /// Epoch seconds when trust was first granted.
    pub trusted_at: u64,
    /// How trust was granted (`enrollment`, `seed`, `migrated`,
    /// ...), free-form.
    pub source: String,
}

/// One member row for roster replication (every registered
/// user, active or not — merges never delete locals).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RosterUserRow {
    pub pubkey: [u8; PUBKEY_SIZE],
    pub username: String,
    pub is_active: bool,
    pub created_at: u64,
    pub updated_at: u64,
    /// Limited household member (guest of a sponsor kid); syncs via roster.
    pub is_fledgling: bool,
    /// Sponsor member when [`is_fledgling`] (the kid who vouched for them).
    pub fledgling_sponsor_member_pubkey: Option<[u8; PUBKEY_SIZE]>,
    /// Assigned flat role (`founder` | `super_user` | `user` | `fledgling`).
    pub role: HouseholdMemberRole,
    /// Membership kind alongside role (`resident` | `helper`).
    /// A helper has admin powers but is not a resident: no room,
    /// excluded from resident rosters, location and monitoring.
    /// Helpers never propagate to a neighborhood (P2 seam: only
    /// `resident` rows may be projected into a neighborhood roster).
    pub membership_kind: MembershipKind,
    /// Removal tombstone: when the member was removed (epoch
    /// seconds), if ever. `Some` means removed — it wins over
    /// any older active state in roster merges.
    pub removed_at: Option<u64>,
    /// Member who removed this member, when removed.
    pub removed_by: Option<[u8; PUBKEY_SIZE]>,
}

/// Outcome counters from [`Store::roster_merge`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RosterMergeReport {
    pub users_inserted: usize,
    pub users_updated: usize,
    pub devices_inserted: usize,
    pub devices_updated: usize,
    pub trust_inserted: usize,
    pub trust_updated: usize,
    /// Trust entries dropped on import (key not an active device / registered member).
    pub trust_skipped: usize,
    /// Device rows skipped on import (bad/expired cert, removed member, ...).
    pub devices_skipped: usize,
    /// Trust rows removed because a snapshot reported the device revoked.
    pub trust_removed: usize,
    pub parent_links_inserted: usize,
    pub visibility_inserted: usize,
    pub visibility_updated: usize,
    pub monitoring_applied: bool,
    pub box_capabilities_applied: bool,
    /// Backup-key rows applied by roster merge (registrations and clears).
    pub backup_keys_applied: usize,
}

enum RosterUserMerge {
    Inserted,
    Updated,
    Unchanged,
}

/// One row of the `box_pair_requests` table: a box waiting for
/// parent approval to join the household mesh (`POST
/// /sync/pair/request` through approval or denial).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoxPairRequest {
    pub id: i64,
    pub node_pubkey: [u8; PUBKEY_SIZE],
    pub address: String,
    pub gossip_port: u16,
    pub api_port: u16,
    /// Requesting box's TLS certificate pin from `POST /sync/pair/request`.
    pub tls_cert_sha256: Option<String>,
    /// `pending`, `approved`, or `denied`.
    pub status: String,
    pub requested_at: u64,
    pub resolved_at: Option<u64>,
}

/// One member household of a neighborhood dataset (P2): the
/// household founder's member pubkey, with the two signed
/// approvals that admitted it — the neighborhood founder's
/// admit signature and the household founder's accept
/// signature. `status` is `pending` (admitted, not yet
/// accepted) or `active` (both approvals recorded).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NeighborhoodMember {
    pub household_founder_pubkey: [u8; PUBKEY_SIZE],
    pub household_name: String,
    pub neighborhood_founder_pubkey: [u8; PUBKEY_SIZE],
    /// `pending`, `active`, `removed` (by the neighborhood
    /// founder), or `withdrawn` (by the household founder).
    pub status: String,
    pub admitted_at: u64,
    pub admit_signature: Vec<u8>,
    pub accepted_at: Option<u64>,
    pub accept_signature: Vec<u8>,
    /// Tombstone time for `removed`/`withdrawn` rows.
    pub removed_at: Option<u64>,
    /// Neighborhood-founder (removed) or household-founder
    /// (withdrawn) signature over the matching digest.
    pub removed_signature: Vec<u8>,
}

/// Store-side effects of safely ending one member household on
/// this hood dataset (`neighborhood_household_remove_safe`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NeighborhoodHouseholdRemovalReport {
    /// This call landed the tombstone: the row was live
    /// (`pending`/`active`) or absent before the call.
    pub member_tombstoned: bool,
    pub roster_deleted: bool,
    pub visits_closed: usize,
    /// Legacy hood `users` rows deleted (never role/kind UPDATE).
    pub hood_users_deleted: usize,
}

/// One family's member roster as recorded in a neighborhood
/// (hood) dataset (William, Dec 14, 2026): a neighborhood holds
/// families, not individual users, so the hood store keeps, per
/// member household, the founder-signed roster of that family's
/// member pubkeys. `signature` is the household founder's member
/// signature over `identity::neighborhood_roster_digest`; it is
/// empty only for a roster the box itself derived from that
/// family's primary dataset at founding time (attested by the
/// founding proof and the primary roster it was read from).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NeighborhoodFamilyRoster {
    pub household_founder_pubkey: [u8; PUBKEY_SIZE],
    /// Member pubkeys, sorted ascending, deduplicated; always
    /// includes the household founder when stored via the API.
    pub member_pubkeys: Vec<[u8; PUBKEY_SIZE]>,
    pub updated_at: u64,
    pub signature: Vec<u8>,
}

/// One neighborhood guest visit (Dec 15 guest-visits brief): a
/// person from one member family visiting another member family's
/// neighborhood home as a guest. Lives only on the hood dataset.
/// `status` is `pending`, `active`, `denied`, `ended`, `revoked`,
/// `expired`, or `closed_membership`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NeighborhoodGuestVisit {
    pub visit_id: String,
    pub visitor_member_pubkey: [u8; PUBKEY_SIZE],
    pub visitor_household_founder_pubkey: [u8; PUBKEY_SIZE],
    pub host_household_founder_pubkey: [u8; PUBKEY_SIZE],
    pub status: String,
    pub knocked_at: u64,
    pub admitted_at: Option<u64>,
    pub expires_at: Option<u64>,
    pub closed_at: Option<u64>,
    pub knock_signature: Vec<u8>,
    /// Empty when not yet admitted.
    pub admit_signature: Vec<u8>,
    pub closed_by: Option<[u8; PUBKEY_SIZE]>,
    pub close_reason: Option<String>,
}

impl NeighborhoodGuestVisit {
    /// Status as reported to readers at `now`: an active visit
    /// past its expiry reads `expired` with no sweep running.
    pub fn effective_status(&self, now: u64) -> String {
        if self.status == "active" {
            if let Some(exp) = self.expires_at {
                if exp <= now {
                    return "expired".to_string();
                }
            }
        }
        self.status.clone()
    }

    pub fn is_active_at(&self, now: u64) -> bool {
        self.effective_status(now) == "active"
    }
}

/// Day expiry for an admitted guest visit (FINAL knock model,
/// Dec 15, 2026): admission lasts for the day and auto-expires
/// at the next ~02:00 local time strictly after `admitted_at`
/// (box-local wall clock; the social day rolls over at 02:00, so
/// a 01:30 admission still ends at that morning's 02:00). The
/// result is always `> admitted_at` and at most ~25h later.
pub fn guest_visit_day_expiry(admitted_at: u64) -> u64 {
    use chrono::{Local, TimeZone};
    let Some(admitted) = chrono::DateTime::from_timestamp(admitted_at as i64, 0) else {
        return admitted_at.saturating_add(24 * 60 * 60);
    };
    let admitted_local = admitted.with_timezone(&Local);
    for day_offset in 0..3i64 {
        let Some(date) = admitted_local
            .date_naive()
            .checked_add_signed(chrono::Duration::days(day_offset))
        else {
            continue;
        };
        let Some(naive) = date.and_hms_opt(2, 0, 0) else {
            continue;
        };
        // A 02:00 inside a DST gap does not exist locally; skip
        // that date (the "~" in ~02:00 covers the rare shift).
        let Some(candidate) = Local.from_local_datetime(&naive).single() else {
            continue;
        };
        let ts = candidate.timestamp();
        if ts > admitted_at as i64 {
            return ts as u64;
        }
    }
    admitted_at.saturating_add(24 * 60 * 60)
}

/// Signed clan-config of a founded neighborhood (founding flow):
/// written once by the neighborhood founder at
/// `POST /neighborhood/found`, carried by roster sync. Persisted
/// as JSON under `household_config` key `clan_config`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClanConfig {
    pub neighborhood_name: String,
    pub neighborhood_founder_pubkey: [u8; PUBKEY_SIZE],
    /// Founding household id (founding founder member pubkey hex).
    pub household_id: String,
    pub founding_household_name: String,
    pub founded_at: u64,
    /// Neighborhood founder member signature over
    /// `identity::clan_founding_digest` (hex at the JSON layer).
    pub signature: Vec<u8>,
}

impl ClanConfig {
    /// THE clan-config JSON parse — the only one, owned by Store.
    /// The stored blob ([`Store::clan_config_get`]), the sync wire
    /// value, and neighborhood-founder resolution all read through
    /// here, so a blob is a full valid `ClanConfig` everywhere or
    /// nowhere: there is no founder-only scrape that can diverge
    /// from the handlers' read. Required fields:
    /// `neighborhood_name`, `neighborhood_founder_pubkey`
    /// (32-byte hex), `household_id`, `founded_at`, and `signature`
    /// (hex); `founding_household_name` defaults to empty.
    pub fn from_json_value(v: &serde_json::Value) -> Option<ClanConfig> {
        Some(ClanConfig {
            neighborhood_name: v.get("neighborhood_name")?.as_str()?.to_string(),
            neighborhood_founder_pubkey: v
                .get("neighborhood_founder_pubkey")
                .and_then(|x| x.as_str())
                .and_then(hex_text_to_pubkey)?,
            household_id: v.get("household_id")?.as_str()?.to_string(),
            founding_household_name: v
                .get("founding_household_name")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            founded_at: v.get("founded_at")?.as_u64()?,
            signature: v
                .get("signature")
                .and_then(|x| x.as_str())
                .and_then(hex_text_to_bytes)?,
        })
    }

    /// [`Self::from_json_value`] over a raw JSON string.
    pub fn from_json_str(raw: &str) -> Option<ClanConfig> {
        let v: serde_json::Value = serde_json::from_str(raw).ok()?;
        Self::from_json_value(&v)
    }

    /// THE clan-config JSON serialization — the only one, owned by
    /// Store alongside [`Self::from_json_value`]. The stored blob
    /// ([`Store::clan_config_set`]), the sync wire value, and the
    /// founding/clan API responses all read through here, so the
    /// record has exactly one JSON shape in both directions.
    pub fn to_json_value(&self) -> serde_json::Value {
        serde_json::json!({
            "neighborhood_name": self.neighborhood_name,
            "neighborhood_founder_pubkey": hex_encode_pubkey(&self.neighborhood_founder_pubkey),
            "household_id": self.household_id,
            "founding_household_name": self.founding_household_name,
            "founded_at": self.founded_at,
            "signature": hex_encode_bytes(&self.signature),
        })
    }

    /// Whether `signature` verifies as the neighborhood founder's
    /// founding signature over this record's own fields — the one
    /// mapping from typed fields to
    /// `identity::verify_clan_founding`. Ingest gates (founding
    /// handlers, sync apply) call this before persisting; like the
    /// sibling typed setters, `clan_config_set` itself stores
    /// without re-verifying.
    pub fn signature_valid(&self) -> bool {
        crate::identity::verify_clan_founding(
            &self.neighborhood_founder_pubkey,
            &self.household_id,
            &self.neighborhood_name,
            self.founded_at,
            &self.signature,
        )
        .is_ok()
    }
}

/// One durable Front Door founding invitation (founding flow):
/// a row on the issuing founder's box (`outgoing`) or on the
/// invited founder's box (`incoming`). Reuses the remote-intro
/// word-key machinery: only `verifier_hash` of the word key is
/// stored, never the words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoundingInvite {
    pub invite_id: String,
    /// `outgoing` or `incoming`.
    pub direction: String,
    pub neighborhood_name: String,
    /// Hood dataset name on both boxes (e.g. `hood`).
    pub neighborhood_dataset: String,
    pub neighborhood_founder_pubkey: [u8; PUBKEY_SIZE],
    pub neighborhood_household_id: String,
    pub founding_box_url: String,
    pub founding_tls_cert_sha256: Option<String>,
    /// Invited household founder, when known (box-URL delivery
    /// learns it from the target's `GET /datasets`).
    pub invited_household_founder_pubkey: Option<[u8; PUBKEY_SIZE]>,
    pub invited_household_name: String,
    /// JSON array snapshot of member families shown in the
    /// pending-join view: `[{"household_founder_pubkey": hex,
    /// "household_name": str}]`.
    pub member_families_json: String,
    pub target_box_url: String,
    /// `direct` (box-to-box delivered) or `words` (link + 3 words).
    pub transport: String,
    /// `pending`, `delivered`, `accepted`, `declined`, `burned`,
    /// `expired`, or `cancelled`.
    pub status: String,
    pub verifier_hash: [u8; 32],
    pub sealed_payload: String,
    pub failed_attempts: u32,
    /// Issuer member signature over `identity::remote_invite_digest`.
    pub signature: Vec<u8>,
    pub created_at: u64,
    pub expires_at: u64,
    pub resolved_at: Option<u64>,
}

/// One row of the C `nodes` table (`nodes_get_by_id` out-params).
/// Nullable text columns surface as empty strings, as in C.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeRecord {
    pub node_id: String,
    pub node_name: String,
    pub hostname: String,
    pub gossip_port: u16,
    pub api_port: u16,
    pub discovery_mode: String,
    pub hostname_prefix: String,
    pub dns_domain: String,
}

// ---------------------------------------------------------------------------
// SQL text, copied verbatim from the C sources (same tables, columns,
// types, indexes). Query constants keep their C names.
// ---------------------------------------------------------------------------

/// `SQL_SELECT_USER_BY_PUBKEY` (`schema.c`).
pub const SQL_SELECT_USER_BY_PUBKEY: &str =
    "SELECT id, pubkey, username, age, created_at, updated_at, is_active FROM users WHERE pubkey = ?;";
/// `SQL_SELECT_USER_ROLES` (`schema.c`).
pub const SQL_SELECT_USER_ROLES: &str = "SELECT ur.id, ur.user_id, ur.role_id, ur.assigned_at, ur.assigned_by_user_id, r.name as role_name FROM user_roles ur JOIN roles r ON ur.role_id = r.id WHERE ur.user_id = ? AND ur.is_active = 1;";
/// `SQL_SELECT_ROLE_PERMISSIONS` (`schema.c`).
pub const SQL_SELECT_ROLE_PERMISSIONS: &str = "SELECT rp.id, rp.role_id, rp.permission_id, rp.granted_at, rp.granted_by_user_id, rp.scope_flags, rp.condition_flags, rp.time_start, rp.time_end, p.name as permission_name, p.permission_flags, p.category FROM role_permissions rp JOIN permissions p ON rp.permission_id = p.id WHERE rp.role_id = ? AND rp.is_active = 1;";
/// `SQL_INSERT_ROLE_PERMISSION` (`schema.c`).
pub const SQL_INSERT_ROLE_PERMISSION: &str = "INSERT OR REPLACE INTO role_permissions (role_id, permission_id, granted_by_user_id, scope_flags, condition_flags, time_start, time_end) VALUES (?, ?, ?, ?, ?, ?, ?);";
/// `SQL_INSERT_OR_UPDATE_NODE` (`schema.c`).
pub const SQL_INSERT_OR_UPDATE_NODE: &str = "INSERT INTO nodes (node_id, node_name, hostname, gossip_port, api_port, discovery_mode, hostname_prefix, dns_domain, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, strftime('%s','now')) ON CONFLICT(node_id) DO UPDATE SET node_name=excluded.node_name, hostname=excluded.hostname, gossip_port=excluded.gossip_port, api_port=excluded.api_port, discovery_mode=excluded.discovery_mode, hostname_prefix=excluded.hostname_prefix, dns_domain=excluded.dns_domain, updated_at=strftime('%s','now');";
/// `SQL_SELECT_NODE_BY_ID` (`schema.c`).
pub const SQL_SELECT_NODE_BY_ID: &str = "SELECT node_id, node_name, hostname, gossip_port, api_port, discovery_mode, hostname_prefix, dns_domain FROM nodes WHERE node_id = ?;";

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
        Ok(Store {
            conn,
            dataset_kind: DatasetKind::Home,
        })
    }

    /// In-memory database, for tests. No WAL pragma (meaningless for
    /// `:memory:`, which reports mode `memory`).
    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch("PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000;")?;
        Ok(Store {
            conn,
            dataset_kind: DatasetKind::Home,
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
        self.users_member_role_bootstrap()?;
        self.heal_blob_pubkeys()?;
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
    /// `neighborhood_members.household_founder_pubkey`/
    /// `neighborhood_founder_pubkey`, and
    /// `neighborhood_family_rosters.household_founder_pubkey`/
    /// `member_pubkeys` are BLOB columns written with raw bytes,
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

    // -- schema.c: gossip store -------------------------------------

    /// `gossip_store_cleanup`: delete rows with
    /// `expires_at <= now_epoch` from gossip_envelopes and
    /// user_messages (missing tables ignored, as in C) and
    /// gossip_seen (error if missing, as in C). Like the C code this
    /// does NOT touch gossip_messages or location_updates.
    pub fn gossip_store_cleanup(&self, now_epoch: u64) -> Result<()> {
        let now = now_epoch as i64;
        let _ = self.conn.execute(
            "DELETE FROM gossip_envelopes WHERE expires_at <= ?;",
            params![now],
        );
        let _ = self.conn.execute(
            "DELETE FROM user_messages WHERE expires_at <= ?;",
            params![now],
        );
        self.conn.execute(
            "DELETE FROM gossip_seen WHERE expires_at <= ?;",
            params![now],
        )?;
        Ok(())
    }

    /// `gossip_store_has_seen` (also backs `message_store_has_seen`
    /// and `location_store_has_seen`, which delegate to it in C).
    pub fn gossip_store_has_seen(
        &self,
        digest: &[u8; GOSSIP_SEEN_DIGEST_SIZE],
    ) -> Result<bool> {
        let mut stmt = self
            .conn
            .prepare("SELECT 1 FROM gossip_seen WHERE digest = ? LIMIT 1")?;
        let mut rows = stmt.query(params![&digest[..]])?;
        Ok(rows.next()?.is_some())
    }

    /// `gossip_store_mark_seen` (`INSERT OR REPLACE`).
    pub fn gossip_store_mark_seen(
        &self,
        digest: &[u8; GOSSIP_SEEN_DIGEST_SIZE],
        expires_at: u64,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO gossip_seen (digest, expires_at) VALUES (?, ?);",
            params![&digest[..], expires_at as i64],
        )?;
        Ok(())
    }

    /// `gossip_store_save_envelope`. Header fields and the encrypted
    /// payload are stored in separate columns; keywraps go to the
    /// recipients junction table. Invalid keywraps abort the save.
    pub fn gossip_store_save_envelope(
        &self,
        envelope: &Envelope,
        expires_at: u64,
    ) -> Result<()> {
        let header = envelope
            .header
            .as_ref()
            .ok_or_else(|| invalid("envelope header missing"))?;
        if header.sender_pubkey.len() != PUBKEY_SIZE {
            return Err(invalid("invalid sender_pubkey length"));
        }
        if envelope.payload_nonce.len() != 24 {
            return Err(invalid("invalid payload_nonce"));
        }
        if envelope.ephemeral_pubkey.len() != PUBKEY_SIZE {
            return Err(invalid("invalid ephemeral_pubkey"));
        }
        if envelope.payload_ciphertext.is_empty() {
            return Err(invalid("invalid payload_ciphertext"));
        }
        if envelope.signature.len() != 64 {
            return Err(invalid("invalid signature"));
        }
        let group_id: Option<&[u8]> = if header.group_id.is_empty() {
            None
        } else {
            Some(&header.group_id[..])
        };
        self.conn.execute_batch("BEGIN IMMEDIATE")?;
        self.conn.execute(
            "INSERT INTO gossip_envelopes(version, content_type, schema_version, timestamp, sender, group_id, payload_nonce, ephemeral_pubkey, encrypted_payload, signature, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);",
            params![
                header.version as i64,
                header.content_type as i64,
                header.schema_version as i64,
                header.timestamp as i64,
                &header.sender_pubkey[..],
                group_id,
                &envelope.payload_nonce[..],
                &envelope.ephemeral_pubkey[..],
                &envelope.payload_ciphertext[..],
                &envelope.signature[..],
                expires_at as i64,
            ],
        )?;
        let envelope_id = self.conn.last_insert_rowid();
        let mut skipped = 0usize;
        for wrap in &envelope.keywraps {
            if wrap.recipient_pubkey.len() != PUBKEY_SIZE {
                skipped += 1;
                continue;
            }
            if wrap.key_nonce.len() != 24 {
                skipped += 1;
                continue;
            }
            if wrap.wrapped_key.is_empty() {
                skipped += 1;
                continue;
            }
            self.conn.execute(
                "INSERT INTO gossip_envelope_recipients(envelope_id, recipient_pubkey, key_nonce, wrapped_key) VALUES (?, ?, ?, ?);",
                params![
                    envelope_id,
                    &wrap.recipient_pubkey[..],
                    &wrap.key_nonce[..],
                    &wrap.wrapped_key[..]
                ],
            )?;
        }
        if skipped > 0 {
            let _ = self.conn.execute_batch("ROLLBACK");
            eprintln!(
                "gossip_store_save_envelope: skipped {skipped} invalid keywrap rows (envelope not stored)"
            );
            return Err(invalid("envelope had invalid keywrap rows"));
        }
        self.conn.execute_batch("COMMIT")?;
        Ok(())
    }

    /// `gossip_store_fetch_recent_envelopes`. Preserves the C quirk:
    /// `envelope` carries only the `encrypted_payload` column here,
    /// not a serialized envelope (unlike the for-user variant).
    pub fn gossip_store_fetch_recent_envelopes(
        &self,
        limit: u32,
    ) -> Result<Vec<StoredEnvelope>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, version, content_type, schema_version, timestamp, sender, encrypted_payload, expires_at FROM gossip_envelopes ORDER BY timestamp DESC LIMIT ?;",
        )?;
        let rows = stmt.query_map(params![limit as i64], |row| {
            let sender: Vec<u8> = row.get(5)?;
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, i64>(4)?,
                sender,
                row.get::<_, Vec<u8>>(6)?,
                row.get::<_, i64>(7)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, version, content_type, schema_version, timestamp, sender, payload, exp) =
                row?;
            out.push(StoredEnvelope {
                id: id as u64,
                version: version as u32,
                content_type: content_type as u32,
                schema_version: schema_version as u32,
                timestamp: timestamp as u64,
                // C zero-fills sender unless the blob is exactly 32 bytes.
                sender: if sender.len() == PUBKEY_SIZE {
                    sender
                } else {
                    vec![0u8; PUBKEY_SIZE]
                },
                envelope: payload,
                expires_at: exp as u64,
            });
        }
        Ok(out)
    }

    fn envelope_keywraps(
        &self,
        envelope_id: i64,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>, Vec<u8>)>> {
        let mut stmt = self.conn.prepare(
            "SELECT recipient_pubkey, key_nonce, wrapped_key FROM gossip_envelope_recipients WHERE envelope_id = ?;",
        )?;
        let rows = stmt.query_map(params![envelope_id], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, Vec<u8>>(2)?,
            ))
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// `reconstruct_envelope_from_db` (`schema.c`). Returns `None`
    /// for malformed rows, which the C fetch then skips.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn reconstruct_envelope(
        &self,
        id: i64,
        version: u32,
        content_type: u32,
        schema_version: u32,
        timestamp: u64,
        sender: &[u8],
        group_id: Option<&[u8]>,
        payload_nonce: &[u8],
        ephemeral_pubkey: &[u8],
        encrypted_payload: &[u8],
        signature: &[u8],
    ) -> Result<Option<Envelope>> {
        if sender.len() != PUBKEY_SIZE
            || payload_nonce.len() != 24
            || ephemeral_pubkey.len() != PUBKEY_SIZE
            || signature.len() != 64
        {
            return Ok(None);
        }
        let wraps = self.envelope_keywraps(id)?;
        let mut recipients: Vec<Vec<u8>> = Vec::new();
        let mut keywraps: Vec<RecipientKeyWrap> = Vec::new();
        for (pk, nonce, key) in wraps {
            if pk.len() != PUBKEY_SIZE {
                continue;
            }
            recipients.push(pk.clone());
            keywraps.push(RecipientKeyWrap {
                recipient_pubkey: pk,
                key_nonce: nonce,
                wrapped_key: key,
            });
        }
        Ok(Some(Envelope {
            header: Some(EnvelopeHeader {
                version,
                content_type,
                schema_version,
                timestamp,
                sender_pubkey: sender.to_vec(),
                recipients_pubkey: recipients,
                group_id: group_id.map(|g| g.to_vec()).unwrap_or_default(),
            }),
            payload_nonce: payload_nonce.to_vec(),
            ephemeral_pubkey: ephemeral_pubkey.to_vec(),
            payload_ciphertext: encrypted_payload.to_vec(),
            keywraps,
            signature: signature.to_vec(),
        }))
    }

    /// Every stored envelope with its signing digest and
    /// content type — the raw material for box-to-box sync
    /// (see `crate::sync`). Digests are computed from the
    /// reconstructed envelopes, exactly as a peer box holding
    /// the same records would compute them, so two boxes can
    /// compare what they hold without exchanging the records
    /// themselves. Rows that fail reconstruction (bad lengths)
    /// are skipped: they could never verify at ingest on a
    /// peer either.
    pub fn gossip_store_envelopes_with_digests(
        &self,
    ) -> Result<Vec<(u32, [u8; 32], Envelope)>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, version, content_type, schema_version, timestamp, sender, group_id, payload_nonce, ephemeral_pubkey, encrypted_payload, signature FROM gossip_envelopes ORDER BY id ASC;",
        )?;
        let rows = stmt.query_map(params![], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, Vec<u8>>(5)?,
                row.get::<_, Option<Vec<u8>>>(6)?,
                row.get::<_, Vec<u8>>(7)?,
                row.get::<_, Vec<u8>>(8)?,
                row.get::<_, Vec<u8>>(9)?,
                row.get::<_, Vec<u8>>(10)?,
            ))
        })?;
        let mut raw = Vec::new();
        for r in rows {
            raw.push(r?);
        }
        let mut out = Vec::new();
        for (id, v, ct, sv, ts, sender, gid, nonce, eph, payload, sig) in &raw {
            // Node announcements are node-layer presence,
            // not household records: sync never counts,
            // offers, or pulls them (the ingest pipeline
            // refuses them as household content, so counting
            // them would keep two boxes permanently out of
            // sync over a record neither may store).
            if *ct as u32 == crate::gossip::CONTENT_NODE_REGISTRATION {
                continue;
            }
            let env = self.reconstruct_envelope(
                *id,
                *v as u32,
                *ct as u32,
                *sv as u32,
                *ts as u64,
                sender,
                gid.as_deref(),
                nonce,
                eph,
                payload,
                sig,
            )?;
            let Some(env) = env else { continue };
            if let Some(digest) =
                crate::validation::compute_envelope_signing_digest(&env)
            {
                out.push((*ct as u32, digest, env));
            }
        }
        Ok(out)
    }

    /// Whether a gossip content type's sync fingerprint slice
    /// is the set of currently held versions (projection) rather
    /// than every envelope row in `gossip_envelopes`.
    pub fn gossip_store_uses_projection_for_sync(content_type: u32) -> bool {
        crate::content::kind(content_type)
            .and_then(|k| k.rules().table)
            .is_some_and(|t| t.current_only)
    }

    /// Seen digests (serialized-envelope SHA-256) for every
    /// envelope that counts as a currently held record — the
    /// same view the read path uses after projections catch up.
    fn gossip_store_sync_projection_seen_digests(
        &self,
    ) -> Result<std::collections::BTreeSet<[u8; 32]>> {
        let mut projection_failures = 0usize;
        let mut run = |name: &str, f: Result<usize>| {
            if let Err(e) = f {
                projection_failures += 1;
                eprintln!("sync projection {name} failed: {e:?}");
            }
        };
        for table in crate::content::read_tables().filter(|t| t.current_only) {
            run(table.name, (table.project)(self));
        }
        if projection_failures > 0 {
            return Err(invalid(&format!(
                "{projection_failures} projection passes failed; sync fingerprint unavailable"
            )));
        }
        let mut out = std::collections::BTreeSet::new();
        for table in crate::content::read_tables().filter(|t| t.current_only) {
            for digest in self.envelope_digests_from_table(table.name)? {
                out.insert(digest);
            }
        }
        Ok(out)
    }

    fn envelope_digests_from_table(&self, table: &str) -> Result<Vec<[u8; 32]>> {
        let sql = format!("SELECT envelope_digest FROM {table}");
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(params![], |row| {
            let blob: Vec<u8> = row.get(0)?;
            if blob.len() != GOSSIP_SEEN_DIGEST_SIZE {
                return Err(rusqlite::Error::InvalidColumnType(
                    0,
                    "envelope_digest".into(),
                    rusqlite::types::Type::Blob,
                ));
            }
            let mut digest = [0u8; GOSSIP_SEEN_DIGEST_SIZE];
            digest.copy_from_slice(&blob);
            Ok(digest)
        })?;
        let mut out = Vec::new();
        for r in rows {
            match r {
                Ok(digest) => out.push(digest),
                Err(e) => {
                    eprintln!("sync: skipped bad envelope_digest in {table}: {e}");
                }
            }
        }
        Ok(out)
    }

    /// Fold a freshly stored envelope into the read tables, the
    /// same pass [`crate::api::handle_content_submit`] runs after
    /// storage (gossip ingest and box sync ingest included).
    pub fn gossip_ingest_fold_projections(&self, content_type: u32) -> Result<()> {
        self.gossip_ingest_fold_projections_reporting(content_type)
            .map(|_| ())
    }

    /// [`Store::gossip_ingest_fold_projections`], reporting whether
    /// `content_type` is one of the folded types (`Ok(true)`) or has
    /// no projection here (`Ok(false)`).
    pub(crate) fn gossip_ingest_fold_projections_reporting(
        &self,
        content_type: u32,
    ) -> Result<bool> {
        let Some(table) = crate::content::kind(content_type).and_then(|k| k.rules().table) else {
            return Ok(false);
        };
        (table.project)(self)?;
        Ok(true)
    }

    /// Every stored envelope's signing digest, paired with
    /// its content type — the household sync fingerprint's
    /// raw material (see `crate::sync`). For versioned record
    /// types this is only the digest of each currently held
    /// version (matching the read projections), not every
    /// superseded row still present in `gossip_envelopes`.
    pub fn gossip_store_envelope_digests(&self) -> Result<Vec<(u32, [u8; 32])>> {
        let current_seen = self.gossip_store_sync_projection_seen_digests()?;
        let mut out = Vec::new();
        for (ct, signing_digest, env) in self.gossip_store_envelopes_with_digests()? {
            if ct == crate::gossip::CONTENT_NODE_REGISTRATION {
                continue;
            }
            if Self::gossip_store_uses_projection_for_sync(ct) {
                let seen = location_store_compute_digest_envelope(&env);
                if !current_seen.contains(&seen) {
                    continue;
                }
            }
            out.push((ct, signing_digest));
        }
        Ok(out)
    }

    /// The stored envelopes whose signing digests are in
    /// `wanted` — how a box serves a peer's pull list
    /// (crate::sync::missing). Digests the box does not hold
    /// are simply absent from the result; the caller reports
    /// them as unfulfilled.
    pub fn gossip_store_fetch_envelopes_by_digests(
        &self,
        wanted: &[[u8; 32]],
    ) -> Result<Vec<(u32, [u8; 32], Envelope)>> {
        let want: std::collections::BTreeSet<&[u8; 32]> = wanted.iter().collect();
        Ok(self
            .gossip_store_envelopes_with_digests()?
            .into_iter()
            .filter(|(_, digest, _)| want.contains(digest))
            .collect())
    }

    /// `gossip_store_fetch_recent_envelopes_for_user`: envelopes the
    /// user sent or is a recipient of, newest first. Here `envelope`
    /// is the prost-serialized reconstructed envelope, as in C.
    pub fn gossip_store_fetch_recent_envelopes_for_user(
        &self,
        user_pubkey: &[u8; PUBKEY_SIZE],
        limit: u32,
    ) -> Result<Vec<StoredEnvelope>> {
        let mut stmt = self.conn.prepare(
            "SELECT DISTINCT e.id, e.version, e.content_type, e.schema_version, e.timestamp, e.sender, e.group_id, e.payload_nonce, e.ephemeral_pubkey, e.encrypted_payload, e.signature, e.expires_at FROM gossip_envelopes e LEFT JOIN gossip_envelope_recipients r ON e.id = r.envelope_id WHERE e.sender = ? OR r.recipient_pubkey = ? ORDER BY e.timestamp DESC LIMIT ?;",
        )?;
        let rows = stmt.query_map(
            params![&user_pubkey[..], &user_pubkey[..], limit as i64],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, Vec<u8>>(5)?,
                    row.get::<_, Option<Vec<u8>>>(6)?,
                    row.get::<_, Vec<u8>>(7)?,
                    row.get::<_, Vec<u8>>(8)?,
                    row.get::<_, Vec<u8>>(9)?,
                    row.get::<_, Vec<u8>>(10)?,
                    row.get::<_, i64>(11)?,
                ))
            },
        )?;
        let mut raw = Vec::new();
        for r in rows {
            raw.push(r?);
        }
        let mut out = Vec::new();
        for (id, v, ct, sv, ts, sender, gid, nonce, eph, payload, sig, exp) in &raw {
            let env = self.reconstruct_envelope(
                *id,
                *v as u32,
                *ct as u32,
                *sv as u32,
                *ts as u64,
                sender,
                gid.as_deref(),
                nonce,
                eph,
                payload,
                sig,
            )?;
            if let Some(env) = env {
                out.push(StoredEnvelope {
                    id: *id as u64,
                    version: *v as u32,
                    content_type: *ct as u32,
                    schema_version: *sv as u32,
                    timestamp: *ts as u64,
                    sender: sender.clone(),
                    envelope: env.encode_to_vec(),
                    expires_at: *exp as u64,
                });
            }
        }
        Ok(out)
    }

    /// Recent envelopes of one content type, household-wide,
    /// newest first. Broadcast record types (signed household
    /// records with no per-recipient keywraps) are read this
    /// way: the for-user fetch only matches a record when the
    /// fetcher sent it or holds a keywrap, which for these
    /// types means a member never sees another member's
    /// records.
    pub fn gossip_store_fetch_recent_envelopes_by_type(
        &self,
        content_type: u32,
        limit: u32,
    ) -> Result<Vec<StoredEnvelope>> {
        let mut stmt = self.conn.prepare(
            "SELECT e.id, e.version, e.content_type, e.schema_version, e.timestamp, e.sender, e.group_id, e.payload_nonce, e.ephemeral_pubkey, e.encrypted_payload, e.signature, e.expires_at FROM gossip_envelopes e WHERE e.content_type = ? ORDER BY e.timestamp DESC LIMIT ?;",
        )?;
        let rows = stmt.query_map(
            params![content_type as i64, limit as i64],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, Vec<u8>>(5)?,
                    row.get::<_, Option<Vec<u8>>>(6)?,
                    row.get::<_, Vec<u8>>(7)?,
                    row.get::<_, Vec<u8>>(8)?,
                    row.get::<_, Vec<u8>>(9)?,
                    row.get::<_, Vec<u8>>(10)?,
                    row.get::<_, i64>(11)?,
                ))
            },
        )?;
        let mut raw = Vec::new();
        for r in rows {
            raw.push(r?);
        }
        let mut out = Vec::new();
        for (id, v, ct, sv, ts, sender, gid, nonce, eph, payload, sig, exp) in &raw {
            let env = self.reconstruct_envelope(
                *id,
                *v as u32,
                *ct as u32,
                *sv as u32,
                *ts as u64,
                sender,
                gid.as_deref(),
                nonce,
                eph,
                payload,
                sig,
            )?;
            if let Some(env) = env {
                out.push(StoredEnvelope {
                    id: *id as u64,
                    version: *v as u32,
                    content_type: *ct as u32,
                    schema_version: *sv as u32,
                    timestamp: *ts as u64,
                    sender: sender.clone(),
                    envelope: env.encode_to_vec(),
                    expires_at: *exp as u64,
                });
            }
        }
        Ok(out)
    }

    // -- schema.c: versioning and nodes ------------------------------

    /// `nodes_insert_or_update`. `None` prefix/domain bind as the
    /// empty string, exactly as the C code does.
    pub fn nodes_insert_or_update(&self, node: &NodeRecord) -> Result<()> {
        self.conn.execute(
            SQL_INSERT_OR_UPDATE_NODE,
            params![
                node.node_id,
                node.node_name,
                node.hostname,
                node.gossip_port as i64,
                node.api_port as i64,
                node.discovery_mode,
                node.hostname_prefix.as_str(),
                node.dns_domain.as_str(),
            ],
        )?;
        Ok(())
    }

    /// `nodes_get_by_id`: `Ok(None)` is C's "not found" (return 1).
    pub fn nodes_get_by_id(&self, node_id: &str) -> Result<Option<NodeRecord>> {
        let mut stmt = self.conn.prepare(SQL_SELECT_NODE_BY_ID)?;
        let mut rows = stmt.query(params![node_id])?;
        match rows.next()? {
            Some(row) => Ok(Some(NodeRecord {
                node_id: row.get(0)?,
                node_name: row.get(1)?,
                hostname: row.get(2)?,
                gossip_port: row.get::<_, i64>(3)? as u16,
                api_port: row.get::<_, i64>(4)? as u16,
                discovery_mode: row.get(5)?,
                hostname_prefix: row.get::<_, Option<String>>(6)?.unwrap_or_default(),
                dns_domain: row.get::<_, Option<String>>(7)?.unwrap_or_default(),
            })),
            None => Ok(None),
        }
    }

    // -- gossip_peers.c ------------------------------------------------

    /// Stored TLS certificate pin for a gossip peer, if any.
    pub fn gossip_peers_tls_pin_get(&self, hostname: &str) -> Result<Option<String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT tls_cert_sha256 FROM gossip_peers WHERE hostname = ?")?;
        let mut rows = stmt.query(params![hostname])?;
        match rows.next()? {
            Some(row) => {
                let pin: Option<String> = row.get(0)?;
                Ok(pin.filter(|p| !p.is_empty() && crate::tls::is_tls_pin_hex(p)))
            }
            None => Ok(None),
        }
    }

    /// Persist the peer box TLS pin for `hostname` (pairing or bootstrap).
    pub fn gossip_peers_tls_pin_set(&self, hostname: &str, tls_cert_sha256: &str) -> Result<()> {
        if hostname.is_empty() {
            return Err(invalid("hostname is empty"));
        }
        if !crate::tls::is_tls_pin_hex(tls_cert_sha256) {
            return Err(invalid("tls_cert_sha256 is not valid hex"));
        }
        let changed = self.conn.execute(
            "UPDATE gossip_peers SET tls_cert_sha256 = ? WHERE hostname = ?",
            params![tls_cert_sha256, hostname],
        )?;
        if changed == 0 {
            return Err(invalid("unknown gossip peer hostname"));
        }
        Ok(())
    }

    /// `gossip_peers_add_or_update`: address-book write ONLY.
    /// On hostname conflict the ports, `last_seen` and tags are
    /// replaced; `first_seen` is preserved. This never touches
    /// trust (`node_trust`) or the legacy `node_pubkey` column,
    /// so discovery/bootstrap persistence can never erase a
    /// trusted key (DESIGN.md §10). Empty tags bind as NULL.
    pub fn gossip_peers_add_or_update(
        &self,
        hostname: &str,
        gossip_port: u16,
        api_port: u16,
        tags: Option<&str>,
    ) -> Result<()> {
        if hostname.is_empty() {
            return Err(invalid("hostname is empty"));
        }
        let now = now_epoch() as i64;
        let tags: Option<&str> = tags.filter(|t| !t.is_empty());
        self.conn.execute(
            "INSERT INTO gossip_peers (hostname, gossip_port, api_port, first_seen, last_seen, tags) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(hostname) DO UPDATE SET gossip_port=excluded.gossip_port, api_port=CASE WHEN excluded.api_port != 0 THEN excluded.api_port ELSE gossip_peers.api_port END, last_seen=excluded.last_seen, tags=excluded.tags",
            params![
                hostname,
                gossip_port as i64,
                api_port as i64,
                now,
                now,
                tags,
            ],
        )?;
        Ok(())
    }

    /// `gossip_peers_touch`: bump `last_seen`; insert a placeholder
    /// row with zero ports when the hostname is unknown.
    pub fn gossip_peers_touch(&self, hostname: &str) -> Result<()> {
        if hostname.is_empty() {
            return Err(invalid("hostname is empty"));
        }
        let changed = self.conn.execute(
            "UPDATE gossip_peers SET last_seen = ? WHERE hostname = ?",
            params![now_epoch() as i64, hostname],
        )?;
        if changed == 0 {
            self.gossip_peers_add_or_update(hostname, 0, 0, None)?;
        }
        Ok(())
    }

    /// `gossip_peers_fetch_all`, ordered by hostname. The
    /// `node_pubkey` of each row is display-only: it is the
    /// trusted key recorded for that hostname in `node_trust`
    /// (falling back to the legacy column for rows migrated
    /// data has not covered), or all-zero when the peer is not
    /// trusted.
    pub fn gossip_peers_fetch_all(&self) -> Result<Vec<GossipPeerInfo>> {
        let mut stmt = self.conn.prepare(
            "SELECT hostname, gossip_port, api_port, COALESCE((SELECT node_pubkey FROM node_trust WHERE node_trust.hostname = gossip_peers.hostname ORDER BY trusted_at ASC LIMIT 1), node_pubkey), first_seen, last_seen, COALESCE(tags, ''), COALESCE(tls_cert_sha256, '') FROM gossip_peers ORDER BY hostname",
        )?;
        let rows = stmt.query_map(params![], peer_from_row)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Grant trust to a node/member public key (the ingest
    /// whitelist). This is the ONLY write path for trust:
    /// enrollment and explicit seeding call it; discovery and
    /// other address-book writes never do (DESIGN.md §10).
    /// Re-granting an already-trusted key refreshes its
    /// hostname hint and source but keeps the original
    /// `trusted_at`.
    pub fn node_trust_add(
        &self,
        node_pubkey: &[u8; PUBKEY_SIZE],
        hostname: Option<&str>,
        source: &str,
    ) -> Result<()> {
        let hostname: Option<&str> = hostname.filter(|h| !h.is_empty());
        self.conn.execute(
            "INSERT INTO node_trust (node_pubkey, hostname, trusted_at, source) VALUES (?, ?, ?, ?) ON CONFLICT(node_pubkey) DO UPDATE SET hostname=COALESCE(excluded.hostname, node_trust.hostname), source=excluded.source",
            params![&node_pubkey[..], hostname, now_epoch() as i64, source],
        )?;
        Ok(())
    }

    /// Fixed source tagged on trust rows imported via roster merge.
    /// The wire `source` is never honoured, so a peer cannot spoof
    /// `"pairing"`. Roster-imported trust must never satisfy node auth.
    pub const ROSTER_TRUST_SOURCE: &'static str = "roster";

    /// Pairing-grade trust: granted locally by pairing approval,
    /// explicit seeding, or legacy migration — never by roster import
    /// or enrollment. Node-auth (box-to-box) requires this grade.
    pub fn node_trust_is_pairing_trusted(
        &self,
        node_pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<bool> {
        let Some(entry) = self.node_trust_get(node_pubkey)? else {
            return Ok(false);
        };
        Ok(matches!(entry.source.as_str(), "pairing" | "seed" | "migrated"))
    }

    /// Whether `node_pubkey` is currently trusted.
    pub fn node_trust_is_trusted(&self, node_pubkey: &[u8; PUBKEY_SIZE]) -> Result<bool> {
        let mut stmt = self
            .conn
            .prepare("SELECT 1 FROM node_trust WHERE node_pubkey = ?")?;
        let mut rows = stmt.query(params![&node_pubkey[..]])?;
        Ok(rows.next()?.is_some())
    }

    /// Whether gossip ingest may store or forward a record signed
    /// by `sender_pubkey`. Mirrors the roster / sender-trust view
    /// sync uses before device-keyed records are accepted: a
    /// member of this dataset, an active enrolled device, a
    /// roster-merged sender-trust key, or a paired peer *box* node
    /// with explicit (non-migrated) trust. Rows that exist only
    /// because legacy `gossip_peers.node_pubkey` was migrated into
    /// `node_trust` do not authorize ingest.
    pub fn gossip_ingest_sender_is_authorized(
        &self,
        sender_pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<bool> {
        if self.membership().is_member(sender_pubkey)? {
            return Ok(true);
        }
        if self.member_for_device_pubkey(sender_pubkey)?.is_some() {
            return Ok(true);
        }
        let peers = self.gossip_peers_fetch_all()?;
        let is_peer_box = peers.iter().any(|p| {
            p.node_pubkey == *sender_pubkey && p.node_pubkey.iter().any(|b| *b != 0)
        });
        if is_peer_box {
            if let Some(entry) = self.node_trust_get(sender_pubkey)? {
                return Ok(entry.source != "migrated");
            }
            return Ok(false);
        }
        for entry in self.roster_sender_trust_list()? {
            if entry.node_pubkey == *sender_pubkey {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The trust entry for `node_pubkey`, `Ok(None)` when the
    /// key is not trusted.
    pub fn node_trust_get(
        &self,
        node_pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<Option<NodeTrustEntry>> {
        let mut stmt = self.conn.prepare(
            "SELECT node_pubkey, COALESCE(hostname, ''), trusted_at, source FROM node_trust WHERE node_pubkey = ?",
        )?;
        let mut rows = stmt.query(params![&node_pubkey[..]])?;
        match rows.next()? {
            Some(row) => Ok(Some(trust_from_row(row)?)),
            None => Ok(None),
        }
    }

    /// Revoke trust for `node_pubkey`; returns whether an entry
    /// was removed.
    pub fn node_trust_remove(&self, node_pubkey: &[u8; PUBKEY_SIZE]) -> Result<bool> {
        let changed = self.conn.execute(
            "DELETE FROM node_trust WHERE node_pubkey = ?",
            params![&node_pubkey[..]],
        )?;
        Ok(changed > 0)
    }

    /// All trust entries, oldest grant first.
    pub fn node_trust_list(&self) -> Result<Vec<NodeTrustEntry>> {
        let mut stmt = self.conn.prepare(
            "SELECT node_pubkey, COALESCE(hostname, ''), trusted_at, source FROM node_trust ORDER BY trusted_at ASC, node_pubkey ASC",
        )?;
        let rows = stmt.query_map(params![], trust_from_row)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Merge one trust row from a peer roster snapshot. Inserts
    /// when absent; when present, updates only if the remote
    /// `trusted_at` is strictly newer (merge-only, never revokes).
    /// The wire `source` is ignored: imported rows are always tagged
    /// [`Self::ROSTER_TRUST_SOURCE`] so they cannot satisfy node auth.
    /// A locally pairing-grade row is never downgraded by an import.
    pub fn node_trust_merge(&self, entry: &NodeTrustEntry) -> Result<bool> {
        if let Some(local) = self.node_trust_get(&entry.node_pubkey)? {
            if matches!(local.source.as_str(), "pairing" | "seed" | "migrated") {
                return Ok(false);
            }
            if entry.trusted_at <= local.trusted_at {
                return Ok(false);
            }
            let hostname = if entry.hostname.is_empty() {
                local.hostname.clone()
            } else {
                entry.hostname.clone()
            };
            self.conn.execute(
                "UPDATE node_trust SET trusted_at = ?, source = ?, hostname = ? WHERE node_pubkey = ?",
                params![
                    entry.trusted_at as i64,
                    Self::ROSTER_TRUST_SOURCE,
                    hostname,
                    &entry.node_pubkey[..],
                ],
            )?;
            return Ok(true);
        }
        let host = if entry.hostname.is_empty() {
            None
        } else {
            Some(entry.hostname.as_str())
        };
        self.node_trust_add(&entry.node_pubkey, host, Self::ROSTER_TRUST_SOURCE)?;
        Ok(true)
    }

    // -- box pairing (sync /sync/pair/*) ----------------------------

    /// Open or refresh a pending box-pair request for `node_pubkey`.
    /// A duplicate from the same key while `pending` updates
    /// address/ports and `requested_at`. After `denied`, a new
    /// request reopens as `pending`. An already `approved` row is
    /// left unchanged (the same `id` is returned).
    pub fn box_pair_upsert_request(
        &self,
        node_pubkey: &[u8; PUBKEY_SIZE],
        address: &str,
        gossip_port: u16,
        api_port: u16,
        tls_cert_sha256: Option<&str>,
        now: u64,
    ) -> Result<i64> {
        if address.is_empty() {
            return Err(invalid("box pair address is empty"));
        }
        if let Some(pin) = tls_cert_sha256 {
            if !crate::tls::is_tls_pin_hex(pin) {
                return Err(invalid("tls_cert_sha256 is not valid hex"));
            }
        }
        if let Some(existing) = self.box_pair_get_by_pubkey(node_pubkey)? {
            if existing.status == "approved" {
                return Ok(existing.id);
            }
            let status = "pending";
            let resolved_at: Option<i64> = None;
            self.conn.execute(
                "UPDATE box_pair_requests SET address = ?, gossip_port = ?, api_port = ?, tls_cert_sha256 = COALESCE(?, tls_cert_sha256), status = ?, requested_at = ?, resolved_at = ? WHERE node_pubkey = ?",
                params![
                    address,
                    gossip_port as i64,
                    api_port as i64,
                    tls_cert_sha256,
                    status,
                    now as i64,
                    resolved_at,
                    &node_pubkey[..],
                ],
            )?;
            return Ok(existing.id);
        }
        self.conn.execute(
            "INSERT INTO box_pair_requests (node_pubkey, address, gossip_port, api_port, tls_cert_sha256, status, requested_at, resolved_at) VALUES (?, ?, ?, ?, ?, 'pending', ?, NULL)",
            params![
                &node_pubkey[..],
                address,
                gossip_port as i64,
                api_port as i64,
                tls_cert_sha256,
                now as i64,
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn box_pair_get_by_id(&self, id: i64) -> Result<Option<BoxPairRequest>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, node_pubkey, address, gossip_port, api_port, tls_cert_sha256, status, requested_at, resolved_at FROM box_pair_requests WHERE id = ?",
        )?;
        let mut rows = stmt.query(params![id])?;
        match rows.next()? {
            Some(row) => Ok(Some(box_pair_from_row(row)?)),
            None => Ok(None),
        }
    }

    pub fn box_pair_get_by_pubkey(
        &self,
        node_pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<Option<BoxPairRequest>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, node_pubkey, address, gossip_port, api_port, tls_cert_sha256, status, requested_at, resolved_at FROM box_pair_requests WHERE node_pubkey = ?",
        )?;
        let mut rows = stmt.query(params![&node_pubkey[..]])?;
        match rows.next()? {
            Some(row) => Ok(Some(box_pair_from_row(row)?)),
            None => Ok(None),
        }
    }

    pub fn box_pair_list_pending(&self) -> Result<Vec<BoxPairRequest>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, node_pubkey, address, gossip_port, api_port, tls_cert_sha256, status, requested_at, resolved_at FROM box_pair_requests WHERE status = 'pending' ORDER BY requested_at ASC, id ASC",
        )?;
        let rows = stmt.query_map([], box_pair_from_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Mark a pending request approved and enroll the peer in
    /// `node_trust` and `gossip_peers`. Returns `false` when no
    /// matching pending row exists.
    pub fn box_pair_approve(&self, id: i64, now: u64) -> Result<bool> {
        let Some(req) = self.box_pair_get_by_id(id)? else {
            return Ok(false);
        };
        if req.status != "pending" {
            return Ok(false);
        }
        self.conn.execute_batch("BEGIN IMMEDIATE")?;
        let changed = self.conn.execute(
            "UPDATE box_pair_requests SET status = 'approved', resolved_at = ? WHERE id = ? AND status = 'pending'",
            params![now as i64, id],
        )?;
        if changed == 0 {
            let _ = self.conn.execute_batch("ROLLBACK");
            return Ok(false);
        }
        self.conn.execute(
            "INSERT INTO node_trust (node_pubkey, hostname, trusted_at, source) VALUES (?, ?, ?, ?) ON CONFLICT(node_pubkey) DO UPDATE SET hostname=COALESCE(excluded.hostname, node_trust.hostname), source=excluded.source",
            params![
                &req.node_pubkey[..],
                req.address.as_str(),
                now as i64,
                "pairing",
            ],
        )?;
        self.conn.execute(
            "INSERT INTO gossip_peers (hostname, gossip_port, api_port, node_pubkey, first_seen, last_seen, tags) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(hostname) DO UPDATE SET gossip_port=excluded.gossip_port, api_port=CASE WHEN excluded.api_port != 0 THEN excluded.api_port ELSE gossip_peers.api_port END, node_pubkey=excluded.node_pubkey, last_seen=excluded.last_seen, tags=excluded.tags",
            params![
                req.address.as_str(),
                req.gossip_port as i64,
                req.api_port as i64,
                &req.node_pubkey[..],
                now as i64,
                now as i64,
                None::<&str>,
            ],
        )?;
        if let Some(pin) = &req.tls_cert_sha256 {
            self.conn.execute(
                "UPDATE gossip_peers SET tls_cert_sha256 = ? WHERE hostname = ?",
                params![pin, req.address.as_str()],
            )?;
        }
        self.conn.execute_batch("COMMIT")?;
        Ok(true)
    }

    /// Mark a pending request denied. Returns `false` when no
    /// matching pending row exists.
    pub fn box_pair_deny(&self, id: i64, now: u64) -> Result<bool> {
        let changed = self.conn.execute(
            "UPDATE box_pair_requests SET status = 'denied', resolved_at = ? WHERE id = ? AND status = 'pending'",
            params![now as i64, id],
        )?;
        Ok(changed > 0)
    }

    // -- neighborhood member households (P2) ----------------------

    /// Record (or refresh a still-pending) admission. An already
    /// `active` row is never downgraded.
    pub fn neighborhood_member_admit(
        &self,
        household_founder: &[u8; PUBKEY_SIZE],
        household_name: &str,
        neighborhood_founder: &[u8; PUBKEY_SIZE],
        admitted_at: u64,
        admit_signature: &[u8],
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO neighborhood_members (household_founder_pubkey, household_name, neighborhood_founder_pubkey, status, admitted_at, admit_signature) VALUES (?, ?, ?, 'pending', ?, ?) ON CONFLICT(household_founder_pubkey) DO UPDATE SET household_name=excluded.household_name, neighborhood_founder_pubkey=excluded.neighborhood_founder_pubkey, status='pending', admitted_at=excluded.admitted_at, admit_signature=excluded.admit_signature, accepted_at=NULL, accept_signature=X'', removed_at=NULL, removed_signature=X'' WHERE neighborhood_members.status != 'active'",
            params![&household_founder[..], household_name, &neighborhood_founder[..], admitted_at as i64, admit_signature],
        )?;
        Ok(())
    }

    /// Record the household founder's acceptance, activating a
    /// pending admission. Returns `false` when no pending row exists.
    pub fn neighborhood_member_accept(
        &self,
        household_founder: &[u8; PUBKEY_SIZE],
        accepted_at: u64,
        accept_signature: &[u8],
    ) -> Result<bool> {
        let changed = self.conn.execute(
            "UPDATE neighborhood_members SET status='active', accepted_at=?, accept_signature=?, removed_at=NULL, removed_signature=X'' WHERE household_founder_pubkey=? AND status='pending'",
            params![accepted_at as i64, accept_signature, &household_founder[..]],
        )?;
        Ok(changed > 0)
    }

    /// Merge one replicated member row. Live rows: active
    /// beats pending and the newest admission wins, and a stale
    /// live row never resurrects a tombstone. Tombstone rows
    /// (`removed`/`withdrawn`) are never written here: they
    /// delegate to [`Self::neighborhood_household_remove_safe`],
    /// the single owner of the tombstone write, its timestamp
    /// precedence, and the cleanup around it. Used by roster
    /// sync. A precedence refusal is a normal merge outcome
    /// (`Ok`), matching this function's historical contract.
    pub fn neighborhood_member_merge(&self, m: &NeighborhoodMember) -> Result<()> {
        if m.status == "removed" || m.status == "withdrawn" {
            return match self.neighborhood_household_remove_safe(m) {
                Ok(_) => Ok(()),
                Err(Error::NeighborhoodStaleTombstone) => Ok(()),
                Err(e) => Err(e),
            };
        }
        if let Some(local) = self.neighborhood_member_get(&m.household_founder_pubkey)? {
            let local_tombstone = local.status == "removed" || local.status == "withdrawn";
            if local_tombstone {
                // A stale non-tombstone never resurrects a removed
                // household; compare against the incoming row's
                // buy-in time (accept when present, else admit).
                let incoming_ts = m.accepted_at.unwrap_or(m.admitted_at);
                if incoming_ts <= local.removed_at.unwrap_or(0) {
                    return Ok(());
                }
            } else {
                if local.status == "active" && m.status != "active" {
                    return Ok(());
                }
                if m.status != "active" && m.admitted_at <= local.admitted_at {
                    return Ok(());
                }
            }
        }
        self.conn.execute(
            "INSERT OR REPLACE INTO neighborhood_members (household_founder_pubkey, household_name, neighborhood_founder_pubkey, status, admitted_at, admit_signature, accepted_at, accept_signature, removed_at, removed_signature) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            params![&m.household_founder_pubkey[..], m.household_name, &m.neighborhood_founder_pubkey[..], m.status, m.admitted_at as i64, &m.admit_signature[..], m.accepted_at.map(|v| v as i64), &m.accept_signature[..], m.removed_at.map(|v| v as i64), &m.removed_signature[..]],
        )?;
        Ok(())
    }

    /// Single gate for ending one member household on this hood
    /// copy, and the only writer of tombstone
    /// (`removed`/`withdrawn`) member rows. `member` is the
    /// tombstone row to land: the hood household id is
    /// `member.household_founder_pubkey`, and the admission
    /// fields travel with it so a tombstone can land on a copy
    /// that never saw the household live. Callers must verify
    /// the tombstone signature before invoking (the API handler
    /// verifies the signed call; roster sync's parser verifies
    /// replicated rows).
    ///
    /// Timestamp precedence (the one tombstone rule, formerly
    /// duplicated in `neighborhood_member_merge`): against a
    /// live local row the tombstone wins only at or after the
    /// local `admitted_at` — an older tombstone is refused with
    /// [`Error::NeighborhoodStaleTombstone`] and nothing is
    /// written or cleaned up, so a stale snapshot cannot kill a
    /// re-admitted household. Against an already-tombstoned
    /// local row the newer tombstone wins (older keeps the
    /// local fields); either way cleanup still runs. With no
    /// local row the tombstone row is inserted as-is.
    ///
    /// On the success paths: lands the winning tombstone, then
    /// drops the family roster, closes guest visits, and
    /// deletes legacy hood `users` rows for that household
    /// (DELETE only — never in-place role/`membership_kind`
    /// mutation). Idempotent when the row is already
    /// tombstoned. Surfaces store errors; callers match the
    /// typed [`Error`] variants, never message text.
    pub fn neighborhood_household_remove_safe(
        &self,
        member: &NeighborhoodMember,
    ) -> Result<NeighborhoodHouseholdRemovalReport> {
        if member.status != "removed" && member.status != "withdrawn" {
            return Err(Error::NeighborhoodInvalidEndStatus);
        }
        let Some(removed_at) = member.removed_at else {
            return Err(invalid("neighborhood tombstone missing removed_at"));
        };
        let household_id = &member.household_founder_pubkey;
        let mut report = NeighborhoodHouseholdRemovalReport::default();
        let write_tombstone = |store: &Self| -> Result<()> {
            store.conn.execute(
                "INSERT OR REPLACE INTO neighborhood_members (household_founder_pubkey, household_name, neighborhood_founder_pubkey, status, admitted_at, admit_signature, accepted_at, accept_signature, removed_at, removed_signature) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                params![&member.household_founder_pubkey[..], member.household_name, &member.neighborhood_founder_pubkey[..], member.status, member.admitted_at as i64, &member.admit_signature[..], member.accepted_at.map(|v| v as i64), &member.accept_signature[..], member.removed_at.map(|v| v as i64), &member.removed_signature[..]],
            )?;
            Ok(())
        };
        match self.neighborhood_member_get(household_id)? {
            None => {
                write_tombstone(self)?;
                report.member_tombstoned = true;
            }
            Some(row) if row.status == "pending" || row.status == "active" => {
                if removed_at < row.admitted_at {
                    return Err(Error::NeighborhoodStaleTombstone);
                }
                write_tombstone(self)?;
                report.member_tombstoned = true;
            }
            Some(row) if row.status == "removed" || row.status == "withdrawn" => {
                let local_at = row
                    .removed_at
                    .unwrap_or(row.accepted_at.unwrap_or(row.admitted_at));
                if removed_at >= local_at {
                    write_tombstone(self)?;
                }
            }
            Some(_) => return Err(Error::NeighborhoodHouseholdNotLive),
        }
        let mut user_pubkeys = vec![*household_id];
        if let Some(roster) = self.neighborhood_family_roster_get(household_id)? {
            for pk in roster.member_pubkeys {
                if !user_pubkeys.contains(&pk) {
                    user_pubkeys.push(pk);
                }
            }
        }
        report.roster_deleted = self.neighborhood_family_roster_delete(household_id)?;
        report.visits_closed =
            self.neighborhood_guest_visits_close_for_household(household_id, removed_at, None)?;
        for pk in user_pubkeys {
            let hex = hex_encode_pubkey(&pk);
            report.hood_users_deleted += self.conn.execute(
                "DELETE FROM users WHERE pubkey = ?",
                params![hex],
            )?;
        }
        Ok(report)
    }

    /// Delete a still-`pending` admission (decline cleanup:
    /// a declined family leaves nothing in the clan).
    /// Returns whether a row was deleted.
    pub fn neighborhood_member_delete_pending(
        &self,
        household_founder: &[u8; PUBKEY_SIZE],
    ) -> Result<bool> {
        let changed = self.conn.execute(
            "DELETE FROM neighborhood_members WHERE household_founder_pubkey=? AND status='pending'",
            params![&household_founder[..]],
        )?;
        Ok(changed > 0)
    }

    /// Drop one hood mesh peer by node pubkey: its pairing
    /// trust row plus every gossip row recorded for that key.
    /// The single per-peer drop owner (whole-mesh drop below
    /// loops over it; founder-initiated remove unpairs one
    /// peer through it). Returns rows dropped. Surfaces store
    /// errors to the caller.
    pub fn neighborhood_drop_mesh_peer(
        &self,
        node_pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<usize> {
        // Capture the gossip rows for this key BEFORE removing
        // its trust row: fetch_all resolves a row's node_pubkey
        // through the trust map, so after the trust removal the
        // same rows read as keyless and would survive the drop.
        let hostnames: Vec<String> = self
            .gossip_peers_fetch_all()?
            .iter()
            .filter(|p| p.node_pubkey == *node_pubkey)
            .map(|p| p.hostname.clone())
            .collect();
        let mut dropped = 0usize;
        for hostname in &hostnames {
            if self.gossip_peers_remove(hostname)? {
                dropped += 1;
            }
        }
        if self.node_trust_remove(node_pubkey)? {
            dropped += 1;
        }
        Ok(dropped)
    }

    /// Drop every hood mesh peer (pairing trust + gossip row).
    /// Used when this hood copy is purge-due (see
    /// [`Self::hood_purge_due`]: a local household `removed` by
    /// the neighborhood, or the founding household tombstoned
    /// on a non-founder box) so replication stops. A local
    /// self-withdrawal keeps its mesh peers: rejoin approval
    /// still lands by replication.
    pub fn neighborhood_drop_mesh_peers(&self) -> Result<usize> {
        let peers = self.gossip_peers_fetch_all()?;
        let mut dropped = 0usize;
        for peer in &peers {
            if peer.node_pubkey.iter().any(|b| *b != 0) {
                dropped += self.neighborhood_drop_mesh_peer(&peer.node_pubkey)?;
            }
        }
        // Legacy gossip rows with no trusted key are keyed by
        // hostname only; drop those by hostname here.
        for peer in &peers {
            if peer.node_pubkey.iter().all(|b| *b == 0)
                && self.gossip_peers_remove(&peer.hostname)?
            {
                dropped += 1;
            }
        }
        Ok(dropped)
    }

    pub fn neighborhood_member_get(
        &self,
        household_founder: &[u8; PUBKEY_SIZE],
    ) -> Result<Option<NeighborhoodMember>> {
        let mut stmt = self.conn.prepare(
            "SELECT household_founder_pubkey, household_name, neighborhood_founder_pubkey, status, admitted_at, admit_signature, accepted_at, accept_signature, removed_at, removed_signature FROM neighborhood_members WHERE household_founder_pubkey = ?",
        )?;
        let mut rows = stmt.query(params![&household_founder[..]])?;
        match rows.next()? {
            Some(row) => Ok(Some(neighborhood_member_from_row(row)?)),
            None => Ok(None),
        }
    }

    pub fn neighborhood_members_list(&self) -> Result<Vec<NeighborhoodMember>> {
        let mut stmt = self.conn.prepare(
            "SELECT household_founder_pubkey, household_name, neighborhood_founder_pubkey, status, admitted_at, admit_signature, accepted_at, accept_signature, removed_at, removed_signature FROM neighborhood_members ORDER BY household_founder_pubkey ASC",
        )?;
        let rows = stmt.query_map([], neighborhood_member_from_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Store (replace) one family's roster record in this hood
    /// store. Member keys are sorted and deduplicated, and the
    /// household founder is always included.
    pub fn neighborhood_family_roster_set(
        &self,
        roster: &NeighborhoodFamilyRoster,
    ) -> Result<()> {
        let mut members = roster.member_pubkeys.clone();
        if !members.contains(&roster.household_founder_pubkey) {
            members.push(roster.household_founder_pubkey);
        }
        members.sort();
        members.dedup();
        let mut blob = Vec::with_capacity(members.len() * PUBKEY_SIZE);
        for member in &members {
            blob.extend_from_slice(member);
        }
        self.conn.execute(
            "INSERT INTO neighborhood_family_rosters (household_founder_pubkey, member_pubkeys, updated_at, signature) VALUES (?, ?, ?, ?) ON CONFLICT(household_founder_pubkey) DO UPDATE SET member_pubkeys=excluded.member_pubkeys, updated_at=excluded.updated_at, signature=excluded.signature",
            params![&roster.household_founder_pubkey[..], blob, roster.updated_at as i64, &roster.signature[..]],
        )?;
        Ok(())
    }

    pub fn neighborhood_family_roster_get(
        &self,
        household_founder: &[u8; PUBKEY_SIZE],
    ) -> Result<Option<NeighborhoodFamilyRoster>> {
        let mut stmt = self.conn.prepare(
            "SELECT household_founder_pubkey, member_pubkeys, updated_at, signature FROM neighborhood_family_rosters WHERE household_founder_pubkey = ?",
        )?;
        let mut rows = stmt.query(params![&household_founder[..]])?;
        match rows.next()? {
            Some(row) => Ok(Some(neighborhood_family_roster_from_row(row)?)),
            None => Ok(None),
        }
    }

    /// Delete one family's roster copy. Used when the household
    /// is removed or withdrawn: the copy must stop authorizing
    /// its keys and stop being advertised to peers.
    pub fn neighborhood_family_roster_delete(
        &self,
        household_founder: &[u8; PUBKEY_SIZE],
    ) -> Result<bool> {
        let changed = self.conn.execute(
            "DELETE FROM neighborhood_family_rosters WHERE household_founder_pubkey = ?",
            params![&household_founder[..]],
        )?;
        Ok(changed > 0)
    }

    /// Accept a replicated roster copy from a peer box. Copies
    /// only: the home box stays the authority, so the household
    /// founder signature over
    /// `identity::neighborhood_roster_digest` must verify, and
    /// the copy is stored only when strictly newer (by its signed
    /// `updated_at`) than the copy already held. Returns whether
    /// the copy was stored. An unsigned or forged roster, and a
    /// stale or equal one, are refused.
    pub fn neighborhood_family_roster_merge_replicated(
        &self,
        roster: &NeighborhoodFamilyRoster,
    ) -> Result<bool> {
        if roster.signature.len() != 64 {
            return Ok(false);
        }
        if crate::identity::verify_neighborhood_roster(
            &roster.household_founder_pubkey,
            &roster.member_pubkeys,
            roster.updated_at,
            &roster.signature,
        )
        .is_err()
        {
            return Ok(false);
        }
        if let Some(existing) = self.neighborhood_family_roster_get(&roster.household_founder_pubkey)? {
            if roster.updated_at <= existing.updated_at {
                return Ok(false);
            }
        }
        self.neighborhood_family_roster_set(roster)?;
        Ok(true)
    }

    pub fn neighborhood_family_rosters_list(&self) -> Result<Vec<NeighborhoodFamilyRoster>> {
        let mut stmt = self.conn.prepare(
            "SELECT household_founder_pubkey, member_pubkeys, updated_at, signature FROM neighborhood_family_rosters ORDER BY household_founder_pubkey ASC",
        )?;
        let rows = stmt.query_map([], neighborhood_family_roster_from_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Whether this hood copy must purge (hood-removal purge):
    /// the one store-owned predicate every retirement caller
    /// reads (router dispatch, remove/withdraw handler tail,
    /// sync replication stop). Purge is due, at the tombstone
    /// time, when a household this box hosts was `removed` by
    /// the neighborhood, or when the founding household is
    /// tombstoned (`removed`/`withdrawn` — the founder-side
    /// dissolve) and the founder household is not local here.
    /// A household this box hosts that withdrew ITSELF
    /// (`withdrawn`) is never purge-due: the local copy keeps
    /// the neighborhood record flagged withdrawn (the member
    /// row's `withdrawn` status is the flag, written by
    /// [`Self::neighborhood_household_remove_safe`], the same
    /// single tombstone writer) until rejoin approval clears
    /// it through the ordinary admit/accept path.
    pub fn hood_purge_due(
        &self,
        local_household_founders: &[[u8; PUBKEY_SIZE]],
    ) -> Result<Option<u64>> {
        let members = self.neighborhood_members_list()?;
        for local in local_household_founders {
            if let Some(row) = members.iter().find(|m| m.household_founder_pubkey == *local) {
                if row.status == "removed" {
                    return Ok(Some(row.removed_at.unwrap_or(0)));
                }
            }
        }
        if let Some(founder) = self.hood_neighborhood_founder_pubkey_checked()? {
            if !local_household_founders.contains(&founder) {
                if let Some(row) =
                    members.iter().find(|m| m.household_founder_pubkey == founder)
                {
                    if row.status == "removed" || row.status == "withdrawn" {
                        return Ok(Some(row.removed_at.unwrap_or(0)));
                    }
                }
            }
        }
        Ok(None)
    }

    /// Whether `pubkey` founds a household whose member row on
    /// this hood copy is `withdrawn` (self-withdrawal flag).
    /// The withdrawn-founder read exemption in request auth
    /// reads through here; every other gate treats the
    /// household as not-a-member.
    pub fn hood_withdrawn_household_founder(
        &self,
        pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<bool> {
        Ok(matches!(
            self.neighborhood_member_get(pubkey)?,
            Some(row) if row.status == "withdrawn"
        ))
    }

    /// Verified replicated household founder: `pubkey` heads a
    /// family whose only hood evidence on this box is a signed
    /// `neighborhood_family_rosters` row naming `pubkey` as its
    /// household founder and as a member, with a signature that
    /// verifies under that founder key. A tombstoned
    /// (`removed`/`withdrawn`) member row for `pubkey` refuses
    /// regardless of any roster copy still held (e.g. a stale
    /// copy re-landed after the tombstone): withdrawn and
    /// removed households grant no access.
    pub fn hood_replicated_household_founder_authorized(
        &self,
        pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<bool> {
        if let Some(row) = self.neighborhood_member_get(pubkey)? {
            if row.status == "removed" || row.status == "withdrawn" {
                return Ok(false);
            }
        }
        let rosters = self.neighborhood_family_rosters_list()?;
        Ok(rosters.iter().any(|roster| {
            roster.household_founder_pubkey == *pubkey
                && roster.member_pubkeys.contains(pubkey)
                && !roster.signature.is_empty()
                && crate::identity::verify_neighborhood_roster(
                    &roster.household_founder_pubkey,
                    &roster.member_pubkeys,
                    roster.updated_at,
                    &roster.signature,
                )
                .is_ok()
        }))
    }

    /// The neighborhood (clan) founder member key for this hood
    /// dataset: the founder of [`Self::clan_config_get`] when the
    /// stored blob parses as a full `ClanConfig` (the single
    /// Store-owned parse — a partial blob is unfounded here
    /// exactly as it is for the handlers), else the shared
    /// `neighborhood_founder_pubkey` on `active` member rows
    /// (replication stage before clan lands). Hood authority
    /// never comes from a hood `users` row: hood datasets hold
    /// no home-style users (CB-1 / roster-only actor gate), so
    /// this resolver reads only the clan config and member rows.
    pub fn hood_neighborhood_founder_pubkey(&self) -> Option<[u8; PUBKEY_SIZE]> {
        self.hood_neighborhood_founder_pubkey_checked().ok().flatten()
    }

    /// Checked form of [`Self::hood_neighborhood_founder_pubkey`]:
    /// the one founder-resolver body. A storage failure on the
    /// clan-config or member-rows read propagates as `Err` here
    /// (CS-4 taxonomy for touched membership reads such as
    /// `hood_member_role`); the `Option` facade above keeps the
    /// founding/discovery callers' unfounded-is-`None` contract.
    /// The clan source still reads through the single parse
    /// ([`ClanConfig::from_json_str`]): absent or malformed blob
    /// attests nothing from the config source and the member-rows
    /// fallback applies, exactly as in the facade.
    pub(crate) fn hood_neighborhood_founder_pubkey_checked(
        &self,
    ) -> Result<Option<[u8; PUBKEY_SIZE]>> {
        if let Some(raw) = self.clan_config_raw_get()? {
            if let Some(config) = ClanConfig::from_json_str(&raw) {
                return Ok(Some(config.neighborhood_founder_pubkey));
            }
        }
        let members = self.neighborhood_members_list()?;
        let mut neighborhood_founder: Option<[u8; PUBKEY_SIZE]> = None;
        for row in &members {
            if row.status != "active" {
                continue;
            }
            neighborhood_founder = Some(row.neighborhood_founder_pubkey);
        }
        Ok(neighborhood_founder)
    }

    /// Hood family-membership check (William, Dec 14, 2026):
    /// `pubkey` may use this neighborhood when it founds an
    /// `active` member household, appears in the stored roster
    /// of an `active` member family, or is the neighborhood
    /// founder named by the clan config (or by an active member
    /// row's neighborhood founder). There are no hood users:
    /// the `users` table of a hood store is never consulted.
    pub fn hood_family_member_authorized(
        &self,
        pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<bool> {
        Ok(self.hood_member_role(pubkey)?.is_some())
    }

    /// The role `pubkey` holds by family membership on this
    /// (hood) dataset, or `None` when it has no home here. The
    /// household founder of an `active` member family and the
    /// neighborhood founder hold `Founder`; any other key in an
    /// active family's registered roster holds `User`. A roster
    /// carrying a non-empty signature must verify under its
    /// household founder or it attests nothing (an empty signature
    /// is the founding-derived roster, attested by the founding
    /// proof itself). There are no hood users: this reads only
    /// `neighborhood_members`, `neighborhood_family_rosters`, and
    /// the clan config, never the `users` table.
    pub fn hood_member_role(
        &self,
        pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<Option<HouseholdMemberRole>> {
        let run = (|| -> Result<Option<HouseholdMemberRole>> {
            let members = self.neighborhood_members_list()?;
            // A tombstoned household (`removed`/`withdrawn`)
            // grants no access here — including the clan-founder
            // and replicated-founder paths below, which would
            // otherwise authorize a withdrawn founder (its own
            // household row is the flag; roster gates read it
            // through this owner, never a reconstruction).
            for row in &members {
                if row.household_founder_pubkey == *pubkey
                    && (row.status == "removed" || row.status == "withdrawn")
                {
                    return Ok(None);
                }
            }
            for row in &members {
                if row.status != "active" {
                    continue;
                }
                if row.household_founder_pubkey == *pubkey {
                    return Ok(Some(HouseholdMemberRole::Founder));
                }
            }
            if self.hood_neighborhood_founder_pubkey_checked()? == Some(*pubkey) {
                return Ok(Some(HouseholdMemberRole::Founder));
            }
            for roster in self.neighborhood_family_rosters_list()? {
                if !roster.member_pubkeys.contains(pubkey) {
                    continue;
                }
                let verified = !roster.signature.is_empty()
                    && crate::identity::verify_neighborhood_roster(
                        &roster.household_founder_pubkey,
                        &roster.member_pubkeys,
                        roster.updated_at,
                        &roster.signature,
                    )
                    .is_ok();
                // Replicated founder: a founder-signed roster copy
                // is self-attesting for its own household founder,
                // even when no `active` member row has landed on
                // this box (membership by roster replication, not
                // local seeding). Without this, lobby presence
                // verification (`hood_family_member_authorized`) and
                // every hood auth gate refused that founder.
                // Ordinary members still require an active row.
                // The rule itself is owned by
                // `hood_replicated_household_founder_authorized`.
                if roster.household_founder_pubkey == *pubkey
                    && self.hood_replicated_household_founder_authorized(pubkey)?
                {
                    return Ok(Some(HouseholdMemberRole::Founder));
                }
                let active = members.iter().any(|row| {
                    row.status == "active"
                        && row.household_founder_pubkey == roster.household_founder_pubkey
                });
                if !active {
                    continue;
                }
                if !roster.signature.is_empty() && !verified {
                    continue;
                }
                return Ok(Some(if roster.household_founder_pubkey == *pubkey {
                    HouseholdMemberRole::Founder
                } else {
                    HouseholdMemberRole::User
                }));
            }
            Ok(None)
        })();
        run
    }

    /// Household founder for `member` on this hood dataset, from
    /// the membership graph (`neighborhood_members` and verified
    /// family rosters). Returns `None` when the member belongs to
    /// no `active` household here.
    pub fn hood_household_founder_for_member(
        &self,
        member: &[u8; PUBKEY_SIZE],
    ) -> Result<Option<[u8; PUBKEY_SIZE]>> {
        let members = self.neighborhood_members_list()?;
        for row in &members {
            if row.status != "active" {
                continue;
            }
            if row.household_founder_pubkey == *member {
                return Ok(Some(*member));
            }
        }
        for roster in self.neighborhood_family_rosters_list()? {
            if !roster.member_pubkeys.contains(member) {
                continue;
            }
            let active = members.iter().any(|row| {
                row.status == "active"
                    && row.household_founder_pubkey == roster.household_founder_pubkey
            });
            if active {
                return Ok(Some(roster.household_founder_pubkey));
            }
        }
        Ok(None)
    }

    /// Whether this dataset holds at least one `active` hood
    /// member family (a family with a home here).
    pub fn has_active_hood_families(&self) -> Result<bool> {
        Ok(self
            .neighborhood_members_list()?
            .iter()
            .any(|r| r.status == "active"))
    }

    /// Certificate-based device trust for `member` on this dataset.
    /// Hood datasets hold replicated `devices` rows (roster sync or
    /// family-home replication); there is no roster membership
    /// fallback that ignores `device_pubkey`.
    pub fn device_trusted_for_member(
        &self,
        member_pubkey: &[u8; PUBKEY_SIZE],
        device_pubkey: &[u8; PUBKEY_SIZE],
        now: u64,
    ) -> Result<bool> {
        self.device_is_trusted(member_pubkey, device_pubkey, now)
    }

    /// Single feature-ingest actor gate for this dataset:
    /// membership per [`Self::dataset_kind`] plus enrolled,
    /// trusted device on this store's `devices` table.
    pub fn check_actor(
        &self,
        member_pubkey: &[u8; PUBKEY_SIZE],
        device_pubkey: &[u8; PUBKEY_SIZE],
        now: u64,
    ) -> Result<()> {
        if !self.membership().is_member_or_guest(member_pubkey, now)? {
            return Err(Error::InvalidArgument(format!(
                "member={} is not registered",
                hex_encode_pubkey(member_pubkey)
            )));
        }
        if !self.device_is_trusted(member_pubkey, device_pubkey, now)? {
            return Err(Error::InvalidArgument(format!(
                "member={} device={}",
                hex_encode_pubkey(member_pubkey),
                hex_encode_pubkey(device_pubkey),
            )));
        }
        Ok(())
    }

    /// Member-only half of [`Self::check_actor`] (e.g. call peer
    /// that is named without a device on the record).
    pub fn check_actor_member(&self, member_pubkey: &[u8; PUBKEY_SIZE]) -> Result<()> {
        let now = now_epoch();
        if !self.membership().is_member_or_guest(member_pubkey, now)? {
            return Err(Error::InvalidArgument(format!(
                "member={} is not registered",
                hex_encode_pubkey(member_pubkey)
            )));
        }
        Ok(())
    }

    /// Copy active device rows for one member from `source` onto
    /// this dataset (hood replication from the family's home
    /// store or roster sync).
    pub fn replicate_member_devices_from(
        &self,
        source: &Store,
        member_pubkey: &[u8; PUBKEY_SIZE],
        now: u64,
    ) -> Result<usize> {
        let mut applied = 0usize;
        for entry in source.device_list(member_pubkey)? {
            if entry.status != DeviceStatus::Active {
                continue;
            }
            if self.roster_merge_device(&entry, now)? {
                applied += 1;
            }
        }
        Ok(applied)
    }

    // -- neighborhood guest visits (Dec 15 brief) -----------------

    pub fn neighborhood_guest_visit_knock(
        &self,
        visit: &NeighborhoodGuestVisit,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO neighborhood_guest_visits (visit_id, visitor_member_pubkey, visitor_household_founder_pubkey, host_household_founder_pubkey, status, knocked_at, admitted_at, expires_at, closed_at, knock_signature, admit_signature, closed_by, close_reason) VALUES (?, ?, ?, ?, 'pending', ?, NULL, ?, NULL, ?, NULL, NULL, NULL)",
            params![
                visit.visit_id,
                &visit.visitor_member_pubkey[..],
                &visit.visitor_household_founder_pubkey[..],
                &visit.host_household_founder_pubkey[..],
                visit.knocked_at as i64,
                visit.expires_at.map(|v| v as i64),
                &visit.knock_signature[..],
            ],
        )?;
        Ok(())
    }

    pub fn neighborhood_guest_visit_get(
        &self,
        visit_id: &str,
    ) -> Result<Option<NeighborhoodGuestVisit>> {
        let mut stmt = self.conn.prepare(
            "SELECT visit_id, visitor_member_pubkey, visitor_household_founder_pubkey, host_household_founder_pubkey, status, knocked_at, admitted_at, expires_at, closed_at, knock_signature, admit_signature, closed_by, close_reason FROM neighborhood_guest_visits WHERE visit_id = ?",
        )?;
        let mut rows = stmt.query(params![visit_id])?;
        match rows.next()? {
            Some(row) => Ok(Some(neighborhood_guest_visit_from_row(row)?)),
            None => Ok(None),
        }
    }

    pub fn neighborhood_guest_visits_list(&self) -> Result<Vec<NeighborhoodGuestVisit>> {
        let mut stmt = self.conn.prepare(
            "SELECT visit_id, visitor_member_pubkey, visitor_household_founder_pubkey, host_household_founder_pubkey, status, knocked_at, admitted_at, expires_at, closed_at, knock_signature, admit_signature, closed_by, close_reason FROM neighborhood_guest_visits ORDER BY knocked_at ASC, visit_id ASC",
        )?;
        let rows = stmt.query_map([], neighborhood_guest_visit_from_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn neighborhood_guest_visits_by_host(
        &self,
        host_founder: &[u8; PUBKEY_SIZE],
    ) -> Result<Vec<NeighborhoodGuestVisit>> {
        Ok(self
            .neighborhood_guest_visits_list()?
            .into_iter()
            .filter(|v| v.host_household_founder_pubkey == *host_founder)
            .collect())
    }

    pub fn neighborhood_guest_visits_by_visitor(
        &self,
        visitor: &[u8; PUBKEY_SIZE],
    ) -> Result<Vec<NeighborhoodGuestVisit>> {
        Ok(self
            .neighborhood_guest_visits_list()?
            .into_iter()
            .filter(|v| v.visitor_member_pubkey == *visitor)
            .collect())
    }

    /// The live (pending or active-at-`now`) visit of one visitor
    /// at one host family, if any.
    pub fn neighborhood_guest_visit_live_for(
        &self,
        visitor: &[u8; PUBKEY_SIZE],
        host_founder: &[u8; PUBKEY_SIZE],
        now: u64,
    ) -> Result<Option<NeighborhoodGuestVisit>> {
        Ok(self
            .neighborhood_guest_visits_list()?
            .into_iter()
            .find(|v| {
                v.visitor_member_pubkey == *visitor
                    && v.host_household_founder_pubkey == *host_founder
                    && (v.status == "pending" || v.is_active_at(now))
            }))
    }

    pub fn neighborhood_guest_visit_admit(
        &self,
        visit_id: &str,
        admitted_at: u64,
        expires_at: Option<u64>,
        admit_signature: &[u8],
    ) -> Result<bool> {
        let changed = self.conn.execute(
            "UPDATE neighborhood_guest_visits SET status='active', admitted_at=?, expires_at=?, admit_signature=? WHERE visit_id=? AND status='pending'",
            params![
                admitted_at as i64,
                expires_at.map(|v| v as i64),
                admit_signature,
                visit_id
            ],
        )?;
        Ok(changed > 0)
    }

    /// Close one live visit. `status` is `denied`, `ended`,
    /// `revoked`, or `closed_membership`.
    pub fn neighborhood_guest_visit_close(
        &self,
        visit_id: &str,
        status: &str,
        closed_at: u64,
        closed_by: Option<&[u8; PUBKEY_SIZE]>,
        close_reason: Option<&str>,
    ) -> Result<bool> {
        let changed = self.conn.execute(
            "UPDATE neighborhood_guest_visits SET status=?, closed_at=?, closed_by=?, close_reason=? WHERE visit_id=? AND status IN ('pending','active')",
            params![
                status,
                closed_at as i64,
                closed_by.map(|k| &k[..]),
                close_reason,
                visit_id
            ],
        )?;
        Ok(changed > 0)
    }

    pub fn neighborhood_guest_visits_close_for_household(
        &self,
        household_founder: &[u8; PUBKEY_SIZE],
        closed_at: u64,
        closed_by: Option<&[u8; PUBKEY_SIZE]>,
    ) -> Result<usize> {
        let changed = self.conn.execute(
            "UPDATE neighborhood_guest_visits SET status='closed_membership', closed_at=?, closed_by=?, close_reason='membership_ended' WHERE (visitor_household_founder_pubkey=? OR host_household_founder_pubkey=?) AND status IN ('pending','active')",
            params![
                closed_at as i64,
                closed_by.map(|k| &k[..]),
                &household_founder[..],
                &household_founder[..]
            ],
        )?;
        Ok(changed)
    }

    /// Guest authorization (brief §3.1): `pubkey` is the visitor
    /// of an active, unexpired visit whose host family and whose
    /// own family are both still `active` in this neighborhood.
    /// This is deliberately separate from
    /// `hood_family_member_authorized`; callers apply it only to
    /// shared-space routes.
    pub fn hood_guest_authorized(
        &self,
        pubkey: &[u8; PUBKEY_SIZE],
        now: u64,
    ) -> Result<bool> {
        let run = (|| -> Result<bool> {
            let members = self.neighborhood_members_list()?;
            let active_family = |founder: &[u8; PUBKEY_SIZE]| {
                members
                    .iter()
                    .any(|m| m.status == "active" && m.household_founder_pubkey == *founder)
            };
            for visit in self.neighborhood_guest_visits_list()? {
                if visit.visitor_member_pubkey == *pubkey
                    && visit.is_active_at(now)
                    && active_family(&visit.host_household_founder_pubkey)
                    && active_family(&visit.visitor_household_founder_pubkey)
                {
                    return Ok(true);
                }
            }
            Ok(false)
        })();
        run
    }

    /// The active visit that authorizes `pubkey` as a guest, if any.
    pub fn hood_guest_visit_for(
        &self,
        pubkey: &[u8; PUBKEY_SIZE],
        now: u64,
    ) -> Result<Option<NeighborhoodGuestVisit>> {
        let members = self.neighborhood_members_list()?;
        let active_family = |founder: &[u8; PUBKEY_SIZE]| {
            members
                .iter()
                .any(|m| m.status == "active" && m.household_founder_pubkey == *founder)
        };
        Ok(self
            .neighborhood_guest_visits_list()?
            .into_iter()
            .find(|v| {
                v.visitor_member_pubkey == *pubkey
                    && v.is_active_at(now)
                    && active_family(&v.host_household_founder_pubkey)
                    && active_family(&v.visitor_household_founder_pubkey)
            }))
    }

    /// `key`'s role in `founder`'s family, for a key in that family's
    /// stored roster here; `None` for anyone else.
    pub fn hood_family_role(
        &self,
        founder: &[u8; PUBKEY_SIZE],
        key: &[u8; PUBKEY_SIZE],
    ) -> Result<Option<HouseholdMemberRole>> {
        if key == founder {
            return Ok(Some(HouseholdMemberRole::Founder));
        }
        match self.neighborhood_family_roster_get(founder)? {
            Some(r) if r.member_pubkeys.contains(key) => Ok(Some(self.member_role_get(key)?)),
            _ => Ok(None),
        }
    }

    // -- clan config + Front Door founding invites ---------------

    /// Raw stored clan-config blob (`household_config` key
    /// `clan_config` on the neighborhood dataset), if present.
    /// Private: the only reader is [`Self::clan_config_get`], so no
    /// caller outside Store parses or forwards the raw blob.
    fn clan_config_raw_get(&self) -> Result<Option<String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT value FROM household_config WHERE key = 'clan_config'")?;
        let mut rows = stmt.query(params![])?;
        match rows.next()? {
            Some(row) => Ok(Some(row.get(0)?)),
            None => Ok(None),
        }
    }

    /// Parsed clan config via the single Store-owned parse
    /// ([`ClanConfig::from_json_value`]), or `None` when this
    /// dataset is unfounded or the stored blob is not a full
    /// valid `ClanConfig`. Handlers and founder resolution read
    /// only through here — no second clan parse exists.
    pub fn clan_config_get(&self) -> Option<ClanConfig> {
        let raw = self.clan_config_raw_get().ok().flatten()?;
        ClanConfig::from_json_str(&raw)
    }

    /// Persist `config` — the sole writer of the `clan_config`
    /// row. The stored blob is `config.to_json_value()` serialized
    /// here, so what is stored is exactly the typed record (no
    /// caller-supplied raw string, no second format). Signature
    /// verification is the ingest gates' job (see
    /// [`ClanConfig::signature_valid`]), as for the sibling typed
    /// setters.
    pub fn clan_config_set(&self, config: &ClanConfig) -> Result<()> {
        let raw = config.to_json_value().to_string();
        self.conn.execute(
            "INSERT INTO household_config (key, value, updated_by, updated_at) VALUES ('clan_config', ?, ?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_by = excluded.updated_by, updated_at = excluded.updated_at",
            params![
                raw,
                &config.neighborhood_founder_pubkey[..],
                config.founded_at as i64
            ],
        )?;
        Ok(())
    }

    /// Remove the `clan_config` row (founding rollback of a failed
    /// founding in an already-served dataset). The sole deleter of
    /// the record; callers must not SQL-delete the key themselves.
    pub fn clan_config_clear(&self) -> Result<()> {
        self.conn.execute(
            "DELETE FROM household_config WHERE key = 'clan_config'",
            [],
        )?;
        Ok(())
    }

    /// Undo a partial founding in this neighborhood dataset:
    /// delete the clan config and `founder`'s member and
    /// family-roster rows, leaving the dataset unfounded
    /// again. The single writer for unfound rollback — a
    /// failed founding must not leave a half-founded dataset
    /// behind. Each delete is an independent compensation:
    /// every one is attempted even when an earlier one fails
    /// (the failure that aborted founding may itself be a
    /// broken table, and abandoning the remaining undo would
    /// keep the half-founded artifact that did write), and
    /// the first error is surfaced to the caller — never
    /// discarded.
    pub fn neighborhood_rollback_unfounded(
        &self,
        founder: &[u8; PUBKEY_SIZE],
    ) -> Result<()> {
        let mut failure: Option<Error> = None;
        macro_rules! attempt {
            ($result:expr) => {
                if let Err(e) = $result {
                    if failure.is_none() {
                        failure = Some(e.into());
                    }
                }
            };
        }
        attempt!(self.clan_config_clear());
        attempt!(self.conn.execute(
            "DELETE FROM neighborhood_members WHERE household_founder_pubkey = ?1",
            params![&founder[..]],
        ));
        attempt!(self.conn.execute(
            "DELETE FROM neighborhood_family_rosters WHERE household_founder_pubkey = ?1",
            params![&founder[..]],
        ));
        match failure {
            None => Ok(()),
            Some(e) => Err(e),
        }
    }

    pub fn founding_invite_create(&self, invite: &FoundingInvite) -> Result<()> {
        self.conn.execute(
            "INSERT INTO frontdoor_invites (invite_id, direction, neighborhood_name, neighborhood_dataset, neighborhood_founder_pubkey, neighborhood_household_id, founding_box_url, founding_tls_cert_sha256, invited_household_founder_pubkey, invited_household_name, member_families_json, target_box_url, transport, status, verifier_hash, sealed_payload, failed_attempts, signature, created_at, expires_at, resolved_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            params![invite.invite_id, invite.direction, invite.neighborhood_name, invite.neighborhood_dataset, &invite.neighborhood_founder_pubkey[..], invite.neighborhood_household_id, invite.founding_box_url, invite.founding_tls_cert_sha256, invite.invited_household_founder_pubkey.map(|k| k.to_vec()), invite.invited_household_name, invite.member_families_json, invite.target_box_url, invite.transport, invite.status, &invite.verifier_hash[..], invite.sealed_payload, invite.failed_attempts as i64, &invite.signature[..], invite.created_at as i64, invite.expires_at as i64, invite.resolved_at.map(|v| v as i64)],
        )?;
        Ok(())
    }

    pub fn founding_invite_get(&self, invite_id: &str) -> Result<Option<FoundingInvite>> {
        let mut stmt = self.conn.prepare(
            "SELECT * FROM frontdoor_invites WHERE invite_id = ?",
        )?;
        let mut rows = stmt.query(params![invite_id])?;
        match rows.next()? {
            Some(row) => Ok(Some(founding_invite_from_row(row)?)),
            None => Ok(None),
        }
    }

    pub fn founding_invites_list(&self) -> Result<Vec<FoundingInvite>> {
        let mut stmt = self.conn.prepare(
            "SELECT * FROM frontdoor_invites ORDER BY created_at ASC, invite_id ASC",
        )?;
        let rows = stmt.query_map([], founding_invite_from_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Move an invite to a new status. Only `pending`/`delivered`
    /// rows move, unless `force` (expiry sweep of delivered rows).
    pub fn founding_invite_set_status(
        &self,
        invite_id: &str,
        status: &str,
        resolved_at: Option<u64>,
    ) -> Result<bool> {
        let changed = self.conn.execute(
            "UPDATE frontdoor_invites SET status=?, resolved_at=? WHERE invite_id=? AND status IN ('pending','delivered')",
            params![status, resolved_at.map(|v| v as i64), invite_id],
        )?;
        Ok(changed > 0)
    }

    /// Record successful box-to-box delivery of an outgoing invite.
    pub fn founding_invite_mark_delivered(&self, invite_id: &str) -> Result<bool> {
        let changed = self.conn.execute(
            "UPDATE frontdoor_invites SET transport='direct', status='delivered' WHERE invite_id=? AND status='pending'",
            params![invite_id],
        )?;
        Ok(changed > 0)
    }

    /// Count one wrong-words redemption attempt; burns the
    /// invite (status `burned`) at `max_failures`, mirroring
    /// [`Store::remote_invite_record_failed_attempt`].
    /// Returns `(failed_attempts, burned)`.
    pub fn founding_invite_record_failed_attempt(
        &self,
        invite_id: &str,
        max_failures: u32,
    ) -> Result<(u32, bool)> {
        self.conn.execute(
            "UPDATE frontdoor_invites SET failed_attempts = failed_attempts + 1 WHERE invite_id = ? AND status IN ('pending','delivered')",
            params![invite_id],
        )?;
        let count: i64 = self.conn.query_row(
            "SELECT failed_attempts FROM frontdoor_invites WHERE invite_id = ?",
            params![invite_id],
            |row| row.get(0),
        )?;
        let count = count.max(0) as u32;
        let burned = count >= max_failures;
        if burned {
            self.conn.execute(
                "UPDATE frontdoor_invites SET status='burned' WHERE invite_id = ? AND status IN ('pending','delivered')",
                params![invite_id],
            )?;
        }
        Ok((count, burned))
    }

    /// Every user row for a roster snapshot export.
    pub fn roster_users_list(&self) -> Result<Vec<RosterUserRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT pubkey, username, is_active, created_at, updated_at, is_fledgling, fledgling_sponsor_pubkey, role, removed_at, removed_by, membership_kind FROM users ORDER BY pubkey ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            let hex: String = row.get(0)?;
            let pubkey = hex_text_to_pubkey(&hex)
                .ok_or_else(|| rusqlite::Error::InvalidQuery)?;
            let is_fledgling = row.get::<_, i64>(5)? != 0;
            let sponsor_hex: Option<String> = row.get(6)?;
            let fledgling_sponsor_member_pubkey = sponsor_hex
                .as_deref()
                .and_then(hex_text_to_pubkey);
            let role_text: String = row.get(7)?;
            let mut role =
                HouseholdMemberRole::from_db(&role_text).unwrap_or(HouseholdMemberRole::User);
            if is_fledgling {
                role = HouseholdMemberRole::Fledgling;
            }
            let removed_at: Option<i64> = row.get(8)?;
            let removed_by_hex: Option<String> = row.get(9)?;
            let kind_text: String = row.get(10)?;
            Ok(RosterUserRow {
                pubkey,
                username: row.get(1)?,
                is_active: row.get::<_, i64>(2)? != 0,
                created_at: row.get::<_, i64>(3)? as u64,
                updated_at: row.get::<_, i64>(4)? as u64,
                is_fledgling,
                fledgling_sponsor_member_pubkey,
                role,
                membership_kind: MembershipKind::from_db(&kind_text).unwrap_or_default(),
                removed_at: removed_at.map(|v| v as u64),
                removed_by: removed_by_hex.as_deref().and_then(hex_text_to_pubkey),
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Every device row for a roster snapshot export.
    pub fn roster_devices_list(&self) -> Result<Vec<DeviceEntry>> {
        let mut stmt = self.conn.prepare(
            "SELECT member_pubkey, device_pubkey, label, cert, cert_hash, status, issued_at, expires_at, revoked_at, created_at, updated_at, backup_pubkey FROM devices ORDER BY member_pubkey ASC, device_pubkey ASC",
        )?;
        let rows = stmt.query_map([], device_from_row)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Sender-trust rows for a roster snapshot: household device
    /// keys (and any other non-peer-box trust rows). Paired peer
    /// box node keys are omitted — trust in those comes from
    /// pairing, not roster merge.
    pub fn roster_sender_trust_list(&self) -> Result<Vec<NodeTrustEntry>> {
        let peer_node_keys: std::collections::BTreeSet<[u8; PUBKEY_SIZE]> = self
            .gossip_peers_fetch_all()?
            .into_iter()
            .filter(|p| p.node_pubkey.iter().any(|b| *b != 0))
            .map(|p| p.node_pubkey)
            .collect();
        let devices = self.roster_devices_list()?;
        // Only active devices confer sender trust: a revoked device's
        // stale trust row must not re-authorize it or be re-exported.
        let active_devices: Vec<&DeviceEntry> = devices
            .iter()
            .filter(|d| d.status == DeviceStatus::Active)
            .collect();
        let device_keys: std::collections::BTreeSet<[u8; PUBKEY_SIZE]> =
            active_devices.iter().map(|d| d.device_pubkey).collect();
        let mut out: std::collections::BTreeMap<[u8; PUBKEY_SIZE], NodeTrustEntry> =
            std::collections::BTreeMap::new();
        for entry in self.node_trust_list()? {
            if peer_node_keys.contains(&entry.node_pubkey) {
                continue;
            }
            if device_keys.contains(&entry.node_pubkey)
                || active_devices
                    .iter()
                    .any(|d| d.member_pubkey == entry.node_pubkey)
            {
                out.insert(entry.node_pubkey, entry);
            }
        }
        for device in &devices {
            if device.status != DeviceStatus::Active {
                continue;
            }
            out.entry(device.device_pubkey).or_insert(NodeTrustEntry {
                node_pubkey: device.device_pubkey,
                hostname: String::new(),
                trusted_at: device.updated_at,
                source: "enrollment".to_string(),
            });
        }
        Ok(out.into_values().collect())
    }

    fn roster_local_user_updated_at(&self, pubkey: &[u8; PUBKEY_SIZE]) -> Result<Option<u64>> {
        let hex = hex_encode_pubkey(pubkey);
        let mut stmt = self
            .conn
            .prepare("SELECT updated_at FROM users WHERE pubkey = ?")?;
        let mut rows = stmt.query(params![hex])?;
        match rows.next()? {
            Some(row) => Ok(Some(row.get::<_, i64>(0)? as u64)),
            None => Ok(None),
        }
    }

    /// Merge users from a peer roster snapshot (insert or update
    /// when the remote row is newer; never deletes locals).
    /// Removal tombstones win over older active state: a locally
    /// removed member is never resurrected by an active peer row,
    /// and an incoming removal applies to an active local member
    /// regardless of ordinary last-writer-wins ordering.
    pub fn roster_merge_user(&self, row: &RosterUserRow) -> Result<bool> {
        let hex = hex_encode_pubkey(&row.pubkey);
        let incoming_removed = row.removed_at.is_some();
        if let Some(local_updated) = self.roster_local_user_updated_at(&row.pubkey)? {
            let local_removed = self.member_is_removed(&row.pubkey)?;
            if local_removed && !incoming_removed {
                // Never resurrect: only a founder-signed re-add
                // (not built) could reverse a removal.
                return Ok(false);
            }
            if incoming_removed && !local_removed {
                self.roster_merge_user_fields(row)?;
                let at = row.removed_at.unwrap_or(row.updated_at);
                self.device_revoke_all(&row.pubkey, at)?;
                self.conn.execute(
                    "DELETE FROM conversation_members WHERE member_pubkey = ?",
                    params![&row.pubkey[..]],
                )?;
                self.groups_archive_for_creator(&row.pubkey, at)?;
                return Ok(true);
            }
            if row.updated_at <= local_updated {
                return Ok(false);
            }
            self.roster_merge_user_fields(row)?;
            if incoming_removed {
                let at = row.removed_at.unwrap_or(row.updated_at);
                self.device_revoke_all(&row.pubkey, at)?;
            }
            return Ok(true);
        }
        let local_founder = self.member_role_founders_pubkey()?;
        let mut role = row.role;
        if role == HouseholdMemberRole::Founder {
            if let Some(local) = local_founder {
                eprintln!(
                    "roster merge: refused peer founder {} on insert while local founder is {}",
                    hex_encode_pubkey(&row.pubkey),
                    hex_encode_pubkey(&local)
                );
                role = HouseholdMemberRole::User;
            }
        }
        let is_fledgling = role == HouseholdMemberRole::Fledgling || row.is_fledgling;
        let is_active = row.is_active && !incoming_removed;
        // A fledgling can never be a helper (helpers are admins, fledglings are kids).
        let kind = if is_fledgling {
            MembershipKind::Resident
        } else {
            row.membership_kind
        };
        self.conn.execute(
            "INSERT INTO users (pubkey, username, is_active, created_at, updated_at, is_fledgling, fledgling_sponsor_pubkey, role, removed_at, removed_by, membership_kind) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            params![
                hex,
                row.username,
                if is_active { 1i64 } else { 0i64 },
                row.created_at as i64,
                row.updated_at as i64,
                if is_fledgling { 1i64 } else { 0i64 },
                row.fledgling_sponsor_member_pubkey
                    .as_ref()
                    .map(hex_encode_pubkey),
                role.as_str(),
                row.removed_at.map(|v| v as i64),
                row.removed_by.as_ref().map(hex_encode_pubkey),
                kind.as_str(),
            ],
        )?;
        Ok(true)
    }

    fn roster_merge_user_fields(&self, row: &RosterUserRow) -> Result<()> {
        let hex = hex_encode_pubkey(&row.pubkey);
        let local_founder = self.member_role_founders_pubkey()?;
        let mut role = row.role;
        if role == HouseholdMemberRole::Founder {
            if let Some(local) = local_founder {
                if local != row.pubkey {
                    eprintln!(
                        "roster merge: refused peer founder {} while local founder is {}",
                        hex_encode_pubkey(&row.pubkey),
                        hex_encode_pubkey(&local)
                    );
                    role = self.member_role_get(&row.pubkey)?;
                }
            }
        }
        let local_role = self.member_role_get(&row.pubkey)?;
        if role == HouseholdMemberRole::SuperUser && !local_role.is_admin() {
            eprintln!(
                "roster merge: refused peer super_user escalation for {}",
                hex_encode_pubkey(&row.pubkey)
            );
            role = local_role;
        }
        // Helper is admin-equivalent: a peer may not escalate an
        // existing non-admin member to helper, mirroring super_user.
        let local_kind = self.member_kind_get(&row.pubkey)?;
        let mut kind = row.membership_kind;
        if kind.is_helper() && !local_kind.is_helper() && !local_role.is_admin() {
            eprintln!(
                "roster merge: refused peer helper escalation for {}",
                hex_encode_pubkey(&row.pubkey)
            );
            kind = local_kind;
        }
        let is_fledgling = role == HouseholdMemberRole::Fledgling || row.is_fledgling;
        if is_fledgling {
            kind = MembershipKind::Resident;
        }
        let incoming_removed = row.removed_at.is_some();
        let is_active = row.is_active && !incoming_removed;
        // A tombstone keeps the newest updated_at so later
        // snapshots order after the removal.
        let updated_at = if incoming_removed {
            row.updated_at.max(row.removed_at.unwrap_or(row.updated_at))
        } else {
            row.updated_at
        };
        self.conn.execute(
            "UPDATE users SET username = ?, is_active = ?, updated_at = ?, is_fledgling = ?, fledgling_sponsor_pubkey = ?, role = ?, removed_at = ?, removed_by = ?, membership_kind = ? WHERE pubkey = ?",
            params![
                row.username,
                if is_active { 1i64 } else { 0i64 },
                updated_at as i64,
                if is_fledgling { 1i64 } else { 0i64 },
                row.fledgling_sponsor_member_pubkey
                    .as_ref()
                    .map(hex_encode_pubkey),
                role.as_str(),
                row.removed_at.map(|v| v as i64),
                row.removed_by.as_ref().map(hex_encode_pubkey),
                kind.as_str(),
                hex,
            ],
        )?;
        Ok(())
    }

    /// Merge one device row from a peer roster snapshot.
    pub fn roster_merge_device(&self, entry: &DeviceEntry, now: u64) -> Result<bool> {
        let cert = crate::proto::DeviceCertificate::decode(entry.cert.as_slice())
            .map_err(|e| invalid(&format!("roster device cert decode: {e}")))?;
        if cert.member_pubkey != entry.member_pubkey[..]
            || cert.device_pubkey != entry.device_pubkey[..]
        {
            return Err(invalid("roster device cert names different keys than the row"));
        }
        // A backup-blessed device's stored certificate carries
        // the backup key's blessing signature, not a member-key
        // certificate signature, so it is verified as a blessing
        // (against the backup key recorded at enrollment, as in
        // `device_is_trusted`) rather than as a member certificate.
        // The recorded key is the one that actually blessed the
        // device: demanding it still be the member's currently
        // registered backup key would refuse the device on every
        // roster round after any backup rotation or clearing,
        // even though the blessing itself still verifies. The
        // blessing signature remains fully checked (member,
        // device, label and issued_at are all digest-bound), so a
        // tampered or forged certificate still fails here.
        if let Some(backup_pubkey) = entry.backup_pubkey {
            if cert.expires_at != 0 && now >= cert.expires_at {
                return Err(invalid("roster backup-blessed device certificate expired"));
            }
            crate::identity::verify_backup_blessing(
                &backup_pubkey,
                &entry.member_pubkey,
                &entry.device_pubkey,
                &cert.label,
                cert.issued_at,
                &cert.signature,
            )
            .map_err(|e| invalid(&format!("roster backup blessing rejected: {e}")))?;
        } else {
            crate::identity::verify_device_certificate(&cert, now)
                .map_err(|_| invalid("roster device cert rejected"))?;
        }
        // A removed member's devices stay dropped: a stale
        // active device row never re-trusts them.
        let member_removed = self.member_is_removed(&entry.member_pubkey)?;
        if let Some(local) = self.device_get(&entry.member_pubkey, &entry.device_pubkey)? {
            if entry.updated_at <= local.updated_at && !member_removed {
                return Ok(false);
            }
            if member_removed && local.status == DeviceStatus::Revoked {
                return Ok(false);
            }
        }
        let (status, revoked_at) = if member_removed {
            (
                DeviceStatus::Revoked.as_str(),
                Some(entry.revoked_at.unwrap_or(now) as i64),
            )
        } else {
            (entry.status.as_str(), entry.revoked_at.map(|t| t as i64))
        };
        self.conn.execute(
            "INSERT INTO devices (member_pubkey, device_pubkey, label, cert, cert_hash, status, issued_at, expires_at, revoked_at, created_at, updated_at, backup_pubkey) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(member_pubkey, device_pubkey) DO UPDATE SET label=excluded.label, cert=excluded.cert, cert_hash=excluded.cert_hash, status=excluded.status, issued_at=excluded.issued_at, expires_at=excluded.expires_at, revoked_at=excluded.revoked_at, updated_at=excluded.updated_at, backup_pubkey=excluded.backup_pubkey",
            params![
                &entry.member_pubkey[..],
                &entry.device_pubkey[..],
                entry.label,
                &entry.cert[..],
                &entry.cert_hash[..],
                status,
                entry.issued_at as i64,
                entry.expires_at as i64,
                revoked_at,
                entry.created_at as i64,
                entry.updated_at as i64,
                entry.backup_pubkey.as_ref().map(|k| &k[..]),
            ],
        )?;
        Ok(true)
    }

    pub fn roster_merge_with_monitoring(
        &self,
        users: &[RosterUserRow],
        devices: &[DeviceEntry],
        trust: &[NodeTrustEntry],
        parent_links: &[ParentLinkRow],
        visibility: &[VisibilitySettingRow],
        monitoring: Option<&MonitoringSetting>,
        issued_at: u64,
        now: u64,
    ) -> Result<RosterMergeReport> {
        self.roster_merge_full(
            users,
            devices,
            trust,
            parent_links,
            visibility,
            monitoring,
            &[],
            issued_at,
            now,
        )
    }

    /// Roster merge including backup-key rows (Brief BK1), merged
    /// before devices so backup-blessed device rows can be
    /// checked against the registration they name.
    #[allow(clippy::too_many_arguments)]
    pub fn roster_merge_full(
        &self,
        users: &[RosterUserRow],
        devices: &[DeviceEntry],
        trust: &[NodeTrustEntry],
        parent_links: &[ParentLinkRow],
        visibility: &[VisibilitySettingRow],
        monitoring: Option<&MonitoringSetting>,
        backup_keys: &[BackupKeyRow],
        issued_at: u64,
        now: u64,
    ) -> Result<RosterMergeReport> {
        let mut report = self.roster_merge_inner(
            users,
            devices,
            trust,
            parent_links,
            visibility,
            backup_keys,
            issued_at,
            now,
        )?;
        if let Some(m) = monitoring {
            report.monitoring_applied = self.roster_merge_monitoring(m)?;
        }
        Ok(report)
    }

    /// [`roster_merge_with_monitoring`] plus a founder-attributed
    /// box-capabilities value (Brief S2 sync).
    #[allow(clippy::too_many_arguments)]
    pub fn roster_merge_with_monitoring_and_box_capabilities(
        &self,
        users: &[RosterUserRow],
        devices: &[DeviceEntry],
        trust: &[NodeTrustEntry],
        parent_links: &[ParentLinkRow],
        visibility: &[VisibilitySettingRow],
        monitoring: Option<&MonitoringSetting>,
        box_capabilities: Option<&BoxCapabilitiesSetting>,
        issued_at: u64,
        now: u64,
    ) -> Result<RosterMergeReport> {
        let mut report = self.roster_merge_with_monitoring(
            users, devices, trust, parent_links, visibility, monitoring, issued_at, now,
        )?;
        if let Some(caps) = box_capabilities {
            report.box_capabilities_applied = self.roster_merge_box_capabilities(caps)?;
        }
        Ok(report)
    }

    /// Apply a parsed peer roster snapshot (merge-only).
    pub fn roster_merge(
        &self,
        users: &[RosterUserRow],
        devices: &[DeviceEntry],
        trust: &[NodeTrustEntry],
        parent_links: &[ParentLinkRow],
        visibility: &[VisibilitySettingRow],
        now: u64,
    ) -> Result<RosterMergeReport> {
        self.roster_merge_inner(users, devices, trust, parent_links, visibility, &[], now, now)
    }

    fn roster_merge_inner(
        &self,
        users: &[RosterUserRow],
        devices: &[DeviceEntry],
        trust: &[NodeTrustEntry],
        parent_links: &[ParentLinkRow],
        visibility: &[VisibilitySettingRow],
        backup_keys: &[BackupKeyRow],
        _issued_at: u64,
        now: u64,
    ) -> Result<RosterMergeReport> {
        self.conn.execute_batch("BEGIN IMMEDIATE")?;
        let mut report = RosterMergeReport::default();
        for user in users {
            match self.roster_user_exists_before_merge(user)? {
                RosterUserMerge::Inserted => {
                    self.roster_merge_user(user)?;
                    report.users_inserted += 1;
                }
                RosterUserMerge::Updated => {
                    self.roster_merge_user(user)?;
                    report.users_updated += 1;
                }
                RosterUserMerge::Unchanged => {}
            }
        }
        for row in backup_keys {
            match self.roster_merge_backup_key(row) {
                Ok(true) => report.backup_keys_applied += 1,
                Ok(false) => {}
                Err(e) => eprintln!(
                    "roster merge: refused backup key for member {}: {e:?}",
                    hex_encode_pubkey(&row.member_pubkey)
                ),
            }
        }
        for device in devices {
            let existed = self
                .device_get(&device.member_pubkey, &device.device_pubkey)?
                .is_some();
            match self.roster_merge_device(device, now) {
                Ok(applied) => {
                    if applied {
                        if existed {
                            report.devices_updated += 1;
                        } else {
                            report.devices_inserted += 1;
                        }
                    }
                }
                Err(e) => {
                    report.devices_skipped += 1;
                    eprintln!(
                        "roster merge: skipped device {} for member {}: {e:?}",
                        hex_encode_pubkey(&device.device_pubkey),
                        hex_encode_pubkey(&device.member_pubkey)
                    );
                }
            }
            // A snapshot reporting the device revoked must also
            // remove its trust locally (merge must be able to revoke).
            if device.status == DeviceStatus::Revoked
                && self.node_trust_remove(&device.device_pubkey)?
            {
                report.trust_removed += 1;
                eprintln!(
                    "roster merge: removed node_trust for revoked device {}",
                    hex_encode_pubkey(&device.device_pubkey)
                );
            }
        }
        // Import filter (mirror of the export filter): only trust
        // keys that are, after the user/device merge above, an active
        // device key, the member key of an active device, or a
        // registered member key may be imported. Anything else is
        // dropped, logged and counted — never silently granted.
        let allowed_trust: std::collections::BTreeSet<[u8; PUBKEY_SIZE]> = {
            let mut set = std::collections::BTreeSet::new();
            for d in self.roster_devices_list()? {
                if d.status == DeviceStatus::Active {
                    set.insert(d.device_pubkey);
                    set.insert(d.member_pubkey);
                }
            }
            for u in self.roster_users_list()? {
                set.insert(u.pubkey);
            }
            set
        };
        for entry in trust {
            if !allowed_trust.contains(&entry.node_pubkey) {
                report.trust_skipped += 1;
                eprintln!(
                    "roster merge: skipped sender_trust for unknown key {} (not an active device or registered member)",
                    hex_encode_pubkey(&entry.node_pubkey)
                );
                continue;
            }
            let existed = self.node_trust_is_trusted(&entry.node_pubkey)?;
            if self.node_trust_merge(entry)? {
                if existed {
                    report.trust_updated += 1;
                } else {
                    report.trust_inserted += 1;
                }
            }
        }
        for link in parent_links {
            if self.parent_link_merge(&link.parent_member_pubkey, &link.child_member_pubkey)? {
                report.parent_links_inserted += 1;
            }
        }
        for vis in visibility {
            let existed = self
                .visibility_local_updated_at(&vis.child_member_pubkey)?
                .is_some();
            if self.roster_merge_visibility(vis)? {
                if existed {
                    report.visibility_updated += 1;
                } else {
                    report.visibility_inserted += 1;
                }
            }
        }
        self.conn.execute_batch("COMMIT")?;
        Ok(report)
    }

    /// Every parent–child link held locally (roster export / API list).
    pub fn parent_links_list(&self) -> Result<Vec<ParentLinkRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT parent_member_pubkey, child_member_pubkey FROM parent_links ORDER BY parent_member_pubkey ASC, child_member_pubkey ASC",
        )?;
        let rows = stmt.query_map(params![], |row| {
            let parent: Vec<u8> = row.get(0)?;
            let child: Vec<u8> = row.get(1)?;
            Ok((parent, child))
        })?;
        let mut out = Vec::new();
        for r in rows {
            let (parent, child) = r?;
            if parent.len() == PUBKEY_SIZE && child.len() == PUBKEY_SIZE {
                let mut p = [0u8; PUBKEY_SIZE];
                let mut c = [0u8; PUBKEY_SIZE];
                p.copy_from_slice(&parent);
                c.copy_from_slice(&child);
                out.push(ParentLinkRow {
                    parent_member_pubkey: p,
                    child_member_pubkey: c,
                });
            }
        }
        Ok(out)
    }

    fn roster_user_exists_before_merge(&self, row: &RosterUserRow) -> Result<RosterUserMerge> {
        match self.roster_local_user_updated_at(&row.pubkey)? {
            None => Ok(RosterUserMerge::Inserted),
            Some(local) => {
                let local_removed = self.member_is_removed(&row.pubkey)?;
                let incoming_removed = row.removed_at.is_some();
                if local_removed && !incoming_removed {
                    Ok(RosterUserMerge::Unchanged)
                } else if incoming_removed && !local_removed {
                    Ok(RosterUserMerge::Updated)
                } else if row.updated_at > local {
                    Ok(RosterUserMerge::Updated)
                } else {
                    Ok(RosterUserMerge::Unchanged)
                }
            }
        }
    }

    // -- reading new envelopes into a feature's table ------

    /// Hand `apply` every stored envelope of this type that `meta_table`
    /// has not seen yet. Returns how many it kept.
    pub(crate) fn project_new_envelopes(
        &self,
        content_type: u32,
        meta_table: &str,
        apply: &dyn Fn(&[u8], &[u8; GOSSIP_SEEN_DIGEST_SIZE]) -> Result<bool>,
    ) -> Result<usize> {
        // meta_table is a fixed internal name, never user input.
        let watermark: i64 = {
            let mut stmt = self.conn.prepare(&format!("SELECT value FROM {meta_table} WHERE key = 'last_envelope_id'"))?;
            let mut rows = stmt.query(params![])?;
            match rows.next()? { Some(row) => row.get(0)?, None => 0 }
        };
        let mut stmt = self.conn.prepare(
            "SELECT id, version, content_type, schema_version, timestamp, sender, group_id, payload_nonce, ephemeral_pubkey, encrypted_payload, signature FROM gossip_envelopes WHERE content_type = ? AND id > ? ORDER BY id ASC",
        )?;
        let rows = stmt.query_map(params![content_type as i64, watermark], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?, row.get::<_, i64>(2)?, row.get::<_, i64>(3)?, row.get::<_, i64>(4)?, row.get::<_, Vec<u8>>(5)?, row.get::<_, Option<Vec<u8>>>(6)?, row.get::<_, Vec<u8>>(7)?, row.get::<_, Vec<u8>>(8)?, row.get::<_, Vec<u8>>(9)?, row.get::<_, Vec<u8>>(10)?))
        })?;
        let mut raw = Vec::new();
        for r in rows { raw.push(r?); }
        drop(stmt);
        let mut max_id = watermark;
        let mut applied = 0usize;
        for (id, v, ct, sv, ts, sender, gid, nonce, eph, payload, sig) in &raw {
            max_id = max_id.max(*id);
            let envelope = self.reconstruct_envelope(*id, *v as u32, *ct as u32, *sv as u32, *ts as u64, sender, gid.as_deref(), nonce, eph, payload, sig)?;
            let Some(envelope) = envelope else { eprintln!("{meta_table}: projection skipped envelope {id}: cannot reconstruct"); continue; };
            let digest = location_store_compute_digest_envelope(&envelope);
            if apply(&envelope.payload_ciphertext, &digest)? { applied += 1; }
        }
        if max_id > watermark {
            self.conn.execute(&format!("INSERT INTO {meta_table} (key, value) VALUES ('last_envelope_id', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value"), params![max_id])?;
        }
        Ok(applied)
    }

    /// Delete a peer by hostname; returns whether a row was removed.
    /// The C package has no remove operation (its header lists only
    /// add/touch/list/get); this is provided because the porting
    /// task asks for add/list/remove coverage. It is a plain
    /// `DELETE FROM gossip_peers WHERE hostname = ?`.
    pub fn gossip_peers_remove(&self, hostname: &str) -> Result<bool> {
        let changed = self.conn.execute(
            "DELETE FROM gossip_peers WHERE hostname = ?",
            params![hostname],
        )?;
        Ok(changed > 0)
    }

    // -- permissions.c --------------------------------------------------

    /// `load_role_permission_sets`: permission rows of a role,
    /// grouped by (scope, conditions, time window) with permission
    /// flags OR-ed together, in first-seen group order, as in C.
    pub fn load_role_permission_sets(&self, role_id: i64) -> Result<Vec<PermissionSet>> {
        let mut stmt = self.conn.prepare(SQL_SELECT_ROLE_PERMISSIONS)?;
        let mut rows = stmt.query(params![role_id])?;
        // (scope_flags, condition_flags, time_start, time_end, combined)
        let mut groups: Vec<(u32, u64, u64, u64, u64)> = Vec::new();
        while let Some(row) = rows.next()? {
            // Column indexes follow SQL_SELECT_ROLE_PERMISSIONS.
            let scope_flags = row.get::<_, i64>(5)? as u32;
            let condition_flags = row.get::<_, i64>(6)? as u64;
            let time_start = row.get::<_, Option<i64>>(7)?.unwrap_or(0) as u64;
            let time_end = row.get::<_, Option<i64>>(8)?.unwrap_or(0) as u64;
            let permission_flags = row.get::<_, i64>(10)? as u64;
            match groups.iter_mut().find(|g| {
                g.0 == scope_flags
                    && g.1 == condition_flags
                    && g.2 == time_start
                    && g.3 == time_end
            }) {
                Some(g) => g.4 |= permission_flags,
                None => {
                    if groups.len() >= 32 {
                        return Err(Error::TooManyPermissionGroups);
                    }
                    groups.push((
                        scope_flags,
                        condition_flags,
                        time_start,
                        time_end,
                        permission_flags,
                    ));
                }
            }
        }
        drop(rows);
        drop(stmt);
        Ok(groups
            .into_iter()
            .map(|(scopes, conditions, time_start, time_end, permissions)| PermissionSet {
                permissions,
                scopes,
                conditions,
                time_start,
                time_end,
            })
            .collect())
    }

    /// `load_user_roles`: empty vector for an unknown user (C returns
    /// success with count 0). At most 32 roles, as in C. The C code
    /// keeps `role_name` pointers into the finalized statement
    /// (use-after-finalize); here names are owned copies.
    pub fn load_user_roles(&self, user_pubkey: &[u8; PUBKEY_SIZE]) -> Result<Vec<Role>> {
        let user_id = match self.user_id_by_pubkey(user_pubkey)? {
            Some(id) => id,
            None => return Ok(Vec::new()),
        };
        let mut stmt = self.conn.prepare(SQL_SELECT_USER_ROLES)?;
        let rows = stmt.query_map(params![user_id], |row| {
            Ok((row.get::<_, i64>(2)?, row.get::<_, String>(5)?))
        })?;
        let mut role_refs: Vec<(i64, String)> = Vec::new();
        for r in rows {
            role_refs.push(r?);
            if role_refs.len() >= 32 {
                break;
            }
        }
        drop(stmt);
        let mut roles = Vec::new();
        for (role_id, role_name) in role_refs {
            let sets = self.load_role_permission_sets(role_id)?;
            roles.push(Role {
                role_name,
                permission_sets: sets,
                created_timestamp: 0,
                modified_timestamp: 0,
            });
        }
        Ok(roles)
    }

    /// `check_user_permission`: true when any permission set of any
    /// of the user's roles grants `permission` in `scope` and is
    /// active now. Like the C `bool` function, errors read as false.
    pub fn check_user_permission(
        &self,
        user_pubkey: &[u8; PUBKEY_SIZE],
        permission: u64,
        scope: PermissionScope,
    ) -> bool {
        let roles = match self.load_user_roles(user_pubkey) {
            Ok(r) => r,
            Err(_) => return false,
        };
        let now = now_epoch();
        roles
            .iter()
            .any(|r| has_permission_in_scope(&r.permission_sets, permission, scope, now))
    }
}

fn trust_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<NodeTrustEntry> {
    let pubkey_blob: Vec<u8> = row.get(0)?;
    let mut node_pubkey = [0u8; PUBKEY_SIZE];
    if pubkey_blob.len() == PUBKEY_SIZE {
        node_pubkey.copy_from_slice(&pubkey_blob);
    }
    Ok(NodeTrustEntry {
        node_pubkey,
        hostname: row.get(1)?,
        trusted_at: row.get::<_, i64>(2)? as u64,
        source: row.get(3)?,
    })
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

fn box_pair_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<BoxPairRequest> {
    let node_blob: Vec<u8> = row.get(1)?;
    let resolved: Option<i64> = row.get(8)?;
    let pin: Option<String> = row.get(5)?;
    Ok(BoxPairRequest {
        id: row.get(0)?,
        node_pubkey: blob_to_array(&node_blob),
        address: row.get(2)?,
        gossip_port: row.get::<_, i64>(3)? as u16,
        api_port: row.get::<_, i64>(4)? as u16,
        tls_cert_sha256: pin.filter(|p| !p.is_empty()),
        status: row.get(6)?,
        requested_at: row.get::<_, i64>(7)? as u64,
        resolved_at: resolved.map(|v| v as u64),
    })
}

fn neighborhood_member_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<NeighborhoodMember> {
    let household_blob: Vec<u8> = row.get(0)?;
    let neighborhood_blob: Vec<u8> = row.get(2)?;
    let accepted: Option<i64> = row.get(6)?;
    let removed: Option<i64> = row.get(8)?;
    Ok(NeighborhoodMember {
        household_founder_pubkey: blob_to_array(&household_blob),
        household_name: row.get(1)?,
        neighborhood_founder_pubkey: blob_to_array(&neighborhood_blob),
        status: row.get(3)?,
        admitted_at: row.get::<_, i64>(4)? as u64,
        admit_signature: row.get(5)?,
        accepted_at: accepted.map(|v| v as u64),
        accept_signature: row.get(7)?,
        removed_at: removed.map(|v| v as u64),
        removed_signature: row.get(9)?,
    })
}

fn neighborhood_guest_visit_from_row(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<NeighborhoodGuestVisit> {
    let visitor: Vec<u8> = row.get(1)?;
    let visitor_founder: Vec<u8> = row.get(2)?;
    let host_founder: Vec<u8> = row.get(3)?;
    let admitted: Option<i64> = row.get(6)?;
    let expires: Option<i64> = row.get(7)?;
    let closed: Option<i64> = row.get(8)?;
    let admit_sig: Option<Vec<u8>> = row.get(10)?;
    let closed_by: Option<Vec<u8>> = row.get(11)?;
    Ok(NeighborhoodGuestVisit {
        visit_id: row.get(0)?,
        visitor_member_pubkey: blob_to_array(&visitor),
        visitor_household_founder_pubkey: blob_to_array(&visitor_founder),
        host_household_founder_pubkey: blob_to_array(&host_founder),
        status: row.get(4)?,
        knocked_at: row.get::<_, i64>(5)? as u64,
        admitted_at: admitted.map(|v| v as u64),
        expires_at: expires.map(|v| v as u64),
        closed_at: closed.map(|v| v as u64),
        knock_signature: row.get(9)?,
        admit_signature: admit_sig.unwrap_or_default(),
        closed_by: closed_by
            .and_then(|b| <[u8; PUBKEY_SIZE]>::try_from(b.as_slice()).ok()),
        close_reason: row.get(12)?,
    })
}

fn neighborhood_family_roster_from_row(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<NeighborhoodFamilyRoster> {
    let founder_blob: Vec<u8> = row.get(0)?;
    let members_blob: Vec<u8> = row.get(1)?;
    let mut member_pubkeys = Vec::new();
    for chunk in members_blob.chunks_exact(PUBKEY_SIZE) {
        member_pubkeys.push(blob_to_array(chunk));
    }
    Ok(NeighborhoodFamilyRoster {
        household_founder_pubkey: blob_to_array(&founder_blob),
        member_pubkeys,
        updated_at: row.get::<_, i64>(2)? as u64,
        signature: row.get(3)?,
    })
}

fn founding_invite_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<FoundingInvite> {
    let founder_blob: Vec<u8> = row.get("neighborhood_founder_pubkey")?;
    let invited_blob: Option<Vec<u8>> = row.get("invited_household_founder_pubkey")?;
    let verifier_blob: Vec<u8> = row.get("verifier_hash")?;
    let resolved: Option<i64> = row.get("resolved_at")?;
    Ok(FoundingInvite {
        invite_id: row.get("invite_id")?,
        direction: row.get("direction")?,
        neighborhood_name: row.get("neighborhood_name")?,
        neighborhood_dataset: row.get("neighborhood_dataset")?,
        neighborhood_founder_pubkey: blob_to_array(&founder_blob),
        neighborhood_household_id: row.get("neighborhood_household_id")?,
        founding_box_url: row.get("founding_box_url")?,
        founding_tls_cert_sha256: row.get("founding_tls_cert_sha256")?,
        invited_household_founder_pubkey: invited_blob
            .and_then(|b| <[u8; PUBKEY_SIZE]>::try_from(b.as_slice()).ok()),
        invited_household_name: row.get("invited_household_name")?,
        member_families_json: row.get("member_families_json")?,
        target_box_url: row.get("target_box_url")?,
        transport: row.get("transport")?,
        status: row.get("status")?,
        verifier_hash: <[u8; 32]>::try_from(verifier_blob.as_slice()).unwrap_or([0u8; 32]),
        sealed_payload: row.get("sealed_payload")?,
        failed_attempts: row.get::<_, i64>("failed_attempts")?.max(0) as u32,
        signature: row.get("signature")?,
        created_at: row.get::<_, i64>("created_at")? as u64,
        expires_at: row.get::<_, i64>("expires_at")? as u64,
        resolved_at: resolved.map(|v| v as u64),
    })
}

fn peer_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<GossipPeerInfo> {
    let pubkey_blob: Option<Vec<u8>> = row.get(3)?;
    let mut node_pubkey = [0u8; PUBKEY_SIZE];
    if let Some(blob) = pubkey_blob {
        if blob.len() == PUBKEY_SIZE {
            node_pubkey.copy_from_slice(&blob);
        }
    }
    Ok(GossipPeerInfo {
        hostname: row.get(0)?,
        gossip_port: row.get::<_, i64>(1)? as u16,
        api_port: row.get::<_, i64>(2)? as u16,
        node_pubkey,
        first_seen: row.get::<_, i64>(4)? as u64,
        last_seen: row.get::<_, i64>(5)? as u64,
        tags: row.get(6)?,
        tls_cert_sha256: row.get::<_, String>(7)?,
    })
}

#[cfg(test)]
mod schema_tests;
#[cfg(test)]
mod tests;
