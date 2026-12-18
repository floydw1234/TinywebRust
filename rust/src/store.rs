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

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use prost::Message as _;
use rusqlite::{params, Connection, OptionalExtension};
use sha2::{Digest, Sha256};

use crate::proto::{
    BlobAnnouncement, CalendarEvent, ClientRequest, ClientRequestHeader, ClientRequestKeyWrap,
    ConversationList, ConversationSummary, DeviceCertificate, DeviceRevocation, Envelope,
    EnvelopeHeader, MemberLocation, Message, MessageHeader, MessageReaction,
    MessageRecipientKeyWrap, MissedCallNote, GameChat, GameRecord, RecipientKeyWrap, StoredEnvelope, WatchLibraryItem,
    WatchProgress, CallSignal, CouchChat, CouchSeat, TvState,
};

/// Ed25519 public key size (`PUBKEY_SIZE` in the C headers).
pub const PUBKEY_SIZE: usize = 32;
/// Seen-digest size (`GOSSIP_SEEN_DIGEST_SIZE` in the C headers).
pub const GOSSIP_SEEN_DIGEST_SIZE: usize = 32;
/// Current schema version (`CURRENT_SCHEMA_VERSION` in `schema.h`).
pub const CURRENT_SCHEMA_VERSION: i32 = 2;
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
    /// `schema_migrate` was asked for a path the C code does not
    /// implement (`schema.c` prints "No migration path ...").
    NoMigrationPath { from: i32, to: i32 },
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
            Error::NoMigrationPath { from, to } => {
                write!(f, "no migration path from version {from} to {to}")
            }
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

fn invalid(msg: &str) -> Error {
    Error::InvalidArgument(msg.to_string())
}

fn now_epoch() -> u64 {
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
fn hex_text_to_pubkey(hex: &str) -> Option<[u8; PUBKEY_SIZE]> {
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

fn hex_encode_pubkey(pubkey: &[u8; PUBKEY_SIZE]) -> String {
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

fn sha256(data: &[u8]) -> [u8; GOSSIP_SEEN_DIGEST_SIZE] {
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

/// `message_store_compute_digest`: SHA-256 of the serialized message.
pub fn message_store_compute_digest(message: &Message) -> [u8; GOSSIP_SEEN_DIGEST_SIZE] {
    sha256(&message.encode_to_vec())
}

/// `location_store_compute_digest_client_request`.
pub fn location_store_compute_digest_client_request(
    request: &ClientRequest,
) -> [u8; GOSSIP_SEEN_DIGEST_SIZE] {
    sha256(&request.encode_to_vec())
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

/// One active member row for directory listings
/// (`GET /users`, `GET /household/devices`): pubkey decoded
/// from its stored hex text, display name, and optional age.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveUserRow {
    pub pubkey: [u8; PUBKEY_SIZE],
    pub username: String,
    pub age: Option<i64>,
}

/// Removal record for one member (`users.removed_at/removed_by`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberRemoval {
    pub member_pubkey: [u8; PUBKEY_SIZE],
    pub removed_at: u64,
    pub removed_by: [u8; PUBKEY_SIZE],
}

/// One parent–child link row from `parent_links`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParentLinkRow {
    pub parent_member_pubkey: [u8; PUBKEY_SIZE],
    pub child_member_pubkey: [u8; PUBKEY_SIZE],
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

/// Lifecycle status of a row in the `devices` table
/// (DESIGN.md §3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceStatus {
    /// The member's certificate for this device is on record
    /// and has not been revoked.
    Active,
    /// The device was revoked. The row is kept as an audit
    /// trail; the device is not trusted.
    Revoked,
}

impl DeviceStatus {
    fn as_str(&self) -> &'static str {
        match self {
            DeviceStatus::Active => "active",
            DeviceStatus::Revoked => "revoked",
        }
    }

    /// Parse a stored status. Anything that is not exactly
    /// `active` reads as [`DeviceStatus::Revoked`] — an
    /// unrecognized status must fail closed, never grant trust.
    fn from_db(text: &str) -> DeviceStatus {
        if text == DeviceStatus::Active.as_str() {
            DeviceStatus::Active
        } else {
            DeviceStatus::Revoked
        }
    }
}

/// One row of the `devices` table: a device key a member has
/// vouched for with a device certificate (DESIGN.md §3.1),
/// recorded by enrollment. The certificate itself is stored
/// (serialized `DeviceCertificate` protobuf plus its SHA-256)
/// so trust checks can re-verify it instead of trusting the
/// row's say-so.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceEntry {
    /// The member who vouched for the device.
    pub member_pubkey: [u8; PUBKEY_SIZE],
    /// The device's public key.
    pub device_pubkey: [u8; PUBKEY_SIZE],
    /// The device label from its certificate.
    pub label: String,
    /// Serialized `DeviceCertificate` protobuf, as stored.
    pub cert: Vec<u8>,
    /// SHA-256 of `cert`.
    pub cert_hash: [u8; 32],
    /// Active or revoked (revocation keeps the row).
    pub status: DeviceStatus,
    /// Certificate `issued_at` (epoch seconds).
    pub issued_at: u64,
    /// Certificate `expires_at` (epoch seconds; 0 = never).
    pub expires_at: u64,
    /// When the device was revoked, if it was.
    pub revoked_at: Option<u64>,
    /// Row creation time (epoch seconds).
    pub created_at: u64,
    /// Last row modification (epoch seconds).
    pub updated_at: u64,
    /// Backup pubkey that blessed this device (Brief BK1), when
    /// enrolled by backup blessing instead of a member-signed
    /// certificate. The stored cert then carries the backup
    /// key's blessing signature, re-verified against this key.
    pub backup_pubkey: Option<[u8; PUBKEY_SIZE]>,
}

/// One row of the `groups` table (Phase C1): a named group
/// conversation. Membership itself lives in
/// `conversation_members` (Phase B4); this record carries the
/// group's name and creator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupRecord {
    /// The conversation id (16 bytes, `sessions::GROUP_ID_SIZE`).
    pub group_id: Vec<u8>,
    /// Display name chosen at creation.
    pub name: String,
    /// The member who created the group.
    pub creator_pubkey: [u8; PUBKEY_SIZE],
    /// Creation time (epoch seconds).
    pub created_at: u64,
    /// When the group was archived (its creator was removed),
    /// if ever. Archived groups stay in the store; their rows
    /// and history are never deleted.
    pub archived_at: Option<u64>,
    /// Whether this is the dataset's bulletin: the one group
    /// conversation that belongs to the dataset itself (the
    /// family's Living Room chat, the neighborhood's Bulletin
    /// Board). The box is its only membership writer; see
    /// [`Store::group_bulletin_get`].
    pub is_bulletin: bool,
}

/// One conversation of a monitored kid (Brief S4): metadata
/// only — membership and message headers, never a body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MonitoringConversation {
    pub group_id: Vec<u8>,
    /// `"dm"` (one counterparty, no `groups` row) or `"group"`.
    pub kind: String,
    /// Every other member of the conversation.
    pub counterparties: Vec<[u8; PUBKEY_SIZE]>,
    /// Newest message timestamp in the conversation (unix secs, 0 if none).
    pub last_activity: u64,
    pub message_count: u64,
}

/// One stored message record for the monitoring thread/recent
/// reads (Brief S4): the `user_messages` row id plus the
/// message exactly as stored (ciphertext + keywraps).
#[derive(Debug, Clone, PartialEq)]
pub struct MonitoringMessageRecord {
    pub id: i64,
    pub message: Message,
}

/// A `flag_id` / `message_id` value from `monitoring_flags`,
/// kept in its stored form so S3-written rows read back
/// whether they stored an integer id, bytes, or text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MonitoringFlagRef {
    Integer(i64),
    Bytes(Vec<u8>),
    Text(String),
}

/// One row of `monitoring_flags` (Brief S3/S4, content type 183).
#[derive(Debug, Clone, PartialEq)]
pub struct MonitoringFlag {
    pub flag_id: Option<MonitoringFlagRef>,
    pub child_member: Vec<u8>,
    pub group_id: Option<Vec<u8>>,
    pub message_id: Option<MonitoringFlagRef>,
    pub sender_member: Option<Vec<u8>>,
    pub category: String,
    pub score: f64,
    pub created_at: u64,
}

/// One row of the `events` projection (Phase C3): the newest
/// held version of one calendar event. The projection is
/// derived from `CONTENT_CALENDAR_EVENT` envelopes in
/// `gossip_envelopes` (the source of truth) and is rebuildable
/// at any time via [`Store::events_project_pending`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventRecord {
    /// The stable event id (16 bytes).
    pub event_id: Vec<u8>,
    /// Event title.
    pub title: String,
    /// Free-text notes (iCalendar DESCRIPTION).
    pub notes: String,
    /// Free-text location.
    pub location: String,
    /// Start instant (epoch seconds).
    pub start_unix: i64,
    /// End instant (epoch seconds).
    pub end_unix: i64,
    /// IANA timezone the start/end wall times belong to.
    pub timezone: String,
    /// All-day event (iCalendar VALUE=DATE form).
    pub all_day: bool,
    /// iCalendar RRULE value; empty for a one-off event.
    pub rrule: String,
    /// The member who created the event (immutable across
    /// versions).
    pub created_by: [u8; PUBKEY_SIZE],
    /// Creation time of the first version (epoch seconds).
    pub created_at: u64,
    /// The version clock: `updated_at` of the held version.
    pub updated_at: u64,
    /// True when the held version is a tombstone.
    pub deleted: bool,
    /// Digest of the envelope that carried the held version
    /// (the same-clock tiebreak, so boxes converge).
    pub envelope_digest: [u8; GOSSIP_SEEN_DIGEST_SIZE],
    /// The held version's serialized `CalendarEvent` record.
    pub payload: Vec<u8>,
}

/// One row of the `reactions` projection: the newest held
/// version of one member's reaction to one message. Derived
/// from `CONTENT_MESSAGE_REACTION` envelopes in
/// `gossip_envelopes` (the source of truth) and rebuildable
/// at any time via [`Store::reactions_project_pending`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReactionRecord {
    /// The message id being reacted to.
    pub target_id: String,
    /// DM partner member id or group id the target lives in.
    pub context: String,
    /// Reaction emoji; empty when `removed`.
    pub emoji: String,
    /// True when the held version takes the reaction back.
    pub removed: bool,
    /// The reacting member.
    pub actor_member_pubkey: [u8; PUBKEY_SIZE],
    /// The version clock: `updated_at` of the held version.
    pub updated_at: u64,
    /// Digest of the envelope that carried the held version
    /// (the same-clock tiebreak, so boxes converge).
    pub envelope_digest: [u8; GOSSIP_SEEN_DIGEST_SIZE],
    /// The held version's serialized `MessageReaction` record.
    pub payload: Vec<u8>,
}

/// One row of the `monitoring_flags` table (Brief S3): one flag
/// minted by a key-holder box's auto-scan. Derived from
/// `CONTENT_MONITORING_FLAG` envelopes in `gossip_envelopes`
/// (the source of truth) and rebuildable at any time via
/// [`Store::monitoring_flags_project_pending`]. Carries no
/// message content — only the flag record fields.
#[derive(Debug, Clone, PartialEq)]
pub struct MonitoringFlagRow {
    /// Deterministic flag id (hex).
    pub flag_id: String,
    /// The monitored kid the flag is about.
    pub child_member: [u8; PUBKEY_SIZE],
    /// Conversation id (empty for a direct message).
    pub group_id: Vec<u8>,
    /// Stored message record id (message digest).
    pub message_id: [u8; 32],
    /// The member who sent the flagged message.
    pub sender_member: [u8; PUBKEY_SIZE],
    /// Safety category (see `crate::scanner::SAFETY_CATEGORIES`).
    pub category: String,
    /// Classifier score for the category.
    pub score: f64,
    /// Flag creation time (epoch seconds).
    pub created_at: u64,
    /// Digest of the envelope that carried the flag.
    pub envelope_digest: [u8; GOSSIP_SEEN_DIGEST_SIZE],
    /// The flag's serialized JSON body.
    pub payload: Vec<u8>,
}

fn monitoring_flag_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<MonitoringFlagRow> {
    let child: Vec<u8> = row.get(1)?;
    let message: Vec<u8> = row.get(3)?;
    let sender: Vec<u8> = row.get(4)?;
    let digest_blob: Vec<u8> = row.get(8)?;
    let mut child_member = [0u8; PUBKEY_SIZE];
    if child.len() == PUBKEY_SIZE {
        child_member.copy_from_slice(&child);
    }
    let mut message_id = [0u8; 32];
    if message.len() == 32 {
        message_id.copy_from_slice(&message);
    }
    let mut sender_member = [0u8; PUBKEY_SIZE];
    if sender.len() == PUBKEY_SIZE {
        sender_member.copy_from_slice(&sender);
    }
    let mut envelope_digest = [0u8; GOSSIP_SEEN_DIGEST_SIZE];
    if digest_blob.len() == GOSSIP_SEEN_DIGEST_SIZE {
        envelope_digest.copy_from_slice(&digest_blob);
    }
    Ok(MonitoringFlagRow {
        flag_id: row.get(0)?,
        child_member,
        group_id: row.get(2)?,
        message_id,
        sender_member,
        category: row.get(5)?,
        score: row.get(6)?,
        created_at: row.get::<_, i64>(7)? as u64,
        envelope_digest,
        payload: row.get(9)?,
    })
}

/// One row of the `member_locations` projection: the newest
/// held version of one member's location. Derived from
/// `CONTENT_MEMBER_LOCATION` envelopes in `gossip_envelopes`
/// (the source of truth) and rebuildable at any time via
/// [`Store::locations_project_pending`]. Only the newest
/// version per member is ever held — there is no history.
/// A row with `sharing_off` is the tombstone marker: it keeps
/// the version clock so older fixes stay rejected, but it is
/// not a location and reads never return it.
#[derive(Debug, Clone, PartialEq)]
pub struct LocationRecord {
    /// The member whose location this is.
    pub actor_member_pubkey: [u8; PUBKEY_SIZE],
    /// Latitude in degrees; meaningless when `sharing_off`.
    pub latitude: f64,
    /// Longitude in degrees; meaningless when `sharing_off`.
    pub longitude: f64,
    /// Accuracy radius in meters; meaningless when `sharing_off`.
    pub accuracy: f64,
    /// True when the held version is a sharing-off tombstone.
    pub sharing_off: bool,
    /// The version clock: `updated_at` of the held version.
    pub updated_at: u64,
    /// Digest of the envelope that carried the held version
    /// (the same-clock tiebreak, so boxes converge).
    pub envelope_digest: [u8; GOSSIP_SEEN_DIGEST_SIZE],
    /// The held version's serialized `MemberLocation` record.
    pub payload: Vec<u8>,
}

/// One row of the `blobs` projection (Phase D1): the newest
/// held version of one blob announcement. Derived from
/// `CONTENT_BLOB_ANNOUNCEMENT` envelopes in
/// `gossip_envelopes` (the source of truth) and rebuildable
/// at any time via [`Store::blobs_project_pending`]. The
/// ciphertext bytes themselves live out of band on disk,
/// named by `blob_id`; this row is only the index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobRecord {
    /// SHA-256 of the ciphertext (32 bytes).
    pub blob_id: Vec<u8>,
    /// Announced ciphertext size in bytes.
    pub size: u64,
    /// Coarse class claimed by the sender (photo/video/file).
    pub kind: String,
    /// Original filename metadata (may be empty).
    pub filename: String,
    /// The member who sent the blob.
    pub sender_member_pubkey: Vec<u8>,
    /// The device that sent it.
    pub sender_device_pubkey: Vec<u8>,
    /// Conversation id (16 bytes) or empty.
    pub group_id: Vec<u8>,
    /// Sender-session id (16 bytes) or empty.
    pub session_id: Vec<u8>,
    /// Creation time of the first version (epoch seconds).
    pub created_at: u64,
    /// The version clock: `updated_at` of the held version.
    pub updated_at: u64,
    /// True when the held version is a tombstone.
    pub deleted: bool,
    /// Digest of the envelope that carried the held version.
    pub envelope_digest: [u8; GOSSIP_SEEN_DIGEST_SIZE],
    /// The held version's serialized `BlobAnnouncement`.
    pub payload: Vec<u8>,
    /// Watch library mode (raw file bytes, no key wraps).
    pub library: bool,
}

/// One row of the `watch_items` projection: the newest held
/// version of one Watch library item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchItemRecord {
    pub item_id: Vec<u8>,
    pub title: String,
    pub kind: String,
    pub show_title: String,
    pub season: u32,
    pub episode: u32,
    pub runtime_seconds: u64,
    pub media_blob_id: Vec<u8>,
    pub poster_blob_id: Vec<u8>,
    pub format: String,
    pub added_by_member_pubkey: Vec<u8>,
    pub added_by_device_pubkey: Vec<u8>,
    pub created_at: u64,
    pub updated_at: u64,
    pub deleted: bool,
    pub envelope_digest: [u8; GOSSIP_SEEN_DIGEST_SIZE],
    pub payload: Vec<u8>,
}

/// One row of the `call_signals` projection: one transient
/// WebRTC setup note (Calls C1). Signals are append-only relay
/// traffic — every note is its own row, oldest first — and
/// rows past the retention horizon are pruned on projection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallSignalRecord {
    pub call_id: Vec<u8>,
    pub kind: String,
    pub from_member_pubkey: Vec<u8>,
    pub from_device_pubkey: Vec<u8>,
    pub to_member_pubkey: Vec<u8>,
    pub to_device_pubkey: Vec<u8>,
    pub media_fingerprint: String,
    pub payload: String,
    pub created_at: u64,
    pub envelope_digest: [u8; GOSSIP_SEEN_DIGEST_SIZE],
    pub payload_bytes: Vec<u8>,
}

/// One row of the `missed_notes` projection: one missed-call
/// note addressed to a callee. Append-only — every missed
/// call is its own row, read back newest first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MissedNoteRecord {
    pub call_id: Vec<u8>,
    pub caller_member_pubkey: Vec<u8>,
    pub caller_device_pubkey: Vec<u8>,
    pub callee_member_pubkey: Vec<u8>,
    pub created_at: u64,
    pub voice_blob_id: Vec<u8>,
    pub voice_duration_seconds: u64,
    pub voice_format: String,
    pub envelope_digest: [u8; GOSSIP_SEEN_DIGEST_SIZE],
    pub payload_bytes: Vec<u8>,
}

/// One row of the `tv_state` projection: the single held
/// version of the living-room TV state (Watch Together).
/// Derived from `CONTENT_TV_STATE` envelopes; only the
/// newest version is ever held (single row).
#[derive(Debug, Clone, PartialEq)]
pub struct TvStateRecord {
    pub item_id: Vec<u8>,
    pub status: String,
    pub position_seconds: u64,
    pub playback_rate: f64,
    pub stamped_at: u64,
    pub remote_member_pubkey: Vec<u8>,
    pub remote_device_pubkey: Vec<u8>,
    pub session_id: Vec<u8>,
    pub updated_at: u64,
    pub actor_member_pubkey: Vec<u8>,
    pub actor_device_pubkey: Vec<u8>,
    pub envelope_digest: [u8; GOSSIP_SEEN_DIGEST_SIZE],
    pub payload: Vec<u8>,
}

/// One row of the `couch_seats` projection: the newest held
/// seat version of one member in one viewing session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CouchSeatRecord {
    pub session_id: Vec<u8>,
    pub seated: bool,
    pub updated_at: u64,
    pub actor_member_pubkey: Vec<u8>,
    pub actor_device_pubkey: Vec<u8>,
    pub envelope_digest: [u8; GOSSIP_SEEN_DIGEST_SIZE],
    pub payload: Vec<u8>,
}

/// One row of the `couch_chat` projection: one live chat
/// line during a viewing. Append-only; kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CouchChatRecord {
    pub session_id: Vec<u8>,
    pub message_id: Vec<u8>,
    pub kind: String,
    pub text: String,
    pub created_at: u64,
    pub actor_member_pubkey: Vec<u8>,
    pub actor_device_pubkey: Vec<u8>,
    pub envelope_digest: [u8; GOSSIP_SEEN_DIGEST_SIZE],
    pub payload: Vec<u8>,
}

/// One row of the `game_records` projection: one entry in
/// one game's signed chain. Append-only; the board state is
/// the chain replayed in seq order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GameRecordRow {
    pub game_id: Vec<u8>,
    pub seq: u64,
    pub kind: String,
    pub game_kind: String,
    pub actor_member_pubkey: Vec<u8>,
    pub actor_device_pubkey: Vec<u8>,
    pub players: Vec<Vec<u8>>,
    pub payload: Vec<u8>,
    pub created_at: u64,
    pub envelope_digest: [u8; GOSSIP_SEEN_DIGEST_SIZE],
    pub payload_bytes: Vec<u8>,
}

/// One row of the `game_chats` projection: one match-chat
/// line scoped to a game. Append-only; kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GameChatRow {
    pub game_id: Vec<u8>,
    pub chat_id: Vec<u8>,
    pub text: String,
    pub created_at: u64,
    pub actor_member_pubkey: Vec<u8>,
    pub actor_device_pubkey: Vec<u8>,
    pub envelope_digest: [u8; GOSSIP_SEEN_DIGEST_SIZE],
    pub payload: Vec<u8>,
}

/// Latest lobby presence per member in one room.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LobbyPresenceRow {
    pub room: String,
    pub action: String,
    pub ts: u64,
    pub actor_member_pubkey: Vec<u8>,
    pub actor_device_pubkey: Vec<u8>,
    pub envelope_digest: [u8; GOSSIP_SEEN_DIGEST_SIZE],
    pub payload: Vec<u8>,
}

/// One pending lobby mesh signal for one device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LobbySignalRow {
    pub room: String,
    pub kind: String,
    pub to_device_pubkey: Vec<u8>,
    pub to_member_pubkey: Vec<u8>,
    pub from_member_pubkey: Vec<u8>,
    pub from_device_pubkey: Vec<u8>,
    pub data: String,
    pub ts: u64,
    pub envelope_digest: [u8; GOSSIP_SEEN_DIGEST_SIZE],
    pub payload: Vec<u8>,
}

/// One row of the `house_announcements` projection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HouseAnnouncementRow {
    pub text: String,
    pub created_at: u64,
    pub actor_member_pubkey: Vec<u8>,
    pub actor_device_pubkey: Vec<u8>,
    pub envelope_id: i64,
    pub envelope_digest: [u8; GOSSIP_SEEN_DIGEST_SIZE],
    pub payload: Vec<u8>,
}

/// One row of the `event_rsvps` projection: the newest held
/// RSVP per member for one calendar event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventRsvpRow {
    pub event_id: Vec<u8>,
    pub status: String,
    pub updated_at: u64,
    pub actor_member_pubkey: Vec<u8>,
    pub actor_device_pubkey: Vec<u8>,
    pub envelope_digest: [u8; GOSSIP_SEEN_DIGEST_SIZE],
    pub payload: Vec<u8>,
}

/// One chore definition row held in the projection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChoreDefinitionRow {
    pub chore_id: i64,
    pub title: String,
    pub kid_member_pubkey: Vec<u8>,
    pub repeat: String,
    pub created_at: u64,
    pub creator_member_pubkey: Vec<u8>,
    pub creator_device_pubkey: Vec<u8>,
    pub deleted: bool,
    pub envelope_digest: [u8; GOSSIP_SEEN_DIGEST_SIZE],
    pub payload: Vec<u8>,
}

/// One row of the `photo_comments` projection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhotoCommentRow {
    pub photo_blob_id: Vec<u8>,
    pub comment_id: Vec<u8>,
    pub text: String,
    pub created_at: u64,
    pub actor_member_pubkey: Vec<u8>,
    pub actor_device_pubkey: Vec<u8>,
    pub envelope_id: i64,
    pub envelope_digest: [u8; GOSSIP_SEEN_DIGEST_SIZE],
    pub payload: Vec<u8>,
}

/// One row of the `photo_posts` projection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhotoPostRow {
    pub post_id: Vec<u8>,
    pub blob_id: Vec<u8>,
    pub caption: String,
    pub poster_member_pubkey: Vec<u8>,
    pub poster_device_pubkey: Vec<u8>,
    pub created_at: u64,
    pub envelope_id: i64,
    pub envelope_digest: [u8; GOSSIP_SEEN_DIGEST_SIZE],
    pub payload: Vec<u8>,
}

/// One row of the photo-wall listing: a live photo blob
/// left-joined with its post (if any) and comment count.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhotoWallRow {
    pub post_id: Option<Vec<u8>>,
    pub blob_id: Vec<u8>,
    pub caption: String,
    pub poster_member_pubkey: Vec<u8>,
    pub poster_device_pubkey: Vec<u8>,
    pub created_at: u64,
    pub blob_created_at: u64,
    pub size: u64,
    pub kind: String,
    pub filename: String,
    pub comment_count: i64,
}

/// One row of the `watch_progress` projection: the newest
/// held version of one member's progress on one item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchProgressRecord {
    pub item_id: Vec<u8>,
    pub position_seconds: u64,
    pub watched: bool,
    pub updated_at: u64,
    pub actor_member_pubkey: Vec<u8>,
    pub actor_device_pubkey: Vec<u8>,
    pub envelope_digest: [u8; GOSSIP_SEEN_DIGEST_SIZE],
    pub payload: Vec<u8>,
}
/// (William's decision, Nov 14, 2026): how much of the child's
/// group chats a parent who is NOT a conversation member may
/// see. Stored per child in `visibility_settings`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VisibilityLevel {
    /// The parent receives nothing: no key, no metadata.
    None,
    /// The parent receives content-free metadata records
    /// (conversation id, sender, recipients, timestamp) but
    /// no session key.
    RecipientsAndTimes,
    /// The parent's devices receive session shares like a
    /// member's and can read the content.
    Full,
}

impl VisibilityLevel {
    /// The stored text form.
    pub fn as_str(&self) -> &'static str {
        match self {
            VisibilityLevel::None => "none",
            VisibilityLevel::RecipientsAndTimes => "recipients_and_times",
            VisibilityLevel::Full => "full",
        }
    }

    /// Parse a stored level. Anything unrecognized reads as
    /// [`VisibilityLevel::None`] — visibility fails closed,
    /// never open.
    pub fn from_db(text: &str) -> VisibilityLevel {
        match text {
            "recipients_and_times" => VisibilityLevel::RecipientsAndTimes,
            "full" => VisibilityLevel::Full,
            _ => VisibilityLevel::None,
        }
    }

    /// Lower is stricter (`none` wins on roster merge ties).
    pub fn strictness_rank(self) -> u8 {
        match self {
            VisibilityLevel::None => 0,
            VisibilityLevel::RecipientsAndTimes => 1,
            VisibilityLevel::Full => 2,
        }
    }
}

/// Flat household member role (assigned, not derived from links).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HouseholdMemberRole {
    Founder,
    SuperUser,
    User,
    Fledgling,
}

impl HouseholdMemberRole {
    pub fn as_str(self) -> &'static str {
        match self {
            HouseholdMemberRole::Founder => "founder",
            HouseholdMemberRole::SuperUser => "super_user",
            HouseholdMemberRole::User => "user",
            HouseholdMemberRole::Fledgling => "fledgling",
        }
    }

    pub fn from_db(text: &str) -> Option<HouseholdMemberRole> {
        match text {
            "founder" => Some(HouseholdMemberRole::Founder),
            "super_user" => Some(HouseholdMemberRole::SuperUser),
            "user" => Some(HouseholdMemberRole::User),
            "fledgling" => Some(HouseholdMemberRole::Fledgling),
            _ => None,
        }
    }

    pub fn is_admin(self) -> bool {
        matches!(
            self,
            HouseholdMemberRole::Founder | HouseholdMemberRole::SuperUser
        )
    }
}

/// Membership kind alongside the flat role: `resident` lives in
/// the house; `helper` administers it without living there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MembershipKind {
    #[default]
    Resident,
    Helper,
}

impl MembershipKind {
    pub fn as_str(self) -> &'static str {
        match self {
            MembershipKind::Resident => "resident",
            MembershipKind::Helper => "helper",
        }
    }

    pub fn from_db(text: &str) -> Option<MembershipKind> {
        match text {
            "resident" => Some(MembershipKind::Resident),
            "helper" => Some(MembershipKind::Helper),
            _ => None,
        }
    }

    pub fn is_helper(self) -> bool {
        matches!(self, MembershipKind::Helper)
    }
}

/// Role, membership kind and fledgling sponsor chosen at enrollment approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnrollMemberRole {
    pub role: HouseholdMemberRole,
    pub membership_kind: MembershipKind,
    pub fledgling_sponsor_member_pubkey: Option<[u8; PUBKEY_SIZE]>,
}

impl EnrollMemberRole {
    pub fn plain_user() -> Self {
        Self {
            role: HouseholdMemberRole::User,
            membership_kind: MembershipKind::Resident,
            fledgling_sponsor_member_pubkey: None,
        }
    }
}

/// Household-wide monitoring switch (William, Nov 22, 2026).
/// Stored as `household_settings` key `monitoring_enabled`
/// (`"0"`/`"1"`); absent row means OFF.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MonitoringSetting {
    pub enabled: bool,
    pub set_by: Option<[u8; PUBKEY_SIZE]>,
    pub updated_at: u64,
}

impl Default for MonitoringSetting {
    fn default() -> Self {
        Self { enabled: false, set_by: None, updated_at: 0 }
    }
}

/// Per-box capability flags (Brief S1, reader pubkey S2). Stored as the
/// `household_config` key `box_capabilities`, a JSON object mapping
/// node pubkey hex -> `{"key_holder": bool, "reader_pubkey": hex?}`.
/// `key_holder` is founder-controlled; `reader_pubkey` is self-asserted
/// by the box itself at startup and is never accepted from a founder
/// PUT caller (a founder write preserves the stored value).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BoxCapability {
    pub key_holder: bool,
    pub reader_pubkey: Option<[u8; PUBKEY_SIZE]>,
}

/// Founder-attributed `box_capabilities` value for roster sync:
/// the capability map plus who set the founder-controlled part
/// and when (mirrors [`MonitoringSetting`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BoxCapabilitiesSetting {
    pub caps: std::collections::BTreeMap<String, BoxCapability>,
    pub updated_by: Option<[u8; PUBKEY_SIZE]>,
    pub updated_at: u64,
}

/// One row of `visibility_settings` for roster export/merge.
/// `monitored` is the per-kid Monitored switch (Brief S1b,
/// default `false` — fails closed); the visibility `level`
/// only takes effect while the switch is on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VisibilitySettingRow {
    pub child_member_pubkey: [u8; PUBKEY_SIZE],
    pub level: VisibilityLevel,
    pub monitored: bool,
    pub set_by: [u8; PUBKEY_SIZE],
    pub updated_at: u64,
}

/// One per-member backup-key record (Brief BK1). `backup_pubkey`
/// is `None` for a clear tombstone: the row stays so roster merge
/// can propagate the clear and refuse older registrations.
/// `signature` is the member key over
/// `crate::identity::backup_registration_digest` (empty for a
/// tombstone, whose authority is `set_by` being the member or
/// the founder).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupKeyRow {
    pub member_pubkey: [u8; PUBKEY_SIZE],
    pub backup_pubkey: Option<[u8; PUBKEY_SIZE]>,
    pub set_by: [u8; PUBKEY_SIZE],
    pub updated_at: u64,
    pub signature: Vec<u8>,
}

/// One row of the `sessions` table (Phase B4, DESIGN.md §9):
/// one device's ratchet state for one sender session. The row
/// is keyed by (session, owning device) because every device
/// keeps its own copy of the state: the sender's device holds
/// the `own` row it encrypts with, and every recipient device
/// holds a `received` row it decrypts with. `chain_key` is the
/// current hash-ratchet chain key (the session root key before
/// the first message); it only ever moves forward.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionRecord {
    /// 16-byte session identifier.
    pub session_id: Vec<u8>,
    /// The device whose local state this row is.
    pub owner_device_pubkey: [u8; PUBKEY_SIZE],
    /// 16-byte conversation (group) identifier.
    pub group_id: Vec<u8>,
    /// The member who sends in this session.
    pub sender_member_pubkey: [u8; PUBKEY_SIZE],
    /// The device of that member which sends in this session.
    pub sender_device_pubkey: [u8; PUBKEY_SIZE],
    /// `own` (we send) or `received` (we read).
    pub direction: String,
    /// Current ratchet chain key (32 bytes).
    pub chain_key: Vec<u8>,
    /// Index of the next message under the current chain key.
    pub next_index: u64,
    /// Row creation time (epoch seconds).
    pub created_at: u64,
    /// Last state advance (epoch seconds).
    pub updated_at: u64,
}

/// One row of the `pairing_codes` table (Phase B3 enrollment,
/// DESIGN.md §3.2/§4.2): a pending join request. The table is
/// server-side only and never gossiped; the code itself is never
/// stored, only its SHA-256 (`code_hash`), so a database leak
/// does not leak usable codes. A pairing is created by the
/// joining device's `/enroll/begin`, completed exactly once by
/// an approved `/enroll/approve`, and otherwise dies at
/// `expires_at` (~10 minutes after creation).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingRecord {
    /// SHA-256 of the pairing code (the lookup key).
    pub code_hash: [u8; 32],
    /// The joining member key (from the device certificate).
    pub member_pubkey: [u8; PUBKEY_SIZE],
    /// The joining device key (from the device certificate).
    pub device_pubkey: [u8; PUBKEY_SIZE],
    /// Display name the member will be registered under.
    pub display_name: String,
    /// Serialized `DeviceCertificate` protobuf, as submitted.
    pub cert: Vec<u8>,
    /// SHA-256 of `cert` (the value approvals bind).
    pub cert_hash: [u8; 32],
    /// `pending`, `used`, or `expired`.
    pub status: String,
    /// Pairing creation time (epoch seconds).
    pub created_at: u64,
    /// Pairing expiry (epoch seconds); approvals at or after
    /// this instant are rejected.
    pub expires_at: u64,
    /// When the pairing was completed, if it was.
    pub used_at: Option<u64>,
    /// Optional invite tag the joiner carried from the parent's
    /// invite QR (32 lowercase hex chars), or `None` when the
    /// begin was untagged. Identification only, never a capability.
    pub invite_id: Option<String>,
    /// When true, the joiner is enrolling as a fledgling member
    /// (set on begin and/or confirmed on approve).
    pub is_fledgling: bool,
    /// The sponsor kid's member key when [`is_fledgling`].
    pub fledgling_sponsor_member_pubkey: Option<[u8; PUBKEY_SIZE]>,
    /// Founder-signed remote invite id attached at begin, if any.
    pub remote_invite_id: Option<String>,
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

/// One founder-signed remote enrollment invite (remote-intro,
/// UX revision 2): single-use, 24 hour expiry, no joiner key bound
/// (the joiner's key is bound at redemption), one enrolled
/// role/kind, its sponsor and one household id. The founder member
/// signature over `identity::remote_invite_digest` is stored as
/// the visible signed record of the remote add. The box stores
/// only `verifier_hash` (`SHA256` of the word key for the 3 invite
/// words) and the sealed link payload (ciphertext) — never the
/// words or the word key in plaintext.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteInvite {
    pub invite_id: String,
    /// Issuing founder member key (the signature key).
    pub issuer: [u8; PUBKEY_SIZE],
    pub role: HouseholdMemberRole,
    /// Enrollment sponsor: the fledgling sponsor the founder
    /// picked, or the issuing founder for other roles.
    pub sponsor: [u8; PUBKEY_SIZE],
    pub membership_kind: MembershipKind,
    pub household_id: String,
    pub expires_at: u64,
    pub created_at: u64,
    pub signature: Vec<u8>,
    /// `SHA256` of the word key; never the words themselves.
    pub verifier_hash: [u8; 32],
    /// Sealed (AES-GCM ciphertext) invite payload carried in the
    /// link; undecryptable without the 3 words.
    pub sealed_payload: String,
    /// Wrong-words redemption attempts counted by the box.
    pub failed_attempts: u32,
    /// `pending`, `used`, `expired`, `cancelled`, or `burned`.
    pub status: String,
    pub used_at: Option<u64>,
}

fn remote_invite_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RemoteInvite> {
    let sponsor: Vec<u8> = row.get(3)?;
    let issuer: Option<Vec<u8>> = row.get(11)?;
    let verifier: Option<Vec<u8>> = row.get(12)?;
    let role_text: String = row.get(2)?;
    let kind_text: String = row.get(4)?;
    let used_at: Option<i64> = row.get(10)?;
    let sponsor_key = <[u8; PUBKEY_SIZE]>::try_from(sponsor.as_slice())
        .map_err(|_| rusqlite::Error::InvalidColumnType(3, "sponsor".into(), rusqlite::types::Type::Blob))?;
    Ok(RemoteInvite {
        invite_id: row.get(0)?,
        issuer: issuer
            .and_then(|b| <[u8; PUBKEY_SIZE]>::try_from(b.as_slice()).ok())
            .unwrap_or(sponsor_key),
        role: HouseholdMemberRole::from_db(&role_text).unwrap_or(HouseholdMemberRole::User),
        sponsor: sponsor_key,
        membership_kind: MembershipKind::from_db(&kind_text).unwrap_or_default(),
        household_id: row.get(5)?,
        expires_at: row.get::<_, i64>(6)? as u64,
        created_at: row.get::<_, i64>(7)? as u64,
        signature: row.get(8)?,
        verifier_hash: verifier
            .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
            .unwrap_or([0u8; 32]),
        sealed_payload: row.get::<_, Option<String>>(13)?.unwrap_or_default(),
        failed_attempts: row.get::<_, Option<i64>>(14)?.unwrap_or(0).max(0) as u32,
        status: row.get(9)?,
        used_at: used_at.map(|v| v as u64),
    })
}

/// One row of the `presence_challenges` table: a single-use
/// Bluetooth presence challenge bound to one pending enrollment.
/// The enrollment is identified by its canonical id — the pairing
/// `code_hash` (SHA-256 of the normalized pairing code, the
/// `pairing_codes` primary key). Only SHA-256 of the 32-byte nonce
/// is stored, so a database leak does not leak usable nonces. At
/// most one live challenge exists per enrollment: minting a new
/// one replaces the old. A challenge is consumed exactly once by
/// a successful presence-verified approval and otherwise dies at
/// `expires_at` (2 minutes after creation).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresenceChallengeRecord {
    /// Canonical enrollment id: the pairing `code_hash`.
    pub code_hash: [u8; 32],
    /// SHA-256 of the 32-byte nonce (the lookup/comparison key).
    pub nonce_hash: [u8; 32],
    /// `pending`, `used`, or `expired`.
    pub status: String,
    /// Challenge creation time (epoch seconds).
    pub created_at: u64,
    /// Challenge expiry (epoch seconds).
    pub expires_at: u64,
    /// When the challenge was consumed, if it was.
    pub used_at: Option<u64>,
}

/// One row of the `stream_tokens` table: a short-lived,
/// narrowly-scoped token authorizing `GET /blobs/:id` for one
/// blob without signed headers. Only SHA-256 of the 32-byte
/// token is stored, so a database leak does not leak usable
/// tokens. A token is issued by `POST /watch/stream-token`,
/// bound to one member and one blob, and dies at `expires_at`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamTokenRecord {
    /// SHA-256 of the 32-byte token (the lookup key).
    pub token_hash: [u8; 32],
    /// The member the token was issued to.
    pub member_pubkey: [u8; PUBKEY_SIZE],
    /// The single blob the token authorizes.
    pub blob_id: Vec<u8>,
    /// Token creation time (epoch seconds).
    pub created_at: u64,
    /// Token expiry (epoch seconds); lookups at or after
    /// this instant are refused.
    pub expires_at: u64,
}

/// One row of the `push_tokens` table: one device's push
/// token for waking a closed phone app (APNs/FCM). Registered
/// by `POST /push/register`, keyed by (device, platform) so a
/// device holds at most one token per platform.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushTokenRecord {
    pub member_pubkey: [u8; PUBKEY_SIZE],
    pub device_pubkey: [u8; PUBKEY_SIZE],
    /// `apns` or `fcm`.
    pub platform: String,
    pub token: String,
    /// `sandbox` or `production`.
    pub environment: String,
    pub updated_at: u64,
}

/// One row of the `call_stats` table: one finished-call
/// summary reported by a phone via `POST /calls/stats`.
#[derive(Debug, Clone, PartialEq)]
pub struct CallStatsRecord {
    pub id: i64,
    pub call_id: String,
    /// `caller` or `callee`.
    pub role: String,
    pub duration_seconds: f64,
    /// `direct`, `relayed`, or `unknown`.
    pub path: String,
    pub packets_lost_pct: f64,
    pub jitter_ms: f64,
    pub rtt_ms: f64,
    pub ended_reason: String,
    pub member_pubkey: [u8; PUBKEY_SIZE],
    pub device_pubkey: [u8; PUBKEY_SIZE],
    pub received_at: u64,
}

/// One row of the `enrollments` table (Phase B3): the audit
/// record of one completed enrollment — the UserRegistration
/// (content type 1) and device certificate (content type 3) a
/// member/device pair entered the household with, and who
/// authorized it. For a parent approval, `approval_signature`
/// is the approver's device key over the enrollment approval
/// digest (see `crate::identity::enrollment_approval_digest`);
/// for the founding bootstrap
/// (`approver_kind = "founder"`) there is no approver and the
/// signature is empty — the setup-time CLI is the authorization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollmentRecord {
    /// Row id (0 before insertion).
    pub id: i64,
    /// The enrolled member key.
    pub member_pubkey: [u8; PUBKEY_SIZE],
    /// The enrolled device key.
    pub device_pubkey: [u8; PUBKEY_SIZE],
    /// SHA-256 of the enrolled device certificate.
    pub cert_hash: [u8; 32],
    /// `founder` or `parent`.
    pub approver_kind: String,
    /// Approving parent's member key (parent approvals only).
    pub approver_member_pubkey: Option<[u8; PUBKEY_SIZE]>,
    /// Approving parent's device key (parent approvals only).
    pub approver_device_pubkey: Option<[u8; PUBKEY_SIZE]>,
    /// The approval signature over the enrollment approval
    /// digest (empty for the founding bootstrap).
    pub approval_signature: Vec<u8>,
    /// Timestamp the approval signature covers.
    pub approval_timestamp: u64,
    /// When the enrollment completed (epoch seconds).
    pub created_at: u64,
}

/// The approver half of a pairing completion, handed to
/// [`Store::pairing_complete`] after the API layer has verified
/// the approval signature and the approver's standing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingApproval {
    /// Always `parent`.
    pub approver_kind: String,
    /// Approving parent's member key (parent approvals only).
    pub approver_member_pubkey: Option<[u8; PUBKEY_SIZE]>,
    /// Approving parent's device key (parent approvals only).
    pub approver_device_pubkey: Option<[u8; PUBKEY_SIZE]>,
    /// The verified approval signature, stored as evidence.
    pub approval_signature: Vec<u8>,
    /// Timestamp the approval signature covers.
    pub approval_timestamp: u64,
}

/// Outcome of [`Store::pairing_complete`]: the completion is
/// atomic, so a pairing either enrolls fully or not at all, and
/// a code completes at most once however many approvals race.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairingCompleteOutcome {
    /// User row, device row, and enrollment record written;
    /// the pairing is now `used`.
    Completed,
    /// No pairing exists for the code hash.
    UnknownCode,
    /// The pairing was already completed.
    AlreadyUsed,
    /// The pairing expired before completion.
    Expired,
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

/// Serialized location payload (`location_store_get_latest` outputs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocationData {
    /// Prost encoding of a `ClientRequest` or an `Envelope`.
    pub data: Vec<u8>,
    /// True if `data` is an `Envelope`, false if a `ClientRequest`.
    pub is_envelope: bool,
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

const CREATE_GOSSIP_MESSAGES: &str = "CREATE TABLE IF NOT EXISTS gossip_messages (id INTEGER PRIMARY KEY AUTOINCREMENT,type INTEGER NOT NULL,sender BLOB NOT NULL,timestamp INTEGER NOT NULL,payload BLOB NOT NULL,payload_size INTEGER NOT NULL,expires_at INTEGER NOT NULL,created_at INTEGER NOT NULL DEFAULT (strftime('%s','now')));";
const CREATE_IDX_GOSSIP_EXPIRES: &str =
    "CREATE INDEX IF NOT EXISTS idx_gossip_expires_at ON gossip_messages(expires_at);";
const CREATE_IDX_GOSSIP_SENDER: &str =
    "CREATE INDEX IF NOT EXISTS idx_gossip_sender ON gossip_messages(sender);";
const CREATE_GOSSIP_ENVELOPES: &str = "CREATE TABLE IF NOT EXISTS gossip_envelopes (id INTEGER PRIMARY KEY AUTOINCREMENT,version INTEGER NOT NULL,content_type INTEGER NOT NULL,schema_version INTEGER NOT NULL,timestamp INTEGER NOT NULL,sender BLOB NOT NULL,group_id BLOB,payload_nonce BLOB NOT NULL,ephemeral_pubkey BLOB NOT NULL,encrypted_payload BLOB NOT NULL,signature BLOB NOT NULL,expires_at INTEGER NOT NULL,created_at INTEGER NOT NULL DEFAULT (strftime('%s','now')));";
const CREATE_IDX_ENV_EXPIRES: &str =
    "CREATE INDEX IF NOT EXISTS idx_gossip_env_expires ON gossip_envelopes(expires_at);";
const CREATE_IDX_ENV_SENDER: &str =
    "CREATE INDEX IF NOT EXISTS idx_gossip_env_sender ON gossip_envelopes(sender);";
const CREATE_ENVELOPE_RECIPIENTS: &str = "CREATE TABLE IF NOT EXISTS gossip_envelope_recipients (envelope_id INTEGER NOT NULL,recipient_pubkey BLOB NOT NULL,key_nonce BLOB NOT NULL,wrapped_key BLOB NOT NULL,PRIMARY KEY (envelope_id, recipient_pubkey),FOREIGN KEY (envelope_id) REFERENCES gossip_envelopes(id) ON DELETE CASCADE);";
const CREATE_IDX_ENV_RECIPIENT: &str = "CREATE INDEX IF NOT EXISTS idx_gossip_env_recipient ON gossip_envelope_recipients(recipient_pubkey);";
const CREATE_USERS: &str = "CREATE TABLE IF NOT EXISTS users (    id INTEGER PRIMARY KEY AUTOINCREMENT,    pubkey TEXT NOT NULL UNIQUE,    username TEXT NOT NULL,    age INTEGER,    registration_transaction_id INTEGER,    created_at INTEGER NOT NULL DEFAULT (strftime('%s','now')),    updated_at INTEGER NOT NULL DEFAULT (strftime('%s','now')),    is_active INTEGER DEFAULT 1,    is_fledgling INTEGER NOT NULL DEFAULT 0,    fledgling_sponsor_pubkey TEXT,    role TEXT NOT NULL DEFAULT 'user',    removed_at INTEGER,    removed_by TEXT);";
const ADD_USERS_IS_FLEDGLING: &str = "ALTER TABLE users ADD COLUMN is_fledgling INTEGER NOT NULL DEFAULT 0;";
const ADD_USERS_FLEDGLING_SPONSOR: &str = "ALTER TABLE users ADD COLUMN fledgling_sponsor_pubkey TEXT;";
const ADD_USERS_ROLE: &str = "ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'user';";
const ADD_USERS_MEMBERSHIP_KIND: &str =
    "ALTER TABLE users ADD COLUMN membership_kind TEXT NOT NULL DEFAULT 'resident';";
const ADD_USERS_REMOVED_AT: &str = "ALTER TABLE users ADD COLUMN removed_at INTEGER;";
const ADD_USERS_REMOVED_BY: &str = "ALTER TABLE users ADD COLUMN removed_by TEXT;";
const CREATE_ROLES: &str = "CREATE TABLE IF NOT EXISTS roles (    id INTEGER PRIMARY KEY AUTOINCREMENT,    name TEXT NOT NULL UNIQUE,    description TEXT,    created_at INTEGER NOT NULL DEFAULT (strftime('%s','now')),    updated_at INTEGER NOT NULL DEFAULT (strftime('%s','now')));";
const CREATE_PERMISSIONS: &str = "CREATE TABLE IF NOT EXISTS permissions (    id INTEGER PRIMARY KEY AUTOINCREMENT,    name TEXT NOT NULL UNIQUE,    permission_flags INTEGER NOT NULL,    scope_flags INTEGER NOT NULL,    condition_flags INTEGER NOT NULL,    category INTEGER NOT NULL,    description TEXT,    created_at INTEGER NOT NULL DEFAULT (strftime('%s','now')),    updated_at INTEGER NOT NULL DEFAULT (strftime('%s','now')));";
const CREATE_USER_ROLES: &str = "CREATE TABLE IF NOT EXISTS user_roles (    id INTEGER PRIMARY KEY AUTOINCREMENT,    user_id INTEGER NOT NULL,    role_id INTEGER NOT NULL,    assigned_at INTEGER NOT NULL DEFAULT (strftime('%s','now')),    assigned_by_user_id INTEGER,    assignment_transaction_id INTEGER,    is_active INTEGER DEFAULT 1,    UNIQUE(user_id, role_id));";
const CREATE_ROLE_PERMISSIONS: &str = "CREATE TABLE IF NOT EXISTS role_permissions (    id INTEGER PRIMARY KEY AUTOINCREMENT,    role_id INTEGER NOT NULL,    permission_id INTEGER NOT NULL,    granted_at INTEGER NOT NULL DEFAULT (strftime('%s','now')),    granted_by_user_id INTEGER,    grant_transaction_id INTEGER,    scope_flags INTEGER NOT NULL DEFAULT 0,    condition_flags INTEGER NOT NULL DEFAULT 0,    time_start INTEGER,    time_end INTEGER,    is_active INTEGER DEFAULT 1,    UNIQUE(role_id, permission_id));";
const CREATE_TRANSACTION_PERMISSIONS: &str = "CREATE TABLE IF NOT EXISTS transaction_permissions (    txn_type INTEGER PRIMARY KEY,    required_permission INTEGER NOT NULL,    required_scope INTEGER NOT NULL);";
const CREATE_GOSSIP_SEEN: &str =
    "CREATE TABLE IF NOT EXISTS gossip_seen (    digest BLOB PRIMARY KEY,    expires_at INTEGER NOT NULL);";
const CREATE_NODES: &str = "CREATE TABLE IF NOT EXISTS nodes (    node_id TEXT PRIMARY KEY,    node_name TEXT NOT NULL,    hostname TEXT NOT NULL,    gossip_port INTEGER NOT NULL,    api_port INTEGER NOT NULL,    discovery_mode TEXT NOT NULL,    hostname_prefix TEXT,    dns_domain TEXT,    created_at INTEGER NOT NULL DEFAULT (strftime('%s','now')),    updated_at INTEGER NOT NULL DEFAULT (strftime('%s','now')));";
const CREATE_IDX_USERS_PUBKEY: &str =
    "CREATE INDEX IF NOT EXISTS idx_users_pubkey ON users(pubkey);";
const CREATE_IDX_ROLES_NAME: &str = "CREATE INDEX IF NOT EXISTS idx_roles_name ON roles(name);";
const CREATE_IDX_USER_ROLES_USER: &str =
    "CREATE INDEX IF NOT EXISTS idx_user_roles_user ON user_roles(user_id);";
const CREATE_IDX_USER_ROLES_ROLE: &str =
    "CREATE INDEX IF NOT EXISTS idx_user_roles_role ON user_roles(role_id);";
const CREATE_IDX_ROLE_PERMS_ROLE: &str =
    "CREATE INDEX IF NOT EXISTS idx_role_permissions_role ON role_permissions(role_id);";
const CREATE_IDX_SEEN_EXPIRES: &str =
    "CREATE INDEX IF NOT EXISTS idx_gossip_seen_expires ON gossip_seen(expires_at);";
const CREATE_IDX_NODES_ID: &str =
    "CREATE INDEX IF NOT EXISTS idx_nodes_node_id ON nodes(node_id);";

const CREATE_USER_MESSAGES: &str = "CREATE TABLE IF NOT EXISTS user_messages (id INTEGER PRIMARY KEY AUTOINCREMENT,version INTEGER NOT NULL,timestamp INTEGER NOT NULL,sender_pubkey BLOB NOT NULL,recipient_pubkey BLOB NOT NULL,group_id BLOB,payload_nonce BLOB NOT NULL,ephemeral_pubkey BLOB NOT NULL,encrypted_payload BLOB NOT NULL,signature BLOB NOT NULL,expires_at INTEGER NOT NULL,created_at INTEGER NOT NULL DEFAULT (strftime('%s','now')));";
const CREATE_MESSAGE_RECIPIENTS: &str = "CREATE TABLE IF NOT EXISTS message_recipients (message_id INTEGER NOT NULL,recipient_pubkey BLOB NOT NULL,key_nonce BLOB NOT NULL,wrapped_key BLOB NOT NULL,ord INTEGER,PRIMARY KEY (message_id, recipient_pubkey),FOREIGN KEY (message_id) REFERENCES user_messages(id) ON DELETE CASCADE);";
const ADD_MESSAGE_RECIPIENTS_ORD: &str =
    "ALTER TABLE message_recipients ADD COLUMN ord INTEGER;";
const BACKFILL_MESSAGE_RECIPIENTS_ORD: &str = "UPDATE message_recipients SET ord = (SELECT COUNT(*) FROM message_recipients AS prior WHERE prior.message_id = message_recipients.message_id AND prior.rowid < message_recipients.rowid) WHERE ord IS NULL;";
const CREATE_IDX_MSG_TIMESTAMP: &str =
    "CREATE INDEX IF NOT EXISTS idx_user_messages_timestamp ON user_messages(timestamp DESC);";
const CREATE_IDX_MSG_SENDER: &str = "CREATE INDEX IF NOT EXISTS idx_user_messages_sender ON user_messages(sender_pubkey, timestamp DESC);";
const CREATE_IDX_MSG_RECIPIENT: &str = "CREATE INDEX IF NOT EXISTS idx_user_messages_recipient ON user_messages(recipient_pubkey, timestamp DESC);";
const CREATE_IDX_MSG_CONVERSATION: &str = "CREATE INDEX IF NOT EXISTS idx_user_messages_conversation ON user_messages(sender_pubkey, recipient_pubkey, timestamp DESC);";
const CREATE_IDX_MSG_GROUP: &str = "CREATE INDEX IF NOT EXISTS idx_user_messages_group ON user_messages(group_id, timestamp DESC) WHERE group_id IS NOT NULL;";
const CREATE_IDX_MSG_EXPIRES: &str =
    "CREATE INDEX IF NOT EXISTS idx_user_messages_expires ON user_messages(expires_at);";
const CREATE_IDX_MSG_RECIPIENTS: &str = "CREATE INDEX IF NOT EXISTS idx_message_recipients_recipient ON message_recipients(recipient_pubkey);";

const CREATE_LOCATION_UPDATES: &str = "CREATE TABLE IF NOT EXISTS location_updates (id INTEGER PRIMARY KEY AUTOINCREMENT,user_pubkey BLOB NOT NULL,timestamp INTEGER NOT NULL,payload_nonce BLOB NOT NULL,ephemeral_pubkey BLOB NOT NULL,encrypted_payload BLOB NOT NULL,signature BLOB NOT NULL,expires_at INTEGER NOT NULL,created_at INTEGER NOT NULL DEFAULT (strftime('%s','now')),is_envelope INTEGER NOT NULL DEFAULT 0);";
const CREATE_LOCATION_KEYWRAPS: &str = "CREATE TABLE IF NOT EXISTS location_keywraps (location_id INTEGER NOT NULL,recipient_pubkey BLOB NOT NULL,key_nonce BLOB NOT NULL,wrapped_key BLOB NOT NULL,PRIMARY KEY (location_id, recipient_pubkey),FOREIGN KEY (location_id) REFERENCES location_updates(id) ON DELETE CASCADE);";
const CREATE_IDX_LOC_USER_TS: &str = "CREATE INDEX IF NOT EXISTS idx_location_updates_user_timestamp ON location_updates(user_pubkey, timestamp DESC);";
const CREATE_IDX_LOC_EXPIRES: &str =
    "CREATE INDEX IF NOT EXISTS idx_location_updates_expires ON location_updates(expires_at);";
const CREATE_IDX_LOC_KEYWRAPS: &str = "CREATE INDEX IF NOT EXISTS idx_location_keywraps_recipient ON location_keywraps(recipient_pubkey);";

const CREATE_GOSSIP_PEERS: &str = "CREATE TABLE IF NOT EXISTS gossip_peers ( hostname TEXT PRIMARY KEY, gossip_port INTEGER NOT NULL, api_port INTEGER NOT NULL, node_pubkey BLOB, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL, tags TEXT);";
const ADD_PEERS_API_PORT: &str =
    "ALTER TABLE gossip_peers ADD COLUMN api_port INTEGER NOT NULL DEFAULT 0;";
const CREATE_IDX_PEERS_LAST_SEEN: &str =
    "CREATE INDEX IF NOT EXISTS idx_gossip_peers_last_seen ON gossip_peers(last_seen);";
const CREATE_IDX_PEERS_PUBKEY: &str =
    "CREATE INDEX IF NOT EXISTS idx_gossip_peers_node_pubkey ON gossip_peers(node_pubkey);";
const ADD_PEER_TLS_CERT_SHA256: &str =
    "ALTER TABLE gossip_peers ADD COLUMN tls_cert_sha256 TEXT;";
const ADD_BOX_PAIR_TLS: &str =
    "ALTER TABLE box_pair_requests ADD COLUMN tls_cert_sha256 TEXT;";
const CREATE_NODE_TRUST: &str = "CREATE TABLE IF NOT EXISTS node_trust ( node_pubkey BLOB PRIMARY KEY, hostname TEXT, trusted_at INTEGER NOT NULL, source TEXT NOT NULL DEFAULT '');";
const CREATE_DEVICES: &str = "CREATE TABLE IF NOT EXISTS devices ( member_pubkey BLOB NOT NULL, device_pubkey BLOB NOT NULL, label TEXT NOT NULL DEFAULT '', cert BLOB NOT NULL, cert_hash BLOB NOT NULL, status TEXT NOT NULL DEFAULT 'active', issued_at INTEGER NOT NULL DEFAULT 0, expires_at INTEGER NOT NULL DEFAULT 0, revoked_at INTEGER, created_at INTEGER NOT NULL DEFAULT (strftime('%s','now')), updated_at INTEGER NOT NULL DEFAULT (strftime('%s','now')), backup_pubkey BLOB, PRIMARY KEY (member_pubkey, device_pubkey));";
const ADD_DEVICES_BACKUP_PUBKEY: &str =
    "ALTER TABLE devices ADD COLUMN backup_pubkey BLOB;";
const CREATE_BACKUP_KEYS: &str = "CREATE TABLE IF NOT EXISTS backup_keys ( member_pubkey BLOB PRIMARY KEY, backup_pubkey BLOB, set_by BLOB NOT NULL, updated_at INTEGER NOT NULL DEFAULT 0, signature BLOB NOT NULL DEFAULT '');";
const CREATE_PAIRING_CODES: &str = "CREATE TABLE IF NOT EXISTS pairing_codes ( code_hash BLOB PRIMARY KEY, member_pubkey BLOB NOT NULL, device_pubkey BLOB NOT NULL, display_name TEXT NOT NULL DEFAULT '', cert BLOB NOT NULL, cert_hash BLOB NOT NULL, status TEXT NOT NULL DEFAULT 'pending', created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, used_at INTEGER, invite_id TEXT, is_fledgling INTEGER NOT NULL DEFAULT 0, fledgling_sponsor_member_pubkey BLOB);";
const ADD_PAIRING_INVITE_ID: &str = "ALTER TABLE pairing_codes ADD COLUMN invite_id TEXT;";
const ADD_PAIRING_IS_FLEDGLING: &str = "ALTER TABLE pairing_codes ADD COLUMN is_fledgling INTEGER NOT NULL DEFAULT 0;";
const ADD_PAIRING_FLEDGLING_SPONSOR: &str =
    "ALTER TABLE pairing_codes ADD COLUMN fledgling_sponsor_member_pubkey BLOB;";
const CREATE_BOX_PAIR_REQUESTS: &str = "CREATE TABLE IF NOT EXISTS box_pair_requests ( id INTEGER PRIMARY KEY AUTOINCREMENT, node_pubkey BLOB NOT NULL UNIQUE, address TEXT NOT NULL, gossip_port INTEGER NOT NULL, api_port INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'pending', requested_at INTEGER NOT NULL, resolved_at INTEGER);";
const CREATE_PRESENCE_CHALLENGES: &str = "CREATE TABLE IF NOT EXISTS presence_challenges ( code_hash BLOB PRIMARY KEY, nonce_hash BLOB NOT NULL, status TEXT NOT NULL DEFAULT 'pending', created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, used_at INTEGER);";
const CREATE_REMOTE_INVITES: &str = "CREATE TABLE IF NOT EXISTS remote_invites ( invite_id TEXT PRIMARY KEY, joiner_member_pubkey BLOB, role TEXT NOT NULL DEFAULT 'user', sponsor BLOB NOT NULL, membership_kind TEXT NOT NULL DEFAULT 'resident', household_id TEXT NOT NULL DEFAULT '', expires_at INTEGER NOT NULL, created_at INTEGER NOT NULL, signature BLOB NOT NULL DEFAULT X'', status TEXT NOT NULL DEFAULT 'pending', used_at INTEGER, issuer BLOB, verifier_hash BLOB, sealed_payload TEXT NOT NULL DEFAULT '', failed_attempts INTEGER NOT NULL DEFAULT 0);";
const ADD_REMOTE_INVITE_ISSUER: &str = "ALTER TABLE remote_invites ADD COLUMN issuer BLOB;";
const ADD_REMOTE_INVITE_VERIFIER_HASH: &str = "ALTER TABLE remote_invites ADD COLUMN verifier_hash BLOB;";
const ADD_REMOTE_INVITE_SEALED_PAYLOAD: &str = "ALTER TABLE remote_invites ADD COLUMN sealed_payload TEXT NOT NULL DEFAULT '';";
const ADD_REMOTE_INVITE_FAILED_ATTEMPTS: &str = "ALTER TABLE remote_invites ADD COLUMN failed_attempts INTEGER NOT NULL DEFAULT 0;";
const ADD_PAIRING_REMOTE_INVITE_ID: &str =
    "ALTER TABLE pairing_codes ADD COLUMN remote_invite_id TEXT;";
const ADD_USERS_REMOTE_ADDED: &str =
    "ALTER TABLE users ADD COLUMN remote_added INTEGER NOT NULL DEFAULT 0;";
const ADD_USERS_REMOTE_CLEARED_AT: &str = "ALTER TABLE users ADD COLUMN remote_cleared_at INTEGER;";
const CREATE_NEIGHBORHOOD_MEMBERS: &str = "CREATE TABLE IF NOT EXISTS neighborhood_members ( household_founder_pubkey BLOB PRIMARY KEY, household_name TEXT NOT NULL DEFAULT '', neighborhood_founder_pubkey BLOB NOT NULL, status TEXT NOT NULL DEFAULT 'pending', admitted_at INTEGER NOT NULL DEFAULT 0, admit_signature BLOB NOT NULL DEFAULT X'', accepted_at INTEGER, accept_signature BLOB NOT NULL DEFAULT X'', removed_at INTEGER, removed_signature BLOB NOT NULL DEFAULT X'');";
const ADD_NBH_REMOVED_AT: &str = "ALTER TABLE neighborhood_members ADD COLUMN removed_at INTEGER;";
const ADD_NBH_REMOVED_SIG: &str = "ALTER TABLE neighborhood_members ADD COLUMN removed_signature BLOB NOT NULL DEFAULT X'';";
const CREATE_NEIGHBORHOOD_FAMILY_ROSTERS: &str = "CREATE TABLE IF NOT EXISTS neighborhood_family_rosters ( household_founder_pubkey BLOB PRIMARY KEY, member_pubkeys BLOB NOT NULL DEFAULT X'', updated_at INTEGER NOT NULL DEFAULT 0, signature BLOB NOT NULL DEFAULT X'');";
const CREATE_NEIGHBORHOOD_GUEST_VISITS: &str = "CREATE TABLE IF NOT EXISTS neighborhood_guest_visits ( visit_id TEXT PRIMARY KEY, visitor_member_pubkey BLOB NOT NULL, visitor_household_founder_pubkey BLOB NOT NULL, host_household_founder_pubkey BLOB NOT NULL, status TEXT NOT NULL DEFAULT 'pending', knocked_at INTEGER NOT NULL DEFAULT 0, admitted_at INTEGER, expires_at INTEGER, closed_at INTEGER, knock_signature BLOB NOT NULL DEFAULT X'', admit_signature BLOB, closed_by BLOB, close_reason TEXT);";
const CREATE_FRONTDOOR_INVITES: &str = "CREATE TABLE IF NOT EXISTS frontdoor_invites ( invite_id TEXT PRIMARY KEY, direction TEXT NOT NULL DEFAULT 'incoming', neighborhood_name TEXT NOT NULL DEFAULT '', neighborhood_dataset TEXT NOT NULL DEFAULT '', neighborhood_founder_pubkey BLOB NOT NULL, neighborhood_household_id TEXT NOT NULL DEFAULT '', founding_box_url TEXT NOT NULL DEFAULT '', founding_tls_cert_sha256 TEXT, invited_household_founder_pubkey BLOB, invited_household_name TEXT NOT NULL DEFAULT '', member_families_json TEXT NOT NULL DEFAULT '[]', target_box_url TEXT NOT NULL DEFAULT '', transport TEXT NOT NULL DEFAULT 'words', status TEXT NOT NULL DEFAULT 'pending', verifier_hash BLOB NOT NULL, sealed_payload TEXT NOT NULL DEFAULT '', failed_attempts INTEGER NOT NULL DEFAULT 0, signature BLOB NOT NULL DEFAULT X'', created_at INTEGER NOT NULL DEFAULT 0, expires_at INTEGER NOT NULL DEFAULT 0, resolved_at INTEGER);";
const CREATE_STREAM_TOKENS: &str = "CREATE TABLE IF NOT EXISTS stream_tokens ( token_hash BLOB PRIMARY KEY, member_pubkey BLOB NOT NULL, blob_id BLOB NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL);";
const CREATE_PUSH_TOKENS: &str = "CREATE TABLE IF NOT EXISTS push_tokens ( member_pubkey BLOB NOT NULL, device_pubkey BLOB NOT NULL, platform TEXT NOT NULL, token TEXT NOT NULL, environment TEXT NOT NULL DEFAULT 'sandbox', updated_at INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (device_pubkey, platform));";
const CREATE_CALL_STATS: &str = "CREATE TABLE IF NOT EXISTS call_stats ( id INTEGER PRIMARY KEY AUTOINCREMENT, call_id TEXT NOT NULL, role TEXT NOT NULL, duration_seconds REAL NOT NULL, path TEXT NOT NULL, packets_lost_pct REAL NOT NULL, jitter_ms REAL NOT NULL, rtt_ms REAL NOT NULL, ended_reason TEXT NOT NULL DEFAULT '', member_pubkey BLOB NOT NULL, device_pubkey BLOB NOT NULL, received_at INTEGER NOT NULL DEFAULT 0);";
const CREATE_ENROLLMENTS: &str = "CREATE TABLE IF NOT EXISTS enrollments ( id INTEGER PRIMARY KEY AUTOINCREMENT, member_pubkey BLOB NOT NULL, device_pubkey BLOB NOT NULL, cert_hash BLOB NOT NULL, approver_kind TEXT NOT NULL, approver_member_pubkey BLOB, approver_device_pubkey BLOB, approval_signature BLOB NOT NULL, approval_timestamp INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL);";
const CREATE_RECOVERY_APPROVERS: &str = "CREATE TABLE IF NOT EXISTS recovery_approvers ( recovery_pubkey BLOB PRIMARY KEY, label TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL);";
const CREATE_MESSAGE_SESSIONS: &str = "CREATE TABLE IF NOT EXISTS message_sessions ( message_id INTEGER PRIMARY KEY, session_id BLOB NOT NULL, message_index INTEGER NOT NULL, FOREIGN KEY (message_id) REFERENCES user_messages(id) ON DELETE CASCADE);";
const CREATE_SESSIONS: &str = "CREATE TABLE IF NOT EXISTS sessions ( session_id BLOB NOT NULL, owner_device_pubkey BLOB NOT NULL, group_id BLOB NOT NULL, sender_member_pubkey BLOB NOT NULL, sender_device_pubkey BLOB NOT NULL, direction TEXT NOT NULL DEFAULT 'received', chain_key BLOB NOT NULL, next_index INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL DEFAULT (strftime('%s','now')), updated_at INTEGER NOT NULL DEFAULT (strftime('%s','now')), PRIMARY KEY (session_id, owner_device_pubkey));";
const CREATE_SESSION_SKIPPED_KEYS: &str = "CREATE TABLE IF NOT EXISTS session_skipped_keys ( session_id BLOB NOT NULL, owner_device_pubkey BLOB NOT NULL, message_index INTEGER NOT NULL, message_key BLOB NOT NULL, PRIMARY KEY (session_id, owner_device_pubkey, message_index));";
const CREATE_GROUP_KEY_SHARES: &str = "CREATE TABLE IF NOT EXISTS group_key_shares ( id INTEGER PRIMARY KEY AUTOINCREMENT, session_id BLOB NOT NULL, group_id BLOB NOT NULL, sender_member_pubkey BLOB NOT NULL, sender_device_pubkey BLOB NOT NULL, recipient_member_pubkey BLOB NOT NULL, recipient_device_pubkey BLOB NOT NULL, envelope BLOB NOT NULL, created_at INTEGER NOT NULL DEFAULT (strftime('%s','now')));";
const CREATE_PARENT_LINKS: &str = "CREATE TABLE IF NOT EXISTS parent_links ( parent_member_pubkey BLOB NOT NULL, child_member_pubkey BLOB NOT NULL, created_at INTEGER NOT NULL DEFAULT (strftime('%s','now')), PRIMARY KEY (parent_member_pubkey, child_member_pubkey));";
const CREATE_VISIBILITY_SETTINGS: &str = "CREATE TABLE IF NOT EXISTS visibility_settings ( child_member_pubkey BLOB PRIMARY KEY, level TEXT NOT NULL DEFAULT 'none', monitored INTEGER NOT NULL DEFAULT 0, set_by BLOB NOT NULL, updated_at INTEGER NOT NULL DEFAULT (strftime('%s','now')));";
const ADD_VISIBILITY_MONITORED: &str =
    "ALTER TABLE visibility_settings ADD COLUMN monitored INTEGER NOT NULL DEFAULT 0;";
const CREATE_HOUSEHOLD_SETTINGS: &str = "CREATE TABLE IF NOT EXISTS household_settings ( key TEXT PRIMARY KEY, value TEXT NOT NULL, set_by BLOB, updated_at INTEGER NOT NULL DEFAULT 0);";
const CREATE_CONVERSATION_MEMBERS: &str = "CREATE TABLE IF NOT EXISTS conversation_members ( group_id BLOB NOT NULL, member_pubkey BLOB NOT NULL, joined_at INTEGER NOT NULL DEFAULT (strftime('%s','now')), PRIMARY KEY (group_id, member_pubkey));";
const CREATE_GROUPS: &str = "CREATE TABLE IF NOT EXISTS groups ( group_id BLOB PRIMARY KEY, name TEXT NOT NULL DEFAULT '', creator_pubkey BLOB NOT NULL, created_at INTEGER NOT NULL, archived_at INTEGER);";
const ADD_GROUPS_ARCHIVED_AT: &str = "ALTER TABLE groups ADD COLUMN archived_at INTEGER;";
const ADD_GROUPS_IS_BULLETIN: &str =
    "ALTER TABLE groups ADD COLUMN is_bulletin INTEGER NOT NULL DEFAULT 0;";
/// At most one bulletin per dataset, enforced by the store.
const CREATE_GROUPS_ONE_BULLETIN: &str = "CREATE UNIQUE INDEX IF NOT EXISTS idx_groups_one_bulletin ON groups(is_bulletin) WHERE is_bulletin = 1;";
const CREATE_GROUP_RETIRED_SESSIONS: &str = "CREATE TABLE IF NOT EXISTS group_retired_sessions ( session_id BLOB PRIMARY KEY, group_id BLOB NOT NULL, retired_at INTEGER NOT NULL);";
const CREATE_MESSAGE_SESSION_RECIPIENTS: &str = "CREATE TABLE IF NOT EXISTS message_session_recipients ( id INTEGER PRIMARY KEY AUTOINCREMENT, message_id INTEGER NOT NULL, recipient_pubkey BLOB NOT NULL, FOREIGN KEY (message_id) REFERENCES user_messages(id) ON DELETE CASCADE);";
const CREATE_EVENTS: &str = "CREATE TABLE IF NOT EXISTS events ( event_id BLOB PRIMARY KEY, title TEXT NOT NULL DEFAULT '', notes TEXT NOT NULL DEFAULT '', location TEXT NOT NULL DEFAULT '', start_unix INTEGER NOT NULL DEFAULT 0, end_unix INTEGER NOT NULL DEFAULT 0, timezone TEXT NOT NULL DEFAULT '', all_day INTEGER NOT NULL DEFAULT 0, rrule TEXT NOT NULL DEFAULT '', created_by BLOB NOT NULL, created_at INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL DEFAULT 0, deleted INTEGER NOT NULL DEFAULT 0, envelope_digest BLOB NOT NULL, payload BLOB NOT NULL);";
const CREATE_EVENTS_META: &str = "CREATE TABLE IF NOT EXISTS events_meta ( key TEXT PRIMARY KEY, value INTEGER NOT NULL);";
const CREATE_IDX_EVENTS_START: &str = "CREATE INDEX IF NOT EXISTS idx_events_start ON events(start_unix);";
const CREATE_REACTIONS: &str = "CREATE TABLE IF NOT EXISTS reactions ( target_id TEXT NOT NULL, actor_member_pubkey BLOB NOT NULL, context TEXT NOT NULL DEFAULT '', emoji TEXT NOT NULL DEFAULT '', removed INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL DEFAULT 0, envelope_digest BLOB NOT NULL, payload BLOB NOT NULL, PRIMARY KEY (target_id, actor_member_pubkey));";
const CREATE_REACTIONS_META: &str = "CREATE TABLE IF NOT EXISTS reactions_meta ( key TEXT PRIMARY KEY, value INTEGER NOT NULL);";
const CREATE_IDX_REACTIONS_CONTEXT: &str = "CREATE INDEX IF NOT EXISTS idx_reactions_context ON reactions(context, target_id);";
const CREATE_MEMBER_LOCATIONS: &str = "CREATE TABLE IF NOT EXISTS member_locations ( actor_member_pubkey BLOB PRIMARY KEY, latitude REAL NOT NULL DEFAULT 0, longitude REAL NOT NULL DEFAULT 0, accuracy REAL NOT NULL DEFAULT 0, sharing_off INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL DEFAULT 0, envelope_digest BLOB NOT NULL, payload BLOB NOT NULL);";
const CREATE_MEMBER_LOCATIONS_META: &str = "CREATE TABLE IF NOT EXISTS member_locations_meta ( key TEXT PRIMARY KEY, value INTEGER NOT NULL);";
const CREATE_BLOBS: &str = "CREATE TABLE IF NOT EXISTS blobs ( blob_id BLOB PRIMARY KEY, size INTEGER NOT NULL DEFAULT 0, kind TEXT NOT NULL DEFAULT '', filename TEXT NOT NULL DEFAULT '', sender_member_pubkey BLOB NOT NULL, sender_device_pubkey BLOB NOT NULL, group_id BLOB, session_id BLOB, created_at INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL DEFAULT 0, deleted INTEGER NOT NULL DEFAULT 0, envelope_digest BLOB NOT NULL, payload BLOB NOT NULL);";
const CREATE_BLOBS_META: &str = "CREATE TABLE IF NOT EXISTS blobs_meta ( key TEXT PRIMARY KEY, value INTEGER NOT NULL);";
const CREATE_HOUSEHOLD_CONFIG: &str = "CREATE TABLE IF NOT EXISTS household_config ( key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_by BLOB, updated_at INTEGER NOT NULL DEFAULT 0);";
const CREATE_WATCH_ITEMS: &str = "CREATE TABLE IF NOT EXISTS watch_items ( item_id BLOB PRIMARY KEY, title TEXT NOT NULL DEFAULT '', kind TEXT NOT NULL DEFAULT '', show_title TEXT NOT NULL DEFAULT '', season INTEGER NOT NULL DEFAULT 0, episode INTEGER NOT NULL DEFAULT 0, runtime_seconds INTEGER NOT NULL DEFAULT 0, media_blob_id BLOB NOT NULL, poster_blob_id BLOB, format TEXT NOT NULL DEFAULT '', added_by_member_pubkey BLOB NOT NULL, added_by_device_pubkey BLOB NOT NULL, created_at INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL DEFAULT 0, deleted INTEGER NOT NULL DEFAULT 0, envelope_digest BLOB NOT NULL, payload BLOB NOT NULL);";
const CREATE_WATCH_ITEMS_META: &str = "CREATE TABLE IF NOT EXISTS watch_items_meta ( key TEXT PRIMARY KEY, value INTEGER NOT NULL);";
const CREATE_WATCH_PROGRESS: &str = "CREATE TABLE IF NOT EXISTS watch_progress ( actor_member_pubkey BLOB NOT NULL, item_id BLOB NOT NULL, position_seconds INTEGER NOT NULL DEFAULT 0, watched INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL DEFAULT 0, actor_device_pubkey BLOB NOT NULL, envelope_digest BLOB NOT NULL, payload BLOB NOT NULL, PRIMARY KEY (actor_member_pubkey, item_id));";
const CREATE_WATCH_PROGRESS_META: &str = "CREATE TABLE IF NOT EXISTS watch_progress_meta ( key TEXT PRIMARY KEY, value INTEGER NOT NULL);";
const CREATE_CALL_SIGNALS: &str = "CREATE TABLE IF NOT EXISTS call_signals ( id INTEGER PRIMARY KEY AUTOINCREMENT, call_id BLOB NOT NULL, kind TEXT NOT NULL DEFAULT '', from_member_pubkey BLOB NOT NULL, from_device_pubkey BLOB NOT NULL, to_member_pubkey BLOB NOT NULL, to_device_pubkey BLOB NOT NULL, media_fingerprint TEXT NOT NULL DEFAULT '', payload TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL DEFAULT 0, envelope_digest BLOB NOT NULL, payload_bytes BLOB NOT NULL);";
const CREATE_CALL_SIGNALS_META: &str = "CREATE TABLE IF NOT EXISTS call_signals_meta ( key TEXT PRIMARY KEY, value INTEGER NOT NULL);";
const CREATE_IDX_CALL_SIGNALS_TO: &str = "CREATE INDEX IF NOT EXISTS idx_call_signals_to ON call_signals(to_device_pubkey, created_at);";
const CREATE_TV_STATE: &str = "CREATE TABLE IF NOT EXISTS tv_state ( id INTEGER PRIMARY KEY CHECK (id = 1), item_id BLOB, status TEXT NOT NULL DEFAULT 'off', position_seconds INTEGER NOT NULL DEFAULT 0, playback_rate REAL NOT NULL DEFAULT 1.0, stamped_at INTEGER NOT NULL DEFAULT 0, remote_member_pubkey BLOB, remote_device_pubkey BLOB, session_id BLOB, updated_at INTEGER NOT NULL DEFAULT 0, actor_member_pubkey BLOB, actor_device_pubkey BLOB, envelope_digest BLOB NOT NULL, payload BLOB NOT NULL);";
const ADD_TV_STATE_PLAYBACK_RATE: &str = "ALTER TABLE tv_state ADD COLUMN playback_rate REAL NOT NULL DEFAULT 1.0;";
const CREATE_TV_STATE_META: &str = "CREATE TABLE IF NOT EXISTS tv_state_meta ( key TEXT PRIMARY KEY, value INTEGER NOT NULL);";
const CREATE_COUCH_SEATS: &str = "CREATE TABLE IF NOT EXISTS couch_seats ( actor_member_pubkey BLOB NOT NULL, session_id BLOB NOT NULL, seated INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL DEFAULT 0, actor_device_pubkey BLOB NOT NULL, envelope_digest BLOB NOT NULL, payload BLOB NOT NULL, PRIMARY KEY (actor_member_pubkey, session_id));";
const CREATE_COUCH_SEATS_META: &str = "CREATE TABLE IF NOT EXISTS couch_seats_meta ( key TEXT PRIMARY KEY, value INTEGER NOT NULL);";
const CREATE_COUCH_CHAT: &str = "CREATE TABLE IF NOT EXISTS couch_chat ( id INTEGER PRIMARY KEY AUTOINCREMENT, session_id BLOB NOT NULL, message_id BLOB NOT NULL, kind TEXT NOT NULL DEFAULT '', text TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL DEFAULT 0, actor_member_pubkey BLOB NOT NULL, actor_device_pubkey BLOB NOT NULL, envelope_digest BLOB NOT NULL, payload BLOB NOT NULL);";
const CREATE_COUCH_CHAT_META: &str = "CREATE TABLE IF NOT EXISTS couch_chat_meta ( key TEXT PRIMARY KEY, value INTEGER NOT NULL);";
const CREATE_IDX_COUCH_CHAT_SESSION: &str = "CREATE INDEX IF NOT EXISTS idx_couch_chat_session ON couch_chat(session_id, created_at, message_id);";
const CREATE_MISSED_NOTES: &str = "CREATE TABLE IF NOT EXISTS missed_notes ( id INTEGER PRIMARY KEY AUTOINCREMENT, call_id BLOB NOT NULL, caller_member_pubkey BLOB NOT NULL, caller_device_pubkey BLOB NOT NULL, callee_member_pubkey BLOB NOT NULL, created_at INTEGER NOT NULL DEFAULT 0, voice_blob_id BLOB, voice_duration_seconds INTEGER NOT NULL DEFAULT 0, voice_format TEXT NOT NULL DEFAULT '', envelope_digest BLOB NOT NULL, payload_bytes BLOB NOT NULL);";
const CREATE_MISSED_NOTES_META: &str = "CREATE TABLE IF NOT EXISTS missed_notes_meta ( key TEXT PRIMARY KEY, value INTEGER NOT NULL);";
const CREATE_IDX_MISSED_NOTES_CALLEE: &str = "CREATE INDEX IF NOT EXISTS idx_missed_notes_callee ON missed_notes(callee_member_pubkey, created_at DESC);";
const CREATE_GAME_RECORDS: &str = "CREATE TABLE IF NOT EXISTS game_records ( id INTEGER PRIMARY KEY AUTOINCREMENT, game_id BLOB NOT NULL, seq INTEGER NOT NULL, kind TEXT NOT NULL DEFAULT '', game_kind TEXT NOT NULL DEFAULT '', actor_member_pubkey BLOB NOT NULL, actor_device_pubkey BLOB NOT NULL, players BLOB NOT NULL, payload BLOB NOT NULL, created_at INTEGER NOT NULL DEFAULT 0, envelope_digest BLOB NOT NULL, payload_bytes BLOB NOT NULL);";
const CREATE_GAME_RECORDS_META: &str = "CREATE TABLE IF NOT EXISTS game_records_meta ( key TEXT PRIMARY KEY, value INTEGER NOT NULL);";
const CREATE_IDX_GAME_RECORDS_GAME: &str = "CREATE INDEX IF NOT EXISTS idx_game_records_game ON game_records(game_id, seq);";
const CREATE_GAME_CHATS: &str = "CREATE TABLE IF NOT EXISTS game_chats ( id INTEGER PRIMARY KEY AUTOINCREMENT, game_id BLOB NOT NULL, chat_id BLOB NOT NULL, text TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL DEFAULT 0, actor_member_pubkey BLOB NOT NULL, actor_device_pubkey BLOB NOT NULL, envelope_digest BLOB NOT NULL, payload BLOB NOT NULL);";
const CREATE_GAME_CHATS_META: &str = "CREATE TABLE IF NOT EXISTS game_chats_meta ( key TEXT PRIMARY KEY, value INTEGER NOT NULL);";
const CREATE_IDX_GAME_CHATS_GAME: &str = "CREATE INDEX IF NOT EXISTS idx_game_chats_game ON game_chats(game_id, created_at, chat_id);";
const CREATE_PHOTO_COMMENTS: &str = "CREATE TABLE IF NOT EXISTS photo_comments ( id INTEGER PRIMARY KEY AUTOINCREMENT, photo_blob_id BLOB NOT NULL, comment_id BLOB NOT NULL, text TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL DEFAULT 0, actor_member_pubkey BLOB NOT NULL, actor_device_pubkey BLOB NOT NULL, envelope_id INTEGER NOT NULL DEFAULT 0, envelope_digest BLOB NOT NULL, payload BLOB NOT NULL);";
const CREATE_PHOTO_COMMENTS_META: &str = "CREATE TABLE IF NOT EXISTS photo_comments_meta ( key TEXT PRIMARY KEY, value INTEGER NOT NULL);";
const CREATE_IDX_PHOTO_COMMENTS: &str = "CREATE INDEX IF NOT EXISTS idx_photo_comments_photo ON photo_comments(photo_blob_id, envelope_id);";
const CREATE_PHOTO_POSTS: &str = "CREATE TABLE IF NOT EXISTS photo_posts ( blob_id BLOB PRIMARY KEY, post_id BLOB NOT NULL, caption TEXT NOT NULL DEFAULT '', poster_member_pubkey BLOB NOT NULL, poster_device_pubkey BLOB NOT NULL, created_at INTEGER NOT NULL DEFAULT 0, envelope_id INTEGER NOT NULL DEFAULT 0, envelope_digest BLOB NOT NULL, payload BLOB NOT NULL);";
const CREATE_PHOTO_POSTS_META: &str = "CREATE TABLE IF NOT EXISTS photo_posts_meta ( key TEXT PRIMARY KEY, value INTEGER NOT NULL);";
const CREATE_LOBBY_PRESENCE: &str = "CREATE TABLE IF NOT EXISTS lobby_presence ( room TEXT NOT NULL, actor_member_pubkey BLOB NOT NULL, action TEXT NOT NULL DEFAULT '', ts INTEGER NOT NULL DEFAULT 0, actor_device_pubkey BLOB NOT NULL, envelope_digest BLOB NOT NULL, payload BLOB NOT NULL, PRIMARY KEY (room, actor_member_pubkey));";
const CREATE_LOBBY_PRESENCE_META: &str = "CREATE TABLE IF NOT EXISTS lobby_presence_meta ( key TEXT PRIMARY KEY, value INTEGER NOT NULL);";
const CREATE_LOBBY_SIGNALS: &str = "CREATE TABLE IF NOT EXISTS lobby_signals ( id INTEGER PRIMARY KEY AUTOINCREMENT, room TEXT NOT NULL, kind TEXT NOT NULL DEFAULT '', to_device_pubkey BLOB NOT NULL, to_member_pubkey BLOB NOT NULL, from_member_pubkey BLOB NOT NULL, from_device_pubkey BLOB NOT NULL, data TEXT NOT NULL DEFAULT '', ts INTEGER NOT NULL DEFAULT 0, envelope_digest BLOB NOT NULL, payload BLOB NOT NULL);";
const CREATE_LOBBY_SIGNALS_META: &str = "CREATE TABLE IF NOT EXISTS lobby_signals_meta ( key TEXT PRIMARY KEY, value INTEGER NOT NULL);";
const CREATE_IDX_LOBBY_SIGNALS_TO: &str = "CREATE INDEX IF NOT EXISTS idx_lobby_signals_to ON lobby_signals(to_member_pubkey, to_device_pubkey, ts);";
const CREATE_HOUSE_ANNOUNCEMENTS: &str = "CREATE TABLE IF NOT EXISTS house_announcements ( id INTEGER PRIMARY KEY AUTOINCREMENT, text TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL DEFAULT 0, actor_member_pubkey BLOB NOT NULL, actor_device_pubkey BLOB NOT NULL, envelope_id INTEGER NOT NULL DEFAULT 0, envelope_digest BLOB NOT NULL, payload BLOB NOT NULL);";
const CREATE_HOUSE_ANNOUNCEMENTS_META: &str = "CREATE TABLE IF NOT EXISTS house_announcements_meta ( key TEXT PRIMARY KEY, value INTEGER NOT NULL);";
const CREATE_IDX_HOUSE_ANNOUNCEMENTS: &str = "CREATE INDEX IF NOT EXISTS idx_house_announcements_created ON house_announcements(envelope_id);";
const CREATE_MONITORING_FLAGS: &str = "CREATE TABLE IF NOT EXISTS monitoring_flags ( flag_id TEXT PRIMARY KEY, child_member BLOB NOT NULL, group_id BLOB NOT NULL, message_id BLOB NOT NULL, sender_member BLOB NOT NULL, category TEXT NOT NULL, score REAL NOT NULL, created_at INTEGER NOT NULL DEFAULT 0, envelope_id INTEGER NOT NULL DEFAULT 0, envelope_digest BLOB NOT NULL, payload BLOB NOT NULL, UNIQUE (message_id, category, child_member));";
const CREATE_MONITORING_FLAGS_META: &str = "CREATE TABLE IF NOT EXISTS monitoring_flags_meta ( key TEXT PRIMARY KEY, value INTEGER NOT NULL);";
const CREATE_IDX_MONITORING_FLAGS_CHILD: &str = "CREATE INDEX IF NOT EXISTS idx_monitoring_flags_child ON monitoring_flags(child_member, created_at);";
const CREATE_EVENT_RSVPS: &str = "CREATE TABLE IF NOT EXISTS event_rsvps ( event_id BLOB NOT NULL, actor_member_pubkey BLOB NOT NULL, status TEXT NOT NULL DEFAULT '', updated_at INTEGER NOT NULL DEFAULT 0, actor_device_pubkey BLOB NOT NULL, envelope_digest BLOB NOT NULL, payload BLOB NOT NULL, PRIMARY KEY (event_id, actor_member_pubkey));";
const CREATE_EVENT_RSVPS_META: &str = "CREATE TABLE IF NOT EXISTS event_rsvps_meta ( key TEXT PRIMARY KEY, value INTEGER NOT NULL);";
const CREATE_IDX_EVENT_RSVPS: &str = "CREATE INDEX IF NOT EXISTS idx_event_rsvps_event ON event_rsvps(event_id, actor_member_pubkey);";
const CREATE_CHORE_DEFINITIONS: &str = "CREATE TABLE IF NOT EXISTS chore_definitions ( chore_id INTEGER PRIMARY KEY, title TEXT NOT NULL DEFAULT '', kid_member_pubkey BLOB NOT NULL, repeat TEXT NOT NULL DEFAULT 'none', created_at INTEGER NOT NULL DEFAULT 0, creator_member_pubkey BLOB NOT NULL, creator_device_pubkey BLOB NOT NULL, deleted INTEGER NOT NULL DEFAULT 0, envelope_digest BLOB NOT NULL, payload BLOB NOT NULL);";
const CREATE_CHORE_UPDATES: &str = "CREATE TABLE IF NOT EXISTS chore_updates ( id INTEGER PRIMARY KEY AUTOINCREMENT, chore_id INTEGER NOT NULL, action TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL DEFAULT 0, actor_member_pubkey BLOB NOT NULL, actor_device_pubkey BLOB NOT NULL, envelope_id INTEGER NOT NULL DEFAULT 0, envelope_digest BLOB NOT NULL, payload BLOB NOT NULL);";
const CREATE_CHORES_META: &str = "CREATE TABLE IF NOT EXISTS chores_meta ( key TEXT PRIMARY KEY, value INTEGER NOT NULL);";
const CREATE_IDX_CHORE_UPDATES: &str = "CREATE INDEX IF NOT EXISTS idx_chore_updates_chore ON chore_updates(chore_id, envelope_id);";
/// The base Apps enabled by default (Phase D1
/// `GET /household/config`): every base App on. A parent
/// replaces the list with `Store::household_set_enabled_apps`.
pub const DEFAULT_ENABLED_APPS: &[&str] = &[
    "messages",
    "calendar",
    "photos",
    "location",
    "files",
];

/// Statements of `gossip_store_init`, in C execution order.
const GOSSIP_SCHEMA: &[&str] = &[
    CREATE_GOSSIP_MESSAGES,
    CREATE_IDX_GOSSIP_EXPIRES,
    CREATE_IDX_GOSSIP_SENDER,
    CREATE_GOSSIP_ENVELOPES,
    CREATE_IDX_ENV_EXPIRES,
    CREATE_IDX_ENV_SENDER,
    CREATE_ENVELOPE_RECIPIENTS,
    CREATE_IDX_ENV_RECIPIENT,
    CREATE_USERS,
    CREATE_ROLES,
    CREATE_PERMISSIONS,
    CREATE_USER_ROLES,
    CREATE_ROLE_PERMISSIONS,
    CREATE_TRANSACTION_PERMISSIONS,
    CREATE_GOSSIP_SEEN,
    CREATE_NODES,
    CREATE_IDX_USERS_PUBKEY,
    CREATE_IDX_ROLES_NAME,
    CREATE_IDX_USER_ROLES_USER,
    CREATE_IDX_USER_ROLES_ROLE,
    CREATE_IDX_ROLE_PERMS_ROLE,
    CREATE_IDX_SEEN_EXPIRES,
    CREATE_IDX_NODES_ID,
];

/// Statements of `schema_migrate` 0 -> 1. Note: like the C code,
/// this omits `gossip_envelope_recipients` and `nodes`.
const MIGRATE_0_TO_1: &[&str] = &[
    CREATE_GOSSIP_MESSAGES,
    CREATE_IDX_GOSSIP_EXPIRES,
    CREATE_IDX_GOSSIP_SENDER,
    CREATE_GOSSIP_ENVELOPES,
    CREATE_IDX_ENV_EXPIRES,
    CREATE_IDX_ENV_SENDER,
    CREATE_USERS,
    CREATE_ROLES,
    CREATE_PERMISSIONS,
    CREATE_USER_ROLES,
    CREATE_ROLE_PERMISSIONS,
    CREATE_TRANSACTION_PERMISSIONS,
    CREATE_GOSSIP_SEEN,
    CREATE_IDX_USERS_PUBKEY,
    CREATE_IDX_ROLES_NAME,
    CREATE_IDX_USER_ROLES_USER,
    CREATE_IDX_USER_ROLES_ROLE,
    CREATE_IDX_ROLE_PERMS_ROLE,
    CREATE_IDX_SEEN_EXPIRES,
];

const MESSAGE_SCHEMA: &[&str] = &[
    CREATE_USER_MESSAGES,
    CREATE_MESSAGE_RECIPIENTS,
    CREATE_MESSAGE_SESSIONS,
    CREATE_IDX_MSG_TIMESTAMP,
    CREATE_IDX_MSG_SENDER,
    CREATE_IDX_MSG_RECIPIENT,
    CREATE_IDX_MSG_CONVERSATION,
    CREATE_IDX_MSG_GROUP,
    CREATE_IDX_MSG_EXPIRES,
    CREATE_IDX_MSG_RECIPIENTS,
];

const LOCATION_SCHEMA: &[&str] = &[
    CREATE_LOCATION_UPDATES,
    CREATE_LOCATION_KEYWRAPS,
    CREATE_IDX_LOC_USER_TS,
    CREATE_IDX_LOC_EXPIRES,
    CREATE_IDX_LOC_KEYWRAPS,
];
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
    conn: Connection,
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

    /// Whether `member` may act on this dataset per
    /// [`Self::dataset_kind`]: `users` on home; hood roster or an
    /// active guest visit on neighborhood (never hood `users`).
    /// A storage failure is `Err`, never a read as `Ok(false)`
    /// (error taxonomy: genuine absence only is `Ok(false)`).
    pub fn actor_member_enrolled_at(
        &self,
        member: &[u8; PUBKEY_SIZE],
        now: u64,
    ) -> Result<bool> {
        match self.dataset_kind {
            DatasetKind::Home => self.user_exists(member),
            DatasetKind::Neighborhood => {
                Ok(self.hood_family_member_authorized(member)?
                    || self.hood_guest_authorized(member, now)?)
            }
        }
    }

    /// Parent-class authority on this dataset: household admin on
    /// home, household/neighborhood founder on hood roster.
    pub fn is_parent_class_member(&self, member: &[u8; PUBKEY_SIZE]) -> Result<bool> {
        match self.dataset_kind {
            DatasetKind::Home => self.is_household_parent(member),
            DatasetKind::Neighborhood => Ok(matches!(
                self.hood_member_role(member)?,
                Some(role) if role.is_admin()
            )),
        }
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

    fn exec_all(&self, statements: &[&str]) -> Result<()> {
        for sql in statements {
            self.conn.execute_batch(sql)?;
        }
        Ok(())
    }

    /// Create every table of the package (convenience combining
    /// `gossip_store_init` + `message_store_init` +
    /// `location_store_init` + `gossip_peers_init`, the combination
    /// the C test harness sets up). Idempotent.
    pub fn init_schema(&self) -> Result<()> {
        // Every table the code uses, idempotently (all DDL is
        // IF NOT EXISTS / duplicate-tolerant), so opening any
        // existing database vintage — e.g. a Pi DB with no
        // household_config — self-heals at startup instead of
        // failing later with "no such table". Startup (main)
        // calls this on both paths; it also stamps schema_version.
        self.gossip_store_init()?;
        self.message_store_init()?;
        self.location_store_init()?;
        self.gossip_peers_init()?;
        self.node_trust_init()?;
        self.box_pair_init()?;
        self.neighborhood_members_init()?;
        self.devices_init()?;
        self.pairings_init()?;
        self.household_settings_init()?;
        self.users_fledgling_columns_init()?;
        self.enrollments_init()?;
        self.recovery_approvers_init()?;
        self.presence_challenges_init()?;
        self.stream_tokens_init()?;
        self.push_tokens_init()?;
        self.call_stats_init()?;
        self.message_sessions_init()?;
        self.sessions_init()?;
        self.groups_init()?;
        self.monitoring_flags_init()?;
        self.events_init()?;
        self.reactions_init()?;
        self.locations_init()?;
        self.blobs_init()?;
        self.watch_init()?;
        self.call_signals_init()?;
        self.missed_notes_init()?;
        self.games_init()?;
        self.photo_comments_init()?;
        self.photo_posts_init()?;
        self.house_announcements_init()?;
        self.event_rsvps_init()?;
        self.chores_init()?;
        self.lobby_init()?;
        self.tv_init()?;
        self.household_config_init()?;
        // nodes table (schema v2) — part of gossip DDL on fresh DBs
        // but ensure it exists on migrated ones too.
        self.conn.execute_batch(CREATE_NODES)?;
        self.conn.execute_batch(CREATE_IDX_NODES_ID)?;
        self.users_member_role_bootstrap()?;
        self.heal_blob_pubkeys()?;
        self.schema_set_version(CURRENT_SCHEMA_VERSION)?;
        Ok(())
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
        self.users_fledgling_columns_init()?;
        self.users_member_role_init()?;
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

    /// `gossip_store_init`: gossip_messages/gossip_envelopes/
    /// recipients, users/roles/permissions family, gossip_seen, nodes.
    pub fn gossip_store_init(&self) -> Result<()> {
        self.exec_all(GOSSIP_SCHEMA)
    }

    /// `message_store_init`.
    pub fn message_store_init(&self) -> Result<()> {
        self.exec_all(MESSAGE_SCHEMA)?;
        self.message_recipients_ord_init()
    }

    /// Ensure `message_recipients.ord` exists (lazy migration,
    /// duplicate-column tolerant like the other ALTER precedents)
    /// and backfill NULL ords from rowid order within each
    /// message: the old save path inserted recipients in header
    /// order, so rowid order is the signed order. Only NULL rows
    /// are touched, so re-running never disturbs existing ords
    /// and a partial backfill heals.
    fn message_recipients_ord_init(&self) -> Result<()> {
        self.conn.execute_batch(CREATE_MESSAGE_RECIPIENTS)?;
        match self.conn.execute_batch(ADD_MESSAGE_RECIPIENTS_ORD) {
            Ok(()) => {}
            Err(e) if e.to_string().contains("duplicate column name") => {}
            Err(e) => return Err(e.into()),
        }
        self.conn.execute_batch(BACKFILL_MESSAGE_RECIPIENTS_ORD)?;
        Ok(())
    }

    /// `location_store_init`.
    pub fn location_store_init(&self) -> Result<()> {
        self.exec_all(LOCATION_SCHEMA)
    }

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

    /// `message_store_has_seen`: delegates to the gossip seen table.
    pub fn message_store_has_seen(
        &self,
        digest: &[u8; GOSSIP_SEEN_DIGEST_SIZE],
    ) -> Result<bool> {
        self.gossip_store_has_seen(digest)
    }

    /// `message_store_mark_seen`: delegates to the gossip seen table.
    pub fn message_store_mark_seen(
        &self,
        digest: &[u8; GOSSIP_SEEN_DIGEST_SIZE],
        expires_at: u64,
    ) -> Result<()> {
        self.gossip_store_mark_seen(digest, expires_at)
    }

    /// `location_store_has_seen`: delegates to the gossip seen table.
    pub fn location_store_has_seen(
        &self,
        digest: &[u8; GOSSIP_SEEN_DIGEST_SIZE],
    ) -> Result<bool> {
        self.gossip_store_has_seen(digest)
    }

    /// `location_store_mark_seen`: delegates to the gossip seen table.
    pub fn location_store_mark_seen(
        &self,
        digest: &[u8; GOSSIP_SEEN_DIGEST_SIZE],
        expires_at: u64,
    ) -> Result<()> {
        self.gossip_store_mark_seen(digest, expires_at)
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
    fn reconstruct_envelope(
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
        matches!(
            content_type,
            crate::events::CONTENT_CALENDAR_EVENT
                | crate::reactions::CONTENT_MESSAGE_REACTION
                | crate::locations::CONTENT_MEMBER_LOCATION
                | crate::blobs::CONTENT_BLOB_ANNOUNCEMENT
                | crate::watch::CONTENT_WATCH_LIBRARY_ITEM
                | crate::watch::CONTENT_WATCH_PROGRESS
                | crate::calls::CONTENT_CALL_SIGNAL
                | crate::missed::CONTENT_MISSED_CALL_NOTE
                | crate::games::CONTENT_GAME_RECORD
                | crate::games::CONTENT_GAME_CHAT
                | crate::photocomments::CONTENT_PHOTO_COMMENT
                | crate::photoposts::CONTENT_PHOTO_POST
                | crate::lobby::CONTENT_LOBBY_PRESENCE
                | crate::lobby::CONTENT_LOBBY_SIGNAL
                | crate::intercom::CONTENT_HOUSE_ANNOUNCEMENT
                | crate::rsvp::CONTENT_EVENT_RSVP
                | crate::chores::CONTENT_CHORE_DEFINITION
                | crate::chores::CONTENT_CHORE_UPDATE
                | crate::tv::CONTENT_TV_STATE
                | crate::tv::CONTENT_COUCH_SEAT
                | crate::tv::CONTENT_COUCH_CHAT
        )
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
        run("events", self.events_project_pending());
        run("reactions", self.reactions_project_pending());
        run("locations", self.locations_project_pending());
        run("blobs", self.blobs_project_pending());
        run("watch_items", self.watch_items_project_pending());
        run("watch_progress", self.watch_progress_project_pending());
        run("call_signals", self.call_signals_project_pending());
        run("missed_notes", self.missed_notes_project_pending());
        run("game_records", self.game_records_project_pending());
        run("game_chats", self.game_chats_project_pending());
        run("photo_comments", self.photo_comments_project_pending());
        run("photo_posts", self.photo_posts_project_pending());
        run("lobby_presence", self.lobby_presence_project_pending());
        run("lobby_signals", self.lobby_signals_project_pending());
        run("house_announcements", self.house_announcements_project_pending());
        run("event_rsvps", self.event_rsvps_project_pending());
        run("chores_definitions", self.chores_definitions_project_pending());
        run("chores_updates", self.chores_updates_project_pending());
        run("tv_state", self.tv_state_project_pending());
        run("couch_seats", self.couch_seats_project_pending());
        run("couch_chat", self.couch_chat_project_pending());
        if projection_failures > 0 {
            return Err(invalid(&format!(
                "{projection_failures} projection passes failed; sync fingerprint unavailable"
            )));
        }
        let tables = [
            "events",
            "reactions",
            "member_locations",
            "blobs",
            "watch_items",
            "watch_progress",
            "call_signals",
            "missed_notes",
            "game_records",
            "game_chats",
            "photo_comments",
            "photo_posts",
            "lobby_presence",
            "lobby_signals",
            "house_announcements",
            "event_rsvps",
            "chore_definitions",
            "chore_updates",
            "tv_state",
            "couch_seats",
            "couch_chat",
        ];
        let mut out = std::collections::BTreeSet::new();
        for table in tables {
            for digest in self.envelope_digests_from_table(table)? {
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
        match content_type {
            crate::events::CONTENT_CALENDAR_EVENT => {
                self.events_project_pending()?;
            }
            crate::reactions::CONTENT_MESSAGE_REACTION => {
                self.reactions_project_pending()?;
            }
            crate::locations::CONTENT_MEMBER_LOCATION => {
                self.locations_project_pending()?;
            }
            crate::blobs::CONTENT_BLOB_ANNOUNCEMENT => {
                self.blobs_project_pending()?;
            }
            crate::watch::CONTENT_WATCH_LIBRARY_ITEM => {
                self.watch_items_project_pending()?;
            }
            crate::watch::CONTENT_WATCH_PROGRESS => {
                self.watch_progress_project_pending()?;
            }
            crate::calls::CONTENT_CALL_SIGNAL => {
                self.call_signals_project_pending()?;
            }
            crate::tv::CONTENT_TV_STATE => {
                self.tv_state_project_pending()?;
            }
            crate::tv::CONTENT_COUCH_SEAT => {
                self.couch_seats_project_pending()?;
            }
            crate::tv::CONTENT_COUCH_CHAT => {
                self.couch_chat_project_pending()?;
            }
            crate::missed::CONTENT_MISSED_CALL_NOTE => {
                self.missed_notes_project_pending()?;
            }
            crate::games::CONTENT_GAME_RECORD => {
                self.game_records_project_pending()?;
            }
            crate::games::CONTENT_GAME_CHAT => {
                self.game_chats_project_pending()?;
            }
            crate::photocomments::CONTENT_PHOTO_COMMENT => {
                self.photo_comments_project_pending()?;
            }
            crate::photoposts::CONTENT_PHOTO_POST => {
                self.photo_posts_project_pending()?;
            }
            crate::lobby::CONTENT_LOBBY_PRESENCE => {
                self.lobby_presence_project_pending()?;
            }
            crate::lobby::CONTENT_LOBBY_SIGNAL => {
                self.lobby_signals_project_pending()?;
            }
            crate::intercom::CONTENT_HOUSE_ANNOUNCEMENT => {
                self.house_announcements_project_pending()?;
            }
            crate::scanner::CONTENT_MONITORING_FLAG => {
                self.monitoring_flags_project_pending()?;
            }
            crate::rsvp::CONTENT_EVENT_RSVP => {
                self.event_rsvps_project_pending()?;
            }
            crate::chores::CONTENT_CHORE_DEFINITION => {
                self.chores_definitions_project_pending()?;
            }
            crate::chores::CONTENT_CHORE_UPDATE => {
                self.chores_updates_project_pending()?;
            }
            _ => return Ok(false),
        }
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

    /// `schema_check_version`: 0 when no `schema_version` table/row.
    pub fn schema_check_version(&self) -> Result<i32> {
        let mut stmt = self.conn.prepare(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='schema_version';",
        )?;
        let exists = stmt.query(params![])?.next()?.is_some();
        drop(stmt);
        if !exists {
            return Ok(0);
        }
        let mut stmt = self
            .conn
            .prepare("SELECT version FROM schema_version WHERE id = 1;")?;
        let mut rows = stmt.query(params![])?;
        match rows.next()? {
            Some(row) => Ok(row.get::<_, i64>(0)? as i32),
            None => Ok(0),
        }
    }

    /// `schema_set_version`.
    pub fn schema_set_version(&self, version: i32) -> Result<()> {
        self.conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS schema_version (    id INTEGER PRIMARY KEY,    version INTEGER NOT NULL,    updated_at INTEGER NOT NULL DEFAULT (strftime('%s','now')));",
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO schema_version (id, version, updated_at) VALUES (1, ?, strftime('%s','now'));",
            params![version as i64],
        )?;
        Ok(())
    }

    /// `schema_migrate`: chain 0 -> 1 -> 2 (a 0 -> 2 request now
    /// reaches 2, unlike the C quirk that stopped at 1). Startup
    /// follows migration with `init_schema`, which creates any
    /// table the stepwise lists omit (recipients, nodes, ...).
    pub fn schema_migrate(&self, from_version: i32, to_version: i32) -> Result<()> {
        if from_version == to_version && (0..=CURRENT_SCHEMA_VERSION).contains(&from_version) {
            return Ok(());
        }
        if from_version == 0 && to_version >= 1 {
            self.exec_all(MIGRATE_0_TO_1)?;
            self.schema_set_version(1)?;
            if to_version >= 2 {
                return self.schema_migrate(1, to_version);
            }
            return Ok(());
        }
        if from_version == 1 && to_version >= 2 {
            self.conn.execute_batch(CREATE_NODES)?;
            self.conn.execute_batch(CREATE_IDX_NODES_ID)?;
            self.schema_set_version(2)?;
            return Ok(());
        }
        Err(Error::NoMigrationPath {
            from: from_version,
            to: to_version,
        })
    }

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
    // -- message_store.c ----------------------------------------------

    /// `message_store_save`. The primary recipient column is the
    /// first header recipient; all keywraps go to
    /// `message_recipients`. Runs in a transaction, as in C;
    /// individual keywrap insert failures are logged-and-skipped
    /// in C and likewise ignored here.
    pub fn message_store_save(&mut self, message: &Message, expires_at: u64) -> Result<()> {
        self.message_recipients_ord_init()?;
        self.message_sessions_init()?;
        let header = message
            .header
            .as_ref()
            .ok_or_else(|| invalid("message header missing"))?;
        if header.sender_pubkey.len() != PUBKEY_SIZE {
            return Err(invalid("invalid sender_pubkey length"));
        }
        if header.recipients_pubkey.is_empty() {
            return Err(invalid("no recipients"));
        }
        if header.recipients_pubkey[0].len() != PUBKEY_SIZE {
            return Err(invalid("invalid primary recipient_pubkey"));
        }
        if message.payload_nonce.len() != 24 {
            return Err(invalid("invalid payload_nonce"));
        }
        if message.ephemeral_pubkey.len() != PUBKEY_SIZE {
            return Err(invalid("invalid ephemeral_pubkey"));
        }
        if message.payload_ciphertext.is_empty() {
            return Err(invalid("invalid payload_ciphertext"));
        }
        if message.signature.len() != 64 {
            return Err(invalid("invalid signature"));
        }
        let group_id: Option<&[u8]> = if header.group_id.is_empty() {
            None
        } else {
            Some(&header.group_id[..])
        };
        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO user_messages(version, timestamp, sender_pubkey, recipient_pubkey, group_id, payload_nonce, ephemeral_pubkey, encrypted_payload, signature, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);",
            params![
                header.version as i64,
                header.timestamp as i64,
                &header.sender_pubkey[..],
                &header.recipients_pubkey[0][..],
                group_id,
                &message.payload_nonce[..],
                &message.ephemeral_pubkey[..],
                &message.payload_ciphertext[..],
                &message.signature[..],
                expires_at as i64,
            ],
        )?;
        let message_id = tx.last_insert_rowid();
        // Sender-session messages (Phase B4) carry their session
        // id + ratchet index in a side table, so the frozen
        // `user_messages` shape does not change.
        if !message.session_id.is_empty() {
            tx.execute(
                "INSERT INTO message_sessions(message_id, session_id, message_index) VALUES (?, ?, ?);",
                params![message_id, &message.session_id[..], message.message_index as i64],
            )?;
            // Session messages carry no keywraps, so the full
            // recipient list (the conversation's members at send
            // time) is recorded in its own side table; without
            // it, reconstruction could only recover the primary
            // recipient and other members would never see the
            // message in their recent/conversation reads
            // (Phase C1).
            for recipient in &header.recipients_pubkey {
                if recipient.len() != PUBKEY_SIZE {
                    continue;
                }
                tx.execute(
                    "INSERT INTO message_session_recipients(message_id, recipient_pubkey) VALUES (?, ?);",
                    params![message_id, &recipient[..]],
                )?;
            }
        }
        for wrap in &message.keywraps {
            if wrap.recipient_pubkey.len() != PUBKEY_SIZE {
                continue;
            }
            // Preserve signed header order: ord is the wrap
            // recipient's index in header.recipients_pubkey
            // (NULL when absent, keeping legacy fallback).
            let ord = header
                .recipients_pubkey
                .iter()
                .position(|r| r == &wrap.recipient_pubkey)
                .map(|i| i as i64);
            let _ = tx.execute(
                "INSERT INTO message_recipients(message_id, recipient_pubkey, key_nonce, wrapped_key, ord) VALUES (?, ?, ?, ?, ?);",
                params![
                    message_id,
                    &wrap.recipient_pubkey[..],
                    &wrap.key_nonce[..],
                    &wrap.wrapped_key[..],
                    ord
                ],
            );
        }
        tx.commit()?;
        Ok(())
    }

    fn query_message_rows(
        &self,
        sql: &str,
        args: &[&[u8]],
        limit: u32,
    ) -> Result<Vec<RawMessageRow>> {
        let mut stmt = self.conn.prepare(sql)?;
        let mut all: Vec<&dyn rusqlite::ToSql> = Vec::new();
        for a in args {
            all.push(a as &dyn rusqlite::ToSql);
        }
        let limit_val = limit as i64;
        all.push(&limit_val as &dyn rusqlite::ToSql);
        let rows = stmt.query_map(all.as_slice(), |row| {
            Ok(RawMessageRow {
                id: row.get(0)?,
                version: row.get::<_, i64>(1)? as u32,
                timestamp: row.get::<_, i64>(2)? as u64,
                sender: row.get(3)?,
                recipient: row.get(4)?,
                group_id: row.get(5)?,
                payload_nonce: row.get(6)?,
                ephemeral_pubkey: row.get(7)?,
                encrypted_payload: row.get(8)?,
                signature: row.get(9)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    fn reconstruct_message(&self, raw: &RawMessageRow) -> Result<Option<Message>> {
        if raw.sender.len() != PUBKEY_SIZE
            || raw.payload_nonce.len() != 24
            || raw.ephemeral_pubkey.len() != PUBKEY_SIZE
            || raw.signature.len() != 64
        {
            return Ok(None);
        }
        // Signed order first (ord, backfilled above from rowid
        // order for legacy rows); any row still NULL falls back
        // to the old recipient_pubkey order.
        let _ = self.message_recipients_ord_init();
        let mut stmt = self.conn.prepare(
            "SELECT recipient_pubkey, key_nonce, wrapped_key FROM message_recipients WHERE message_id = ? ORDER BY (ord IS NULL), ord, recipient_pubkey;",
        )?;
        let rows = stmt.query_map(params![raw.id], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, Vec<u8>>(2)?,
            ))
        })?;
        let mut recipients: Vec<Vec<u8>> = Vec::new();
        let mut keywraps: Vec<MessageRecipientKeyWrap> = Vec::new();
        for r in rows {
            let (pk, nonce, key) = r?;
            if pk.len() != PUBKEY_SIZE || nonce.len() != 24 {
                continue;
            }
            recipients.push(pk.clone());
            keywraps.push(MessageRecipientKeyWrap {
                recipient_pubkey: pk,
                key_nonce: nonce,
                wrapped_key: key,
            });
        }
        // Sender-session fields (Phase B4), when this message
        // was stored with them.
        self.message_sessions_init()?;
        let (session_id, message_index) = {
            let mut stmt = self.conn.prepare(
                "SELECT session_id, message_index FROM message_sessions WHERE message_id = ?",
            )?;
            let mut rows = stmt.query(params![raw.id])?;
            match rows.next()? {
                Some(row) => (
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, i64>(1)? as u64,
                ),
                None => (Vec::new(), 0),
            }
        };
        // A session message's recipient list lives in its side
        // table (it has no keywraps to recover it from); when
        // present it is the authoritative header recipient list.
        if !session_id.is_empty() {
            let mut stmt = self.conn.prepare(
                "SELECT recipient_pubkey FROM message_session_recipients WHERE message_id = ? ORDER BY id ASC",
            )?;
            let rows = stmt.query_map(params![raw.id], |row| row.get::<_, Vec<u8>>(0))?;
            let mut session_recipients: Vec<Vec<u8>> = Vec::new();
            for r in rows {
                let pk = r?;
                if pk.len() == PUBKEY_SIZE {
                    session_recipients.push(pk);
                }
            }
            if !session_recipients.is_empty() {
                recipients = session_recipients;
            }
        }
        Ok(Some(Message {
            header: Some(MessageHeader {
                version: raw.version,
                timestamp: raw.timestamp,
                sender_pubkey: raw.sender.clone(),
                recipients_pubkey: recipients,
                group_id: raw.group_id.clone().unwrap_or_default(),
            }),
            payload_nonce: raw.payload_nonce.clone(),
            ephemeral_pubkey: raw.ephemeral_pubkey.clone(),
            payload_ciphertext: raw.encrypted_payload.clone(),
            keywraps,
            signature: raw.signature.clone(),
            session_id,
            message_index,
        }))
    }

    fn messages_from_rows(&self, raw: &[RawMessageRow]) -> Result<Vec<Message>> {
        let mut out = Vec::new();
        for r in raw {
            if let Some(m) = self.reconstruct_message(r)? {
                out.push(m);
            }
        }
        Ok(out)
    }

    /// `message_store_fetch_recent`: messages the user sent, is the
    /// primary recipient of, is a keywrap recipient of, or is a
    /// recorded recipient of (sender-session group messages,
    /// Phase C1).
    pub fn message_store_fetch_recent(
        &self,
        user_pubkey: &[u8; PUBKEY_SIZE],
        limit: u32,
    ) -> Result<Vec<Message>> {
        self.message_sessions_init()?;
        let raw = self.query_message_rows(
            "SELECT id, version, timestamp, sender_pubkey, recipient_pubkey, group_id, payload_nonce, ephemeral_pubkey, encrypted_payload, signature FROM user_messages WHERE sender_pubkey = ? OR recipient_pubkey = ? OR id IN (SELECT message_id FROM message_recipients WHERE recipient_pubkey = ?) OR id IN (SELECT message_id FROM message_session_recipients WHERE recipient_pubkey = ?) ORDER BY timestamp DESC LIMIT ?;",
            &[
                &user_pubkey[..],
                &user_pubkey[..],
                &user_pubkey[..],
                &user_pubkey[..],
            ],
            limit,
        )?;
        self.messages_from_rows(&raw)
    }

    /// `message_store_fetch_conversation`, both directions,
    /// including multi-recipient messages via the junction table
    /// and sender-session group messages via their recipient
    /// side table (Phase C1).
    pub fn message_store_fetch_conversation(
        &self,
        user1_pubkey: &[u8; PUBKEY_SIZE],
        user2_pubkey: &[u8; PUBKEY_SIZE],
        limit: u32,
    ) -> Result<Vec<Message>> {
        self.message_sessions_init()?;
        let raw = self.query_message_rows(
            "SELECT DISTINCT m.id, m.version, m.timestamp, m.sender_pubkey, m.recipient_pubkey, m.group_id, m.payload_nonce, m.ephemeral_pubkey, m.encrypted_payload, m.signature FROM user_messages m LEFT JOIN message_recipients mr ON m.id = mr.message_id LEFT JOIN message_session_recipients msr ON m.id = msr.message_id WHERE ((m.sender_pubkey = ? AND m.recipient_pubkey = ?) OR (m.sender_pubkey = ? AND m.recipient_pubkey = ?)) OR ((m.sender_pubkey = ? AND mr.recipient_pubkey = ?) OR (m.sender_pubkey = ? AND mr.recipient_pubkey = ?)) OR ((m.sender_pubkey = ? AND msr.recipient_pubkey = ?) OR (m.sender_pubkey = ? AND msr.recipient_pubkey = ?)) ORDER BY m.timestamp DESC LIMIT ?;",
            &[
                &user1_pubkey[..],
                &user2_pubkey[..],
                &user2_pubkey[..],
                &user1_pubkey[..],
                &user1_pubkey[..],
                &user2_pubkey[..],
                &user2_pubkey[..],
                &user1_pubkey[..],
                &user1_pubkey[..],
                &user2_pubkey[..],
                &user2_pubkey[..],
                &user1_pubkey[..],
            ],
            limit,
        )?;
        self.messages_from_rows(&raw)
    }

    /// `message_store_fetch_conversations`: conversation partners
    /// with last-message timestamps (`unread_count` always 0, as
    /// in C: "Future use").
    pub fn message_store_fetch_conversations(
        &self,
        user_pubkey: &[u8; PUBKEY_SIZE],
        limit: u32,
    ) -> Result<ConversationList> {
        self.message_sessions_init()?;
        let mut stmt = self.conn.prepare(
            "SELECT partner, MAX(timestamp) as last_ts FROM (  SELECT * FROM (SELECT recipient_pubkey as partner, timestamp FROM user_messages WHERE sender_pubkey = ? ORDER BY timestamp DESC LIMIT 1000)  UNION ALL  SELECT * FROM (SELECT sender_pubkey as partner, timestamp FROM user_messages WHERE recipient_pubkey = ? ORDER BY timestamp DESC LIMIT 1000)  UNION ALL  SELECT * FROM (SELECT sender_pubkey as partner, timestamp FROM user_messages WHERE id IN (SELECT message_id FROM message_recipients WHERE recipient_pubkey = ?) ORDER BY timestamp DESC LIMIT 1000)  UNION ALL  SELECT * FROM (SELECT sender_pubkey as partner, timestamp FROM user_messages WHERE id IN (SELECT message_id FROM message_session_recipients WHERE recipient_pubkey = ?) ORDER BY timestamp DESC LIMIT 1000)) GROUP BY partner ORDER BY last_ts DESC LIMIT ?;",
        )?;
        let rows = stmt.query_map(
            params![
                &user_pubkey[..],
                &user_pubkey[..],
                &user_pubkey[..],
                &user_pubkey[..],
                limit as i64
            ],
            |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, i64>(1)? as u64,
                ))
            },
        )?;
        let mut conversations = Vec::new();
        for r in rows {
            let (partner, last_ts) = r?;
            conversations.push(ConversationSummary {
                partner_pubkey: partner,
                last_message_timestamp: last_ts,
                unread_count: 0,
                last_message_preview: Vec::new(),
            });
        }
        let total_count = conversations.len() as u32;
        Ok(ConversationList {
            conversations,
            total_count,
        })
    }
    /// Every stored message, oldest first (message sync).
    fn message_store_all_messages(&self) -> Result<Vec<Message>> {
        self.message_sessions_init()?;
        let raw = self.query_message_rows(
            "SELECT id, version, timestamp, sender_pubkey, recipient_pubkey, group_id, payload_nonce, ephemeral_pubkey, encrypted_payload, signature FROM user_messages ORDER BY id ASC LIMIT ?;",
            &[],
            u32::MAX,
        )?;
        self.messages_from_rows(&raw)
    }

    /// Every stored message's digest (`message_store_compute_digest`
    /// over the reconstructed message), oldest first.
    pub fn message_store_all_digests(&self) -> Result<Vec<[u8; 32]>> {
        Ok(self
            .message_store_all_messages()?
            .iter()
            .map(message_store_compute_digest)
            .collect())
    }

    /// The stored messages whose digest is in `wanted`, oldest first.
    pub fn message_store_fetch_by_digests(
        &self,
        wanted: &[[u8; 32]],
    ) -> Result<Vec<Message>> {
        let wanted: std::collections::BTreeSet<&[u8; 32]> = wanted.iter().collect();
        Ok(self
            .message_store_all_messages()?
            .into_iter()
            .filter(|m| wanted.contains(&message_store_compute_digest(m)))
            .collect())
    }

    // -- location_store.c ---------------------------------------------

    /// `location_store_save` (HTTP API path, `is_envelope = 0`).
    /// Keywrap insert failure aborts the transaction, as in C.
    pub fn location_store_save(
        &mut self,
        request: &ClientRequest,
        expires_at: u64,
    ) -> Result<()> {
        let header = request
            .header
            .as_ref()
            .ok_or_else(|| invalid("client request header missing"))?;
        if header.sender_pubkey.len() != PUBKEY_SIZE {
            return Err(invalid("invalid sender_pubkey length"));
        }
        if header.recipients_pubkey.is_empty() {
            return Err(invalid("no recipients"));
        }
        if request.payload_nonce.len() != 24 {
            return Err(invalid("invalid payload_nonce"));
        }
        if request.ephemeral_pubkey.len() != PUBKEY_SIZE {
            return Err(invalid("invalid ephemeral_pubkey"));
        }
        if request.payload_ciphertext.is_empty() {
            return Err(invalid("invalid payload_ciphertext"));
        }
        if request.signature.len() != 64 {
            return Err(invalid("invalid signature"));
        }
        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO location_updates(user_pubkey, timestamp, payload_nonce, ephemeral_pubkey, encrypted_payload, signature, expires_at, is_envelope) VALUES (?, ?, ?, ?, ?, ?, ?, 0);",
            params![
                &header.sender_pubkey[..],
                header.timestamp as i64,
                &request.payload_nonce[..],
                &request.ephemeral_pubkey[..],
                &request.payload_ciphertext[..],
                &request.signature[..],
                expires_at as i64,
            ],
        )?;
        let location_id = tx.last_insert_rowid();
        for wrap in &request.keywraps {
            if wrap.recipient_pubkey.len() != PUBKEY_SIZE {
                continue;
            }
            tx.execute(
                "INSERT INTO location_keywraps(location_id, recipient_pubkey, key_nonce, wrapped_key) VALUES (?, ?, ?, ?);",
                params![
                    location_id,
                    &wrap.recipient_pubkey[..],
                    &wrap.key_nonce[..],
                    &wrap.wrapped_key[..]
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// `location_store_save_envelope` (gossip path, `is_envelope = 1`).
    pub fn location_store_save_envelope(
        &mut self,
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
        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO location_updates(user_pubkey, timestamp, payload_nonce, ephemeral_pubkey, encrypted_payload, signature, expires_at, is_envelope) VALUES (?, ?, ?, ?, ?, ?, ?, 1);",
            params![
                &header.sender_pubkey[..],
                header.timestamp as i64,
                &envelope.payload_nonce[..],
                &envelope.ephemeral_pubkey[..],
                &envelope.payload_ciphertext[..],
                &envelope.signature[..],
                expires_at as i64,
            ],
        )?;
        let location_id = tx.last_insert_rowid();
        for wrap in &envelope.keywraps {
            if wrap.recipient_pubkey.len() != PUBKEY_SIZE {
                continue;
            }
            tx.execute(
                "INSERT INTO location_keywraps(location_id, recipient_pubkey, key_nonce, wrapped_key) VALUES (?, ?, ?, ?);",
                params![
                    location_id,
                    &wrap.recipient_pubkey[..],
                    &wrap.key_nonce[..],
                    &wrap.wrapped_key[..]
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    fn location_keywraps(
        &self,
        location_id: i64,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>, Vec<u8>)>> {
        let mut stmt = self.conn.prepare(
            "SELECT recipient_pubkey, key_nonce, wrapped_key FROM location_keywraps WHERE location_id = ?;",
        )?;
        let rows = stmt.query_map(params![location_id], |row| {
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

    fn query_location_rows(
        &self,
        sql: &str,
        args: &[&dyn rusqlite::ToSql],
    ) -> Result<Vec<RawLocationRow>> {
        let mut stmt = self.conn.prepare(sql)?;
        let rows = stmt.query_map(args, |row| {
            Ok(RawLocationRow {
                id: row.get(0)?,
                timestamp: row.get::<_, i64>(1)? as u64,
                payload_nonce: row.get(2)?,
                ephemeral_pubkey: row.get(3)?,
                encrypted_payload: row.get(4)?,
                signature: row.get(5)?,
                is_envelope: row.get::<_, i64>(6)? != 0,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Rebuild the serialized payload for one location row. The C
    /// reconstruction hard-codes header version 1, content type
    /// `CONTENT_LOCATION_UPDATE` and schema version 1, because
    /// `location_updates` stores none of them; mirrored here.
    fn reconstruct_location(
        &self,
        user_pubkey: &[u8; PUBKEY_SIZE],
        raw: &RawLocationRow,
    ) -> Result<Option<LocationData>> {
        if raw.payload_nonce.len() != 24
            || raw.ephemeral_pubkey.len() != PUBKEY_SIZE
            || raw.signature.len() != 64
        {
            return Ok(None);
        }
        let wraps = self.location_keywraps(raw.id)?;
        let mut recipients: Vec<Vec<u8>> = Vec::new();
        for (pk, _, _) in &wraps {
            if pk.len() == PUBKEY_SIZE {
                recipients.push(pk.clone());
            }
        }
        if raw.is_envelope {
            let keywraps: Vec<RecipientKeyWrap> = wraps
                .into_iter()
                .filter(|(pk, _, _)| pk.len() == PUBKEY_SIZE)
                .map(|(pk, nonce, key)| RecipientKeyWrap {
                    recipient_pubkey: pk,
                    key_nonce: nonce,
                    wrapped_key: key,
                })
                .collect();
            let env = Envelope {
                header: Some(EnvelopeHeader {
                    version: 1,
                    content_type: CONTENT_LOCATION_UPDATE,
                    schema_version: 1,
                    timestamp: raw.timestamp,
                    sender_pubkey: user_pubkey.to_vec(),
                    recipients_pubkey: recipients,
                    group_id: Vec::new(),
                }),
                payload_nonce: raw.payload_nonce.clone(),
                ephemeral_pubkey: raw.ephemeral_pubkey.clone(),
                payload_ciphertext: raw.encrypted_payload.clone(),
                keywraps,
                signature: raw.signature.clone(),
            };
            Ok(Some(LocationData {
                data: env.encode_to_vec(),
                is_envelope: true,
            }))
        } else {
            let keywraps: Vec<ClientRequestKeyWrap> = wraps
                .into_iter()
                .filter(|(pk, _, _)| pk.len() == PUBKEY_SIZE)
                .map(|(pk, nonce, key)| ClientRequestKeyWrap {
                    recipient_pubkey: pk,
                    key_nonce: nonce,
                    wrapped_key: key,
                })
                .collect();
            let req = ClientRequest {
                header: Some(ClientRequestHeader {
                    version: 1,
                    content_type: CONTENT_LOCATION_UPDATE,
                    schema_version: 1,
                    timestamp: raw.timestamp,
                    sender_pubkey: user_pubkey.to_vec(),
                    recipients_pubkey: recipients,
                    group_id: Vec::new(),
                }),
                payload_nonce: raw.payload_nonce.clone(),
                ephemeral_pubkey: raw.ephemeral_pubkey.clone(),
                payload_ciphertext: raw.encrypted_payload.clone(),
                keywraps,
                signature: raw.signature.clone(),
            };
            Ok(Some(LocationData {
                data: req.encode_to_vec(),
                is_envelope: false,
            }))
        }
    }

    /// `location_store_get_latest`: `Ok(None)` is C's "not found"
    /// (return 1).
    pub fn location_store_get_latest(
        &self,
        user_pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<Option<LocationData>> {
        let user: &[u8] = &user_pubkey[..];
        let rows = self.query_location_rows(
            "SELECT id, timestamp, payload_nonce, ephemeral_pubkey, encrypted_payload, signature, is_envelope FROM location_updates WHERE user_pubkey = ? ORDER BY timestamp DESC LIMIT 1;",
            &[&user],
        )?;
        match rows.into_iter().next() {
            Some(raw) => self.reconstruct_location(user_pubkey, &raw),
            None => Ok(None),
        }
    }

    /// `location_store_get_history`, newest first.
    pub fn location_store_get_history(
        &self,
        user_pubkey: &[u8; PUBKEY_SIZE],
        limit: u32,
        offset: u32,
    ) -> Result<Vec<LocationData>> {
        let user: &[u8] = &user_pubkey[..];
        let limit_val = limit as i64;
        let offset_val = offset as i64;
        let rows = self.query_location_rows(
            "SELECT id, timestamp, payload_nonce, ephemeral_pubkey, encrypted_payload, signature, is_envelope FROM location_updates WHERE user_pubkey = ? ORDER BY timestamp DESC LIMIT ? OFFSET ?;",
            &[&user, &limit_val, &offset_val],
        )?;
        let mut out = Vec::new();
        for raw in &rows {
            if let Some(d) = self.reconstruct_location(user_pubkey, raw)? {
                out.push(d);
            }
        }
        Ok(out)
    }
    // -- gossip_peers.c ------------------------------------------------

    /// `gossip_peers_init` (C `ensure_initialized`): create the table
    /// and indexes, adding `api_port` to pre-existing tables. The
    /// duplicate-column error from the `ALTER TABLE` is ignored,
    /// exactly as in C. Every peer operation calls this first, as
    /// the C `ensure_initialized` does.
    pub fn gossip_peers_init(&self) -> Result<()> {
        self.conn.execute_batch(CREATE_GOSSIP_PEERS)?;
        match self.conn.execute_batch(ADD_PEERS_API_PORT) {
            Ok(()) => {}
            Err(e) if e.to_string().contains("duplicate column name") => {}
            Err(e) => return Err(e.into()),
        }
        self.conn.execute_batch(CREATE_IDX_PEERS_LAST_SEEN)?;
        self.conn.execute_batch(CREATE_IDX_PEERS_PUBKEY)?;
        match self.conn.execute_batch(ADD_PEER_TLS_CERT_SHA256) {
            Ok(()) => {}
            Err(e) if e.to_string().contains("duplicate column name") => {}
            Err(e) => return Err(e.into()),
        }
        self.node_trust_init()
    }

    /// Stored TLS certificate pin for a gossip peer, if any.
    pub fn gossip_peers_tls_pin_get(&self, hostname: &str) -> Result<Option<String>> {
        self.gossip_peers_init()?;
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
        self.gossip_peers_init()?;
        let changed = self.conn.execute(
            "UPDATE gossip_peers SET tls_cert_sha256 = ? WHERE hostname = ?",
            params![tls_cert_sha256, hostname],
        )?;
        if changed == 0 {
            return Err(invalid("unknown gossip peer hostname"));
        }
        Ok(())
    }

    /// Create the `node_trust` table and migrate any legacy
    /// `gossip_peers.node_pubkey` values into it (DESIGN.md §10).
    /// The migration is one-way and idempotent: rows already in
    /// `node_trust` win, and the legacy column is left in place
    /// (nothing reads or writes it from now on). Every trust
    /// operation calls this first, like the C
    /// `ensure_initialized`.
    pub fn node_trust_init(&self) -> Result<()> {
        // The migration reads gossip_peers, so make sure it
        // exists even when a trust call comes first.
        self.conn.execute_batch(CREATE_GOSSIP_PEERS)?;
        match self.conn.execute_batch(ADD_PEER_TLS_CERT_SHA256) {
            Ok(()) => {}
            Err(e) if e.to_string().contains("duplicate column name") => {}
            Err(e) => return Err(e.into()),
        }
        self.conn.execute_batch(CREATE_NODE_TRUST)?;
        let pk_len = PUBKEY_SIZE as i64;
        // Pinned-cert peers are real pairings; cert-less rows are discovery.
        self.conn.execute(
            "INSERT OR IGNORE INTO node_trust (node_pubkey, hostname, trusted_at, source) SELECT node_pubkey, hostname, first_seen, 'pairing' FROM gossip_peers WHERE node_pubkey IS NOT NULL AND length(node_pubkey) = ? AND tls_cert_sha256 IS NOT NULL AND tls_cert_sha256 != ''",
            params![pk_len],
        )?;
        self.conn.execute(
            "INSERT OR IGNORE INTO node_trust (node_pubkey, hostname, trusted_at, source) SELECT node_pubkey, hostname, first_seen, 'migrated' FROM gossip_peers WHERE node_pubkey IS NOT NULL AND length(node_pubkey) = ? AND (tls_cert_sha256 IS NULL OR tls_cert_sha256 = '')",
            params![pk_len],
        )?;
        // Databases that already ran the old all-'migrated' migration.
        self.conn.execute(
            "UPDATE node_trust SET source = 'pairing' WHERE source = 'migrated' AND node_pubkey IN (SELECT node_pubkey FROM gossip_peers WHERE node_pubkey IS NOT NULL AND length(node_pubkey) = ? AND tls_cert_sha256 IS NOT NULL AND tls_cert_sha256 != '')",
            params![pk_len],
        )?;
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
        self.gossip_peers_init()?;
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
        self.gossip_peers_init()?;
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
        self.gossip_peers_init()?;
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
        self.node_trust_init()?;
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
        self.node_trust_init()?;
        let mut stmt = self
            .conn
            .prepare("SELECT 1 FROM node_trust WHERE node_pubkey = ?")?;
        let mut rows = stmt.query(params![&node_pubkey[..]])?;
        Ok(rows.next()?.is_some())
    }

    /// Whether gossip ingest may store or forward a record signed
    /// by `sender_pubkey`. Mirrors the roster / sender-trust view
    /// sync uses before device-keyed records are accepted: a
    /// registered household member, an active enrolled device, a
    /// roster-merged sender-trust key, or a paired peer *box* node
    /// with explicit (non-migrated) trust. Rows that exist only
    /// because legacy `gossip_peers.node_pubkey` was migrated into
    /// `node_trust` do not authorize ingest.
    pub fn gossip_ingest_sender_is_authorized(
        &self,
        sender_pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<bool> {
        self.gossip_peers_init()?;
        if self.user_exists(sender_pubkey)? {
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
        self.node_trust_init()?;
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
        self.node_trust_init()?;
        let changed = self.conn.execute(
            "DELETE FROM node_trust WHERE node_pubkey = ?",
            params![&node_pubkey[..]],
        )?;
        Ok(changed > 0)
    }

    /// All trust entries, oldest grant first.
    pub fn node_trust_list(&self) -> Result<Vec<NodeTrustEntry>> {
        self.node_trust_init()?;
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
        self.node_trust_init()?;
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

    /// Create the `box_pair_requests` table if needed.
    pub fn box_pair_init(&self) -> Result<()> {
        self.conn.execute_batch(CREATE_BOX_PAIR_REQUESTS)?;
        match self.conn.execute_batch(ADD_BOX_PAIR_TLS) {
            Ok(()) => {}
            Err(e) if e.to_string().contains("duplicate column name") => {}
            Err(e) => return Err(e.into()),
        }
        Ok(())
    }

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
        self.box_pair_init()?;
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
        self.box_pair_init()?;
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
        self.box_pair_init()?;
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
        self.box_pair_init()?;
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
        self.box_pair_init()?;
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
        self.box_pair_init()?;
        let changed = self.conn.execute(
            "UPDATE box_pair_requests SET status = 'denied', resolved_at = ? WHERE id = ? AND status = 'pending'",
            params![now as i64, id],
        )?;
        Ok(changed > 0)
    }

    // -- neighborhood member households (P2) ----------------------

    pub fn neighborhood_members_init(&self) -> Result<()> {
        self.conn.execute_batch(CREATE_NEIGHBORHOOD_MEMBERS)?;
        for ddl in [ADD_NBH_REMOVED_AT, ADD_NBH_REMOVED_SIG] {
            match self.conn.execute_batch(ddl) {
                Ok(()) => {}
                Err(e) if e.to_string().contains("duplicate column name") => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }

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
        self.neighborhood_members_init()?;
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
        self.neighborhood_members_init()?;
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
        self.neighborhood_members_init()?;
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
        self.neighborhood_members_init()?;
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
        self.neighborhood_members_init()?;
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
        if self.node_trust_remove(node_pubkey)? {
            dropped += 1;
        }
        for hostname in &hostnames {
            if self.gossip_peers_remove(hostname)? {
                dropped += 1;
            }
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
        self.neighborhood_members_init()?;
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
        self.neighborhood_members_init()?;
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

    pub fn neighborhood_family_rosters_init(&self) -> Result<()> {
        self.conn.execute_batch(CREATE_NEIGHBORHOOD_FAMILY_ROSTERS)?;
        Ok(())
    }

    /// Store (replace) one family's roster record in this hood
    /// store. Member keys are sorted and deduplicated, and the
    /// household founder is always included.
    pub fn neighborhood_family_roster_set(
        &self,
        roster: &NeighborhoodFamilyRoster,
    ) -> Result<()> {
        self.neighborhood_family_rosters_init()?;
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
        self.neighborhood_family_rosters_init()?;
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
        self.neighborhood_family_rosters_init()?;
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
        self.neighborhood_family_rosters_init()?;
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
    fn hood_neighborhood_founder_pubkey_checked(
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
        if !self.actor_member_enrolled_at(member_pubkey, now)? {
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
        if !self.actor_member_enrolled_at(member_pubkey, now)? {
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

    pub fn neighborhood_guest_visits_init(&self) -> Result<()> {
        self.conn.execute_batch(CREATE_NEIGHBORHOOD_GUEST_VISITS)?;
        Ok(())
    }

    pub fn neighborhood_guest_visit_knock(
        &self,
        visit: &NeighborhoodGuestVisit,
    ) -> Result<()> {
        self.neighborhood_guest_visits_init()?;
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
        self.neighborhood_guest_visits_init()?;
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
        self.neighborhood_guest_visits_init()?;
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
        self.neighborhood_guest_visits_init()?;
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
        self.neighborhood_guest_visits_init()?;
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
        self.neighborhood_guest_visits_init()?;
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

    /// Host approver for a guest visit (FINAL knock model,
    /// Dec 15, 2026): the host household founder, or any super
    /// user of the host family. Super-user standing is read from
    /// this store's role for a key in the host family's stored
    /// hood roster (`Founder`/`SuperUser` roles only; the founder
    /// key passes by identity). The API layer also accepts an
    /// approver proven against the host family's home store on
    /// the same box, where home roles live in production.
    pub fn hood_host_approver(
        &self,
        host_founder: &[u8; PUBKEY_SIZE],
        key: &[u8; PUBKEY_SIZE],
    ) -> Result<bool> {
        if key == host_founder {
            return Ok(true);
        }
        let in_roster = matches!(
            self.neighborhood_family_roster_get(host_founder)?,
            Some(r) if r.member_pubkeys.contains(key)
        );
        if !in_roster {
            return Ok(false);
        }
        Ok(matches!(
            self.member_role_get(key)?,
            HouseholdMemberRole::Founder | HouseholdMemberRole::SuperUser
        ))
    }

    // -- clan config + Front Door founding invites ---------------

    /// Raw stored clan-config blob (`household_config` key
    /// `clan_config` on the neighborhood dataset), if present.
    /// Private: the only reader is [`Self::clan_config_get`], so no
    /// caller outside Store parses or forwards the raw blob.
    fn clan_config_raw_get(&self) -> Result<Option<String>> {
        self.household_config_init()?;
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
        self.household_config_init()?;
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
        self.household_config_init()?;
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
        attempt!(self.household_config_init());
        attempt!(self.neighborhood_members_init());
        attempt!(self.neighborhood_family_rosters_init());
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

    pub fn frontdoor_invites_init(&self) -> Result<()> {
        self.conn.execute_batch(CREATE_FRONTDOOR_INVITES)?;
        Ok(())
    }

    pub fn founding_invite_create(&self, invite: &FoundingInvite) -> Result<()> {
        self.frontdoor_invites_init()?;
        self.conn.execute(
            "INSERT INTO frontdoor_invites (invite_id, direction, neighborhood_name, neighborhood_dataset, neighborhood_founder_pubkey, neighborhood_household_id, founding_box_url, founding_tls_cert_sha256, invited_household_founder_pubkey, invited_household_name, member_families_json, target_box_url, transport, status, verifier_hash, sealed_payload, failed_attempts, signature, created_at, expires_at, resolved_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            params![invite.invite_id, invite.direction, invite.neighborhood_name, invite.neighborhood_dataset, &invite.neighborhood_founder_pubkey[..], invite.neighborhood_household_id, invite.founding_box_url, invite.founding_tls_cert_sha256, invite.invited_household_founder_pubkey.map(|k| k.to_vec()), invite.invited_household_name, invite.member_families_json, invite.target_box_url, invite.transport, invite.status, &invite.verifier_hash[..], invite.sealed_payload, invite.failed_attempts as i64, &invite.signature[..], invite.created_at as i64, invite.expires_at as i64, invite.resolved_at.map(|v| v as i64)],
        )?;
        Ok(())
    }

    pub fn founding_invite_get(&self, invite_id: &str) -> Result<Option<FoundingInvite>> {
        self.frontdoor_invites_init()?;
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
        self.frontdoor_invites_init()?;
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
        self.frontdoor_invites_init()?;
        let changed = self.conn.execute(
            "UPDATE frontdoor_invites SET status=?, resolved_at=? WHERE invite_id=? AND status IN ('pending','delivered')",
            params![status, resolved_at.map(|v| v as i64), invite_id],
        )?;
        Ok(changed > 0)
    }

    /// Record successful box-to-box delivery of an outgoing invite.
    pub fn founding_invite_mark_delivered(&self, invite_id: &str) -> Result<bool> {
        self.frontdoor_invites_init()?;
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
        self.frontdoor_invites_init()?;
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
        self.users_fledgling_columns_init()?;
        self.users_member_role_init()?;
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

    /// Active users ordered by username, for directory
    /// listings. `include_helpers=false` gives the resident
    /// list (`GET /users`: helpers excluded);
    /// `include_helpers=true` gives the whole household
    /// directory (`GET /household/devices`). One listing, one
    /// SQL statement — the flag is the only difference between
    /// the two routes.
    pub fn active_users_list(&self, include_helpers: bool) -> Result<Vec<ActiveUserRow>> {
        self.users_member_role_init()?;
        let mut stmt = self.conn.prepare(
            "SELECT pubkey, username, age FROM users WHERE is_active = 1 AND (?1 = 1 OR COALESCE(membership_kind, 'resident') != 'helper') ORDER BY username",
        )?;
        let rows = stmt.query_map(params![include_helpers as i64], |row| {
            let hex: String = row.get(0)?;
            let pubkey = hex_text_to_pubkey(&hex)
                .ok_or_else(|| rusqlite::Error::InvalidQuery)?;
            Ok(ActiveUserRow {
                pubkey,
                username: row.get(1)?,
                age: row.get(2)?,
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
        self.devices_init()?;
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
        self.gossip_peers_init()?;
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

    /// Whether a `users` row exists at all (active or removed).
    pub fn member_is_registered(&self, member_pubkey: &[u8; PUBKEY_SIZE]) -> Result<bool> {
        self.users_fledgling_columns_init()?;
        let hex = hex_encode_pubkey(member_pubkey);
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM users WHERE pubkey = ?",
            params![hex],
            |row| row.get(0),
        )?;
        Ok(count > 0)
    }

    /// The removal record for a member, when they were removed.
    pub fn member_removal_get(
        &self,
        member_pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<Option<MemberRemoval>> {
        self.users_fledgling_columns_init()?;
        let hex = hex_encode_pubkey(member_pubkey);
        let mut stmt = self
            .conn
            .prepare("SELECT removed_at, removed_by FROM users WHERE pubkey = ?")?;
        let mut rows = stmt.query(params![hex])?;
        match rows.next()? {
            Some(row) => {
                let removed_at: Option<i64> = row.get(0)?;
                let removed_by_hex: Option<String> = row.get(1)?;
                match removed_at {
                    Some(at) => Ok(Some(MemberRemoval {
                        member_pubkey: *member_pubkey,
                        removed_at: at as u64,
                        removed_by: removed_by_hex
                            .as_deref()
                            .and_then(hex_text_to_pubkey)
                            .unwrap_or([0u8; PUBKEY_SIZE]),
                    })),
                    None => Ok(None),
                }
            }
            None => Ok(None),
        }
    }

    /// Whether the member carries a removal tombstone.
    pub fn member_is_removed(&self, member_pubkey: &[u8; PUBKEY_SIZE]) -> Result<bool> {
        Ok(self.member_removal_get(member_pubkey)?.is_some())
    }

    /// Revoke every active device of a member. Returns how many
    /// devices were revoked. Rows are kept (audit), never deleted.
    pub fn device_revoke_all(
        &self,
        member_pubkey: &[u8; PUBKEY_SIZE],
        revoked_at: u64,
    ) -> Result<usize> {
        self.devices_init()?;
        // Collect the member's device keys first so their trust rows
        // can be deleted with the revocation (H6).
        let device_keys: Vec<[u8; PUBKEY_SIZE]> = self
            .device_list(member_pubkey)?
            .into_iter()
            .map(|d| d.device_pubkey)
            .collect();
        let changed = self.conn.execute(
            "UPDATE devices SET status='revoked', revoked_at=?, updated_at=? WHERE member_pubkey=? AND status='active'",
            params![revoked_at as i64, revoked_at as i64, &member_pubkey[..]],
        )?;
        for key in &device_keys {
            if self.node_trust_remove(key)? {
                eprintln!(
                    "store: removed node_trust for revoked device {}",
                    hex_encode_pubkey(key)
                );
            }
        }
        Ok(changed)
    }

    /// Archive every group created by `member`: flag the row
    /// (`archived_at`), never delete it or its history.
    pub fn groups_archive_for_creator(
        &self,
        member_pubkey: &[u8; PUBKEY_SIZE],
        now: u64,
    ) -> Result<usize> {
        self.groups_init()?;
        let changed = self.conn.execute(
            "UPDATE groups SET archived_at=? WHERE creator_pubkey=? AND archived_at IS NULL AND is_bulletin = 0",
            params![now as i64, &member_pubkey[..]],
        )?;
        Ok(changed)
    }

    /// Mark a member removed: `is_active = 0` plus the
    /// `removed_at`/`removed_by` tombstone, all their devices
    /// revoked, their conversation memberships dropped, and
    /// groups they created archived (flagged, never deleted).
    /// Messages/envelopes they already sent are untouched.
    /// Returns the removal record, or the existing one when the
    /// member was already removed. Errors when unregistered.
    /// Removing a sponsor does NOT touch their fledglings.
    pub fn member_remove(
        &self,
        member_pubkey: &[u8; PUBKEY_SIZE],
        removed_by: &[u8; PUBKEY_SIZE],
        now: u64,
    ) -> Result<MemberRemoval> {
        self.users_fledgling_columns_init()?;
        if let Some(existing) = self.member_removal_get(member_pubkey)? {
            return Ok(existing);
        }
        let hex = hex_encode_pubkey(member_pubkey);
        let changed = self.conn.execute(
            "UPDATE users SET is_active=0, removed_at=?, removed_by=?, updated_at=? WHERE pubkey=?",
            params![now as i64, hex_encode_pubkey(removed_by), now as i64, hex],
        )?;
        if changed == 0 {
            return Err(invalid("member is not registered"));
        }
        self.device_revoke_all(member_pubkey, now)?;
        // The member key itself must not retain sender/node trust.
        if self.node_trust_remove(member_pubkey)? {
            eprintln!(
                "store: removed node_trust for removed member {}",
                hex_encode_pubkey(member_pubkey)
            );
        }
        self.sessions_init()?;
        self.conn.execute(
            "DELETE FROM conversation_members WHERE member_pubkey = ?",
            params![&member_pubkey[..]],
        )?;
        self.groups_archive_for_creator(member_pubkey, now)?;
        Ok(MemberRemoval {
            member_pubkey: *member_pubkey,
            removed_at: now,
            removed_by: *removed_by,
        })
    }

    /// Merge users from a peer roster snapshot (insert or update
    /// when the remote row is newer; never deletes locals).
    /// Removal tombstones win over older active state: a locally
    /// removed member is never resurrected by an active peer row,
    /// and an incoming removal applies to an active local member
    /// regardless of ordinary last-writer-wins ordering.
    pub fn roster_merge_user(&self, row: &RosterUserRow) -> Result<bool> {
        self.users_fledgling_columns_init()?;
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
                self.sessions_init()?;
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
        self.users_member_role_init()?;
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
        self.devices_init()?;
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
        self.sessions_init()?;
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

    // -- devices (DESIGN.md §3.1) ------------------------------------

    /// Create the `devices` table. Every device operation calls
    /// this first, like the C `ensure_initialized`.
    pub fn devices_init(&self) -> Result<()> {
        self.conn.execute_batch(CREATE_DEVICES)?;
        match self.conn.execute_batch(ADD_DEVICES_BACKUP_PUBKEY) {
            Ok(()) => {}
            Err(e) if e.to_string().contains("duplicate column name") => {}
            Err(e) => return Err(e.into()),
        }
        Ok(())
    }

    pub fn backup_keys_init(&self) -> Result<()> {
        self.conn.execute_batch(CREATE_BACKUP_KEYS)?;
        Ok(())
    }

    /// Record a member's device certificate (enrollment's write
    /// path). The certificate is verified first — signature and
    /// expiry at `now` — and an invalid one is rejected (the
    /// `identity` module logs the reason) and never stored.
    ///
    /// Re-adding a certificate for an already-known
    /// (member, device) pair replaces the stored certificate
    /// and returns the device to `active`: a fresh vouch from
    /// the member key is exactly what re-issuance means. The
    /// original `created_at` is kept.
    pub fn device_add(&self, cert: &DeviceCertificate, now: u64) -> Result<()> {
        self.devices_init()?;
        crate::identity::verify_device_certificate(cert, now).map_err(|e| {
            invalid(&format!("device certificate rejected: {e}"))
        })?;
        // Verification has established both pubkeys are 32 bytes.
        let cert_bytes = cert.encode_to_vec();
        let cert_hash: [u8; 32] = Sha256::digest(&cert_bytes).into();
        insert_device_row(&self.conn, cert, &cert_bytes, &cert_hash, now)
    }

    /// The recorded device for (member, device), `Ok(None)` when
    /// the pair was never enrolled.
    pub fn device_get(
        &self,
        member_pubkey: &[u8; PUBKEY_SIZE],
        device_pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<Option<DeviceEntry>> {
        self.devices_init()?;
        let mut stmt = self.conn.prepare(
            "SELECT member_pubkey, device_pubkey, label, cert, cert_hash, status, issued_at, expires_at, revoked_at, created_at, updated_at, backup_pubkey FROM devices WHERE member_pubkey = ? AND device_pubkey = ?",
        )?;
        let mut rows = stmt.query(params![&member_pubkey[..], &device_pubkey[..]])?;
        match rows.next()? {
            Some(row) => Ok(Some(device_from_row(row)?)),
            None => Ok(None),
        }
    }

    /// The enrolled member that owns `device_pubkey`, when an
    /// active device row exists.
    pub fn member_for_device_pubkey(
        &self,
        device_pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<Option<[u8; PUBKEY_SIZE]>> {
        self.devices_init()?;
        let mut stmt = self.conn.prepare(
            "SELECT member_pubkey FROM devices WHERE device_pubkey = ? AND status = 'active' LIMIT 1",
        )?;
        let mut rows = stmt.query(params![&device_pubkey[..]])?;
        match rows.next()? {
            Some(row) => {
                let bytes: Vec<u8> = row.get(0)?;
                Ok(<[u8; PUBKEY_SIZE]>::try_from(bytes.as_slice()).ok())
            }
            None => Ok(None),
        }
    }

    /// All devices recorded for a member, oldest certificate
    /// first, including revoked ones (the audit trail).
    pub fn device_list(&self, member_pubkey: &[u8; PUBKEY_SIZE]) -> Result<Vec<DeviceEntry>> {
        self.devices_init()?;
        let mut stmt = self.conn.prepare(
            "SELECT member_pubkey, device_pubkey, label, cert, cert_hash, status, issued_at, expires_at, revoked_at, created_at, updated_at, backup_pubkey FROM devices WHERE member_pubkey = ? ORDER BY issued_at ASC, device_pubkey ASC",
        )?;
        let rows = stmt.query_map(params![&member_pubkey[..]], device_from_row)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Revoke a device: a status flip to `revoked`, never a
    /// delete, so the enrollment record stays auditable.
    /// Returns whether an active device was actually revoked
    /// (unknown pairs and already-revoked devices report
    /// `false`).
    pub fn device_revoke(
        &self,
        member_pubkey: &[u8; PUBKEY_SIZE],
        device_pubkey: &[u8; PUBKEY_SIZE],
        revoked_at: u64,
    ) -> Result<bool> {
        self.devices_init()?;
        let changed = self.conn.execute(
            "UPDATE devices SET status='revoked', revoked_at=?, updated_at=? WHERE member_pubkey=? AND device_pubkey=? AND status='active'",
            params![
                revoked_at as i64,
                revoked_at as i64,
                &member_pubkey[..],
                &device_pubkey[..]
            ],
        )?;
        if changed > 0 && self.node_trust_remove(device_pubkey)? {
            eprintln!(
                "store: removed node_trust for revoked device {}",
                hex_encode_pubkey(device_pubkey)
            );
        }
        Ok(changed > 0)
    }

    /// Apply a signed device revocation (the gossiped record):
    /// the member-key signature is verified first (rejections
    /// are logged by the `identity` module), then the device is
    /// revoked at the revocation's `revoked_at`. Returns
    /// whether an active device was revoked.
    pub fn device_apply_revocation(&self, revocation: &DeviceRevocation) -> Result<bool> {
        crate::identity::verify_device_revocation(revocation).map_err(|e| {
            invalid(&format!("device revocation rejected: {e}"))
        })?;
        // Verification has established both pubkeys are 32 bytes.
        let member_pubkey: [u8; PUBKEY_SIZE] = revocation
            .member_pubkey
            .as_slice()
            .try_into()
            .expect("verified length");
        let device_pubkey: [u8; PUBKEY_SIZE] = revocation
            .device_pubkey
            .as_slice()
            .try_into()
            .expect("verified length");
        self.device_revoke(&member_pubkey, &device_pubkey, revocation.revoked_at)
    }

    /// Is this device currently trusted for this member? True
    /// only when a device row exists, is `active`, and its
    /// stored certificate still verifies at `now` — signature
    /// and expiry are re-checked on every call, so a tampered
    /// row or a lapsed certificate stops trusting (and the
    /// failed verification is logged by the `identity`
    /// module). This is the helper ingest/API paths ask before
    /// treating a device key as its member.
    pub fn device_is_trusted(
        &self,
        member_pubkey: &[u8; PUBKEY_SIZE],
        device_pubkey: &[u8; PUBKEY_SIZE],
        now: u64,
    ) -> Result<bool> {
        let Some(entry) = self.device_get(member_pubkey, device_pubkey)? else {
            return Ok(false);
        };
        if entry.status != DeviceStatus::Active {
            return Ok(false);
        }
        let cert = match DeviceCertificate::decode(entry.cert.as_slice()) {
            Ok(cert) => cert,
            Err(e) => {
                eprintln!(
                    "identity: stored device certificate member={} device={} does not decode: {e}",
                    hex_encode_pubkey(member_pubkey),
                    hex_encode_pubkey(device_pubkey)
                );
                return Ok(false);
            }
        };
        // The stored certificate must be for exactly this pair;
        // a row whose certificate names other keys is corrupt.
        if cert.member_pubkey != member_pubkey[..] || cert.device_pubkey != device_pubkey[..] {
            eprintln!(
                "identity: stored device certificate member={} device={} names different keys",
                hex_encode_pubkey(member_pubkey),
                hex_encode_pubkey(device_pubkey)
            );
            return Ok(false);
        }
        // Backup-blessed device (Brief BK1): the stored cert
        // carries the backup key's blessing signature instead of
        // a member signature, so verify it as a blessing against
        // the backup key recorded at enrollment (a tampered row
        // does not become trusted, and later backup rotation or
        // clearing does not untrust an enrolled device). Running
        // it through the member-certificate verifier first would
        // only log a spurious rejection for every such device.
        if let Some(backup_pubkey) = entry.backup_pubkey {
            if cert.expires_at != 0 && now >= cert.expires_at {
                return Ok(false);
            }
            return Ok(crate::identity::verify_backup_blessing(
                &backup_pubkey,
                member_pubkey,
                device_pubkey,
                &cert.label,
                cert.issued_at,
                &cert.signature,
            )
            .is_ok());
        }
        Ok(crate::identity::verify_device_certificate(&cert, now).is_ok())
    }

    // -- enrollment (Phase B3, DESIGN.md §3.2) --------------------

    /// Create the `pairing_codes` table if needed (lazy, like
    /// [`Store::devices_init`]).
    pub fn pairings_init(&self) -> Result<()> {
        self.conn.execute_batch(CREATE_PAIRING_CODES)?;
        for ddl in [
            ADD_PAIRING_INVITE_ID,
            ADD_PAIRING_IS_FLEDGLING,
            ADD_PAIRING_FLEDGLING_SPONSOR,
            ADD_PAIRING_REMOTE_INVITE_ID,
        ] {
            match self.conn.execute_batch(ddl) {
                Ok(()) => {}
                Err(e) if e.to_string().contains("duplicate column name") => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }

    /// Ensure `users` has removal tombstone columns (lazy migration).
    pub fn users_removal_columns_init(&self) -> Result<()> {
        self.conn.execute_batch(CREATE_USERS)?;
        for ddl in [ADD_USERS_REMOVED_AT, ADD_USERS_REMOVED_BY] {
            match self.conn.execute_batch(ddl) {
                Ok(()) => {}
                Err(e) if e.to_string().contains("duplicate column name") => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }

    /// Ensure `users` has fledgling columns (lazy migration).
    pub fn users_fledgling_columns_init(&self) -> Result<()> {
        self.conn.execute_batch(CREATE_USERS)?;
        for ddl in [ADD_USERS_IS_FLEDGLING, ADD_USERS_FLEDGLING_SPONSOR] {
            match self.conn.execute_batch(ddl) {
                Ok(()) => {}
                Err(e) if e.to_string().contains("duplicate column name") => {}
                Err(e) => return Err(e.into()),
            }
        }
        self.users_removal_columns_init()?;
        self.users_member_role_init()?;
        Ok(())
    }

    /// Ensure `users.role` exists and run the one-time role migration.
    pub fn users_member_role_init(&self) -> Result<()> {
        self.conn.execute_batch(CREATE_USERS)?;
        match self.conn.execute_batch(ADD_USERS_ROLE) {
            Ok(()) => {}
            Err(e) if e.to_string().contains("duplicate column name") => {}
            Err(e) => return Err(e.into()),
        }
        match self.conn.execute_batch(ADD_USERS_MEMBERSHIP_KIND) {
            Ok(()) => {}
            Err(e) if e.to_string().contains("duplicate column name") => {}
            Err(e) => return Err(e.into()),
        }
        self.users_removal_columns_init()?;
        Ok(())
    }

    /// One-time founder/fledgling role backfill at startup only.
    pub fn users_member_role_bootstrap(&self) -> Result<()> {
        self.users_member_role_init()?;
        self.household_settings_init()?;
        let already: Option<String> = self
            .conn
            .query_row(
                "SELECT value FROM household_settings WHERE key = 'users_member_role_bootstrapped'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        if already.as_deref() == Some("1") {
            return Ok(());
        }
        self.users_member_role_migrate()?;
        let founder_count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM users WHERE role = 'founder'",
            [],
            |row| row.get(0),
        )?;
        if founder_count > 0 {
            self.conn.execute(
                "INSERT INTO household_settings (key, value, set_by, updated_at) VALUES ('users_member_role_bootstrapped', '1', NULL, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
                params![now_epoch() as i64],
            )?;
        }
        Ok(())
    }

    pub fn users_member_role_migrate(&self) -> Result<()> {
        let founder_count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM users WHERE role = 'founder'",
            [],
            |row| row.get(0),
        )?;
        if founder_count > 0 {
            return Ok(());
        }
        self.conn.execute(
            "UPDATE users SET role = 'fledgling' WHERE is_fledgling = 1 AND role = 'user'",
            [],
        )?;
        let mut founder_stmt = self.conn.prepare(
            "SELECT pubkey FROM users WHERE is_active = 1 AND is_fledgling = 0 ORDER BY created_at ASC, id ASC LIMIT 1",
        )?;
        let founder_hex: Option<String> = match founder_stmt.query([])?.next()? {
            Some(row) => row.get(0).ok(),
            None => None,
        };
        if let Some(hex) = founder_hex {
            self.conn.execute(
                "UPDATE users SET role = 'founder' WHERE pubkey = ? AND role = 'user'",
                params![hex],
            )?;
        }
        Ok(())
    }

    /// Assigned role for a registered member (`user` when unknown).
    pub fn member_role_get(&self, member_pubkey: &[u8; PUBKEY_SIZE]) -> Result<HouseholdMemberRole> {
        self.users_member_role_init()?;
        let hex = hex_encode_pubkey(member_pubkey);
        let mut stmt = self.conn.prepare("SELECT role FROM users WHERE pubkey = ?")?;
        let mut rows = stmt.query(params![hex])?;
        match rows.next()? {
            Some(row) => {
                let text: String = row.get(0)?;
                Ok(HouseholdMemberRole::from_db(&text).unwrap_or(HouseholdMemberRole::User))
            }
            None => Ok(HouseholdMemberRole::User),
        }
    }

    /// Membership kind for a registered member (`resident` when unknown).
    pub fn member_kind_get(&self, member_pubkey: &[u8; PUBKEY_SIZE]) -> Result<MembershipKind> {
        self.users_member_role_init()?;
        let hex = hex_encode_pubkey(member_pubkey);
        let mut stmt = self
            .conn
            .prepare("SELECT membership_kind FROM users WHERE pubkey = ?")?;
        let mut rows = stmt.query(params![hex])?;
        match rows.next()? {
            Some(row) => {
                let text: String = row.get(0)?;
                Ok(MembershipKind::from_db(&text).unwrap_or_default())
            }
            None => Ok(MembershipKind::Resident),
        }
    }

    pub fn member_is_helper(&self, member: &[u8; PUBKEY_SIZE]) -> Result<bool> {
        Ok(self.member_kind_get(member)?.is_helper())
    }

    /// Whether `member` is a household admin: founder/super_user
    /// role, or helper membership kind (admin without residency).
    pub fn member_is_admin(&self, member: &[u8; PUBKEY_SIZE]) -> Result<bool> {
        Ok(self.member_role_get(member)?.is_admin() || self.member_is_helper(member)?)
    }

    fn member_apply_role_row(
        &self,
        member_pubkey: &[u8; PUBKEY_SIZE],
        role: HouseholdMemberRole,
        fledgling_sponsor: Option<[u8; PUBKEY_SIZE]>,
        updated_at: u64,
    ) -> Result<()> {
        self.users_member_role_init()?;
        let hex = hex_encode_pubkey(member_pubkey);
        let (is_fledgling, sponsor_hex) = if role == HouseholdMemberRole::Fledgling {
            let sponsor = fledgling_sponsor.ok_or_else(|| {
                invalid("fledgling role requires fledgling_sponsor_member_pubkey")
            })?;
            (1i64, Some(hex_encode_pubkey(&sponsor)))
        } else {
            (0i64, None)
        };
        let changed = self.conn.execute(
            "UPDATE users SET role = ?, is_fledgling = ?, fledgling_sponsor_pubkey = ?, updated_at = ? WHERE pubkey = ?",
            params![
                role.as_str(),
                is_fledgling,
                sponsor_hex,
                updated_at as i64,
                hex,
            ],
        )?;
        if changed == 0 {
            return Err(invalid("member is not registered"));
        }
        Ok(())
    }

    /// Change a member's role (authorization rules enforced by caller).
    pub fn member_role_set(
        &self,
        member_pubkey: &[u8; PUBKEY_SIZE],
        role: HouseholdMemberRole,
        fledgling_sponsor: Option<[u8; PUBKEY_SIZE]>,
        now: u64,
    ) -> Result<()> {
        if role == HouseholdMemberRole::Fledgling && fledgling_sponsor.is_none() {
            return Err(invalid("fledgling role requires sponsor"));
        }
        if role != HouseholdMemberRole::Fledgling && fledgling_sponsor.is_some() {
            return Err(invalid("sponsor only allowed for fledgling role"));
        }
        self.member_apply_role_row(member_pubkey, role, fledgling_sponsor, now)
    }

    /// Change a member's membership kind (authorization enforced by caller).
    pub fn member_membership_kind_set(
        &self,
        member_pubkey: &[u8; PUBKEY_SIZE],
        kind: MembershipKind,
        now: u64,
    ) -> Result<()> {
        self.users_member_role_init()?;
        if kind.is_helper() && self.member_role_get(member_pubkey)? == HouseholdMemberRole::Fledgling {
            eprintln!(
                "store membership: refused helper kind for fledgling member={}",
                hex_encode_pubkey(member_pubkey)
            );
            return Err(invalid("helper members cannot be fledglings"));
        }
        let hex = hex_encode_pubkey(member_pubkey);
        let changed = self.conn.execute(
            "UPDATE users SET membership_kind = ?, updated_at = ? WHERE pubkey = ?",
            params![kind.as_str(), now as i64, hex],
        )?;
        if changed == 0 {
            return Err(invalid("member is not registered"));
        }
        Ok(())
    }

    /// Every member role row (active or not) for `GET /family/roles`.
    pub fn member_roles_list(
        &self,
    ) -> Result<
        Vec<(
            [u8; PUBKEY_SIZE],
            HouseholdMemberRole,
            Option<[u8; PUBKEY_SIZE]>,
            MembershipKind,
            bool,
            Option<u64>,
        )>,
    > {
        self.users_member_role_init()?;
        self.users_fledgling_columns_init()?;
        self.users_remote_columns_init()?;
        let mut stmt = self.conn.prepare(
            "SELECT pubkey, role, fledgling_sponsor_pubkey, membership_kind, remote_added, remote_cleared_at FROM users ORDER BY pubkey ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            let hex: String = row.get(0)?;
            let role_text: String = row.get(1)?;
            let sponsor_hex: Option<String> = row.get(2)?;
            let kind_text: String = row.get(3)?;
            let remote_added: i64 = row.get(4)?;
            let remote_cleared_at: Option<i64> = row.get(5)?;
            Ok((hex, role_text, sponsor_hex, kind_text, remote_added, remote_cleared_at))
        })?;
        let mut out = Vec::new();
        for r in rows {
            let (hex, role_text, sponsor_hex, kind_text, remote_added, remote_cleared_at) = r?;
            let Some(pubkey) = hex_text_to_pubkey(&hex) else {
                continue;
            };
            let role =
                HouseholdMemberRole::from_db(&role_text).unwrap_or(HouseholdMemberRole::User);
            let sponsor = sponsor_hex.and_then(|s| hex_text_to_pubkey(&s));
            let kind = MembershipKind::from_db(&kind_text).unwrap_or_default();
            out.push((pubkey, role, sponsor, kind, remote_added != 0, remote_cleared_at.map(|v| v as u64)));
        }
        Ok(out)
    }

    /// The household founder's member pubkey: the first
    /// founder-role row by pubkey. Founder means the derived
    /// role (see `roster_users_list`): stored role `'founder'`
    /// and not fledgling — a fledgling row's derived role is
    /// `Fledgling` whatever its stored role text. The
    /// roster-merge writers enforce a single founder, so
    /// "first" only decides corrupt multi-founder stores
    /// deterministically. This is the one home-founder
    /// derivation; handlers must not re-derive it by listing.
    pub fn member_role_founders_pubkey(&self) -> Result<Option<[u8; PUBKEY_SIZE]>> {
        self.users_fledgling_columns_init()?;
        let mut stmt = self.conn.prepare(
            "SELECT pubkey FROM users WHERE role = 'founder' AND is_fledgling = 0 ORDER BY pubkey ASC LIMIT 1",
        )?;
        let mut rows = stmt.query([])?;
        match rows.next()? {
            Some(row) => {
                let hex: String = row.get(0)?;
                Ok(hex_text_to_pubkey(&hex))
            }
            None => Ok(None),
        }
    }

    /// Whether `member_pubkey`'s derived role is founder
    /// (see [`Self::member_role_founders_pubkey`]).
    pub fn member_role_is_founder(
        &self,
        member_pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<bool> {
        self.users_fledgling_columns_init()?;
        let hex = hex_encode_pubkey(member_pubkey);
        let mut stmt = self.conn.prepare(
            "SELECT 1 FROM users WHERE pubkey = ? AND role = 'founder' AND is_fledgling = 0 LIMIT 1",
        )?;
        let mut rows = stmt.query(params![hex])?;
        Ok(rows.next()?.is_some())
    }

    /// Whether `member_pubkey` is a fledgling (limited) member.
    pub fn member_is_fledgling(&self, member_pubkey: &[u8; PUBKEY_SIZE]) -> Result<bool> {
        self.users_fledgling_columns_init()?;
        let hex = hex_encode_pubkey(member_pubkey);
        let mut stmt = self
            .conn
            .prepare("SELECT is_fledgling FROM users WHERE pubkey = ?")?;
        let mut rows = stmt.query(params![hex])?;
        match rows.next()? {
            Some(row) => Ok(row.get::<_, i64>(0)? != 0),
            None => Ok(false),
        }
    }

    /// Mark a registered member as a fledgling sponsored by `sponsor`
    /// (tests and enrollment completion).
    pub fn member_set_fledgling(
        &self,
        member_pubkey: &[u8; PUBKEY_SIZE],
        sponsor_member_pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<()> {
        self.users_fledgling_columns_init()?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.member_apply_role_row(
            member_pubkey,
            HouseholdMemberRole::Fledgling,
            Some(*sponsor_member_pubkey),
            now,
        )
    }

    /// Create the `enrollments` table if needed.
    pub fn enrollments_init(&self) -> Result<()> {
        self.conn.execute_batch(CREATE_ENROLLMENTS)?;
        Ok(())
    }

    /// Create the `recovery_approvers` table if needed.
    pub fn recovery_approvers_init(&self) -> Result<()> {
        self.conn.execute_batch(CREATE_RECOVERY_APPROVERS)?;
        Ok(())
    }

    /// Open a pending pairing for a joining device (the store
    /// half of `/enroll/begin`). The certificate is verified
    /// first — signature and expiry at `now` — and an invalid
    /// one is rejected (the `identity` module logs the reason)
    /// and never stored. `code_hash` is the SHA-256 of the code
    /// the joining device displays; the code itself is never
    /// stored. Opening a new pairing for a (member, device)
    /// pair retires any earlier still-pending pairing for the
    /// same pair, so only the freshest code can complete.
    pub fn pairing_create(
        &self,
        code_hash: &[u8; 32],
        cert: &DeviceCertificate,
        display_name: &str,
        now: u64,
        expires_at: u64,
        invite_id: Option<&str>,
        is_fledgling: bool,
        fledgling_sponsor_member_pubkey: Option<&[u8; PUBKEY_SIZE]>,
    ) -> Result<()> {
        self.pairings_init()?;
        crate::identity::verify_device_certificate(cert, now).map_err(|e| {
            invalid(&format!("device certificate rejected: {e}"))
        })?;
        // Verification has established both pubkeys are 32 bytes.
        let cert_bytes = cert.encode_to_vec();
        let cert_hash: [u8; 32] = Sha256::digest(&cert_bytes).into();
        self.conn.execute(
            "UPDATE pairing_codes SET status='expired' WHERE member_pubkey = ? AND device_pubkey = ? AND status = 'pending'",
            params![&cert.member_pubkey[..], &cert.device_pubkey[..]],
        )?;
        self.conn.execute(
            "INSERT INTO pairing_codes (code_hash, member_pubkey, device_pubkey, display_name, cert, cert_hash, status, created_at, expires_at, used_at, invite_id, is_fledgling, fledgling_sponsor_member_pubkey) VALUES (?, ?, ?, ?, ?, ?, 'pending', ?, ?, NULL, ?, ?, ?)",
            params![
                &code_hash[..],
                &cert.member_pubkey[..],
                &cert.device_pubkey[..],
                display_name,
                cert_bytes,
                &cert_hash[..],
                now as i64,
                expires_at as i64,
                invite_id,
                if is_fledgling { 1i64 } else { 0i64 },
                fledgling_sponsor_member_pubkey.map(|k| &k[..]),
            ],
        )?;
        Ok(())
    }

    /// The pairing recorded for a code hash, `Ok(None)` when the
    /// code is unknown.
    pub fn pairing_get(&self, code_hash: &[u8; 32]) -> Result<Option<PairingRecord>> {
        self.pairings_init()?;
        let mut stmt = self.conn.prepare(
            "SELECT code_hash, member_pubkey, device_pubkey, display_name, cert, cert_hash, status, created_at, expires_at, used_at, invite_id, is_fledgling, fledgling_sponsor_member_pubkey, remote_invite_id FROM pairing_codes WHERE code_hash = ?",
        )?;
        let mut rows = stmt.query(params![&code_hash[..]])?;
        match rows.next()? {
            Some(row) => Ok(Some(pairing_from_row(row)?)),
            None => Ok(None),
        }
    }

    /// Count still-pending pairings (for enrollment begin caps).
    pub fn pairing_pending_count(&self) -> Result<usize> {
        self.pairings_init()?;
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM pairing_codes WHERE status = 'pending'",
            [],
            |row| row.get(0),
        )?;
        Ok(count as usize)
    }

    /// Count still-pending pairings for one joining member.
    pub fn pairing_pending_count_for_member(
        &self,
        member_pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<usize> {
        self.pairings_init()?;
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM pairing_codes WHERE status = 'pending' AND member_pubkey = ?",
            params![&member_pubkey[..]],
            |row| row.get(0),
        )?;
        Ok(count as usize)
    }

    /// All still-pending pairings, oldest first. Expiry is not
    /// applied here: the caller marks a pairing expired when it
    /// notices it past `expires_at` (as `pairing_get` callers do).
    pub fn pairing_list_pending(&self) -> Result<Vec<PairingRecord>> {
        self.pairings_init()?;
        let mut stmt = self.conn.prepare(
            "SELECT code_hash, member_pubkey, device_pubkey, display_name, cert, cert_hash, status, created_at, expires_at, used_at, invite_id, is_fledgling, fledgling_sponsor_member_pubkey, remote_invite_id FROM pairing_codes WHERE status = 'pending' ORDER BY created_at, code_hash",
        )?;
        let rows = stmt.query_map([], pairing_from_row)?;
        let mut records = Vec::new();
        for row in rows {
            records.push(row?);
        }
        Ok(records)
    }

    /// Mark a still-pending pairing expired. Returns whether a
    /// row changed.
    pub fn pairing_mark_expired(&self, code_hash: &[u8; 32]) -> Result<bool> {
        self.pairings_init()?;
        let changed = self.conn.execute(
            "UPDATE pairing_codes SET status='expired' WHERE code_hash = ? AND status = 'pending'",
            params![&code_hash[..]],
        )?;
        Ok(changed > 0)
    }

    /// Create the `presence_challenges` table if needed.
    pub fn presence_challenges_init(&self) -> Result<()> {
        self.conn.execute_batch(CREATE_PRESENCE_CHALLENGES)?;
        Ok(())
    }

    /// Mint (or replace) the live presence challenge for an
    /// enrollment (the store half of
    /// `POST /enroll/presence-challenge`). `code_hash` is the
    /// canonical enrollment id; `nonce_hash` is SHA-256 of the
    /// 32-byte nonce. One live challenge per enrollment: any
    /// previous row for this enrollment is replaced.
    pub fn presence_challenge_create(
        &self,
        code_hash: &[u8; 32],
        nonce_hash: &[u8; 32],
        now: u64,
        expires_at: u64,
    ) -> Result<()> {
        self.presence_challenges_init()?;
        self.conn.execute(
            "INSERT INTO presence_challenges (code_hash, nonce_hash, status, created_at, expires_at, used_at) VALUES (?, ?, 'pending', ?, ?, NULL) ON CONFLICT(code_hash) DO UPDATE SET nonce_hash=excluded.nonce_hash, status='pending', created_at=excluded.created_at, expires_at=excluded.expires_at, used_at=NULL",
            params![&code_hash[..], &nonce_hash[..], now as i64, expires_at as i64],
        )?;
        Ok(())
    }

    /// The presence challenge for an enrollment, if any.
    pub fn presence_challenge_get(
        &self,
        code_hash: &[u8; 32],
    ) -> Result<Option<PresenceChallengeRecord>> {
        self.presence_challenges_init()?;
        let mut stmt = self.conn.prepare(
            "SELECT code_hash, nonce_hash, status, created_at, expires_at, used_at FROM presence_challenges WHERE code_hash = ?",
        )?;
        let mut rows = stmt.query(params![&code_hash[..]])?;
        match rows.next()? {
            Some(row) => Ok(Some(presence_challenge_from_row(row)?)),
            None => Ok(None),
        }
    }

    /// Mark a still-pending presence challenge expired.
    pub fn presence_challenge_mark_expired(&self, code_hash: &[u8; 32]) -> Result<bool> {
        self.presence_challenges_init()?;
        let changed = self.conn.execute(
            "UPDATE presence_challenges SET status='expired' WHERE code_hash = ? AND status = 'pending'",
            params![&code_hash[..]],
        )?;
        Ok(changed > 0)
    }

    // -- remote invites + remote-add switch -------------------

    pub fn remote_invites_init(&self) -> Result<()> {
        self.conn.execute_batch(CREATE_REMOTE_INVITES)?;
        for ddl in [
            ADD_REMOTE_INVITE_ISSUER,
            ADD_REMOTE_INVITE_VERIFIER_HASH,
            ADD_REMOTE_INVITE_SEALED_PAYLOAD,
            ADD_REMOTE_INVITE_FAILED_ATTEMPTS,
        ] {
            match self.conn.execute_batch(ddl) {
                Ok(()) => {}
                Err(e) if e.to_string().contains("duplicate column name") => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }

    pub fn remote_invite_create(&self, invite: &RemoteInvite) -> Result<()> {
        self.remote_invites_init()?;
        self.conn.execute(
            "INSERT INTO remote_invites (invite_id, joiner_member_pubkey, role, sponsor, membership_kind, household_id, expires_at, created_at, signature, status, used_at, issuer, verifier_hash, sealed_payload, failed_attempts) VALUES (?, NULL, ?, ?, ?, ?, ?, ?, ?, 'pending', NULL, ?, ?, ?, 0)",
            params![invite.invite_id, invite.role.as_str(), &invite.sponsor[..], invite.membership_kind.as_str(), invite.household_id, invite.expires_at as i64, invite.created_at as i64, &invite.signature[..], &invite.issuer[..], &invite.verifier_hash[..], invite.sealed_payload],
        )?;
        Ok(())
    }

    pub fn remote_invite_get(&self, invite_id: &str) -> Result<Option<RemoteInvite>> {
        self.remote_invites_init()?;
        let mut stmt = self.conn.prepare(
            "SELECT invite_id, joiner_member_pubkey, role, sponsor, membership_kind, household_id, expires_at, created_at, signature, status, used_at, issuer, verifier_hash, sealed_payload, failed_attempts FROM remote_invites WHERE invite_id = ?",
        )?;
        let mut rows = stmt.query(params![invite_id])?;
        match rows.next()? {
            Some(row) => Ok(Some(remote_invite_from_row(row)?)),
            None => Ok(None),
        }
    }

    /// The one outstanding (pending, unexpired) invite, if any.
    pub fn remote_invite_outstanding(&self, now: u64) -> Result<Option<RemoteInvite>> {
        self.remote_invites_init()?;
        let mut stmt = self.conn.prepare(
            "SELECT invite_id, joiner_member_pubkey, role, sponsor, membership_kind, household_id, expires_at, created_at, signature, status, used_at, issuer, verifier_hash, sealed_payload, failed_attempts FROM remote_invites WHERE status = 'pending' AND expires_at > ? ORDER BY created_at DESC LIMIT 1",
        )?;
        let mut rows = stmt.query(params![now as i64])?;
        match rows.next()? {
            Some(row) => Ok(Some(remote_invite_from_row(row)?)),
            None => Ok(None),
        }
    }

    /// Founder cancels the outstanding invite. Only a pending
    /// invite can be cancelled; returns whether a row changed.
    pub fn remote_invite_cancel(&self, invite_id: &str) -> Result<bool> {
        self.remote_invites_init()?;
        let changed = self.conn.execute(
            "UPDATE remote_invites SET status='cancelled' WHERE invite_id = ? AND status = 'pending'",
            params![invite_id],
        )?;
        Ok(changed > 0)
    }

    /// Count one wrong-words redemption attempt. At `max_failures`
    /// the invite is burned (status `burned`) in the same update.
    /// Returns `(failed_attempts, burned)`.
    pub fn remote_invite_record_failed_attempt(
        &self,
        invite_id: &str,
        max_failures: u32,
    ) -> Result<(u32, bool)> {
        self.remote_invites_init()?;
        self.conn.execute(
            "UPDATE remote_invites SET failed_attempts = failed_attempts + 1 WHERE invite_id = ? AND status = 'pending'",
            params![invite_id],
        )?;
        let count: i64 = self.conn.query_row(
            "SELECT failed_attempts FROM remote_invites WHERE invite_id = ?",
            params![invite_id],
            |row| row.get(0),
        )?;
        let count = count.max(0) as u32;
        let burned = count >= max_failures;
        if burned {
            self.conn.execute(
                "UPDATE remote_invites SET status='burned' WHERE invite_id = ? AND status = 'pending'",
                params![invite_id],
            )?;
        }
        Ok((count, burned))
    }

    pub fn remote_invite_mark_expired(&self, invite_id: &str) -> Result<bool> {
        self.remote_invites_init()?;
        let changed = self.conn.execute(
            "UPDATE remote_invites SET status='expired' WHERE invite_id = ? AND status = 'pending'",
            params![invite_id],
        )?;
        Ok(changed > 0)
    }

    /// Remote enrollments completed since `since` (daily cap).
    pub fn remote_invite_used_count_since(&self, since: u64) -> Result<usize> {
        self.remote_invites_init()?;
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM remote_invites WHERE status = 'used' AND used_at >= ?",
            params![since as i64],
            |row| row.get(0),
        )?;
        Ok(count as usize)
    }

    /// Founder-signed remote-add switch (default OFF), stored as
    /// `household_config` key `remote_add_enabled`.
    pub fn remote_add_get(&self) -> Result<MonitoringSetting> {
        self.household_config_init()?;
        let mut stmt = self.conn.prepare(
            "SELECT value, updated_by, updated_at FROM household_config WHERE key = 'remote_add_enabled'",
        )?;
        let mut rows = stmt.query(params![])?;
        match rows.next()? {
            Some(row) => {
                let value: String = row.get(0)?;
                let set_by: Option<Vec<u8>> = row.get(1)?;
                let updated_at: i64 = row.get(2)?;
                Ok(MonitoringSetting {
                    enabled: value == "1",
                    set_by: set_by.and_then(|b| <[u8; PUBKEY_SIZE]>::try_from(b.as_slice()).ok()),
                    updated_at: updated_at as u64,
                })
            }
            None => Ok(MonitoringSetting::default()),
        }
    }

    pub fn remote_add_set(&self, enabled: bool, set_by: &[u8; PUBKEY_SIZE], now: u64) -> Result<()> {
        self.household_config_init()?;
        self.conn.execute(
            "INSERT INTO household_config (key, value, updated_by, updated_at) VALUES ('remote_add_enabled', ?, ?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_by = excluded.updated_by, updated_at = excluded.updated_at",
            params![if enabled { "1" } else { "0" }, &set_by[..], now as i64],
        )?;
        Ok(())
    }

    pub fn remote_add_enabled(&self) -> Result<bool> {
        Ok(self.remote_add_get()?.enabled)
    }

    /// Designated neighborhood organizer key (named config on the
    /// neighborhood dataset, `household_config` key
    /// `neighborhood_organizer_pubkey`, hex). Absent means the
    /// neighborhood founder (dataset founder) is the organizer.
    pub fn neighborhood_organizer_get(&self) -> Result<Option<[u8; PUBKEY_SIZE]>> {
        self.household_config_init()?;
        let mut stmt = self.conn.prepare(
            "SELECT value FROM household_config WHERE key = 'neighborhood_organizer_pubkey'",
        )?;
        let mut rows = stmt.query(params![])?;
        match rows.next()? {
            Some(row) => {
                let value: String = row.get(0)?;
                Ok(hex_text_to_pubkey(&value))
            }
            None => Ok(None),
        }
    }

    pub fn neighborhood_organizer_set(
        &self,
        organizer: &[u8; PUBKEY_SIZE],
        updated_by: &[u8; PUBKEY_SIZE],
        now: u64,
    ) -> Result<()> {
        self.household_config_init()?;
        self.conn.execute(
            "INSERT INTO household_config (key, value, updated_by, updated_at) VALUES ('neighborhood_organizer_pubkey', ?, ?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_by = excluded.updated_by, updated_at = excluded.updated_at",
            params![hex_encode_pubkey(organizer), &updated_by[..], now as i64],
        )?;
        Ok(())
    }

    /// Ensure `users` has the remote-added flag columns.
    pub fn users_remote_columns_init(&self) -> Result<()> {
        self.conn.execute_batch(CREATE_USERS)?;
        for ddl in [ADD_USERS_REMOTE_ADDED, ADD_USERS_REMOTE_CLEARED_AT] {
            match self.conn.execute_batch(ddl) {
                Ok(()) => {}
                Err(e) if e.to_string().contains("duplicate column name") => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }

    pub fn member_remote_status(&self, member: &[u8; PUBKEY_SIZE]) -> Result<(bool, Option<u64>)> {
        self.users_remote_columns_init()?;
        let hex = hex_encode_pubkey(member);
        let mut stmt = self
            .conn
            .prepare("SELECT remote_added, remote_cleared_at FROM users WHERE pubkey = ?")?;
        let mut rows = stmt.query(params![hex])?;
        match rows.next()? {
            Some(row) => Ok((
                row.get::<_, i64>(0)? != 0,
                row.get::<_, Option<i64>>(1)?.map(|v| v as u64),
            )),
            None => Ok((false, None)),
        }
    }

    // -- stream tokens (Watch playback) ----------------------

    /// Create the `stream_tokens` table if needed.
    pub fn stream_tokens_init(&self) -> Result<()> {
        self.conn.execute_batch(CREATE_STREAM_TOKENS)?;
        Ok(())
    }

    /// Store a newly issued stream token (the store half of
    /// `POST /watch/stream-token`). `token_hash` is SHA-256 of
    /// the 32-byte token; the token itself is never stored.
    pub fn stream_token_create(
        &self,
        token_hash: &[u8; 32],
        member_pubkey: &[u8; PUBKEY_SIZE],
        blob_id: &[u8],
        now: u64,
        expires_at: u64,
    ) -> Result<()> {
        self.stream_tokens_init()?;
        self.conn.execute(
            "INSERT INTO stream_tokens (token_hash, member_pubkey, blob_id, created_at, expires_at) VALUES (?, ?, ?, ?, ?)",
            params![&token_hash[..], &member_pubkey[..], blob_id, now as i64, expires_at as i64],
        )?;
        Ok(())
    }

    /// The stream token recorded for a token hash, `Ok(None)`
    /// when unknown.
    pub fn stream_token_get(
        &self,
        token_hash: &[u8; 32],
    ) -> Result<Option<StreamTokenRecord>> {
        self.stream_tokens_init()?;
        let mut stmt = self.conn.prepare(
            "SELECT token_hash, member_pubkey, blob_id, created_at, expires_at FROM stream_tokens WHERE token_hash = ?",
        )?;
        let mut rows = stmt.query(params![&token_hash[..]])?;
        match rows.next()? {
            Some(row) => Ok(Some(stream_token_from_row(row)?)),
            None => Ok(None),
        }
    }

    // -- push tokens (call wake-ups) --------------------------

    /// Create the `push_tokens` table if needed.
    pub fn push_tokens_init(&self) -> Result<()> {
        self.conn.execute_batch(CREATE_PUSH_TOKENS)?;
        Ok(())
    }

    /// Upsert one device's push token on (device, platform):
    /// a re-registration replaces token/environment/member and
    /// stamps `updated_at` (the store half of
    /// `POST /push/register`).
    pub fn push_token_upsert(
        &self,
        member_pubkey: &[u8; PUBKEY_SIZE],
        device_pubkey: &[u8; PUBKEY_SIZE],
        platform: &str,
        token: &str,
        environment: &str,
        now: u64,
    ) -> Result<()> {
        self.push_tokens_init()?;
        self.conn.execute(
            "INSERT INTO push_tokens (member_pubkey, device_pubkey, platform, token, environment, updated_at) VALUES (?, ?, ?, ?, ?, ?) \
             ON CONFLICT(device_pubkey, platform) DO UPDATE SET member_pubkey = excluded.member_pubkey, token = excluded.token, environment = excluded.environment, updated_at = excluded.updated_at",
            params![&member_pubkey[..], &device_pubkey[..], platform, token, environment, now as i64],
        )?;
        Ok(())
    }

    /// The push token recorded for (device, platform),
    /// `Ok(None)` when none.
    pub fn push_token_get(
        &self,
        device_pubkey: &[u8; PUBKEY_SIZE],
        platform: &str,
    ) -> Result<Option<PushTokenRecord>> {
        self.push_tokens_init()?;
        let mut stmt = self.conn.prepare(
            "SELECT member_pubkey, device_pubkey, platform, token, environment, updated_at FROM push_tokens WHERE device_pubkey = ? AND platform = ?",
        )?;
        let mut rows = stmt.query(params![&device_pubkey[..], platform])?;
        match rows.next()? {
            Some(row) => Ok(Some(push_token_from_row(row)?)),
            None => Ok(None),
        }
    }

    /// Every push token belonging to `member_pubkey`, ordered
    /// by device then platform (the wake trigger's work list).
    pub fn push_tokens_for_member(
        &self,
        member_pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<Vec<PushTokenRecord>> {
        self.push_tokens_init()?;
        let mut stmt = self.conn.prepare(
            "SELECT member_pubkey, device_pubkey, platform, token, environment, updated_at FROM push_tokens WHERE member_pubkey = ? ORDER BY device_pubkey ASC, platform ASC",
        )?;
        let rows = stmt.query_map(params![&member_pubkey[..]], push_token_from_row)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Delete the (device, platform) row. Returns whether a
    /// row changed (unregister and dead-token pruning).
    pub fn push_token_delete(
        &self,
        device_pubkey: &[u8; PUBKEY_SIZE],
        platform: &str,
    ) -> Result<bool> {
        self.push_tokens_init()?;
        let changed = self.conn.execute(
            "DELETE FROM push_tokens WHERE device_pubkey = ? AND platform = ?",
            params![&device_pubkey[..], platform],
        )?;
        Ok(changed > 0)
    }

    // -- call stats (finished-call summaries) ---------------

    /// Create the `call_stats` table if needed.
    pub fn call_stats_init(&self) -> Result<()> {
        self.conn.execute_batch(CREATE_CALL_STATS)?;
        Ok(())
    }

    /// Insert one finished-call summary (`POST /calls/stats`).
    pub fn call_stats_insert(&self, record: &CallStatsRecord) -> Result<i64> {
        self.call_stats_init()?;
        self.conn.execute(
            "INSERT INTO call_stats (call_id, role, duration_seconds, path, packets_lost_pct, jitter_ms, rtt_ms, ended_reason, member_pubkey, device_pubkey, received_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            params![
                record.call_id,
                record.role,
                record.duration_seconds,
                record.path,
                record.packets_lost_pct,
                record.jitter_ms,
                record.rtt_ms,
                record.ended_reason,
                &record.member_pubkey[..],
                &record.device_pubkey[..],
                record.received_at as i64
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Every call-stats row reported by `member`, oldest first.
    pub fn call_stats_for_member(
        &self,
        member_pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<Vec<CallStatsRecord>> {
        self.call_stats_init()?;
        let mut stmt = self.conn.prepare(
            "SELECT id, call_id, role, duration_seconds, path, packets_lost_pct, jitter_ms, rtt_ms, ended_reason, member_pubkey, device_pubkey, received_at FROM call_stats WHERE member_pubkey = ? ORDER BY received_at ASC, id ASC",
        )?;
        let rows = stmt.query_map(params![&member_pubkey[..]], call_stats_from_row)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Delete one stream token (lazy sweep of an expired
    /// token on lookup). Returns whether a row changed.
    pub fn stream_token_delete(&self, token_hash: &[u8; 32]) -> Result<bool> {
        self.stream_tokens_init()?;
        let changed = self.conn.execute(
            "DELETE FROM stream_tokens WHERE token_hash = ?",
            params![&token_hash[..]],
        )?;
        Ok(changed > 0)
    }

    /// Like [`Self::pairing_complete`], but also consumes the live
    /// presence challenge and updates pairing fledgling markers in
    /// the same transaction (parent approve path).
    pub fn pairing_complete_with_presence(
        &self,
        code_hash: &[u8; 32],
        approval: &PairingApproval,
        enroll_role: EnrollMemberRole,
        now: u64,
    ) -> Result<PairingCompleteOutcome> {
        self.pairing_complete_inner(code_hash, approval, enroll_role, now, true, None)
    }

    pub fn pairing_complete(
        &self,
        code_hash: &[u8; 32],
        approval: &PairingApproval,
        enroll_role: EnrollMemberRole,
        now: u64,
    ) -> Result<PairingCompleteOutcome> {
        self.pairing_complete_inner(code_hash, approval, enroll_role, now, false, None)
    }

    /// Remote completion: consumes the founder-signed invite in
    /// the same transaction and marks the member remote-added.
    pub fn pairing_complete_remote(
        &self,
        code_hash: &[u8; 32],
        approval: &PairingApproval,
        enroll_role: EnrollMemberRole,
        now: u64,
        remote_invite_id: &str,
    ) -> Result<PairingCompleteOutcome> {
        self.pairing_complete_inner(
            code_hash,
            approval,
            enroll_role,
            now,
            false,
            Some(remote_invite_id.to_string()),
        )
    }

    fn pairing_complete_inner(
        &self,
        code_hash: &[u8; 32],
        approval: &PairingApproval,
        enroll_role: EnrollMemberRole,
        now: u64,
        consume_presence: bool,
        remote_invite_id: Option<String>,
    ) -> Result<PairingCompleteOutcome> {
        self.pairings_init()?;
        self.enrollments_init()?;
        self.devices_init()?;
        self.users_fledgling_columns_init()?;
        let Some(record) = self.pairing_get(code_hash)? else {
            return Ok(PairingCompleteOutcome::UnknownCode);
        };
        match record.status.as_str() {
            "used" => return Ok(PairingCompleteOutcome::AlreadyUsed),
            "expired" => return Ok(PairingCompleteOutcome::Expired),
            _ => {}
        }
        if now >= record.expires_at {
            let _ = self.pairing_mark_expired(code_hash);
            return Ok(PairingCompleteOutcome::Expired);
        }
        let cert = DeviceCertificate::decode(record.cert.as_slice())
            .map_err(|e| invalid(&format!("stored pairing certificate does not decode: {e}")))?;
        crate::identity::verify_device_certificate(&cert, now).map_err(|e| {
            invalid(&format!("device certificate rejected at completion: {e}"))
        })?;
        if cert.member_pubkey != record.member_pubkey[..]
            || cert.device_pubkey != record.device_pubkey[..]
        {
            return Err(invalid(
                "stored pairing certificate names different keys than the pairing",
            ));
        }
        let role = enroll_role.role;
        if role == HouseholdMemberRole::Founder {
            return Err(invalid(
                "founder cannot be created by enrollment completion; Store::founder_setup is the only founder writer",
            ));
        }
        let sponsor = enroll_role.fledgling_sponsor_member_pubkey;
        let is_fledgling = role == HouseholdMemberRole::Fledgling;
        if is_fledgling && enroll_role.membership_kind.is_helper() {
            eprintln!(
                "store pairing: refused helper+fledgling enrollment member={}",
                hex_encode_pubkey(&record.member_pubkey)
            );
            return Err(invalid("helper members cannot be fledglings"));
        }
        let kind = enroll_role.membership_kind;
        let tx = self.conn.unchecked_transaction()?;
        if consume_presence {
            self.presence_challenges_init()?;
            let changed = tx.execute(
                "UPDATE presence_challenges SET status='used', used_at = ? WHERE code_hash = ? AND status = 'pending'",
                params![now as i64, &code_hash[..]],
            )?;
            if changed == 0 {
                return Err(invalid(
                    "presence challenge not available at enrollment completion",
                ));
            }
        }
        let pairing_fledgling = if is_fledgling { 1i64 } else { 0i64 };
        tx.execute(
            "UPDATE pairing_codes SET is_fledgling = ?, fledgling_sponsor_member_pubkey = ? WHERE code_hash = ?",
            params![
                pairing_fledgling,
                sponsor.as_ref().map(|k| &k[..]),
                &code_hash[..],
            ],
        )?;
        self.users_member_role_init()?;
        let created = tx.execute(
            "INSERT INTO users (pubkey, username, is_active, is_fledgling, fledgling_sponsor_pubkey, role, membership_kind) VALUES (?, ?, 1, ?, ?, ?, ?) ON CONFLICT(pubkey) DO NOTHING",
            params![
                hex_encode_pubkey(&record.member_pubkey),
                record.display_name,
                if is_fledgling { 1i64 } else { 0i64 },
                sponsor.as_ref().map(hex_encode_pubkey),
                role.as_str(),
                kind.as_str(),
            ],
        )?;
        // Only a newly created user takes the approved role/fledgling
        // columns. An existing member adding another device keeps
        // their current role, sponsor, and fledgling flag (H1).
        if created > 0 {
            tx.execute(
                "UPDATE users SET is_fledgling = ?, fledgling_sponsor_pubkey = ?, role = ?, membership_kind = ?, updated_at = ? WHERE pubkey = ?",
                params![
                    if is_fledgling { 1i64 } else { 0i64 },
                    sponsor.as_ref().map(hex_encode_pubkey),
                    role.as_str(),
                    kind.as_str(),
                    now as i64,
                    hex_encode_pubkey(&record.member_pubkey),
                ],
            )?;
        }
        if let Some(invite_id) = &remote_invite_id {
            self.remote_invites_init()?;
            let changed = tx.execute(
                "UPDATE remote_invites SET status='used', used_at = ? WHERE invite_id = ? AND status = 'pending'",
                params![now as i64, invite_id],
            )?;
            if changed == 0 {
                return Err(invalid("remote invite not available at enrollment completion"));
            }
        }
        self.users_remote_columns_init()?;
        if remote_invite_id.is_some() {
            tx.execute(
                "UPDATE users SET remote_added = 1, remote_cleared_at = NULL WHERE pubkey = ?",
                params![hex_encode_pubkey(&record.member_pubkey)],
            )?;
        } else if consume_presence {
            // An in-person presence handshake clears a prior remote mark.
            tx.execute(
                "UPDATE users SET remote_added = 0, remote_cleared_at = ? WHERE pubkey = ? AND remote_added != 0",
                params![now as i64, hex_encode_pubkey(&record.member_pubkey)],
            )?;
        }
        insert_device_row(&tx, &cert, &record.cert, &record.cert_hash, now)?;
        insert_enrollment_row(
            &tx,
            &EnrollmentRecord {
                id: 0,
                member_pubkey: record.member_pubkey,
                device_pubkey: record.device_pubkey,
                cert_hash: record.cert_hash,
                approver_kind: approval.approver_kind.clone(),
                approver_member_pubkey: approval.approver_member_pubkey,
                approver_device_pubkey: approval.approver_device_pubkey,
                approval_signature: approval.approval_signature.clone(),
                approval_timestamp: approval.approval_timestamp,
                created_at: now,
            },
        )?;
        let changed = tx.execute(
            "UPDATE pairing_codes SET status='used', used_at = ? WHERE code_hash = ? AND status = 'pending'",
            params![now as i64, &code_hash[..]],
        )?;
        if changed == 0 {
            // Another completion won the race between the check
            // above and this transaction; dropping `tx` rolls
            // the whole enrollment back.
            return Ok(PairingCompleteOutcome::AlreadyUsed);
        }
        tx.commit()?;
        Ok(PairingCompleteOutcome::Completed)
    }

    /// The single founding writer, shared by `POST /setup/founder`
    /// and the `bootstrap-founder` CLI: founder user, first device,
    /// optional recovery approver, and the `founder` enrollment audit
    /// row commit together — and only on an empty household (checked
    /// inside the transaction). Enrollment completion
    /// (`pairing_complete_*`) refuses the Founder role outright, so no
    /// other path can write these records.
    pub fn founder_setup(
        &self,
        member_pubkey: &[u8; PUBKEY_SIZE],
        display_name: &str,
        cert: &DeviceCertificate,
        cert_bytes: &[u8],
        cert_hash: &[u8; 32],
        recovery_pubkey: Option<&[u8; PUBKEY_SIZE]>,
        now: u64,
    ) -> Result<()> {
        if cert.member_pubkey != member_pubkey[..] {
            return Err(invalid(
                "device certificate names a different member than the founder",
            ));
        }
        crate::identity::verify_device_certificate(cert, now)
            .map_err(|e| invalid(&format!("device certificate rejected: {e}")))?;
        self.users_member_role_init()?;
        self.devices_init()?;
        self.recovery_approvers_init()?;
        self.enrollments_init()?;
        let tx = self.conn.unchecked_transaction()?;
        let existing: i64 = tx.query_row("SELECT COUNT(*) FROM users", [], |row| row.get(0))?;
        if existing > 0 {
            return Err(Error::FounderHouseholdNotEmpty {
                count: existing as u64,
            });
        }
        tx.execute(
            "INSERT INTO users (pubkey, username, is_active, role) VALUES (?, ?, 1, ?)",
            params![
                hex_encode_pubkey(member_pubkey),
                display_name,
                HouseholdMemberRole::Founder.as_str(),
            ],
        )?;
        insert_device_row(&tx, cert, cert_bytes, cert_hash, now)?;
        if let Some(recovery_pubkey) = recovery_pubkey {
            tx.execute(
                "INSERT INTO recovery_approvers (recovery_pubkey, label, created_at) VALUES (?, ?, ?)",
                params![&recovery_pubkey[..], "backup card", now as i64],
            )?;
        }
        let device_pubkey: [u8; PUBKEY_SIZE] = cert
            .device_pubkey
            .as_slice()
            .try_into()
            .map_err(|_| invalid("device certificate device_pubkey length invalid"))?;
        insert_enrollment_row(
            &tx,
            &EnrollmentRecord {
                id: 0,
                member_pubkey: *member_pubkey,
                device_pubkey,
                cert_hash: *cert_hash,
                approver_kind: "founder".to_string(),
                approver_member_pubkey: None,
                approver_device_pubkey: None,
                approval_signature: Vec::new(),
                approval_timestamp: now,
                created_at: now,
            },
        )?;
        tx.commit()?;
        Ok(())
    }

    /// All enrollment records for a member, oldest first (the
    /// audit trail of how each of their devices joined).
    pub fn enrollments_for_member(
        &self,
        member_pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<Vec<EnrollmentRecord>> {
        self.enrollments_init()?;
        let mut stmt = self.conn.prepare(
            "SELECT id, member_pubkey, device_pubkey, cert_hash, approver_kind, approver_member_pubkey, approver_device_pubkey, approval_signature, approval_timestamp, created_at FROM enrollments WHERE member_pubkey = ? ORDER BY id ASC",
        )?;
        let rows = stmt.query_map(params![&member_pubkey[..]], enrollment_from_row)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Record a household recovery key (the printed backup
    /// card's public half) at founding setup. Called by the
    /// founding bootstrap; the matching secret never touches
    /// the node. Setup still records this key (see SETUP_API.md);
    /// nothing reads it back to approve an enrollment.
    pub fn recovery_approver_add(
        &self,
        recovery_pubkey: &[u8; PUBKEY_SIZE],
        label: &str,
        now: u64,
    ) -> Result<()> {
        self.recovery_approvers_init()?;
        self.conn.execute(
            "INSERT INTO recovery_approvers (recovery_pubkey, label, created_at) VALUES (?, ?, ?) ON CONFLICT(recovery_pubkey) DO NOTHING",
            params![&recovery_pubkey[..], label, now as i64],
        )?;
        Ok(())
    }

    // -- sender sessions, shares, visibility (Phase B4, DESIGN.md §9) --

    /// Create the `message_sessions` table (lazy, like
    /// [`Store::devices_init`]); also part of `MESSAGE_SCHEMA`.
    pub fn message_sessions_init(&self) -> Result<()> {
        self.conn.execute_batch(CREATE_MESSAGE_SESSIONS)?;
        self.conn.execute_batch(CREATE_MESSAGE_SESSION_RECIPIENTS)?;
        Ok(())
    }

    /// Create the Phase B4 tables: sessions, skipped keys,
    /// share audit, parent links, visibility settings and
    /// conversation members. Every B4 operation calls this
    /// first, like the C `ensure_initialized`.
    pub fn sessions_init(&self) -> Result<()> {
        self.conn.execute_batch(CREATE_SESSIONS)?;
        self.conn.execute_batch(CREATE_SESSION_SKIPPED_KEYS)?;
        self.conn.execute_batch(CREATE_GROUP_KEY_SHARES)?;
        self.conn.execute_batch(CREATE_PARENT_LINKS)?;
        self.conn.execute_batch(CREATE_VISIBILITY_SETTINGS)?;
        match self.conn.execute_batch(ADD_VISIBILITY_MONITORED) {
            Ok(()) => {}
            Err(e) if e.to_string().contains("duplicate column name") => {}
            Err(e) => return Err(e.into()),
        }
        self.conn.execute_batch(CREATE_HOUSEHOLD_SETTINGS)?;
        self.conn.execute_batch(CREATE_CONVERSATION_MEMBERS)?;
        Ok(())
    }

    /// Insert or replace one device's ratchet state for a
    /// session. Saving is how a session is created (with
    /// `next_index` 0 and the root key as `chain_key`) and how
    /// every advance is persisted.
    #[allow(clippy::too_many_arguments)]
    pub fn session_save(
        &self,
        session_id: &[u8],
        owner_device_pubkey: &[u8; PUBKEY_SIZE],
        group_id: &[u8],
        sender_member_pubkey: &[u8; PUBKEY_SIZE],
        sender_device_pubkey: &[u8; PUBKEY_SIZE],
        direction: &str,
        chain_key: &[u8],
        next_index: u64,
        now: u64,
    ) -> Result<()> {
        self.sessions_init()?;
        self.conn.execute(
            "INSERT INTO sessions (session_id, owner_device_pubkey, group_id, sender_member_pubkey, sender_device_pubkey, direction, chain_key, next_index, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(session_id, owner_device_pubkey) DO UPDATE SET chain_key = excluded.chain_key, next_index = excluded.next_index, updated_at = excluded.updated_at",
            params![
                session_id,
                &owner_device_pubkey[..],
                group_id,
                &sender_member_pubkey[..],
                &sender_device_pubkey[..],
                direction,
                chain_key,
                next_index as i64,
                now as i64,
                now as i64
            ],
        )?;
        Ok(())
    }

    /// One device's ratchet state for a session, `Ok(None)`
    /// when this device holds no state for it (it never
    /// received a share, or the session is not its own).
    pub fn session_get(
        &self,
        session_id: &[u8],
        owner_device_pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<Option<SessionRecord>> {
        self.sessions_init()?;
        let mut stmt = self.conn.prepare(
            "SELECT session_id, owner_device_pubkey, group_id, sender_member_pubkey, sender_device_pubkey, direction, chain_key, next_index, created_at, updated_at FROM sessions WHERE session_id = ? AND owner_device_pubkey = ?",
        )?;
        let mut rows = stmt.query(params![session_id, &owner_device_pubkey[..]])?;
        match rows.next()? {
            Some(row) => Ok(Some(session_from_row(row)?)),
            None => Ok(None),
        }
    }

    /// Whether any device holds ratchet state for this
    /// session (any row for the session id, any owner).
    pub fn session_exists(&self, session_id: &[u8]) -> Result<bool> {
        self.sessions_init()?;
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM sessions WHERE session_id = ?",
            params![session_id],
            |row| row.get(0),
        )?;
        Ok(count > 0)
    }

    /// Advance a stored session's ratchet state after a
    /// message was encrypted or decrypted under it. Returns
    /// whether a row was updated.
    pub fn session_update_state(
        &self,
        session_id: &[u8],
        owner_device_pubkey: &[u8; PUBKEY_SIZE],
        chain_key: &[u8],
        next_index: u64,
        now: u64,
    ) -> Result<bool> {
        self.sessions_init()?;
        let changed = self.conn.execute(
            "UPDATE sessions SET chain_key = ?, next_index = ?, updated_at = ? WHERE session_id = ? AND owner_device_pubkey = ?",
            params![
                chain_key,
                next_index as i64,
                now as i64,
                session_id,
                &owner_device_pubkey[..]
            ],
        )?;
        Ok(changed > 0)
    }

    /// Cache the derived message key for an index the
    /// receiver ratchet skipped over, so the message can
    /// still be decrypted when it arrives out of order.
    pub fn session_skipped_key_put(
        &self,
        session_id: &[u8],
        owner_device_pubkey: &[u8; PUBKEY_SIZE],
        message_index: u64,
        message_key: &[u8],
    ) -> Result<()> {
        self.sessions_init()?;
        self.conn.execute(
            "INSERT OR REPLACE INTO session_skipped_keys (session_id, owner_device_pubkey, message_index, message_key) VALUES (?, ?, ?, ?)",
            params![
                session_id,
                &owner_device_pubkey[..],
                message_index as i64,
                message_key
            ],
        )?;
        Ok(())
    }

    /// A cached skipped message key, `Ok(None)` when the
    /// index was never skipped (or was already consumed).
    pub fn session_skipped_key_get(
        &self,
        session_id: &[u8],
        owner_device_pubkey: &[u8; PUBKEY_SIZE],
        message_index: u64,
    ) -> Result<Option<Vec<u8>>> {
        self.sessions_init()?;
        let mut stmt = self.conn.prepare(
            "SELECT message_key FROM session_skipped_keys WHERE session_id = ? AND owner_device_pubkey = ? AND message_index = ?",
        )?;
        let mut rows = stmt.query(params![
            session_id,
            &owner_device_pubkey[..],
            message_index as i64
        ])?;
        match rows.next()? {
            Some(row) => Ok(Some(row.get(0)?)),
            None => Ok(None),
        }
    }

    /// Drop a cached skipped key (after it was used, so a
    /// replayed message cannot be decrypted twice).
    pub fn session_skipped_key_remove(
        &self,
        session_id: &[u8],
        owner_device_pubkey: &[u8; PUBKEY_SIZE],
        message_index: u64,
    ) -> Result<()> {
        self.sessions_init()?;
        self.conn.execute(
            "DELETE FROM session_skipped_keys WHERE session_id = ? AND owner_device_pubkey = ? AND message_index = ?",
            params![
                session_id,
                &owner_device_pubkey[..],
                message_index as i64
            ],
        )?;
        Ok(())
    }

    /// How many skipped keys are cached for one device's
    /// session state.
    pub fn session_skipped_key_count(
        &self,
        session_id: &[u8],
        owner_device_pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<u64> {
        self.sessions_init()?;
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM session_skipped_keys WHERE session_id = ? AND owner_device_pubkey = ?",
            params![session_id, &owner_device_pubkey[..]],
            |row| row.get(0),
        )?;
        Ok(count as u64)
    }

    /// Record a group key share envelope in the audit table
    /// (who shared which session to which device, and the
    /// exact envelope bytes). Called when a share is built
    /// (sender side) and when one is accepted (recipient
    /// side).
    #[allow(clippy::too_many_arguments)]
    pub fn share_record_insert(
        &self,
        session_id: &[u8],
        group_id: &[u8],
        sender_member_pubkey: &[u8; PUBKEY_SIZE],
        sender_device_pubkey: &[u8; PUBKEY_SIZE],
        recipient_member_pubkey: &[u8; PUBKEY_SIZE],
        recipient_device_pubkey: &[u8; PUBKEY_SIZE],
        envelope_bytes: &[u8],
    ) -> Result<()> {
        self.sessions_init()?;
        self.conn.execute(
            "INSERT INTO group_key_shares (session_id, group_id, sender_member_pubkey, sender_device_pubkey, recipient_member_pubkey, recipient_device_pubkey, envelope) VALUES (?, ?, ?, ?, ?, ?, ?)",
            params![
                session_id,
                group_id,
                &sender_member_pubkey[..],
                &sender_device_pubkey[..],
                &recipient_member_pubkey[..],
                &recipient_device_pubkey[..],
                envelope_bytes
            ],
        )?;
        Ok(())
    }

    /// All recorded share envelopes for one session, oldest
    /// first, as serialized `Envelope` bytes.
    pub fn shares_for_session(&self, session_id: &[u8]) -> Result<Vec<Vec<u8>>> {
        self.sessions_init()?;
        let mut stmt = self
            .conn
            .prepare("SELECT envelope FROM group_key_shares WHERE session_id = ? ORDER BY id ASC")?;
        let rows = stmt.query_map(params![session_id], |row| row.get::<_, Vec<u8>>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Record that `parent` is a parent of `child` (the
    /// parent-of link the visibility rule consults).
    pub fn parent_link_add(
        &self,
        parent_member_pubkey: &[u8; PUBKEY_SIZE],
        child_member_pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<()> {
        self.sessions_init()?;
        self.conn.execute(
            "INSERT INTO parent_links (parent_member_pubkey, child_member_pubkey) VALUES (?, ?) ON CONFLICT(parent_member_pubkey, child_member_pubkey) DO NOTHING",
            params![&parent_member_pubkey[..], &child_member_pubkey[..]],
        )?;
        Ok(())
    }

    /// Merge-only insert: returns true when a new link row was added.
    pub fn parent_link_merge(
        &self,
        parent_member_pubkey: &[u8; PUBKEY_SIZE],
        child_member_pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<bool> {
        self.sessions_init()?;
        let n = self.conn.execute(
            "INSERT INTO parent_links (parent_member_pubkey, child_member_pubkey) VALUES (?, ?) ON CONFLICT(parent_member_pubkey, child_member_pubkey) DO NOTHING",
            params![&parent_member_pubkey[..], &child_member_pubkey[..]],
        )?;
        Ok(n > 0)
    }

    /// Remove one parent–child link. Missing rows are not an error.
    pub fn parent_link_remove(
        &self,
        parent_member_pubkey: &[u8; PUBKEY_SIZE],
        child_member_pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<()> {
        self.sessions_init()?;
        self.conn.execute(
            "DELETE FROM parent_links WHERE parent_member_pubkey = ? AND child_member_pubkey = ?",
            params![&parent_member_pubkey[..], &child_member_pubkey[..]],
        )?;
        Ok(())
    }

    /// All recorded parents of a child member.
    pub fn parents_of(
        &self,
        child_member_pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<Vec<[u8; PUBKEY_SIZE]>> {
        self.sessions_init()?;
        let mut stmt = self.conn.prepare(
            "SELECT parent_member_pubkey FROM parent_links WHERE child_member_pubkey = ? ORDER BY parent_member_pubkey ASC",
        )?;
        let rows = stmt.query_map(params![&child_member_pubkey[..]], |row| {
            row.get::<_, Vec<u8>>(0)
        })?;
        let mut out = Vec::new();
        for r in rows {
            let v = r?;
            if v.len() == PUBKEY_SIZE {
                let mut key = [0u8; PUBKEY_SIZE];
                key.copy_from_slice(&v);
                out.push(key);
            }
        }
        Ok(out)
    }

    /// Set a child's parental-visibility level and per-kid
    /// Monitored switch. `set_by` records which parent set it
    /// (the caller checks the parent-of link; this layer
    /// stores the audit fact).
    pub fn visibility_set(
        &self,
        child_member_pubkey: &[u8; PUBKEY_SIZE],
        level: VisibilityLevel,
        monitored: bool,
        set_by: &[u8; PUBKEY_SIZE],
        now: u64,
    ) -> Result<()> {
        if self.member_is_helper(child_member_pubkey)? {
            eprintln!(
                "store visibility: refused monitoring target helper member={}",
                hex_encode_pubkey(child_member_pubkey)
            );
            return Err(invalid("helper members cannot be monitoring targets"));
        }
        self.sessions_init()?;
        self.conn.execute(
            "INSERT INTO visibility_settings (child_member_pubkey, level, monitored, set_by, updated_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT(child_member_pubkey) DO UPDATE SET level = excluded.level, monitored = excluded.monitored, set_by = excluded.set_by, updated_at = excluded.updated_at",
            params![
                &child_member_pubkey[..],
                level.as_str(),
                if monitored { 1i64 } else { 0i64 },
                &set_by[..],
                now as i64
            ],
        )?;
        Ok(())
    }

    /// A child's parental-visibility level. Children with no
    /// recorded setting are [`VisibilityLevel::None`]: no
    /// visibility until a parent grants some.
    pub fn visibility_get(
        &self,
        child_member_pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<VisibilityLevel> {
        self.sessions_init()?;
        let mut stmt = self
            .conn
            .prepare("SELECT level FROM visibility_settings WHERE child_member_pubkey = ?")?;
        let mut rows = stmt.query(params![&child_member_pubkey[..]])?;
        match rows.next()? {
            Some(row) => Ok(VisibilityLevel::from_db(&row.get::<_, String>(0)?)),
            None => Ok(VisibilityLevel::None),
        }
    }

    /// A child's per-kid Monitored switch. Children with no
    /// recorded setting read `false`: monitoring fails closed
    /// until an admin turns the switch on.
    pub fn visibility_monitored_get(
        &self,
        child_member_pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<bool> {
        self.sessions_init()?;
        let mut stmt = self
            .conn
            .prepare("SELECT monitored FROM visibility_settings WHERE child_member_pubkey = ?")?;
        let mut rows = stmt.query(params![&child_member_pubkey[..]])?;
        match rows.next()? {
            Some(row) => Ok(row.get::<_, i64>(0)? != 0),
            None => Ok(false),
        }
    }

    /// One child's full visibility row, `Ok(None)` when no
    /// setting has been recorded for them.
    pub fn visibility_setting_get(
        &self,
        child_member_pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<Option<VisibilitySettingRow>> {
        self.sessions_init()?;
        let mut stmt = self.conn.prepare(
            "SELECT child_member_pubkey, level, monitored, set_by, updated_at FROM visibility_settings WHERE child_member_pubkey = ?",
        )?;
        let mut rows = stmt.query(params![&child_member_pubkey[..]])?;
        match rows.next()? {
            Some(row) => {
                let child: Vec<u8> = row.get(0)?;
                let level_text: String = row.get(1)?;
                let monitored: i64 = row.get(2)?;
                let set_by: Vec<u8> = row.get(3)?;
                let updated_at: i64 = row.get(4)?;
                if child.len() != PUBKEY_SIZE || set_by.len() != PUBKEY_SIZE {
                    return Ok(None);
                }
                let mut child_pk = [0u8; PUBKEY_SIZE];
                let mut set_by_pk = [0u8; PUBKEY_SIZE];
                child_pk.copy_from_slice(&child);
                set_by_pk.copy_from_slice(&set_by);
                Ok(Some(VisibilitySettingRow {
                    child_member_pubkey: child_pk,
                    level: VisibilityLevel::from_db(&level_text),
                    monitored: monitored != 0,
                    set_by: set_by_pk,
                    updated_at: updated_at as u64,
                }))
            }
            None => Ok(None),
        }
    }

    /// Local updated_at for one child's visibility row (for roster merge).
    fn visibility_local_updated_at(
        &self,
        child: &[u8; PUBKEY_SIZE],
    ) -> Result<Option<u64>> {
        self.sessions_init()?;
        let mut stmt = self
            .conn
            .prepare("SELECT updated_at FROM visibility_settings WHERE child_member_pubkey = ?")?;
        let mut rows = stmt.query(params![&child[..]])?;
        match rows.next()? {
            Some(row) => Ok(Some(row.get::<_, i64>(0)? as u64)),
            None => Ok(None),
        }
    }

    /// Every visibility row for roster export.
    pub fn visibility_settings_list(&self) -> Result<Vec<VisibilitySettingRow>> {
        self.sessions_init()?;
        let mut stmt = self.conn.prepare(
            "SELECT child_member_pubkey, level, monitored, set_by, updated_at FROM visibility_settings ORDER BY child_member_pubkey ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            let child: Vec<u8> = row.get(0)?;
            let monitored: i64 = row.get(2)?;
            let set_by: Vec<u8> = row.get(3)?;
            Ok((
                child,
                row.get::<_, String>(1)?,
                monitored,
                set_by,
                row.get::<_, i64>(4)?,
            ))
        })?;
        let mut out = Vec::new();
        for r in rows {
            let (child, level_text, monitored, set_by, updated_at) = r?;
            if child.len() == PUBKEY_SIZE && set_by.len() == PUBKEY_SIZE {
                let mut child_pk = [0u8; PUBKEY_SIZE];
                let mut set_by_pk = [0u8; PUBKEY_SIZE];
                child_pk.copy_from_slice(&child);
                set_by_pk.copy_from_slice(&set_by);
                out.push(VisibilitySettingRow {
                    child_member_pubkey: child_pk,
                    level: VisibilityLevel::from_db(&level_text),
                    monitored: monitored != 0,
                    set_by: set_by_pk,
                    updated_at: updated_at as u64,
                });
            }
        }
        Ok(out)
    }

    /// Merge one visibility row from a peer roster (latest timestamp
    /// wins; on ties keep the stricter level).
    pub fn roster_merge_visibility(&self, row: &VisibilitySettingRow) -> Result<bool> {
        self.sessions_init()?;
        let local = self.visibility_local_updated_at(&row.child_member_pubkey)?;
        if let Some(local_at) = local {
            if row.updated_at < local_at {
                return Ok(false);
            }
            if row.updated_at == local_at {
                let local_level = self.visibility_get(&row.child_member_pubkey)?;
                if row.level.strictness_rank() >= local_level.strictness_rank() {
                    return Ok(false);
                }
            }
        }
        self.visibility_set(
            &row.child_member_pubkey,
            row.level,
            row.monitored,
            &row.set_by,
            row.updated_at,
        )?;
        Ok(true)
    }

    pub fn household_settings_init(&self) -> Result<()> {
        self.conn.execute_batch(CREATE_HOUSEHOLD_SETTINGS)?;
        Ok(())
    }

    /// Current monitoring switch; absent row reads OFF.
    pub fn monitoring_get(&self) -> Result<MonitoringSetting> {
        self.household_settings_init()?;
        let mut stmt = self.conn.prepare(
            "SELECT value, set_by, updated_at FROM household_settings WHERE key = 'monitoring_enabled'",
        )?;
        let mut rows = stmt.query(params![])?;
        match rows.next()? {
            Some(row) => {
                let value: String = row.get(0)?;
                let set_by: Option<Vec<u8>> = row.get(1)?;
                let updated_at: i64 = row.get(2)?;
                Ok(MonitoringSetting {
                    enabled: value == "1",
                    set_by: set_by.and_then(|b| <[u8; PUBKEY_SIZE]>::try_from(b.as_slice()).ok()),
                    updated_at: updated_at as u64,
                })
            }
            None => Ok(MonitoringSetting::default()),
        }
    }

    pub fn monitoring_set(&self, enabled: bool, set_by: &[u8; PUBKEY_SIZE], now: u64) -> Result<()> {
        self.household_settings_init()?;
        self.conn.execute(
            "INSERT INTO household_settings (key, value, set_by, updated_at) VALUES ('monitoring_enabled', ?, ?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value, set_by = excluded.set_by, updated_at = excluded.updated_at",
            params![if enabled { "1" } else { "0" }, &set_by[..], now as i64],
        )?;
        Ok(())
    }

    pub fn monitoring_enabled(&self) -> Result<bool> {
        Ok(self.monitoring_get()?.enabled)
    }

    /// Effective visibility (v2): a level above `none` requires
    /// ALL of the household master switch ON, the kid's per-member
    /// `monitored` flag ON, and a stored level. Fails closed.
    pub fn visibility_effective_get(&self, child: &[u8; PUBKEY_SIZE]) -> Result<VisibilityLevel> {
        if self.member_is_helper(child)? {
            return Ok(VisibilityLevel::None);
        }
        if !self.monitoring_enabled()? {
            return Ok(VisibilityLevel::None);
        }
        if !self.visibility_monitored_get(child)? {
            return Ok(VisibilityLevel::None);
        }
        self.visibility_get(child)
    }

    /// Active household admins as a class (founder + super users + helpers).
    pub fn admin_member_pubkeys(&self) -> Result<Vec<[u8; PUBKEY_SIZE]>> {
        self.users_member_role_init()?;
        let mut stmt = self.conn.prepare(
            "SELECT pubkey FROM users WHERE (role IN ('founder', 'super_user') OR membership_kind = 'helper') AND is_active = 1 ORDER BY pubkey ASC",
        )?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            if let Some(pk) = hex_text_to_pubkey(&r?) {
                out.push(pk);
            }
        }
        Ok(out)
    }

    /// Merge a peer monitoring value: only founder-attributed, strictly newer wins.
    pub fn roster_merge_monitoring(&self, incoming: &MonitoringSetting) -> Result<bool> {
        let Some(set_by) = incoming.set_by else { return Ok(false) };
        let Some(founder) = self.member_role_founders_pubkey()? else { return Ok(false) };
        if set_by != founder {
            return Ok(false);
        }
        let local = self.monitoring_get()?;
        if incoming.updated_at <= local.updated_at {
            return Ok(false);
        }
        self.monitoring_set(incoming.enabled, &set_by, incoming.updated_at)?;
        Ok(true)
    }

    // -- backup keys (Brief BK1) --------------------------------

    /// Register or replace a member's backup key. The caller
    /// (API layer) has verified the member signature; this stores
    /// it so roster merge can re-verify on other boxes.
    pub fn backup_key_set(
        &self,
        member_pubkey: &[u8; PUBKEY_SIZE],
        backup_pubkey: &[u8; PUBKEY_SIZE],
        set_by: &[u8; PUBKEY_SIZE],
        updated_at: u64,
        signature: &[u8],
    ) -> Result<()> {
        self.backup_keys_init()?;
        self.conn.execute(
            "INSERT INTO backup_keys (member_pubkey, backup_pubkey, set_by, updated_at, signature) VALUES (?, ?, ?, ?, ?) ON CONFLICT(member_pubkey) DO UPDATE SET backup_pubkey=excluded.backup_pubkey, set_by=excluded.set_by, updated_at=excluded.updated_at, signature=excluded.signature",
            params![&member_pubkey[..], &backup_pubkey[..], &set_by[..], updated_at as i64, signature],
        )?;
        Ok(())
    }

    /// The full backup-key row for a member (including a clear
    /// tombstone), `Ok(None)` when never recorded.
    pub fn backup_key_record_get(
        &self,
        member_pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<Option<BackupKeyRow>> {
        self.backup_keys_init()?;
        let mut stmt = self.conn.prepare(
            "SELECT member_pubkey, backup_pubkey, set_by, updated_at, signature FROM backup_keys WHERE member_pubkey = ?",
        )?;
        let mut rows = stmt.query(params![&member_pubkey[..]])?;
        match rows.next()? {
            Some(row) => {
                let member: Vec<u8> = row.get(0)?;
                let backup: Option<Vec<u8>> = row.get(1)?;
                let set_by: Vec<u8> = row.get(2)?;
                if member.len() != PUBKEY_SIZE || set_by.len() != PUBKEY_SIZE {
                    return Ok(None);
                }
                Ok(Some(BackupKeyRow {
                    member_pubkey: blob_to_array(&member),
                    backup_pubkey: backup.and_then(|b| blob_to_opt_pubkey(Some(b))),
                    set_by: blob_to_array(&set_by),
                    updated_at: row.get::<_, i64>(3)? as u64,
                    signature: row.get(4)?,
                }))
            }
            None => Ok(None),
        }
    }

    /// The active backup-key row for a member: `None` when no
    /// key is registered or it was cleared (fails closed).
    pub fn backup_key_get(
        &self,
        member_pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<Option<BackupKeyRow>> {
        Ok(self
            .backup_key_record_get(member_pubkey)?
            .filter(|r| r.backup_pubkey.is_some()))
    }

    /// Every backup-key row (including tombstones) for roster export.
    pub fn backup_keys_list(&self) -> Result<Vec<BackupKeyRow>> {
        self.backup_keys_init()?;
        let mut stmt = self.conn.prepare(
            "SELECT member_pubkey, backup_pubkey, set_by, updated_at, signature FROM backup_keys ORDER BY member_pubkey ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            let member: Vec<u8> = row.get(0)?;
            let backup: Option<Vec<u8>> = row.get(1)?;
            let set_by: Vec<u8> = row.get(2)?;
            Ok((member, backup, set_by, row.get::<_, i64>(3)?, row.get::<_, Vec<u8>>(4)?))
        })?;
        let mut out = Vec::new();
        for r in rows {
            let (member, backup, set_by, updated_at, signature) = r?;
            if member.len() == PUBKEY_SIZE && set_by.len() == PUBKEY_SIZE {
                out.push(BackupKeyRow {
                    member_pubkey: blob_to_array(&member),
                    backup_pubkey: backup.and_then(|b| blob_to_opt_pubkey(Some(b))),
                    set_by: blob_to_array(&set_by),
                    updated_at: updated_at as u64,
                    signature,
                });
            }
        }
        Ok(out)
    }

    /// Clear a member's backup key, leaving a tombstone so the
    /// clear propagates by roster merge and older registrations
    /// cannot resurrect it. Returns whether an active key was cleared.
    pub fn backup_key_clear(
        &self,
        member_pubkey: &[u8; PUBKEY_SIZE],
        set_by: &[u8; PUBKEY_SIZE],
        now: u64,
    ) -> Result<bool> {
        self.backup_keys_init()?;
        if self.backup_key_get(member_pubkey)?.is_none() {
            return Ok(false);
        }
        self.conn.execute(
            "INSERT INTO backup_keys (member_pubkey, backup_pubkey, set_by, updated_at, signature) VALUES (?, NULL, ?, ?, ?) ON CONFLICT(member_pubkey) DO UPDATE SET backup_pubkey=NULL, set_by=excluded.set_by, updated_at=excluded.updated_at, signature=excluded.signature",
            params![&member_pubkey[..], &set_by[..], now as i64, &[] as &[u8]],
        )?;
        Ok(true)
    }

    /// Merge one backup-key row from a peer roster. A
    /// registration is accepted only when `set_by` is the member
    /// and the stored member signature verifies over the
    /// registration digest — the relaying box is never trusted.
    /// A clear tombstone is accepted only from the member or
    /// the founder. Strictly newer `updated_at` wins.
    pub fn roster_merge_backup_key(&self, row: &BackupKeyRow) -> Result<bool> {
        self.backup_keys_init()?;
        if let Some(local) = self.backup_key_record_get(&row.member_pubkey)? {
            if row.updated_at <= local.updated_at {
                return Ok(false);
            }
        }
        match row.backup_pubkey {
            Some(backup) => {
                if row.set_by != row.member_pubkey {
                    eprintln!(
                        "roster merge: refused backup key for member {}: set_by is not the member",
                        hex_encode_pubkey(&row.member_pubkey)
                    );
                    return Ok(false);
                }
                if !self.user_exists(&row.member_pubkey)? {
                    eprintln!(
                        "roster merge: refused backup key for unregistered member {}",
                        hex_encode_pubkey(&row.member_pubkey)
                    );
                    return Ok(false);
                }
                if crate::identity::verify_backup_registration(
                    &row.member_pubkey,
                    &backup,
                    row.updated_at,
                    &row.signature,
                )
                .is_err()
                {
                    return Ok(false);
                }
                self.backup_key_set(
                    &row.member_pubkey,
                    &backup,
                    &row.set_by,
                    row.updated_at,
                    &row.signature,
                )?;
            }
            None => {
                let founder = self.member_role_founders_pubkey()?;
                if row.set_by != row.member_pubkey && Some(row.set_by) != founder {
                    eprintln!(
                        "roster merge: refused backup-key clear for member {}: set_by is neither member nor founder",
                        hex_encode_pubkey(&row.member_pubkey)
                    );
                    return Ok(false);
                }
                self.conn.execute(
                    "INSERT INTO backup_keys (member_pubkey, backup_pubkey, set_by, updated_at, signature) VALUES (?, NULL, ?, ?, ?) ON CONFLICT(member_pubkey) DO UPDATE SET backup_pubkey=NULL, set_by=excluded.set_by, updated_at=excluded.updated_at, signature=excluded.signature",
                    params![&row.member_pubkey[..], &row.set_by[..], row.updated_at as i64, &[] as &[u8]],
                )?;
            }
        }
        Ok(true)
    }

    /// Enroll a device blessed by the member's registered backup
    /// key (Brief BK1): verifies the blessing against the stored
    /// registration, then writes the device row and enrollment
    /// audit record in one transaction. The stored certificate
    /// carries the backup blessing signature and `backup_pubkey`
    /// records which key blessed it, so trust checks re-verify
    /// the blessing (never the member cert signature) and survive
    /// later backup rotation or clearing. The member's user row
    /// and role are untouched — standing follows the member record.
    #[allow(clippy::too_many_arguments)]
    pub fn device_enroll_backup_blessed(
        &self,
        member_pubkey: &[u8; PUBKEY_SIZE],
        device_pubkey: &[u8; PUBKEY_SIZE],
        label: &str,
        timestamp: u64,
        signature: &[u8],
        now: u64,
    ) -> Result<()> {
        self.devices_init()?;
        self.enrollments_init()?;
        let Some(row) = self.backup_key_get(member_pubkey)? else {
            return Err(invalid("no backup key registered for member"));
        };
        let backup_pubkey = row.backup_pubkey.expect("active row has a backup key");
        crate::identity::verify_backup_blessing(
            &backup_pubkey,
            member_pubkey,
            device_pubkey,
            label,
            timestamp,
            signature,
        )
        .map_err(|e| invalid(&format!("backup blessing rejected: {e}")))?;
        if self.device_get(member_pubkey, device_pubkey)?.is_some() {
            return Err(invalid("device already enrolled or revoked"));
        }
        let cert = DeviceCertificate {
            member_pubkey: member_pubkey.to_vec(),
            device_pubkey: device_pubkey.to_vec(),
            label: label.to_string(),
            issued_at: timestamp,
            expires_at: 0,
            signature: signature.to_vec(),
        };
        let cert_bytes = cert.encode_to_vec();
        let cert_hash: [u8; 32] = Sha256::digest(&cert_bytes).into();
        let tx = self.conn.unchecked_transaction()?;
        insert_device_row_with_backup(
            &tx,
            &cert,
            &cert_bytes,
            &cert_hash,
            now,
            Some(&backup_pubkey),
        )?;
        insert_enrollment_row(
            &tx,
            &EnrollmentRecord {
                id: 0,
                member_pubkey: *member_pubkey,
                device_pubkey: *device_pubkey,
                cert_hash,
                approver_kind: "backup".to_string(),
                approver_member_pubkey: None,
                approver_device_pubkey: None,
                approval_signature: signature.to_vec(),
                approval_timestamp: timestamp,
                created_at: now,
            },
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Add a member to a conversation's member list (the
    /// membership the share distribution helper consults).
    pub fn conversation_member_add(
        &self,
        group_id: &[u8],
        member_pubkey: &[u8; PUBKEY_SIZE],
        now: u64,
    ) -> Result<()> {
        self.sessions_init()?;
        self.conn.execute(
            "INSERT INTO conversation_members (group_id, member_pubkey, joined_at) VALUES (?, ?, ?) ON CONFLICT(group_id, member_pubkey) DO NOTHING",
            params![group_id, &member_pubkey[..], now as i64],
        )?;
        Ok(())
    }

    /// Remove a member from a conversation. Returns whether
    /// a row was removed.
    pub fn conversation_member_remove(
        &self,
        group_id: &[u8],
        member_pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<bool> {
        self.sessions_init()?;
        let changed = self.conn.execute(
            "DELETE FROM conversation_members WHERE group_id = ? AND member_pubkey = ?",
            params![group_id, &member_pubkey[..]],
        )?;
        Ok(changed > 0)
    }

    /// A conversation's members, in join order.
    pub fn conversation_members(
        &self,
        group_id: &[u8],
    ) -> Result<Vec<[u8; PUBKEY_SIZE]>> {
        self.sessions_init()?;
        let mut stmt = self.conn.prepare(
            "SELECT member_pubkey FROM conversation_members WHERE group_id = ? ORDER BY joined_at ASC, member_pubkey ASC",
        )?;
        let rows = stmt.query_map(params![group_id], |row| row.get::<_, Vec<u8>>(0))?;
        let mut out = Vec::new();
        for r in rows {
            let v = r?;
            if v.len() == PUBKEY_SIZE {
                let mut key = [0u8; PUBKEY_SIZE];
                key.copy_from_slice(&v);
                out.push(key);
            }
        }
        Ok(out)
    }

    // -- monitoring reads (Brief S4) ------------------------------

    /// Whether `child` belongs to `group_id` (a membership row,
    /// or participation in a stored message of the group).
    pub fn monitoring_child_in_conversation(
        &self,
        child: &[u8; PUBKEY_SIZE],
        group_id: &[u8],
    ) -> Result<bool> {
        self.sessions_init()?;
        self.message_sessions_init()?;
        if self.conversation_members(group_id)?.contains(child) {
            return Ok(true);
        }
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM user_messages WHERE group_id = ? AND (sender_pubkey = ? OR recipient_pubkey = ? OR id IN (SELECT message_id FROM message_recipients WHERE recipient_pubkey = ?) OR id IN (SELECT message_id FROM message_session_recipients WHERE recipient_pubkey = ?))",
            params![group_id, &child[..], &child[..], &child[..], &child[..]],
            |row| row.get(0),
        )?;
        Ok(count > 0)
    }

    /// The kid's conversations (Brief S4 endpoint 1), newest
    /// activity first. Metadata only: membership rows and
    /// message headers — payload columns are never read here.
    pub fn monitoring_conversations(
        &self,
        child: &[u8; PUBKEY_SIZE],
    ) -> Result<Vec<MonitoringConversation>> {
        self.sessions_init()?;
        self.groups_init()?;
        self.message_sessions_init()?;
        let mut group_ids: Vec<Vec<u8>> = Vec::new();
        let push_gid = |gid: Vec<u8>, group_ids: &mut Vec<Vec<u8>>| {
            if !gid.is_empty() && !group_ids.contains(&gid) {
                group_ids.push(gid);
            }
        };
        {
            let mut stmt = self.conn.prepare(
                "SELECT group_id FROM conversation_members WHERE member_pubkey = ? ORDER BY group_id ASC",
            )?;
            let rows = stmt.query_map(params![&child[..]], |row| row.get::<_, Vec<u8>>(0))?;
            for r in rows {
                push_gid(r?, &mut group_ids);
            }
        }
        {
            let mut stmt = self.conn.prepare(
                "SELECT DISTINCT group_id FROM user_messages WHERE group_id IS NOT NULL AND (sender_pubkey = ? OR recipient_pubkey = ? OR id IN (SELECT message_id FROM message_recipients WHERE recipient_pubkey = ?) OR id IN (SELECT message_id FROM message_session_recipients WHERE recipient_pubkey = ?))",
            )?;
            let rows = stmt.query_map(
                params![&child[..], &child[..], &child[..], &child[..]],
                |row| row.get::<_, Vec<u8>>(0),
            )?;
            for r in rows {
                push_gid(r?, &mut group_ids);
            }
        }
        let mut out = Vec::new();
        for gid in &group_ids {
            let members = self.conversation_members(gid)?;
            let mut counterparties: Vec<[u8; PUBKEY_SIZE]> = members
                .iter()
                .copied()
                .filter(|m| m != child)
                .collect();
            if counterparties.is_empty() {
                let mut stmt = self.conn.prepare(
                    "SELECT sender_pubkey FROM user_messages WHERE group_id = ? UNION SELECT recipient_pubkey FROM user_messages WHERE group_id = ?",
                )?;
                let rows = stmt.query_map(params![gid, gid], |row| row.get::<_, Vec<u8>>(0))?;
                for r in rows {
                    let v = r?;
                    if v.len() == PUBKEY_SIZE {
                        let mut pk = [0u8; PUBKEY_SIZE];
                        pk.copy_from_slice(&v);
                        if pk != *child && !counterparties.contains(&pk) {
                            counterparties.push(pk);
                        }
                    }
                }
                counterparties.sort();
            }
            let (count, last): (i64, i64) = self.conn.query_row(
                "SELECT COUNT(*), COALESCE(MAX(timestamp), 0) FROM user_messages WHERE group_id = ?",
                params![gid],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;
            let has_group_row = self.group_get(gid)?.is_some();
            let kind = if has_group_row || counterparties.len() > 1 {
                "group"
            } else {
                "dm"
            }
            .to_string();
            out.push(MonitoringConversation {
                group_id: gid.clone(),
                kind,
                counterparties,
                last_activity: last as u64,
                message_count: count as u64,
            });
        }
        out.sort_by(|a, b| {
            b.last_activity
                .cmp(&a.last_activity)
                .then_with(|| a.group_id.cmp(&b.group_id))
        });
        Ok(out)
    }

    fn monitoring_records(&self, raw: &[RawMessageRow]) -> Result<Vec<MonitoringMessageRecord>> {
        let mut out = Vec::new();
        for r in raw {
            if let Some(message) = self.reconstruct_message(r)? {
                out.push(MonitoringMessageRecord { id: r.id, message });
            }
        }
        Ok(out)
    }

    /// Stored records of one group the kid belongs to (Brief S4
    /// endpoint 2), in chronological order. `before` pages
    /// backwards: only records with `id < before`. Without it,
    /// the newest `limit` records. Callers gate membership.
    pub fn monitoring_thread(
        &self,
        group_id: &[u8],
        limit: u32,
        before: Option<i64>,
    ) -> Result<Vec<MonitoringMessageRecord>> {
        self.message_sessions_init()?;
        let rows: Vec<RawMessageRow> = {
            let mut stmt = self.conn.prepare(
                "SELECT id, version, timestamp, sender_pubkey, recipient_pubkey, group_id, payload_nonce, ephemeral_pubkey, encrypted_payload, signature FROM user_messages WHERE group_id = ? AND (? IS NULL OR id < ?) ORDER BY timestamp DESC, id DESC LIMIT ?",
            )?;
            let mapped = stmt.query_map(
                params![group_id, before, before, limit as i64],
                |row| {
                    Ok(RawMessageRow {
                        id: row.get(0)?,
                        version: row.get::<_, i64>(1)? as u32,
                        timestamp: row.get::<_, i64>(2)? as u64,
                        sender: row.get(3)?,
                        recipient: row.get(4)?,
                        group_id: row.get(5)?,
                        payload_nonce: row.get(6)?,
                        ephemeral_pubkey: row.get(7)?,
                        encrypted_payload: row.get(8)?,
                        signature: row.get(9)?,
                    })
                },
            )?;
            let mut v = Vec::new();
            for r in mapped {
                v.push(r?);
            }
            v
        };
        let mut records = self.monitoring_records(&rows)?;
        records.reverse();
        Ok(records)
    }

    /// Recent stored records across all the kid's conversations
    /// (Brief S4 endpoint 3), newest first.
    pub fn monitoring_recent_messages(
        &self,
        child: &[u8; PUBKEY_SIZE],
        limit: u32,
    ) -> Result<Vec<MonitoringMessageRecord>> {
        self.sessions_init()?;
        self.message_sessions_init()?;
        let rows: Vec<RawMessageRow> = {
            let mut stmt = self.conn.prepare(
                "SELECT id, version, timestamp, sender_pubkey, recipient_pubkey, group_id, payload_nonce, ephemeral_pubkey, encrypted_payload, signature FROM user_messages WHERE sender_pubkey = ? OR recipient_pubkey = ? OR id IN (SELECT message_id FROM message_recipients WHERE recipient_pubkey = ?) OR id IN (SELECT message_id FROM message_session_recipients WHERE recipient_pubkey = ?) OR group_id IN (SELECT group_id FROM conversation_members WHERE member_pubkey = ?) ORDER BY timestamp DESC, id DESC LIMIT ?",
            )?;
            let mapped = stmt.query_map(
                params![
                    &child[..],
                    &child[..],
                    &child[..],
                    &child[..],
                    &child[..],
                    limit as i64
                ],
                |row| {
                    Ok(RawMessageRow {
                        id: row.get(0)?,
                        version: row.get::<_, i64>(1)? as u32,
                        timestamp: row.get::<_, i64>(2)? as u64,
                        sender: row.get(3)?,
                        recipient: row.get(4)?,
                        group_id: row.get(5)?,
                        payload_nonce: row.get(6)?,
                        ephemeral_pubkey: row.get(7)?,
                        encrypted_payload: row.get(8)?,
                        signature: row.get(9)?,
                    })
                },
            )?;
            let mut v = Vec::new();
            for r in mapped {
                v.push(r?);
            }
            v
        };
        self.monitoring_records(&rows)
    }

    /// Record one flag (the S3 scanner's write; also the seed
    /// seam for tests). `message_id` is the `user_messages` row
    /// id the flag jumps to.
    #[allow(clippy::too_many_arguments)]
    pub fn monitoring_flag_insert(
        &self,
        flag_id: &[u8],
        child_member: &[u8; PUBKEY_SIZE],
        group_id: Option<&[u8]>,
        message_id: i64,
        sender_member: Option<&[u8; PUBKEY_SIZE]>,
        category: &str,
        score: f64,
        created_at: u64,
    ) -> Result<()> {
        self.monitoring_flags_init()?;
        self.conn.execute(
            "INSERT INTO monitoring_flags (flag_id, child_member, group_id, message_id, sender_member, category, score, created_at, envelope_id, envelope_digest, payload) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            params![
                flag_id,
                &child_member[..],
                group_id,
                message_id,
                sender_member.map(|k| &k[..]),
                category,
                score,
                created_at as i64,
                0i64,
                &b""[..],
                &b""[..]
            ],
        )?;
        Ok(())
    }

    /// A kid's flags, newest first (Brief S4 endpoint 4).
    pub fn monitoring_flags_for_child(
        &self,
        child: &[u8; PUBKEY_SIZE],
    ) -> Result<Vec<MonitoringFlag>> {
        self.monitoring_flags_init()?;
        let mut stmt = self.conn.prepare(
            "SELECT flag_id, child_member, group_id, message_id, sender_member, category, score, created_at FROM monitoring_flags WHERE child_member = ? ORDER BY created_at DESC, flag_id ASC",
        )?;
        let rows = stmt.query_map(params![&child[..]], |row| {
            use rusqlite::types::Value;
            let flag_ref = |v: Value| -> Option<MonitoringFlagRef> {
                match v {
                    Value::Null => None,
                    Value::Integer(i) => Some(MonitoringFlagRef::Integer(i)),
                    Value::Text(t) => Some(MonitoringFlagRef::Text(t)),
                    Value::Blob(b) => Some(MonitoringFlagRef::Bytes(b)),
                    Value::Real(_) => None,
                }
            };
            Ok((
                flag_ref(row.get(0)?),
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, Option<Vec<u8>>>(2)?,
                flag_ref(row.get(3)?),
                row.get::<_, Option<Vec<u8>>>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, f64>(6)?,
                row.get::<_, i64>(7)?,
            ))
        })?;
        let mut out = Vec::new();
        for r in rows {
            let (flag_id, child_member, group_id, message_id, sender_member, category, score, created_at) = r?;
            out.push(MonitoringFlag {
                flag_id,
                child_member,
                group_id,
                message_id,
                sender_member,
                category,
                score,
                created_at: created_at as u64,
            });
        }
        Ok(out)
    }

    // -- groups (Phase C1, DESIGN.md §5) -------------------------

    /// Create the Phase C1 group tables: the group records
    /// themselves and the retired-session registry the rotation
    /// trigger writes. Every group operation calls this first,
    /// like the other lazy inits.
    pub fn groups_init(&self) -> Result<()> {
        self.conn.execute_batch(CREATE_GROUPS)?;
        match self.conn.execute_batch(ADD_GROUPS_ARCHIVED_AT) {
            Ok(()) => {}
            Err(e) if e.to_string().contains("duplicate column name") => {}
            Err(e) => return Err(e.into()),
        }
        match self.conn.execute_batch(ADD_GROUPS_IS_BULLETIN) {
            Ok(()) => {}
            Err(e) if e.to_string().contains("duplicate column name") => {}
            Err(e) => return Err(e.into()),
        }
        self.conn.execute_batch(CREATE_GROUPS_ONE_BULLETIN)?;
        self.conn.execute_batch(CREATE_GROUP_RETIRED_SESSIONS)?;
        Ok(())
    }

    /// Record a new group. Membership rows are written
    /// separately via [`Store::conversation_member_add`].
    pub fn group_create(
        &self,
        group_id: &[u8],
        name: &str,
        creator_pubkey: &[u8; PUBKEY_SIZE],
        now: u64,
    ) -> Result<()> {
        self.groups_init()?;
        self.conn.execute(
            "INSERT INTO groups (group_id, name, creator_pubkey, created_at) VALUES (?, ?, ?, ?)",
            params![group_id, name, &creator_pubkey[..], now as i64],
        )?;
        Ok(())
    }

    /// One group record, `Ok(None)` when the id is unknown.
    pub fn group_get(&self, group_id: &[u8]) -> Result<Option<GroupRecord>> {
        self.groups_init()?;
        let mut stmt = self.conn.prepare(
            "SELECT group_id, name, creator_pubkey, created_at, archived_at, is_bulletin FROM groups WHERE group_id = ?",
        )?;
        let mut rows = stmt.query(params![group_id])?;
        match rows.next()? {
            Some(row) => Ok(Some(group_from_row(row)?)),
            None => Ok(None),
        }
    }

    /// The dataset's bulletin group, `Ok(None)` until the box
    /// has created it. One per dataset (unique index).
    pub fn group_bulletin_get(&self) -> Result<Option<GroupRecord>> {
        self.groups_init()?;
        let mut stmt = self.conn.prepare(
            "SELECT group_id, name, creator_pubkey, created_at, archived_at, is_bulletin FROM groups WHERE is_bulletin = 1",
        )?;
        let mut rows = stmt.query([])?;
        match rows.next()? {
            Some(row) => Ok(Some(group_from_row(row)?)),
            None => Ok(None),
        }
    }

    /// Record the dataset's bulletin group. Only the box calls
    /// this (`api::reconcile_dataset_bulletin`); a second
    /// bulletin is refused by the unique index.
    pub fn group_create_bulletin(
        &self,
        group_id: &[u8],
        name: &str,
        creator_pubkey: &[u8; PUBKEY_SIZE],
        now: u64,
    ) -> Result<()> {
        self.groups_init()?;
        self.conn.execute(
            "INSERT INTO groups (group_id, name, creator_pubkey, created_at, is_bulletin) VALUES (?, ?, ?, ?, 1)",
            params![group_id, name, &creator_pubkey[..], now as i64],
        )?;
        Ok(())
    }

    /// All groups a member belongs to, oldest first.
    pub fn groups_for_member(
        &self,
        member_pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<Vec<GroupRecord>> {
        self.groups_init()?;
        self.sessions_init()?;
        let mut stmt = self.conn.prepare(
            "SELECT g.group_id, g.name, g.creator_pubkey, g.created_at, g.archived_at, g.is_bulletin FROM groups g JOIN conversation_members cm ON cm.group_id = g.group_id WHERE cm.member_pubkey = ? ORDER BY g.created_at ASC, g.group_id ASC",
        )?;
        let rows = stmt.query_map(params![&member_pubkey[..]], group_from_row)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// The (member, device) pairs that currently hold sender
    /// ("own") session state for a group — the existing senders
    /// a membership change forces to rotate.
    pub fn group_own_senders(
        &self,
        group_id: &[u8],
    ) -> Result<Vec<([u8; PUBKEY_SIZE], [u8; PUBKEY_SIZE])>> {
        self.sessions_init()?;
        let mut stmt = self.conn.prepare(
            "SELECT DISTINCT sender_member_pubkey, sender_device_pubkey FROM sessions WHERE group_id = ? AND direction = 'own' ORDER BY sender_member_pubkey ASC, sender_device_pubkey ASC",
        )?;
        let rows = stmt.query_map(params![group_id], |row| {
            Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
        })?;
        let mut out = Vec::new();
        for r in rows {
            let (member, device) = r?;
            if member.len() == PUBKEY_SIZE && device.len() == PUBKEY_SIZE {
                let mut m = [0u8; PUBKEY_SIZE];
                m.copy_from_slice(&member);
                let mut d = [0u8; PUBKEY_SIZE];
                d.copy_from_slice(&device);
                out.push((m, d));
            }
        }
        Ok(out)
    }

    /// Retire every sender session the store knows for a group
    /// (the rotation trigger a membership change fires, Phase
    /// C1): the session ids are recorded in
    /// `group_retired_sessions` — the submit path refuses
    /// further messages under them — and the senders' local
    /// "own" ratchet rows are deleted, so a sender sharing this
    /// store cannot encrypt under a retired session either and
    /// must start a fresh one (whose distribution is computed
    /// from the new membership). Recipients' "received" rows
    /// are untouched: history stays readable by those who held
    /// it, exactly as DESIGN.md §9 prescribes. Returns the
    /// session ids retired by this call (already-retired ids
    /// are not returned again).
    pub fn group_retire_sessions(
        &self,
        group_id: &[u8],
        now: u64,
    ) -> Result<Vec<Vec<u8>>> {
        self.groups_init()?;
        self.sessions_init()?;
        self.message_sessions_init()?;
        let mut stmt = self.conn.prepare(
            "SELECT session_id FROM sessions WHERE group_id = ?
             UNION SELECT session_id FROM group_key_shares WHERE group_id = ?
             UNION SELECT ms.session_id FROM message_sessions ms JOIN user_messages m ON m.id = ms.message_id WHERE m.group_id = ?",
        )?;
        let rows = stmt.query_map(params![group_id, group_id, group_id], |row| {
            row.get::<_, Vec<u8>>(0)
        })?;
        let mut known: Vec<Vec<u8>> = Vec::new();
        for r in rows {
            known.push(r?);
        }
        let mut retired = Vec::new();
        for session_id in &known {
            let changed = self.conn.execute(
                "INSERT OR IGNORE INTO group_retired_sessions (session_id, group_id, retired_at) VALUES (?, ?, ?)",
                params![&session_id[..], group_id, now as i64],
            )?;
            if changed > 0 {
                retired.push(session_id.clone());
            }
        }
        self.conn.execute(
            "DELETE FROM sessions WHERE group_id = ? AND direction = 'own'",
            params![group_id],
        )?;
        Ok(retired)
    }

    /// Whether a session id has been retired by a group
    /// membership change (the submit path's rotation check).
    pub fn group_session_is_retired(&self, session_id: &[u8]) -> Result<bool> {
        self.groups_init()?;
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM group_retired_sessions WHERE session_id = ?",
            params![session_id],
            |row| row.get(0),
        )?;
        Ok(count > 0)
    }

    // -- calendar events (Phase C3) ------------------------------

    /// Create the events projection tables if needed (lazy,
    /// like [`Store::groups_init`]). The projection is derived
    /// state: `gossip_envelopes` stays the source of truth.
    pub fn events_init(&self) -> Result<()> {
        self.conn.execute_batch(CREATE_EVENTS)?;
        self.conn.execute_batch(CREATE_EVENTS_META)?;
        self.conn.execute_batch(CREATE_IDX_EVENTS_START)?;
        Ok(())
    }

    /// Fold every `CONTENT_CALENDAR_EVENT` envelope stored
    /// since the last projection pass into the events table,
    /// in envelope order. Returns how many versions actually
    /// changed the projection. Called before every events
    /// read and every event verification, so envelopes that
    /// arrived via gossip are projected exactly like envelopes
    /// submitted over the API. The high-water mark lives in
    /// `events_meta`; deleting the projection tables and
    /// re-running this rebuilds the calendar from the envelope
    /// store alone.
    pub fn events_project_pending(&self) -> Result<usize> {
        self.events_init()?;
        let watermark: i64 = {
            let mut stmt = self
                .conn
                .prepare("SELECT value FROM events_meta WHERE key = 'last_envelope_id'")?;
            let mut rows = stmt.query(params![])?;
            match rows.next()? {
                Some(row) => row.get(0)?,
                None => 0,
            }
        };
        let mut stmt = self.conn.prepare(
            "SELECT id, version, content_type, schema_version, timestamp, sender, group_id, payload_nonce, ephemeral_pubkey, encrypted_payload, signature FROM gossip_envelopes WHERE content_type = ? AND id > ? ORDER BY id ASC",
        )?;
        let rows = stmt.query_map(
            params![crate::events::CONTENT_CALENDAR_EVENT as i64, watermark],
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
                ))
            },
        )?;
        let mut raw = Vec::new();
        for r in rows {
            raw.push(r?);
        }
        drop(stmt);
        let mut max_id = watermark;
        let mut applied = 0usize;
        for (id, v, ct, sv, ts, sender, gid, nonce, eph, payload, sig) in &raw {
            max_id = max_id.max(*id);
            let envelope = self.reconstruct_envelope(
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
            let Some(envelope) = envelope else {
                eprintln!(
                    "events: projection skipped envelope {id}: stored row cannot be reconstructed"
                );
                continue;
            };
            let event = match CalendarEvent::decode(envelope.payload_ciphertext.as_slice()) {
                Ok(e) => e,
                Err(e) => {
                    eprintln!(
                        "events: projection skipped envelope {id}: payload does not decode as CalendarEvent: {e}"
                    );
                    continue;
                }
            };
            let digest = location_store_compute_digest_envelope(&envelope);
            if self.event_apply_version(&event, &digest)? {
                applied += 1;
            }
        }
        if max_id > watermark {
            self.conn.execute(
                "INSERT INTO events_meta (key, value) VALUES ('last_envelope_id', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![max_id],
            )?;
        }
        Ok(applied)
    }

    /// Apply one event version to the projection under the
    /// version rule: a strictly newer `updated_at` wins; at
    /// the same `updated_at` an identical payload is a no-op
    /// and a different payload wins only when its envelope
    /// digest is greater (a deterministic tiebreak, so every
    /// box converges on the same version). Returns whether
    /// the projection changed. Does NOT run the pending
    /// projection pass — callers that need current state use
    /// [`Store::event_get`] / [`Store::events_list_range`].
    pub fn event_apply_version(
        &self,
        event: &CalendarEvent,
        envelope_digest: &[u8; GOSSIP_SEEN_DIGEST_SIZE],
    ) -> Result<bool> {
        self.events_init()?;
        if let Some(current) = self.event_row(&event.event_id)? {
            // The creator is immutable: a version naming a
            // different creator is not this event, whatever its
            // clock says (verification rejects these at ingest;
            // the projection upholds it on its own too).
            if event.created_by != current.created_by {
                let id_hex: String = event
                    .event_id
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect();
                eprintln!(
                    "events: projection ignored version of event {id_hex} naming a different creator"
                );
                return Ok(false);
            }
            if event.updated_at < current.updated_at {
                return Ok(false);
            }
            if event.updated_at == current.updated_at {
                if event.encode_to_vec() == current.payload {
                    return Ok(false);
                }
                if envelope_digest[..] <= current.envelope_digest[..] {
                    return Ok(false);
                }
            }
        }
        self.conn.execute(
            "INSERT INTO events (event_id, title, notes, location, start_unix, end_unix, timezone, all_day, rrule, created_by, created_at, updated_at, deleted, envelope_digest, payload) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(event_id) DO UPDATE SET title = excluded.title, notes = excluded.notes, location = excluded.location, start_unix = excluded.start_unix, end_unix = excluded.end_unix, timezone = excluded.timezone, all_day = excluded.all_day, rrule = excluded.rrule, updated_at = excluded.updated_at, deleted = excluded.deleted, envelope_digest = excluded.envelope_digest, payload = excluded.payload",
            params![
                &event.event_id[..],
                event.title,
                event.notes,
                event.location,
                event.start_unix,
                event.end_unix,
                event.timezone,
                event.all_day as i64,
                event.rrule,
                &event.created_by[..],
                event.created_at as i64,
                event.updated_at as i64,
                event.deleted as i64,
                &envelope_digest[..],
                event.encode_to_vec(),
            ],
        )?;
        Ok(true)
    }

    /// The projection row for one event, without running the
    /// pending projection pass.
    fn event_row(&self, event_id: &[u8]) -> Result<Option<EventRecord>> {
        self.events_init()?;
        let mut stmt = self.conn.prepare(
            "SELECT event_id, title, notes, location, start_unix, end_unix, timezone, all_day, rrule, created_by, created_at, updated_at, deleted, envelope_digest, payload FROM events WHERE event_id = ?",
        )?;
        let mut rows = stmt.query(params![event_id])?;
        match rows.next()? {
            Some(row) => Ok(Some(event_from_row(row)?)),
            None => Ok(None),
        }
    }

    /// One event's currently held version (projection brought
    /// current first), `Ok(None)` when the id is unknown.
    pub fn event_get(&self, event_id: &[u8]) -> Result<Option<EventRecord>> {
        self.events_project_pending()?;
        self.event_row(event_id)
    }

    /// Events in a range, newest version per id, ordered by
    /// start then id. Range rule: the range is half-open
    /// `[from, to)` over event starts — a one-off event is in
    /// the range when `from <= start < to`; a recurring event
    /// (non-empty RRULE) is in the range when its series start
    /// is before `to` (occurrences are not expanded in this
    /// phase, so a series that began earlier is surfaced for
    /// any range it may reach into). Tombstones are excluded
    /// unless `include_deleted` is set.
    pub fn events_list_range(
        &self,
        from: i64,
        to: i64,
        include_deleted: bool,
    ) -> Result<Vec<EventRecord>> {
        self.events_project_pending()?;
        let mut stmt = self.conn.prepare(
            "SELECT event_id, title, notes, location, start_unix, end_unix, timezone, all_day, rrule, created_by, created_at, updated_at, deleted, envelope_digest, payload FROM events WHERE (deleted = 0 OR ?1) AND ((rrule = '' AND start_unix >= ?2 AND start_unix < ?3) OR (rrule <> '' AND start_unix < ?3)) ORDER BY start_unix ASC, event_id ASC",
        )?;
        let rows = stmt.query_map(
            params![include_deleted as i64, from, to],
            event_from_row,
        )?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    // -- message reactions --------------------------------------

    /// Create the reactions projection tables if needed (lazy,
    /// like [`Store::events_init`]). The projection is derived
    /// state: `gossip_envelopes` stays the source of truth.
    pub fn reactions_init(&self) -> Result<()> {
        self.conn.execute_batch(CREATE_REACTIONS)?;
        self.conn.execute_batch(CREATE_REACTIONS_META)?;
        self.conn.execute_batch(CREATE_IDX_REACTIONS_CONTEXT)?;
        Ok(())
    }

    /// Fold every `CONTENT_MESSAGE_REACTION` envelope stored
    /// since the last projection pass into the reactions table,
    /// in envelope order. Returns how many versions actually
    /// changed the projection. Called before every reactions
    /// read and every reaction verification, so envelopes that
    /// arrived via gossip are projected exactly like envelopes
    /// submitted over the API.
    pub fn reactions_project_pending(&self) -> Result<usize> {
        self.reactions_init()?;
        let watermark: i64 = {
            let mut stmt = self
                .conn
                .prepare("SELECT value FROM reactions_meta WHERE key = 'last_envelope_id'")?;
            let mut rows = stmt.query(params![])?;
            match rows.next()? {
                Some(row) => row.get(0)?,
                None => 0,
            }
        };
        let mut stmt = self.conn.prepare(
            "SELECT id, version, content_type, schema_version, timestamp, sender, group_id, payload_nonce, ephemeral_pubkey, encrypted_payload, signature FROM gossip_envelopes WHERE content_type = ? AND id > ? ORDER BY id ASC",
        )?;
        let rows = stmt.query_map(
            params![crate::reactions::CONTENT_MESSAGE_REACTION as i64, watermark],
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
                ))
            },
        )?;
        let mut raw = Vec::new();
        for r in rows {
            raw.push(r?);
        }
        drop(stmt);
        let mut max_id = watermark;
        let mut applied = 0usize;
        for (id, v, ct, sv, ts, sender, gid, nonce, eph, payload, sig) in &raw {
            max_id = max_id.max(*id);
            let envelope = self.reconstruct_envelope(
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
            let Some(envelope) = envelope else {
                eprintln!(
                    "reactions: projection skipped envelope {id}: stored row cannot be reconstructed"
                );
                continue;
            };
            let reaction = match MessageReaction::decode(envelope.payload_ciphertext.as_slice()) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!(
                        "reactions: projection skipped envelope {id}: payload does not decode as MessageReaction: {e}"
                    );
                    continue;
                }
            };
            let digest = location_store_compute_digest_envelope(&envelope);
            if self.reaction_apply_version(&reaction, &digest)? {
                applied += 1;
            }
        }
        if max_id > watermark {
            self.conn.execute(
                "INSERT INTO reactions_meta (key, value) VALUES ('last_envelope_id', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![max_id],
            )?;
        }
        Ok(applied)
    }

    /// Apply one reaction version to the projection under the
    /// version rule: per (target_id, reacting member) a
    /// strictly newer `updated_at` wins; at the same
    /// `updated_at` an identical payload is a no-op and a
    /// different payload wins only when its envelope digest is
    /// greater (a deterministic tiebreak, so every box
    /// converges). Returns whether the projection changed.
    /// Does NOT run the pending projection pass — callers that
    /// need current state use [`Store::reaction_get`] /
    /// [`Store::reactions_for_context`].
    pub fn reaction_apply_version(
        &self,
        reaction: &MessageReaction,
        envelope_digest: &[u8; GOSSIP_SEEN_DIGEST_SIZE],
    ) -> Result<bool> {
        self.reactions_init()?;
        if reaction.actor_member_pubkey.len() != PUBKEY_SIZE {
            return Ok(false);
        }
        let mut actor = [0u8; PUBKEY_SIZE];
        actor.copy_from_slice(&reaction.actor_member_pubkey);
        if let Some(current) = self.reaction_row(&reaction.target_id, &actor)? {
            if reaction.updated_at < current.updated_at {
                return Ok(false);
            }
            if reaction.updated_at == current.updated_at {
                if reaction.encode_to_vec() == current.payload {
                    return Ok(false);
                }
                if envelope_digest[..] <= current.envelope_digest[..] {
                    return Ok(false);
                }
            }
        }
        self.conn.execute(
            "INSERT INTO reactions (target_id, actor_member_pubkey, context, emoji, removed, updated_at, envelope_digest, payload) VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(target_id, actor_member_pubkey) DO UPDATE SET context = excluded.context, emoji = excluded.emoji, removed = excluded.removed, updated_at = excluded.updated_at, envelope_digest = excluded.envelope_digest, payload = excluded.payload",
            params![
                reaction.target_id,
                &reaction.actor_member_pubkey[..],
                reaction.context,
                reaction.emoji,
                reaction.removed as i64,
                reaction.updated_at as i64,
                &envelope_digest[..],
                reaction.encode_to_vec(),
            ],
        )?;
        Ok(true)
    }

    fn reaction_row(
        &self,
        target_id: &str,
        actor_member_pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<Option<ReactionRecord>> {
        self.reactions_init()?;
        let mut stmt = self.conn.prepare(
            "SELECT target_id, context, emoji, removed, actor_member_pubkey, updated_at, envelope_digest, payload FROM reactions WHERE target_id = ? AND actor_member_pubkey = ?",
        )?;
        let mut rows = stmt.query(params![target_id, &actor_member_pubkey[..]])?;
        match rows.next()? {
            Some(row) => Ok(Some(reaction_from_row(row)?)),
            None => Ok(None),
        }
    }

    /// One (target, member) pair's currently held reaction
    /// version (projection brought current first), `Ok(None)`
    /// when no version is held.
    pub fn reaction_get(
        &self,
        target_id: &str,
        actor_member_pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<Option<ReactionRecord>> {
        self.reactions_project_pending()?;
        self.reaction_row(target_id, actor_member_pubkey)
    }

    /// Current reactions in one thread context (a DM partner
    /// member id or a group id), newest version per
    /// (target, member), ordered by target then member.
    /// Removed reactions are excluded unless `include_removed`.
    pub fn reactions_for_context(
        &self,
        context: &str,
        include_removed: bool,
    ) -> Result<Vec<ReactionRecord>> {
        self.reactions_project_pending()?;
        let mut stmt = self.conn.prepare(
            "SELECT target_id, context, emoji, removed, actor_member_pubkey, updated_at, envelope_digest, payload FROM reactions WHERE context = ? AND (removed = 0 OR ?) ORDER BY target_id ASC, actor_member_pubkey ASC",
        )?;
        let rows = stmt.query_map(params![context, include_removed as i64], reaction_from_row)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Current reactions on one target message, newest version
    /// per reacting member. Removed reactions are excluded
    /// unless `include_removed`.
    pub fn reactions_for_target(
        &self,
        target_id: &str,
        include_removed: bool,
    ) -> Result<Vec<ReactionRecord>> {
        self.reactions_project_pending()?;
        let mut stmt = self.conn.prepare(
            "SELECT target_id, context, emoji, removed, actor_member_pubkey, updated_at, envelope_digest, payload FROM reactions WHERE target_id = ? AND (removed = 0 OR ?) ORDER BY actor_member_pubkey ASC",
        )?;
        let rows = stmt.query_map(params![target_id, include_removed as i64], reaction_from_row)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    // -- member locations ---------------------------------------

    /// Create the member-locations projection tables if needed
    /// (lazy, like [`Store::reactions_init`]). The projection
    /// is derived state: `gossip_envelopes` stays the source
    /// of truth.
    pub fn locations_init(&self) -> Result<()> {
        self.conn.execute_batch(CREATE_MEMBER_LOCATIONS)?;
        self.conn.execute_batch(CREATE_MEMBER_LOCATIONS_META)?;
        Ok(())
    }

    /// Fold every `CONTENT_MEMBER_LOCATION` envelope stored
    /// since the last projection pass into the member_locations
    /// table, in envelope order. Returns how many versions
    /// actually changed the projection. Called before every
    /// locations read and every location verification, so
    /// envelopes that arrived via gossip are projected exactly
    /// like envelopes submitted over the API.
    pub fn locations_project_pending(&self) -> Result<usize> {
        self.locations_init()?;
        let watermark: i64 = {
            let mut stmt = self
                .conn
                .prepare("SELECT value FROM member_locations_meta WHERE key = 'last_envelope_id'")?;
            let mut rows = stmt.query(params![])?;
            match rows.next()? {
                Some(row) => row.get(0)?,
                None => 0,
            }
        };
        let mut stmt = self.conn.prepare(
            "SELECT id, version, content_type, schema_version, timestamp, sender, group_id, payload_nonce, ephemeral_pubkey, encrypted_payload, signature FROM gossip_envelopes WHERE content_type = ? AND id > ? ORDER BY id ASC",
        )?;
        let rows = stmt.query_map(
            params![crate::locations::CONTENT_MEMBER_LOCATION as i64, watermark],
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
                ))
            },
        )?;
        let mut raw = Vec::new();
        for r in rows {
            raw.push(r?);
        }
        drop(stmt);
        let mut max_id = watermark;
        let mut applied = 0usize;
        for (id, v, ct, sv, ts, sender, gid, nonce, eph, payload, sig) in &raw {
            max_id = max_id.max(*id);
            let envelope = self.reconstruct_envelope(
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
            let Some(envelope) = envelope else {
                eprintln!(
                    "locations: projection skipped envelope {id}: stored row cannot be reconstructed"
                );
                continue;
            };
            let location = match MemberLocation::decode(envelope.payload_ciphertext.as_slice()) {
                Ok(l) => l,
                Err(e) => {
                    eprintln!(
                        "locations: projection skipped envelope {id}: payload does not decode as MemberLocation: {e}"
                    );
                    continue;
                }
            };
            let digest = location_store_compute_digest_envelope(&envelope);
            if self.location_apply_version(&location, &digest)? {
                applied += 1;
            }
        }
        if max_id > watermark {
            self.conn.execute(
                "INSERT INTO member_locations_meta (key, value) VALUES ('last_envelope_id', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![max_id],
            )?;
        }
        Ok(applied)
    }

    /// Apply one location version to the projection under the
    /// version rule: per member a strictly newer `updated_at`
    /// wins; at the same `updated_at` an identical payload is
    /// a no-op and a different payload wins only when its
    /// envelope digest is greater (a deterministic tiebreak,
    /// so every box converges). A `sharing_off` version is
    /// held as the tombstone marker (it keeps the version
    /// clock; reads never return it), so the projection holds
    /// no location for that member. Returns whether the
    /// projection changed. Does NOT run the pending projection
    /// pass — callers that need current state use
    /// [`Store::location_get`] / [`Store::locations_list`].
    pub fn location_apply_version(
        &self,
        location: &MemberLocation,
        envelope_digest: &[u8; GOSSIP_SEEN_DIGEST_SIZE],
    ) -> Result<bool> {
        self.locations_init()?;
        if location.actor_member_pubkey.len() != PUBKEY_SIZE {
            return Ok(false);
        }
        let mut actor = [0u8; PUBKEY_SIZE];
        actor.copy_from_slice(&location.actor_member_pubkey);
        if let Some(current) = self.location_row(&actor)? {
            if location.updated_at < current.updated_at {
                return Ok(false);
            }
            if location.updated_at == current.updated_at {
                if location.encode_to_vec() == current.payload {
                    return Ok(false);
                }
                if envelope_digest[..] <= current.envelope_digest[..] {
                    return Ok(false);
                }
            }
        }
        self.conn.execute(
            "INSERT INTO member_locations (actor_member_pubkey, latitude, longitude, accuracy, sharing_off, updated_at, envelope_digest, payload) VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(actor_member_pubkey) DO UPDATE SET latitude = excluded.latitude, longitude = excluded.longitude, accuracy = excluded.accuracy, sharing_off = excluded.sharing_off, updated_at = excluded.updated_at, envelope_digest = excluded.envelope_digest, payload = excluded.payload",
            params![
                &location.actor_member_pubkey[..],
                location.latitude,
                location.longitude,
                location.accuracy,
                location.sharing_off as i64,
                location.updated_at as i64,
                &envelope_digest[..],
                location.encode_to_vec(),
            ],
        )?;
        Ok(true)
    }

    fn location_row(
        &self,
        actor_member_pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<Option<LocationRecord>> {
        self.locations_init()?;
        let mut stmt = self.conn.prepare(
            "SELECT actor_member_pubkey, latitude, longitude, accuracy, sharing_off, updated_at, envelope_digest, payload FROM member_locations WHERE actor_member_pubkey = ?",
        )?;
        let mut rows = stmt.query(params![&actor_member_pubkey[..]])?;
        match rows.next()? {
            Some(row) => Ok(Some(location_from_row(row)?)),
            None => Ok(None),
        }
    }

    /// One member's currently held location version (projection
    /// brought current first), `Ok(None)` when no version is
    /// held. A tombstone version IS returned here (with
    /// `sharing_off` set): the version rule needs its clock.
    /// Readers that want locations use [`Store::locations_list`].
    pub fn location_get(
        &self,
        actor_member_pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<Option<LocationRecord>> {
        self.locations_project_pending()?;
        self.location_row(actor_member_pubkey)
    }

    /// The current location of every member who is sharing:
    /// the newest version per member, tombstones excluded,
    /// ordered by member pubkey. Members with no record are
    /// absent, exactly like members whose newest version is a
    /// tombstone.
    pub fn locations_list(&self) -> Result<Vec<LocationRecord>> {
        self.locations_project_pending()?;
        let mut stmt = self.conn.prepare(
            "SELECT actor_member_pubkey, latitude, longitude, accuracy, sharing_off, updated_at, envelope_digest, payload FROM member_locations WHERE sharing_off = 0 ORDER BY actor_member_pubkey ASC",
        )?;
        let rows = stmt.query_map(params![], location_from_row)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    // -- blob announcements (Phase D1) ----------------------

    /// Create the blobs projection tables if needed (lazy,
    /// like [`Store::locations_init`]). The projection is
    /// derived state: `gossip_envelopes` stays the truth.
    pub fn blobs_init(&self) -> Result<()> {
        self.conn.execute_batch(CREATE_BLOBS)?;
        self.conn.execute_batch(CREATE_BLOBS_META)?;
        Ok(())
    }

    /// Fold every `CONTENT_BLOB_ANNOUNCEMENT` envelope stored
    /// since the last projection pass into the blobs table,
    /// in envelope order. Returns how many versions changed
    /// the projection. Called before every blobs read and
    /// every blob verification, so gossip arrivals project
    /// exactly like API submissions.
    pub fn blobs_project_pending(&self) -> Result<usize> {
        self.blobs_init()?;
        let watermark: i64 = {
            let mut stmt = self
                .conn
                .prepare("SELECT value FROM blobs_meta WHERE key = 'last_envelope_id'")?;
            let mut rows = stmt.query(params![])?;
            match rows.next()? {
                Some(row) => row.get(0)?,
                None => 0,
            }
        };
        let mut stmt = self.conn.prepare(
            "SELECT id, version, content_type, schema_version, timestamp, sender, group_id, payload_nonce, ephemeral_pubkey, encrypted_payload, signature FROM gossip_envelopes WHERE content_type = ? AND id > ? ORDER BY id ASC",
        )?;
        let rows = stmt.query_map(
            params![crate::blobs::CONTENT_BLOB_ANNOUNCEMENT as i64, watermark],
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
                ))
            },
        )?;
        let mut raw = Vec::new();
        for r in rows {
            raw.push(r?);
        }
        drop(stmt);
        let mut max_id = watermark;
        let mut applied = 0usize;
        for (id, v, ct, sv, ts, sender, gid, nonce, eph, payload, sig) in &raw {
            max_id = max_id.max(*id);
            let envelope = self.reconstruct_envelope(
                *id, *v as u32, *ct as u32, *sv as u32, *ts as u64, sender,
                gid.as_deref(), nonce, eph, payload, sig,
            )?;
            let Some(envelope) = envelope else {
                eprintln!("blobs: projection skipped envelope {id}: stored row cannot be reconstructed");
                continue;
            };
            let record = match BlobAnnouncement::decode(envelope.payload_ciphertext.as_slice()) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("blobs: projection skipped envelope {id}: payload does not decode as BlobAnnouncement: {e}");
                    continue;
                }
            };
            let digest = location_store_compute_digest_envelope(&envelope);
            if self.blob_apply_version(&record, &digest)? {
                applied += 1;
            }
        }
        if max_id > watermark {
            self.conn.execute(
                "INSERT INTO blobs_meta (key, value) VALUES ('last_envelope_id', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![max_id],
            )?;
        }
        Ok(applied)
    }

    /// Apply one blob version under the version rule: per
    /// blob id a strictly newer `updated_at` wins; at the
    /// same clock an identical payload is a no-op and a
    /// different payload wins only on greater envelope
    /// digest (deterministic convergence). The sender is
    /// immutable. Returns whether the projection changed.
    pub fn blob_apply_version(
        &self,
        record: &BlobAnnouncement,
        envelope_digest: &[u8; GOSSIP_SEEN_DIGEST_SIZE],
    ) -> Result<bool> {
        self.blobs_init()?;
        if record.blob_id.len() != crate::blobs::BLOB_ID_SIZE {
            return Ok(false);
        }
        if let Some(current) = self.blob_row(&record.blob_id)? {
            if current.sender_member_pubkey != record.sender_member_pubkey {
                eprintln!("blobs: projection ignored version naming a different sender");
                return Ok(false);
            }
            if record.updated_at < current.updated_at {
                return Ok(false);
            }
            if record.updated_at == current.updated_at {
                if record.encode_to_vec() == current.payload {
                    return Ok(false);
                }
                if envelope_digest[..] <= current.envelope_digest[..] {
                    return Ok(false);
                }
            }
        }
        self.conn.execute(
            "INSERT INTO blobs (blob_id, size, kind, filename, sender_member_pubkey, sender_device_pubkey, group_id, session_id, created_at, updated_at, deleted, envelope_digest, payload) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(blob_id) DO UPDATE SET size = excluded.size, kind = excluded.kind, filename = excluded.filename, sender_device_pubkey = excluded.sender_device_pubkey, group_id = excluded.group_id, session_id = excluded.session_id, updated_at = excluded.updated_at, deleted = excluded.deleted, envelope_digest = excluded.envelope_digest, payload = excluded.payload",
            params![
                &record.blob_id[..],
                record.size as i64,
                record.kind,
                record.filename,
                &record.sender_member_pubkey[..],
                &record.sender_device_pubkey[..],
                &record.group_id[..],
                &record.session_id[..],
                record.created_at as i64,
                record.updated_at as i64,
                record.deleted as i64,
                &envelope_digest[..],
                record.encode_to_vec(),
            ],
        )?;
        Ok(true)
    }

    fn blob_row(&self, blob_id: &[u8]) -> Result<Option<BlobRecord>> {
        self.blobs_init()?;
        let mut stmt = self.conn.prepare(
            "SELECT blob_id, size, kind, filename, sender_member_pubkey, sender_device_pubkey, group_id, session_id, created_at, updated_at, deleted, envelope_digest, payload FROM blobs WHERE blob_id = ?",
        )?;
        let mut rows = stmt.query(params![blob_id])?;
        match rows.next()? {
            Some(row) => Ok(Some(blob_from_row(row)?)),
            None => Ok(None),
        }
    }

    /// One blob's held announcement version (projection
    /// brought current first), `Ok(None)` when unknown. A
    /// tombstone IS returned (with `deleted` set).
    pub fn blob_get(&self, blob_id: &[u8]) -> Result<Option<BlobRecord>> {
        self.blobs_project_pending()?;
        self.blob_row(blob_id)
    }

    /// All held blob announcements, ordered by blob id.
    /// Tombstones are excluded unless `include_deleted`.
    pub fn blobs_list(&self, include_deleted: bool) -> Result<Vec<BlobRecord>> {
        self.blobs_project_pending()?;
        let mut stmt = self.conn.prepare(
            "SELECT blob_id, size, kind, filename, sender_member_pubkey, sender_device_pubkey, group_id, session_id, created_at, updated_at, deleted, envelope_digest, payload FROM blobs WHERE (deleted = 0 OR ?) ORDER BY blob_id ASC",
        )?;
        let rows = stmt.query_map(params![include_deleted as i64], blob_from_row)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    // -- watch library items + progress --------------------

    pub fn watch_init(&self) -> Result<()> {
        self.conn.execute_batch(CREATE_WATCH_ITEMS)?;
        self.conn.execute_batch(CREATE_WATCH_ITEMS_META)?;
        self.conn.execute_batch(CREATE_WATCH_PROGRESS)?;
        self.conn.execute_batch(CREATE_WATCH_PROGRESS_META)?;
        Ok(())
    }

    fn watch_project_generic(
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
            let Some(envelope) = envelope else { eprintln!("watch: projection skipped envelope {id}: cannot reconstruct"); continue; };
            let digest = location_store_compute_digest_envelope(&envelope);
            if apply(&envelope.payload_ciphertext, &digest)? { applied += 1; }
        }
        if max_id > watermark {
            self.conn.execute(&format!("INSERT INTO {meta_table} (key, value) VALUES ('last_envelope_id', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value"), params![max_id])?;
        }
        Ok(applied)
    }

    pub fn watch_items_project_pending(&self) -> Result<usize> {
        self.watch_init()?;
        self.watch_project_generic(crate::watch::CONTENT_WATCH_LIBRARY_ITEM, "watch_items_meta", &|payload, digest| {
            let record = match WatchLibraryItem::decode(payload) { Ok(r) => r, Err(e) => { eprintln!("watch: projection skipped: {e}"); return Ok(false); } };
            self.watch_item_apply_version(&record, digest)
        })
    }

    pub fn watch_progress_project_pending(&self) -> Result<usize> {
        self.watch_init()?;
        self.watch_project_generic(crate::watch::CONTENT_WATCH_PROGRESS, "watch_progress_meta", &|payload, digest| {
            let record = match WatchProgress::decode(payload) { Ok(r) => r, Err(e) => { eprintln!("watch: projection skipped: {e}"); return Ok(false); } };
            self.watch_progress_apply_version(&record, digest)
        })
    }

    pub fn watch_item_apply_version(&self, record: &WatchLibraryItem, envelope_digest: &[u8; GOSSIP_SEEN_DIGEST_SIZE]) -> Result<bool> {
        self.watch_init()?;
        if record.item_id.len() != 16 { return Ok(false); }
        if let Some(current) = self.watch_item_row(&record.item_id)? {
            if record.updated_at < current.updated_at { return Ok(false); }
            if record.updated_at == current.updated_at {
                if record.encode_to_vec() == current.payload { return Ok(false); }
                if envelope_digest[..] <= current.envelope_digest[..] { return Ok(false); }
            }
        }
        self.conn.execute(
            "INSERT INTO watch_items (item_id, title, kind, show_title, season, episode, runtime_seconds, media_blob_id, poster_blob_id, format, added_by_member_pubkey, added_by_device_pubkey, created_at, updated_at, deleted, envelope_digest, payload) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(item_id) DO UPDATE SET title=excluded.title, kind=excluded.kind, show_title=excluded.show_title, season=excluded.season, episode=excluded.episode, runtime_seconds=excluded.runtime_seconds, media_blob_id=excluded.media_blob_id, poster_blob_id=excluded.poster_blob_id, format=excluded.format, updated_at=excluded.updated_at, deleted=excluded.deleted, envelope_digest=excluded.envelope_digest, payload=excluded.payload",
            params![&record.item_id[..], record.title, record.kind, record.show_title, record.season as i64, record.episode as i64, record.runtime_seconds as i64, &record.media_blob_id[..], &record.poster_blob_id[..], record.format, &record.added_by_member_pubkey[..], &record.added_by_device_pubkey[..], record.created_at as i64, record.updated_at as i64, record.deleted as i64, &envelope_digest[..], record.encode_to_vec()],
        )?;
        Ok(true)
    }

    fn watch_item_row(&self, item_id: &[u8]) -> Result<Option<WatchItemRecord>> {
        self.watch_init()?;
        let mut stmt = self.conn.prepare("SELECT item_id, title, kind, show_title, season, episode, runtime_seconds, media_blob_id, poster_blob_id, format, added_by_member_pubkey, added_by_device_pubkey, created_at, updated_at, deleted, envelope_digest, payload FROM watch_items WHERE item_id = ?")?;
        let mut rows = stmt.query(params![item_id])?;
        match rows.next()? { Some(row) => Ok(Some(watch_item_from_row(row)?)), None => Ok(None) }
    }

    pub fn watch_item_get(&self, item_id: &[u8]) -> Result<Option<WatchItemRecord>> {
        self.watch_items_project_pending()?;
        self.watch_item_row(item_id)
    }

    pub fn watch_items_list(&self, include_deleted: bool) -> Result<Vec<WatchItemRecord>> {
        self.watch_items_project_pending()?;
        let mut stmt = self.conn.prepare("SELECT item_id, title, kind, show_title, season, episode, runtime_seconds, media_blob_id, poster_blob_id, format, added_by_member_pubkey, added_by_device_pubkey, created_at, updated_at, deleted, envelope_digest, payload FROM watch_items WHERE (deleted = 0 OR ?) ORDER BY created_at ASC, item_id ASC")?;
        let rows = stmt.query_map(params![include_deleted as i64], watch_item_from_row)?;
        let mut out = Vec::new();
        for r in rows { out.push(r?); }
        Ok(out)
    }

      /// The live (non-tombstoned) item whose media or poster is `blob_id`.
    pub fn watch_item_by_blob(&self, blob_id: &[u8]) -> Result<Option<WatchItemRecord>> {
        Ok(self.watch_items_list(false)?.into_iter().find(|i| i.media_blob_id == blob_id || i.poster_blob_id == blob_id))
    }

    /// Resolve a live watch item by `item_id` bytes or, when
    /// `id` is 32 bytes, by media/poster blob id.
    pub fn watch_item_resolve(&self, id: &[u8]) -> Result<Option<WatchItemRecord>> {
        self.watch_items_project_pending()?;
        if let Some(row) = self.watch_item_row(id)? {
            if !row.deleted {
                return Ok(Some(row));
            }
            return Ok(None);
        }
        if id.len() == 32 {
            if let Some(row) = self.watch_item_by_blob(id)? {
                return Ok(Some(row));
            }
        }
        Ok(None)
    }

    pub fn watch_progress_apply_version(&self, record: &WatchProgress, envelope_digest: &[u8; GOSSIP_SEEN_DIGEST_SIZE]) -> Result<bool> {
        self.watch_init()?;
        if record.item_id.len() != 16 || record.actor_member_pubkey.len() != PUBKEY_SIZE { return Ok(false); }
        if let Some(current) = self.watch_progress_row(&record.actor_member_pubkey, &record.item_id)? {
            if record.updated_at < current.updated_at { return Ok(false); }
            if record.updated_at == current.updated_at {
                if record.encode_to_vec() == current.payload { return Ok(false); }
                if envelope_digest[..] <= current.envelope_digest[..] { return Ok(false); }
            }
        }
        self.conn.execute(
            "INSERT INTO watch_progress (actor_member_pubkey, item_id, position_seconds, watched, updated_at, actor_device_pubkey, envelope_digest, payload) VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(actor_member_pubkey, item_id) DO UPDATE SET position_seconds=excluded.position_seconds, watched=excluded.watched, updated_at=excluded.updated_at, actor_device_pubkey=excluded.actor_device_pubkey, envelope_digest=excluded.envelope_digest, payload=excluded.payload",
            params![&record.actor_member_pubkey[..], &record.item_id[..], record.position_seconds as i64, record.watched as i64, record.updated_at as i64, &record.actor_device_pubkey[..], &envelope_digest[..], record.encode_to_vec()],
        )?;
        Ok(true)
    }

    fn watch_progress_row(&self, member: &[u8], item_id: &[u8]) -> Result<Option<WatchProgressRecord>> {
        self.watch_init()?;
        let mut stmt = self.conn.prepare("SELECT actor_member_pubkey, item_id, position_seconds, watched, updated_at, actor_device_pubkey, envelope_digest, payload FROM watch_progress WHERE actor_member_pubkey = ? AND item_id = ?")?;
        let mut rows = stmt.query(params![member, item_id])?;
        match rows.next()? { Some(row) => Ok(Some(watch_progress_from_row(row)?)), None => Ok(None) }
    }

    pub fn watch_progress_get(&self, member: &[u8], item_id: &[u8]) -> Result<Option<WatchProgressRecord>> {
        self.watch_progress_project_pending()?;
        self.watch_progress_row(member, item_id)
    }

    /// Only `member`'s own progress rows, ordered by item id.
    pub fn watch_progress_for_member(&self, member: &[u8]) -> Result<Vec<WatchProgressRecord>> {
        self.watch_progress_project_pending()?;
        let mut stmt = self.conn.prepare("SELECT actor_member_pubkey, item_id, position_seconds, watched, updated_at, actor_device_pubkey, envelope_digest, payload FROM watch_progress WHERE actor_member_pubkey = ? ORDER BY item_id ASC")?;
        let rows = stmt.query_map(params![member], watch_progress_from_row)?;
        let mut out = Vec::new();
        for r in rows { out.push(r?); }
        Ok(out)
    }

    // -- call signals (Calls C1) ---------------------------

    pub fn call_signals_init(&self) -> Result<()> {
        self.conn.execute_batch(CREATE_CALL_SIGNALS)?;
        self.conn.execute_batch(CREATE_CALL_SIGNALS_META)?;
        self.conn.execute_batch(CREATE_IDX_CALL_SIGNALS_TO)?;
        Ok(())
    }

    /// Fold every held call-signal envelope not yet projected
    /// into `call_signals`, in envelope order. Append-only: a
    /// re-projected envelope is never duplicated (guarded by
    /// envelope digest). Rows past the retention horizon (by
    /// the newest projected `created_at`) are pruned here, so
    /// the table holds no call history.
    pub fn call_signals_project_pending(&self) -> Result<usize> {
        self.call_signals_init()?;
        let watermark: i64 = {
            let mut stmt = self
                .conn
                .prepare("SELECT value FROM call_signals_meta WHERE key = 'last_envelope_id'")?;
            let mut rows = stmt.query(params![])?;
            match rows.next()? {
                Some(row) => row.get(0)?,
                None => 0,
            }
        };
        let mut stmt = self.conn.prepare(
            "SELECT id, version, content_type, schema_version, timestamp, sender, group_id, payload_nonce, ephemeral_pubkey, encrypted_payload, signature FROM gossip_envelopes WHERE content_type = ? AND id > ? ORDER BY id ASC",
        )?;
        let rows = stmt.query_map(
            params![crate::calls::CONTENT_CALL_SIGNAL as i64, watermark],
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
                ))
            },
        )?;
        let mut raw = Vec::new();
        for r in rows {
            raw.push(r?);
        }
        drop(stmt);
        let mut max_id = watermark;
        let mut applied = 0usize;
        let mut newest: u64 = 0;
        for (id, v, ct, sv, ts, sender, gid, nonce, eph, payload, sig) in &raw {
            max_id = max_id.max(*id);
            let envelope = self.reconstruct_envelope(
                *id, *v as u32, *ct as u32, *sv as u32, *ts as u64, sender,
                gid.as_deref(), nonce, eph, payload, sig,
            )?;
            let Some(envelope) = envelope else {
                eprintln!("calls: projection skipped envelope {id}: cannot reconstruct");
                continue;
            };
            let digest = location_store_compute_digest_envelope(&envelope);
            let record = match CallSignal::decode(envelope.payload_ciphertext.as_slice()) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("calls: projection skipped envelope {id}: {e}");
                    continue;
                }
            };
            newest = newest.max(record.created_at);
            let exists: bool = {
                let mut stmt = self
                    .conn
                    .prepare("SELECT 1 FROM call_signals WHERE envelope_digest = ? LIMIT 1")?;
                let mut rows = stmt.query(params![&digest[..]])?;
                rows.next()?.is_some()
            };
            if exists {
                continue;
            }
            self.conn.execute(
                "INSERT INTO call_signals (call_id, kind, from_member_pubkey, from_device_pubkey, to_member_pubkey, to_device_pubkey, media_fingerprint, payload, created_at, envelope_digest, payload_bytes) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                params![
                    &record.call_id[..],
                    record.kind,
                    &record.from_member_pubkey[..],
                    &record.from_device_pubkey[..],
                    &record.to_member_pubkey[..],
                    &record.to_device_pubkey[..],
                    record.media_fingerprint,
                    record.payload,
                    record.created_at as i64,
                    &digest[..],
                    envelope.payload_ciphertext
                ],
            )?;
            applied += 1;
        }
        if max_id > watermark {
            self.conn.execute(
                "INSERT INTO call_signals_meta (key, value) VALUES ('last_envelope_id', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![max_id],
            )?;
        }
        if newest > 0 {
            let cutoff = newest.saturating_sub(crate::calls::CALL_SIGNAL_RETENTION_SECONDS) as i64;
            self.conn.execute(
                "DELETE FROM call_signals WHERE created_at < ?",
                params![cutoff],
            )?;
        }
        Ok(applied)
    }

    /// Signals addressed to `to_device` (and member
    /// `to_member`) with `created_at > since`, oldest first.
    /// A member only ever receives their own signals: the API
    /// layer passes the authenticated member and their own
    /// trusted devices.
    pub fn call_signals_for_device(
        &self,
        to_member: &[u8],
        to_device: &[u8],
        since: u64,
    ) -> Result<Vec<CallSignalRecord>> {
        self.call_signals_project_pending()?;
        let mut stmt = self.conn.prepare(
            "SELECT call_id, kind, from_member_pubkey, from_device_pubkey, to_member_pubkey, to_device_pubkey, media_fingerprint, payload, created_at, envelope_digest, payload_bytes FROM call_signals WHERE to_member_pubkey = ? AND to_device_pubkey = ? AND created_at > ? ORDER BY created_at ASC, id ASC",
        )?;
        let rows = stmt.query_map(
            params![to_member, to_device, since as i64],
            call_signal_from_row,
        )?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    // -- missed-call notes --------------------------------

    pub fn missed_notes_init(&self) -> Result<()> {
        self.conn.execute_batch(CREATE_MISSED_NOTES)?;
        self.conn.execute_batch(CREATE_MISSED_NOTES_META)?;
        self.conn.execute_batch(CREATE_IDX_MISSED_NOTES_CALLEE)?;
        Ok(())
    }

    /// Fold every held missed-note envelope not yet projected
    /// into `missed_notes`, in envelope order. Append-only: a
    /// re-projected envelope is never duplicated (guarded by
    /// envelope digest). Notes are sticky — no pruning.
    pub fn missed_notes_project_pending(&self) -> Result<usize> {
        self.missed_notes_init()?;
        let watermark: i64 = {
            let mut stmt = self
                .conn
                .prepare("SELECT value FROM missed_notes_meta WHERE key = 'last_envelope_id'")?;
            let mut rows = stmt.query(params![])?;
            match rows.next()? {
                Some(row) => row.get(0)?,
                None => 0,
            }
        };
        let mut stmt = self.conn.prepare(
            "SELECT id, version, content_type, schema_version, timestamp, sender, group_id, payload_nonce, ephemeral_pubkey, encrypted_payload, signature FROM gossip_envelopes WHERE content_type = ? AND id > ? ORDER BY id ASC",
        )?;
        let rows = stmt.query_map(
            params![crate::missed::CONTENT_MISSED_CALL_NOTE as i64, watermark],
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
                ))
            },
        )?;
        let mut raw = Vec::new();
        for r in rows {
            raw.push(r?);
        }
        drop(stmt);
        let mut max_id = watermark;
        let mut applied = 0usize;
        for (id, v, ct, sv, ts, sender, gid, nonce, eph, payload, sig) in &raw {
            max_id = max_id.max(*id);
            let envelope = self.reconstruct_envelope(
                *id, *v as u32, *ct as u32, *sv as u32, *ts as u64, sender,
                gid.as_deref(), nonce, eph, payload, sig,
            )?;
            let Some(envelope) = envelope else {
                eprintln!("missed: projection skipped envelope {id}: cannot reconstruct");
                continue;
            };
            let digest = location_store_compute_digest_envelope(&envelope);
            let record = match MissedCallNote::decode(envelope.payload_ciphertext.as_slice()) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("missed: projection skipped envelope {id}: {e}");
                    continue;
                }
            };
            let exists: bool = {
                let mut stmt = self
                    .conn
                    .prepare("SELECT 1 FROM missed_notes WHERE envelope_digest = ? LIMIT 1")?;
                let mut rows = stmt.query(params![&digest[..]])?;
                rows.next()?.is_some()
            };
            if exists {
                continue;
            }
            self.conn.execute(
                "INSERT INTO missed_notes (call_id, caller_member_pubkey, caller_device_pubkey, callee_member_pubkey, created_at, voice_blob_id, voice_duration_seconds, voice_format, envelope_digest, payload_bytes) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                params![
                    &record.call_id[..],
                    &record.caller_member_pubkey[..],
                    &record.caller_device_pubkey[..],
                    &record.callee_member_pubkey[..],
                    record.created_at as i64,
                    &record.voice_blob_id[..],
                    record.voice_duration_seconds as i64,
                    record.voice_format,
                    &digest[..],
                    envelope.payload_ciphertext
                ],
            )?;
            applied += 1;
        }
        if max_id > watermark {
            self.conn.execute(
                "INSERT INTO missed_notes_meta (key, value) VALUES ('last_envelope_id', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![max_id],
            )?;
        }
        Ok(applied)
    }

    /// Notes addressed to `callee` with `created_at > since`,
    /// newest first. A member only ever receives their own
    /// notes: the API layer passes the authenticated member.
    pub fn missed_notes_for_callee(
        &self,
        callee: &[u8],
        since: u64,
    ) -> Result<Vec<MissedNoteRecord>> {
        self.missed_notes_project_pending()?;
        let mut stmt = self.conn.prepare(
            "SELECT call_id, caller_member_pubkey, caller_device_pubkey, callee_member_pubkey, created_at, voice_blob_id, voice_duration_seconds, voice_format, envelope_digest, payload_bytes FROM missed_notes WHERE callee_member_pubkey = ? AND created_at > ? ORDER BY created_at DESC, id DESC",
        )?;
        let rows = stmt.query_map(params![callee, since as i64], missed_note_from_row)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Whether any missed note references `voice_blob_id`
    /// (pending envelopes are projected first, as in
    /// [`Self::missed_notes_for_callee`]). Callers deciding
    /// blob-byte reclamation fail closed on `Err`.
    pub fn missed_notes_any_voice_blob(&self, voice_blob_id: &[u8]) -> Result<bool> {
        self.missed_notes_project_pending()?;
        let mut stmt = self.conn.prepare(
            "SELECT 1 FROM missed_notes WHERE voice_blob_id = ? LIMIT 1",
        )?;
        let mut rows = stmt.query(params![voice_blob_id])?;
        Ok(rows.next()?.is_some())
    }

    // -- games: records and match chat ----------------------

    pub fn games_init(&self) -> Result<()> {
        self.conn.execute_batch(CREATE_GAME_RECORDS)?;
        self.conn.execute_batch(CREATE_GAME_RECORDS_META)?;
        self.conn.execute_batch(CREATE_IDX_GAME_RECORDS_GAME)?;
        self.conn.execute_batch(CREATE_GAME_CHATS)?;
        self.conn.execute_batch(CREATE_GAME_CHATS_META)?;
        self.conn.execute_batch(CREATE_IDX_GAME_CHATS_GAME)?;
        Ok(())
    }

    pub fn game_records_project_pending(&self) -> Result<usize> {
        self.games_init()?;
        self.watch_project_generic(crate::games::CONTENT_GAME_RECORD, "game_records_meta", &|payload, digest| {
            let record = match GameRecord::decode(payload) { Ok(r) => r, Err(e) => { eprintln!("games: projection skipped: {e}"); return Ok(false); } };
            self.game_record_apply(&record, digest)
        })
    }

    pub fn game_chats_project_pending(&self) -> Result<usize> {
        self.games_init()?;
        self.watch_project_generic(crate::games::CONTENT_GAME_CHAT, "game_chats_meta", &|payload, digest| {
            let record = match GameChat::decode(payload) { Ok(r) => r, Err(e) => { eprintln!("games: projection skipped: {e}"); return Ok(false); } };
            self.game_chat_apply(&record, digest)
        })
    }

    pub fn game_record_apply(&self, record: &GameRecord, envelope_digest: &[u8; GOSSIP_SEEN_DIGEST_SIZE]) -> Result<bool> {
        self.games_init()?;
        if record.game_id.len() != crate::games::GAME_ID_SIZE { return Ok(false); }
        if record.players.iter().any(|p| p.len() != PUBKEY_SIZE) { return Ok(false); }
        let exists: bool = {
            let mut stmt = self.conn.prepare("SELECT 1 FROM game_records WHERE envelope_digest = ? LIMIT 1")?;
            let mut rows = stmt.query(params![&envelope_digest[..]])?;
            rows.next()?.is_some()
        };
        if exists { return Ok(false); }
        let mut players_blob = Vec::with_capacity(record.players.len() * PUBKEY_SIZE);
        for p in &record.players { players_blob.extend_from_slice(p); }
        self.conn.execute(
            "INSERT INTO game_records (game_id, seq, kind, game_kind, actor_member_pubkey, actor_device_pubkey, players, payload, created_at, envelope_digest, payload_bytes) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            params![&record.game_id[..], record.seq as i64, record.kind, record.game_kind, &record.actor_member_pubkey[..], &record.actor_device_pubkey[..], &players_blob[..], &record.payload[..], record.created_at as i64, &envelope_digest[..], record.encode_to_vec()],
        )?;
        Ok(true)
    }

    pub fn game_chat_apply(&self, record: &GameChat, envelope_digest: &[u8; GOSSIP_SEEN_DIGEST_SIZE]) -> Result<bool> {
        self.games_init()?;
        if record.game_id.len() != crate::games::GAME_ID_SIZE || record.chat_id.len() != crate::games::CHAT_ID_SIZE { return Ok(false); }
        let exists: bool = {
            let mut stmt = self.conn.prepare("SELECT 1 FROM game_chats WHERE envelope_digest = ? LIMIT 1")?;
            let mut rows = stmt.query(params![&envelope_digest[..]])?;
            rows.next()?.is_some()
        };
        if exists { return Ok(false); }
        self.conn.execute(
            "INSERT INTO game_chats (game_id, chat_id, text, created_at, actor_member_pubkey, actor_device_pubkey, envelope_digest, payload) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            params![&record.game_id[..], &record.chat_id[..], record.text, record.created_at as i64, &record.actor_member_pubkey[..], &record.actor_device_pubkey[..], &envelope_digest[..], record.encode_to_vec()],
        )?;
        Ok(true)
    }

    /// Every game record held, grouped by game and ordered
    /// by seq — the tables in the game room. Games are the
    /// family's business: any member may read the whole set.
    pub fn game_records_all(&self) -> Result<Vec<GameRecordRow>> {
        self.game_records_project_pending()?;
        let mut stmt = self.conn.prepare(
            "SELECT game_id, seq, kind, game_kind, actor_member_pubkey, actor_device_pubkey, players, payload, created_at, envelope_digest, payload_bytes FROM game_records ORDER BY game_id ASC, seq ASC",
        )?;
        let rows = stmt.query_map(params![], game_record_from_row)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// The setout row of one game, if the game is set out.
    pub fn game_setout(&self, game_id: &[u8]) -> Result<Option<GameRecordRow>> {
        self.game_records_project_pending()?;
        let mut stmt = self.conn.prepare(
            "SELECT game_id, seq, kind, game_kind, actor_member_pubkey, actor_device_pubkey, players, payload, created_at, envelope_digest, payload_bytes FROM game_records WHERE game_id = ? AND seq = 0",
        )?;
        let mut rows = stmt.query(params![game_id])?;
        match rows.next()? {
            Some(row) => Ok(Some(game_record_from_row(row)?)),
            None => Ok(None),
        }
    }

    /// How many records the chain for `game_id` currently
    /// holds — the next record's seq.
    pub fn game_chain_len(&self, game_id: &[u8]) -> Result<u64> {
        self.game_records_project_pending()?;
        let mut stmt = self.conn.prepare("SELECT COUNT(*) FROM game_records WHERE game_id = ?")?;
        let mut rows = stmt.query(params![game_id])?;
        match rows.next()? {
            Some(row) => Ok(row.get::<_, i64>(0)? as u64),
            None => Ok(0),
        }
    }

    /// Chat lines for one game with `created_at > since`,
    /// oldest first.
    pub fn game_chats_for_game(&self, game_id: &[u8], since: u64) -> Result<Vec<GameChatRow>> {
        self.game_chats_project_pending()?;
        let mut stmt = self.conn.prepare(
            "SELECT game_id, chat_id, text, created_at, actor_member_pubkey, actor_device_pubkey, envelope_digest, payload FROM game_chats WHERE game_id = ? AND created_at > ? ORDER BY created_at ASC, chat_id ASC",
        )?;
        let rows = stmt.query_map(params![game_id, since as i64], game_chat_from_row)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    // -- photo comments -----------------------------------------

    pub fn photo_comments_init(&self) -> Result<()> {
        self.conn.execute_batch(CREATE_PHOTO_COMMENTS)?;
        self.conn.execute_batch(CREATE_PHOTO_COMMENTS_META)?;
        self.conn.execute_batch(CREATE_IDX_PHOTO_COMMENTS)?;
        Ok(())
    }

    pub fn photo_comments_project_pending(&self) -> Result<usize> {
        self.photo_comments_init()?;
        let watermark: i64 = {
            let mut stmt = self
                .conn
                .prepare("SELECT value FROM photo_comments_meta WHERE key = 'last_envelope_id'")?;
            let mut rows = stmt.query(params![])?;
            match rows.next()? {
                Some(row) => row.get(0)?,
                None => 0,
            }
        };
        let mut stmt = self.conn.prepare(
            "SELECT id, version, content_type, schema_version, timestamp, sender, group_id, payload_nonce, ephemeral_pubkey, encrypted_payload, signature FROM gossip_envelopes WHERE content_type = ? AND id > ? ORDER BY id ASC",
        )?;
        let rows = stmt.query_map(
            params![crate::photocomments::CONTENT_PHOTO_COMMENT as i64, watermark],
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
                ))
            },
        )?;
        let mut raw = Vec::new();
        for r in rows {
            raw.push(r?);
        }
        drop(stmt);
        let mut max_id = watermark;
        let mut applied = 0usize;
        for (id, v, ct, sv, ts, sender, gid, nonce, eph, payload, sig) in &raw {
            max_id = max_id.max(*id);
            let envelope = self.reconstruct_envelope(
                *id, *v as u32, *ct as u32, *sv as u32, *ts as u64, sender, gid.as_deref(), nonce,
                eph, payload, sig,
            )?;
            let Some(envelope) = envelope else {
                eprintln!("photo_comments: projection skipped envelope {id}: cannot reconstruct");
                continue;
            };
            let record = match crate::photocomments::parse_photo_comment_payload(
                &envelope.payload_ciphertext,
            ) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("photo_comments: projection skipped envelope {id}: {e}");
                    continue;
                }
            };
            let digest = location_store_compute_digest_envelope(&envelope);
            if self.photo_comment_apply(&record, *id, &digest)? {
                applied += 1;
            }
        }
        if max_id > watermark {
            self.conn.execute(
                "INSERT INTO photo_comments_meta (key, value) VALUES ('last_envelope_id', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![max_id],
            )?;
        }
        Ok(applied)
    }

    fn photo_comment_apply(
        &self,
        record: &crate::photocomments::PhotoCommentRecord,
        envelope_id: i64,
        envelope_digest: &[u8; GOSSIP_SEEN_DIGEST_SIZE],
    ) -> Result<bool> {
        self.photo_comments_init()?;
        let exists: bool = {
            let mut stmt = self
                .conn
                .prepare("SELECT 1 FROM photo_comments WHERE envelope_digest = ? LIMIT 1")?;
            let mut rows = stmt.query(params![&envelope_digest[..]])?;
            rows.next()?.is_some()
        };
        if exists {
            return Ok(false);
        }
        self.conn.execute(
            "INSERT INTO photo_comments (photo_blob_id, comment_id, text, created_at, actor_member_pubkey, actor_device_pubkey, envelope_id, envelope_digest, payload) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            params![
                &record.photo_blob_id[..],
                &record.comment_id[..],
                record.text,
                record.created_at as i64,
                &record.actor_member_pubkey[..],
                &record.actor_device_pubkey[..],
                envelope_id,
                &envelope_digest[..],
                crate::photocomments::photo_comment_payload_json(record),
            ],
        )?;
        Ok(true)
    }

    pub fn photo_comments_for_blob(&self, photo_id: &[u8; 32], since: u64) -> Result<Vec<PhotoCommentRow>> {
        self.photo_comments_project_pending()?;
        let mut stmt = self.conn.prepare(
            "SELECT photo_blob_id, comment_id, text, created_at, actor_member_pubkey, actor_device_pubkey, envelope_id, envelope_digest, payload FROM photo_comments WHERE photo_blob_id = ? AND created_at > ? ORDER BY envelope_id ASC",
        )?;
        let rows = stmt.query_map(params![&photo_id[..], since as i64], |row| {
            let mut digest = [0u8; GOSSIP_SEEN_DIGEST_SIZE];
            let blob: Vec<u8> = row.get(7)?;
            digest.copy_from_slice(&blob);
            Ok(PhotoCommentRow {
                photo_blob_id: row.get(0)?,
                comment_id: row.get(1)?,
                text: row.get(2)?,
                created_at: row.get::<_, i64>(3)? as u64,
                actor_member_pubkey: row.get(4)?,
                actor_device_pubkey: row.get(5)?,
                envelope_id: row.get(6)?,
                envelope_digest: digest,
                payload: row.get(8)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn photo_posts_init(&self) -> Result<()> {
        self.conn.execute_batch(CREATE_PHOTO_POSTS)?;
        self.conn.execute_batch(CREATE_PHOTO_POSTS_META)?;
        Ok(())
    }

    pub fn photo_posts_project_pending(&self) -> Result<usize> {
        self.photo_posts_init()?;
        let watermark: i64 = {
            let mut stmt = self
                .conn
                .prepare("SELECT value FROM photo_posts_meta WHERE key = 'last_envelope_id'")?;
            let mut rows = stmt.query(params![])?;
            match rows.next()? {
                Some(row) => row.get(0)?,
                None => 0,
            }
        };
        let mut stmt = self.conn.prepare(
            "SELECT id, version, content_type, schema_version, timestamp, sender, group_id, payload_nonce, ephemeral_pubkey, encrypted_payload, signature FROM gossip_envelopes WHERE content_type = ? AND id > ? ORDER BY id ASC",
        )?;
        let rows = stmt.query_map(
            params![crate::photoposts::CONTENT_PHOTO_POST as i64, watermark],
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
                ))
            },
        )?;
        let mut raw = Vec::new();
        for r in rows {
            raw.push(r?);
        }
        drop(stmt);
        let mut max_id = watermark;
        let mut applied = 0usize;
        for (id, v, ct, sv, ts, sender, gid, nonce, eph, payload, sig) in &raw {
            max_id = max_id.max(*id);
            let envelope = self.reconstruct_envelope(
                *id, *v as u32, *ct as u32, *sv as u32, *ts as u64, sender, gid.as_deref(), nonce,
                eph, payload, sig,
            )?;
            let Some(envelope) = envelope else {
                eprintln!("photo_posts: projection skipped envelope {id}: cannot reconstruct");
                continue;
            };
            let record = match crate::photoposts::parse_photo_post_payload(
                &envelope.payload_ciphertext,
            ) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("photo_posts: projection skipped envelope {id}: {e}");
                    continue;
                }
            };
            let digest = location_store_compute_digest_envelope(&envelope);
            if self.photo_post_apply(&record, *id, &digest)? {
                applied += 1;
            }
        }
        if max_id > watermark {
            self.conn.execute(
                "INSERT INTO photo_posts_meta (key, value) VALUES ('last_envelope_id', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![max_id],
            )?;
        }
        Ok(applied)
    }

    fn photo_post_apply(
        &self,
        record: &crate::photoposts::PhotoPostRecord,
        envelope_id: i64,
        envelope_digest: &[u8; GOSSIP_SEEN_DIGEST_SIZE],
    ) -> Result<bool> {
        self.photo_posts_init()?;
        let exists: bool = {
            let mut stmt = self
                .conn
                .prepare("SELECT 1 FROM photo_posts WHERE envelope_digest = ? LIMIT 1")?;
            let mut rows = stmt.query(params![&envelope_digest[..]])?;
            rows.next()?.is_some()
        };
        if exists {
            return Ok(false);
        }
        // Later created_at replaces; older or equal does not.
        let current_created: Option<i64> = {
            let mut stmt = self
                .conn
                .prepare("SELECT created_at FROM photo_posts WHERE blob_id = ?")?;
            let mut rows = stmt.query(params![&record.blob_id[..]])?;
            match rows.next()? {
                Some(row) => Some(row.get(0)?),
                None => None,
            }
        };
        if let Some(cur) = current_created {
            if (record.created_at as i64) <= cur {
                return Ok(false);
            }
        }
        self.conn.execute(
            "INSERT INTO photo_posts (blob_id, post_id, caption, poster_member_pubkey, poster_device_pubkey, created_at, envelope_id, envelope_digest, payload) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(blob_id) DO UPDATE SET post_id = excluded.post_id, caption = excluded.caption, poster_member_pubkey = excluded.poster_member_pubkey, poster_device_pubkey = excluded.poster_device_pubkey, created_at = excluded.created_at, envelope_id = excluded.envelope_id, envelope_digest = excluded.envelope_digest, payload = excluded.payload",
            params![
                &record.blob_id[..],
                &record.post_id[..],
                record.caption,
                &record.poster_member_pubkey[..],
                &record.poster_device_pubkey[..],
                record.created_at as i64,
                envelope_id,
                &envelope_digest[..],
                crate::photoposts::photo_post_payload_json(record),
            ],
        )?;
        Ok(true)
    }

    pub fn photo_posts_list(&self) -> Result<Vec<PhotoPostRow>> {
        self.photo_posts_project_pending()?;
        let mut stmt = self.conn.prepare(
            "SELECT post_id, blob_id, caption, poster_member_pubkey, poster_device_pubkey, created_at, envelope_id, envelope_digest, payload FROM photo_posts ORDER BY created_at DESC, blob_id DESC",
        )?;
        let rows = stmt.query_map(params![], |row| {
            let mut digest = [0u8; GOSSIP_SEEN_DIGEST_SIZE];
            let blob: Vec<u8> = row.get(7)?;
            if blob.len() == GOSSIP_SEEN_DIGEST_SIZE {
                digest.copy_from_slice(&blob);
            }
            Ok(PhotoPostRow {
                post_id: row.get(0)?,
                blob_id: row.get(1)?,
                caption: row.get(2)?,
                poster_member_pubkey: row.get(3)?,
                poster_device_pubkey: row.get(4)?,
                created_at: row.get::<_, i64>(5)? as u64,
                envelope_id: row.get(6)?,
                envelope_digest: digest,
                payload: row.get(8)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn photo_wall_posts(&self) -> Result<Vec<PhotoWallRow>> {
        self.blobs_project_pending()?;
        self.photo_posts_project_pending()?;
        self.photo_comments_project_pending()?;
        let mut stmt = self.conn.prepare(
            "SELECT b.blob_id, p.post_id, COALESCE(p.caption, ''), COALESCE(p.poster_member_pubkey, b.sender_member_pubkey), COALESCE(p.poster_device_pubkey, b.sender_device_pubkey), COALESCE(p.created_at, b.created_at), b.created_at, b.size, b.kind, b.filename, (SELECT COUNT(*) FROM photo_comments c WHERE c.photo_blob_id = b.blob_id) FROM blobs b LEFT JOIN photo_posts p ON p.blob_id = b.blob_id WHERE b.kind = 'photo' AND b.deleted = 0 ORDER BY COALESCE(p.created_at, b.created_at) DESC, b.blob_id DESC",
        )?;
        let rows = stmt.query_map(params![], |row| {
            Ok(PhotoWallRow {
                blob_id: row.get(0)?,
                post_id: row.get(1)?,
                caption: row.get(2)?,
                poster_member_pubkey: row.get(3)?,
                poster_device_pubkey: row.get(4)?,
                created_at: row.get::<_, i64>(5)? as u64,
                blob_created_at: row.get::<_, i64>(6)? as u64,
                size: row.get::<_, i64>(7)? as u64,
                kind: row.get(8)?,
                filename: row.get(9)?,
                comment_count: row.get(10)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    // -- house announcements ------------------------------------

    pub fn house_announcements_init(&self) -> Result<()> {
        self.conn.execute_batch(CREATE_HOUSE_ANNOUNCEMENTS)?;
        self.conn.execute_batch(CREATE_HOUSE_ANNOUNCEMENTS_META)?;
        self.conn.execute_batch(CREATE_IDX_HOUSE_ANNOUNCEMENTS)?;
        Ok(())
    }

    pub fn house_announcements_project_pending(&self) -> Result<usize> {
        self.house_announcements_init()?;
        let watermark: i64 = {
            let mut stmt = self
                .conn
                .prepare("SELECT value FROM house_announcements_meta WHERE key = 'last_envelope_id'")?;
            let mut rows = stmt.query(params![])?;
            match rows.next()? {
                Some(row) => row.get(0)?,
                None => 0,
            }
        };
        let mut stmt = self.conn.prepare(
            "SELECT id, version, content_type, schema_version, timestamp, sender, group_id, payload_nonce, ephemeral_pubkey, encrypted_payload, signature FROM gossip_envelopes WHERE content_type = ? AND id > ? ORDER BY id ASC",
        )?;
        let rows = stmt.query_map(
            params![crate::intercom::CONTENT_HOUSE_ANNOUNCEMENT as i64, watermark],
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
                ))
            },
        )?;
        let mut raw = Vec::new();
        for r in rows {
            raw.push(r?);
        }
        drop(stmt);
        let mut max_id = watermark;
        let mut applied = 0usize;
        for (id, v, ct, sv, ts, sender, gid, nonce, eph, payload, sig) in &raw {
            max_id = max_id.max(*id);
            let envelope = self.reconstruct_envelope(
                *id, *v as u32, *ct as u32, *sv as u32, *ts as u64, sender, gid.as_deref(), nonce,
                eph, payload, sig,
            )?;
            let Some(envelope) = envelope else {
                eprintln!(
                    "house_announcements: projection skipped envelope {id}: cannot reconstruct"
                );
                continue;
            };
            let record = match crate::intercom::verify_house_announcement_envelope(
                self,
                &envelope,
                u64::MAX,
            ) {
                Ok(r) => r,
                Err(e) => match crate::intercom::hood_house_announcement_record(&envelope) {
                    // The API layer accepted this envelope under a
                    // member-bound hood verification; project it
                    // with its signing key as actor.
                    Some(r) if self.has_active_hood_families()? => r,
                    _ => {
                        eprintln!("house_announcements: projection skipped envelope {id}: {e}");
                        continue;
                    }
                },
            };
            let digest = location_store_compute_digest_envelope(&envelope);
            if self.house_announcement_apply(&record, *id, &digest, &envelope.payload_ciphertext)? {
                applied += 1;
            }
        }
        if max_id > watermark {
            self.conn.execute(
                "INSERT INTO house_announcements_meta (key, value) VALUES ('last_envelope_id', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![max_id],
            )?;
        }
        Ok(applied)
    }

    fn house_announcement_apply(
        &self,
        record: &crate::intercom::HouseAnnouncementRecord,
        envelope_id: i64,
        envelope_digest: &[u8; GOSSIP_SEEN_DIGEST_SIZE],
        payload: &[u8],
    ) -> Result<bool> {
        self.house_announcements_init()?;
        {
            let mut stmt = self
                .conn
                .prepare("SELECT 1 FROM house_announcements WHERE envelope_digest = ? LIMIT 1")?;
            let mut rows = stmt.query(params![&envelope_digest[..]])?;
            if rows.next()?.is_some() {
                return Ok(false);
            }
        }
        self.conn.execute(
            "INSERT INTO house_announcements (text, created_at, actor_member_pubkey, actor_device_pubkey, envelope_id, envelope_digest, payload) VALUES (?, ?, ?, ?, ?, ?, ?)",
            params![
                record.text,
                record.created_at as i64,
                &record.actor_member_pubkey[..],
                &record.actor_device_pubkey[..],
                envelope_id,
                &envelope_digest[..],
                payload,
            ],
        )?;
        Ok(true)
    }

    pub fn house_announcements_list(&self, limit: usize) -> Result<Vec<HouseAnnouncementRow>> {
        self.house_announcements_project_pending()?;
        let cap = limit.min(crate::intercom::ANNOUNCEMENTS_LIST_CAP);
        let mut stmt = self.conn.prepare(
            "SELECT text, created_at, actor_member_pubkey, actor_device_pubkey, envelope_id, envelope_digest, payload FROM house_announcements ORDER BY envelope_id DESC LIMIT ?",
        )?;
        let rows = stmt.query_map(params![cap as i64], |row| {
            let mut digest = [0u8; GOSSIP_SEEN_DIGEST_SIZE];
            let blob: Vec<u8> = row.get(5)?;
            digest.copy_from_slice(&blob);
            Ok(HouseAnnouncementRow {
                text: row.get(0)?,
                created_at: row.get::<_, i64>(1)? as u64,
                actor_member_pubkey: row.get(2)?,
                actor_device_pubkey: row.get(3)?,
                envelope_id: row.get(4)?,
                envelope_digest: digest,
                payload: row.get(6)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    // -- monitoring flags (Brief S3) ------------------------------

    pub fn monitoring_flags_init(&self) -> Result<()> {
        self.conn.execute_batch(CREATE_MONITORING_FLAGS)?;
        self.conn.execute_batch(CREATE_MONITORING_FLAGS_META)?;
        self.conn.execute_batch(CREATE_IDX_MONITORING_FLAGS_CHILD)?;
        Ok(())
    }

    /// Fold every `CONTENT_MONITORING_FLAG` envelope stored since
    /// the last projection pass into the `monitoring_flags` table,
    /// in envelope order. Dedupe is by (message, category, child):
    /// the same message scanned on two boxes mints the identical
    /// deterministic record, so it lands once. Returns how many
    /// flags actually landed.
    pub fn monitoring_flags_project_pending(&self) -> Result<usize> {
        self.monitoring_flags_init()?;
        let watermark: i64 = {
            let mut stmt = self
                .conn
                .prepare("SELECT value FROM monitoring_flags_meta WHERE key = 'last_envelope_id'")?;
            let mut rows = stmt.query(params![])?;
            match rows.next()? {
                Some(row) => row.get(0)?,
                None => 0,
            }
        };
        let mut stmt = self.conn.prepare(
            "SELECT id, version, content_type, schema_version, timestamp, sender, group_id, payload_nonce, ephemeral_pubkey, encrypted_payload, signature FROM gossip_envelopes WHERE content_type = ? AND id > ? ORDER BY id ASC",
        )?;
        let rows = stmt.query_map(
            params![crate::scanner::CONTENT_MONITORING_FLAG as i64, watermark],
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
                ))
            },
        )?;
        let mut raw = Vec::new();
        for r in rows {
            raw.push(r?);
        }
        drop(stmt);
        let mut max_id = watermark;
        let mut applied = 0usize;
        for (id, v, ct, sv, ts, sender, gid, nonce, eph, payload, sig) in &raw {
            max_id = max_id.max(*id);
            let envelope = self.reconstruct_envelope(
                *id, *v as u32, *ct as u32, *sv as u32, *ts as u64, sender, gid.as_deref(), nonce,
                eph, payload, sig,
            )?;
            let Some(envelope) = envelope else {
                eprintln!(
                    "monitoring_flags: projection skipped envelope {id}: cannot reconstruct"
                );
                continue;
            };
            let flag = match crate::scanner::verify_flag_envelope(&envelope) {
                Ok(f) => f,
                Err(e) => {
                    eprintln!("monitoring_flags: projection skipped envelope {id}: {e}");
                    continue;
                }
            };
            let digest = location_store_compute_digest_envelope(&envelope);
            if self.monitoring_flag_apply(&flag, *id, &digest, &envelope.payload_ciphertext)? {
                applied += 1;
            }
        }
        if max_id > watermark {
            self.conn.execute(
                "INSERT INTO monitoring_flags_meta (key, value) VALUES ('last_envelope_id', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![max_id],
            )?;
        }
        Ok(applied)
    }

    fn monitoring_flag_apply(
        &self,
        flag: &crate::scanner::FlagRecord,
        envelope_id: i64,
        envelope_digest: &[u8; GOSSIP_SEEN_DIGEST_SIZE],
        payload: &[u8],
    ) -> Result<bool> {
        self.monitoring_flags_init()?;
        {
            let mut stmt = self.conn.prepare(
                "SELECT 1 FROM monitoring_flags WHERE message_id = ? AND category = ? AND child_member = ? LIMIT 1",
            )?;
            let mut rows = stmt.query(params![
                &flag.message_id[..],
                flag.category,
                &flag.child_member[..]
            ])?;
            if rows.next()?.is_some() {
                return Ok(false);
            }
        }
        self.conn.execute(
            "INSERT INTO monitoring_flags (flag_id, child_member, group_id, message_id, sender_member, category, score, created_at, envelope_id, envelope_digest, payload) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            params![
                flag.flag_id,
                &flag.child_member[..],
                &flag.group_id[..],
                &flag.message_id[..],
                &flag.sender_member[..],
                flag.category,
                flag.score,
                flag.created_at as i64,
                envelope_id,
                &envelope_digest[..],
                payload,
            ],
        )?;
        Ok(true)
    }

    /// Flags currently held for one stored message (projection
    /// brought current first).
    pub fn monitoring_flags_for_message(
        &self,
        message_id: &[u8; 32],
    ) -> Result<Vec<MonitoringFlagRow>> {
        self.monitoring_flags_project_pending()?;
        let mut stmt = self.conn.prepare(
            "SELECT flag_id, child_member, group_id, message_id, sender_member, category, score, created_at, envelope_digest, payload FROM monitoring_flags WHERE message_id = ? ORDER BY category ASC, child_member ASC",
        )?;
        let rows = stmt.query_map(params![&message_id[..]], monitoring_flag_from_row)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Flags in the flagged inbox: for one kid, or for every kid
    /// when `child` is `None`, newest first. This is the read the
    /// S4 inbox serves; it carries no message content, only the
    /// flag records.
    pub fn monitoring_flags_list(
        &self,
        child: Option<&[u8; PUBKEY_SIZE]>,
        limit: usize,
    ) -> Result<Vec<MonitoringFlagRow>> {
        self.monitoring_flags_project_pending()?;
        let mut out = Vec::new();
        match child {
            Some(child) => {
                let mut stmt = self.conn.prepare(
                    "SELECT flag_id, child_member, group_id, message_id, sender_member, category, score, created_at, envelope_digest, payload FROM monitoring_flags WHERE child_member = ? ORDER BY created_at DESC, flag_id ASC LIMIT ?",
                )?;
                let rows = stmt.query_map(
                    params![&child[..], limit as i64],
                    monitoring_flag_from_row,
                )?;
                for r in rows {
                    out.push(r?);
                }
            }
            None => {
                let mut stmt = self.conn.prepare(
                    "SELECT flag_id, child_member, group_id, message_id, sender_member, category, score, created_at, envelope_digest, payload FROM monitoring_flags ORDER BY created_at DESC, flag_id ASC LIMIT ?",
                )?;
                let rows = stmt.query_map(params![limit as i64], monitoring_flag_from_row)?;
                for r in rows {
                    out.push(r?);
                }
            }
        }
        Ok(out)
    }

    // -- event RSVPs --------------------------------------------

    pub fn event_rsvps_init(&self) -> Result<()> {
        self.conn.execute_batch(CREATE_EVENT_RSVPS)?;
        self.conn.execute_batch(CREATE_EVENT_RSVPS_META)?;
        self.conn.execute_batch(CREATE_IDX_EVENT_RSVPS)?;
        Ok(())
    }

    pub fn event_rsvps_project_pending(&self) -> Result<usize> {
        self.event_rsvps_init()?;
        let watermark: i64 = {
            let mut stmt = self
                .conn
                .prepare("SELECT value FROM event_rsvps_meta WHERE key = 'last_envelope_id'")?;
            let mut rows = stmt.query(params![])?;
            match rows.next()? {
                Some(row) => row.get(0)?,
                None => 0,
            }
        };
        let mut stmt = self.conn.prepare(
            "SELECT id, version, content_type, schema_version, timestamp, sender, group_id, payload_nonce, ephemeral_pubkey, encrypted_payload, signature FROM gossip_envelopes WHERE content_type = ? AND id > ? ORDER BY id ASC",
        )?;
        let rows = stmt.query_map(
            params![crate::rsvp::CONTENT_EVENT_RSVP as i64, watermark],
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
                ))
            },
        )?;
        let mut raw = Vec::new();
        for r in rows {
            raw.push(r?);
        }
        drop(stmt);
        let mut max_id = watermark;
        let mut applied = 0usize;
        for (id, v, ct, sv, ts, sender, gid, nonce, eph, payload, sig) in &raw {
            max_id = max_id.max(*id);
            let envelope = self.reconstruct_envelope(
                *id, *v as u32, *ct as u32, *sv as u32, *ts as u64, sender, gid.as_deref(), nonce,
                eph, payload, sig,
            )?;
            let Some(envelope) = envelope else {
                eprintln!("rsvp: projection skipped envelope {id}: cannot reconstruct");
                continue;
            };
            let parsed = match crate::rsvp::parse_event_rsvp_payload(&envelope.payload_ciphertext)
            {
                Ok((event_id, status)) => (event_id, status),
                Err(e) => {
                    eprintln!("rsvp: projection skipped envelope {id}: {e}");
                    continue;
                }
            };
            let (event_id, status) = parsed;
            let actor_device = match <[u8; PUBKEY_SIZE]>::try_from(
                envelope
                    .header
                    .as_ref()
                    .map(|h| h.sender_pubkey.as_slice())
                    .unwrap_or(&[]),
            ) {
                Ok(d) => d,
                Err(_) => {
                    eprintln!("rsvp: projection skipped envelope {id}: bad sender key");
                    continue;
                }
            };
            let Some(actor_member) = self.member_for_device_pubkey(&actor_device)? else {
                eprintln!("rsvp: projection skipped envelope {id}: unknown device");
                continue;
            };
            let record = crate::rsvp::EventRsvpRecord {
                event_id,
                status,
                updated_at: envelope.header.as_ref().map(|h| h.timestamp).unwrap_or(0),
                actor_member_pubkey: actor_member,
                actor_device_pubkey: actor_device,
            };
            let digest = location_store_compute_digest_envelope(&envelope);
            if self.event_rsvp_apply(&record, &digest)? {
                applied += 1;
            }
        }
        if max_id > watermark {
            self.conn.execute(
                "INSERT INTO event_rsvps_meta (key, value) VALUES ('last_envelope_id', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![max_id],
            )?;
        }
        Ok(applied)
    }

    fn event_rsvp_apply(
        &self,
        record: &crate::rsvp::EventRsvpRecord,
        envelope_digest: &[u8; GOSSIP_SEEN_DIGEST_SIZE],
    ) -> Result<bool> {
        self.event_rsvps_init()?;
        let payload = crate::rsvp::event_rsvp_payload_json(&record.event_id, &record.status);
        if let Some(current) = self.event_rsvp_row(&record.event_id, &record.actor_member_pubkey)? {
            if record.updated_at < current.updated_at {
                return Ok(false);
            }
            if record.updated_at == current.updated_at {
                if payload == current.payload {
                    return Ok(false);
                }
                if envelope_digest[..] <= current.envelope_digest[..] {
                    return Ok(false);
                }
            }
        }
        self.conn.execute(
            "INSERT INTO event_rsvps (event_id, actor_member_pubkey, status, updated_at, actor_device_pubkey, envelope_digest, payload) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(event_id, actor_member_pubkey) DO UPDATE SET status = excluded.status, updated_at = excluded.updated_at, actor_device_pubkey = excluded.actor_device_pubkey, envelope_digest = excluded.envelope_digest, payload = excluded.payload",
            params![
                &record.event_id[..],
                &record.actor_member_pubkey[..],
                record.status,
                record.updated_at as i64,
                &record.actor_device_pubkey[..],
                &envelope_digest[..],
                payload,
            ],
        )?;
        Ok(true)
    }

    fn event_rsvp_row(
        &self,
        event_id: &[u8; crate::events::EVENT_ID_SIZE],
        actor_member_pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<Option<EventRsvpRow>> {
        self.event_rsvps_init()?;
        let mut stmt = self.conn.prepare(
            "SELECT event_id, status, updated_at, actor_member_pubkey, actor_device_pubkey, envelope_digest, payload FROM event_rsvps WHERE event_id = ? AND actor_member_pubkey = ?",
        )?;
        let mut rows = stmt.query(params![&event_id[..], &actor_member_pubkey[..]])?;
        match rows.next()? {
            Some(row) => {
                let mut digest = [0u8; GOSSIP_SEEN_DIGEST_SIZE];
                let blob: Vec<u8> = row.get(5)?;
                digest.copy_from_slice(&blob);
                Ok(Some(EventRsvpRow {
                    event_id: row.get(0)?,
                    status: row.get(1)?,
                    updated_at: row.get::<_, i64>(2)? as u64,
                    actor_member_pubkey: row.get(3)?,
                    actor_device_pubkey: row.get(4)?,
                    envelope_digest: digest,
                    payload: row.get(6)?,
                }))
            }
            None => Ok(None),
        }
    }

    pub fn event_rsvps_for_event(
        &self,
        event_id: &[u8; crate::events::EVENT_ID_SIZE],
    ) -> Result<Vec<EventRsvpRow>> {
        self.event_rsvps_project_pending()?;
        let mut stmt = self.conn.prepare(
            "SELECT event_id, status, updated_at, actor_member_pubkey, actor_device_pubkey, envelope_digest, payload FROM event_rsvps WHERE event_id = ? ORDER BY actor_member_pubkey ASC",
        )?;
        let rows = stmt.query_map(params![&event_id[..]], |row| {
            let mut digest = [0u8; GOSSIP_SEEN_DIGEST_SIZE];
            let blob: Vec<u8> = row.get(5)?;
            digest.copy_from_slice(&blob);
            Ok(EventRsvpRow {
                event_id: row.get(0)?,
                status: row.get(1)?,
                updated_at: row.get::<_, i64>(2)? as u64,
                actor_member_pubkey: row.get(3)?,
                actor_device_pubkey: row.get(4)?,
                envelope_digest: digest,
                payload: row.get(6)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }


    // -- household chores ---------------------------------------

    pub fn chores_init(&self) -> Result<()> {
        self.conn.execute_batch(CREATE_CHORE_DEFINITIONS)?;
        self.conn.execute_batch(CREATE_CHORE_UPDATES)?;
        self.conn.execute_batch(CREATE_CHORES_META)?;
        self.conn.execute_batch(CREATE_IDX_CHORE_UPDATES)?;
        Ok(())
    }

    fn chores_meta_watermark(&self, key: &str) -> Result<i64> {
        let mut stmt = self
            .conn
            .prepare("SELECT value FROM chores_meta WHERE key = ?")?;
        let mut rows = stmt.query(params![key])?;
        match rows.next()? {
            Some(row) => Ok(row.get(0)?),
            None => Ok(0),
        }
    }

    fn chores_set_meta_watermark(&self, key: &str, value: i64) -> Result<()> {
        self.conn.execute(
            "INSERT INTO chores_meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    pub fn chores_definitions_project_pending(&self) -> Result<usize> {
        self.chores_init()?;
        let watermark = self.chores_meta_watermark("def_last_envelope_id")?;
        let mut stmt = self.conn.prepare(
            "SELECT id, version, content_type, schema_version, timestamp, sender, group_id, payload_nonce, ephemeral_pubkey, encrypted_payload, signature FROM gossip_envelopes WHERE content_type = ? AND id > ? ORDER BY id ASC",
        )?;
        let rows = stmt.query_map(
            params![crate::chores::CONTENT_CHORE_DEFINITION as i64, watermark],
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
                ))
            },
        )?;
        let mut raw = Vec::new();
        for r in rows {
            raw.push(r?);
        }
        drop(stmt);
        let mut max_id = watermark;
        let mut applied = 0usize;
        for (id, v, ct, sv, ts, sender, gid, nonce, eph, payload, sig) in &raw {
            max_id = max_id.max(*id);
            let envelope = self.reconstruct_envelope(
                *id, *v as u32, *ct as u32, *sv as u32, *ts as u64, sender, gid.as_deref(), nonce,
                eph, payload, sig,
            )?;
            let Some(envelope) = envelope else {
                eprintln!("chores: projection skipped definition envelope {id}: cannot reconstruct");
                continue;
            };
            let record = match crate::chores::verify_chore_definition_envelope(
                self,
                &envelope,
                u64::MAX / 2,
            ) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("chores: projection skipped definition envelope {id}: {e}");
                    continue;
                }
            };
            let digest = location_store_compute_digest_envelope(&envelope);
            if self.chore_definition_apply(*id, &record, &digest, &envelope.payload_ciphertext)? {
                applied += 1;
            }
        }
        if max_id > watermark {
            self.chores_set_meta_watermark("def_last_envelope_id", max_id)?;
        }
        Ok(applied)
    }

    fn chore_definition_apply(
        &self,
        chore_id: i64,
        record: &crate::chores::ChoreDefinitionRecord,
        envelope_digest: &[u8; GOSSIP_SEEN_DIGEST_SIZE],
        payload: &[u8],
    ) -> Result<bool> {
        self.chores_init()?;
        {
            let mut stmt = self
                .conn
                .prepare("SELECT 1 FROM chore_definitions WHERE envelope_digest = ? LIMIT 1")?;
            let mut rows = stmt.query(params![&envelope_digest[..]])?;
            if rows.next()?.is_some() {
                return Ok(false);
            }
        }
        self.conn.execute(
            "INSERT INTO chore_definitions (chore_id, title, kid_member_pubkey, repeat, created_at, creator_member_pubkey, creator_device_pubkey, deleted, envelope_digest, payload) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?)",
            params![
                chore_id,
                record.title,
                &record.kid_member_pubkey[..],
                record.repeat.as_str(),
                record.created_at as i64,
                &record.actor_member_pubkey[..],
                &record.actor_device_pubkey[..],
                &envelope_digest[..],
                payload,
            ],
        )?;
        Ok(true)
    }

    pub fn chores_updates_project_pending(&self) -> Result<usize> {
        self.chores_init()?;
        let _ = self.chores_definitions_project_pending()?;
        let watermark = self.chores_meta_watermark("update_last_envelope_id")?;
        let mut stmt = self.conn.prepare(
            "SELECT id, version, content_type, schema_version, timestamp, sender, group_id, payload_nonce, ephemeral_pubkey, encrypted_payload, signature FROM gossip_envelopes WHERE content_type = ? AND id > ? ORDER BY id ASC",
        )?;
        let rows = stmt.query_map(
            params![crate::chores::CONTENT_CHORE_UPDATE as i64, watermark],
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
                ))
            },
        )?;
        let mut raw = Vec::new();
        for r in rows {
            raw.push(r?);
        }
        drop(stmt);
        let mut max_id = watermark;
        let mut applied = 0usize;
        for (id, v, ct, sv, ts, sender, gid, nonce, eph, payload, sig) in &raw {
            max_id = max_id.max(*id);
            let envelope = self.reconstruct_envelope(
                *id, *v as u32, *ct as u32, *sv as u32, *ts as u64, sender, gid.as_deref(), nonce,
                eph, payload, sig,
            )?;
            let Some(envelope) = envelope else {
                eprintln!("chores: projection skipped update envelope {id}: cannot reconstruct");
                continue;
            };
            let record = match crate::chores::verify_chore_update_envelope(
                self,
                &envelope,
                u64::MAX / 2,
            ) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("chores: projection skipped update envelope {id}: {e}");
                    continue;
                }
            };
            let digest = location_store_compute_digest_envelope(&envelope);
            if self.chore_update_apply(*id, &record, &digest, &envelope.payload_ciphertext)? {
                applied += 1;
            }
        }
        if max_id > watermark {
            self.chores_set_meta_watermark("update_last_envelope_id", max_id)?;
        }
        Ok(applied)
    }

    fn chore_update_apply(
        &self,
        envelope_id: i64,
        record: &crate::chores::ChoreUpdateRecord,
        envelope_digest: &[u8; GOSSIP_SEEN_DIGEST_SIZE],
        payload: &[u8],
    ) -> Result<bool> {
        self.chores_init()?;
        {
            let mut stmt = self
                .conn
                .prepare("SELECT 1 FROM chore_updates WHERE envelope_digest = ? LIMIT 1")?;
            let mut rows = stmt.query(params![&envelope_digest[..]])?;
            if rows.next()?.is_some() {
                return Ok(false);
            }
        }
        self.conn.execute(
            "INSERT INTO chore_updates (chore_id, action, created_at, actor_member_pubkey, actor_device_pubkey, envelope_id, envelope_digest, payload) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            params![
                record.chore_id,
                record.action.as_str(),
                record.created_at as i64,
                &record.actor_member_pubkey[..],
                &record.actor_device_pubkey[..],
                envelope_id,
                &envelope_digest[..],
                payload,
            ],
        )?;
        if record.action == crate::chores::ChoreAction::Delete {
            self.conn.execute(
                "UPDATE chore_definitions SET deleted = 1 WHERE chore_id = ?",
                params![record.chore_id],
            )?;
        }
        Ok(true)
    }

    pub fn chore_definition_lookup(&self, chore_id: i64) -> Result<Option<ChoreDefinitionRow>> {
        self.chores_definitions_project_pending()?;
        let mut stmt = self.conn.prepare(
            "SELECT chore_id, title, kid_member_pubkey, repeat, created_at, creator_member_pubkey, creator_device_pubkey, deleted, envelope_digest, payload FROM chore_definitions WHERE chore_id = ?",
        )?;
        let mut rows = stmt.query(params![chore_id])?;
        if let Some(row) = rows.next()? {
            let mut digest = [0u8; GOSSIP_SEEN_DIGEST_SIZE];
            let blob: Vec<u8> = row.get(8)?;
            digest.copy_from_slice(&blob);
            Ok(Some(ChoreDefinitionRow {
                chore_id: row.get(0)?,
                title: row.get(1)?,
                kid_member_pubkey: row.get(2)?,
                repeat: row.get(3)?,
                created_at: row.get::<_, i64>(4)? as u64,
                creator_member_pubkey: row.get(5)?,
                creator_device_pubkey: row.get(6)?,
                deleted: row.get::<_, i64>(7)? != 0,
                envelope_digest: digest,
                payload: row.get(9)?,
            }))
        } else {
            Ok(self.chore_definition_lookup_gossip(chore_id)?)
        }
    }

    fn chore_definition_lookup_gossip(&self, chore_id: i64) -> Result<Option<ChoreDefinitionRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, version, content_type, schema_version, timestamp, sender, group_id, payload_nonce, ephemeral_pubkey, encrypted_payload, signature FROM gossip_envelopes WHERE id = ? AND content_type = ?",
        )?;
        let mut rows = stmt.query(params![
            chore_id,
            crate::chores::CONTENT_CHORE_DEFINITION as i64
        ])?;
        let Some(row) = rows.next()? else {
            return Ok(None);
        };
        let (id, v, ct, sv, ts, sender, gid, nonce, eph, payload, sig) = (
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
        );
        let envelope = self.reconstruct_envelope(
            id, v as u32, ct as u32, sv as u32, ts as u64, &sender, gid.as_deref(), &nonce, &eph,
            &payload, &sig,
        )?;
        let Some(envelope) = envelope else {
            return Ok(None);
        };
        let (title, kid, repeat) = crate::chores::parse_chore_definition_payload(
            &envelope.payload_ciphertext,
        )
        .map_err(|e| invalid(&format!("{e}")))?;
        let actor_device = <[u8; PUBKEY_SIZE]>::try_from(sender.as_slice())
            .map_err(|_| invalid("stored chore definition sender is not 32 bytes"))?;
        let creator_member = self
            .member_for_device_pubkey(&actor_device)?
            .unwrap_or(actor_device);
        let digest = location_store_compute_digest_envelope(&envelope);
        Ok(Some(ChoreDefinitionRow {
            chore_id: id,
            title,
            kid_member_pubkey: kid.to_vec(),
            repeat: repeat.as_str().to_string(),
            created_at: ts as u64,
            creator_member_pubkey: creator_member.to_vec(),
            creator_device_pubkey: sender,
            deleted: false,
            envelope_digest: digest,
            payload: envelope.payload_ciphertext,
        }))
    }

    pub fn chores_list(&self) -> Result<Vec<crate::chores::ChoreViewRow>> {
        self.chores_updates_project_pending()?;
        let mut stmt = self.conn.prepare(
            "SELECT chore_id, title, kid_member_pubkey, repeat, created_at, creator_member_pubkey FROM chore_definitions WHERE deleted = 0 ORDER BY chore_id ASC",
        )?;
        let defs = stmt.query_map(params![], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Vec<u8>>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, i64>(4)? as u64,
                row.get::<_, Vec<u8>>(5)?,
            ))
        })?;
        let mut out = Vec::new();
        for d in defs {
            let (chore_id, title, kid, repeat, created_at, creator) = d?;
            let actions = self.chore_update_actions(chore_id)?;
            let state = crate::chores::fold_chore_state(&actions);
            if state.is_empty() {
                continue;
            }
            out.push(crate::chores::ChoreViewRow {
                chore_id,
                title,
                kid_member_pubkey: kid,
                repeat,
                state,
                created_at,
                creator_member_pubkey: creator,
            });
        }
        Ok(out)
    }

    fn chore_update_actions(&self, chore_id: i64) -> Result<Vec<crate::chores::ChoreAction>> {
        let mut stmt = self.conn.prepare(
            "SELECT action FROM chore_updates WHERE chore_id = ? ORDER BY envelope_id ASC",
        )?;
        let rows = stmt.query_map(params![chore_id], |row| row.get::<_, String>(0))?;
        let mut out = Vec::new();
        for action in rows {
            let s: String = action?;
            let parsed = match s.as_str() {
                "mark_done" => crate::chores::ChoreAction::MarkDone,
                "confirm" => crate::chores::ChoreAction::Confirm,
                "reopen" => crate::chores::ChoreAction::Reopen,
                "delete" => crate::chores::ChoreAction::Delete,
                _ => continue,
            };
            out.push(parsed);
        }
        Ok(out)
    }


    // -- voice lobby --------------------------------------------

    pub fn lobby_init(&self) -> Result<()> {
        self.conn.execute_batch(CREATE_LOBBY_PRESENCE)?;
        self.conn.execute_batch(CREATE_LOBBY_PRESENCE_META)?;
        self.conn.execute_batch(CREATE_LOBBY_SIGNALS)?;
        self.conn.execute_batch(CREATE_LOBBY_SIGNALS_META)?;
        self.conn.execute_batch(CREATE_IDX_LOBBY_SIGNALS_TO)?;
        Ok(())
    }

    pub fn lobby_presence_project_pending(&self) -> Result<usize> {
        self.lobby_init()?;
        let watermark: i64 = {
            let mut stmt = self
                .conn
                .prepare("SELECT value FROM lobby_presence_meta WHERE key = 'last_envelope_id'")?;
            let mut rows = stmt.query(params![])?;
            match rows.next()? {
                Some(row) => row.get(0)?,
                None => 0,
            }
        };
        let mut stmt = self.conn.prepare(
            "SELECT id, version, content_type, schema_version, timestamp, sender, group_id, payload_nonce, ephemeral_pubkey, encrypted_payload, signature FROM gossip_envelopes WHERE content_type = ? AND id > ? ORDER BY id ASC",
        )?;
        let rows = stmt.query_map(
            params![crate::lobby::CONTENT_LOBBY_PRESENCE as i64, watermark],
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
                ))
            },
        )?;
        let mut raw = Vec::new();
        for r in rows {
            raw.push(r?);
        }
        drop(stmt);
        let mut max_id = watermark;
        let mut applied = 0usize;
        for (id, v, ct, sv, ts, sender, gid, nonce, eph, payload, sig) in &raw {
            max_id = max_id.max(*id);
            let envelope = self.reconstruct_envelope(
                *id, *v as u32, *ct as u32, *sv as u32, *ts as u64, sender, gid.as_deref(), nonce,
                eph, payload, sig,
            )?;
            let Some(envelope) = envelope else {
                eprintln!("lobby: projection skipped presence envelope {id}: cannot reconstruct");
                continue;
            };
            let record = match crate::lobby::parse_lobby_presence_payload(&envelope.payload_ciphertext)
            {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("lobby: projection skipped presence envelope {id}: {e}");
                    continue;
                }
            };
            let digest = location_store_compute_digest_envelope(&envelope);
            if self.lobby_presence_apply(&record, &digest)? {
                applied += 1;
            }
        }
        if max_id > watermark {
            self.conn.execute(
                "INSERT INTO lobby_presence_meta (key, value) VALUES ('last_envelope_id', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![max_id],
            )?;
        }
        Ok(applied)
    }

    fn lobby_presence_apply(
        &self,
        record: &crate::lobby::LobbyPresenceRecord,
        envelope_digest: &[u8; GOSSIP_SEEN_DIGEST_SIZE],
    ) -> Result<bool> {
        self.lobby_init()?;
        let current_ts: Option<i64> = {
            let mut stmt = self.conn.prepare(
                "SELECT ts FROM lobby_presence WHERE room = ? AND actor_member_pubkey = ?",
            )?;
            let mut rows = stmt.query(params![record.room, &record.actor_member_pubkey[..]])?;
            match rows.next()? {
                Some(row) => Some(row.get(0)?),
                None => None,
            }
        };
        if let Some(ts) = current_ts {
            if record.ts as i64 <= ts {
                return Ok(false);
            }
        }
        self.conn.execute(
            "INSERT INTO lobby_presence (room, actor_member_pubkey, action, ts, actor_device_pubkey, envelope_digest, payload) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(room, actor_member_pubkey) DO UPDATE SET action = excluded.action, ts = excluded.ts, actor_device_pubkey = excluded.actor_device_pubkey, envelope_digest = excluded.envelope_digest, payload = excluded.payload",
            params![
                record.room,
                &record.actor_member_pubkey[..],
                record.action,
                record.ts as i64,
                &record.actor_device_pubkey[..],
                &envelope_digest[..],
                crate::lobby::lobby_presence_payload_json(record),
            ],
        )?;
        Ok(true)
    }

    pub fn lobby_presence_for_room(&self, room: &str, now: u64) -> Result<Vec<LobbyPresenceRow>> {
        self.lobby_presence_project_pending()?;
        let mut stmt = self.conn.prepare(
            "SELECT room, action, ts, actor_member_pubkey, actor_device_pubkey, envelope_digest, payload FROM lobby_presence WHERE room = ? ORDER BY actor_member_pubkey ASC",
        )?;
        let rows = stmt.query_map(params![room], |row| {
            let mut digest = [0u8; GOSSIP_SEEN_DIGEST_SIZE];
            let blob: Vec<u8> = row.get(5)?;
            digest.copy_from_slice(&blob);
            Ok(LobbyPresenceRow {
                room: row.get(0)?,
                action: row.get(1)?,
                ts: row.get::<_, i64>(2)? as u64,
                actor_member_pubkey: row.get(3)?,
                actor_device_pubkey: row.get(4)?,
                envelope_digest: digest,
                payload: row.get(6)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            let row = r?;
            if crate::lobby::lobby_member_present(&row.action, row.ts, now) {
                out.push(row);
            }
        }
        Ok(out)
    }

    pub fn lobby_signals_project_pending(&self) -> Result<usize> {
        self.lobby_init()?;
        let watermark: i64 = {
            let mut stmt = self
                .conn
                .prepare("SELECT value FROM lobby_signals_meta WHERE key = 'last_envelope_id'")?;
            let mut rows = stmt.query(params![])?;
            match rows.next()? {
                Some(row) => row.get(0)?,
                None => 0,
            }
        };
        let mut stmt = self.conn.prepare(
            "SELECT id, version, content_type, schema_version, timestamp, sender, group_id, payload_nonce, ephemeral_pubkey, encrypted_payload, signature FROM gossip_envelopes WHERE content_type = ? AND id > ? ORDER BY id ASC",
        )?;
        let rows = stmt.query_map(
            params![crate::lobby::CONTENT_LOBBY_SIGNAL as i64, watermark],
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
                ))
            },
        )?;
        let mut raw = Vec::new();
        for r in rows {
            raw.push(r?);
        }
        drop(stmt);
        let mut max_id = watermark;
        let mut applied = 0usize;
        for (id, v, ct, sv, ts, sender, gid, nonce, eph, payload, sig) in &raw {
            max_id = max_id.max(*id);
            let envelope = self.reconstruct_envelope(
                *id, *v as u32, *ct as u32, *sv as u32, *ts as u64, sender, gid.as_deref(), nonce,
                eph, payload, sig,
            )?;
            let Some(envelope) = envelope else {
                eprintln!("lobby: projection skipped signal envelope {id}: cannot reconstruct");
                continue;
            };
            let record = match crate::lobby::parse_lobby_signal_payload(&envelope.payload_ciphertext)
            {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("lobby: projection skipped signal envelope {id}: {e}");
                    continue;
                }
            };
            let digest = location_store_compute_digest_envelope(&envelope);
            let exists: bool = {
                let mut stmt = self
                    .conn
                    .prepare("SELECT 1 FROM lobby_signals WHERE envelope_digest = ? LIMIT 1")?;
                let mut rows = stmt.query(params![&digest[..]])?;
                rows.next()?.is_some()
            };
            if exists {
                continue;
            }
            self.conn.execute(
                "INSERT INTO lobby_signals (room, kind, to_device_pubkey, to_member_pubkey, from_member_pubkey, from_device_pubkey, data, ts, envelope_digest, payload) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                params![
                    record.room,
                    record.kind,
                    &record.to_device_pubkey[..],
                    &record.to_member_pubkey[..],
                    &record.from_member_pubkey[..],
                    &record.from_device_pubkey[..],
                    record.data,
                    record.ts as i64,
                    &digest[..],
                    crate::lobby::lobby_signal_payload_json(&record),
                ],
            )?;
            applied += 1;
        }
        if max_id > watermark {
            self.conn.execute(
                "INSERT INTO lobby_signals_meta (key, value) VALUES ('last_envelope_id', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![max_id],
            )?;
        }
        Ok(applied)
    }

    pub fn lobby_signals_for_device(
        &self,
        to_member: &[u8; 32],
        to_device: &[u8; 32],
        since: u64,
        now: u64,
    ) -> Result<Vec<LobbySignalRow>> {
        self.lobby_signals_project_pending()?;
        let cutoff = now.saturating_sub(crate::lobby::LOBBY_SIGNAL_RETENTION_SECONDS) as i64;
        self.conn.execute(
            "DELETE FROM lobby_signals WHERE ts < ?",
            params![cutoff],
        )?;
        let mut stmt = self.conn.prepare(
            "SELECT room, kind, to_device_pubkey, to_member_pubkey, from_member_pubkey, from_device_pubkey, data, ts, envelope_digest, payload FROM lobby_signals WHERE to_member_pubkey = ? AND to_device_pubkey = ? AND ts > ? ORDER BY ts ASC, id ASC",
        )?;
        let rows = stmt.query_map(
            params![&to_member[..], &to_device[..], since as i64],
            |row| {
                let mut digest = [0u8; GOSSIP_SEEN_DIGEST_SIZE];
                let blob: Vec<u8> = row.get(8)?;
                if blob.len() == GOSSIP_SEEN_DIGEST_SIZE {
                    digest.copy_from_slice(&blob);
                }
                Ok(LobbySignalRow {
                    room: row.get(0)?,
                    kind: row.get(1)?,
                    to_device_pubkey: row.get(2)?,
                    to_member_pubkey: row.get(3)?,
                    from_member_pubkey: row.get(4)?,
                    from_device_pubkey: row.get(5)?,
                    data: row.get(6)?,
                    ts: row.get::<_, i64>(7)? as u64,
                    envelope_digest: digest,
                    payload: row.get(9)?,
                })
            },
        )?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Pending lobby signals addressed to a member on any of
    /// their devices. Hood datasets hold no device rows by
    /// design, so the per-device fetch can never run there;
    /// signals are addressed to member+device, and a hood
    /// member authenticated by family roster polls by member
    /// key alone. Home datasets keep the per-device fetch.
    pub fn lobby_signals_for_member(
        &self,
        to_member: &[u8; 32],
        since: u64,
        now: u64,
    ) -> Result<Vec<LobbySignalRow>> {
        self.lobby_signals_project_pending()?;
        let cutoff = now.saturating_sub(crate::lobby::LOBBY_SIGNAL_RETENTION_SECONDS) as i64;
        self.conn.execute(
            "DELETE FROM lobby_signals WHERE ts < ?",
            params![cutoff],
        )?;
        let mut stmt = self.conn.prepare(
            "SELECT room, kind, to_device_pubkey, to_member_pubkey, from_member_pubkey, from_device_pubkey, data, ts, envelope_digest, payload FROM lobby_signals WHERE to_member_pubkey = ? AND ts > ? ORDER BY ts ASC, id ASC",
        )?;
        let rows = stmt.query_map(
            params![&to_member[..], since as i64],
            |row| {
                let mut digest = [0u8; GOSSIP_SEEN_DIGEST_SIZE];
                let blob: Vec<u8> = row.get(8)?;
                if blob.len() == GOSSIP_SEEN_DIGEST_SIZE {
                    digest.copy_from_slice(&blob);
                }
                Ok(LobbySignalRow {
                    room: row.get(0)?,
                    kind: row.get(1)?,
                    to_device_pubkey: row.get(2)?,
                    to_member_pubkey: row.get(3)?,
                    from_member_pubkey: row.get(4)?,
                    from_device_pubkey: row.get(5)?,
                    data: row.get(6)?,
                    ts: row.get::<_, i64>(7)? as u64,
                    envelope_digest: digest,
                    payload: row.get(9)?,
                })
            },
        )?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    // -- Watch Together: TV state, couch seats, couch chat --

    pub fn tv_init(&self) -> Result<()> {
        self.conn.execute_batch(CREATE_TV_STATE)?;
        match self.conn.execute_batch(ADD_TV_STATE_PLAYBACK_RATE) {
            Ok(()) => {}
            Err(e) if e.to_string().contains("duplicate column name") => {}
            Err(e) => return Err(e.into()),
        }
        self.conn.execute_batch(CREATE_TV_STATE_META)?;
        self.conn.execute_batch(CREATE_COUCH_SEATS)?;
        self.conn.execute_batch(CREATE_COUCH_SEATS_META)?;
        self.conn.execute_batch(CREATE_COUCH_CHAT)?;
        self.conn.execute_batch(CREATE_COUCH_CHAT_META)?;
        self.conn.execute_batch(CREATE_IDX_COUCH_CHAT_SESSION)?;
        Ok(())
    }

    pub fn tv_state_project_pending(&self) -> Result<usize> {
        self.tv_init()?;
        self.watch_project_generic(crate::tv::CONTENT_TV_STATE, "tv_state_meta", &|payload, digest| {
            let record = match TvState::decode(payload) { Ok(r) => r, Err(e) => { eprintln!("tv: projection skipped: {e}"); return Ok(false); } };
            self.tv_state_apply_version(&record, digest)
        })
    }

    pub fn couch_seats_project_pending(&self) -> Result<usize> {
        self.tv_init()?;
        self.watch_project_generic(crate::tv::CONTENT_COUCH_SEAT, "couch_seats_meta", &|payload, digest| {
            let record = match CouchSeat::decode(payload) { Ok(r) => r, Err(e) => { eprintln!("tv: projection skipped: {e}"); return Ok(false); } };
            self.couch_seat_apply_version(&record, digest)
        })
    }

    pub fn couch_chat_project_pending(&self) -> Result<usize> {
        self.tv_init()?;
        self.watch_project_generic(crate::tv::CONTENT_COUCH_CHAT, "couch_chat_meta", &|payload, digest| {
            let record = match CouchChat::decode(payload) { Ok(r) => r, Err(e) => { eprintln!("tv: projection skipped: {e}"); return Ok(false); } };
            self.couch_chat_apply(&record, digest)
        })
    }

    pub fn tv_state_apply_version(&self, record: &TvState, envelope_digest: &[u8; GOSSIP_SEEN_DIGEST_SIZE]) -> Result<bool> {
        self.tv_init()?;
        if let Some(current) = self.tv_state_row()? {
            if record.updated_at < current.updated_at { return Ok(false); }
            if record.updated_at == current.updated_at {
                if record.encode_to_vec() == current.payload { return Ok(false); }
                if envelope_digest[..] <= current.envelope_digest[..] { return Ok(false); }
            }
        }
        self.conn.execute(
            "INSERT INTO tv_state (id, item_id, status, position_seconds, playback_rate, stamped_at, remote_member_pubkey, remote_device_pubkey, session_id, updated_at, actor_member_pubkey, actor_device_pubkey, envelope_digest, payload) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET item_id=excluded.item_id, status=excluded.status, position_seconds=excluded.position_seconds, playback_rate=excluded.playback_rate, stamped_at=excluded.stamped_at, remote_member_pubkey=excluded.remote_member_pubkey, remote_device_pubkey=excluded.remote_device_pubkey, session_id=excluded.session_id, updated_at=excluded.updated_at, actor_member_pubkey=excluded.actor_member_pubkey, actor_device_pubkey=excluded.actor_device_pubkey, envelope_digest=excluded.envelope_digest, payload=excluded.payload",
            params![&record.item_id[..], record.status, record.position_seconds as i64, crate::tv::tv_playback_rate_effective(record.playback_rate), record.stamped_at as i64, &record.remote_member_pubkey[..], &record.remote_device_pubkey[..], &record.session_id[..], record.updated_at as i64, &record.actor_member_pubkey[..], &record.actor_device_pubkey[..], &envelope_digest[..], record.encode_to_vec()],
        )?;
        Ok(true)
    }

    fn tv_state_row(&self) -> Result<Option<TvStateRecord>> {
        self.tv_init()?;
        let mut stmt = self.conn.prepare("SELECT item_id, status, position_seconds, playback_rate, stamped_at, remote_member_pubkey, remote_device_pubkey, session_id, updated_at, actor_member_pubkey, actor_device_pubkey, envelope_digest, payload FROM tv_state WHERE id = 1")?;
        let mut rows = stmt.query(params![])?;
        match rows.next()? { Some(row) => Ok(Some(tv_state_from_row(row)?)), None => Ok(None) }
    }

    /// The single held TV state (projection brought current
    /// first), `Ok(None)` when no state has ever been held.
    pub fn tv_state_get(&self) -> Result<Option<TvStateRecord>> {
        self.tv_state_project_pending()?;
        self.tv_state_row()
    }

    pub fn couch_seat_apply_version(&self, record: &CouchSeat, envelope_digest: &[u8; GOSSIP_SEEN_DIGEST_SIZE]) -> Result<bool> {
        self.tv_init()?;
        if record.session_id.len() != crate::tv::ID_SIZE || record.actor_member_pubkey.len() != PUBKEY_SIZE { return Ok(false); }
        if let Some(current) = self.couch_seat_row(&record.actor_member_pubkey, &record.session_id)? {
            if record.updated_at < current.updated_at { return Ok(false); }
            if record.updated_at == current.updated_at {
                if record.encode_to_vec() == current.payload { return Ok(false); }
                if envelope_digest[..] <= current.envelope_digest[..] { return Ok(false); }
            }
        }
        self.conn.execute(
            "INSERT INTO couch_seats (actor_member_pubkey, session_id, seated, updated_at, actor_device_pubkey, envelope_digest, payload) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(actor_member_pubkey, session_id) DO UPDATE SET seated=excluded.seated, updated_at=excluded.updated_at, actor_device_pubkey=excluded.actor_device_pubkey, envelope_digest=excluded.envelope_digest, payload=excluded.payload",
            params![&record.actor_member_pubkey[..], &record.session_id[..], record.seated as i64, record.updated_at as i64, &record.actor_device_pubkey[..], &envelope_digest[..], record.encode_to_vec()],
        )?;
        Ok(true)
    }

    fn couch_seat_row(&self, member: &[u8], session_id: &[u8]) -> Result<Option<CouchSeatRecord>> {
        self.tv_init()?;
        let mut stmt = self.conn.prepare("SELECT session_id, seated, updated_at, actor_member_pubkey, actor_device_pubkey, envelope_digest, payload FROM couch_seats WHERE actor_member_pubkey = ? AND session_id = ?")?;
        let mut rows = stmt.query(params![member, session_id])?;
        match rows.next()? { Some(row) => Ok(Some(couch_seat_from_row(row)?)), None => Ok(None) }
    }

    pub fn couch_seat_get(&self, member: &[u8], session_id: &[u8]) -> Result<Option<CouchSeatRecord>> {
        self.couch_seats_project_pending()?;
        self.couch_seat_row(member, session_id)
    }

    /// Currently seated members for `session_id`: newest
    /// record per member, only `seated = true`, and only
    /// seats with `updated_at` within the last
    /// [`crate::tv::COUCH_SEAT_FRESH_SECONDS`] of `now`
    /// (clients heartbeat; stale seats vanish). Ordered by
    /// member pubkey.
    pub fn couch_seats_current(&self, session_id: &[u8], now: u64) -> Result<Vec<CouchSeatRecord>> {
        self.couch_seats_project_pending()?;
        let cutoff = now.saturating_sub(crate::tv::COUCH_SEAT_FRESH_SECONDS);
        let mut stmt = self.conn.prepare("SELECT session_id, seated, updated_at, actor_member_pubkey, actor_device_pubkey, envelope_digest, payload FROM couch_seats WHERE session_id = ? AND seated = 1 AND updated_at >= ? ORDER BY actor_member_pubkey ASC")?;
        let rows = stmt.query_map(params![session_id, cutoff as i64], couch_seat_from_row)?;
        let mut out = Vec::new();
        for r in rows { out.push(r?); }
        Ok(out)
    }

    pub fn couch_chat_apply(&self, record: &CouchChat, envelope_digest: &[u8; GOSSIP_SEEN_DIGEST_SIZE]) -> Result<bool> {
        self.tv_init()?;
        if record.session_id.len() != crate::tv::ID_SIZE || record.message_id.len() != crate::tv::ID_SIZE { return Ok(false); }
        let exists: bool = {
            let mut stmt = self.conn.prepare("SELECT 1 FROM couch_chat WHERE envelope_digest = ? LIMIT 1")?;
            let mut rows = stmt.query(params![&envelope_digest[..]])?;
            rows.next()?.is_some()
        };
        if exists { return Ok(false); }
        self.conn.execute(
            "INSERT INTO couch_chat (session_id, message_id, kind, text, created_at, actor_member_pubkey, actor_device_pubkey, envelope_digest, payload) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            params![&record.session_id[..], &record.message_id[..], record.kind, record.text, record.created_at as i64, &record.actor_member_pubkey[..], &record.actor_device_pubkey[..], &envelope_digest[..], record.encode_to_vec()],
        )?;
        Ok(true)
    }

    /// Chat lines for `session_id` with `created_at > since`,
    /// ordered by `created_at` then `message_id`. Lines for
    /// old sessions are kept (storage is tiny).
    pub fn couch_chat_list(&self, session_id: &[u8], since: u64) -> Result<Vec<CouchChatRecord>> {
        self.couch_chat_project_pending()?;
        let mut stmt = self.conn.prepare("SELECT session_id, message_id, kind, text, created_at, actor_member_pubkey, actor_device_pubkey, envelope_digest, payload FROM couch_chat WHERE session_id = ? AND created_at > ? ORDER BY created_at ASC, message_id ASC")?;
        let rows = stmt.query_map(params![session_id, since as i64], couch_chat_from_row)?;
        let mut out = Vec::new();
        for r in rows { out.push(r?); }
        Ok(out)
    }

    // -- household config (Phase D1) ------------------------

    /// Create the household-config table if needed.
    pub fn household_config_init(&self) -> Result<()> {
        self.conn.execute_batch(CREATE_HOUSEHOLD_CONFIG)?;
        Ok(())
    }

    /// The household's enabled Apps: the parent-set list
    /// when one is stored, otherwise every base App
    /// ([`DEFAULT_ENABLED_APPS`], the pre-publish state only).
    /// A stored value that does not parse is `Err` (fail closed),
    /// never the defaults.
    pub fn household_enabled_apps(&self) -> Result<Vec<String>> {
        self.household_config_init()?;
        let mut stmt = self
            .conn
            .prepare("SELECT value FROM household_config WHERE key = 'enabled_apps'")?;
        let mut rows = stmt.query(params![])?;
        match rows.next()? {
            Some(row) => {
                let raw: String = row.get(0)?;
                // Fail closed (CS-4): a stored value that does not
                // parse is a config error, never the unrestricted
                // defaults. Only an absent row (no config ever
                // published) reads as the defaults, below.
                let apps: Vec<String> = serde_json::from_str(&raw).map_err(|e| {
                    Error::InvalidArgument(format!(
                        "stored enabled_apps does not parse: {e}"
                    ))
                })?;
                Ok(apps)
            }
            None => Ok(DEFAULT_ENABLED_APPS.iter().map(|s| s.to_string()).collect()),
        }
    }

    /// The household's per-box capability flags: the founder-set
    /// map when one is stored, otherwise empty. Stored under
    /// `household_config` key `box_capabilities` as a JSON object
    /// mapping node pubkey hex -> `{"key_holder": bool}`.
    /// Malformed stored values are logged and read as empty
    /// (fail closed: no box is a key holder).
    pub fn household_box_capabilities(&self) -> Result<BTreeMap<String, BoxCapability>> {
        self.household_config_init()?;
        let mut stmt = self
            .conn
            .prepare("SELECT value FROM household_config WHERE key = 'box_capabilities'")?;
        let mut rows = stmt.query(params![])?;
        match rows.next()? {
            Some(row) => {
                let raw: String = row.get(0)?;
                let parsed: std::result::Result<serde_json::Value, _> =
                    serde_json::from_str(&raw);
                let value = match parsed {
                    Ok(v) => v,
                    Err(e) => {
                        eprintln!(
                            "household config: stored box_capabilities does not parse ({e}); using empty"
                        );
                        return Ok(BTreeMap::new());
                    }
                };
                let Some(object) = value.as_object() else {
                    eprintln!(
                        "household config: stored box_capabilities is not a JSON object; using empty"
                    );
                    return Ok(BTreeMap::new());
                };
                let mut out = BTreeMap::new();
                for (key, entry) in object {
                    let Some(pubkey) = hex_text_to_pubkey(key) else {
                        eprintln!(
                            "household config: stored box_capabilities key {key:?} is not a hex pubkey; skipping"
                        );
                        continue;
                    };
                    let Some(key_holder) =
                        entry.get("key_holder").and_then(|v| v.as_bool())
                    else {
                        eprintln!(
                            "household config: stored box_capabilities entry for {key} has no bool key_holder; skipping"
                        );
                        continue;
                    };
                    let reader_pubkey = match entry.get("reader_pubkey") {
                        None | Some(serde_json::Value::Null) => None,
                        Some(v) => match v.as_str().and_then(hex_text_to_pubkey) {
                            Some(pk) => Some(pk),
                            None => {
                                eprintln!(
                                    "household config: stored box_capabilities entry for {key} has malformed reader_pubkey; skipping reader"
                                );
                                None
                            }
                        },
                    };
                    out.insert(
                        hex_encode_pubkey(&pubkey),
                        BoxCapability { key_holder, reader_pubkey },
                    );
                }
                Ok(out)
            }
            None => Ok(BTreeMap::new()),
        }
    }

    /// The capability map with its founder-attribution metadata.
    pub fn household_box_capabilities_setting(&self) -> Result<BoxCapabilitiesSetting> {
        self.household_config_init()?;
        let caps = self.household_box_capabilities()?;
        let mut stmt = self.conn.prepare(
            "SELECT updated_by, updated_at FROM household_config WHERE key = 'box_capabilities'",
        )?;
        let mut rows = stmt.query(params![])?;
        match rows.next()? {
            Some(row) => {
                let updated_by: Option<Vec<u8>> = row.get(0)?;
                let updated_at: i64 = row.get(1)?;
                Ok(BoxCapabilitiesSetting {
                    caps,
                    updated_by: updated_by
                        .and_then(|b| <[u8; PUBKEY_SIZE]>::try_from(b.as_slice()).ok()),
                    updated_at: updated_at as u64,
                })
            }
            None => Ok(BoxCapabilitiesSetting { caps, updated_by: None, updated_at: 0 }),
        }
    }

    fn household_write_box_capabilities(
        &self,
        caps: &BTreeMap<String, BoxCapability>,
        updated_by: Option<&[u8; PUBKEY_SIZE]>,
        now: u64,
    ) -> Result<()> {
        self.household_config_init()?;
        let mut object = serde_json::Map::new();
        for (key, cap) in caps {
            let Some(pubkey) = hex_text_to_pubkey(key) else {
                return Err(Error::InvalidArgument(format!(
                    "box_capabilities key {key:?} is not a hex pubkey"
                )));
            };
            let mut entry = serde_json::json!({ "key_holder": cap.key_holder });
            if let Some(reader) = cap.reader_pubkey {
                entry["reader_pubkey"] = serde_json::json!(hex_encode_pubkey(&reader));
            }
            object.insert(hex_encode_pubkey(&pubkey), entry);
        }
        let raw = serde_json::Value::Object(object).to_string();
        self.conn.execute(
            "INSERT INTO household_config (key, value, updated_by, updated_at) VALUES ('box_capabilities', ?, ?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_by = excluded.updated_by, updated_at = excluded.updated_at",
            params![raw, updated_by.map(|k| &k[..]), now as i64],
        )?;
        Ok(())
    }

    /// Replace the founder-controlled capability map. A stored
    /// `reader_pubkey` is always preserved: callers never supply it.
    pub fn household_set_box_capabilities(
        &self,
        caps: &BTreeMap<String, BoxCapability>,
        updated_by: &[u8; PUBKEY_SIZE],
        now: u64,
    ) -> Result<()> {
        let existing = self.household_box_capabilities()?;
        let mut merged = caps.clone();
        for (key, cap) in merged.iter_mut() {
            if cap.reader_pubkey.is_none() {
                if let Some(old) = existing.get(key) {
                    cap.reader_pubkey = old.reader_pubkey;
                }
            }
        }
        self.household_write_box_capabilities(&merged, Some(updated_by), now)
    }

    /// Record this node's OWN reader pubkey (self-asserted at
    /// startup). Preserves `key_holder` and the founder attribution.
    pub fn household_record_own_reader_pubkey(
        &self,
        node_pubkey: &[u8; PUBKEY_SIZE],
        reader_pubkey: &[u8; PUBKEY_SIZE],
        now: u64,
    ) -> Result<()> {
        let setting = self.household_box_capabilities_setting()?;
        let key = hex_encode_pubkey(node_pubkey);
        let mut caps = setting.caps;
        let entry = caps.entry(key).or_default();
        if entry.reader_pubkey == Some(*reader_pubkey) && setting.updated_by.is_some() {
            return Ok(());
        }
        entry.reader_pubkey = Some(*reader_pubkey);
        let updated_at = if setting.updated_by.is_some() { setting.updated_at } else { now };
        self.household_write_box_capabilities(&caps, setting.updated_by.as_ref(), updated_at)
    }

    /// Reader pubkeys of boxes flagged `key_holder` (sorted by node key).
    pub fn household_box_reader_pubkeys(&self) -> Result<Vec<[u8; PUBKEY_SIZE]>> {
        let mut out = Vec::new();
        for cap in self.household_box_capabilities()?.values() {
            if cap.key_holder {
                if let Some(reader) = cap.reader_pubkey {
                    if !out.contains(&reader) {
                        out.push(reader);
                    }
                }
            }
        }
        Ok(out)
    }

    /// Merge a peer box-capabilities value: only founder-attributed,
    /// strictly newer wins (mirrors `roster_merge_monitoring`).
    /// A local reader pubkey survives when the incoming entry has none.
    pub fn roster_merge_box_capabilities(
        &self,
        incoming: &BoxCapabilitiesSetting,
    ) -> Result<bool> {
        let Some(updated_by) = incoming.updated_by else { return Ok(false) };
        let Some(founder) = self.member_role_founders_pubkey()? else { return Ok(false) };
        if updated_by != founder {
            return Ok(false);
        }
        let local = self.household_box_capabilities_setting()?;
        if incoming.updated_at <= local.updated_at {
            return Ok(false);
        }
        let mut caps = incoming.caps.clone();
        for (key, cap) in caps.iter_mut() {
            if cap.reader_pubkey.is_none() {
                if let Some(old) = local.caps.get(key) {
                    cap.reader_pubkey = old.reader_pubkey;
                }
            }
        }
        self.household_write_box_capabilities(&caps, Some(&updated_by), incoming.updated_at)?;
        Ok(true)
    }

    /// Replace the enabled-Apps list (parent-only at the API
    /// layer; `updated_by`/`now` are the audit fact).
    pub fn household_set_enabled_apps(
        &self,
        apps: &[String],
        updated_by: &[u8; PUBKEY_SIZE],
        now: u64,
    ) -> Result<()> {
        self.household_config_init()?;
        let raw = serde_json::to_string(apps)
            .map_err(|e| Error::InvalidArgument(format!("enabled_apps does not serialize: {e}")))?;
        self.conn.execute(
            "INSERT INTO household_config (key, value, updated_by, updated_at) VALUES ('enabled_apps', ?, ?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_by = excluded.updated_by, updated_at = excluded.updated_at",
            params![raw, &updated_by[..], now as i64],
        )?;
        Ok(())
    }

    /// The household display name (P4): the admin-set name
    /// stored under `household_config` key `household_name`,
    /// or empty when no admin has set one. Clients show the
    /// empty value as "unnamed" and must surface it as unset,
    /// never invent a name.
    pub fn household_name(&self) -> Result<String> {
        self.household_config_init()?;
        let mut stmt = self
            .conn
            .prepare("SELECT value FROM household_config WHERE key = 'household_name'")?;
        let mut rows = stmt.query(params![])?;
        match rows.next()? {
            Some(row) => Ok(row.get(0)?),
            None => Ok(String::new()),
        }
    }

    /// Replace the household display name (admin-only at the
    /// API layer; `updated_by`/`now` are the audit fact).
    pub fn household_set_name(
        &self,
        name: &str,
        updated_by: &[u8; PUBKEY_SIZE],
        now: u64,
    ) -> Result<()> {
        self.household_config_init()?;
        self.conn.execute(
            "INSERT INTO household_config (key, value, updated_by, updated_at) VALUES ('household_name', ?, ?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_by = excluded.updated_by, updated_at = excluded.updated_at",
            params![name, &updated_by[..], now as i64],
        )?;
        Ok(())
    }

    /// Whether `member` may run household-admin actions
    /// (`founder` or `super_user`). Parent links are ignored.
    pub fn is_household_parent(&self, member: &[u8; PUBKEY_SIZE]) -> Result<bool> {
        self.member_is_admin(member)
    }

    /// Register a user directly (founding bootstrap and tests):
    /// an active `users` row for `user_pubkey` under `username`.
    /// A no-op when the pubkey is already registered.
    pub fn user_register(&self, user_pubkey: &[u8; PUBKEY_SIZE], username: &str) -> Result<()> {
        self.user_register_with_role(user_pubkey, username, HouseholdMemberRole::User)
    }

    /// Register with an explicit role (e.g. founding bootstrap).
    pub fn user_register_with_role(
        &self,
        user_pubkey: &[u8; PUBKEY_SIZE],
        username: &str,
        role: HouseholdMemberRole,
    ) -> Result<()> {
        self.users_member_role_init()?;
        self.conn.execute(
            "INSERT INTO users (pubkey, username, is_active, role) VALUES (?, ?, 1, ?) ON CONFLICT(pubkey) DO NOTHING",
            params![hex_encode_pubkey(user_pubkey), username, role.as_str()],
        )?;
        Ok(())
    }

    /// How many users are registered (any active state). The
    /// founding bootstrap refuses to run unless this is 0.
    pub fn user_count(&self) -> Result<u64> {
        let count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM users", [], |row| row.get(0))?;
        Ok(count as u64)
    }

    /// Delete a peer by hostname; returns whether a row was removed.
    /// The C package has no remove operation (its header lists only
    /// add/touch/list/get); this is provided because the porting
    /// task asks for add/list/remove coverage. It is a plain
    /// `DELETE FROM gossip_peers WHERE hostname = ?`.
    pub fn gossip_peers_remove(&self, hostname: &str) -> Result<bool> {
        self.gossip_peers_init()?;
        let changed = self.conn.execute(
            "DELETE FROM gossip_peers WHERE hostname = ?",
            params![hostname],
        )?;
        Ok(changed > 0)
    }
    // -- permissions.c --------------------------------------------------

    fn user_id_by_pubkey(&self, user_pubkey: &[u8; PUBKEY_SIZE]) -> Result<Option<i64>> {
        let hex = hex_encode_pubkey(user_pubkey);
        let mut stmt = self.conn.prepare(SQL_SELECT_USER_BY_PUBKEY)?;
        let mut rows = stmt.query(params![hex])?;
        match rows.next()? {
            Some(row) => Ok(Some(row.get::<_, i64>(0)?)),
            None => Ok(None),
        }
    }

    /// `user_exists`: registered and `is_active = 1`. `Ok(false)`
    /// is genuine absence only; a storage failure is `Err`, never
    /// read as not-a-member (error taxonomy, CS-4).
    pub fn user_exists(&self, user_pubkey: &[u8; PUBKEY_SIZE]) -> Result<bool> {
        let hex = hex_encode_pubkey(user_pubkey);
        let mut stmt = self.conn.prepare(SQL_SELECT_USER_BY_PUBKEY)?;
        let mut rows = stmt.query(params![hex])?;
        match rows.next()? {
            // Column 6 is is_active in SQL_SELECT_USER_BY_PUBKEY.
            Some(row) => Ok(row.get::<_, i64>(6)? == 1),
            None => Ok(false),
        }
    }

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
fn blob_to_array<const N: usize>(blob: &[u8]) -> [u8; N] {
    let mut out = [0u8; N];
    if blob.len() == N {
        out.copy_from_slice(blob);
    }
    out
}

/// [`blob_to_array`] for nullable pubkey columns: NULL (or a
/// wrong-length blob) reads as `None`.
fn blob_to_opt_pubkey(blob: Option<Vec<u8>>) -> Option<[u8; PUBKEY_SIZE]> {
    let blob = blob?;
    if blob.len() == PUBKEY_SIZE {
        Some(blob_to_array(&blob))
    } else {
        None
    }
}

/// Insert (or refresh) a device row from an already-verified
/// certificate: the write half of [`Store::device_add`], shared
/// with the enrollment completion transaction so both paths
/// store exactly the same row.
fn insert_device_row(
    conn: &Connection,
    cert: &DeviceCertificate,
    cert_bytes: &[u8],
    cert_hash: &[u8; 32],
    now: u64,
) -> Result<()> {
    insert_device_row_with_backup(conn, cert, cert_bytes, cert_hash, now, None)
}

fn insert_device_row_with_backup(
    conn: &Connection,
    cert: &DeviceCertificate,
    cert_bytes: &[u8],
    cert_hash: &[u8; 32],
    now: u64,
    backup_pubkey: Option<&[u8; PUBKEY_SIZE]>,
) -> Result<()> {
    conn.execute(
        "INSERT INTO devices (member_pubkey, device_pubkey, label, cert, cert_hash, status, issued_at, expires_at, revoked_at, created_at, updated_at, backup_pubkey) VALUES (?, ?, ?, ?, ?, 'active', ?, ?, NULL, ?, ?, ?) ON CONFLICT(member_pubkey, device_pubkey) DO UPDATE SET label=excluded.label, cert=excluded.cert, cert_hash=excluded.cert_hash, status='active', issued_at=excluded.issued_at, expires_at=excluded.expires_at, revoked_at=NULL, updated_at=excluded.updated_at, backup_pubkey=excluded.backup_pubkey",
        params![
            &cert.member_pubkey[..],
            &cert.device_pubkey[..],
            cert.label,
            cert_bytes,
            &cert_hash[..],
            cert.issued_at as i64,
            cert.expires_at as i64,
            now as i64,
            now as i64,
            backup_pubkey.map(|k| &k[..]),
        ],
    )?;
    Ok(())
}

/// Insert one enrollment audit row; returns its row id. Shared
/// by [`Store::pairing_complete`] and [`Store::founder_setup`]
/// (each inside its own transaction).
fn insert_enrollment_row(conn: &Connection, record: &EnrollmentRecord) -> Result<i64> {
    conn.execute(
        "INSERT INTO enrollments (member_pubkey, device_pubkey, cert_hash, approver_kind, approver_member_pubkey, approver_device_pubkey, approval_signature, approval_timestamp, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        params![
            &record.member_pubkey[..],
            &record.device_pubkey[..],
            &record.cert_hash[..],
            record.approver_kind,
            record.approver_member_pubkey.as_ref().map(|k| &k[..]),
            record.approver_device_pubkey.as_ref().map(|k| &k[..]),
            record.approval_signature,
            record.approval_timestamp as i64,
            record.created_at as i64,
        ],
    )?;
    Ok(conn.last_insert_rowid())
}

fn pairing_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<PairingRecord> {
    let code_blob: Vec<u8> = row.get(0)?;
    let member_blob: Vec<u8> = row.get(1)?;
    let device_blob: Vec<u8> = row.get(2)?;
    let hash_blob: Vec<u8> = row.get(5)?;
    Ok(PairingRecord {
        code_hash: blob_to_array(&code_blob),
        member_pubkey: blob_to_array(&member_blob),
        device_pubkey: blob_to_array(&device_blob),
        display_name: row.get(3)?,
        cert: row.get(4)?,
        cert_hash: blob_to_array(&hash_blob),
        status: row.get(6)?,
        created_at: row.get::<_, i64>(7)? as u64,
        expires_at: row.get::<_, i64>(8)? as u64,
        used_at: row.get::<_, Option<i64>>(9)?.map(|v| v as u64),
        invite_id: row.get(10)?,
        is_fledgling: row.get::<_, i64>(11)? != 0,
        fledgling_sponsor_member_pubkey: row
            .get::<_, Option<Vec<u8>>>(12)?
            .and_then(|blob| <[u8; PUBKEY_SIZE]>::try_from(blob.as_slice()).ok()),
        remote_invite_id: row.get(13)?,
    })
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

fn push_token_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<PushTokenRecord> {
    let member_blob: Vec<u8> = row.get(0)?;
    let device_blob: Vec<u8> = row.get(1)?;
    Ok(PushTokenRecord {
        member_pubkey: blob_to_array(&member_blob),
        device_pubkey: blob_to_array(&device_blob),
        platform: row.get(2)?,
        token: row.get(3)?,
        environment: row.get(4)?,
        updated_at: row.get::<_, i64>(5)? as u64,
    })
}

fn call_stats_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<CallStatsRecord> {
    let member_blob: Vec<u8> = row.get(9)?;
    let device_blob: Vec<u8> = row.get(10)?;
    Ok(CallStatsRecord {
        id: row.get(0)?,
        call_id: row.get(1)?,
        role: row.get(2)?,
        duration_seconds: row.get(3)?,
        path: row.get(4)?,
        packets_lost_pct: row.get(5)?,
        jitter_ms: row.get(6)?,
        rtt_ms: row.get(7)?,
        ended_reason: row.get(8)?,
        member_pubkey: blob_to_array(&member_blob),
        device_pubkey: blob_to_array(&device_blob),
        received_at: row.get::<_, i64>(11)? as u64,
    })
}

fn stream_token_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<StreamTokenRecord> {
    let hash_blob: Vec<u8> = row.get(0)?;
    let member_blob: Vec<u8> = row.get(1)?;
    Ok(StreamTokenRecord {
        token_hash: blob_to_array(&hash_blob),
        member_pubkey: blob_to_array(&member_blob),
        blob_id: row.get(2)?,
        created_at: row.get::<_, i64>(3)? as u64,
        expires_at: row.get::<_, i64>(4)? as u64,
    })
}

fn presence_challenge_from_row(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<PresenceChallengeRecord> {
    let code_blob: Vec<u8> = row.get(0)?;
    let nonce_blob: Vec<u8> = row.get(1)?;
    Ok(PresenceChallengeRecord {
        code_hash: blob_to_array(&code_blob),
        nonce_hash: blob_to_array(&nonce_blob),
        status: row.get(2)?,
        created_at: row.get::<_, i64>(3)? as u64,
        expires_at: row.get::<_, i64>(4)? as u64,
        used_at: row.get::<_, Option<i64>>(5)?.map(|v| v as u64),
    })
}

fn enrollment_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<EnrollmentRecord> {
    let member_blob: Vec<u8> = row.get(1)?;
    let device_blob: Vec<u8> = row.get(2)?;
    let hash_blob: Vec<u8> = row.get(3)?;
    Ok(EnrollmentRecord {
        id: row.get(0)?,
        member_pubkey: blob_to_array(&member_blob),
        device_pubkey: blob_to_array(&device_blob),
        cert_hash: blob_to_array(&hash_blob),
        approver_kind: row.get(4)?,
        approver_member_pubkey: blob_to_opt_pubkey(row.get(5)?),
        approver_device_pubkey: blob_to_opt_pubkey(row.get(6)?),
        approval_signature: row.get(7)?,
        approval_timestamp: row.get::<_, i64>(8)? as u64,
        created_at: row.get::<_, i64>(9)? as u64,
    })
}

fn device_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<DeviceEntry> {
    let member_blob: Vec<u8> = row.get(0)?;
    let device_blob: Vec<u8> = row.get(1)?;
    let hash_blob: Vec<u8> = row.get(4)?;
    let mut member_pubkey = [0u8; PUBKEY_SIZE];
    if member_blob.len() == PUBKEY_SIZE {
        member_pubkey.copy_from_slice(&member_blob);
    }
    let mut device_pubkey = [0u8; PUBKEY_SIZE];
    if device_blob.len() == PUBKEY_SIZE {
        device_pubkey.copy_from_slice(&device_blob);
    }
    let mut cert_hash = [0u8; 32];
    if hash_blob.len() == 32 {
        cert_hash.copy_from_slice(&hash_blob);
    }
    let status_text: String = row.get(5)?;
    Ok(DeviceEntry {
        member_pubkey,
        device_pubkey,
        label: row.get(2)?,
        cert: row.get(3)?,
        cert_hash,
        status: DeviceStatus::from_db(&status_text),
        issued_at: row.get::<_, i64>(6)? as u64,
        expires_at: row.get::<_, i64>(7)? as u64,
        revoked_at: row.get::<_, Option<i64>>(8)?.map(|v| v as u64),
        created_at: row.get::<_, i64>(9)? as u64,
        updated_at: row.get::<_, i64>(10)? as u64,
        backup_pubkey: blob_to_opt_pubkey(row.get(11)?),
    })
}

fn session_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<SessionRecord> {
    fn key32(blob: Vec<u8>) -> [u8; PUBKEY_SIZE] {
        let mut key = [0u8; PUBKEY_SIZE];
        if blob.len() == PUBKEY_SIZE {
            key.copy_from_slice(&blob);
        }
        key
    }
    Ok(SessionRecord {
        session_id: row.get(0)?,
        owner_device_pubkey: key32(row.get(1)?),
        group_id: row.get(2)?,
        sender_member_pubkey: key32(row.get(3)?),
        sender_device_pubkey: key32(row.get(4)?),
        direction: row.get(5)?,
        chain_key: row.get(6)?,
        next_index: row.get::<_, i64>(7)? as u64,
        created_at: row.get::<_, i64>(8)? as u64,
        updated_at: row.get::<_, i64>(9)? as u64,
    })
}

fn group_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<GroupRecord> {
    let creator_blob: Vec<u8> = row.get(2)?;
    let mut creator_pubkey = [0u8; PUBKEY_SIZE];
    if creator_blob.len() == PUBKEY_SIZE {
        creator_pubkey.copy_from_slice(&creator_blob);
    }
    let archived_at: Option<i64> = row.get(4).unwrap_or(None);
    Ok(GroupRecord {
        group_id: row.get(0)?,
        name: row.get(1)?,
        creator_pubkey,
        created_at: row.get::<_, i64>(3)? as u64,
        archived_at: archived_at.map(|v| v as u64),
        is_bulletin: row.get::<_, i64>(5)? != 0,
    })
}

fn event_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<EventRecord> {
    let creator_blob: Vec<u8> = row.get(9)?;
    let mut created_by = [0u8; PUBKEY_SIZE];
    if creator_blob.len() == PUBKEY_SIZE {
        created_by.copy_from_slice(&creator_blob);
    }
    let digest_blob: Vec<u8> = row.get(13)?;
    let mut envelope_digest = [0u8; GOSSIP_SEEN_DIGEST_SIZE];
    if digest_blob.len() == GOSSIP_SEEN_DIGEST_SIZE {
        envelope_digest.copy_from_slice(&digest_blob);
    }
    Ok(EventRecord {
        event_id: row.get(0)?,
        title: row.get(1)?,
        notes: row.get(2)?,
        location: row.get(3)?,
        start_unix: row.get(4)?,
        end_unix: row.get(5)?,
        timezone: row.get(6)?,
        all_day: row.get::<_, i64>(7)? != 0,
        rrule: row.get(8)?,
        created_by,
        created_at: row.get::<_, i64>(10)? as u64,
        updated_at: row.get::<_, i64>(11)? as u64,
        deleted: row.get::<_, i64>(12)? != 0,
        envelope_digest,
        payload: row.get(14)?,
    })
}

fn reaction_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<ReactionRecord> {
    let actor_blob: Vec<u8> = row.get(4)?;
    let mut actor_member_pubkey = [0u8; PUBKEY_SIZE];
    if actor_blob.len() == PUBKEY_SIZE {
        actor_member_pubkey.copy_from_slice(&actor_blob);
    }
    let digest_blob: Vec<u8> = row.get(6)?;
    let mut envelope_digest = [0u8; GOSSIP_SEEN_DIGEST_SIZE];
    if digest_blob.len() == GOSSIP_SEEN_DIGEST_SIZE {
        envelope_digest.copy_from_slice(&digest_blob);
    }
    Ok(ReactionRecord {
        target_id: row.get(0)?,
        context: row.get(1)?,
        emoji: row.get(2)?,
        removed: row.get::<_, i64>(3)? != 0,
        actor_member_pubkey,
        updated_at: row.get::<_, i64>(5)? as u64,
        envelope_digest,
        payload: row.get(7)?,
    })
}

fn blob_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<BlobRecord> {
    let digest_blob: Vec<u8> = row.get(11)?;
    let mut envelope_digest = [0u8; GOSSIP_SEEN_DIGEST_SIZE];
    if digest_blob.len() == GOSSIP_SEEN_DIGEST_SIZE {
        envelope_digest.copy_from_slice(&digest_blob);
    }
    let payload: Vec<u8> = row.get(12)?;
    let library = BlobAnnouncement::decode(payload.as_slice()).map(|a| a.library).unwrap_or(false);
    Ok(BlobRecord {
        blob_id: row.get(0)?,
        size: row.get::<_, i64>(1)? as u64,
        kind: row.get(2)?,
        filename: row.get(3)?,
        sender_member_pubkey: row.get(4)?,
        sender_device_pubkey: row.get(5)?,
        group_id: row.get::<_, Option<Vec<u8>>>(6)?.unwrap_or_default(),
        session_id: row.get::<_, Option<Vec<u8>>>(7)?.unwrap_or_default(),
        created_at: row.get::<_, i64>(8)? as u64,
        updated_at: row.get::<_, i64>(9)? as u64,
        deleted: row.get::<_, i64>(10)? != 0,
        envelope_digest,
        payload,
        library,
    })
}

fn watch_item_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<WatchItemRecord> {
    let digest_blob: Vec<u8> = row.get(15)?;
    let mut envelope_digest = [0u8; GOSSIP_SEEN_DIGEST_SIZE];
    if digest_blob.len() == GOSSIP_SEEN_DIGEST_SIZE { envelope_digest.copy_from_slice(&digest_blob); }
    Ok(WatchItemRecord {
        item_id: row.get(0)?, title: row.get(1)?, kind: row.get(2)?, show_title: row.get(3)?,
        season: row.get::<_, i64>(4)? as u32, episode: row.get::<_, i64>(5)? as u32,
        runtime_seconds: row.get::<_, i64>(6)? as u64, media_blob_id: row.get(7)?,
        poster_blob_id: row.get::<_, Option<Vec<u8>>>(8)?.unwrap_or_default(),
        format: row.get(9)?, added_by_member_pubkey: row.get(10)?,
        added_by_device_pubkey: row.get(11)?, created_at: row.get::<_, i64>(12)? as u64,
        updated_at: row.get::<_, i64>(13)? as u64, deleted: row.get::<_, i64>(14)? != 0,
        envelope_digest, payload: row.get(16)?,
    })
}

fn call_signal_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<CallSignalRecord> {
    let digest_blob: Vec<u8> = row.get(9)?;
    let mut envelope_digest = [0u8; GOSSIP_SEEN_DIGEST_SIZE];
    if digest_blob.len() == GOSSIP_SEEN_DIGEST_SIZE { envelope_digest.copy_from_slice(&digest_blob); }
    Ok(CallSignalRecord {
        call_id: row.get(0)?, kind: row.get(1)?,
        from_member_pubkey: row.get(2)?, from_device_pubkey: row.get(3)?,
        to_member_pubkey: row.get(4)?, to_device_pubkey: row.get(5)?,
        media_fingerprint: row.get(6)?, payload: row.get(7)?,
        created_at: row.get::<_, i64>(8)? as u64,
        envelope_digest, payload_bytes: row.get(10)?,
    })
}

fn tv_state_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<TvStateRecord> {
    let digest_blob: Vec<u8> = row.get(11)?;
    let mut envelope_digest = [0u8; GOSSIP_SEEN_DIGEST_SIZE];
    if digest_blob.len() == GOSSIP_SEEN_DIGEST_SIZE { envelope_digest.copy_from_slice(&digest_blob); }
    Ok(TvStateRecord {
        item_id: row.get::<_, Option<Vec<u8>>>(0)?.unwrap_or_default(), status: row.get(1)?,
        position_seconds: row.get::<_, i64>(2)? as u64,
        playback_rate: crate::tv::tv_playback_rate_effective(row.get::<_, f64>(3)?),
        stamped_at: row.get::<_, i64>(4)? as u64,
        remote_member_pubkey: row.get::<_, Option<Vec<u8>>>(5)?.unwrap_or_default(),
        remote_device_pubkey: row.get::<_, Option<Vec<u8>>>(6)?.unwrap_or_default(),
        session_id: row.get::<_, Option<Vec<u8>>>(7)?.unwrap_or_default(),
        updated_at: row.get::<_, i64>(8)? as u64,
        actor_member_pubkey: row.get::<_, Option<Vec<u8>>>(9)?.unwrap_or_default(),
        actor_device_pubkey: row.get::<_, Option<Vec<u8>>>(10)?.unwrap_or_default(),
        envelope_digest, payload: row.get(12)?,
    })
}

fn couch_seat_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<CouchSeatRecord> {
    let digest_blob: Vec<u8> = row.get(5)?;
    let mut envelope_digest = [0u8; GOSSIP_SEEN_DIGEST_SIZE];
    if digest_blob.len() == GOSSIP_SEEN_DIGEST_SIZE { envelope_digest.copy_from_slice(&digest_blob); }
    Ok(CouchSeatRecord {
        session_id: row.get(0)?, seated: row.get::<_, i64>(1)? != 0,
        updated_at: row.get::<_, i64>(2)? as u64, actor_member_pubkey: row.get(3)?,
        actor_device_pubkey: row.get(4)?, envelope_digest, payload: row.get(6)?,
    })
}

fn couch_chat_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<CouchChatRecord> {
    let digest_blob: Vec<u8> = row.get(7)?;
    let mut envelope_digest = [0u8; GOSSIP_SEEN_DIGEST_SIZE];
    if digest_blob.len() == GOSSIP_SEEN_DIGEST_SIZE { envelope_digest.copy_from_slice(&digest_blob); }
    Ok(CouchChatRecord {
        session_id: row.get(0)?, message_id: row.get(1)?, kind: row.get(2)?, text: row.get(3)?,
        created_at: row.get::<_, i64>(4)? as u64, actor_member_pubkey: row.get(5)?,
        actor_device_pubkey: row.get(6)?, envelope_digest, payload: row.get(8)?,
    })
}

fn game_record_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<GameRecordRow> {
    let digest_blob: Vec<u8> = row.get(9)?;
    let mut envelope_digest = [0u8; GOSSIP_SEEN_DIGEST_SIZE];
    if digest_blob.len() == GOSSIP_SEEN_DIGEST_SIZE { envelope_digest.copy_from_slice(&digest_blob); }
    let players_blob: Vec<u8> = row.get(6)?;
    let players = players_blob.chunks_exact(PUBKEY_SIZE).map(|c| c.to_vec()).collect();
    Ok(GameRecordRow {
        game_id: row.get(0)?, seq: row.get::<_, i64>(1)? as u64, kind: row.get(2)?, game_kind: row.get(3)?,
        actor_member_pubkey: row.get(4)?, actor_device_pubkey: row.get(5)?, players,
        payload: row.get(7)?, created_at: row.get::<_, i64>(8)? as u64, envelope_digest, payload_bytes: row.get(10)?,
    })
}

fn game_chat_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<GameChatRow> {
    let digest_blob: Vec<u8> = row.get(6)?;
    let mut envelope_digest = [0u8; GOSSIP_SEEN_DIGEST_SIZE];
    if digest_blob.len() == GOSSIP_SEEN_DIGEST_SIZE { envelope_digest.copy_from_slice(&digest_blob); }
    Ok(GameChatRow {
        game_id: row.get(0)?, chat_id: row.get(1)?, text: row.get(2)?,
        created_at: row.get::<_, i64>(3)? as u64, actor_member_pubkey: row.get(4)?,
        actor_device_pubkey: row.get(5)?, envelope_digest, payload: row.get(7)?,
    })
}

fn missed_note_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<MissedNoteRecord> {
    let digest_blob: Vec<u8> = row.get(8)?;
    let mut envelope_digest = [0u8; GOSSIP_SEEN_DIGEST_SIZE];
    if digest_blob.len() == GOSSIP_SEEN_DIGEST_SIZE { envelope_digest.copy_from_slice(&digest_blob); }
    Ok(MissedNoteRecord {
        call_id: row.get(0)?, caller_member_pubkey: row.get(1)?,
        caller_device_pubkey: row.get(2)?, callee_member_pubkey: row.get(3)?,
        created_at: row.get::<_, i64>(4)? as u64,
        voice_blob_id: row.get::<_, Option<Vec<u8>>>(5)?.unwrap_or_default(),
        voice_duration_seconds: row.get::<_, i64>(6)? as u64,
        voice_format: row.get(7)?,
        envelope_digest, payload_bytes: row.get(9)?,
    })
}

fn watch_progress_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<WatchProgressRecord> {
    let digest_blob: Vec<u8> = row.get(6)?;
    let mut envelope_digest = [0u8; GOSSIP_SEEN_DIGEST_SIZE];
    if digest_blob.len() == GOSSIP_SEEN_DIGEST_SIZE { envelope_digest.copy_from_slice(&digest_blob); }
    Ok(WatchProgressRecord {
        actor_member_pubkey: row.get(0)?, item_id: row.get(1)?,
        position_seconds: row.get::<_, i64>(2)? as u64, watched: row.get::<_, i64>(3)? != 0,
        updated_at: row.get::<_, i64>(4)? as u64, actor_device_pubkey: row.get(5)?,
        envelope_digest, payload: row.get(7)?,
    })
}

fn location_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<LocationRecord> {
    let actor_blob: Vec<u8> = row.get(0)?;
    let mut actor_member_pubkey = [0u8; PUBKEY_SIZE];
    if actor_blob.len() == PUBKEY_SIZE {
        actor_member_pubkey.copy_from_slice(&actor_blob);
    }
    let digest_blob: Vec<u8> = row.get(6)?;
    let mut envelope_digest = [0u8; GOSSIP_SEEN_DIGEST_SIZE];
    if digest_blob.len() == GOSSIP_SEEN_DIGEST_SIZE {
        envelope_digest.copy_from_slice(&digest_blob);
    }
    Ok(LocationRecord {
        actor_member_pubkey,
        latitude: row.get(1)?,
        longitude: row.get(2)?,
        accuracy: row.get(3)?,
        sharing_off: row.get::<_, i64>(4)? != 0,
        updated_at: row.get::<_, i64>(5)? as u64,
        envelope_digest,
        payload: row.get(7)?,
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

#[allow(dead_code)]
struct RawMessageRow {
    id: i64,
    version: u32,
    timestamp: u64,
    sender: Vec<u8>,
    recipient: Vec<u8>,
    group_id: Option<Vec<u8>>,
    payload_nonce: Vec<u8>,
    ephemeral_pubkey: Vec<u8>,
    encrypted_payload: Vec<u8>,
    signature: Vec<u8>,
}

struct RawLocationRow {
    id: i64,
    timestamp: u64,
    payload_nonce: Vec<u8>,
    ephemeral_pubkey: Vec<u8>,
    encrypted_payload: Vec<u8>,
    signature: Vec<u8>,
    is_envelope: bool,
}
#[cfg(test)]
mod tests {
    use super::*;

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
    fn schema_creation_idempotent_and_migration() {
        let store = Store::open_in_memory().unwrap();
        store.init_schema().unwrap();
        // Running schema creation twice must succeed (IF NOT EXISTS).
        store.init_schema().unwrap();
        for table in [
            "gossip_messages",
            "gossip_envelopes",
            "gossip_envelope_recipients",
            "users",
            "roles",
            "permissions",
            "user_roles",
            "role_permissions",
            "transaction_permissions",
            "gossip_seen",
            "nodes",
            "user_messages",
            "message_recipients",
            "location_updates",
            "location_keywraps",
            "gossip_peers",
            "node_trust",
        ] {
            assert!(table_exists(&store, table), "missing table {table}");
        }
        // Schema versioning: init_schema stamps the current version.
        assert_eq!(store.schema_check_version().unwrap(), CURRENT_SCHEMA_VERSION);
        store.schema_set_version(CURRENT_SCHEMA_VERSION).unwrap();
        assert_eq!(store.schema_check_version().unwrap(), 2);

        // Migration path on a fresh database: 0 -> 1, then 1 -> 2.
        let fresh = Store::open_in_memory().unwrap();
        fresh.schema_migrate(0, 1).unwrap();
        assert_eq!(fresh.schema_check_version().unwrap(), 1);
        assert!(table_exists(&fresh, "gossip_envelopes"));
        fresh.schema_migrate(1, 2).unwrap();
        assert_eq!(fresh.schema_check_version().unwrap(), 2);
        assert!(table_exists(&fresh, "nodes"));
        assert!(fresh.schema_migrate(2, 3).is_err());
        // A direct 0 -> 2 request chains through 1.
        let direct = Store::open_in_memory().unwrap();
        direct.schema_migrate(0, CURRENT_SCHEMA_VERSION).unwrap();
        assert_eq!(direct.schema_check_version().unwrap(), 2);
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
        assert_eq!(store.schema_check_version().unwrap(), CURRENT_SCHEMA_VERSION);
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
            home.actor_member_enrolled_at(&key, 100),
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
            hood.actor_member_enrolled_at(&key, 100),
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
        assert_eq!(store.actor_member_enrolled_at(&mallory, 100).unwrap(), false);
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
        hood.neighborhood_member_admit(&founder, "Household", &nfounder, 100, b"sig")
            .unwrap();
        assert!(hood
            .neighborhood_member_accept(&founder, 100, b"sig")
            .unwrap());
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
        assert!(home.is_parent_class_member(&founder).unwrap());
        assert!(home.is_parent_class_member(&super_user).unwrap());
        assert!(!home.is_parent_class_member(&user).unwrap());
        assert!(!home.is_parent_class_member(&stranger).unwrap());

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
        hood.neighborhood_member_admit(&hf_pk, "Household B", &nf_pk, 100, b"sig")
            .unwrap();
        assert!(hood.neighborhood_member_accept(&hf_pk, 101, b"sig").unwrap());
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
        assert!(hood.is_parent_class_member(&hf_pk).unwrap());
        assert!(!hood.is_parent_class_member(&member_pk).unwrap());
        assert!(!hood.is_parent_class_member(&stranger).unwrap());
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
        hood.neighborhood_member_admit(&hf_pk, "Household B", &nf_pk, 100, b"sig")
            .unwrap();
        assert!(hood.neighborhood_member_accept(&hf_pk, 101, b"sig").unwrap());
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
        hood.neighborhood_member_admit(&nf_pk, "Founding Household", &nf_pk, 100, b"sig")
            .unwrap();
        assert!(hood.neighborhood_member_accept(&nf_pk, 100, b"sig").unwrap());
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
        // migration that reconstruction runs: their rowid order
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
            store.message_store_init().unwrap();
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
    /// peers table) keeps its trust after the split: the first
    /// trust/peer operation migrates the legacy values.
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
        store.node_trust_init().unwrap();
        let entry = store.node_trust_get(&key).unwrap().unwrap();
        assert_eq!(entry.source, "pairing");
        assert!(store.gossip_ingest_sender_is_authorized(&key).unwrap());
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
        store.recovery_approvers_init().unwrap();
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
        // Any visibility operation runs the migration.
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
        store
            .neighborhood_member_admit(&founder, "Family B", &founder, 100, &[])
            .unwrap();
        store.neighborhood_member_accept(&founder, 101, &[]).unwrap();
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
        store
            .neighborhood_member_admit(&founder, "Family C", &founder, 100, &[])
            .unwrap();
        store.neighborhood_member_accept(&founder, 101, &[]).unwrap();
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
        store.missed_notes_init().unwrap();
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
}










