//! Box-to-box sync, step 1: the household fingerprint and the
//! check-in comparison.
//!
//! Settled shape (sync-plan.md): every box in a household mesh
//! holds the same signed envelope store; there is no primary.
//! Before moving any records, boxes compare a compact
//! FINGERPRINT of what they hold. The fingerprint is per
//! content type: a record count plus a hash of that type's
//! envelope signing digests, sorted before hashing — so the
//! hash is a pure function of the SET of records and two
//! boxes holding the same records agree byte-for-byte,
//! whatever order the records arrived in.
//!
//! The comparison is deliberately honest about what a
//! count+hash can and cannot say:
//! - same hash: the boxes hold the same set for that type.
//! - different counts: one box is ahead on count (a hint,
//!   not proof — it could still miss a record the other has).
//! - same count, different hash: the sets have DIVERGED;
//!   only a digest-level exchange (step 2) can reconcile.
//!
//! Steps 2-4 add the catch-up itself on top of the
//! comparison: digest exchange, pull, the automatic round,
//! node-signed box auth, and blob transfer.

pub(crate) mod tables;
pub(crate) mod routes;

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use prost::Message as _;
use sha2::{Digest, Sha256};

use crate::proto::{Envelope, Message};
use crate::store::{Result, Store};

/// One content type's slice of the household fingerprint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypeFingerprint {
    pub content_type: u32,
    pub count: u64,
    /// SHA-256 of the type's envelope signing digests,
    /// sorted ascending and concatenated.
    pub hash: [u8; 32],
}

/// Build the fingerprint from raw (content type, digest)
/// pairs — a box's whole envelope set, in any order.
pub fn fingerprint_from_digests(digests: &[(u32, [u8; 32])]) -> Vec<TypeFingerprint> {
    let mut by_type: BTreeMap<u32, Vec<[u8; 32]>> = BTreeMap::new();
    for (content_type, digest) in digests {
        by_type.entry(*content_type).or_default().push(*digest);
    }
    by_type
        .into_iter()
        .map(|(content_type, mut set)| {
            set.sort_unstable();
            set.dedup();
            let mut hasher = Sha256::new();
            for digest in &set {
                hasher.update(digest);
            }
            TypeFingerprint {
                content_type,
                count: set.len() as u64,
                hash: hasher.finalize().into(),
            }
        })
        .collect()
}

/// This box's household fingerprint, from its envelope store.
pub fn household_fingerprint(store: &Store) -> Result<Vec<TypeFingerprint>> {
    Ok(fingerprint_from_digests(
        &store.gossip_store_envelope_digests()?,
    ))
}

/// The blob set's fingerprint: how many blobs a box holds,
/// plus a hash of the sorted blob ids. Blob ids are content
/// hashes, not signing digests, so the hash input is
/// domain-separated — the two kinds of set must never be
/// able to compare equal by accident.
pub fn blob_fingerprint(ids: &[[u8; 32]]) -> TypeFingerprint {
    let mut set = ids.to_vec();
    set.sort_unstable();
    set.dedup();
    let mut hasher = Sha256::new();
    hasher.update(b"tinyweb-blob-set-v1");
    for id in &set {
        hasher.update(id);
    }
    TypeFingerprint {
        content_type: 0,
        count: set.len() as u64,
        hash: hasher.finalize().into(),
    }
}

/// Whether two blob fingerprints describe the same set.
pub fn blobs_in_sync(local: &TypeFingerprint, remote: &TypeFingerprint) -> bool {
    local.count == remote.count && local.hash == remote.hash
}

/// How one content type compares between this box (local)
/// and a peer (remote).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TypeSyncState {
    /// Same set on both boxes.
    InSync,
    /// Local holds more records (count hint — see module docs).
    LocalAhead,
    /// Remote holds more records (count hint — see module docs).
    LocalBehind,
    /// Same count, different sets. Needs digest-level exchange.
    Diverged,
    /// Only the local box holds this type.
    LocalOnly,
    /// Only the remote box holds this type.
    RemoteOnly,
}

impl TypeSyncState {
    pub fn as_str(&self) -> &'static str {
        match self {
            TypeSyncState::InSync => "in_sync",
            TypeSyncState::LocalAhead => "local_ahead",
            TypeSyncState::LocalBehind => "local_behind",
            TypeSyncState::Diverged => "diverged",
            TypeSyncState::LocalOnly => "local_only",
            TypeSyncState::RemoteOnly => "remote_only",
        }
    }
}

/// The comparison of one content type between two boxes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypeComparison {
    pub content_type: u32,
    pub local_count: u64,
    pub remote_count: u64,
    pub state: TypeSyncState,
}

/// Compare two fingerprints type by type, in content-type
/// order. A type missing from a fingerprint counts as zero
/// records of that type on that box.
pub fn compare(local: &[TypeFingerprint], remote: &[TypeFingerprint]) -> Vec<TypeComparison> {
    let local_map: BTreeMap<u32, &TypeFingerprint> =
        local.iter().map(|t| (t.content_type, t)).collect();
    let remote_map: BTreeMap<u32, &TypeFingerprint> =
        remote.iter().map(|t| (t.content_type, t)).collect();
    let mut types: Vec<u32> = local_map.keys().chain(remote_map.keys()).copied().collect();
    types.sort_unstable();
    types.dedup();
    types
        .into_iter()
        .map(|content_type| {
            let l = local_map.get(&content_type);
            let r = remote_map.get(&content_type);
            let state = match (l, r) {
                (Some(l), Some(r)) => {
                    if l.hash == r.hash {
                        TypeSyncState::InSync
                    } else if l.count > r.count {
                        TypeSyncState::LocalAhead
                    } else if l.count < r.count {
                        TypeSyncState::LocalBehind
                    } else {
                        TypeSyncState::Diverged
                    }
                }
                (Some(_), None) => TypeSyncState::LocalOnly,
                (None, Some(_)) => TypeSyncState::RemoteOnly,
                (None, None) => unreachable!(),
            };
            TypeComparison {
                content_type,
                local_count: l.map(|t| t.count).unwrap_or(0),
                remote_count: r.map(|t| t.count).unwrap_or(0),
                state,
            }
        })
        .collect()
}

/// True when every compared type is in sync (including the
/// trivial case of two empty households).
pub fn all_in_sync(comparison: &[TypeComparison]) -> bool {
    comparison.iter().all(|c| c.state == TypeSyncState::InSync)
}

/// The most records one pull request may ask for. Catch-up
/// is incremental and resumable by design (sync-plan.md):
/// a box that is far behind pulls batch after batch, and a
/// pull interrupted mid-way loses nothing — the next
/// check-in simply re-computes what is still missing.
pub const PULL_BATCH: usize = 100;

/// Cap for `GET /sync/digests` replies (household-scale bound).
pub const SYNC_DIGESTS_MAX: usize = 100_000;

/// Roster merge accepts `updated_at` only within this skew of
/// the snapshot `issued_at` and the local clock.
pub const ROSTER_UPDATED_AT_MAX_SKEW_SECONDS: u64 = NODE_AUTH_WINDOW_SECONDS;

/// What `local` lacks that `remote` holds: the (content
/// type, digest) pairs present in `remote`'s digest list
/// but absent from `local`'s. This is the pull list — the
/// exact records a behind or diverged box asks its peer
/// for, and the mirror of what a peer will ask of it.
/// Sorted, so batching a long list is stable.
pub fn missing(
    local: &[(u32, [u8; 32])],
    remote: &[(u32, [u8; 32])],
) -> Vec<(u32, [u8; 32])> {
    let held: std::collections::BTreeSet<&[u8; 32]> =
        local.iter().map(|(_, d)| d).collect();
    let mut out: Vec<(u32, [u8; 32])> = remote
        .iter()
        .filter(|(_, d)| !held.contains(d))
        .copied()
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

// ---------------------------------------------------------------------------
// Wire shapes (shared by the API handlers, the sync client,
// and the tests, so the three can never drift apart)
// ---------------------------------------------------------------------------

fn hex_encode(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

pub(crate) fn hex_decode(hex: &str) -> Option<Vec<u8>> {
    // Byte-wise (the api.rs pattern): slicing a &str at byte offsets
    // panics on non-ASCII peer input. Reject non-ASCII up front.
    if !hex.is_ascii() {
        return None;
    }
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

/// Poison-tolerant store lock for sync paths: the shared
/// [`crate::store::lock_store`].
pub use crate::store::lock_store;

pub(crate) fn hex_decode_32(hex: &str) -> Option<[u8; 32]> {
    let bytes = hex_decode(hex)?;
    <[u8; 32]>::try_from(bytes.as_slice()).ok()
}

/// The `GET /sync/fingerprint` reply body.
pub fn fingerprint_response_json(types: &[TypeFingerprint]) -> serde_json::Value {
    let total: u64 = types.iter().map(|t| t.count).sum();
    let types: Vec<serde_json::Value> = types
        .iter()
        .map(|t| {
            serde_json::json!({
                "content_type": t.content_type,
                "count": t.count,
                "hash": hex_encode(&t.hash),
            })
        })
        .collect();
    serde_json::json!({ "types": types, "total": total })
}

/// Parse a fingerprint reply (or a check-in request body —
/// same shape).
pub fn parse_fingerprint_response(
    value: &serde_json::Value,
) -> Option<Vec<TypeFingerprint>> {
    let entries = value.get("types")?.as_array()?;
    let mut out = Vec::new();
    for entry in entries {
        out.push(TypeFingerprint {
            content_type: u32::try_from(entry.get("content_type")?.as_u64()?).ok()?,
            count: entry.get("count")?.as_u64()?,
            hash: entry.get("hash")?.as_str().and_then(hex_decode_32)?,
        });
    }
    Some(out)
}

/// The `GET /sync/digests` reply body.
pub fn digests_response_json(digests: &[(u32, [u8; 32])]) -> serde_json::Value {
    let out: Vec<serde_json::Value> = digests
        .iter()
        .map(|(ct, d)| serde_json::json!({ "content_type": ct, "digest": hex_encode(d) }))
        .collect();
    let count = out.len();
    serde_json::json!({ "digests": out, "count": count })
}

/// Parse a digests reply.
pub fn parse_digests_response(
    value: &serde_json::Value,
) -> Option<Vec<(u32, [u8; 32])>> {
    let entries = value.get("digests")?.as_array()?;
    let mut out = Vec::new();
    for entry in entries {
        out.push((
            u32::try_from(entry.get("content_type")?.as_u64()?).ok()?,
            entry.get("digest")?.as_str().and_then(hex_decode_32)?,
        ));
    }
    Some(out)
}

/// The `GET /sync/blob-fingerprint` reply body.
pub fn blob_fingerprint_response_json(fp: &TypeFingerprint) -> serde_json::Value {
    serde_json::json!({ "count": fp.count, "hash": hex_encode(&fp.hash) })
}

/// Parse a blob fingerprint reply.
pub fn parse_blob_fingerprint_response(
    value: &serde_json::Value,
) -> Option<TypeFingerprint> {
    Some(TypeFingerprint {
        content_type: 0,
        count: value.get("count")?.as_u64()?,
        hash: value.get("hash")?.as_str().and_then(hex_decode_32)?,
    })
}

/// The `GET /sync/blob-ids` reply body.
pub fn blob_ids_response_json(ids: &[[u8; 32]]) -> serde_json::Value {
    let out: Vec<serde_json::Value> = ids
        .iter()
        .map(|id| serde_json::json!(hex_encode(id)))
        .collect();
    let count = out.len();
    serde_json::json!({ "blob_ids": out, "count": count })
}

/// Parse a blob-ids reply.
pub fn parse_blob_ids_response(value: &serde_json::Value) -> Option<Vec<[u8; 32]>> {
    let entries = value.get("blob_ids")?.as_array()?;
    let mut out = Vec::new();
    for entry in entries {
        out.push(entry.as_str().and_then(hex_decode_32)?);
    }
    Some(out)
}

/// The `POST /sync/pull` reply body: the envelopes this box
/// holds for `wanted`, plus the digests it does NOT hold, so
/// a short pull is visible to the peer, never silent.
pub fn pull_response_json(store: &Store, wanted: &[[u8; 32]]) -> Result<serde_json::Value> {
    let found = store.gossip_store_fetch_envelopes_by_digests(wanted)?;
    let served: std::collections::BTreeSet<[u8; 32]> =
        found.iter().map(|(_, d, _)| *d).collect();
    let unfulfilled: Vec<serde_json::Value> = wanted
        .iter()
        .filter(|d| !served.contains(*d))
        .map(|d| serde_json::json!(hex_encode(d)))
        .collect();
    let envelopes: Vec<serde_json::Value> = found
        .iter()
        .map(|(ct, d, env)| {
            serde_json::json!({
                "content_type": ct,
                "timestamp": env.header.as_ref().map(|h| h.timestamp).unwrap_or(0),
                "digest": hex_encode(d),
                "envelope": hex_encode(&env.encode_to_vec()),
            })
        })
        .collect();
    let count = envelopes.len();
    Ok(serde_json::json!({
        "envelopes": envelopes,
        "count": count,
        "unfulfilled": unfulfilled,
    }))
}

/// Parse a pull reply into envelopes. The digest fields are
/// not trusted or needed here: ingest re-verifies every
/// envelope's signature and content before storing it.
pub fn parse_pull_response(value: &serde_json::Value) -> Option<Vec<Envelope>> {
    let entries = value.get("envelopes")?.as_array()?;
    let mut out = Vec::new();
    for entry in entries {
        let bytes = entry.get("envelope")?.as_str().and_then(hex_decode)?;
        out.push(Envelope::decode(bytes.as_slice()).ok()?);
    }
    Some(out)
}

/// The `GET /sync/message-digests` reply body.
pub fn message_digests_response_json(digests: &[[u8; 32]]) -> serde_json::Value {
    let out: Vec<serde_json::Value> = digests
        .iter()
        .map(|d| serde_json::json!(hex_encode(d)))
        .collect();
    let count = out.len();
    serde_json::json!({ "digests": out, "count": count })
}

/// Parse a message-digests reply.
pub fn parse_message_digests_response(
    value: &serde_json::Value,
) -> Option<Vec<[u8; 32]>> {
    let entries = value.get("digests")?.as_array()?;
    let mut out = Vec::new();
    for entry in entries {
        out.push(entry.as_str().and_then(hex_decode_32)?);
    }
    Some(out)
}

/// The `POST /sync/message-pull` reply body: the messages this
/// box holds for `wanted`, plus the digests it does NOT hold.
pub fn message_pull_response_json(
    store: &Store,
    wanted: &[[u8; 32]],
) -> Result<serde_json::Value> {
    let found = store.message_store_fetch_by_digests(wanted)?;
    let served: std::collections::BTreeSet<[u8; 32]> = found
        .iter()
        .map(crate::messages::tables::message_store_compute_digest)
        .collect();
    let missing: Vec<serde_json::Value> = wanted
        .iter()
        .filter(|d| !served.contains(*d))
        .map(|d| serde_json::json!(hex_encode(d)))
        .collect();
    let messages: Vec<serde_json::Value> = found
        .iter()
        .map(|m| serde_json::json!(hex_encode(&m.encode_to_vec())))
        .collect();
    let count = messages.len();
    Ok(serde_json::json!({
        "messages": messages,
        "count": count,
        "missing": missing,
    }))
}

/// Parse a message-pull reply into messages. Ingest
/// re-validates every message before storing it.
pub fn parse_message_pull_response(value: &serde_json::Value) -> Option<Vec<Message>> {
    let entries = value.get("messages")?.as_array()?;
    let mut out = Vec::new();
    for entry in entries {
        let bytes = entry.as_str().and_then(hex_decode)?;
        out.push(Message::decode(bytes.as_slice()).ok()?);
    }
    Some(out)
}

/// Ingest one pulled chat message: validate it, require the sender
/// and every header recipient to belong to this dataset (the same
/// member-or-guest rule message submit applies), dedupe, then store it. Refusals are `Err` (counted, never fatal).
fn ingest_pulled_message(store: &Mutex<Store>, message: &Message) -> std::result::Result<(), String> {
    crate::validation::message_validate_stored(message)
        .map_err(|e| format!("message validation failed: {e:?}"))?;
    let header = message
        .header
        .as_ref()
        .ok_or_else(|| "message header missing".to_string())?;
    let sender: [u8; 32] = header
        .sender_pubkey
        .as_slice()
        .try_into()
        .map_err(|_| "sender pubkey malformed".to_string())?;
    let digest = crate::messages::tables::message_store_compute_digest(message);
    let expires_at = crate::validation::message_validation_get_expiration(message);
    let mut store = lock_store(store);
    let now = now_unix();
    let sender_ok = store.membership().is_member_or_guest(&sender, now);
    match sender_ok {
        Ok(true) => {}
        Ok(false) => {
            return Err(format!("sender {} not registered", hex_encode(&sender)))
        }
        Err(e) => return Err(format!("store error: {e:?}")),
    }
    for recipient in &header.recipients_pubkey {
        let key: [u8; 32] = recipient
            .as_slice()
            .try_into()
            .map_err(|_| "recipient pubkey malformed".to_string())?;
        let recipient_ok = store.membership().is_member_or_guest(&key, now);
        match recipient_ok {
            Ok(true) => {}
            Ok(false) => {
                return Err(format!("recipient {} not registered", hex_encode(&key)))
            }
            Err(e) => return Err(format!("store error: {e:?}")),
        }
    }
    match store.message_store_has_seen(&digest) {
        Ok(true) => return Ok(()),
        Ok(false) => {}
        Err(e) => return Err(format!("store error: {e:?}")),
    }
    store
        .message_store_save(message, expires_at)
        .map_err(|e| format!("store error: {e:?}"))?;
    let _ = store.message_store_mark_seen(&digest, expires_at);
    Ok(())
}

// ---------------------------------------------------------------------------
// Node-to-node auth
//
// Sync requests between boxes are signed with the sending
// box's node key. The receiver checks two things: the key
// is in its node_trust table (pairing put it there), and the
// signature covers this exact request, freshly. Enrolled
// device auth (the phones) keeps working alongside.
// ---------------------------------------------------------------------------

/// How far a node-auth timestamp may drift from this box's
/// clock, in seconds. The timestamp keeps a captured request
/// from being replayed later.
pub const NODE_AUTH_WINDOW_SECONDS: u64 = 300;

/// Split an HTTP path that may include `?query` into path and raw
/// query (without `?`), for node-auth signing on client and server.
pub fn split_path_and_query(path_and_query: &str) -> (&str, &str) {
    match path_and_query.split_once('?') {
        Some((path, query)) => (path, query),
        None => (path_and_query, ""),
    }
}

/// The exact bytes a node signs to authenticate a sync
/// request: domain line, method, path, raw query string (may be
/// empty), timestamp, and the SHA-256 of the body (hex). Both
/// boxes build this string independently; only the signature
/// crosses the wire.
pub fn node_auth_message(
    method: &str,
    path: &str,
    query: &str,
    timestamp: u64,
    body: &[u8],
) -> Vec<u8> {
    let body_hash: [u8; 32] = Sha256::digest(body).into();
    format!(
        "TWNODE2\n{method}\n{path}\n{query}\n{timestamp}\n{}",
        hex_encode(&body_hash)
    )
    .into_bytes()
}

/// Sign a sync request with this box's node key.
pub fn node_auth_sign(
    signing_key: &SigningKey,
    method: &str,
    path: &str,
    query: &str,
    timestamp: u64,
    body: &[u8],
) -> [u8; 64] {
    signing_key
        .sign(&node_auth_message(method, path, query, timestamp, body))
        .to_bytes()
}

/// Verify a peer box's sync-request signature. The caller
/// checks separately that `pubkey` is a trusted node
/// (Store::node_trust_is_trusted); this answers only "did
/// the holder of this key sign this request, recently?"
pub fn node_auth_verify(
    pubkey: &[u8; 32],
    signature: &[u8; 64],
    method: &str,
    path: &str,
    query: &str,
    timestamp: u64,
    body: &[u8],
    now: u64,
) -> bool {
    if now.abs_diff(timestamp) > NODE_AUTH_WINDOW_SECONDS {
        return false;
    }
    let Ok(key) = VerifyingKey::from_bytes(pubkey) else {
        return false;
    };
    key.verify(
        &node_auth_message(method, path, query, timestamp, body),
        &Signature::from_bytes(signature),
    )
    .is_ok()
}

/// In-memory replay cache for node-authenticated sync requests.
/// The same `(node_pubkey, timestamp, signature)` presented twice
/// within [`NODE_AUTH_WINDOW_SECONDS`] is refused.
#[derive(Debug)]
pub struct NodeAuthReplayCache {
    inner: std::sync::Mutex<
        std::collections::HashMap<([u8; 32], u64, [u8; 64]), u64>,
    >,
}

impl NodeAuthReplayCache {
    pub fn new() -> Self {
        NodeAuthReplayCache {
            inner: std::sync::Mutex::new(std::collections::HashMap::new()),
        }
    }

    /// Record a successful auth and return `true` when this triple
    /// was already seen inside the replay window.
    pub fn note_success(
        &self,
        node_pubkey: &[u8; 32],
        timestamp: u64,
        signature: &[u8; 64],
        now: u64,
    ) -> bool {
        let key = (*node_pubkey, timestamp, *signature);
        let mut guard = self.inner.lock().unwrap();
        guard.retain(|_, ts| now.abs_diff(*ts) <= NODE_AUTH_WINDOW_SECONDS);
        if guard.contains_key(&key) {
            return true;
        }
        guard.insert(key, timestamp);
        false
    }
}

impl Default for NodeAuthReplayCache {
    fn default() -> Self {
        Self::new()
    }
}

/// Seconds since the Unix epoch (0 if the clock is broken).
pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Roster replication (failover stage 2)
//
// Each box offers a node-signed snapshot of its member roster
// (users + devices) and household sender-trust keys during a
// sync round. The initiator merges the peer snapshot before
// record catch-up so ingest can authorize device senders.
// ---------------------------------------------------------------------------

/// Wire format version for `GET /sync/roster` snapshots.
pub const ROSTER_SNAPSHOT_VERSION: u32 = 2;

/// The exact bytes a node signs over a roster snapshot body
/// (everything in the JSON object except `signature`).
pub fn roster_sign_message(
    node_pubkey: &[u8; 32],
    issued_at: u64,
    body: &[u8],
) -> Vec<u8> {
    let body_hash: [u8; 32] = Sha256::digest(body).into();
    format!(
        "TWROSTER1\n{}\n{issued_at}\n{}",
        hex_encode(node_pubkey),
        hex_encode(&body_hash)
    )
    .into_bytes()
}

/// Sign a roster snapshot body with this box's node key.
pub fn roster_sign(
    signing_key: &SigningKey,
    node_pubkey: &[u8; 32],
    issued_at: u64,
    body: &[u8],
) -> [u8; 64] {
    signing_key
        .sign(&roster_sign_message(node_pubkey, issued_at, body))
        .to_bytes()
}

/// Verify a peer box's roster snapshot signature.
pub fn roster_verify(
    pubkey: &[u8; 32],
    signature: &[u8; 64],
    issued_at: u64,
    body: &[u8],
) -> bool {
    let Ok(key) = VerifyingKey::from_bytes(pubkey) else {
        return false;
    };
    key.verify(
        &roster_sign_message(pubkey, issued_at, body),
        &Signature::from_bytes(signature),
    )
    .is_ok()
}

fn roster_user_json(u: &crate::sync::tables::RosterUserRow) -> serde_json::Value {
    let mut obj = serde_json::json!({
        "pubkey": hex_encode(&u.pubkey),
        "username": u.username,
        "is_active": u.is_active,
        "created_at": u.created_at,
        "updated_at": u.updated_at,
        "is_fledgling": u.is_fledgling,
        "removed_at": u.removed_at,
        "removed_by": u.removed_by.map(|k| hex_encode(&k)),
    });
    if let Some(sponsor) = u.fledgling_sponsor_member_pubkey {
        obj["fledgling_sponsor_member_pubkey"] = serde_json::json!(hex_encode(&sponsor));
    }
    obj["role"] = serde_json::json!(u.role.as_str());
    // P2 seam: neighborhood projection must include only
    // `resident` rows; `helper` rows replicate inside the
    // household roster but never create a neighborhood presence.
    obj["membership_kind"] = serde_json::json!(u.membership_kind.as_str());
    obj
}

fn roster_backup_key_json(v: &crate::backupkeys::tables::BackupKeyRow) -> serde_json::Value {
    serde_json::json!({
        "member_pubkey": hex_encode(&v.member_pubkey),
        "backup_pubkey": v.backup_pubkey.map(|k| hex_encode(&k)),
        "set_by": hex_encode(&v.set_by),
        "updated_at": v.updated_at,
        "signature": hex_encode(&v.signature),
    })
}

fn roster_visibility_json(v: &crate::visibility::tables::VisibilitySettingRow) -> serde_json::Value {
    serde_json::json!({
        "child_member_pubkey": hex_encode(&v.child_member_pubkey),
        "level": v.level.as_str(),
        "monitored": v.monitored,
        "set_by": hex_encode(&v.set_by),
        "updated_at": v.updated_at,
    })
}

fn roster_device_json(d: &crate::devices::tables::DeviceEntry) -> serde_json::Value {
  use crate::devices::tables::DeviceStatus;
    serde_json::json!({
        "member_pubkey": hex_encode(&d.member_pubkey),
        "device_pubkey": hex_encode(&d.device_pubkey),
        "label": d.label,
        "cert": hex_encode(&d.cert),
        "cert_hash": hex_encode(&d.cert_hash),
        "status": match d.status {
            DeviceStatus::Active => "active",
            DeviceStatus::Revoked => "revoked",
        },
        "issued_at": d.issued_at,
        "expires_at": d.expires_at,
        "revoked_at": d.revoked_at,
        "created_at": d.created_at,
        "updated_at": d.updated_at,
        "backup_pubkey": d.backup_pubkey.map(|k| hex_encode(&k)),
    })
}

fn roster_trust_json(t: &crate::store::peers::NodeTrustEntry) -> serde_json::Value {
    serde_json::json!({
        "pubkey": hex_encode(&t.node_pubkey),
        "trusted_at": t.trusted_at,
        "source": t.source,
        "hostname": t.hostname,
    })
}

fn roster_box_capabilities_json(
    setting: &crate::household::tables::BoxCapabilitiesSetting,
) -> serde_json::Value {
    let mut caps = serde_json::Map::new();
    for (key, cap) in &setting.caps {
        let mut entry = serde_json::json!({ "key_holder": cap.key_holder });
        if let Some(reader) = cap.reader_pubkey {
            entry["reader_pubkey"] = serde_json::json!(hex_encode(&reader));
        }
        caps.insert(key.clone(), entry);
    }
    serde_json::json!({
        "caps": caps,
        "updated_by": setting.updated_by.map(|k| hex_encode(&k)),
        "updated_at": setting.updated_at,
    })
}

fn parse_roster_box_capabilities(
    value: &serde_json::Value,
) -> Option<crate::household::tables::BoxCapabilitiesSetting> {
    let caps_value = value.get("caps")?;
    let caps_object = caps_value.as_object()?;
    let mut caps = std::collections::BTreeMap::new();
    for (key, entry) in caps_object {
        let pubkey = hex_decode_32(key)?;
        caps.insert(
            hex_encode(&pubkey),
            crate::household::tables::BoxCapability {
                key_holder: entry.get("key_holder")?.as_bool()?,
                reader_pubkey: entry
                    .get("reader_pubkey")
                    .and_then(|v| v.as_str())
                    .and_then(hex_decode_32),
            },
        );
    }
    Some(crate::household::tables::BoxCapabilitiesSetting {
        caps,
        updated_by: value
            .get("updated_by")
            .and_then(|v| v.as_str())
            .and_then(hex_decode_32),
        updated_at: value.get("updated_at")?.as_u64()?,
    })
}

fn roster_parent_link_json(link: &crate::family::tables::ParentLinkRow) -> serde_json::Value {
    serde_json::json!({
        "parent_member_pubkey": hex_encode(&link.parent_member_pubkey),
        "child_member_pubkey": hex_encode(&link.child_member_pubkey),
    })
}

/// Build the unsigned roster body (version, issued_at, node_pubkey,
/// users, devices, sender_trust, parent_links) for signing or merge.
pub fn roster_body_json(
    store: &Store,
    node_pubkey: &[u8; 32],
    issued_at: u64,
) -> Result<serde_json::Value> {
    let users = store.roster_users_list()?;
    let devices = store.roster_devices_list()?;
    let trust = store.roster_sender_trust_list()?;
    let parent_links = store.parent_links_list()?;
    let visibility = store.visibility_settings_list()?;
    let backup_keys = store.backup_keys_list()?;
    let backup_keys: Vec<serde_json::Value> =
        backup_keys.iter().map(roster_backup_key_json).collect();
    let users: Vec<serde_json::Value> = users.iter().map(roster_user_json).collect();
    let devices: Vec<serde_json::Value> = devices.iter().map(roster_device_json).collect();
    let sender_trust: Vec<serde_json::Value> = trust.iter().map(roster_trust_json).collect();
    let parent_links: Vec<serde_json::Value> =
        parent_links.iter().map(roster_parent_link_json).collect();
    let visibility: Vec<serde_json::Value> = visibility.iter().map(roster_visibility_json).collect();
    let monitoring = store.monitoring_get()?;
    let box_capabilities = store.household_box_capabilities_setting()?;
    let neighborhood_members: Vec<serde_json::Value> = store
        .neighborhood_members_list()
        .unwrap_or_default()
        .iter()
        .map(|m| {
            serde_json::json!({
                "household_founder_pubkey": hex_encode(&m.household_founder_pubkey),
                "household_name": m.household_name,
                "neighborhood_founder_pubkey": hex_encode(&m.neighborhood_founder_pubkey),
                "status": m.status,
                "admitted_at": m.admitted_at,
                "admit_signature": hex_encode(&m.admit_signature),
                "accepted_at": m.accepted_at,
                "accept_signature": hex_encode(&m.accept_signature),
                "removed_at": m.removed_at,
                "removed_signature": hex_encode(&m.removed_signature),
            })
        })
        .collect();
    let neighborhood_family_rosters: Vec<serde_json::Value> = store
        .neighborhood_family_rosters_list()
        .unwrap_or_default()
        .iter()
        .map(|r| {
            serde_json::json!({
                "household_founder_pubkey": hex_encode(&r.household_founder_pubkey),
                "member_pubkeys": r.member_pubkeys.iter().map(|k| hex_encode(k)).collect::<Vec<_>>(),
                "updated_at": r.updated_at,
                "signature": hex_encode(&r.signature),
            })
        })
        .collect();
    // Typed emission through the one Store-owned record: a stored
    // blob that is not a full valid `ClanConfig` emits `Null`
    // (unfounded), exactly as every reader sees it — never the raw
    // blob passed through unparsed.
    let clan_config: serde_json::Value = store
        .clan_config_get()
        .map(|config| config.to_json_value())
        .unwrap_or(serde_json::Value::Null);
    Ok(serde_json::json!({
        "version": ROSTER_SNAPSHOT_VERSION,
        "issued_at": issued_at,
        "node_pubkey": hex_encode(node_pubkey),
        "users": users,
        "devices": devices,
        "sender_trust": sender_trust,
        "parent_links": parent_links,
        "visibility_settings": visibility,
        "backup_keys": backup_keys,
        "neighborhood_members": neighborhood_members,
        "neighborhood_family_rosters": neighborhood_family_rosters,
        "clan_config": clan_config,
        "monitoring": {
            "enabled": monitoring.enabled,
            "set_by": monitoring.set_by.map(|k| hex_encode(&k)),
            "updated_at": monitoring.updated_at,
        },
        "box_capabilities": roster_box_capabilities_json(&box_capabilities),
    }))
}

/// The signed `GET /sync/roster` reply.
pub fn roster_snapshot_response_json(
    store: &Store,
    node_pubkey: &[u8; 32],
    signing_key: &SigningKey,
    issued_at: u64,
) -> Result<serde_json::Value> {
    let body = roster_body_json(store, node_pubkey, issued_at)?;
    let body_bytes = serde_json::to_vec(&body).map_err(|e| {
        crate::store::Error::InvalidArgument(format!("roster json encode: {e}"))
    })?;
    let signature = roster_sign(signing_key, node_pubkey, issued_at, &body_bytes);
    let mut signed = body;
    signed
        .as_object_mut()
        .expect("roster body is an object")
        .insert("signature".to_string(), serde_json::json!(hex_encode(&signature)));
    Ok(signed)
}

fn parse_roster_users(value: &serde_json::Value) -> Option<Vec<crate::sync::tables::RosterUserRow>> {
    let entries = value.as_array()?;
    let mut out = Vec::new();
    for entry in entries {
        let is_fledgling = entry
            .get("is_fledgling")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let fledgling_sponsor = if is_fledgling {
            entry
                .get("fledgling_sponsor_member_pubkey")
                .and_then(|v| v.as_str())
                .and_then(hex_decode_32)
        } else {
            None
        };
        let role = entry
            .get("role")
            .and_then(|v| v.as_str())
            .and_then(crate::family::tables::HouseholdMemberRole::from_db)
            .unwrap_or(if is_fledgling {
                crate::family::tables::HouseholdMemberRole::Fledgling
            } else {
                crate::family::tables::HouseholdMemberRole::User
            });
        let removed_at = entry.get("removed_at").and_then(|v| v.as_u64());
        let removed_by = entry
            .get("removed_by")
            .and_then(|v| v.as_str())
            .and_then(hex_decode_32);
        // Absent on pre-P3 peers: fails to resident (never helper).
        let membership_kind = entry
            .get("membership_kind")
            .and_then(|v| v.as_str())
            .and_then(crate::family::tables::MembershipKind::from_db)
            .unwrap_or_default();
        out.push(crate::sync::tables::RosterUserRow {
            pubkey: entry.get("pubkey")?.as_str().and_then(hex_decode_32)?,
            username: entry.get("username")?.as_str()?.to_string(),
            is_active: entry.get("is_active")?.as_bool()? && removed_at.is_none(),
            created_at: entry.get("created_at")?.as_u64()?,
            updated_at: entry.get("updated_at")?.as_u64()?,
            is_fledgling,
            fledgling_sponsor_member_pubkey: fledgling_sponsor,
            role,
            membership_kind,
            removed_at,
            removed_by,
        });
    }
    Some(out)
}

fn parse_roster_visibility(
    value: &serde_json::Value,
) -> Option<Vec<crate::visibility::tables::VisibilitySettingRow>> {
    let entries = value.as_array()?;
    let mut out = Vec::new();
    for entry in entries {
        out.push(crate::visibility::tables::VisibilitySettingRow {
            child_member_pubkey: entry
                .get("child_member_pubkey")?
                .as_str()
                .and_then(hex_decode_32)?,
            level: crate::visibility::tables::VisibilityLevel::from_db(
                entry.get("level")?.as_str()?,
            ),
            // Absent on pre-S1b peers: fails closed to `false`.
            monitored: entry
                .get("monitored")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            set_by: entry.get("set_by")?.as_str().and_then(hex_decode_32)?,
            updated_at: entry.get("updated_at")?.as_u64()?,
        });
    }
    Some(out)
}

fn parse_roster_backup_keys(
    value: &serde_json::Value,
) -> Option<Vec<crate::backupkeys::tables::BackupKeyRow>> {
    let entries = value.as_array()?;
    let mut out = Vec::new();
    for entry in entries {
        out.push(crate::backupkeys::tables::BackupKeyRow {
            member_pubkey: entry
                .get("member_pubkey")?
                .as_str()
                .and_then(hex_decode_32)?,
            backup_pubkey: match entry.get("backup_pubkey") {
                None | Some(serde_json::Value::Null) => None,
                Some(v) => Some(v.as_str().and_then(hex_decode_32)?),
            },
            set_by: entry.get("set_by")?.as_str().and_then(hex_decode_32)?,
            updated_at: entry.get("updated_at")?.as_u64()?,
            signature: match entry.get("signature") {
                None | Some(serde_json::Value::Null) => Vec::new(),
                Some(v) => hex_decode(v.as_str()?)?,
            },
        });
    }
    Some(out)
}

fn parse_roster_devices(value: &serde_json::Value) -> Option<Vec<crate::devices::tables::DeviceEntry>> {
    use crate::devices::tables::DeviceStatus;
    let entries = value.as_array()?;
    let mut out = Vec::new();
    for entry in entries {
        let status = match entry.get("status")?.as_str()? {
            "active" => DeviceStatus::Active,
            _ => DeviceStatus::Revoked,
        };
        out.push(crate::devices::tables::DeviceEntry {
            member_pubkey: entry
                .get("member_pubkey")?
                .as_str()
                .and_then(hex_decode_32)?,
            device_pubkey: entry
                .get("device_pubkey")?
                .as_str()
                .and_then(hex_decode_32)?,
            label: entry.get("label")?.as_str()?.to_string(),
            cert: entry.get("cert")?.as_str().and_then(hex_decode)?,
            cert_hash: entry
                .get("cert_hash")?
                .as_str()
                .and_then(hex_decode_32)?,
            status,
            issued_at: entry.get("issued_at")?.as_u64()?,
            expires_at: entry.get("expires_at")?.as_u64()?,
            revoked_at: entry.get("revoked_at").and_then(|v| v.as_u64()),
            created_at: entry.get("created_at")?.as_u64()?,
            updated_at: entry.get("updated_at")?.as_u64()?,
            backup_pubkey: match entry.get("backup_pubkey") {
                None | Some(serde_json::Value::Null) => None,
                Some(v) => Some(v.as_str().and_then(hex_decode_32)?),
            },
        });
    }
    Some(out)
}

fn parse_roster_parent_links(
    value: &serde_json::Value,
) -> Option<Vec<crate::family::tables::ParentLinkRow>> {
    let entries = value.as_array()?;
    let mut out = Vec::new();
    for entry in entries {
        out.push(crate::family::tables::ParentLinkRow {
            parent_member_pubkey: entry
                .get("parent_member_pubkey")?
                .as_str()
                .and_then(hex_decode_32)?,
            child_member_pubkey: entry
                .get("child_member_pubkey")?
                .as_str()
                .and_then(hex_decode_32)?,
        });
    }
    Some(out)
}

fn parse_roster_trust(value: &serde_json::Value) -> Option<Vec<crate::store::peers::NodeTrustEntry>> {
    let entries = value.as_array()?;
    let mut out = Vec::new();
    for entry in entries {
        out.push(crate::store::peers::NodeTrustEntry {
            node_pubkey: entry.get("pubkey")?.as_str().and_then(hex_decode_32)?,
            hostname: entry
                .get("hostname")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            trusted_at: entry.get("trusted_at")?.as_u64()?,
            source: entry.get("source")?.as_str()?.to_string(),
        });
    }
    Some(out)
}

fn is_paired_peer_node(store: &Store, node_pubkey: &[u8; 32]) -> bool {
    if !store
        .node_trust_is_pairing_trusted(node_pubkey)
        .unwrap_or(false)
    {
        return false;
    }
    let Ok(peers) = store.gossip_peers_fetch_all() else {
        return false;
    };
    peers.iter().any(|p| p.node_pubkey == *node_pubkey)
}

/// Unsigned roster body bytes: parse the wire JSON, remove the
/// top-level `signature` field only, and re-serialize. Nested
/// `signature` fields (e.g. in `backup_keys` entries) are kept.
/// serde_json's map ordering is deterministic, so this reproduces
/// the exact bytes the signer signed.
pub fn roster_unsigned_body_from_wire(wire: &[u8]) -> std::result::Result<Vec<u8>, String> {
    std::str::from_utf8(wire).map_err(|_| "roster snapshot is not utf-8".to_string())?;
    let mut snapshot: serde_json::Value =
        serde_json::from_slice(wire).map_err(|e| format!("roster snapshot json: {e}"))?;
    let object = snapshot
        .as_object_mut()
        .ok_or_else(|| "roster snapshot is not an object".to_string())?;
    if object.remove("signature").is_none() {
        return Err("roster snapshot signature missing".to_string());
    }
    serde_json::to_vec(&snapshot).map_err(|e| format!("roster body encode: {e}"))
}

fn parse_roster_neighborhood_members(
    value: &serde_json::Value,
) -> Vec<crate::neighborhood::tables::NeighborhoodMember> {
    let Some(entries) = value.as_array() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for e in entries {
        let (Some(household), Some(neighborhood)) = (
            e.get("household_founder_pubkey").and_then(|v| v.as_str()).and_then(hex_decode_32),
            e.get("neighborhood_founder_pubkey").and_then(|v| v.as_str()).and_then(hex_decode_32),
        ) else {
            continue;
        };
        let name = e.get("household_name").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let admitted_at = e.get("admitted_at").and_then(|v| v.as_u64()).unwrap_or(0);
        let admit_sig = e.get("admit_signature").and_then(|v| v.as_str()).and_then(hex_decode).unwrap_or_default();
        if crate::identity::verify_neighborhood_admit(&neighborhood, &household, &name, admitted_at, &admit_sig).is_err() {
            eprintln!("sync roster: refused neighborhood member {}: admit signature invalid", hex_encode(&household));
            continue;
        }
        let status = e.get("status").and_then(|v| v.as_str()).unwrap_or("pending").to_string();
        let accepted_at = e.get("accepted_at").and_then(|v| v.as_u64());
        let accept_sig = e.get("accept_signature").and_then(|v| v.as_str()).and_then(hex_decode).unwrap_or_default();
        if status == "active" {
            let Some(at) = accepted_at else { continue };
            if crate::identity::verify_neighborhood_accept(&neighborhood, &household, &name, at, &accept_sig).is_err() {
                eprintln!("sync roster: refused neighborhood member {}: accept signature invalid", hex_encode(&household));
                continue;
            }
        }
        let removed_at = e.get("removed_at").and_then(|v| v.as_u64());
        let removed_sig = e.get("removed_signature").and_then(|v| v.as_str()).and_then(hex_decode).unwrap_or_default();
        if status == "removed" {
            let Some(at) = removed_at else { continue };
            if crate::identity::verify_neighborhood_remove(&neighborhood, &household, at, &removed_sig).is_err() {
                eprintln!("sync roster: refused neighborhood member {}: remove signature invalid", hex_encode(&household));
                continue;
            }
        }
        if status == "withdrawn" {
            let Some(at) = removed_at else { continue };
            if crate::identity::verify_neighborhood_withdraw(&neighborhood, &household, at, &removed_sig).is_err() {
                eprintln!("sync roster: refused neighborhood member {}: withdraw signature invalid", hex_encode(&household));
                continue;
            }
        }
        out.push(crate::neighborhood::tables::NeighborhoodMember {
            household_founder_pubkey: household,
            household_name: name,
            neighborhood_founder_pubkey: neighborhood,
            status,
            admitted_at,
            admit_signature: admit_sig,
            accepted_at,
            accept_signature: accept_sig,
            removed_at,
            removed_signature: removed_sig,
        });
    }
    out
}

fn parse_roster_neighborhood_family_rosters(
    value: &serde_json::Value,
) -> Vec<crate::neighborhood::tables::NeighborhoodFamilyRoster> {
    let Some(entries) = value.as_array() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for e in entries {
        let Some(household) = e
            .get("household_founder_pubkey")
            .and_then(|v| v.as_str())
            .and_then(hex_decode_32)
        else {
            continue;
        };
        let Some(list) = e.get("member_pubkeys").and_then(|v| v.as_array()) else {
            continue;
        };
        if list.is_empty() || list.len() > 256 {
            continue;
        }
        let mut member_pubkeys = Vec::new();
        let mut malformed = false;
        for entry in list {
            match entry.as_str().and_then(hex_decode_32) {
                Some(k) => member_pubkeys.push(k),
                None => {
                    malformed = true;
                    break;
                }
            }
        }
        if malformed {
            continue;
        }
        let Some(updated_at) = e.get("updated_at").and_then(|v| v.as_u64()) else {
            continue;
        };
        let signature = e
            .get("signature")
            .and_then(|v| v.as_str())
            .and_then(hex_decode)
            .unwrap_or_default();
        // Copies only: a peer accepts a roster only on the
        // household founder's signature. Unsigned (empty) and
        // forged rosters are dropped here; the store merge
        // re-verifies, so no path can store an unverified copy.
        if signature.len() != 64
            || crate::identity::verify_neighborhood_roster(
                &household,
                &member_pubkeys,
                updated_at,
                &signature,
            )
            .is_err()
        {
            eprintln!(
                "sync roster: refused neighborhood family roster {}: founder signature invalid",
                hex_encode(&household)
            );
            continue;
        }
        out.push(crate::neighborhood::tables::NeighborhoodFamilyRoster {
            household_founder_pubkey: household,
            member_pubkeys,
            updated_at,
            signature,
        });
    }
    out
}

fn roster_clamp_updated_at(wire: u64, issued_at: u64, now: u64) -> u64 {
    let ceiling = now
        .saturating_add(ROSTER_UPDATED_AT_MAX_SKEW_SECONDS)
        .max(issued_at.saturating_add(ROSTER_UPDATED_AT_MAX_SKEW_SECONDS));
    let floor = issued_at.saturating_sub(ROSTER_UPDATED_AT_MAX_SKEW_SECONDS);
    wire.clamp(floor, ceiling)
}

/// Parse, verify, and merge a peer roster snapshot from the raw
/// `GET /sync/roster` wire bytes (signature checked over the
/// unsigned payload structurally reconstructed from those bytes:
/// parse, remove the top-level `signature`, re-serialize).
pub fn apply_peer_roster_snapshot_from_wire(
    store: &Store,
    wire: &[u8],
) -> std::result::Result<crate::sync::tables::RosterMergeReport, String> {
    apply_peer_roster_snapshot_from_wire_with_home(store, wire, &crate::hood_homes::HoodHomeStores::default())
}

pub fn apply_peer_roster_snapshot_from_wire_with_home(
    store: &Store,
    wire: &[u8],
    hood_homes: &crate::hood_homes::HoodHomeStores,
) -> std::result::Result<crate::sync::tables::RosterMergeReport, String> {
    let snapshot: serde_json::Value =
        serde_json::from_slice(wire).map_err(|e| format!("roster snapshot json: {e}"))?;
    let body_bytes = roster_unsigned_body_from_wire(wire)?;
    apply_peer_roster_snapshot_verified(store, &snapshot, &body_bytes, hood_homes)
}

/// Parse, verify, and merge a peer roster snapshot (parsed JSON).
pub fn apply_peer_roster_snapshot(
    store: &Store,
    snapshot: &serde_json::Value,
) -> std::result::Result<crate::sync::tables::RosterMergeReport, String> {
    apply_peer_roster_snapshot_with_home(store, snapshot, &crate::hood_homes::HoodHomeStores::default())
}

pub fn apply_peer_roster_snapshot_with_home(
    store: &Store,
    snapshot: &serde_json::Value,
    hood_homes: &crate::hood_homes::HoodHomeStores,
) -> std::result::Result<crate::sync::tables::RosterMergeReport, String> {
    let mut body = snapshot.clone();
    body.as_object_mut()
        .ok_or_else(|| "roster snapshot is not an object".to_string())?
        .remove("signature");
    let body_bytes = serde_json::to_vec(&body).map_err(|e| format!("roster body encode: {e}"))?;
    apply_peer_roster_snapshot_verified(store, snapshot, &body_bytes, hood_homes)
}

fn maybe_stop_hood_replication_for_local_household(
    hood: &Store,
    hood_homes: &crate::hood_homes::HoodHomeStores,
) {
    let local_founders = hood_homes.local_household_founders();
    if local_founders.is_empty() {
        return;
    }
    // Hood-removal purge, read through the one store-owned
    // predicate (`hood_purge_due`): a local household `removed`
    // by the neighborhood, or the founding household
    // tombstoned on a non-founder box (the founder-side
    // dissolve), stops replication here; serving stops when
    // the router retires the dataset copy on its next request
    // (see api::DatasetRouter). A local household that
    // withdrew ITSELF keeps its mesh peers and keeps
    // replicating — the flagged copy stays current and a
    // later rejoin approval lands by replication — while the
    // roster gates refuse it access exactly as a non-member.
    match hood.hood_purge_due(&local_founders) {
        Ok(Some(_)) => {
            if let Err(e) = hood.neighborhood_drop_mesh_peers() {
                eprintln!("sync roster: hood mesh peer drop failed (purge due): {e}");
            }
        }
        Ok(None) => {}
        Err(e) => {
            eprintln!("sync roster: hood purge check failed: {e}");
        }
    }
}

fn apply_peer_roster_snapshot_verified(
    store: &Store,
    snapshot: &serde_json::Value,
    body_bytes: &[u8],
    hood_homes: &crate::hood_homes::HoodHomeStores,
) -> std::result::Result<crate::sync::tables::RosterMergeReport, String> {
    let version = snapshot
        .get("version")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| "roster snapshot version missing".to_string())?;
    if version != ROSTER_SNAPSHOT_VERSION as u64 && version != 1 {
        return Err("roster snapshot version unsupported".to_string());
    }
    let issued_at = snapshot
        .get("issued_at")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| "roster snapshot issued_at missing".to_string())?;
    // Freshness: a captured snapshot must not be replayable forever
    // (it would resurrect removed trust/links). Same window as
    // node auth; both boxes deploy together so no compat issue.
    if now_unix().abs_diff(issued_at) > NODE_AUTH_WINDOW_SECONDS {
        eprintln!(
            "sync roster: refused snapshot from peer: issued_at {issued_at} outside {}s freshness window",
            NODE_AUTH_WINDOW_SECONDS
        );
        return Err("roster snapshot stale or from the future".to_string());
    }
    let node_pubkey = snapshot
        .get("node_pubkey")
        .and_then(|v| v.as_str())
        .and_then(hex_decode_32)
        .ok_or_else(|| "roster snapshot node_pubkey malformed".to_string())?;
    let signature = snapshot
        .get("signature")
        .and_then(|v| v.as_str())
        .and_then(hex_decode)
        .and_then(|b| <[u8; 64]>::try_from(b.as_slice()).ok())
        .ok_or_else(|| "roster snapshot signature malformed".to_string())?;
    if !roster_verify(&node_pubkey, &signature, issued_at, body_bytes) {
        eprintln!(
            "sync roster: refused snapshot from {}: signature does not verify",
            hex_encode(&node_pubkey)
        );
        return Err("roster snapshot signature invalid".to_string());
    }
    if !is_paired_peer_node(store, &node_pubkey) {
        eprintln!(
            "sync roster: refused snapshot from {}: node is not a trusted paired peer",
            hex_encode(&node_pubkey)
        );
        return Err("roster snapshot from untrusted peer".to_string());
    }
    let users = parse_roster_users(snapshot.get("users").unwrap_or(&serde_json::Value::Null))
        .ok_or_else(|| "roster users malformed".to_string())?;
    let devices = parse_roster_devices(snapshot.get("devices").unwrap_or(&serde_json::Value::Null))
        .ok_or_else(|| "roster devices malformed".to_string())?;
    let trust =
        parse_roster_trust(snapshot.get("sender_trust").unwrap_or(&serde_json::Value::Null))
            .ok_or_else(|| "roster sender_trust malformed".to_string())?;
    let parent_links = parse_roster_parent_links(
        snapshot
            .get("parent_links")
            .unwrap_or(&serde_json::Value::Null),
    )
    .unwrap_or_default();
    let visibility = parse_roster_visibility(
        snapshot
            .get("visibility_settings")
            .unwrap_or(&serde_json::Value::Null),
    )
    .unwrap_or_default();
    // Absent on pre-BK1 peers: no backup keys to merge.
    let backup_keys = parse_roster_backup_keys(
        snapshot.get("backup_keys").unwrap_or(&serde_json::Value::Null),
    )
    .unwrap_or_default();
    let monitoring = snapshot.get("monitoring").and_then(|m| {
        Some(crate::monitoring::tables::MonitoringSetting {
            enabled: m.get("enabled")?.as_bool()?,
            set_by: m.get("set_by").and_then(|v| v.as_str()).and_then(hex_decode_32),
            updated_at: m.get("updated_at")?.as_u64()?,
        })
    });
    let now = now_unix();
    let users: Vec<_> = users
        .into_iter()
        .map(|mut u| {
            u.updated_at = roster_clamp_updated_at(u.updated_at, issued_at, now);
            u
        })
        .collect();
    let box_capabilities = snapshot
        .get("box_capabilities")
        .and_then(parse_roster_box_capabilities);
    let mut report = store
        .roster_merge_full(
            &users,
            &devices,
            &trust,
            &parent_links,
            &visibility,
            monitoring.as_ref(),
            &backup_keys,
            issued_at,
            now,
        )
        .map_err(|e| format!("roster merge store error: {e:?}"))?;
    if let Some(caps) = box_capabilities.as_ref() {
        report.box_capabilities_applied = store
            .roster_merge_box_capabilities(caps)
            .map_err(|e| format!("roster merge store error: {e:?}"))?;
    }
    let parsed_members = parse_roster_neighborhood_members(
        snapshot.get("neighborhood_members").unwrap_or(&serde_json::Value::Null),
    );
    for member in &parsed_members {
        // Tombstones are owned solely by the removal gate
        // below (single tombstone writer, timestamp precedence
        // inside it); merging one here would also run its
        // cleanup before the roster merge underneath it.
        if member.status == "removed" || member.status == "withdrawn" {
            continue;
        }
        store
            .neighborhood_member_merge(member)
            .map_err(|e| format!("roster merge store error: {e:?}"))?;
    }
    // Family rosters are copies only: each is stored only on a
    // verified household-founder signature and only when newer
    // than the copy already held (see the store merge).
    let mut snapshot_family_founders: Vec<[u8; 32]> = Vec::new();
    for roster in parse_roster_neighborhood_family_rosters(
        snapshot
            .get("neighborhood_family_rosters")
            .unwrap_or(&serde_json::Value::Null),
    ) {
        store
            .neighborhood_family_roster_merge_replicated(&roster)
            .map_err(|e| format!("roster merge store error: {e:?}"))?;
        if !snapshot_family_founders.contains(&roster.household_founder_pubkey) {
            snapshot_family_founders.push(roster.household_founder_pubkey);
        }
    }
    // A tombstoned household: the single store gate owns the
    // tombstone write, its timestamp precedence, and the
    // cleanup (roster, legacy hood users, visits). A stale
    // tombstone refused by precedence (typed store error) is a
    // normal replication outcome — the local live row was
    // re-admitted after it — not an apply failure; every other
    // store error aborts the apply.
    for member in &parsed_members {
        if member.status == "removed" || member.status == "withdrawn" {
            match store.neighborhood_household_remove_safe(member) {
                Ok(_) => {}
                Err(crate::store::Error::NeighborhoodStaleTombstone) => {
                    eprintln!(
                        "sync roster: stale tombstone for {} refused by precedence (local row re-admitted after it)",
                        hex_encode(&member.household_founder_pubkey)
                    );
                }
                Err(e) => return Err(format!("roster merge store error: {e:?}")),
            }
        }
    }
    // Family-home device carry (third roster-ingest caller, with
    // found/accept and roster-push): for each verified snapshot
    // family this box hosts at home, adopt its active home-device
    // rows onto this hood store, keyed to the *stored* roster so
    // newer-wins stays coherent and a tombstone-deleted roster
    // adopts nothing. Level-triggered: the single device writer
    // already no-ops on non-newer rows, so re-adoption heals a
    // round that landed the roster but not the devices. Families
    // hosted elsewhere resolve to the owner's no-op; their devices
    // keep arriving via the snapshot leg above.
    for household_founder in &snapshot_family_founders {
        let stored = store
            .neighborhood_family_roster_get(household_founder)
            .map_err(|e| format!("roster merge store error: {e:?}"))?;
        if let Some(stored) = stored {
            hood_homes
                .adopt_family_devices_from_home(
                    store,
                    household_founder,
                    &stored.member_pubkeys,
                    stored.updated_at,
                )
                .map_err(|e| format!("roster merge store error: {e:?}"))?;
        }
    }
    // Clan-config (founding flow): first verified founding wins;
    // a conflicting founder is refused and logged.
    if let Some(clan) = snapshot.get("clan_config").filter(|v| !v.is_null()) {
        let parsed = (|| -> Option<crate::neighborhood::tables::ClanConfig> {
            // The single Store-owned clan parse, over the wire value.
            let config = crate::neighborhood::tables::ClanConfig::from_json_value(clan)?;
            if !config.signature_valid() {
                eprintln!("sync roster: refused clan config: founding signature invalid");
                return None;
            }
            Some(config)
        })();
        if let Some(config) = parsed {
            let local = store.clan_config_get().and_then(|existing| {
                existing
                    .signature_valid()
                    .then_some((existing.neighborhood_founder_pubkey, existing.founded_at))
            });
            let joined = store
                .neighborhood_join_get()
                .map_err(|e| format!("roster merge store error: {e:?}"))?;
            let apply = match local {
                None => joined.is_none_or(|joined| {
                    let same = joined.founder_pubkey == config.neighborhood_founder_pubkey
                        && joined.name == config.neighborhood_name;
                    if !same {
                        eprintln!("sync roster: refused clan config: not the neighborhood this family joined");
                    }
                    same
                }),
                Some((founder, founded_at)) => {
                    founder == config.neighborhood_founder_pubkey
                        && config.founded_at >= founded_at
                }
            };
            if apply {
                // Persist the typed record through the sole writer —
                // the stored blob is the canonical serialization,
                // not the peer's wire bytes verbatim.
                let _ = store.clan_config_set(&config);
            } else if let Some((founder, _)) = local {
                if founder != config.neighborhood_founder_pubkey {
                    eprintln!("sync roster: refused clan config from a different neighborhood founder");
                }
            }
        }
    }
    maybe_stop_hood_replication_for_local_household(store, hood_homes);
    Ok(report)
}

/// Blob ids advertised for sync: on disk and announced-live.
pub fn servable_blob_ids(
    store: &Store,
    blobs: &DirBlobStore,
) -> std::result::Result<Vec<[u8; 32]>, String> {
    let announced: std::collections::BTreeSet<[u8; 32]> = store
        .blobs_list(false)
        .map_err(|e| format!("store blobs_list: {e:?}"))?
        .into_iter()
        .filter_map(|r| {
            if r.blob_id.len() != 32 {
                return None;
            }
            let mut id = [0u8; 32];
            id.copy_from_slice(&r.blob_id);
            Some(id)
        })
        .collect();
    Ok(blobs
        .ids()?
        .into_iter()
        .filter(|id| announced.contains(id))
        .collect())
}

// ---------------------------------------------------------------------------
// The sync round
// ---------------------------------------------------------------------------

/// The blob half of a box's household copy: the ciphertext
/// files a box holds, named by content-hash id. Abstracted
/// so the round is testable without a filesystem.
pub trait SyncBlobStore {
    /// Every blob id this box holds bytes for.
    fn ids(&self) -> std::result::Result<Vec<[u8; 32]>, String>;
    /// Store bytes under their id. The id IS the SHA-256 of
    /// the ciphertext, so a corrupt or forged transfer fails
    /// here and stores nothing.
    fn put(&self, id: &[u8; 32], bytes: &[u8]) -> std::result::Result<(), String>;
}

/// The node's blob directory, as a [`SyncBlobStore`].
pub struct DirBlobStore {
    pub dir: std::path::PathBuf,
}

impl DirBlobStore {
    pub fn ids(&self) -> std::result::Result<Vec<[u8; 32]>, String> {
        let mut out = Vec::new();
        let entries = match std::fs::read_dir(&self.dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
            Err(e) => return Err(format!("blob dir: {e}")),
        };
        for entry in entries {
            let entry = entry.map_err(|e| format!("blob dir: {e}"))?;
            if let Some(name) = entry.file_name().to_str() {
                if let Some(id) = hex_decode_32(name) {
                    out.push(id);
                }
            }
        }
        Ok(out)
    }

    pub fn put(&self, id: &[u8; 32], bytes: &[u8]) -> std::result::Result<(), String> {
        let digest: [u8; 32] = Sha256::digest(bytes).into();
        if &digest != id {
            return Err(format!(
                "blob bytes hash to {}, not the requested id {}",
                hex_encode(&digest),
                hex_encode(id)
            ));
        }
        crate::blobs::blob_store_bytes(&self.dir, id, bytes).map_err(|e| format!("{e}"))
    }
}

impl SyncBlobStore for DirBlobStore {
    fn ids(&self) -> std::result::Result<Vec<[u8; 32]>, String> {
        DirBlobStore::ids(self)
    }

    fn put(&self, id: &[u8; 32], bytes: &[u8]) -> std::result::Result<(), String> {
        DirBlobStore::put(self, id, bytes)
    }
}

/// The HTTP half of a sync round, abstracted so the round
/// logic is testable without a network. Production is
/// [`HttpSyncTransport`]; tests drive a peer store directly
/// through the same JSON shapes the API serves.
pub trait SyncTransport {
    fn get_json(&self, path: &str) -> std::result::Result<serde_json::Value, String>;
    fn post_json(
        &self,
        path: &str,
        body: &serde_json::Value,
    ) -> std::result::Result<serde_json::Value, String>;
    /// Raw-bytes GET (blob transfer). The path may carry a
    /// query string; node auth signs the bare path, which
    /// matches how the server parses requests.
    fn get_bytes(&self, path: &str) -> std::result::Result<Vec<u8>, String>;
}

/// What one sync round with one peer did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerSyncReport {
    /// Envelopes the ingest side accepted.
    pub pulled: usize,
    /// Envelopes the ingest side refused (it logs its own
    /// reasons; a refusal never stops the round).
    pub failed: usize,
    /// Blobs the blob store accepted.
    pub blobs_pulled: usize,
    /// Blobs refused (bad transfer, hash mismatch, store
    /// error) — counted, never silent, never fatal.
    pub blobs_failed: usize,
    /// Roster snapshot successfully merged from the peer, if any.
    pub roster_merged: bool,
    /// When roster merge was refused (untrusted peer, bad sig).
    pub roster_refused: bool,
    /// Chat messages the message phase stored.
    pub messages_pulled: usize,
    /// Chat messages the message phase refused.
    pub messages_failed: usize,
    /// Whether the two boxes held the same records and the
    /// same blobs afterwards.
    pub in_sync_after: bool,
}

/// One sync round with one peer box: compare fingerprints;
/// if they differ, exchange digests, compute the pull list,
/// pull it in batches, and hand every envelope to `ingest`
/// (in production the verified ingest pipeline — the round
/// itself never stores anything directly). Then the blob
/// phase: media follows records, the same shape over
/// content-hash ids, each transfer verified against its id
/// before it is stored. The store lock is held only for
/// the local reads, never across the network.
pub fn sync_with_peer<T: SyncTransport, I: FnMut(&Envelope) -> std::result::Result<(), String>>(
    store: &Mutex<Store>,
    transport: &T,
    ingest: &mut I,
    blobs: &dyn SyncBlobStore,
) -> std::result::Result<PeerSyncReport, String> {
    sync_with_peer_and_home(store, &crate::hood_homes::HoodHomeStores::default(), transport, ingest, blobs)
}

pub fn sync_with_peer_and_home<T: SyncTransport, I: FnMut(&Envelope) -> std::result::Result<(), String>>(
    store: &Mutex<Store>,
    hood_homes: &crate::hood_homes::HoodHomeStores,
    transport: &T,
    ingest: &mut I,
    blobs: &dyn SyncBlobStore,
) -> std::result::Result<PeerSyncReport, String> {
    sync_with_peer_and_home_validator(store, hood_homes, transport, ingest, blobs, true)
}

/// [`sync_with_peer_and_home`] with the box's validator posture
/// for this dataset. When `validator_enabled` is false this box
/// does not pull, store, or relay the dataset: the round contacts
/// no peer and moves no records.
pub fn sync_with_peer_and_home_validator<T: SyncTransport, I: FnMut(&Envelope) -> std::result::Result<(), String>>(
    store: &Mutex<Store>,
    hood_homes: &crate::hood_homes::HoodHomeStores,
    transport: &T,
    ingest: &mut I,
    blobs: &dyn SyncBlobStore,
    validator_enabled: bool,
) -> std::result::Result<PeerSyncReport, String> {
    if !validator_enabled {
        eprintln!("sync: round skipped (validator opted out for this dataset on this box)");
        return Ok(PeerSyncReport {
            pulled: 0,
            failed: 0,
            blobs_pulled: 0,
            blobs_failed: 0,
            roster_merged: false,
            roster_refused: false,
            messages_pulled: 0,
            messages_failed: 0,
            in_sync_after: false,
        });
    }
    let (mut roster_merged, mut roster_refused) = (false, false);
    match transport.get_bytes("/sync/roster") {
        Ok(wire) => {
            let store = lock_store(store);
            match apply_peer_roster_snapshot_from_wire_with_home(&store, &wire, hood_homes) {
                Ok(_) => roster_merged = true,
                Err(_) => roster_refused = true,
            }
        }
        Err(e) => {
            // Peers on an older build without roster export are
            // skipped; anything else is logged and the round continues.
            if !e.contains("unknown path") {
                eprintln!("sync: roster fetch failed: {e}");
            }
        }
    }
    let remote_fp = parse_fingerprint_response(&transport.get_json("/sync/fingerprint")?)
        .ok_or_else(|| "peer fingerprint reply is malformed".to_string())?;
    let local_fp = {
        let store = lock_store(store);
        household_fingerprint(&store).map_err(|e| format!("store error: {e:?}"))?
    };
    let mut pulled = 0usize;
    let mut failed = 0usize;
    if !all_in_sync(&compare(&local_fp, &remote_fp)) {
        let remote_digests = parse_digests_response(&transport.get_json("/sync/digests")?)
            .ok_or_else(|| "peer digests reply is malformed".to_string())?;
        let local_digests = {
            let store = lock_store(store);
            store
                .gossip_store_envelope_digests()
                .map_err(|e| format!("store error: {e:?}"))?
        };
        let want = missing(&local_digests, &remote_digests);
        for batch in want.chunks(PULL_BATCH) {
            let body = serde_json::json!({
                "digests": batch
                    .iter()
                    .map(|(_, d)| hex_encode(d))
                    .collect::<Vec<_>>(),
            });
            let reply = transport.post_json("/sync/pull", &body)?;
            let envelopes = parse_pull_response(&reply)
                .ok_or_else(|| "peer pull reply is malformed".to_string())?;
            for env in &envelopes {
                match ingest(env) {
                    Ok(()) => pulled += 1,
                    Err(_) => failed += 1,
                }
            }
        }
    }
    // Blob phase: media follows records (sync-plan.md). The
    // same compare / difference / pull shape, over
    // content-hash ids instead of signing digests.
    let remote_blob_fp =
        parse_blob_fingerprint_response(&transport.get_json("/sync/blob-fingerprint")?)
            .ok_or_else(|| "peer blob fingerprint reply is malformed".to_string())?;
    let local_blob_ids = {
        let store_guard = lock_store(store);
        let disk = blobs.ids()?;
        let announced: std::collections::BTreeSet<[u8; 32]> = store_guard
            .blobs_list(false)
            .map_err(|e| format!("store blobs_list: {e:?}"))?
            .into_iter()
            .filter_map(|r| {
                if r.blob_id.len() != 32 {
                    return None;
                }
                let mut id = [0u8; 32];
                id.copy_from_slice(&r.blob_id);
                Some(id)
            })
            .collect();
        disk.into_iter()
            .filter(|id| announced.contains(id))
            .collect::<Vec<_>>()
    };
    let local_blob_fp = blob_fingerprint(&local_blob_ids);
    let mut blobs_pulled = 0usize;
    let mut blobs_failed = 0usize;
    if !blobs_in_sync(&local_blob_fp, &remote_blob_fp) {
        let remote_blob_ids =
            parse_blob_ids_response(&transport.get_json("/sync/blob-ids")?)
                .ok_or_else(|| "peer blob ids reply is malformed".to_string())?;
        let held: std::collections::BTreeSet<&[u8; 32]> = local_blob_ids.iter().collect();
        let mut want_blobs: Vec<[u8; 32]> = remote_blob_ids
            .iter()
            .filter(|id| !held.contains(id))
            .copied()
            .collect();
        want_blobs.sort_unstable();
        want_blobs.dedup();
        for id in &want_blobs {
            let path = format!("/sync/blob?id={}", hex_encode(id));
            match transport.get_bytes(&path) {
                Ok(bytes) => match blobs.put(id, &bytes) {
                    Ok(()) => blobs_pulled += 1,
                    Err(_) => blobs_failed += 1,
                },
                Err(_) => blobs_failed += 1,
            }
        }
    }
    // Message phase: chat messages live outside the envelope
    // sync, so they catch up over their own digest exchange.
    // Older peers don't serve it — skip silently on error.
    let mut messages_pulled = 0usize;
    let mut messages_failed = 0usize;
    if let Ok(value) = transport.get_json("/sync/message-digests") {
        if let Some(remote_digests) = parse_message_digests_response(&value) {
            let local_digests = {
                let store = lock_store(store);
                store.message_store_all_digests().unwrap_or_default()
            };
            let held: std::collections::BTreeSet<&[u8; 32]> = local_digests.iter().collect();
            let mut want: Vec<[u8; 32]> = remote_digests
                .iter()
                .filter(|d| !held.contains(d))
                .copied()
                .collect();
            want.sort_unstable();
            want.dedup();
            for batch in want.chunks(PULL_BATCH) {
                let body = serde_json::json!({
                    "digests": batch.iter().map(|d| hex_encode(d)).collect::<Vec<_>>(),
                });
                match transport.post_json("/sync/message-pull", &body) {
                    Ok(reply) => match parse_message_pull_response(&reply) {
                        Some(messages) => {
                            for message in &messages {
                                match ingest_pulled_message(store, message) {
                                    Ok(()) => messages_pulled += 1,
                                    Err(_) => messages_failed += 1,
                                }
                            }
                        }
                        None => messages_failed += batch.len(),
                    },
                    Err(_) => messages_failed += batch.len(),
                }
            }
        }
    }
    let local_after = {
        let store = lock_store(store);
        household_fingerprint(&store).map_err(|e| format!("store error: {e:?}"))?
    };
    let blobs_after = blob_fingerprint(&blobs.ids()?);
    Ok(PeerSyncReport {
        pulled,
        failed,
        blobs_pulled,
        blobs_failed,
        roster_merged,
        roster_refused,
        messages_pulled,
        messages_failed,
        in_sync_after: all_in_sync(&compare(&local_after, &remote_fp))
            && blobs_in_sync(&blobs_after, &remote_blob_fp),
    })
}

fn normalize_tls_pin(s: &str) -> String {
    s.to_ascii_lowercase()
}

/// `GET /node/info` over HTTPS for peers paired before pins were stored.
///
/// The fetched `/node/info` is only a claim: the pin is returned (for
/// the caller to persist) only when the node public key it claims
/// matches `trusted_node_pubkey` — the peer's already-trusted record
/// from `node_trust` — and the observed certificate fingerprint
/// matches the `tls_cert_sha256` the same connection self-reports.
/// Self-consistency alone never suffices, and with no trusted record
/// to check against the bootstrap is refused outright (finding S9).
/// Prefer pins from the pairing exchange; recovery requires manual
/// DB edit.
pub fn bootstrap_peer_tls_pin(
    hostname: &str,
    api_port: u16,
    trusted_node_pubkey: Option<&[u8; 32]>,
) -> std::result::Result<String, String> {
    use std::sync::{Arc, Mutex};
    let Some(trusted_node_pubkey) = trusted_node_pubkey else {
        eprintln!(
            "sync: TLS BOOTSTRAP PIN refused for {hostname}: no trusted node record \
             for this peer to cross-check against"
        );
        return Err(format!(
            "bootstrap refused for {hostname}: no trusted node record for this peer"
        ));
    };
    let observed = Arc::new(Mutex::new(None));
    let agent = ureq::AgentBuilder::new()
        .timeout(std::time::Duration::from_secs(30))
        .tls_config(crate::tls_ureq::observed_client_config(Arc::clone(&observed)))
        .build();
    let url = format!("https://{hostname}:{api_port}/node/info");
    eprintln!(
        "sync: TLS BOOTSTRAP PIN — no stored certificate fingerprint for peer {hostname}; \
         fetching GET /node/info over HTTPS to learn and persist the pin"
    );
    let json: serde_json::Value = agent
        .get(&url)
        .call()
        .map_err(|e| format!("bootstrap GET /node/info on {hostname}: {e}"))?
        .into_json()
        .map_err(|e| format!("bootstrap /node/info bad JSON on {hostname}: {e}"))?;
    let Some(claimed) = json.get("tls_cert_sha256").and_then(|v| v.as_str()) else {
        return Err(format!(
            "bootstrap /node/info missing tls_cert_sha256 for {hostname}"
        ));
    };
    if !crate::tls::is_tls_pin_hex(claimed) {
        return Err(format!(
            "bootstrap /node/info invalid tls_cert_sha256 for {hostname}"
        ));
    }
    let claimed = normalize_tls_pin(claimed);
    let Some(claimed_node_pubkey) = json
        .get("node_pubkey")
        .and_then(|v| v.as_str())
        .and_then(hex_decode_32)
    else {
        eprintln!(
            "sync: TLS BOOTSTRAP PIN refused for {hostname}: /node/info claims no valid node_pubkey"
        );
        return Err(format!(
            "bootstrap /node/info missing or invalid node_pubkey for {hostname}"
        ));
    };
    if claimed_node_pubkey != *trusted_node_pubkey {
        eprintln!(
            "sync: TLS BOOTSTRAP PIN refused for {hostname}: /node/info node_pubkey {} \
             does not match the trusted record {}",
            hex_encode(&claimed_node_pubkey),
            hex_encode(trusted_node_pubkey)
        );
        return Err(format!(
            "bootstrap refused for {hostname}: /node/info node_pubkey does not match the trusted record"
        ));
    }
    let seen = observed
        .lock()
        .map_err(|_| "bootstrap: internal lock poisoned".to_string())?
        .clone()
        .ok_or_else(|| format!("bootstrap: no TLS certificate observed for {hostname}"))?;
    if seen != claimed {
        return Err(format!(
            "sync: TLS BOOTSTRAP PIN refused for {hostname}: certificate fingerprint {seen} \
             does not match /node/info tls_cert_sha256 {claimed}"
        ));
    }
    eprintln!("sync: TLS BOOTSTRAP PIN persisted for peer {hostname}: {seen}");
    Ok(seen)
}

/// Return the stored pin or bootstrap and persist it.
pub fn resolve_peer_tls_pin(
    store: &mut crate::store::Store,
    hostname: &str,
    api_port: u16,
) -> std::result::Result<String, String> {
    match store
        .gossip_peers_tls_pin_get(hostname)
        .map_err(|e| format!("read TLS pin for {hostname}: {e:?}"))?
    {
        Some(pin) => Ok(pin),
        None => {
            // The trusted record is the authority for who this peer
            // is; the bootstrap only cross-checks the fetched claim
            // against it and refuses when there is none.
            let trusted = store
                .node_trust_for_hostname(hostname)
                .map_err(|e| format!("read trusted node record for {hostname}: {e:?}"))?;
            let pin = bootstrap_peer_tls_pin(
                hostname,
                api_port,
                trusted.as_ref().map(|entry| &entry.node_pubkey),
            )?;
            store
                .gossip_peers_tls_pin_set(hostname, &pin)
                .map_err(|e| format!("persist TLS pin for {hostname}: {e:?}"))?;
            Ok(pin)
        }
    }
}

/// Production transport: HTTPS to the peer box's API under the
/// shared address-kind verifier decision (`crate::tls_ureq`);
/// every request signed with this box's node key.
pub struct HttpSyncTransport {
    base_url: String,
    /// Dataset prefix (e.g. `/d/hood`) prepended to request URLs
    /// but NOT to the signed path: the peer's router strips the
    /// prefix before dispatch, so node auth signs the stripped
    /// path the handler will see. Empty for the primary dataset.
    path_prefix: String,
    node_pubkey: [u8; 32],
    signing_key: SigningKey,
    agent: ureq::Agent,
}

impl HttpSyncTransport {
    /// Build through the ONE shared verifier decision in
    /// `crate::tls_ureq`: a public hostname is dialed under web
    /// trust (`tls_cert_sha256` not consulted); a direct route
    /// verifies the stored pin, and a direct route with no valid
    /// pin fails plainly.
    pub fn new_https(
        base_url: String,
        tls_cert_sha256: Option<&str>,
        node_pubkey: [u8; 32],
        signing_key: SigningKey,
    ) -> std::result::Result<Self, String> {
        let agent = crate::tls_ureq::agent_for_address(
            &base_url,
            tls_cert_sha256,
            std::time::Duration::from_secs(30),
        )?;
        Ok(Self {
            base_url,
            path_prefix: String::new(),
            node_pubkey,
            signing_key,
            agent,
        })
    }

    /// Test-only seam: the shared owner's test-trust agent
    /// (test CA root + loopback resolver, `#[cfg(test)]` only in
    /// `crate::tls_ureq`). Production constructors always get
    /// webpki roots and system DNS.
    #[cfg(test)]
    pub(crate) fn new_https_with_test_trust(
        base_url: String,
        tls_cert_sha256: Option<&str>,
        node_pubkey: [u8; 32],
        signing_key: SigningKey,
        test_ca_der: &[u8],
        resolve_to: std::net::SocketAddr,
    ) -> std::result::Result<Self, String> {
        let agent = crate::tls_ureq::agent_for_address_with_test_trust(
            &base_url,
            tls_cert_sha256,
            std::time::Duration::from_secs(30),
            test_ca_der,
            resolve_to,
        )?;
        Ok(Self {
            base_url,
            path_prefix: String::new(),
            node_pubkey,
            signing_key,
            agent,
        })
    }

    /// Serve a non-primary dataset: requests go to
    /// `<base><prefix>/sync/...` while signatures still cover
    /// the stripped `/sync/...` path (see `path_prefix`).
    pub fn with_path_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.path_prefix = prefix.into();
        self
    }

    pub fn for_peer(
        store: &mut crate::store::Store,
        peer: &crate::store::peers::GossipPeerInfo,
        node_pubkey: [u8; 32],
        signing_key: SigningKey,
    ) -> std::result::Result<Self, String> {
        let base_url = format!("https://{}:{}", peer.hostname, peer.api_port);
        // A pin is resolved (stored, or the pairing-grade
        // bootstrap) only for direct-route peers; a public
        // hostname is dialed under web trust and needs none.
        // Driven by the shared address-kind test, not a local one.
        let pin = if crate::tls_ureq::is_public_hostname(&base_url) {
            None
        } else {
            Some(resolve_peer_tls_pin(store, &peer.hostname, peer.api_port)?)
        };
        Self::new_https(base_url, pin.as_deref(), node_pubkey, signing_key)
    }

    fn auth_headers(&self, method: &str, path: &str, body: &[u8]) -> (String, String, String) {
        let (bare_path, query) = split_path_and_query(path);
        let ts = now_unix();
        let sig = node_auth_sign(
            &self.signing_key,
            method,
            bare_path,
            query,
            ts,
            body,
        );
        (
            hex_encode(&self.node_pubkey),
            hex_encode(&sig),
            ts.to_string(),
        )
    }
}

/// This box's node key, when it has one.
pub(crate) fn own_node_key() -> Option<([u8; 32], SigningKey)> {
    let pubkey = crate::keystore::keystore_get_public_key().ok()?;
    let secret = crate::keystore::keystore_get_private_key().ok()?;
    let key = SigningKey::from_keypair_bytes(&secret).ok()?;
    Some((pubkey, key))
}

/// The `/d/<name>` every peer box answers to for this dataset: the name
/// a neighborhood's boxes share, else the dataset's own.
pub fn dataset_sync_prefix(store: &Store, name: &str) -> crate::store::Result<String> {
    let shared = store
        .neighborhood_identity()?
        .map(|held| held.shared_dataset_name());
    Ok(format!("/d/{}", shared.as_deref().unwrap_or(name)))
}

/// Ask a peer box to pair with this node: POST `/sync/pair/request`
/// with this transport's node identity. The peer's founder approves
/// (or denies) the request on the box.
pub fn send_pair_request(
    transport: &HttpSyncTransport,
    address: &str,
    api_port: u16,
    gossip_port: u16,
    tls_cert_sha256: &str,
) -> std::result::Result<(), String> {
    let body = serde_json::json!({
        "node_pubkey": hex_encode(&transport.node_pubkey),
        "address": address,
        "api_port": api_port,
        "gossip_port": gossip_port,
        "tls_cert_sha256": tls_cert_sha256,
    });
    transport.post_json("/sync/pair/request", &body)?;
    Ok(())
}

impl SyncTransport for HttpSyncTransport {
    fn get_json(&self, path: &str) -> std::result::Result<serde_json::Value, String> {
        let (pk, sig, ts) = self.auth_headers("GET", path, &[]);
        self.agent
            .get(&format!("{}{}{}", self.base_url, self.path_prefix, path))
            .set("X-Node-Pubkey", &pk)
            .set("X-Node-Signature", &sig)
            .set("X-Node-Timestamp", &ts)
            .call()
            .map_err(|e| format!("sync GET {path}: {e}"))?
            .into_json()
            .map_err(|e| format!("sync GET {path}: bad JSON: {e}"))
    }

    fn post_json(
        &self,
        path: &str,
        body: &serde_json::Value,
    ) -> std::result::Result<serde_json::Value, String> {
        let body_bytes = serde_json::to_vec(body).map_err(|e| format!("{e}"))?;
        let (pk, sig, ts) = self.auth_headers("POST", path, &body_bytes);
        self.agent
            .post(&format!("{}{}{}", self.base_url, self.path_prefix, path))
            .set("X-Node-Pubkey", &pk)
            .set("X-Node-Signature", &sig)
            .set("X-Node-Timestamp", &ts)
            .send_bytes(&body_bytes)
            .map_err(|e| format!("sync POST {path}: {e}"))?
            .into_json()
            .map_err(|e| format!("sync POST {path}: bad JSON: {e}"))
    }

    fn get_bytes(&self, path: &str) -> std::result::Result<Vec<u8>, String> {
        let (pk, sig, ts) = self.auth_headers("GET", path, &[]);
        let mut reader = self
            .agent
            .get(&format!("{}{}{}", self.base_url, self.path_prefix, path))
            .set("X-Node-Pubkey", &pk)
            .set("X-Node-Signature", &sig)
            .set("X-Node-Timestamp", &ts)
            .call()
            .map_err(|e| format!("sync GET {path}: {e}"))?
            .into_reader();
        let mut buf = Vec::new();
        std::io::Read::read_to_end(&mut reader, &mut buf)
            .map_err(|e| format!("sync GET {path}: read: {e}"))?;
        Ok(buf)
    }
}

/// The remembered outcome of the last round with one peer
/// — what the app's sync-state display reads. In memory
/// only: after a restart every peer is honestly "not
/// checked yet" until the first round runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerSyncStatus {
    pub last_round_unix: u64,
    pub pulled: usize,
    pub failed: usize,
    pub blobs_pulled: usize,
    pub blobs_failed: usize,
    pub messages_pulled: usize,
    pub messages_failed: usize,
    pub in_sync_after: bool,
    /// The round's failure, when it never completed.
    pub error: Option<String>,
}

static PEER_STATUSES: std::sync::OnceLock<
    std::sync::RwLock<std::collections::HashMap<String, PeerSyncStatus>>,
> = std::sync::OnceLock::new();

fn peer_status_map(
) -> &'static std::sync::RwLock<std::collections::HashMap<String, PeerSyncStatus>> {
    PEER_STATUSES.get_or_init(|| std::sync::RwLock::new(std::collections::HashMap::new()))
}

fn record_peer_status(hostname: &str, status: PeerSyncStatus) {
    if let Ok(mut map) = peer_status_map().write() {
        map.insert(hostname.to_string(), status);
    }
}

/// Every remembered peer status, by hostname.
pub fn peer_sync_statuses() -> Vec<(String, PeerSyncStatus)> {
    match peer_status_map().read() {
        Ok(map) => map.iter().map(|(h, s)| (h.clone(), s.clone())).collect(),
        Err(_) => Vec::new(),
    }
}

/// The `GET /sync/status` reply body: what this box holds
/// and, per known peer box, whether it is paired (trusted)
/// and what the last round with it did. Peers never
/// attempted report `last_round_unix: null`.
pub fn sync_status_response_json(
    peers: &[(String, u16, bool)],
    statuses: &[(String, PeerSyncStatus)],
    own_records: u64,
    own_blobs: u64,
) -> serde_json::Value {
    let by_host: std::collections::HashMap<&str, &PeerSyncStatus> = statuses
        .iter()
        .map(|(h, s)| (h.as_str(), s))
        .collect();
    let peers: Vec<serde_json::Value> = peers
        .iter()
        .map(|(hostname, api_port, trusted)| {
            let status = by_host.get(hostname.as_str());
            serde_json::json!({
                "hostname": hostname,
                "api_port": api_port,
                "trusted": trusted,
                "last_round_unix": status.map(|s| s.last_round_unix),
                "in_sync": status.and_then(|s| {
                    if s.error.is_some() { None } else { Some(s.in_sync_after) }
                }),
                "pulled": status.map(|s| s.pulled),
                "refused": status.map(|s| s.failed),
                "blobs": status.map(|s| s.blobs_pulled),
                "blobs_refused": status.map(|s| s.blobs_failed),
                "messages": status.map(|s| s.messages_pulled),
                "messages_refused": status.map(|s| s.messages_failed),
                "error": status.and_then(|s| s.error.clone()),
            })
        })
        .collect();
    serde_json::json!({
        "own_records": own_records,
        "own_blobs": own_blobs,
        "peers": peers,
    })
}

/// One round against every trusted peer box this node
/// knows: the sync loop's whole job, run on a timer from
/// main. Untrusted or unreachable peers are skipped (an
/// unreachable peer is retried next round; nothing here is
/// urgent). Rounds that change something, and rounds that
/// fail, are written to the node log — the visible sync
/// state the plan calls for starts here.
pub fn run_sync_rounds(
    store: &std::sync::Arc<Mutex<Store>>,
    pipeline: &std::sync::Arc<crate::gossip::IngestPipeline>,
    own_hostname: &str,
    blob_dir: std::path::PathBuf,
) {
    run_dataset_sync_rounds(store, pipeline, own_hostname, blob_dir, "");
}

/// One round against every trusted peer box in ONE dataset's
/// mesh (P2): peers, trust, pins and records all come from that
/// dataset's own store, and requests go under `path_prefix`
/// (`/d/<name>` for a neighborhood, empty for the primary).
/// Home datasets never enter another dataset's mesh because
/// each mesh reads only its own store's peer/trust tables.
pub fn run_dataset_sync_rounds(
    store: &std::sync::Arc<Mutex<Store>>,
    pipeline: &std::sync::Arc<crate::gossip::IngestPipeline>,
    own_hostname: &str,
    blob_dir: std::path::PathBuf,
    path_prefix: &str,
) {
    run_dataset_sync_rounds_with_home(
        store,
        crate::hood_homes::HoodHomeStores::default(),
        pipeline,
        own_hostname,
        blob_dir,
        path_prefix,
    );
}

pub fn run_dataset_sync_rounds_with_home(
    store: &std::sync::Arc<Mutex<Store>>,
    hood_homes: crate::hood_homes::HoodHomeStores,
    pipeline: &std::sync::Arc<crate::gossip::IngestPipeline>,
    own_hostname: &str,
    blob_dir: std::path::PathBuf,
    path_prefix: &str,
) {
    run_dataset_sync_rounds_with_home_validator(
        store,
        hood_homes,
        pipeline,
        own_hostname,
        blob_dir,
        path_prefix,
        true,
    );
}

/// [`run_dataset_sync_rounds_with_home`] with the box's validator
/// posture. When the validator is OFF for this dataset, no peer
/// is contacted and nothing is pulled.
#[allow(clippy::too_many_arguments)]
pub fn run_dataset_sync_rounds_with_home_validator(
    store: &std::sync::Arc<Mutex<Store>>,
    hood_homes: crate::hood_homes::HoodHomeStores,
    pipeline: &std::sync::Arc<crate::gossip::IngestPipeline>,
    own_hostname: &str,
    blob_dir: std::path::PathBuf,
    path_prefix: &str,
    validator_enabled: bool,
) {
    if !validator_enabled {
        eprintln!(
            "sync: dataset rounds skipped for {path_prefix} (validator opted out on this box)"
        );
        return;
    }
    let peers = {
        let store = lock_store(store);
        match store.gossip_peers_fetch_all() {
            Ok(peers) => peers,
            Err(e) => {
                eprintln!("sync: peer list failed: {e:?}");
                return;
            }
        }
    };
    let Some((node_pubkey, signing_key)) = own_node_key() else {
        return;
    };
    let blob_store = DirBlobStore { dir: blob_dir };
    for peer in &peers {
        if peer.hostname.is_empty() || peer.api_port == 0 || peer.hostname == own_hostname {
            continue;
        }
        if peer.node_pubkey.iter().all(|b| *b == 0) {
            continue;
        }
        let trusted = {
            let store = lock_store(store);
            store
                .node_trust_is_pairing_trusted(&peer.node_pubkey)
                .unwrap_or(false)
        };
        if !trusted {
            continue;
        }
        // One shared address-kind gate for every path: a pin is
        // resolved (stored, or the pairing-grade bootstrap in
        // `resolve_peer_tls_pin`) only for direct-route peers.
        // For a public-hostname peer no pin is resolved,
        // bootstrapped, or required — the dial goes under web
        // trust via the shared decision in `crate::tls_ureq`.
        let base_url = format!("https://{}:{}", peer.hostname, peer.api_port);
        let transport = {
            let mut store_guard = lock_store(store);
            let pin = if crate::tls_ureq::is_public_hostname(&base_url) {
                Ok(None)
            } else {
                resolve_peer_tls_pin(&mut store_guard, &peer.hostname, peer.api_port)
                    .map(Some)
            };
            pin.and_then(|pin| {
                HttpSyncTransport::new_https(
                    base_url,
                    pin.as_deref(),
                    node_pubkey,
                    signing_key.clone(),
                )
            })
        };
        let transport = match transport {
            Ok(t) => t.with_path_prefix(path_prefix),
            Err(e) => {
                record_peer_status(
                    &peer.hostname,
                    PeerSyncStatus {
                        last_round_unix: now_unix(),
                        pulled: 0,
                        failed: 0,
                        blobs_pulled: 0,
                        blobs_failed: 0,
                        messages_pulled: 0,
                        messages_failed: 0,
                        in_sync_after: false,
                        error: Some(format!("{e}")),
                    },
                );
                eprintln!("sync: {} — round failed: {e}", peer.hostname);
                continue;
            }
        };
        let pipeline = pipeline.clone();
        let mut ingest = |env: &Envelope| {
            pipeline
                .ingest_envelope(env, None)
                .map_err(|e| format!("{e}"))
        };
        match sync_with_peer_and_home_validator(
            store,
            &hood_homes,
            &transport,
            &mut ingest,
            &blob_store,
            validator_enabled,
        ) {
            Ok(report) => {
                record_peer_status(
                    &peer.hostname,
                    PeerSyncStatus {
                        last_round_unix: now_unix(),
                        pulled: report.pulled,
                        failed: report.failed,
                        blobs_pulled: report.blobs_pulled,
                        blobs_failed: report.blobs_failed,
                        messages_pulled: report.messages_pulled,
                        messages_failed: report.messages_failed,
                        in_sync_after: report.in_sync_after,
                        error: None,
                    },
                );
                if report.pulled > 0
                    || report.failed > 0
                    || report.blobs_pulled > 0
                    || report.blobs_failed > 0
                    || report.messages_pulled > 0
                    || report.messages_failed > 0
                    || !report.in_sync_after
                {
                    println!(
                        "sync: {} — pulled {}, refused {}, blobs {}, blobs refused {}, messages {}, messages refused {}, in sync afterwards: {}",
                        peer.hostname,
                        report.pulled,
                        report.failed,
                        report.blobs_pulled,
                        report.blobs_failed,
                        report.messages_pulled,
                        report.messages_failed,
                        report.in_sync_after
                    );
                }
            }
            Err(e) => {
                record_peer_status(
                    &peer.hostname,
                    PeerSyncStatus {
                        last_round_unix: now_unix(),
                        pulled: 0,
                        failed: 0,
                        blobs_pulled: 0,
                        blobs_failed: 0,
                        messages_pulled: 0,
                        messages_failed: 0,
                        in_sync_after: false,
                        error: Some(e.clone()),
                    },
                );
                if e.contains("certificate pin mismatch") || e.contains("pin mismatch") {
                    eprintln!(
                        "sync: {} — refused: TLS certificate pin mismatch (stored pin no longer matches peer certificate)",
                        peer.hostname
                    );
                }
                eprintln!("sync: {} — round failed: {e}", peer.hostname);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::{Envelope, EnvelopeHeader};

    fn test_store() -> Store {
        let store = Store::open_in_memory().unwrap();
        store.init_schema().unwrap();
        store
    }

    /// A minimally valid envelope for storage: distinct
    /// payloads make distinct signing digests.
    fn envelope(content_type: u32, timestamp: u64, payload: &[u8]) -> Envelope {
        Envelope {
            header: Some(EnvelopeHeader {
                version: 1,
                content_type,
                schema_version: 1,
                timestamp,
                sender_pubkey: vec![0x11; 32],
                recipients_pubkey: Vec::new(),
                group_id: Vec::new(),
            }),
            payload_nonce: vec![0x22; 24],
            ephemeral_pubkey: vec![0x33; 32],
            payload_ciphertext: payload.to_vec(),
            keywraps: Vec::new(),
            signature: vec![0x44; 64],
        }
    }

    fn save(store: &Store, env: &Envelope) {
        store.gossip_store_save_envelope(env, u64::MAX / 2).unwrap();
    }

    /// Household sync tests that only need distinct signing
    /// digests, not valid projection payloads.
    const TEST_NOTE: u32 = crate::groupcalls::CONTENT_GROUP_CALL_NOTE;
    const TEST_SHARE: u32 = crate::sessions::CONTENT_GROUP_KEY_SHARE;

    #[test]
    fn empty_households_have_empty_fingerprints_and_are_in_sync() {
        let a = test_store();
        let b = test_store();
        let fa = household_fingerprint(&a).unwrap();
        let fb = household_fingerprint(&b).unwrap();
        assert!(fa.is_empty());
        assert!(fb.is_empty());
        assert!(all_in_sync(&compare(&fa, &fb)));
    }

    #[test]
    fn same_records_same_fingerprint_regardless_of_arrival_order() {
        let a = test_store();
        let b = test_store();
        let e1 = envelope(TEST_NOTE, 1_700_000_000, b"note one");
        let e2 = envelope(TEST_NOTE, 1_700_000_100, b"note two");
        let e3 = envelope(TEST_SHARE, 1_700_000_200, b"share one");
        save(&a, &e1);
        save(&a, &e2);
        save(&a, &e3);
        // Box B received the same records in the opposite order.
        save(&b, &e3);
        save(&b, &e2);
        save(&b, &e1);
        let fa = household_fingerprint(&a).unwrap();
        let fb = household_fingerprint(&b).unwrap();
        assert_eq!(fa, fb);
        assert_eq!(fa.len(), 2);
        assert!(all_in_sync(&compare(&fa, &fb)));
    }

    #[test]
    fn extra_record_shows_as_behind_one_way_and_ahead_the_other() {
        let a = test_store();
        let b = test_store();
        let e1 = envelope(TEST_NOTE, 1_700_000_000, b"note one");
        let e2 = envelope(TEST_NOTE, 1_700_000_100, b"note two");
        save(&a, &e1);
        save(&b, &e1);
        save(&b, &e2);
        let fa = household_fingerprint(&a).unwrap();
        let fb = household_fingerprint(&b).unwrap();
        let from_a = compare(&fa, &fb);
        assert_eq!(from_a.len(), 1);
        assert_eq!(from_a[0].state, TypeSyncState::LocalBehind);
        assert_eq!(from_a[0].local_count, 1);
        assert_eq!(from_a[0].remote_count, 2);
        let from_b = compare(&fb, &fa);
        assert_eq!(from_b[0].state, TypeSyncState::LocalAhead);
    }

    #[test]
    fn same_count_different_records_is_diverged_not_in_sync() {
        let a = test_store();
        let b = test_store();
        save(&a, &envelope(TEST_NOTE, 1_700_000_000, b"note one"));
        save(
            &b,
            &envelope(TEST_NOTE, 1_700_000_000, b"a different note"),
        );
        let cmp = compare(
            &household_fingerprint(&a).unwrap(),
            &household_fingerprint(&b).unwrap(),
        );
        assert_eq!(cmp.len(), 1);
        assert_eq!(cmp[0].state, TypeSyncState::Diverged);
        assert!(!all_in_sync(&cmp));
    }

    #[test]
    fn hex_decode_rejects_non_ascii_without_panicking() {
        assert_eq!(hex_decode("€€"), None);
        assert_eq!(hex_decode("é0"), None);
        assert_eq!(hex_decode("zz"), None);
        assert_eq!(hex_decode("abc"), None);
        assert_eq!(hex_decode("00ff10"), Some(vec![0x00, 0xff, 0x10]));
        assert_eq!(hex_decode_32("€€"), None);
        assert!(hex_decode_32(&"ab".repeat(32)).is_some());
    }

    #[test]
    fn lock_store_recovers_from_poison() {
        let store = std::sync::Arc::new(Mutex::new(test_store()));
        let s2 = store.clone();
        let _ = std::thread::spawn(move || {
            let _g = s2.lock().unwrap();
            panic!("deliberate poison for test");
        })
        .join();
        // The mutex is now poisoned; lock_store must still yield it.
        let guard = lock_store(&store);
        assert!(guard.gossip_store_envelope_digests().is_ok());
    }

    #[test]
    fn missing_is_the_set_difference_of_digests() {
        let d = |b: u8| -> [u8; 32] { [b; 32] };
        let local = vec![(162, d(1)), (162, d(2)), (174, d(3))];
        let remote = vec![(162, d(2)), (162, d(4)), (175, d(5))];
        // Remote holds 4 and 5, which local lacks.
        assert_eq!(missing(&local, &remote), vec![(162, d(4)), (175, d(5))]);
        assert_eq!(missing(&remote, &local), vec![(162, d(1)), (174, d(3))]);
        assert!(missing(&local, &local).is_empty());
        assert!(missing(&[], &[]).is_empty());
    }

    #[test]
    fn fetch_by_digests_returns_exactly_the_asked_records() {
        let store = test_store();
        save(&store, &envelope(TEST_NOTE, 1_700_000_000, b"note one"));
        save(&store, &envelope(TEST_NOTE, 1_700_000_100, b"note two"));
        save(&store, &envelope(TEST_SHARE, 1_700_000_200, b"share one"));
        let all = store.gossip_store_envelope_digests().unwrap();
        assert_eq!(all.len(), 3);
        let a_share_digest = all
            .iter()
            .find(|(ct, _)| *ct == TEST_SHARE)
            .map(|(_, d)| *d)
            .unwrap();
        let got = store
            .gossip_store_fetch_envelopes_by_digests(&[a_share_digest])
            .unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].0, TEST_SHARE);
        assert_eq!(got[0].1, a_share_digest);
        assert_eq!(
            got[0].2.header.as_ref().unwrap().content_type,
            TEST_SHARE
        );
        // An unknown digest fetches nothing.
        let none = store
            .gossip_store_fetch_envelopes_by_digests(&[[0xEE; 32]])
            .unwrap();
        assert!(none.is_empty());
        // Asking for everything returns everything.
        let want: Vec<[u8; 32]> = all.iter().map(|(_, d)| *d).collect();
        let everything = store
            .gossip_store_fetch_envelopes_by_digests(&want)
            .unwrap();
        assert_eq!(everything.len(), 3);
    }

    #[test]
    fn node_auth_signs_and_verifies_and_rejects_tampering() {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let pubkey = key.verifying_key().to_bytes();
        let now = 1_700_000_000u64;
        let body = b"{\"digests\":[]}";
        let sig = node_auth_sign(&key, "POST", "/sync/pull", "", now, body);
        assert!(node_auth_verify(
            &pubkey, &sig, "POST", "/sync/pull", "", now, body, now
        ));
        // A different body or path fails.
        assert!(!node_auth_verify(
            &pubkey, &sig, "POST", "/sync/pull", "", now, b"{}", now
        ));
        assert!(!node_auth_verify(
            &pubkey, &sig, "POST", "/sync/digests", "", now, body, now
        ));
        // Query string is bound: same path with a different query fails.
        let with_q = node_auth_sign(
            &key,
            "GET",
            "/sync/blob",
            "id=aa",
            now,
            b"",
        );
        assert!(node_auth_verify(
            &pubkey,
            &with_q,
            "GET",
            "/sync/blob",
            "id=aa",
            now,
            b"",
            now
        ));
        assert!(!node_auth_verify(
            &pubkey,
            &with_q,
            "GET",
            "/sync/blob",
            "id=bb",
            now,
            b"",
            now
        ));
        // The same signature under a different key fails.
        let other = SigningKey::from_bytes(&[9u8; 32]);
        assert!(!node_auth_verify(
            &other.verifying_key().to_bytes(),
            &sig,
            "POST",
            "/sync/pull",
            "",
            now,
            body,
            now
        ));
        // A stale timestamp fails even with a valid signature
        // over it (replay protection).
        let stale = node_auth_sign(&key, "POST", "/sync/pull", "", now - 10_000, body);
        assert!(!node_auth_verify(
            &pubkey,
            &stale,
            "POST",
            "/sync/pull",
            "",
            now - 10_000,
            body,
            now
        ));
        let cache = NodeAuthReplayCache::new();
        assert!(!cache.note_success(&pubkey, now, &sig, now));
        assert!(cache.note_success(&pubkey, now, &sig, now));
    }

    /// A peer box standing in for the network: answers the
    /// three sync requests from its own store, through the
    /// same JSON shapes the real API serves.
    struct FakeTransport {
        peer: Mutex<Store>,
        peer_blobs: std::collections::HashMap<[u8; 32], Vec<u8>>,
        peer_node_key: SigningKey,
    }

    impl SyncTransport for FakeTransport {
        fn get_json(&self, path: &str) -> std::result::Result<serde_json::Value, String> {
            let store = self.peer.lock().unwrap();
            match path {
                "/sync/roster" => {
                    let pubkey = self.peer_node_key.verifying_key().to_bytes();
                    roster_snapshot_response_json(&store, &pubkey, &self.peer_node_key, now_unix())
                        .map_err(|e| format!("{e:?}"))
                }
                "/sync/fingerprint" => Ok(fingerprint_response_json(
                    &household_fingerprint(&store).map_err(|e| format!("{e:?}"))?,
                )),
                "/sync/digests" => Ok(digests_response_json(
                    &store
                        .gossip_store_envelope_digests()
                        .map_err(|e| format!("{e:?}"))?,
                )),
                "/sync/message-digests" => Ok(message_digests_response_json(
                    &store
                        .message_store_all_digests()
                        .map_err(|e| format!("{e:?}"))?,
                )),
                "/sync/blob-fingerprint" => {
                    let ids: Vec<[u8; 32]> = self
                        .peer_blobs
                        .keys()
                        .copied()
                        .filter(|id| store.blob_get(id).ok().flatten().is_some())
                        .collect();
                    Ok(blob_fingerprint_response_json(&blob_fingerprint(&ids)))
                }
                "/sync/blob-ids" => {
                    let disk: Vec<[u8; 32]> = self.peer_blobs.keys().copied().collect();
                    let ids: Vec<[u8; 32]> = disk
                        .into_iter()
                        .filter(|id| store.blob_get(id).ok().flatten().is_some())
                        .collect();
                    Ok(blob_ids_response_json(&ids))
                }
                _ => Err(format!("unknown path {path}")),
            }
        }

        fn post_json(
            &self,
            path: &str,
            body: &serde_json::Value,
        ) -> std::result::Result<serde_json::Value, String> {
            let wanted: Vec<[u8; 32]> = body["digests"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| hex_decode_32(v.as_str().unwrap()).unwrap())
                .collect();
            let store = self.peer.lock().unwrap();
            match path {
                "/sync/pull" => pull_response_json(&store, &wanted).map_err(|e| format!("{e:?}")),
                "/sync/message-pull" => {
                    message_pull_response_json(&store, &wanted).map_err(|e| format!("{e:?}"))
                }
                other => panic!("unexpected POST path {other}"),
            }
        }

        fn get_bytes(&self, path: &str) -> std::result::Result<Vec<u8>, String> {
            if path == "/sync/roster" {
                let store = self.peer.lock().unwrap();
                let pubkey = self.peer_node_key.verifying_key().to_bytes();
                let json = roster_snapshot_response_json(
                    &store,
                    &pubkey,
                    &self.peer_node_key,
                    now_unix(),
                )
                .map_err(|e| format!("{e:?}"))?;
                return serde_json::to_vec(&json).map_err(|e| format!("roster encode: {e}"));
            }
            let id = path
                .strip_prefix("/sync/blob?id=")
                .and_then(hex_decode_32)
                .ok_or_else(|| format!("bad blob path {path}"))?;
            self.peer_blobs
                .get(&id)
                .cloned()
                .ok_or_else(|| "no such blob".to_string())
        }
    }

    #[derive(Default)]
    struct MemBlobStore {
        blobs: Mutex<std::collections::HashMap<[u8; 32], Vec<u8>>>,
    }

    impl SyncBlobStore for MemBlobStore {
        fn ids(&self) -> std::result::Result<Vec<[u8; 32]>, String> {
            Ok(self.blobs.lock().unwrap().keys().copied().collect())
        }

        fn put(&self, id: &[u8; 32], bytes: &[u8]) -> std::result::Result<(), String> {
            let digest: [u8; 32] = Sha256::digest(bytes).into();
            if &digest != id {
                return Err("hash mismatch".to_string());
            }
            self.blobs.lock().unwrap().insert(*id, bytes.to_vec());
            Ok(())
        }
    }

    #[test]
    fn sync_round_pulls_everything_missing_and_converges() {
        // Box A starts empty; box B holds three records.
        let a = std::sync::Arc::new(Mutex::new(test_store()));
        let b = test_store();
        save(&b, &envelope(TEST_NOTE, 1_700_000_000, b"note one"));
        save(&b, &envelope(TEST_NOTE, 1_700_000_100, b"note two"));
        save(&b, &envelope(TEST_SHARE, 1_700_000_200, b"share one"));
        let transport = FakeTransport {
            peer: Mutex::new(b),
            peer_blobs: std::collections::HashMap::new(),
            peer_node_key: SigningKey::from_bytes(&[0xAB; 32]),
        };
        // The test's ingest is a plain store save: signature
        // verification is the ingest pipeline's job (tested
        // there); the round's job is choosing and moving the
        // right records.
        let a_for_ingest = a.clone();
        let mut ingest = |env: &Envelope| {
            a_for_ingest
                .lock()
                .unwrap()
                .gossip_store_save_envelope(env, u64::MAX / 2)
                .map_err(|e| format!("{e:?}"))
        };
        let report = sync_with_peer(&a, &transport, &mut ingest, &MemBlobStore::default()).unwrap();
        assert_eq!(report.pulled, 3);
        assert_eq!(report.failed, 0);
        assert!(report.in_sync_after);
        // A second round is a no-op.
        let again = sync_with_peer(&a, &transport, &mut ingest, &MemBlobStore::default()).unwrap();
        assert_eq!(again.pulled, 0);
        assert!(again.in_sync_after);
    }

    fn signed_chat_message(
        signing: &SigningKey,
        sender_pk: &[u8; 32],
        recipient_pk: &[u8; 32],
        timestamp: u64,
        text: &str,
    ) -> Message {
        use crate::proto::{MessageHeader, MessageRecipientKeyWrap};
        let mut msg = Message {
            header: Some(MessageHeader {
                version: 1,
                timestamp,
                sender_pubkey: sender_pk.to_vec(),
                recipients_pubkey: vec![recipient_pk.to_vec()],
                group_id: Vec::new(),
            }),
            payload_nonce: vec![9u8; 24],
            ephemeral_pubkey: vec![8u8; 32],
            payload_ciphertext: text.as_bytes().to_vec(),
            keywraps: vec![MessageRecipientKeyWrap {
                recipient_pubkey: recipient_pk.to_vec(),
                key_nonce: vec![7u8; 24],
                wrapped_key: vec![6u8; 48],
            }],
            signature: Vec::new(),
            session_id: Vec::new(),
            message_index: 0,
        };
        let digest = crate::validation::compute_message_signing_digest(&msg).unwrap();
        msg.signature = signing.sign(&digest).to_bytes().to_vec();
        msg
    }

    #[test]
    fn validator_off_round_pulls_nothing_and_reenabling_catches_up() {
        // Two-store harness: box A (local) and box B (peer) for
        // one neighborhood dataset, plus a second dataset pair
        // that must stay unaffected.
        let a = std::sync::Arc::new(Mutex::new(test_store()));
        let mut b = test_store();
        save(&b, &envelope(TEST_NOTE, 1_700_000_000, b"hood note one"));
        save(&b, &envelope(TEST_NOTE, 1_700_000_100, b"hood note two"));
        let transport = FakeTransport {
            peer: Mutex::new(b),
            peer_blobs: std::collections::HashMap::new(),
            peer_node_key: SigningKey::from_bytes(&[0xAB; 32]),
        };
        let a_for_ingest = a.clone();
        let mut ingest = |env: &Envelope| {
            a_for_ingest
                .lock()
                .unwrap()
                .gossip_store_save_envelope(env, u64::MAX / 2)
                .map_err(|e| format!("{e:?}"))
        };
        // OFF: the round contacts no peer and stores nothing.
        let off = sync_with_peer_and_home_validator(
            &a,
            &crate::hood_homes::HoodHomeStores::default(),
            &transport,
            &mut ingest,
            &MemBlobStore::default(),
            false,
        )
        .unwrap();
        assert_eq!(off.pulled, 0);
        assert_eq!(off.failed, 0);
        assert!(!off.in_sync_after);
        assert!(household_fingerprint(&a.lock().unwrap()).unwrap().is_empty());
        // Back ON: one round catches up on everything missed.
        let on = sync_with_peer_and_home_validator(
            &a,
            &crate::hood_homes::HoodHomeStores::default(),
            &transport,
            &mut ingest,
            &MemBlobStore::default(),
            true,
        )
        .unwrap();
        assert_eq!(on.pulled, 2);
        assert!(on.in_sync_after);
        // Other dataset unaffected while the first was OFF: its
        // own pair syncs normally in the same period.
        let other_a = std::sync::Arc::new(Mutex::new(test_store()));
        let mut other_b = test_store();
        save(&other_b, &envelope(TEST_NOTE, 1_700_000_000, b"other hood note"));
        let other_transport = FakeTransport {
            peer: Mutex::new(other_b),
            peer_blobs: std::collections::HashMap::new(),
            peer_node_key: SigningKey::from_bytes(&[0xAB; 32]),
        };
        let other_for_ingest = other_a.clone();
        let mut other_ingest = |env: &Envelope| {
            other_for_ingest
                .lock()
                .unwrap()
                .gossip_store_save_envelope(env, u64::MAX / 2)
                .map_err(|e| format!("{e:?}"))
        };
        let other = sync_with_peer_and_home_validator(
            &other_a,
            &crate::hood_homes::HoodHomeStores::default(),
            &other_transport,
            &mut other_ingest,
            &MemBlobStore::default(),
            true,
        )
        .unwrap();
        assert_eq!(other.pulled, 1);
        assert!(other.in_sync_after);
    }

    #[test]
    fn validator_off_dataset_rounds_skip_with_computed_posture() {
        // The production per-dataset entry point, fed the posture
        // computed from box config, returns without contacting a
        // peer or pulling anything for an opted-out dataset.
        let mut cfg = crate::NodeConfig::default();
        cfg.neighborhood_datasets = vec!["hood".to_string()];
        cfg.datasets = vec!["hood".to_string()];
        cfg.validator_off_datasets = vec!["hood".to_string()];
        let validator_enabled = crate::validator_enabled_for(&cfg, "hood");
        assert!(!validator_enabled);
        let store = std::sync::Arc::new(Mutex::new(test_store()));
        let mut service = crate::gossip::GossipService::new(0, None, None);
        let pipeline = service.attach_ingest(
            store.clone(),
            crate::validation::GossipValidationConfig {
                max_clock_skew_seconds: 300,
                message_ttl_seconds: 30 * 24 * 60 * 60,
                max_payload_bytes: 1024 * 1024,
            },
            None,
        );
        pipeline.set_validator_off(!validator_enabled);
        assert!(pipeline.validator_off());
        // Must return promptly with no peer contact and no pull:
        // the store stays empty and no keystore access is needed.
        run_dataset_sync_rounds_with_home_validator(
            &store,
            crate::hood_homes::HoodHomeStores::default(),
            &pipeline,
            "test-node",
            std::path::PathBuf::from("/tmp/tinyweb-valoptout-test-blobs"),
            "/d/hood",
            validator_enabled,
        );
        assert!(household_fingerprint(&store.lock().unwrap()).unwrap().is_empty());
    }

    #[test]
    fn sync_round_pulls_messages_and_refuses_unregistered_sender() {
        // Peer holds a good message (alice -> bob) and one from a
        // sender the local box has never registered.
        let mut peer = test_store();
        let (alice, _now) = enroll_member(&peer, "Alice");
        let (bob, _now2) = enroll_member(&peer, "Bob");
        let alice_pk = alice.member_public_key().unwrap();
        let bob_pk = bob.member_public_key().unwrap();
        let alice_secret = alice.member_keystore().get_private_key().unwrap();
        let alice_signing = SigningKey::from_keypair_bytes(&alice_secret).unwrap();
        let now = now_unix();
        let good = signed_chat_message(&alice_signing, &alice_pk, &bob_pk, now, "hello from peer");
        let good_digest = crate::messages::tables::message_store_compute_digest(&good);
        let stranger = SigningKey::from_bytes(&[0x99; 32]);
        let stranger_pk = stranger.verifying_key().to_bytes();
        let bad = signed_chat_message(&stranger, &stranger_pk, &bob_pk, now, "stranger danger");
        peer.message_store_save(&good, u64::MAX / 2).unwrap();
        peer.message_store_save(&bad, u64::MAX / 2).unwrap();

        // Local knows alice and bob (same pubkeys), holds nothing.
        let local = std::sync::Arc::new(Mutex::new(test_store()));
        {
            let store = local.lock().unwrap();
            store.user_register(&alice_pk, "Alice").unwrap();
            store.user_register(&bob_pk, "Bob").unwrap();
        }
        let transport = FakeTransport {
            peer: Mutex::new(peer),
            peer_blobs: std::collections::HashMap::new(),
            peer_node_key: SigningKey::from_bytes(&[0xAB; 32]),
        };
        let local_ingest = local.clone();
        let mut ingest = move |env: &Envelope| {
            local_ingest
                .lock()
                .unwrap()
                .gossip_store_save_envelope(env, u64::MAX / 2)
                .map_err(|e| format!("{e:?}"))
        };
        let report = sync_with_peer(&local, &transport, &mut ingest, &MemBlobStore::default()).unwrap();
        assert_eq!(report.messages_pulled, 1, "report: {report:?}");
        assert_eq!(report.messages_failed, 1, "report: {report:?}");
        {
            let store = local.lock().unwrap();
            assert!(store
                .message_store_all_digests()
                .unwrap()
                .contains(&good_digest));
            let fetched = store.message_store_fetch_by_digests(&[good_digest]).unwrap();
            assert_eq!(fetched.len(), 1);
            assert_eq!(fetched[0].payload_ciphertext, b"hello from peer".to_vec());
        }
        // A second round pulls nothing new (the stranger is
        // refused again, counted, and still not stored).
        let again = sync_with_peer(&local, &transport, &mut ingest, &MemBlobStore::default()).unwrap();
        assert_eq!(again.messages_pulled, 0, "again: {again:?}");
        let store = local.lock().unwrap();
        assert_eq!(store.message_store_all_digests().unwrap().len(), 1);
    }

    #[test]
    fn neighborhood_ingests_a_pulled_message_between_roster_members_only() {
        // A neighborhood has no users rows; its chat catch-up must
        // go by the roster, as live submit does.
        let founder = SigningKey::from_bytes(&[0x51; 32]);
        let founder_pk = founder.verifying_key().to_bytes();
        let neighbor = SigningKey::from_bytes(&[0x52; 32]);
        let neighbor_pk = neighbor.verifying_key().to_bytes();
        let stranger = SigningKey::from_bytes(&[0x53; 32]);
        let stranger_pk = stranger.verifying_key().to_bytes();
        let mut hood = test_store();
        hood.set_dataset_kind(crate::store::DatasetKind::Neighborhood);
        for family in [&founder_pk, &neighbor_pk] {
            hood.seed_active_member(family, "Family", &founder_pk, 100);
        }
        // A stray users row must not let the stranger in.
        hood.user_register(&stranger_pk, "Stranger").unwrap();
        let local = Mutex::new(hood);
        let now = now_unix();
        let good = signed_chat_message(&founder, &founder_pk, &neighbor_pk, now, "hi");
        assert_eq!(ingest_pulled_message(&local, &good), Ok(()));
        let from_stranger = signed_chat_message(&stranger, &stranger_pk, &neighbor_pk, now, "x");
        assert!(ingest_pulled_message(&local, &from_stranger).is_err());
        let to_stranger = signed_chat_message(&founder, &founder_pk, &stranger_pk, now, "y");
        assert!(ingest_pulled_message(&local, &to_stranger).is_err());
        assert_eq!(local.lock().unwrap().message_store_all_digests().unwrap().len(), 1);
    }

    #[test]
    fn ingest_pulled_message_accepts_hour_old_message() {
        // Regression: catch-up ingest must use the 7-day TTL
        // window, not the 60 s live window, so a message held
        // by a peer during an outage still ingests.
        let local = std::sync::Arc::new(Mutex::new(test_store()));
        let alice_signing = SigningKey::from_bytes(&[0x41; 32]);
        let bob_signing = SigningKey::from_bytes(&[0x42; 32]);
        let alice_pk = alice_signing.verifying_key().to_bytes();
        let bob_pk = bob_signing.verifying_key().to_bytes();
        {
            let store = local.lock().unwrap();
            store.user_register(&alice_pk, "Alice").unwrap();
            store.user_register(&bob_pk, "Bob").unwrap();
        }
        let held = signed_chat_message(
            &alice_signing,
            &alice_pk,
            &bob_pk,
            now_unix().saturating_sub(3600),
            "held during outage",
        );
        let digest = crate::messages::tables::message_store_compute_digest(&held);
        assert_eq!(ingest_pulled_message(&local, &held), Ok(()));
        let store = local.lock().unwrap();
        assert!(store
            .message_store_all_digests()
            .unwrap()
            .contains(&digest));
    }

    #[test]
    fn sync_round_unions_diverged_boxes_without_losing_records() {
        let a = std::sync::Arc::new(Mutex::new(test_store()));
        {
            let store = a.lock().unwrap();
            save(&store, &envelope(TEST_NOTE, 1_700_000_000, b"a's own note"));
        }
        let b = test_store();
        save(&b, &envelope(TEST_NOTE, 1_700_000_050, b"b's note"));
        let transport = FakeTransport {
            peer: Mutex::new(b),
            peer_blobs: std::collections::HashMap::new(),
            peer_node_key: SigningKey::from_bytes(&[0xAB; 32]),
        };
        let a_for_ingest = a.clone();
        let mut ingest = |env: &Envelope| {
            a_for_ingest
                .lock()
                .unwrap()
                .gossip_store_save_envelope(env, u64::MAX / 2)
                .map_err(|e| format!("{e:?}"))
        };
        let report = sync_with_peer(&a, &transport, &mut ingest, &MemBlobStore::default()).unwrap();
        assert_eq!(report.pulled, 1);
        // A now holds both events — a superset of B, so the
        // pair is not "in sync" until B pulls from A on its
        // own round. Nothing was lost on either side.
        assert!(!report.in_sync_after);
        let digests = a
            .lock()
            .unwrap()
            .gossip_store_envelope_digests()
            .unwrap();
        assert_eq!(digests.len(), 2);
    }

    #[test]
    fn type_held_by_one_box_only_is_reported_as_such() {
        let a = test_store();
        let b = test_store();
        save(&a, &envelope(TEST_SHARE, 1_700_000_200, b"share record"));
        let fa = household_fingerprint(&a).unwrap();
        let fb = household_fingerprint(&b).unwrap();
        let cmp = compare(&fa, &fb);
        assert_eq!(cmp.len(), 1);
        assert_eq!(cmp[0].state, TypeSyncState::LocalOnly);
        assert_eq!(cmp[0].remote_count, 0);
        let back = compare(&fb, &fa);
        assert_eq!(back[0].state, TypeSyncState::RemoteOnly);
    }

    #[test]
    fn peer_statuses_are_recorded_and_shaped_for_the_app() {
        record_peer_status(
            "status-test-peer",
            PeerSyncStatus {
                last_round_unix: 1_700_000_000,
                pulled: 2,
                failed: 1,
                blobs_pulled: 3,
                blobs_failed: 0,
                messages_pulled: 0,
                messages_failed: 0,
                in_sync_after: true,
                error: None,
            },
        );
        let statuses = peer_sync_statuses();
        let (_, found) = statuses
            .iter()
            .find(|(h, _)| h == "status-test-peer")
            .expect("recorded status is readable");
        assert_eq!(found.pulled, 2);
        assert!(found.in_sync_after);
        let body = sync_status_response_json(
            &[
                ("status-test-peer".to_string(), 8003, true),
                ("never-tried".to_string(), 8004, false),
            ],
            &statuses,
            42,
            7,
        );
        assert_eq!(body["own_records"], 42);
        assert_eq!(body["own_blobs"], 7);
        let peers = body["peers"].as_array().unwrap();
        assert_eq!(peers[0]["in_sync"], true);
        assert_eq!(peers[0]["blobs"], 3);
        assert_eq!(peers[0]["last_round_unix"], 1_700_000_000u64);
        // A peer with no round yet says so, plainly.
        assert!(peers[1]["last_round_unix"].is_null());
        assert!(peers[1]["in_sync"].is_null());
        assert_eq!(peers[1]["trusted"], false);
    }

    #[test]
    fn fingerprint_ignores_superseded_calendar_event_versions() {
        use crate::events::{build_event_envelope, EVENT_ID_SIZE};
        use crate::keystore::MemberKeystore;
        use crate::proto::CalendarEvent;

        fn calendar_event(id_byte: u8, title: &str, updated_at: u64) -> CalendarEvent {
            CalendarEvent {
                event_id: vec![id_byte; EVENT_ID_SIZE],
                title: title.to_string(),
                notes: String::new(),
                location: String::new(),
                start_unix: 1_800_000_000,
                end_unix: 1_800_003_600,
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

        fn member(store: &Store, name: &str) -> MemberKeystore {
            let mut ks = MemberKeystore::new();
            ks.generate_member_key().unwrap();
            ks.add_device_key("phone").unwrap();
            let member_pk = ks.member_public_key().unwrap();
            let now = 1_700_000_000;
            let cert = crate::identity::issue_device_certificate(&ks, "phone", now, 0).unwrap();
            store.user_register(&member_pk, name).unwrap();
            store.device_add(&cert, now).unwrap();
            ks
        }

        let a = test_store();
        let b = test_store();
        let alice = member(&a, "Alice");
        member(&b, "Alice");
        let alice_pk = alice.member_public_key().unwrap();
        let mut older = calendar_event(0xE9, "Soccer", 100);
        older.created_by = alice_pk.to_vec();
        older.actor_member_pubkey = alice_pk.to_vec();
        let env_old = build_event_envelope(&alice, "phone", &older).unwrap();
        let mut newer = calendar_event(0xE9, "Soccer (moved)", 200);
        newer.created_by = alice_pk.to_vec();
        newer.created_at = 100;
        newer.actor_member_pubkey = alice_pk.to_vec();
        let env_new = build_event_envelope(&alice, "phone", &newer).unwrap();

        // Box A heard both versions; box B correctly refused the
        // stale one and holds only the newest.
        save(&a, &env_old);
        save(&a, &env_new);
        save(&b, &env_new);

        let fa = household_fingerprint(&a).unwrap();
        let fb = household_fingerprint(&b).unwrap();
        assert_eq!(fa, fb);
        assert!(all_in_sync(&compare(&fa, &fb)));
        assert_eq!(
            a.gossip_store_envelopes_with_digests().unwrap().len(),
            2,
            "superseded rows may remain in the envelope store"
        );
        assert_eq!(b.gossip_store_envelopes_with_digests().unwrap().len(), 1);
        assert_eq!(
            a.gossip_store_envelope_digests().unwrap().len(),
            1,
            "fingerprint counts only the current version"
        );
    }

    #[test]
    fn node_announcements_are_not_household_records() {
        // A box's own announcement sits in its envelope
        // store, but the sync fingerprint must not count
        // it: a peer may not store it, so counting it would
        // keep the pair out of sync forever.
        let store = test_store();
        save(
            &store,
            &envelope(
                crate::gossip::CONTENT_NODE_REGISTRATION,
                1_700_000_000,
                b"node announcement",
            ),
        );
        save(&store, &envelope(TEST_NOTE, 1_700_000_100, b"real note"));
        let fp = household_fingerprint(&store).unwrap();
        assert_eq!(fp.len(), 1);
        assert_eq!(fp[0].content_type, TEST_NOTE);
        assert_eq!(fp[0].count, 1);
        assert_eq!(store.gossip_store_envelope_digests().unwrap().len(), 1);
    }

    fn announce_blob_on_disk(store: &Store, id: &[u8; 32], size: u64) {
        let digest = [0u8; 32];
        let sender = [0u8; 32];
        store
            .connection()
            .execute(
                "INSERT INTO blobs (blob_id, size, kind, filename, sender_member_pubkey, sender_device_pubkey, group_id, session_id, created_at, updated_at, deleted, envelope_digest, payload) VALUES (?, ?, 'file', '', ?, ?, ?, ?, 1, 1, 0, ?, ?)",
                rusqlite::params![
                    &id[..],
                    size as i64,
                    &sender[..],
                    &sender[..],
                    &[] as &[u8],
                    &[] as &[u8],
                    &digest[..],
                    &[] as &[u8],
                ],
            )
            .unwrap();
    }

    #[test]
    fn sync_round_pulls_blobs_and_verifies_them_by_hash() {
        let a = std::sync::Arc::new(Mutex::new(test_store()));
        let b = test_store();
        let peer_node = SigningKey::from_bytes(&[0xAB; 32]);
        let peer_node_pk = peer_node.verifying_key().to_bytes();
        wire_paired_peer(&a.lock().unwrap(), "peer-b", &peer_node_pk);
        b.gossip_peers_add_or_update("peer-a", 9000, 8000, None)
            .unwrap();
        b.node_trust_add(&peer_node_pk, Some("peer-a"), "pairing")
            .unwrap();
        let photo: &[u8] = b"pretend these are photo ciphertext bytes";
        let photo_id: [u8; 32] = Sha256::digest(photo).into();
        announce_blob_on_disk(&b, &photo_id, photo.len() as u64);
        let mut peer_blobs = std::collections::HashMap::new();
        peer_blobs.insert(photo_id, photo.to_vec());
        let transport = FakeTransport {
            peer: Mutex::new(b),
            peer_blobs,
            peer_node_key: peer_node,
        };
        let local_blobs = MemBlobStore::default();
        let mut ingest = |_: &Envelope| Ok(());
        let report = sync_with_peer(&a, &transport, &mut ingest, &local_blobs).unwrap();
        assert_eq!(report.blobs_pulled, 1);
        assert_eq!(report.blobs_failed, 0);
        announce_blob_on_disk(&a.lock().unwrap(), &photo_id, photo.len() as u64);
        assert!(report.in_sync_after);
        assert_eq!(local_blobs.ids().unwrap(), vec![photo_id]);
        // A second round moves nothing.
        let again = sync_with_peer(&a, &transport, &mut ingest, &local_blobs).unwrap();
        assert_eq!(again.blobs_pulled, 0);
        assert!(again.in_sync_after);
    }

    #[test]
    fn sync_round_refuses_a_blob_that_does_not_match_its_id() {
        let a = std::sync::Arc::new(Mutex::new(test_store()));
        let b = test_store();
        // The peer serves bytes that do NOT hash to the id
        // it lists them under: the transfer must be refused
        // and nothing stored.
        let claimed_id: [u8; 32] = Sha256::digest(b"the real bytes").into();
        announce_blob_on_disk(&b, &claimed_id, b"the real bytes".len() as u64);
        let mut peer_blobs = std::collections::HashMap::new();
        peer_blobs.insert(claimed_id, b"forged bytes".to_vec());
        let transport = FakeTransport {
            peer: Mutex::new(b),
            peer_blobs,
            peer_node_key: SigningKey::from_bytes(&[0xAB; 32]),
        };
        let local_blobs = MemBlobStore::default();
        let mut ingest = |_: &Envelope| Ok(());
        let report = sync_with_peer(&a, &transport, &mut ingest, &local_blobs).unwrap();
        assert_eq!(report.blobs_pulled, 0);
        assert_eq!(report.blobs_failed, 1);
        assert!(!report.in_sync_after);
        assert!(local_blobs.ids().unwrap().is_empty());
    }

    fn wire_paired_peer(store: &Store, hostname: &str, peer_node: &[u8; 32]) {
        store
            .gossip_peers_add_or_update(hostname, 9000, 8003, None)
            .unwrap();
        store
            .node_trust_add(peer_node, Some(hostname), "seed")
            .unwrap();
    }

    fn enroll_member(store: &Store, name: &str) -> (crate::keystore::MemberKeystore, u64) {
        use crate::keystore::MemberKeystore;
        let mut ks = MemberKeystore::new();
        ks.generate_member_key().unwrap();
        ks.add_device_key("phone").unwrap();
        let member_pk = ks.member_public_key().unwrap();
        let now = now_unix();
        let cert = crate::identity::issue_device_certificate(&ks, "phone", now, 0).unwrap();
        store.user_register(&member_pk, name).unwrap();
        store.device_add(&cert, now).unwrap();
        (ks, now)
    }

    #[test]
    fn roster_sign_verify_and_refuse_untrusted_peer() {
        let store = test_store();
        let rogue = SigningKey::from_bytes(&[0x55; 32]);
        let rogue_pk = rogue.verifying_key().to_bytes();
        let snapshot = roster_snapshot_response_json(&store, &rogue_pk, &rogue, 1_700_000_000)
            .unwrap();
        assert!(apply_peer_roster_snapshot(&store, &snapshot).is_err());
    }

    #[test]
    fn roster_snapshot_carries_helper_membership_kind() {
        let node = SigningKey::from_bytes(&[0xC3; 32]);
        let node_pk = node.verifying_key().to_bytes();
        let source = test_store();
        let (helper, now) = enroll_member(&source, "Helper");
        let helper_pk = helper.member_public_key().unwrap();
        source
            .member_membership_kind_set(&helper_pk, crate::family::tables::MembershipKind::Helper, now)
            .unwrap();
        let snapshot = roster_snapshot_response_json(&source, &node_pk, &node, now_unix()).unwrap();
        let user = snapshot["users"]
            .as_array()
            .unwrap()
            .iter()
            .find(|u| u["pubkey"] == hex_encode(&helper_pk))
            .expect("helper in roster");
        assert_eq!(user["membership_kind"], "helper");
        // A fresh peer applying the snapshot learns the helper kind
        // (household replication; neighborhood stays resident-only).
        let peer = test_store();
        wire_paired_peer(&peer, "box-a", &node_pk);
        apply_peer_roster_snapshot(&peer, &snapshot).unwrap();
        assert_eq!(
            peer.member_kind_get(&helper_pk).unwrap(),
            crate::family::tables::MembershipKind::Helper
        );
        assert!(peer.member_is_admin(&helper_pk).unwrap());
        // A pre-P3 snapshot without the field parses as resident.
        let mut legacy = snapshot.clone();
        for u in legacy["users"].as_array_mut().unwrap() {
            u.as_object_mut().unwrap().remove("membership_kind");
        }
        let parsed = parse_roster_users(legacy.get("users").unwrap()).unwrap();
        assert!(parsed
            .iter()
            .all(|u| u.membership_kind == crate::family::tables::MembershipKind::Resident));
    }

    #[test]
    fn roster_sync_replicates_member_and_enables_device_ingest() {
        use crate::groupcalls::{build_group_call_note_envelope, ID_SIZE};
        use crate::proto::GroupCallNote;
        use crate::gossip::GossipService;

        let node_a = SigningKey::from_bytes(&[0xA1; 32]);
        let node_b = SigningKey::from_bytes(&[0xB2; 32]);
        let node_a_pk = node_a.verifying_key().to_bytes();
        let node_b_pk = node_b.verifying_key().to_bytes();

        let a_store = test_store();
        let (alice, now) = enroll_member(&a_store, "Alice");
        let alice_pk = alice.member_public_key().unwrap();
        wire_paired_peer(&a_store, "box-b", &node_b_pk);

        let note = GroupCallNote {
            group_id: vec![0x11; ID_SIZE],
            group_call_id: vec![0x22; ID_SIZE],
            kind: "started".to_string(),
            actor_member_pubkey: alice_pk.to_vec(),
            actor_device_pubkey: Vec::new(),
            created_at: now,
            participant_count: 0,
            duration_seconds: 0,
            signature: Vec::new(),
        };
        let env = build_group_call_note_envelope(&alice, "phone", &note).unwrap();
        save(&a_store, &env);

        let b = std::sync::Arc::new(Mutex::new(test_store()));
        wire_paired_peer(&b.lock().unwrap(), "box-a", &node_a_pk);
        let validation = crate::validation::GossipValidationConfig {
            max_clock_skew_seconds: 300,
            message_ttl_seconds: 7 * 24 * 60 * 60,
            max_payload_bytes: 1024 * 1024,
        };
        let pipeline = {
            let mut service = GossipService::new(0, None, None);
            service.attach_ingest(b.clone(), validation, None)
        };
        assert!(pipeline.ingest_envelope(&env, None).is_err());

        let transport = FakeTransport {
            peer: Mutex::new(a_store),
            peer_blobs: std::collections::HashMap::new(),
            peer_node_key: node_a,
        };
        let pipeline_for_ingest = pipeline.clone();
        let mut ingest = move |env: &Envelope| {
            pipeline_for_ingest
                .ingest_envelope(env, None)
                .map_err(|e| format!("{e}"))
        };
        let report =
            sync_with_peer(&b, &transport, &mut ingest, &MemBlobStore::default()).unwrap();
        assert!(report.roster_merged);
        assert_eq!(report.pulled, 1);
        assert_eq!(report.failed, 0);
        let store = b.lock().unwrap();
        assert!(store.user_exists(&alice_pk).unwrap());
        assert!(store
            .device_list(&alice_pk)
            .unwrap()
            .iter()
            .any(|d| d.status == crate::devices::tables::DeviceStatus::Active));
        let device_pk = alice.device_public_key("phone").unwrap();
        assert!(store.node_trust_is_trusted(&device_pk).unwrap());
    }

    #[test]
    fn dataset_sync_replicates_neighborhood_and_never_touches_home() {
        // Two neighborhood (hood) stores sync; two home stores
        // held alongside must stay untouched — the mesh reads
        // only its own dataset's store.
        let hood_a = std::sync::Arc::new(Mutex::new(test_store()));
        let hood_b_store = test_store();
        save(&hood_b_store, &envelope(TEST_NOTE, 1_700_000_000, b"hood record"));
        let home_a = test_store();
        save(&home_a, &envelope(TEST_NOTE, 1_700_000_000, b"home record"));
        let node_b = SigningKey::from_bytes(&[0xB3; 32]);
        let transport = FakeTransport {
            peer: Mutex::new(hood_b_store),
            peer_blobs: std::collections::HashMap::new(),
            peer_node_key: node_b,
        };
        let target = hood_a.clone();
        let mut ingest = move |env: &Envelope| {
            let store = target.lock().unwrap();
            save(&store, env);
            Ok(())
        };
        let report = sync_with_peer(&hood_a, &transport, &mut ingest, &MemBlobStore::default()).unwrap();
        assert_eq!(report.pulled, 1);
        assert_eq!(report.failed, 0);
        assert!(report.in_sync_after);
        // Home stores never entered the neighborhood mesh.
        assert_eq!(household_fingerprint(&home_a).unwrap()[0].count, 1);
        let home_b = test_store();
        assert!(household_fingerprint(&home_b).unwrap().is_empty());
    }

    #[test]
    fn roster_snapshot_carries_neighborhood_members() {
        use ed25519_dalek::Signer as _;
        let node = SigningKey::from_bytes(&[0xAD; 32]);
        let node_pk = node.verifying_key().to_bytes();
        let nf = SigningKey::from_bytes(&[0x61; 32]);
        let nf_pk = nf.verifying_key().to_bytes();
        let hf = SigningKey::from_bytes(&[0x71; 32]);
        let hf_pk = hf.verifying_key().to_bytes();
        let source = test_store();
        let now = now_unix();
        let admit_sig = nf.sign(&crate::identity::neighborhood_admit_digest(&nf_pk, &hf_pk, "Household A", now)).to_bytes().to_vec();
        let accept_sig = hf.sign(&crate::identity::neighborhood_accept_digest(&nf_pk, &hf_pk, "Household A", now + 1)).to_bytes().to_vec();
        source.neighborhood_member_admit(&hf_pk, "Household A", &nf_pk, now, &admit_sig).unwrap();
        source.neighborhood_member_accept(&crate::neighborhood::tables::NeighborhoodAcceptance::new(&hf_pk, "Household A", &nf_pk, now + 1, &accept_sig)).unwrap();
        assert_eq!(source.neighborhood_member_try_complete(&hf_pk).unwrap(), crate::neighborhood::tables::JoinProgress::Completed);
        let snapshot = roster_snapshot_response_json(&source, &node_pk, &node, now).unwrap();
        let peer = test_store();
        wire_paired_peer(&peer, "box-a", &node_pk);
        apply_peer_roster_snapshot(&peer, &snapshot).unwrap();
        let rows = peer.neighborhood_members_list().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].status, "active");
        assert_eq!(rows[0].household_founder_pubkey, hf_pk);
        assert_eq!(rows[0].admit_signature, admit_sig);
        assert_eq!(rows[0].accept_signature, accept_sig);
        // A forged accept signature in a snapshot is refused.
        let forged = test_store();
        let mut forged_row = rows[0].clone();
        forged_row.accept_signature = vec![0u8; 64];
        forged.neighborhood_member_merge(&forged_row).unwrap();
        // ^ store-level merge does not verify; the roster parser
        // must drop the forged row instead of merging it.
        let forged_snapshot = roster_snapshot_response_json(&forged, &node_pk, &node, now).unwrap();
        let peer2 = test_store();
        wire_paired_peer(&peer2, "box-a", &node_pk);
        apply_peer_roster_snapshot(&peer2, &forged_snapshot).unwrap();
        assert!(peer2.neighborhood_members_list().unwrap().is_empty());
    }

    #[test]
    fn roster_snapshot_replicates_neighborhood_family_rosters() {
        use ed25519_dalek::Signer as _;
        let node = SigningKey::from_bytes(&[0xAD; 32]);
        let node_pk = node.verifying_key().to_bytes();
        let nf = SigningKey::from_bytes(&[0x61; 32]);
        let nf_pk = nf.verifying_key().to_bytes();
        let hf = SigningKey::from_bytes(&[0x71; 32]);
        let hf_pk = hf.verifying_key().to_bytes();
        let m1 = SigningKey::from_bytes(&[0x72; 32]);
        let m1_pk = m1.verifying_key().to_bytes();
        let m2 = SigningKey::from_bytes(&[0x73; 32]);
        let m2_pk = m2.verifying_key().to_bytes();
        let stranger = SigningKey::from_bytes(&[0x74; 32]);
        let stranger_pk = stranger.verifying_key().to_bytes();
        let now = now_unix();
        let source = test_store();
        let admit_sig = nf.sign(&crate::identity::neighborhood_admit_digest(&nf_pk, &hf_pk, "Household A", now)).to_bytes().to_vec();
        let accept_sig = hf.sign(&crate::identity::neighborhood_accept_digest(&nf_pk, &hf_pk, "Household A", now + 1)).to_bytes().to_vec();
        source.neighborhood_member_admit(&hf_pk, "Household A", &nf_pk, now, &admit_sig).unwrap();
        source.neighborhood_member_accept(&crate::neighborhood::tables::NeighborhoodAcceptance::new(&hf_pk, "Household A", &nf_pk, now + 1, &accept_sig)).unwrap();
        assert_eq!(source.neighborhood_member_try_complete(&hf_pk).unwrap(), crate::neighborhood::tables::JoinProgress::Completed);
        let signed_roster = |members: &[[u8; 32]], updated_at: u64| {
            let sig = hf
                .sign(&crate::identity::neighborhood_roster_digest(&hf_pk, members, updated_at))
                .to_bytes()
                .to_vec();
            crate::neighborhood::tables::NeighborhoodFamilyRoster {
                household_founder_pubkey: hf_pk,
                member_pubkeys: members.to_vec(),
                updated_at,
                signature: sig,
            }
        };
        // Founding on box A: signed roster with one ordinary member.
        source
            .neighborhood_family_roster_set(&signed_roster(&[hf_pk, m1_pk], now + 2))
            .unwrap();
        let snapshot = roster_snapshot_response_json(&source, &node_pk, &node, now).unwrap();
        assert_eq!(snapshot["neighborhood_family_rosters"].as_array().unwrap().len(), 1);
        // Box B: roster copy appears and member keys pass hood auth.
        let peer = test_store();
        wire_paired_peer(&peer, "box-a", &node_pk);
        apply_peer_roster_snapshot(&peer, &snapshot).unwrap();
        let copy = peer.neighborhood_family_roster_get(&hf_pk).unwrap().unwrap();
        assert_eq!(copy.updated_at, now + 2);
        assert!(copy.member_pubkeys.contains(&m1_pk));
        assert!(peer.hood_family_member_authorized(&m1_pk).unwrap());
        assert!(peer.hood_family_member_authorized(&hf_pk).unwrap());
        assert!(!peer.hood_family_member_authorized(&stranger_pk).unwrap());
        // An updated roster supersedes the copy.
        source
            .neighborhood_family_roster_set(&signed_roster(&[hf_pk, m2_pk], now + 3))
            .unwrap();
        let snapshot2 = roster_snapshot_response_json(&source, &node_pk, &node, now).unwrap();
        apply_peer_roster_snapshot(&peer, &snapshot2).unwrap();
        let copy2 = peer.neighborhood_family_roster_get(&hf_pk).unwrap().unwrap();
        assert_eq!(copy2.updated_at, now + 3);
        assert!(peer.hood_family_member_authorized(&m2_pk).unwrap());
        assert!(!peer.hood_family_member_authorized(&m1_pk).unwrap());
        // A stale older snapshot does not roll the copy back.
        apply_peer_roster_snapshot(&peer, &snapshot).unwrap();
        let copy3 = peer.neighborhood_family_roster_get(&hf_pk).unwrap().unwrap();
        assert_eq!(copy3.updated_at, now + 3);
        assert!(peer.hood_family_member_authorized(&m2_pk).unwrap());
        // Removal drops the roster copy on the peer.
        let remove_sig = nf
            .sign(&crate::identity::neighborhood_remove_digest(&nf_pk, &hf_pk, now + 10))
            .to_bytes()
            .to_vec();
        let mut tomb = source.neighborhood_member_get(&hf_pk).unwrap().unwrap();
        tomb.status = "removed".to_string();
        tomb.removed_at = Some(now + 10);
        tomb.removed_signature = remove_sig.clone();
        let removed = source.neighborhood_household_remove_safe(&tomb).unwrap();
        assert!(removed.member_tombstoned);
        assert!(removed.roster_deleted);
        let snapshot3 = roster_snapshot_response_json(&source, &node_pk, &node, now + 10).unwrap();
        apply_peer_roster_snapshot(&peer, &snapshot3).unwrap();
        assert!(peer.neighborhood_family_roster_get(&hf_pk).unwrap().is_none());
        assert!(!peer.hood_family_member_authorized(&m2_pk).unwrap());
    }

    #[test]
    fn roster_snapshot_sync_apply_adopts_local_family_home_devices() {
        use crate::keystore::MemberKeystore;
        use ed25519_dalek::Signer as _;
        // Local founder identity: a real keystore, so the home
        // store holds a cert-verified enrolled device for the same
        // key that signs the family roster.
        let mut founder_ks = MemberKeystore::new();
        founder_ks.generate_member_key().unwrap();
        founder_ks.add_device_key("phone").unwrap();
        let hf_pk = founder_ks.member_public_key().unwrap();
        let hf_device_pk = founder_ks.device_public_key("phone").unwrap();
        let hf_signing =
            SigningKey::from_keypair_bytes(&founder_ks.member_keystore().get_private_key().unwrap()).unwrap();
        assert_eq!(hf_signing.verifying_key().to_bytes(), hf_pk);
        let node = SigningKey::from_bytes(&[0xAD; 32]);
        let node_pk = node.verifying_key().to_bytes();
        let nf = SigningKey::from_bytes(&[0x61; 32]);
        let nf_pk = nf.verifying_key().to_bytes();
        let m1 = SigningKey::from_bytes(&[0x72; 32]);
        let m1_pk = m1.verifying_key().to_bytes();
        let now = now_unix();
        // Home store (this box's primary): founder role + enrolled
        // device — the origin rows adoption copies from.
        let home = test_store();
        home.user_register_with_role(
            &hf_pk,
            "Founder B",
            crate::family::tables::HouseholdMemberRole::Founder,
        )
        .unwrap();
        assert!(home.member_role_is_founder(&hf_pk).unwrap());
        let cert = crate::identity::issue_device_certificate(&founder_ks, "phone", now, 0).unwrap();
        home.device_add(&cert, now).unwrap();
        assert!(home.device_is_trusted(&hf_pk, &hf_device_pk, now).unwrap());
        let homes = crate::hood_homes::HoodHomeStores::with_entry(
            hf_pk,
            std::sync::Arc::new(Mutex::new(home)),
            None,
        );
        // Source hood store (sender box): active household +
        // founder-signed roster, but NO device row for the local
        // founder — the snapshot leg structurally cannot carry it.
        let source = test_store();
        let admit_sig = nf.sign(&crate::identity::neighborhood_admit_digest(&nf_pk, &hf_pk, "Household B", now)).to_bytes().to_vec();
        let accept_sig = hf_signing.sign(&crate::identity::neighborhood_accept_digest(&nf_pk, &hf_pk, "Household B", now + 1)).to_bytes().to_vec();
        source.neighborhood_member_admit(&hf_pk, "Household B", &nf_pk, now, &admit_sig).unwrap();
        source.neighborhood_member_accept(&crate::neighborhood::tables::NeighborhoodAcceptance::new(&hf_pk, "Household B", &nf_pk, now + 1, &accept_sig)).unwrap();
        assert_eq!(source.neighborhood_member_try_complete(&hf_pk).unwrap(), crate::neighborhood::tables::JoinProgress::Completed);
        let roster_sig = hf_signing.sign(&crate::identity::neighborhood_roster_digest(&hf_pk, &[hf_pk, m1_pk], now + 2)).to_bytes().to_vec();
        source
            .neighborhood_family_roster_set(&crate::neighborhood::tables::NeighborhoodFamilyRoster {
                household_founder_pubkey: hf_pk,
                member_pubkeys: vec![hf_pk, m1_pk],
                updated_at: now + 2,
                signature: roster_sig,
            })
            .unwrap();
        assert!(
            !source.device_is_trusted(&hf_pk, &hf_device_pk, now).unwrap(),
            "sender hood store must not hold the local founder device"
        );
        let snapshot = roster_snapshot_response_json(&source, &node_pk, &node, now).unwrap();
        // No-home apply first: roster lands, device cannot (the
        // snapshot leg carries only sender hood rows).
        let mut peer = test_store();
        peer.set_dataset_kind(crate::store::DatasetKind::Neighborhood);
        wire_paired_peer(&peer, "box-a", &node_pk);
        apply_peer_roster_snapshot(&peer, &snapshot).unwrap();
        assert!(peer.neighborhood_family_roster_get(&hf_pk).unwrap().is_some());
        assert!(peer.hood_family_member_authorized(&hf_pk).unwrap());
        assert!(!peer.device_is_trusted(&hf_pk, &hf_device_pk, now).unwrap());
        // Sync-apply with the home carry: level-triggered adoption
        // on the stored roster heals the device even though the
        // replicated merge stores nothing new this round.
        apply_peer_roster_snapshot_with_home(&peer, &snapshot, &homes).unwrap();
        assert!(
            peer.device_is_trusted(&hf_pk, &hf_device_pk, now).unwrap(),
            "replicated founder devices must be adopted from the local home via sync-apply"
        );
        peer.check_actor(&hf_pk, &hf_device_pk, now).unwrap();
        // Direct first-apply path on a fresh hood store.
        let mut fresh = test_store();
        fresh.set_dataset_kind(crate::store::DatasetKind::Neighborhood);
        wire_paired_peer(&fresh, "box-a", &node_pk);
        apply_peer_roster_snapshot_with_home(&fresh, &snapshot, &homes).unwrap();
        assert!(fresh.device_is_trusted(&hf_pk, &hf_device_pk, now).unwrap());
        fresh.check_actor(&hf_pk, &hf_device_pk, now).unwrap();
    }

    #[test]
    fn roster_snapshot_sync_apply_tombstoned_local_family_adopts_nothing() {
        use crate::keystore::MemberKeystore;
        use ed25519_dalek::Signer as _;
        let mut founder_ks = MemberKeystore::new();
        founder_ks.generate_member_key().unwrap();
        founder_ks.add_device_key("phone").unwrap();
        let hf_pk = founder_ks.member_public_key().unwrap();
        let hf_device_pk = founder_ks.device_public_key("phone").unwrap();
        let hf_signing =
            SigningKey::from_keypair_bytes(&founder_ks.member_keystore().get_private_key().unwrap()).unwrap();
        assert_eq!(hf_signing.verifying_key().to_bytes(), hf_pk);
        let node = SigningKey::from_bytes(&[0xAD; 32]);
        let node_pk = node.verifying_key().to_bytes();
        let nf = SigningKey::from_bytes(&[0x61; 32]);
        let nf_pk = nf.verifying_key().to_bytes();
        let m1 = SigningKey::from_bytes(&[0x72; 32]);
        let m1_pk = m1.verifying_key().to_bytes();
        let now = now_unix();
        let home = test_store();
        home.user_register_with_role(
            &hf_pk,
            "Founder B",
            crate::family::tables::HouseholdMemberRole::Founder,
        )
        .unwrap();
        let cert = crate::identity::issue_device_certificate(&founder_ks, "phone", now, 0).unwrap();
        home.device_add(&cert, now).unwrap();
        let homes = crate::hood_homes::HoodHomeStores::with_entry(
            hf_pk,
            std::sync::Arc::new(Mutex::new(home)),
            None,
        );
        let source = test_store();
        let admit_sig = nf.sign(&crate::identity::neighborhood_admit_digest(&nf_pk, &hf_pk, "Household B", now)).to_bytes().to_vec();
        let accept_sig = hf_signing.sign(&crate::identity::neighborhood_accept_digest(&nf_pk, &hf_pk, "Household B", now + 1)).to_bytes().to_vec();
        source.neighborhood_member_admit(&hf_pk, "Household B", &nf_pk, now, &admit_sig).unwrap();
        source.neighborhood_member_accept(&crate::neighborhood::tables::NeighborhoodAcceptance::new(&hf_pk, "Household B", &nf_pk, now + 1, &accept_sig)).unwrap();
        assert_eq!(source.neighborhood_member_try_complete(&hf_pk).unwrap(), crate::neighborhood::tables::JoinProgress::Completed);
        let roster_sig = hf_signing.sign(&crate::identity::neighborhood_roster_digest(&hf_pk, &[hf_pk, m1_pk], now + 2)).to_bytes().to_vec();
        let signed_roster = crate::neighborhood::tables::NeighborhoodFamilyRoster {
            household_founder_pubkey: hf_pk,
            member_pubkeys: vec![hf_pk, m1_pk],
            updated_at: now + 2,
            signature: roster_sig,
        };
        source.neighborhood_family_roster_set(&signed_roster).unwrap();
        let snapshot = roster_snapshot_response_json(&source, &node_pk, &node, now).unwrap();
        // Roster landed without the home carry: no device yet.
        let mut peer = test_store();
        peer.set_dataset_kind(crate::store::DatasetKind::Neighborhood);
        wire_paired_peer(&peer, "box-a", &node_pk);
        apply_peer_roster_snapshot(&peer, &snapshot).unwrap();
        assert!(peer.neighborhood_family_roster_get(&hf_pk).unwrap().is_some());
        assert!(!peer.device_is_trusted(&hf_pk, &hf_device_pk, now).unwrap());
        // Sender tombstones the household. The store-level roster
        // set below re-adds the signed copy so one wire snapshot
        // names both the roster and the removal — proving the
        // adoption leg keys off the post-tombstone stored roster
        // (deleted → adopt nothing), not the snapshot copy.
        let remove_sig = nf.sign(&crate::identity::neighborhood_remove_digest(&nf_pk, &hf_pk, now + 10)).to_bytes().to_vec();
        let mut tomb = source.neighborhood_member_get(&hf_pk).unwrap().unwrap();
        tomb.status = "removed".to_string();
        tomb.removed_at = Some(now + 10);
        tomb.removed_signature = remove_sig;
        assert!(source.neighborhood_household_remove_safe(&tomb).unwrap().member_tombstoned);
        source.neighborhood_family_roster_set(&signed_roster).unwrap();
        let combined = roster_snapshot_response_json(&source, &node_pk, &node, now + 10).unwrap();
        assert_eq!(combined["neighborhood_family_rosters"].as_array().unwrap().len(), 1);
        assert_eq!(
            combined["neighborhood_members"].as_array().unwrap()[0]["status"],
            "removed"
        );
        apply_peer_roster_snapshot_with_home(&peer, &combined, &homes).unwrap();
        assert!(peer.neighborhood_family_roster_get(&hf_pk).unwrap().is_none());
        assert!(!peer.hood_family_member_authorized(&hf_pk).unwrap());
        assert!(!peer.device_is_trusted(&hf_pk, &hf_device_pk, now).unwrap());
    }

    #[test]
    fn roster_apply_withdrawn_local_keeps_mesh_removed_local_drops_mesh() {
        use ed25519_dalek::Signer as _;
        let node = SigningKey::from_bytes(&[0xAD; 32]);
        let node_pk = node.verifying_key().to_bytes();
        let nf = SigningKey::from_bytes(&[0x61; 32]);
        let nf_pk = nf.verifying_key().to_bytes();
        let hf = SigningKey::from_bytes(&[0x71; 32]);
        let hf_pk = hf.verifying_key().to_bytes();
        let now = now_unix();
        // This box hosts household hf at home.
        let home = test_store();
        let homes = crate::hood_homes::HoodHomeStores::with_entry(
            hf_pk,
            std::sync::Arc::new(Mutex::new(home)),
            None,
        );
        // Sender hood: hf active, then self-withdrawn.
        let source = test_store();
        let admit_sig = nf
            .sign(&crate::identity::neighborhood_admit_digest(
                &nf_pk, &hf_pk, "Household B", now,
            ))
            .to_bytes()
            .to_vec();
        let accept_sig = hf
            .sign(&crate::identity::neighborhood_accept_digest(
                &nf_pk, &hf_pk, "Household B", now + 1,
            ))
            .to_bytes()
            .to_vec();
        source
            .neighborhood_member_admit(&hf_pk, "Household B", &nf_pk, now, &admit_sig)
            .unwrap();
        source.neighborhood_member_accept(&crate::neighborhood::tables::NeighborhoodAcceptance::new(&hf_pk, "Household B", &nf_pk, now + 1, &accept_sig)).unwrap();
        assert_eq!(source.neighborhood_member_try_complete(&hf_pk).unwrap(), crate::neighborhood::tables::JoinProgress::Completed);
        let withdraw_sig = hf
            .sign(&crate::identity::neighborhood_withdraw_digest(&nf_pk, &hf_pk, now + 10))
            .to_bytes()
            .to_vec();
        let mut tomb = source.neighborhood_member_get(&hf_pk).unwrap().unwrap();
        tomb.status = "withdrawn".to_string();
        tomb.removed_at = Some(now + 10);
        tomb.removed_signature = withdraw_sig;
        assert!(source.neighborhood_household_remove_safe(&tomb).unwrap().member_tombstoned);
        let snapshot = roster_snapshot_response_json(&source, &node_pk, &node, now + 10).unwrap();
        // Peer hood (this box) with the sender paired as mesh.
        let mut peer = test_store();
        peer.set_dataset_kind(crate::store::DatasetKind::Neighborhood);
        wire_paired_peer(&peer, "box-a", &node_pk);
        apply_peer_roster_snapshot_with_home(&peer, &snapshot, &homes).unwrap();
        let row = peer.neighborhood_member_get(&hf_pk).unwrap().unwrap();
        assert_eq!(row.status, "withdrawn");
        // Self-withdrawal keeps replication: mesh peers survive,
        // so a later rejoin approval can still land by sync.
        assert!(peer.node_trust_is_trusted(&node_pk).unwrap());
        assert_eq!(peer.gossip_peers_fetch_all().unwrap().len(), 1);
        assert_eq!(peer.hood_purge_due(&[hf_pk]).unwrap(), None);
        // Removal by the neighborhood (untouched path): the
        // newer removed tombstone lands and replication stops.
        let remove_sig = nf
            .sign(&crate::identity::neighborhood_remove_digest(&nf_pk, &hf_pk, now + 20))
            .to_bytes()
            .to_vec();
        let mut rtomb = source.neighborhood_member_get(&hf_pk).unwrap().unwrap();
        rtomb.status = "removed".to_string();
        rtomb.removed_at = Some(now + 20);
        rtomb.removed_signature = remove_sig;
        source.neighborhood_household_remove_safe(&rtomb).unwrap();
        assert_eq!(
            source.neighborhood_member_get(&hf_pk).unwrap().unwrap().status,
            "removed"
        );
        let snapshot2 = roster_snapshot_response_json(&source, &node_pk, &node, now + 20).unwrap();
        apply_peer_roster_snapshot_with_home(&peer, &snapshot2, &homes).unwrap();
        let row = peer.neighborhood_member_get(&hf_pk).unwrap().unwrap();
        assert_eq!(row.status, "removed");
        assert_eq!(peer.hood_purge_due(&[hf_pk]).unwrap(), Some(now + 20));
        assert!(!peer.node_trust_is_trusted(&node_pk).unwrap());
        assert!(peer.gossip_peers_fetch_all().unwrap().is_empty());
    }

    #[test]
    fn roster_snapshot_rejects_forged_and_unsigned_family_rosters() {
        use ed25519_dalek::Signer as _;
        let node = SigningKey::from_bytes(&[0xAD; 32]);
        let node_pk = node.verifying_key().to_bytes();
        let nf = SigningKey::from_bytes(&[0x61; 32]);
        let nf_pk = nf.verifying_key().to_bytes();
        let hf = SigningKey::from_bytes(&[0x71; 32]);
        let hf_pk = hf.verifying_key().to_bytes();
        let m1 = SigningKey::from_bytes(&[0x72; 32]);
        let m1_pk = m1.verifying_key().to_bytes();
        let now = now_unix();
        let make_source = |signature: Vec<u8>| {
            let source = test_store();
            let admit_sig = nf.sign(&crate::identity::neighborhood_admit_digest(&nf_pk, &hf_pk, "Household A", now)).to_bytes().to_vec();
            let accept_sig = hf.sign(&crate::identity::neighborhood_accept_digest(&nf_pk, &hf_pk, "Household A", now + 1)).to_bytes().to_vec();
            source.neighborhood_member_admit(&hf_pk, "Household A", &nf_pk, now, &admit_sig).unwrap();
            source.neighborhood_member_accept(&crate::neighborhood::tables::NeighborhoodAcceptance::new(&hf_pk, "Household A", &nf_pk, now + 1, &accept_sig)).unwrap();
            assert_eq!(source.neighborhood_member_try_complete(&hf_pk).unwrap(), crate::neighborhood::tables::JoinProgress::Completed);
            // Store-level set does not verify; the peer parser and
            // merge must refuse forged or unsigned rosters.
            source
                .neighborhood_family_roster_set(&crate::neighborhood::tables::NeighborhoodFamilyRoster {
                    household_founder_pubkey: hf_pk,
                    member_pubkeys: vec![hf_pk, m1_pk],
                    updated_at: now + 2,
                    signature,
                })
                .unwrap();
            source
        };
        for signature in [vec![0u8; 64], Vec::new()] {
            let source = make_source(signature);
            let snapshot = roster_snapshot_response_json(&source, &node_pk, &node, now).unwrap();
            let peer = test_store();
            wire_paired_peer(&peer, "box-a", &node_pk);
            apply_peer_roster_snapshot(&peer, &snapshot).unwrap();
            assert!(peer.neighborhood_family_roster_get(&hf_pk).unwrap().is_none());
            assert!(!peer.hood_family_member_authorized(&m1_pk).unwrap());
            // The member household itself still replicates, so the
            // founder passes even though the forged roster did not.
            assert!(peer.hood_family_member_authorized(&hf_pk).unwrap());
        }
    }

    #[test]
    fn roster_snapshot_carries_clan_config_and_removal_tombstone() {
        use ed25519_dalek::Signer as _;
        let node = SigningKey::from_bytes(&[0xAD; 32]);
        let node_pk = node.verifying_key().to_bytes();
        let nf = SigningKey::from_bytes(&[0x61; 32]);
        let nf_pk = nf.verifying_key().to_bytes();
        let hf = SigningKey::from_bytes(&[0x71; 32]);
        let hf_pk = hf.verifying_key().to_bytes();
        let source = test_store();
        let now = now_unix();
        // Clan-config signed by the neighborhood founder.
        let household_id = hex_encode(&nf_pk);
        let found_sig = nf
            .sign(&crate::identity::clan_founding_digest(&nf_pk, &household_id, "Maple Clan", now))
            .to_bytes()
            .to_vec();
        let clan = crate::neighborhood::tables::ClanConfig {
            neighborhood_name: "Maple Clan".to_string(),
            neighborhood_founder_pubkey: nf_pk,
            household_id: household_id.clone(),
            founding_household_name: "Founding Household".to_string(),
            founded_at: now,
            signature: found_sig.clone(),
        };
        source.clan_config_set(&clan).unwrap();
        let admit_sig = nf.sign(&crate::identity::neighborhood_admit_digest(&nf_pk, &hf_pk, "Household A", now)).to_bytes().to_vec();
        let accept_sig = hf.sign(&crate::identity::neighborhood_accept_digest(&nf_pk, &hf_pk, "Household A", now + 1)).to_bytes().to_vec();
        source.neighborhood_member_admit(&hf_pk, "Household A", &nf_pk, now, &admit_sig).unwrap();
        source.neighborhood_member_accept(&crate::neighborhood::tables::NeighborhoodAcceptance::new(&hf_pk, "Household A", &nf_pk, now + 1, &accept_sig)).unwrap();
        assert_eq!(source.neighborhood_member_try_complete(&hf_pk).unwrap(), crate::neighborhood::tables::JoinProgress::Completed);
        let snapshot = roster_snapshot_response_json(&source, &node_pk, &node, now).unwrap();
        assert_eq!(snapshot["clan_config"]["neighborhood_name"], "Maple Clan");
        let peer = test_store();
        wire_paired_peer(&peer, "box-a", &node_pk);
        apply_peer_roster_snapshot(&peer, &snapshot).unwrap();
        let carried = peer.clan_config_get().expect("clan carried by snapshot");
        assert_eq!(carried.neighborhood_name, "Maple Clan");
        assert_eq!(carried.signature, found_sig);
        // Removal tombstone replicates and wins over the active row.
        let remove_sig = nf
            .sign(&crate::identity::neighborhood_remove_digest(&nf_pk, &hf_pk, now + 10))
            .to_bytes()
            .to_vec();
        let mut tomb = source.neighborhood_member_get(&hf_pk).unwrap().unwrap();
        tomb.status = "removed".to_string();
        tomb.removed_at = Some(now + 10);
        tomb.removed_signature = remove_sig.clone();
        assert!(source
            .neighborhood_household_remove_safe(&tomb)
            .unwrap()
            .member_tombstoned);
        let snapshot2 = roster_snapshot_response_json(&source, &node_pk, &node, now + 10).unwrap();
        apply_peer_roster_snapshot(&peer, &snapshot2).unwrap();
        let rows = peer.neighborhood_members_list().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].status, "removed");
        assert_eq!(rows[0].removed_at, Some(now + 10));
        assert_eq!(rows[0].removed_signature, remove_sig);
        // A forged founding signature is refused: no clan lands.
        let forged = test_store();
        let bad = crate::neighborhood::tables::ClanConfig {
            neighborhood_name: "Forged Clan".to_string(),
            neighborhood_founder_pubkey: nf_pk,
            household_id: household_id.clone(),
            founding_household_name: "Founding Household".to_string(),
            founded_at: now,
            signature: vec![0u8; 64],
        };
        forged.clan_config_set(&bad).unwrap();
        let forged_snapshot = roster_snapshot_response_json(&forged, &node_pk, &node, now).unwrap();
        let peer3 = test_store();
        wire_paired_peer(&peer3, "box-a", &node_pk);
        apply_peer_roster_snapshot(&peer3, &forged_snapshot).unwrap();
        assert!(peer3.clan_config_get().is_none());
        // A dataset joined for one neighborhood takes that one only.
        for (joined, arrives) in [("Birch Clan", false), ("Maple Clan", true)] {
            let joiner = test_store();
            wire_paired_peer(&joiner, "box-a", &node_pk);
            let joining = crate::neighborhood::tables::NeighborhoodIdentity {
                founder_pubkey: nf_pk,
                name: joined.to_string(),
                household_id: household_id.clone(),
            };
            joiner.neighborhood_join_set(&joining, now).unwrap();
            apply_peer_roster_snapshot(&joiner, &snapshot).unwrap();
            assert_eq!(joiner.clan_config_get().is_some(), arrives, "{joined}");
        }
    }

    #[test]
    fn roster_snapshot_partial_clan_blob_emits_null() {
        // A partial stored blob (only the founder field) is
        // unfounded at the one Store parse; snapshot emission must
        // agree (`Null`) instead of passing the raw blob through
        // unparsed to peers.
        let node = SigningKey::from_bytes(&[0xAD; 32]);
        let node_pk = node.verifying_key().to_bytes();
        let nf_pk = SigningKey::from_bytes(&[0x61; 32]).verifying_key().to_bytes();
        let source = test_store();
        let now = now_unix();
        let partial =
            serde_json::json!({"neighborhood_founder_pubkey": hex_encode(&nf_pk)}).to_string();
        source.connection().execute(
            "INSERT INTO household_config (key, value, updated_by, updated_at) VALUES ('clan_config', ?1, ?2, ?3)",
            rusqlite::params![partial, &nf_pk[..], now as i64],
        ).unwrap();
        assert!(source.clan_config_get().is_none());
        let snapshot = roster_snapshot_response_json(&source, &node_pk, &node, now).unwrap();
        assert!(
            snapshot["clan_config"].is_null(),
            "partial blob must emit Null, got: {}",
            snapshot["clan_config"]
        );
    }

    #[test]
    fn roster_snapshot_stale_tombstone_does_not_kill_readmitted_household() {
        use ed25519_dalek::Signer as _;
        let node = SigningKey::from_bytes(&[0xAF; 32]);
        let node_pk = node.verifying_key().to_bytes();
        let nf = SigningKey::from_bytes(&[0x61; 32]);
        let nf_pk = nf.verifying_key().to_bytes();
        let hf = SigningKey::from_bytes(&[0x71; 32]);
        let hf_pk = hf.verifying_key().to_bytes();
        let m1 = SigningKey::from_bytes(&[0x72; 32]);
        let m1_pk = m1.verifying_key().to_bytes();
        let base = now_unix();
        // Source: admitted, accepted, then removed at base+10.
        let source = test_store();
        let admit_sig = nf.sign(&crate::identity::neighborhood_admit_digest(&nf_pk, &hf_pk, "Household A", base)).to_bytes().to_vec();
        let accept_sig = hf.sign(&crate::identity::neighborhood_accept_digest(&nf_pk, &hf_pk, "Household A", base + 1)).to_bytes().to_vec();
        source.neighborhood_member_admit(&hf_pk, "Household A", &nf_pk, base, &admit_sig).unwrap();
        source.neighborhood_member_accept(&crate::neighborhood::tables::NeighborhoodAcceptance::new(&hf_pk, "Household A", &nf_pk, base + 1, &accept_sig)).unwrap();
        assert_eq!(source.neighborhood_member_try_complete(&hf_pk).unwrap(), crate::neighborhood::tables::JoinProgress::Completed);
        let remove_sig = nf
            .sign(&crate::identity::neighborhood_remove_digest(&nf_pk, &hf_pk, base + 10))
            .to_bytes()
            .to_vec();
        let mut tomb = source.neighborhood_member_get(&hf_pk).unwrap().unwrap();
        tomb.status = "removed".to_string();
        tomb.removed_at = Some(base + 10);
        tomb.removed_signature = remove_sig.clone();
        assert!(source
            .neighborhood_household_remove_safe(&tomb)
            .unwrap()
            .member_tombstoned);
        let snapshot = roster_snapshot_response_json(&source, &node_pk, &node, base).unwrap();
        // Peer: the household was removed, then re-admitted
        // (pending at base+20) with its roster copy restored.
        let peer = test_store();
        wire_paired_peer(&peer, "box-a", &node_pk);
        let admit_sig2 = nf.sign(&crate::identity::neighborhood_admit_digest(&nf_pk, &hf_pk, "Household A", base + 20)).to_bytes().to_vec();
        peer.neighborhood_member_admit(&hf_pk, "Household A", &nf_pk, base + 20, &admit_sig2).unwrap();
        let roster_sig = hf
            .sign(&crate::identity::neighborhood_roster_digest(&hf_pk, &[hf_pk, m1_pk], base + 21))
            .to_bytes()
            .to_vec();
        peer.neighborhood_family_roster_set(&crate::neighborhood::tables::NeighborhoodFamilyRoster {
            household_founder_pubkey: hf_pk,
            member_pubkeys: vec![hf_pk, m1_pk],
            updated_at: base + 21,
            signature: roster_sig,
        })
        .unwrap();
        // The stale snapshot tombstone (base+10 < base+20) must
        // not kill the re-admitted household, and the apply
        // itself succeeds (precedence refusal, not a failure).
        apply_peer_roster_snapshot(&peer, &snapshot).unwrap();
        let row = peer.neighborhood_member_get(&hf_pk).unwrap().unwrap();
        assert_eq!(row.status, "pending");
        assert_eq!(row.admitted_at, base + 20);
        assert!(peer.neighborhood_family_roster_get(&hf_pk).unwrap().is_some());
    }

    #[test]
    fn roster_snapshot_stale_or_future_is_rejected() {
        let node = SigningKey::from_bytes(&[0xAE; 32]);
        let node_pk = node.verifying_key().to_bytes();
        let source = test_store();
        enroll_member(&source, "Alice");
        let peer = test_store();
        wire_paired_peer(&peer, "box-a", &node_pk);
        for issued in [now_unix().saturating_sub(10_000), now_unix() + 10_000] {
            let snapshot =
                roster_snapshot_response_json(&source, &node_pk, &node, issued).unwrap();
            let err = apply_peer_roster_snapshot(&peer, &snapshot).unwrap_err();
            assert!(err.contains("stale"), "issued={issued}: {err}");
        }
        let fresh =
            roster_snapshot_response_json(&source, &node_pk, &node, now_unix()).unwrap();
        assert!(apply_peer_roster_snapshot(&peer, &fresh).is_ok());
    }

    #[test]
    fn household_fingerprint_dedupes_duplicate_digests() {
        let digest = [0xABu8; 32];
        let fp = fingerprint_from_digests(&[(TEST_NOTE, digest), (TEST_NOTE, digest)]);
        assert_eq!(fp.len(), 1);
        assert_eq!(fp[0].count, 1);
    }

    #[test]
    fn roster_sponsorless_fledgling_round_trips() {
        let node = SigningKey::from_bytes(&[0xB0; 32]);
        let node_pk = node.verifying_key().to_bytes();
        let source = test_store();
        let guest = [0xC0u8; 32];
        source.user_register(&guest, "Guest").unwrap();
        source
            .connection()
            .execute(
                "UPDATE users SET is_fledgling = 1, role = 'fledgling', fledgling_sponsor_pubkey = NULL WHERE pubkey = ?",
                rusqlite::params![hex_encode(&guest)],
            )
            .unwrap();
        let wire = serde_json::to_vec(
            &roster_snapshot_response_json(&source, &node_pk, &node, now_unix()).unwrap(),
        )
        .unwrap();
        let peer = test_store();
        wire_paired_peer(&peer, "box-a", &node_pk);
        assert!(apply_peer_roster_snapshot_from_wire(&peer, &wire).is_ok());
    }

    /// Source store + node key + signed snapshot for a roster that
    /// carries one registered backup key (whose nested `signature`
    /// field poisoned the old raw-string splice).
    fn roster_source_with_backup_key() -> (SigningKey, [u8; 32], serde_json::Value) {
        let node = SigningKey::from_bytes(&[0xB1; 32]);
        let node_pk = node.verifying_key().to_bytes();
        let source = test_store();
        let member = SigningKey::from_bytes(&[0xC1; 32]);
        let member_pk = member.verifying_key().to_bytes();
        source.user_register(&member_pk, "Alice").unwrap();
        let backup = SigningKey::from_bytes(&[0xC2; 32]);
        let backup_pk = backup.verifying_key().to_bytes();
        let updated_at = now_unix();
        let digest =
            crate::identity::backup_registration_digest(&member_pk, &backup_pk, updated_at);
        let signature = member.sign(&digest).to_bytes();
        source
            .backup_key_set(&member_pk, &backup_pk, &member_pk, updated_at, &signature)
            .unwrap();
        let snapshot =
            roster_snapshot_response_json(&source, &node_pk, &node, now_unix()).unwrap();
        (node, node_pk, snapshot)
    }

    #[test]
    fn roster_with_backup_key_verifies_over_wire() {
        let (_node, node_pk, snapshot) = roster_source_with_backup_key();
        let backup_keys = snapshot
            .get("backup_keys")
            .and_then(|v| v.as_array())
            .expect("snapshot has backup_keys array");
        assert!(!backup_keys.is_empty(), "backup_keys must be non-empty");
        let entry_signature = backup_keys[0]
            .get("signature")
            .and_then(|v| v.as_str())
            .expect("backup key entry has a signature field");
        assert!(!entry_signature.is_empty());
        let wire = serde_json::to_vec(&snapshot).unwrap();
        let peer = test_store();
        wire_paired_peer(&peer, "box-a", &node_pk);
        let report = apply_peer_roster_snapshot_from_wire(&peer, &wire)
            .expect("roster with a backup key must verify over the wire");
        assert_eq!(report.backup_keys_applied, 1);
    }

    #[test]
    fn roster_tampered_still_fails_over_wire() {
        let (_node, node_pk, snapshot) = roster_source_with_backup_key();
        let wire = serde_json::to_vec(&snapshot).unwrap();

        // The untampered wire reconstructs bytes that verify.
        let body = roster_unsigned_body_from_wire(&wire).unwrap();
        let issued_at = snapshot["issued_at"].as_u64().unwrap();
        let signature_hex = snapshot["signature"].as_str().unwrap();
        let signature_bytes = hex_decode(signature_hex).unwrap();
        let signature: [u8; 64] = signature_bytes.as_slice().try_into().unwrap();
        assert!(roster_verify(&node_pk, &signature, issued_at, &body));

        // Alter a username without re-signing: must be refused.
        let mut tampered: serde_json::Value = serde_json::from_slice(&wire).unwrap();
        tampered["users"][0]["username"] = serde_json::json!("Mallory");
        let tampered_wire = serde_json::to_vec(&tampered).unwrap();
        let peer = test_store();
        wire_paired_peer(&peer, "box-a", &node_pk);
        assert!(apply_peer_roster_snapshot_from_wire(&peer, &tampered_wire).is_err());
    }

    #[test]
    fn roster_snapshot_cannot_mint_trust_for_arbitrary_key() {
        let node = SigningKey::from_bytes(&[0xAD; 32]);
        let node_pk = node.verifying_key().to_bytes();
        let source = test_store();
        let (alice, _now) = enroll_member(&source, "Alice");
        let alice_pk = alice.member_public_key().unwrap();
        let mut snapshot =
            roster_snapshot_response_json(&source, &node_pk, &node, now_unix()).unwrap();
        // Craft: inject trust for an arbitrary key, spoofing pairing.
        let arbitrary = [0x99u8; 32];
        snapshot["sender_trust"] = serde_json::json!([
            {"pubkey": hex_encode(&alice_pk), "trusted_at": 10, "source": "pairing", "hostname": ""},
            {"pubkey": hex_encode(&arbitrary), "trusted_at": 10, "source": "pairing", "hostname": ""}
        ]);
        // Re-sign over the tampered body (peer holds its node key).
        let mut body = snapshot.clone();
        body.as_object_mut().unwrap().remove("signature");
        let issued = body["issued_at"].as_u64().unwrap();
        let sig = roster_sign(
            &node,
            &node_pk,
            issued,
            &serde_json::to_vec(&body).unwrap(),
        );
        snapshot["signature"] = serde_json::json!(hex_encode(&sig));

        let peer = test_store();
        wire_paired_peer(&peer, "box-a", &node_pk);
        let report = apply_peer_roster_snapshot(&peer, &snapshot).unwrap();
        assert_eq!(report.trust_skipped, 1);
        assert!(!peer.node_trust_is_trusted(&arbitrary).unwrap());
        assert!(peer.node_trust_is_trusted(&alice_pk).unwrap());
        assert!(!peer.node_trust_is_pairing_trusted(&alice_pk).unwrap());
    }

    #[test]
    fn roster_export_apply_carries_parent_links() {
        use ed25519_dalek::SigningKey;

        let node = SigningKey::from_bytes(&[0xAC; 32]);
        let node_pk = node.verifying_key().to_bytes();
        let store = test_store();
        let parent = [0x61; 32];
        let child = [0x62; 32];
        store.user_register(&parent, "Parent").unwrap();
        store.user_register(&child, "Child").unwrap();
        store.parent_link_add(&parent, &child).unwrap();
        let snapshot =
            roster_snapshot_response_json(&store, &node_pk, &node, now_unix()).unwrap();
        let links = snapshot.get("parent_links").unwrap().as_array().unwrap();
        assert_eq!(links.len(), 1);

        let peer = test_store();
        peer.user_register(&[0x63; 32], "Founder").unwrap();
        wire_paired_peer(&peer, "box-a", &node_pk);
        let report = apply_peer_roster_snapshot(&peer, &snapshot).unwrap();
        assert_eq!(report.parent_links_inserted, 1);
        assert!(
            !peer.is_household_parent(&parent).unwrap(),
            "parent links must not grant admin"
        );
        assert_eq!(peer.parent_links_list().unwrap().len(), 1);
    }

    #[test]
    fn roster_export_apply_carries_box_capabilities() {
        use ed25519_dalek::SigningKey;
        let node = SigningKey::from_bytes(&[0xAD; 32]);
        let node_pk = node.verifying_key().to_bytes();
        let store = test_store();
        let founder = [0x64; 32];
        let box_node = [0x65; 32];
        let reader = [0x66; 32];
        store.user_register_with_role(&founder, "Founder", crate::family::tables::HouseholdMemberRole::Founder).unwrap();
        store.household_record_own_reader_pubkey(&box_node, &reader, 100).unwrap();
        let mut caps = std::collections::BTreeMap::new();
        caps.insert(hex_encode(&box_node), crate::household::tables::BoxCapability { key_holder: true, reader_pubkey: None });
        store.household_set_box_capabilities(&caps, &founder, 100).unwrap();
        let snapshot = roster_snapshot_response_json(&store, &node_pk, &node, now_unix()).unwrap();
        assert_eq!(snapshot["box_capabilities"]["caps"][hex_encode(&box_node)]["key_holder"], true);
        assert_eq!(snapshot["box_capabilities"]["caps"][hex_encode(&box_node)]["reader_pubkey"], hex_encode(&reader));
        assert_eq!(snapshot["box_capabilities"]["updated_by"], hex_encode(&founder));
        let peer = test_store();
        peer.user_register_with_role(&founder, "Founder", crate::family::tables::HouseholdMemberRole::Founder).unwrap();
        wire_paired_peer(&peer, "box-a", &node_pk);
        let report = apply_peer_roster_snapshot(&peer, &snapshot).unwrap();
        assert!(report.box_capabilities_applied);
        assert_eq!(peer.household_box_reader_pubkeys().unwrap(), vec![reader]);
    }

    #[test]
    fn roster_merge_keeps_parent_link_only_locally() {
        let node_a = SigningKey::from_bytes(&[0xC4; 32]);
        let node_a_pk = node_a.verifying_key().to_bytes();

        let a_store = test_store();
        let parent = [0x71; 32];
        let child = [0x72; 32];
        a_store.user_register(&parent, "Parent").unwrap();
        a_store.user_register(&child, "Child").unwrap();
        a_store.parent_link_add(&parent, &child).unwrap();
        wire_paired_peer(&a_store, "box-b", &[0xD5; 32]);

        let b = std::sync::Arc::new(Mutex::new(test_store()));
        let local_parent = [0x73; 32];
        let local_child = [0x74; 32];
        {
            let store = b.lock().unwrap();
            store.user_register(&local_parent, "LocalParent").unwrap();
            store.user_register(&local_child, "LocalChild").unwrap();
            store
                .parent_link_add(&local_parent, &local_child)
                .unwrap();
        }
        wire_paired_peer(&b.lock().unwrap(), "box-a", &node_a_pk);

        let transport = FakeTransport {
            peer: Mutex::new(a_store),
            peer_blobs: std::collections::HashMap::new(),
            peer_node_key: node_a,
        };
        let b_ingest = b.clone();
        let mut ingest = move |env: &Envelope| {
            b_ingest
                .lock()
                .unwrap()
                .gossip_store_save_envelope(env, u64::MAX / 2)
                .map_err(|e| format!("{e:?}"))
        };
        sync_with_peer(&b, &transport, &mut ingest, &MemBlobStore::default()).unwrap();
        let store = b.lock().unwrap();
        let links = store.parent_links_list().unwrap();
        assert_eq!(links.len(), 2);
        assert!(
            links
                .iter()
                .any(|l| l.parent_member_pubkey == parent && l.child_member_pubkey == child)
        );
        assert!(
            links
                .iter()
                .any(|l| l.parent_member_pubkey == local_parent
                    && l.child_member_pubkey == local_child)
        );
    }

    #[test]
    fn roster_export_apply_carries_fledgling_and_sponsor() {
        use ed25519_dalek::SigningKey;

        let node = SigningKey::from_bytes(&[0xAB; 32]);
        let node_pk = node.verifying_key().to_bytes();
        let store = test_store();
        let sponsor = [0x51; 32];
        let guest = [0x52; 32];
        store.user_register(&sponsor, "Sponsor").unwrap();
        store.user_register(&guest, "Guest").unwrap();
        store.member_set_fledgling(&guest, &sponsor).unwrap();
        let snapshot =
            roster_snapshot_response_json(&store, &node_pk, &node, now_unix()).unwrap();
        let users = snapshot.get("users").unwrap().as_array().unwrap();
        let guest_json = users
            .iter()
            .find(|u| u.get("pubkey").and_then(|v| v.as_str()) == Some(&hex_encode(&guest)))
            .expect("guest in roster export");
        assert_eq!(guest_json.get("is_fledgling"), Some(&serde_json::json!(true)));
        assert_eq!(
            guest_json.get("fledgling_sponsor_member_pubkey"),
            Some(&serde_json::json!(hex_encode(&sponsor)))
        );

        let peer = test_store();
        peer.user_register(&[0xCC; 32], "Founder").unwrap();
        wire_paired_peer(&peer, "box-a", &node_pk);
        apply_peer_roster_snapshot(&peer, &snapshot).unwrap();
        assert!(peer.member_is_fledgling(&guest).unwrap());
        assert!(!peer.member_is_fledgling(&sponsor).unwrap());
    }

    #[test]
    fn roster_merge_keeps_member_present_only_locally() {
        let node_a = SigningKey::from_bytes(&[0xC3; 32]);
        let node_a_pk = node_a.verifying_key().to_bytes();

        let a_store = test_store();
        enroll_member(&a_store, "Alice");
        wire_paired_peer(&a_store, "box-b", &[0xD4; 32]);

        let b = std::sync::Arc::new(Mutex::new(test_store()));
        let local_only = [0xEE; 32];
        b.lock()
            .unwrap()
            .user_register(&local_only, "LocalOnly")
            .unwrap();
        wire_paired_peer(&b.lock().unwrap(), "box-a", &node_a_pk);

        let transport = FakeTransport {
            peer: Mutex::new(a_store),
            peer_blobs: std::collections::HashMap::new(),
            peer_node_key: node_a,
        };
        let b_ingest = b.clone();
        let mut ingest = move |env: &Envelope| {
            b_ingest
                .lock()
                .unwrap()
                .gossip_store_save_envelope(env, u64::MAX / 2)
                .map_err(|e| format!("{e:?}"))
        };
        sync_with_peer(&b, &transport, &mut ingest, &MemBlobStore::default()).unwrap();
        let store = b.lock().unwrap();
        assert!(store.user_exists(&local_only).unwrap());
        assert_eq!(store.user_count().unwrap(), 2);
    }

    fn wire_paired_peer_with_pin(
        store: &Store,
        hostname: &str,
        peer_node: &[u8; 32],
        api_port: u16,
        tls_pin: &str,
    ) {
        store
            .gossip_peers_add_or_update(hostname, 9000, api_port, None)
            .unwrap();
        store
            .node_trust_add(peer_node, Some(hostname), "seed")
            .unwrap();
        store.gossip_peers_tls_pin_set(hostname, tls_pin).unwrap();
    }

    static HTTPS_FIXTURE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    fn https_peer_fixture(
        node_key: SigningKey,
        records: &[Envelope],
    ) -> (
        crate::api::ApiServer,
        String,
        u16,
        std::sync::Arc<Mutex<Store>>,
        ed25519_dalek::SigningKey,
    ) {
        use std::net::TcpListener;
        let tls_dir = std::env::temp_dir().join(format!(
            "tinyweb-sync-tls-peer-{}-{}",
            std::process::id(),
            HTTPS_FIXTURE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        ));
        let _ = std::fs::remove_dir_all(&tls_dir);
        let tls = crate::tls::ensure_node_tls_identity(&tls_dir).unwrap();
        let pin = tls.cert_sha256.clone();
        let store = test_store();
        for env in records {
            save(&store, env);
        }
        let store = std::sync::Arc::new(Mutex::new(store));
        let node_pk = node_key.verifying_key().to_bytes();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let state = crate::api::ApiState::new(
            store.clone(),
            None,
            crate::validation::GossipValidationConfig {
                max_clock_skew_seconds: 300,
                message_ttl_seconds: 7 * 24 * 60 * 60,
                max_payload_bytes: 1024 * 1024,
            },
        )
        .with_tls_cert_sha256(Some(pin.clone()))
        .with_node_identity("127.0.0.1".to_string(), port, 9000, Some(node_pk));
        let server =
            crate::api::ApiServer::start(port, state, tls.server_config()).expect("https server");
        (server, pin, port, store, node_key)
    }

    #[test]
    fn https_sync_two_nodes_replicate_with_correct_pins() {
        let node_b = SigningKey::from_bytes(&[0xB1; 32]);
        let node_b_pk = node_b.verifying_key().to_bytes();
        let node_a = SigningKey::from_bytes(&[0xA1; 32]);
        let node_a_pk = node_a.verifying_key().to_bytes();
        let remote_only = envelope(TEST_NOTE, 1_700_000_111, b"https peer note");
        let (_server, peer_pin, port, peer_store, _) =
            https_peer_fixture(node_b, std::slice::from_ref(&remote_only));
        peer_store
            .lock()
            .unwrap()
            .node_trust_add(&node_a_pk, Some("client"), "seed")
            .unwrap();

        let local = std::sync::Arc::new(Mutex::new(test_store()));
        wire_paired_peer_with_pin(
            &local.lock().unwrap(),
            "127.0.0.1",
            &node_b_pk,
            port,
            &peer_pin,
        );
        let local_ingest = local.clone();
        let mut ingest = move |env: &Envelope| {
            local_ingest
                .lock()
                .unwrap()
                .gossip_store_save_envelope(env, u64::MAX / 2)
                .map_err(|e| format!("{e:?}"))
        };
        let transport = HttpSyncTransport::new_https(
            format!("https://127.0.0.1:{port}"),
            Some(&peer_pin),
            node_a_pk,
            node_a,
        )
        .expect("pinned transport");
        let report = sync_with_peer(&local, &transport, &mut ingest, &MemBlobStore::default())
            .expect("sync over https");
        assert_eq!(report.pulled, 1);
        assert!(report.in_sync_after);
        assert_eq!(
            local
                .lock()
                .unwrap()
                .gossip_store_envelope_digests()
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn https_sync_refuses_wrong_pin_and_logs() {
        let node_b = SigningKey::from_bytes(&[0xB2; 32]);
        let node_b_pk = node_b.verifying_key().to_bytes();
        let node_a = SigningKey::from_bytes(&[0xA2; 32]);
        let node_a_pk = node_a.verifying_key().to_bytes();
        let (_server, peer_pin, port, peer_store, _) =
            https_peer_fixture(node_b, &[]);
        peer_store
            .lock()
            .unwrap()
            .node_trust_add(&node_a_pk, Some("client"), "seed")
            .unwrap();

        let local = std::sync::Arc::new(Mutex::new(test_store()));
        let wrong_pin = "0".repeat(64);
        assert_ne!(wrong_pin, peer_pin);
        wire_paired_peer_with_pin(
            &local.lock().unwrap(),
            "127.0.0.1",
            &node_b_pk,
            port,
            &wrong_pin,
        );
        let mut ingest = |_: &Envelope| Ok(());
        let transport = HttpSyncTransport::new_https(
            format!("https://127.0.0.1:{port}"),
            Some(&wrong_pin),
            node_a_pk,
            node_a,
        )
        .expect("pinned transport");
        let err =
            sync_with_peer(&local, &transport, &mut ingest, &MemBlobStore::default()).unwrap_err();
        assert!(
            err.contains("pin mismatch") || err.contains("certificate"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn https_sync_bootstrap_path_persists_pin() {
        let node_b = SigningKey::from_bytes(&[0xB3; 32]);
        let node_b_pk = node_b.verifying_key().to_bytes();
        let node_a = SigningKey::from_bytes(&[0xA3; 32]);
        let node_a_pk = node_a.verifying_key().to_bytes();
        let remote_only = envelope(TEST_NOTE, 1_700_000_222, b"bootstrap sync");
        let (_server, peer_pin, port, peer_store, _) =
            https_peer_fixture(node_b, std::slice::from_ref(&remote_only));
        peer_store
            .lock()
            .unwrap()
            .node_trust_add(&node_a_pk, Some("client"), "seed")
            .unwrap();

        let local = std::sync::Arc::new(Mutex::new(test_store()));
        {
            let store = local.lock().unwrap();
            store
                .gossip_peers_add_or_update("127.0.0.1", 9000, port, None)
                .unwrap();
            store
                .node_trust_add(&node_b_pk, Some("127.0.0.1"), "seed")
                .unwrap();
            assert!(store.gossip_peers_tls_pin_get("127.0.0.1").unwrap().is_none());
        }
        let mut store = local.lock().unwrap();
        let peer = store.gossip_peers_fetch_all().unwrap().pop().unwrap();
        let transport =
            HttpSyncTransport::for_peer(&mut store, &peer, node_a_pk, node_a).expect("bootstrap");
        drop(store);

        assert_eq!(
            local
                .lock()
                .unwrap()
                .gossip_peers_tls_pin_get("127.0.0.1")
                .unwrap()
                .as_deref(),
            Some(peer_pin.as_str())
        );

        let local_ingest = local.clone();
        let mut ingest = move |env: &Envelope| {
            local_ingest
                .lock()
                .unwrap()
                .gossip_store_save_envelope(env, u64::MAX / 2)
                .map_err(|e| format!("{e:?}"))
        };
        let report = sync_with_peer(&local, &transport, &mut ingest, &MemBlobStore::default())
            .expect("sync after bootstrap");
        assert_eq!(report.pulled, 1);
        assert!(report.in_sync_after);
    }

    /// Public-hostname peer fixture: the box answers on loopback
    /// but presents a CA-issued certificate for a public DNS name
    /// (the tunnel-edge shape). Returns the server, the test CA
    /// DER, the presented leaf's pin, and the port.
    fn public_peer_fixture(
        node_key: SigningKey,
        records: &[Envelope],
    ) -> (
        crate::api::ApiServer,
        Vec<u8>,
        String,
        u16,
        std::sync::Arc<Mutex<Store>>,
    ) {
        use std::net::TcpListener;
        const PUBLIC_HOST: &str = "sync-peer.example.org";
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        ca_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "TinyWeb Test CA");
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);
        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let mut leaf_params =
            rcgen::CertificateParams::new(vec![PUBLIC_HOST.to_string()]).unwrap();
        leaf_params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        leaf_params.extended_key_usages =
            vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let leaf = leaf_params.signed_by(&leaf_key, &ca_issuer).unwrap();
        let leaf_pin = crate::tls::hex_lower(&Sha256::digest(leaf.der().as_ref()));
        let chain_pem = format!("{}{}", leaf.pem(), ca_cert.pem());
        let certs: Vec<rustls::pki_types::CertificateDer<'static>> =
            rustls_pemfile::certs(&mut chain_pem.as_bytes())
                .collect::<std::result::Result<_, _>>()
                .unwrap();
        let key = rustls_pemfile::private_key(&mut leaf_key.serialize_pem().as_bytes())
            .unwrap()
            .unwrap();
        crate::tls::ensure_rustls_crypto_provider();
        let server_config = std::sync::Arc::new(
            rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .unwrap(),
        );
        let store = test_store();
        for env in records {
            save(&store, env);
        }
        let store = std::sync::Arc::new(Mutex::new(store));
        let node_pk = node_key.verifying_key().to_bytes();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let state = crate::api::ApiState::new(
            store.clone(),
            None,
            crate::validation::GossipValidationConfig {
                max_clock_skew_seconds: 300,
                message_ttl_seconds: 7 * 24 * 60 * 60,
                max_payload_bytes: 1024 * 1024,
            },
        )
        .with_tls_cert_sha256(Some(leaf_pin.clone()))
        .with_node_identity(PUBLIC_HOST.to_string(), port, 9000, Some(node_pk));
        let server =
            crate::api::ApiServer::start(port, state, server_config).expect("https server");
        (server, ca_cert.der().to_vec(), leaf_pin, port, store)
    }

    /// Live shape (hood-sync-roster-public-name-pin): the peer is
    /// reached by its public hostname, which presents a CA-issued
    /// edge certificate that can never match the stored pin (the
    /// node's own cert fingerprint). Web trust must carry the
    /// round; the stored pin is never consulted.
    #[test]
    fn https_sync_public_hostname_uses_web_trust_not_the_stored_pin() {
        const PUBLIC_HOST: &str = "sync-peer.example.org";
        let node_b = SigningKey::from_bytes(&[0xB7; 32]);
        let node_b_pk = node_b.verifying_key().to_bytes();
        let node_a = SigningKey::from_bytes(&[0xA7; 32]);
        let node_a_pk = node_a.verifying_key().to_bytes();
        let remote_only = envelope(TEST_NOTE, 1_700_000_333, b"public peer note");
        let (_server, test_ca_der, leaf_pin, port, peer_store) =
            public_peer_fixture(node_b, std::slice::from_ref(&remote_only));
        peer_store
            .lock()
            .unwrap()
            .node_trust_add(&node_a_pk, Some("client"), "seed")
            .unwrap();

        // The stored pin is the node's own fingerprint from the
        // pairing exchange: it differs from the presented edge
        // certificate, exactly as on the live tunnel route.
        let mut stored_pin = leaf_pin.clone().into_bytes();
        stored_pin[0] = if stored_pin[0] == b'0' { b'1' } else { b'0' };
        let stored_pin = String::from_utf8(stored_pin).unwrap();
        assert_ne!(stored_pin, leaf_pin);

        let local = std::sync::Arc::new(Mutex::new(test_store()));
        wire_paired_peer_with_pin(
            &local.lock().unwrap(),
            PUBLIC_HOST,
            &node_b_pk,
            port,
            &stored_pin,
        );
        let local_ingest = local.clone();
        let mut ingest = move |env: &Envelope| {
            local_ingest
                .lock()
                .unwrap()
                .gossip_store_save_envelope(env, u64::MAX / 2)
                .map_err(|e| format!("{e:?}"))
        };
        let resolve_to = std::net::SocketAddr::from(([127, 0, 0, 1], port));
        let transport = HttpSyncTransport::new_https_with_test_trust(
            format!("https://{PUBLIC_HOST}:{port}"),
            Some(&stored_pin),
            node_a_pk,
            node_a,
            &test_ca_der,
            resolve_to,
        )
        .expect("public transport");
        let report = sync_with_peer(&local, &transport, &mut ingest, &MemBlobStore::default())
            .expect("sync over web trust");
        assert_eq!(report.pulled, 1);
        assert!(report.in_sync_after);
        // The stored pin was neither consulted nor overwritten.
        assert_eq!(
            local
                .lock()
                .unwrap()
                .gossip_peers_tls_pin_get(PUBLIC_HOST)
                .unwrap()
                .as_deref(),
            Some(stored_pin.as_str())
        );
    }

    /// A public-hostname peer needs no pin at all: `for_peer`
    /// must not resolve or bootstrap one for it.
    #[test]
    fn https_sync_public_hostname_needs_no_pin() {
        const PUBLIC_HOST: &str = "sync-peer.example.org";
        let node_b = SigningKey::from_bytes(&[0xB8; 32]);
        let node_b_pk = node_b.verifying_key().to_bytes();
        let node_a = SigningKey::from_bytes(&[0xA8; 32]);
        let node_a_pk = node_a.verifying_key().to_bytes();
        let mut local = test_store();
        local
            .gossip_peers_add_or_update(PUBLIC_HOST, 9000, 443, None)
            .unwrap();
        local
            .node_trust_add(&node_b_pk, Some(PUBLIC_HOST), "seed")
            .unwrap();
        let peer = local.gossip_peers_fetch_all().unwrap().pop().unwrap();
        let _transport = HttpSyncTransport::for_peer(&mut local, &peer, node_a_pk, node_a)
            .expect("public peer needs no pin");
        assert!(local
            .gossip_peers_tls_pin_get(PUBLIC_HOST)
            .unwrap()
            .is_none());
    }

    #[test]
    fn https_sync_bootstrap_refuses_mismatched_node_pubkey() {
        let node_b = SigningKey::from_bytes(&[0xB4; 32]);
        let node_a = SigningKey::from_bytes(&[0xA4; 32]);
        let node_a_pk = node_a.verifying_key().to_bytes();
        let (_server, _peer_pin, port, peer_store, _) = https_peer_fixture(node_b, &[]);
        peer_store
            .lock()
            .unwrap()
            .node_trust_add(&node_a_pk, Some("client"), "seed")
            .unwrap();

        // The trusted record for this peer names a different node key
        // than the box answering /node/info claims.
        let other = SigningKey::from_bytes(&[0xC4; 32]);
        let other_pk = other.verifying_key().to_bytes();
        let local = test_store();
        local
            .gossip_peers_add_or_update("127.0.0.1", 9000, port, None)
            .unwrap();
        local
            .node_trust_add(&other_pk, Some("127.0.0.1"), "seed")
            .unwrap();
        let mut local = local;
        let err = resolve_peer_tls_pin(&mut local, "127.0.0.1", port).unwrap_err();
        assert!(
            err.contains("does not match the trusted record"),
            "unexpected error: {err}"
        );
        assert!(local
            .gossip_peers_tls_pin_get("127.0.0.1")
            .unwrap()
            .is_none());
    }

    #[test]
    fn https_sync_bootstrap_refuses_without_trusted_record() {
        let node_b = SigningKey::from_bytes(&[0xB5; 32]);
        let node_a = SigningKey::from_bytes(&[0xA5; 32]);
        let node_a_pk = node_a.verifying_key().to_bytes();
        let (_server, _peer_pin, port, peer_store, _) = https_peer_fixture(node_b, &[]);
        peer_store
            .lock()
            .unwrap()
            .node_trust_add(&node_a_pk, Some("client"), "seed")
            .unwrap();

        // Peer address is known, but this box holds no trusted node
        // record for it: bootstrap must refuse and persist nothing.
        let mut local = test_store();
        local
            .gossip_peers_add_or_update("127.0.0.1", 9000, port, None)
            .unwrap();
        let err = resolve_peer_tls_pin(&mut local, "127.0.0.1", port).unwrap_err();
        assert!(
            err.contains("no trusted node record"),
            "unexpected error: {err}"
        );
        assert!(local
            .gossip_peers_tls_pin_get("127.0.0.1")
            .unwrap()
            .is_none());
    }

    #[test]
    fn https_sync_bootstrap_refuses_roster_source_trusted_record() {
        let node_b = SigningKey::from_bytes(&[0xB6; 32]);
        let node_b_pk = node_b.verifying_key().to_bytes();
        let node_a = SigningKey::from_bytes(&[0xA6; 32]);
        let node_a_pk = node_a.verifying_key().to_bytes();
        let (_server, _peer_pin, port, peer_store, _) = https_peer_fixture(node_b, &[]);
        peer_store
            .lock()
            .unwrap()
            .node_trust_add(&node_a_pk, Some("client"), "seed")
            .unwrap();

        // The only trusted record for this peer is roster-imported:
        // it must never satisfy the pin bootstrap, even though its
        // key matches the key /node/info claims.
        let mut local = test_store();
        local
            .gossip_peers_add_or_update("127.0.0.1", 9000, port, None)
            .unwrap();
        local
            .node_trust_add(&node_b_pk, Some("127.0.0.1"), "roster")
            .unwrap();
        let err = resolve_peer_tls_pin(&mut local, "127.0.0.1", port).unwrap_err();
        assert!(
            err.contains("no trusted node record"),
            "unexpected error: {err}"
        );
        assert!(local
            .gossip_peers_tls_pin_get("127.0.0.1")
            .unwrap()
            .is_none());
    }

    #[test]
    fn resolve_peer_tls_pin_returns_stored_pin_without_bootstrap() {
        // A stored pin (pairing provenance) is returned as-is; no
        // bootstrap fetch is needed even with no server listening.
        let mut local = test_store();
        local
            .gossip_peers_add_or_update("127.0.0.1", 9000, 1, None)
            .unwrap();
        let stored = "1".repeat(64);
        local
            .gossip_peers_tls_pin_set("127.0.0.1", &stored)
            .unwrap();
        let pin = resolve_peer_tls_pin(&mut local, "127.0.0.1", 1).unwrap();
        assert_eq!(pin, stored);
    }
}
