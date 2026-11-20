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
//! Nothing in this module moves content. Catch-up builds on
//! the comparison.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use prost::Message as _;
use sha2::{Digest, Sha256};

use crate::proto::Envelope;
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

fn hex_decode(hex: &str) -> Option<Vec<u8>> {
    if hex.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    for i in (0..hex.len()).step_by(2) {
        out.push(u8::from_str_radix(&hex[i..i + 2], 16).ok()?);
    }
    Some(out)
}

fn hex_decode_32(hex: &str) -> Option<[u8; 32]> {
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

/// The exact bytes a node signs to authenticate a sync
/// request: a domain line, the method, the path, the
/// timestamp, and the SHA-256 of the body (hex). Both boxes
/// build this string independently; only the signature
/// crosses the wire.
pub fn node_auth_message(method: &str, path: &str, timestamp: u64, body: &[u8]) -> Vec<u8> {
    let body_hash: [u8; 32] = Sha256::digest(body).into();
    format!(
        "TWNODE1\n{method}\n{path}\n{timestamp}\n{}",
        hex_encode(&body_hash)
    )
    .into_bytes()
}

/// Sign a sync request with this box's node key.
pub fn node_auth_sign(
    signing_key: &SigningKey,
    method: &str,
    path: &str,
    timestamp: u64,
    body: &[u8],
) -> [u8; 64] {
    signing_key
        .sign(&node_auth_message(method, path, timestamp, body))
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
        &node_auth_message(method, path, timestamp, body),
        &Signature::from_bytes(signature),
    )
    .is_ok()
}

/// Seconds since the Unix epoch (0 if the clock is broken).
pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// The sync round
// ---------------------------------------------------------------------------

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
}

/// What one sync round with one peer did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerSyncReport {
    /// Envelopes the ingest side accepted.
    pub pulled: usize,
    /// Envelopes the ingest side refused (it logs its own
    /// reasons; a refusal never stops the round).
    pub failed: usize,
    /// Whether the two boxes held the same set afterwards.
    pub in_sync_after: bool,
}

/// One sync round with one peer box: compare fingerprints;
/// if they differ, exchange digests, compute the pull list,
/// pull it in batches, and hand every envelope to `ingest`
/// (in production the verified ingest pipeline — the round
/// itself never stores anything directly). The store lock
/// is held only for the local reads, never across the
/// network.
pub fn sync_with_peer<T: SyncTransport, I: FnMut(&Envelope) -> std::result::Result<(), String>>(
    store: &Mutex<Store>,
    transport: &T,
    ingest: &mut I,
) -> std::result::Result<PeerSyncReport, String> {
    let remote_fp = parse_fingerprint_response(&transport.get_json("/sync/fingerprint")?)
        .ok_or_else(|| "peer fingerprint reply is malformed".to_string())?;
    let local_fp = {
        let store = store.lock().unwrap();
        household_fingerprint(&store).map_err(|e| format!("store error: {e:?}"))?
    };
    if all_in_sync(&compare(&local_fp, &remote_fp)) {
        return Ok(PeerSyncReport {
            pulled: 0,
            failed: 0,
            in_sync_after: true,
        });
    }
    let remote_digests = parse_digests_response(&transport.get_json("/sync/digests")?)
        .ok_or_else(|| "peer digests reply is malformed".to_string())?;
    let local_digests = {
        let store = store.lock().unwrap();
        store
            .gossip_store_envelope_digests()
            .map_err(|e| format!("store error: {e:?}"))?
    };
    let want = missing(&local_digests, &remote_digests);
    let mut pulled = 0usize;
    let mut failed = 0usize;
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
    let local_after = {
        let store = store.lock().unwrap();
        household_fingerprint(&store).map_err(|e| format!("store error: {e:?}"))?
    };
    Ok(PeerSyncReport {
        pulled,
        failed,
        in_sync_after: all_in_sync(&compare(&local_after, &remote_fp)),
    })
}

/// Production transport: plain HTTP to the peer box's API,
/// every request signed with this box's node key.
pub struct HttpSyncTransport {
    base_url: String,
    node_pubkey: [u8; 32],
    signing_key: SigningKey,
    agent: ureq::Agent,
}

impl HttpSyncTransport {
    pub fn new(base_url: String, node_pubkey: [u8; 32], signing_key: SigningKey) -> Self {
        let agent = ureq::AgentBuilder::new()
            .timeout(std::time::Duration::from_secs(30))
            .build();
        Self {
            base_url,
            node_pubkey,
            signing_key,
            agent,
        }
    }

    fn auth_headers(&self, method: &str, path: &str, body: &[u8]) -> (String, String, String) {
        let ts = now_unix();
        let sig = node_auth_sign(&self.signing_key, method, path, ts, body);
        (
            hex_encode(&self.node_pubkey),
            hex_encode(&sig),
            ts.to_string(),
        )
    }
}

impl SyncTransport for HttpSyncTransport {
    fn get_json(&self, path: &str) -> std::result::Result<serde_json::Value, String> {
        let (pk, sig, ts) = self.auth_headers("GET", path, &[]);
        self.agent
            .get(&format!("{}{}", self.base_url, path))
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
            .post(&format!("{}{}", self.base_url, path))
            .set("X-Node-Pubkey", &pk)
            .set("X-Node-Signature", &sig)
            .set("X-Node-Timestamp", &ts)
            .send_bytes(&body_bytes)
            .map_err(|e| format!("sync POST {path}: {e}"))?
            .into_json()
            .map_err(|e| format!("sync POST {path}: bad JSON: {e}"))
    }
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
) {
    let peers = {
        let store = store.lock().unwrap();
        match store.gossip_peers_fetch_all() {
            Ok(peers) => peers,
            Err(e) => {
                eprintln!("sync: peer list failed: {e:?}");
                return;
            }
        }
    };
    let (node_pubkey, signing_key) = {
        let Ok(pubkey) = crate::keystore::keystore_get_public_key() else {
            return;
        };
        let Ok(secret) = crate::keystore::keystore_get_private_key() else {
            return;
        };
        let Ok(key) = SigningKey::from_keypair_bytes(&secret) else {
            return;
        };
        (pubkey, key)
    };
    for peer in &peers {
        if peer.hostname.is_empty() || peer.api_port == 0 || peer.hostname == own_hostname {
            continue;
        }
        if peer.node_pubkey.iter().all(|b| *b == 0) {
            continue;
        }
        let trusted = {
            let store = store.lock().unwrap();
            store.node_trust_is_trusted(&peer.node_pubkey).unwrap_or(false)
        };
        if !trusted {
            continue;
        }
        let transport = HttpSyncTransport::new(
            format!("http://{}:{}", peer.hostname, peer.api_port),
            node_pubkey,
            signing_key.clone(),
        );
        let pipeline = pipeline.clone();
        let mut ingest = |env: &Envelope| {
            pipeline
                .ingest_envelope(env, None)
                .map_err(|e| format!("{e}"))
        };
        match sync_with_peer(store, &transport, &mut ingest) {
            Ok(report) => {
                if report.pulled > 0 || report.failed > 0 || !report.in_sync_after {
                    println!(
                        "sync: {} — pulled {}, refused {}, in sync afterwards: {}",
                        peer.hostname, report.pulled, report.failed, report.in_sync_after
                    );
                }
            }
            Err(e) => {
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
        let e1 = envelope(162, 1_700_000_000, b"event one");
        let e2 = envelope(162, 1_700_000_100, b"event two");
        let e3 = envelope(174, 1_700_000_200, b"game record");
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
        let e1 = envelope(162, 1_700_000_000, b"event one");
        let e2 = envelope(162, 1_700_000_100, b"event two");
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
        save(&a, &envelope(162, 1_700_000_000, b"event one"));
        save(&b, &envelope(162, 1_700_000_000, b"a different event"));
        let cmp = compare(
            &household_fingerprint(&a).unwrap(),
            &household_fingerprint(&b).unwrap(),
        );
        assert_eq!(cmp.len(), 1);
        assert_eq!(cmp[0].state, TypeSyncState::Diverged);
        assert!(!all_in_sync(&cmp));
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
        save(&store, &envelope(162, 1_700_000_000, b"event one"));
        save(&store, &envelope(162, 1_700_000_100, b"event two"));
        save(&store, &envelope(174, 1_700_000_200, b"game record"));
        let all = store.gossip_store_envelope_digests().unwrap();
        assert_eq!(all.len(), 3);
        let a_game_digest = all
            .iter()
            .find(|(ct, _)| *ct == 174)
            .map(|(_, d)| *d)
            .unwrap();
        let got = store
            .gossip_store_fetch_envelopes_by_digests(&[a_game_digest])
            .unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].0, 174);
        assert_eq!(got[0].1, a_game_digest);
        assert_eq!(
            got[0].2.header.as_ref().unwrap().content_type,
            174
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
        let sig = node_auth_sign(&key, "POST", "/sync/pull", now, body);
        assert!(node_auth_verify(
            &pubkey, &sig, "POST", "/sync/pull", now, body, now
        ));
        // A different body or path fails.
        assert!(!node_auth_verify(
            &pubkey, &sig, "POST", "/sync/pull", now, b"{}", now
        ));
        assert!(!node_auth_verify(
            &pubkey, &sig, "POST", "/sync/digests", now, body, now
        ));
        // The same signature under a different key fails.
        let other = SigningKey::from_bytes(&[9u8; 32]);
        assert!(!node_auth_verify(
            &other.verifying_key().to_bytes(),
            &sig,
            "POST",
            "/sync/pull",
            now,
            body,
            now
        ));
        // A stale timestamp fails even with a valid signature
        // over it (replay protection).
        let stale = node_auth_sign(&key, "POST", "/sync/pull", now - 10_000, body);
        assert!(!node_auth_verify(
            &pubkey,
            &stale,
            "POST",
            "/sync/pull",
            now - 10_000,
            body,
            now
        ));
    }

    /// A peer box standing in for the network: answers the
    /// three sync requests from its own store, through the
    /// same JSON shapes the real API serves.
    struct FakeTransport {
        peer: Mutex<Store>,
    }

    impl SyncTransport for FakeTransport {
        fn get_json(&self, path: &str) -> std::result::Result<serde_json::Value, String> {
            let store = self.peer.lock().unwrap();
            match path {
                "/sync/fingerprint" => Ok(fingerprint_response_json(
                    &household_fingerprint(&store).map_err(|e| format!("{e:?}"))?,
                )),
                "/sync/digests" => Ok(digests_response_json(
                    &store
                        .gossip_store_envelope_digests()
                        .map_err(|e| format!("{e:?}"))?,
                )),
                _ => Err(format!("unknown path {path}")),
            }
        }

        fn post_json(
            &self,
            path: &str,
            body: &serde_json::Value,
        ) -> std::result::Result<serde_json::Value, String> {
            assert_eq!(path, "/sync/pull");
            let wanted: Vec<[u8; 32]> = body["digests"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| hex_decode_32(v.as_str().unwrap()).unwrap())
                .collect();
            let store = self.peer.lock().unwrap();
            pull_response_json(&store, &wanted).map_err(|e| format!("{e:?}"))
        }
    }

    #[test]
    fn sync_round_pulls_everything_missing_and_converges() {
        // Box A starts empty; box B holds three records.
        let a = std::sync::Arc::new(Mutex::new(test_store()));
        let b = test_store();
        save(&b, &envelope(162, 1_700_000_000, b"event one"));
        save(&b, &envelope(162, 1_700_000_100, b"event two"));
        save(&b, &envelope(174, 1_700_000_200, b"game record"));
        let transport = FakeTransport {
            peer: Mutex::new(b),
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
        let report = sync_with_peer(&a, &transport, &mut ingest).unwrap();
        assert_eq!(report.pulled, 3);
        assert_eq!(report.failed, 0);
        assert!(report.in_sync_after);
        // A second round is a no-op.
        let again = sync_with_peer(&a, &transport, &mut ingest).unwrap();
        assert_eq!(again.pulled, 0);
        assert!(again.in_sync_after);
    }

    #[test]
    fn sync_round_unions_diverged_boxes_without_losing_records() {
        let a = std::sync::Arc::new(Mutex::new(test_store()));
        {
            let store = a.lock().unwrap();
            save(&store, &envelope(162, 1_700_000_000, b"a's own event"));
        }
        let b = test_store();
        save(&b, &envelope(162, 1_700_000_050, b"b's event"));
        let transport = FakeTransport {
            peer: Mutex::new(b),
        };
        let a_for_ingest = a.clone();
        let mut ingest = |env: &Envelope| {
            a_for_ingest
                .lock()
                .unwrap()
                .gossip_store_save_envelope(env, u64::MAX / 2)
                .map_err(|e| format!("{e:?}"))
        };
        let report = sync_with_peer(&a, &transport, &mut ingest).unwrap();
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
        save(&a, &envelope(174, 1_700_000_200, b"game record"));
        let fa = household_fingerprint(&a).unwrap();
        let fb = household_fingerprint(&b).unwrap();
        let cmp = compare(&fa, &fb);
        assert_eq!(cmp.len(), 1);
        assert_eq!(cmp[0].state, TypeSyncState::LocalOnly);
        assert_eq!(cmp[0].remote_count, 0);
        let back = compare(&fb, &fa);
        assert_eq!(back[0].state, TypeSyncState::RemoteOnly);
    }
}
