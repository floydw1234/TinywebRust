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

use sha2::{Digest, Sha256};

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
