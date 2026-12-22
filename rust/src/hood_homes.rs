//! Box-local home stores indexed by household founder pubkey for hood datasets.
//!
//! `register`ed homes resolve their founder live from the home store's
//! own founder row (`Store::member_role_founders_pubkey`): a router is
//! built at boot, before the primary founder is seeded, so a boot-time
//! snapshot would leave the carry empty on every fresh box until
//! restart. Explicit `with_entry`/`plus_entry` homes keep their given
//! founder key.

use std::sync::{Arc, Mutex};

use crate::store::{Store, PUBKEY_SIZE};

#[derive(Clone, Default)]
pub struct HoodHomeStores {
    entries: Arc<Vec<HomeEntry>>,
}

#[derive(Clone)]
struct HomeEntry {
    store: Arc<Mutex<Store>>,
    scanner: Option<Arc<crate::scanner::BoxScanner>>,
    /// Explicit founder key (`with_entry`/`plus_entry`); `None` for
    /// `register`ed homes, resolved live from the store.
    founder: Option<[u8; PUBKEY_SIZE]>,
}

impl HomeEntry {
    fn founder(&self) -> Option<[u8; PUBKEY_SIZE]> {
        self.founder.or_else(|| {
            crate::store::lock_store(&self.store)
                .member_role_founders_pubkey()
                .ok()
                .flatten()
        })
    }
}

impl HoodHomeStores {
    /// Register one home store. Its founder is resolved live from the
    /// store's founder row, so registering before the founder is
    /// seeded (fresh-boot order) still resolves once seeded.
    pub fn register(
        home_store: Arc<Mutex<Store>>,
        scanner: Option<Arc<crate::scanner::BoxScanner>>,
    ) -> Self {
        Self {
            entries: Arc::new(vec![HomeEntry {
                store: home_store,
                scanner,
                founder: None,
            }]),
        }
    }

    pub fn with_entry(
        household_founder: [u8; PUBKEY_SIZE],
        home_store: Arc<Mutex<Store>>,
        scanner: Option<Arc<crate::scanner::BoxScanner>>,
    ) -> Self {
        Self {
            entries: Arc::new(vec![HomeEntry {
                store: home_store,
                scanner,
                founder: Some(household_founder),
            }]),
        }
    }

    pub fn plus_entry(
        self,
        household_founder: [u8; PUBKEY_SIZE],
        home_store: Arc<Mutex<Store>>,
        scanner: Option<Arc<crate::scanner::BoxScanner>>,
    ) -> Self {
        let mut entries = (*self.entries).clone();
        entries.push(HomeEntry {
            store: home_store,
            scanner,
            founder: Some(household_founder),
        });
        Self {
            entries: Arc::new(entries),
        }
    }

    pub fn get(
        &self,
        household_founder: &[u8; PUBKEY_SIZE],
    ) -> Option<(Arc<Mutex<Store>>, Option<Arc<crate::scanner::BoxScanner>>)> {
        self.entries
            .iter()
            .find(|e| e.founder() == Some(*household_founder))
            .map(|e| (e.store.clone(), e.scanner.clone()))
    }

    /// `member`'s role in their own family, read from that
    /// family's home store — the authoritative owner of household
    /// roles — when this box hosts that home. The family is found
    /// through the hood membership graph (`hood_store` names each
    /// roster member's household founder); the role itself is
    /// read only from the home store's own `users` row, never
    /// re-derived from the hood roster, which carries pubkeys
    /// only and cannot tell a super user from a kid. `None` when
    /// the member belongs to no active household here or this
    /// box hosts no home for their family: the caller falls back
    /// to the dataset's own, stricter reading.
    pub fn family_role_for_member(
        &self,
        hood_store: &Store,
        member: &[u8; PUBKEY_SIZE],
    ) -> Option<crate::family::tables::HouseholdMemberRole> {
        let founder = hood_store
            .hood_household_founder_for_member(member)
            .ok()
            .flatten()?;
        let (home_store, _) = self.get(&founder)?;
        let role = crate::store::lock_store(&home_store)
            .member_role_get(member)
            .ok();
        role
    }

    pub fn local_household_founders(&self) -> Vec<[u8; PUBKEY_SIZE]> {
        let mut keys: Vec<_> = self.entries.iter().filter_map(|e| e.founder()).collect();
        keys.sort();
        keys.dedup();
        keys
    }

    pub fn hosts_household(&self, household_founder: &[u8; PUBKEY_SIZE]) -> bool {
        self.entries
            .iter()
            .any(|e| e.founder() == Some(*household_founder))
    }

    pub fn store_for_sync(&self) -> Option<Arc<Mutex<Store>>> {
        self.entries.first().map(|e| e.store.clone())
    }

    /// Adopt active home-device rows onto `hood_store` for one
    /// family's roster members when this index holds that family's
    /// home store (family-home replication). No-op (`Ok(0)`) when
    /// this box hosts no such home, or when the indexed home's
    /// founder row does not name `household_founder` as founder.
    /// The founder is always covered (parity with the roster-push
    /// member list, which appends the founder when absent). Every
    /// copied row lands through `Store::roster_merge_device`, the
    /// hood store's single device writer; this trigger only
    /// decides to copy. Returns rows newly applied. Store errors
    /// propagate (the first error, after attempting every member)
    /// so each ingest gate can surface them its own way.
    pub fn adopt_family_devices_from_home(
        &self,
        hood_store: &Store,
        household_founder: &[u8; PUBKEY_SIZE],
        members: &[[u8; PUBKEY_SIZE]],
        at: u64,
    ) -> crate::store::Result<usize> {
        let Some((home_store, _)) = self.get(household_founder) else {
            return Ok(0);
        };
        let home = crate::store::lock_store(&home_store);
        if !home.member_role_is_founder(household_founder)? {
            return Ok(0);
        }
        let mut all_members: Vec<[u8; PUBKEY_SIZE]> = members.to_vec();
        if !all_members.contains(household_founder) {
            all_members.push(*household_founder);
        }
        let mut applied = 0usize;
        let mut first_error: Option<crate::store::Error> = None;
        for member in &all_members {
            match hood_store.replicate_member_devices_from(&home, member, at) {
                Ok(n) => applied += n,
                Err(e) => {
                    if first_error.is_none() {
                        first_error = Some(e);
                    }
                }
            }
        }
        match first_error {
            Some(e) => Err(e),
            None => Ok(applied),
        }
    }
}
