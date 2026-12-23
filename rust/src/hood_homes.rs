//! Box-local home stores indexed by household founder pubkey for hood datasets.
//!
//! `register`ed homes resolve their founder live from the home store's
//! own founder row (`Store::member_role_founders_pubkey`): a router is
//! built at boot, before the primary founder is seeded, so a boot-time
//! snapshot would leave the carry empty on every fresh box until
//! restart. A test's `with_entry` home keeps the founder key it is given.

use std::sync::{Arc, Mutex, RwLock};

use crate::store::{Store, PUBKEY_SIZE};

#[derive(Clone, Default)]
pub struct HoodHomeStores {
    entries: Arc<RwLock<Vec<HomeEntry>>>,
}

#[derive(Clone)]
struct HomeEntry {
    store: Arc<Mutex<Store>>,
    scanner: Option<Arc<crate::scanner::BoxScanner>>,
    /// Explicit founder key (`with_entry`); `None` for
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
            entries: Arc::new(RwLock::new(vec![HomeEntry {
                store: home_store,
                scanner,
                founder: None,
            }])),
        }
    }

    /// Another family that lives on this box, for every holder of this
    /// index. Its founder is resolved live, as in [`Self::register`].
    pub fn add(
        &self,
        home_store: Arc<Mutex<Store>>,
        scanner: Option<Arc<crate::scanner::BoxScanner>>,
    ) {
        let mut entries = self.entries.write().unwrap();
        if !entries.iter().any(|e| Arc::ptr_eq(&e.store, &home_store)) {
            entries.push(HomeEntry { store: home_store, scanner, founder: None });
        }
    }

    fn entries(&self) -> Vec<HomeEntry> {
        self.entries.read().unwrap().clone()
    }

    #[cfg(test)]
    pub(crate) fn with_entry(
        household_founder: [u8; PUBKEY_SIZE],
        home_store: Arc<Mutex<Store>>,
        scanner: Option<Arc<crate::scanner::BoxScanner>>,
    ) -> Self {
        Self {
            entries: Arc::new(RwLock::new(vec![HomeEntry {
                store: home_store,
                scanner,
                founder: Some(household_founder),
            }])),
        }
    }

    pub fn get(
        &self,
        household_founder: &[u8; PUBKEY_SIZE],
    ) -> Option<(Arc<Mutex<Store>>, Option<Arc<crate::scanner::BoxScanner>>)> {
        self.entries()
            .iter()
            .find(|e| e.founder() == Some(*household_founder))
            .map(|e| (e.store.clone(), e.scanner.clone()))
    }

    /// Give the founding family its reference to the neighborhood `hood`
    /// now holds. Nothing to do when that family lives on another box.
    pub fn record_founded(
        &self,
        founder: &[u8; PUBKEY_SIZE],
        hood: &Store,
    ) -> crate::store::Result<()> {
        let (Some((home, _)), Some(founded)) = (self.get(founder), hood.neighborhood_identity()?) else {
            return Ok(());
        };
        let home = crate::store::lock_store(&home);
        home.family_neighborhood_add(&founded, crate::store::now_epoch())
    }

    pub fn local_household_founders(&self) -> Vec<[u8; PUBKEY_SIZE]> {
        let mut keys: Vec<_> = self.entries()
            .iter().filter_map(|e| e.founder()).collect();
        keys.sort();
        keys.dedup();
        keys
    }

    pub fn hosts_household(&self, household_founder: &[u8; PUBKEY_SIZE]) -> bool {
        self.entries()
            .iter()
            .any(|e| e.founder() == Some(*household_founder))
    }
}
