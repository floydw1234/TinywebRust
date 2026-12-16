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
            self.store
                .lock()
                .ok()
                .and_then(|guard| guard.member_role_founders_pubkey().ok().flatten())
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
}
