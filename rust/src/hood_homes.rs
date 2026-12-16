//! Box-local home stores indexed by household founder pubkey for hood datasets.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use crate::store::{Store, PUBKEY_SIZE};

#[derive(Clone, Default)]
pub struct HoodHomeStores {
    by_founder: Arc<HashMap<[u8; PUBKEY_SIZE], HomeEntry>>,
}

#[derive(Clone)]
struct HomeEntry {
    store: Arc<Mutex<Store>>,
    scanner: Option<Arc<crate::scanner::BoxScanner>>,
}

impl HoodHomeStores {
    /// Register one home store under its household founder pubkey.
    pub fn register(
        home_store: Arc<Mutex<Store>>,
        scanner: Option<Arc<crate::scanner::BoxScanner>>,
    ) -> Self {
        let mut map = HashMap::new();
        let founder = home_store
            .lock()
            .ok()
            .and_then(|guard| guard.member_role_founders_pubkey().ok().flatten());
        if let Some(founder) = founder {
            map.insert(
                founder,
                HomeEntry {
                    store: home_store,
                    scanner,
                },
            );
        }
        Self {
            by_founder: Arc::new(map),
        }
    }

    pub fn with_entry(
        household_founder: [u8; PUBKEY_SIZE],
        home_store: Arc<Mutex<Store>>,
        scanner: Option<Arc<crate::scanner::BoxScanner>>,
    ) -> Self {
        let mut map = HashMap::new();
        map.insert(
            household_founder,
            HomeEntry {
                store: home_store,
                scanner,
            },
        );
        Self {
            by_founder: Arc::new(map),
        }
    }

    pub fn plus_entry(
        self,
        household_founder: [u8; PUBKEY_SIZE],
        home_store: Arc<Mutex<Store>>,
        scanner: Option<Arc<crate::scanner::BoxScanner>>,
    ) -> Self {
        let mut map = (*self.by_founder).clone();
        map.insert(
            household_founder,
            HomeEntry {
                store: home_store,
                scanner,
            },
        );
        Self {
            by_founder: Arc::new(map),
        }
    }

    pub fn get(
        &self,
        household_founder: &[u8; PUBKEY_SIZE],
    ) -> Option<(Arc<Mutex<Store>>, Option<Arc<crate::scanner::BoxScanner>>)> {
        self.by_founder.get(household_founder).map(|e| {
            (e.store.clone(), e.scanner.clone())
        })
    }

    pub fn local_household_founders(&self) -> Vec<[u8; PUBKEY_SIZE]> {
        let mut keys: Vec<_> = self.by_founder.keys().copied().collect();
        keys.sort();
        keys
    }

    pub fn hosts_household(&self, household_founder: &[u8; PUBKEY_SIZE]) -> bool {
        self.by_founder.contains_key(household_founder)
    }

    pub fn store_for_sync(&self) -> Option<Arc<Mutex<Store>>> {
        self.by_founder.values().next().map(|e| e.store.clone())
    }
}