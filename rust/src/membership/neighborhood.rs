//! Neighborhood membership: which families are in it, and who those
//! families say lives with them (`crate::neighborhood::people`). Reads no
//! `users` row and no device row.

use super::{MemberKey, Membership};
use crate::store::{Result, Store};
use crate::family::tables::HouseholdMemberRole;

pub struct NeighborhoodMembership<'a> {
    store: &'a Store,
}

impl<'a> NeighborhoodMembership<'a> {
    pub fn new(store: &'a Store) -> Self {
        NeighborhoodMembership { store }
    }
}

impl Membership for NeighborhoodMembership<'_> {
    fn is_member(&self, key: &MemberKey) -> Result<bool> {
        Ok(self.role(key)?.is_some())
    }

    fn is_enrolled(&self, key: &MemberKey, _now: u64) -> Result<bool> {
        self.is_member(key)
    }

    /// Founder for a member family's founder and the neighborhood
    /// founder; anyone else's role is the one their family gives them.
    fn role(&self, key: &MemberKey) -> Result<Option<HouseholdMemberRole>> {
        self.store.hood_member_role(key)
    }

    fn is_parent_class(&self, key: &MemberKey) -> Result<bool> {
        Ok(matches!(self.role(key)?, Some(role) if role.is_admin()))
    }

    fn founder(&self) -> Result<Option<MemberKey>> {
        self.store.hood_neighborhood_founder_pubkey_checked()
    }

    /// Everyone in a family that is in it now, as far as those families
    /// can be reached. Someone left out because theirs cannot be is
    /// [`Store::may_be_out_of_reach`].
    fn enrolled_members(&self, _now: u64) -> Result<Vec<MemberKey>> {
        let mut named: Vec<MemberKey> = Vec::new();
        for family in self.store.active_families()? {
            named.push(family);
            named.extend(self.store.people_in_family(&family).into_iter().flatten().map(|p| p.member_pubkey));
        }
        named.extend(self.founder()?);
        named.sort();
        named.dedup();
        let mut out = Vec::new();
        for key in named {
            if self.is_member(&key)? {
                out.push(key);
            }
        }
        Ok(out)
    }

    fn is_active_guest(&self, key: &MemberKey, now: u64) -> Result<bool> {
        self.store.hood_guest_authorized(key, now)
    }

    fn is_withdrawn_founder(&self, key: &MemberKey) -> Result<bool> {
        self.store.hood_withdrawn_household_founder(key)
    }
}
