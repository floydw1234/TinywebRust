//! Family membership: the family's `users`, roles and devices.

use super::{MemberKey, Membership};
use crate::store::{Result, Store};
use crate::family::tables::HouseholdMemberRole;

pub struct FamilyMembership<'a> {
    store: &'a Store,
}

impl<'a> FamilyMembership<'a> {
    pub fn new(store: &'a Store) -> Self {
        FamilyMembership { store }
    }
}

impl Membership for FamilyMembership<'_> {
    fn is_member(&self, key: &MemberKey) -> Result<bool> {
        self.store.user_exists(key)
    }

    /// Revoked and expired devices do not count, so revoking a lost
    /// phone cuts it off from enrolled-only routes.
    fn is_enrolled(&self, key: &MemberKey, now: u64) -> Result<bool> {
        if !self.is_member(key)? {
            return Ok(false);
        }
        for device in self.store.device_list(key)? {
            if self.store.device_is_trusted(key, &device.device_pubkey, now)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn role(&self, key: &MemberKey) -> Result<Option<HouseholdMemberRole>> {
        if !self.is_member(key)? {
            return Ok(None);
        }
        self.store.member_role_get(key).map(Some)
    }

    /// Founder, super user or helper.
    fn is_parent_class(&self, key: &MemberKey) -> Result<bool> {
        self.store.is_household_parent(key)
    }

    fn founder(&self) -> Result<Option<MemberKey>> {
        self.store.member_role_founders_pubkey()
    }

    /// The whole household, helpers included.
    fn enrolled_members(&self, now: u64) -> Result<Vec<MemberKey>> {
        let mut out = Vec::new();
        for row in self.store.active_users_list(true)? {
            if self.is_enrolled(&row.pubkey, now)? {
                out.push(row.pubkey);
            }
        }
        out.sort();
        out.dedup();
        Ok(out)
    }

    /// A family has no guest visits; those are a neighborhood record.
    fn is_active_guest(&self, _key: &MemberKey, _now: u64) -> Result<bool> {
        Ok(false)
    }

    /// Families withdraw from neighborhoods, not from themselves.
    fn is_withdrawn_founder(&self, _key: &MemberKey) -> Result<bool> {
        Ok(false)
    }
}
