//! Who belongs to a dataset, and in what standing.
//!
//! One owner per dataset kind. [`FamilyMembership`] answers from the
//! family's own users, roles and devices. [`NeighborhoodMembership`]
//! answers from the neighborhood's member rows and family rosters,
//! never from a `users` table: a neighborhood has no users. The two
//! share this interface and no code.
//!
//! Callers ask [`Store::membership`] and never branch on the dataset
//! kind to decide who someone is. Every answer is `Result`: a storage
//! failure is `Err`, never "not a member".

mod family;
mod neighborhood;

pub use family::FamilyMembership;
pub use neighborhood::NeighborhoodMembership;

use crate::store::{DatasetKind, Result, Store, PUBKEY_SIZE};
use crate::family::tables::HouseholdMemberRole;

pub type MemberKey = [u8; PUBKEY_SIZE];

pub trait Membership {
    /// The key belongs to this dataset. Guests do not.
    fn is_member(&self, key: &MemberKey) -> Result<bool>;

    /// A member in good standing to use member-only routes. A family
    /// also requires a currently trusted device; a neighborhood holds
    /// no devices of its own, so there it is plain membership.
    fn is_enrolled(&self, key: &MemberKey, now: u64) -> Result<bool>;

    /// The member's role here, `None` for a non-member.
    fn role(&self, key: &MemberKey) -> Result<Option<HouseholdMemberRole>>;

    /// Parent-class standing (may post house announcements, ...).
    fn is_parent_class(&self, key: &MemberKey) -> Result<bool>;

    /// The dataset's founder, `None` until it is founded.
    fn founder(&self) -> Result<Option<MemberKey>>;

    /// Every enrolled member, sorted and deduplicated. No guests.
    fn enrolled_members(&self, now: u64) -> Result<Vec<MemberKey>>;

    /// The key has a running guest visit here. The only place guests
    /// enter the model: no other method counts them, so a caller that
    /// admits guests says so.
    fn is_active_guest(&self, key: &MemberKey, now: u64) -> Result<bool>;

    /// The founder of a family that withdrew from here: no longer a
    /// member, but may still read that the family withdrew.
    fn is_withdrawn_founder(&self, key: &MemberKey) -> Result<bool>;

    /// Member, or guest on a running visit: the shared-space rule.
    fn is_member_or_guest(&self, key: &MemberKey, now: u64) -> Result<bool> {
        Ok(self.is_member(key)? || self.is_active_guest(key, now)?)
    }

    /// Here only as a guest, so limited to the shared spaces.
    fn is_guest_only(&self, key: &MemberKey, now: u64) -> Result<bool> {
        Ok(self.is_active_guest(key, now)? && !self.is_member(key)?)
    }
}

impl Store {
    /// This dataset's membership owner, chosen by the store's kind.
    pub fn membership(&self) -> Box<dyn Membership + '_> {
        match self.dataset_kind() {
            DatasetKind::Home => Box::new(FamilyMembership::new(self)),
            DatasetKind::Neighborhood => Box::new(NeighborhoodMembership::new(self)),
        }
    }
}

#[cfg(test)]
mod tests;
