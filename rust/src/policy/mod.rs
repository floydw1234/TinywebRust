//! Who may do what. The only place a permission rule is written.
//!
//! Handlers enforce by calling a rule and returning its [`Refusal`].
//! The capability flags a phone gets are the same rules' answers
//! ([`allowed`]), so the two cannot disagree. Flags are for display;
//! the box checks again on every action.
//!
//! Family rules live in [`family`], neighborhood rules in
//! [`neighborhood`]; they share no code. Rules are pure: the caller
//! loads the people first, so a storage failure is an error before
//! any rule runs, never a "no". Whether a switch is on (monitoring,
//! remote add) is state, not permission, and stays with the handler.

pub mod family;
pub mod neighborhood;

use crate::membership::MemberKey;
use crate::store::{DatasetKind, Result, Store};
use crate::family::tables::HouseholdMemberRole;

/// Why not, in words a person can read. `code` is stable, for the
/// phone to act on (refresh its flags, explain in place).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refusal {
    pub status: u16,
    pub code: &'static str,
    pub message: &'static str,
}

impl Refusal {
    const fn forbidden(code: &'static str, message: &'static str) -> Self {
        Self { status: 403, code, message }
    }
}

pub type Verdict = std::result::Result<(), Refusal>;

/// A rule's answer as a capability flag.
pub fn allowed(verdict: Verdict) -> bool {
    verdict.is_ok()
}

/// The actions families and neighborhoods both have, each with its
/// own rule.
impl Store {
    pub fn may_post_announcement(&self, key: &MemberKey) -> Result<Verdict> {
        self.by_kind(key, family::post_announcement, neighborhood::post_announcement)
    }

    pub fn may_decide_box_pairing(&self, key: &MemberKey) -> Result<Verdict> {
        self.by_kind(key, family::decide_box_pairing, neighborhood::decide_box_pairing)
    }

    pub fn may_approve_newcomer(&self, key: &MemberKey) -> Result<Verdict> {
        self.by_kind(key, family::approve_newcomer, neighborhood::approve_newcomer)
    }

    fn by_kind(
        &self,
        key: &MemberKey,
        family_rule: fn(&family::Person) -> Verdict,
        neighborhood_rule: fn(Option<HouseholdMemberRole>) -> Verdict,
    ) -> Result<Verdict> {
        Ok(match self.dataset_kind() {
            DatasetKind::Home => family_rule(&family::Person::load(self, key)?),
            DatasetKind::Neighborhood => neighborhood_rule(self.membership().role(key)?),
        })
    }
}

#[cfg(test)]
mod tests;
