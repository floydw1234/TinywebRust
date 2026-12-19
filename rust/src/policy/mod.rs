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

impl Store {
    /// May `key` post an announcement here? The one action families
    /// and neighborhoods both have, each with its own rule.
    pub fn may_post_announcement(&self, key: &MemberKey) -> Result<Verdict> {
        Ok(match self.dataset_kind() {
            DatasetKind::Home => family::post_announcement(&family::Person::load(self, key)?),
            DatasetKind::Neighborhood => {
                neighborhood::post_announcement(self.membership().role(key)?)
            }
        })
    }
}

#[cfg(test)]
mod tests;
