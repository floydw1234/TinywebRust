//! What a neighborhood member may do, from their family's standing.

use super::{Refusal, Verdict};
use crate::store::HouseholdMemberRole;

/// A member family's founder, or the neighborhood's.
fn family_founder_only(role: Option<HouseholdMemberRole>, message: &'static str) -> Verdict {
    match role {
        Some(HouseholdMemberRole::Founder) => Ok(()),
        _ => Err(Refusal::forbidden("family_founder_only", message)),
    }
}

pub fn post_announcement(role: Option<HouseholdMemberRole>) -> Verdict {
    family_founder_only(role, "Only a family's founder can post announcements in the neighborhood")
}

/// Let another box sync with the neighborhood's, or turn it away.
pub fn decide_box_pairing(role: Option<HouseholdMemberRole>) -> Verdict {
    family_founder_only(role, "Only a family's founder may approve or deny box pairing here")
}

/// Start letting someone's phone in.
pub fn approve_newcomer(role: Option<HouseholdMemberRole>) -> Verdict {
    family_founder_only(role, "Only household admins may let someone join")
}
