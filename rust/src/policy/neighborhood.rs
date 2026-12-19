//! What a neighborhood member may do, from their family's standing.

use super::{Refusal, Verdict};
use crate::store::HouseholdMemberRole;

/// A member family's founder, or the neighborhood's.
pub fn post_announcement(role: Option<HouseholdMemberRole>) -> Verdict {
    match role {
        Some(HouseholdMemberRole::Founder) => Ok(()),
        _ => Err(Refusal::forbidden(
            "family_founder_only",
            "Only a family's founder can post announcements in the neighborhood",
        )),
    }
}
