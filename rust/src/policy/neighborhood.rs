//! What a neighborhood member may do, from their family's standing.

use super::{Refusal, Verdict};
use crate::membership::MemberKey;
use crate::family::tables::HouseholdMemberRole;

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

// -- Member families --------------------------------------------------

fn founder_only(actor: &MemberKey, founder: Option<&MemberKey>, message: &'static str) -> Verdict {
    if founder == Some(actor) {
        Ok(())
    } else {
        Err(Refusal::forbidden("neighborhood_founder_only", message))
    }
}

/// Start the neighborhood. Once it has a founder only they may repeat
/// the request; before that, whoever leads a family on this box.
pub fn found(actor: &MemberKey, founder: Option<&MemberKey>, leads_family_here: bool) -> Verdict {
    match founder {
        None if leads_family_here => Ok(()),
        None => Err(Refusal::forbidden(
            "family_founder_only",
            "Only a family's founder can start a neighborhood",
        )),
        Some(_) => founder_only(actor, founder, "This neighborhood already has a founder"),
    }
}

/// Let a new family in (William, Dec 18, 2026: nobody but the founder).
pub fn approve_family(actor: &MemberKey, founder: Option<&MemberKey>) -> Verdict {
    founder_only(actor, founder, "Only the neighborhood founder may approve a new family")
}

/// Ask a family to join. Only who can let them in may ask, so phones
/// show this by `can_approve_families`.
pub fn invite_family(actor: &MemberKey, founder: Option<&MemberKey>) -> Verdict {
    founder_only(actor, founder, "Only the neighborhood founder can send invites")
}

pub fn remove_family(actor: &MemberKey, founder: Option<&MemberKey>) -> Verdict {
    founder_only(actor, founder, "Only the neighborhood founder may remove a family")
}

/// Join or withdraw a family: its own founder, nobody else. The box
/// checks their signature on the request itself.
pub fn act_as_family(actor: &MemberKey, family_founder: &MemberKey) -> Verdict {
    if actor == family_founder {
        Ok(())
    } else {
        Err(Refusal::forbidden(
            "family_founder_only",
            "Only that family's founder can do this for the family",
        ))
    }
}

// -- Guest visits -----------------------------------------------------

/// Let a guest in, turn them away, or end the visit early. `host_role`
/// is the person's role in the family being visited.
pub fn decide_visit(host_role: Option<HouseholdMemberRole>) -> Verdict {
    match host_role {
        Some(HouseholdMemberRole::Founder | HouseholdMemberRole::SuperUser) => Ok(()),
        _ => Err(Refusal::forbidden(
            "host_parent_only",
            "Only the host founder or a host super user may admit, deny, or revoke a guest visit",
        )),
    }
}

/// Knock for yourself or for someone in your family.
pub fn ask_to_visit(in_visitors_family: bool) -> Verdict {
    if in_visitors_family {
        Ok(())
    } else {
        Err(Refusal::forbidden(
            "visitor_family_only",
            "Only the visitor or someone in their family can ask to visit",
        ))
    }
}

/// Go home: the guest, or someone in their family for them.
pub fn end_visit(actor: &MemberKey, visitor: &MemberKey, in_visitors_family: bool) -> Verdict {
    if actor == visitor || in_visitors_family {
        Ok(())
    } else {
        Err(Refusal::forbidden(
            "visitor_family_only",
            "Only the guest or someone in their family may end this visit",
        ))
    }
}

/// Members see every visit; someone here only as a guest sees their own.
pub fn read_visits(actor: &MemberKey, guest_only: bool, of_visitor: Option<&MemberKey>) -> Verdict {
    if !guest_only || of_visitor == Some(actor) {
        Ok(())
    } else {
        Err(Refusal::forbidden("own_visits_only", "A guest may read only their own visits"))
    }
}
