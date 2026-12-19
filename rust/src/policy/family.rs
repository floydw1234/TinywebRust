//! What a family member may do in their own family.

use super::{Refusal, Verdict};
use crate::membership::MemberKey;
use crate::store::{HouseholdMemberRole, MembershipKind, Result, Store};

/// Everything the family rules look at about one person.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Person {
    pub key: MemberKey,
    pub role: HouseholdMemberRole,
    pub kind: MembershipKind,
}

impl Person {
    pub fn load(store: &Store, key: &MemberKey) -> Result<Person> {
        Ok(Person {
            key: *key,
            role: store.member_role_get(key)?,
            kind: store.member_kind_get(key)?,
        })
    }

    fn is_founder(&self) -> bool {
        self.role == HouseholdMemberRole::Founder
    }

    /// Founder, super user, or helper (runs the house without living
    /// in it).
    fn is_parent(&self) -> bool {
        self.role.is_admin() || self.kind.is_helper()
    }
}

fn founder_only(actor: &Person, message: &'static str) -> Verdict {
    if actor.is_founder() {
        Ok(())
    } else {
        Err(Refusal::forbidden("founder_only", message))
    }
}

fn parent_only(actor: &Person, message: &'static str) -> Verdict {
    if actor.is_parent() {
        Ok(())
    } else {
        Err(Refusal::forbidden("parent_only", message))
    }
}

// -- The house --------------------------------------------------------

pub fn post_announcement(actor: &Person) -> Verdict {
    parent_only(actor, "Only a parent may post a house announcement")
}

pub fn change_monitoring(actor: &Person) -> Verdict {
    founder_only(actor, "Only the founder may change monitoring")
}

pub fn change_remote_add(actor: &Person) -> Verdict {
    founder_only(actor, "Only the founder may change remote add")
}

pub fn issue_remote_invite(actor: &Person) -> Verdict {
    founder_only(actor, "Only the founder may issue a remote invite")
}

pub fn cancel_remote_invite(actor: &Person) -> Verdict {
    founder_only(actor, "Only the founder may cancel a remote invite")
}

pub fn view_remote_invites(actor: &Person) -> Verdict {
    parent_only(actor, "Only a household admin may view remote invites")
}

/// See anyone's monitoring settings and what is shared under them.
pub fn use_monitoring(actor: &Person) -> Verdict {
    parent_only(actor, "Only an admin may use monitoring")
}

// -- One person about another -----------------------------------------

/// Give `target` this role and membership kind. The founder may change
/// anyone but themselves; other parents only non-parents, and only to
/// non-parent roles. Who is a helper is the founder's call.
pub fn set_role(
    actor: &Person,
    target: &Person,
    role: HouseholdMemberRole,
    kind: MembershipKind,
) -> Verdict {
    if role == HouseholdMemberRole::Founder {
        return Err(Refusal::forbidden("founder_fixed", "Cannot assign founder role"));
    }
    if target.key == actor.key {
        return Err(Refusal::forbidden("own_account", "Cannot change your own role"));
    }
    if target.is_founder() {
        return Err(Refusal::forbidden("founder_fixed", "Cannot change the founder's role"));
    }
    if kind.is_helper() && role == HouseholdMemberRole::Fledgling {
        return Err(Refusal {
            status: 400,
            code: "helper_not_fledgling",
            message: "Helper members cannot be fledglings",
        });
    }
    if actor.is_founder() {
        return Ok(());
    }
    parent_only(actor, "Only a parent may change someone's role")?;
    if kind != target.kind {
        return founder_only(actor, "Only the founder may change membership kind");
    }
    if target.is_parent() {
        return founder_only(actor, "Only the founder may change a parent's role");
    }
    if role.is_admin() {
        return founder_only(actor, "Only the founder may make someone a super user");
    }
    Ok(())
}

/// Roles `actor` may give `target` as they stand, for a role picker.
pub fn assignable_roles(actor: &Person, target: &Person) -> Vec<HouseholdMemberRole> {
    [
        HouseholdMemberRole::SuperUser,
        HouseholdMemberRole::User,
        HouseholdMemberRole::Fledgling,
    ]
    .into_iter()
    .filter(|role| super::allowed(set_role(actor, target, *role, target.kind)))
    .collect()
}

/// The founder removes anyone but themselves; other parents remove
/// fledglings only.
pub fn remove(actor: &Person, target: &Person) -> Verdict {
    if target.key == actor.key {
        return Err(Refusal::forbidden("own_account", "Cannot remove yourself"));
    }
    if target.is_founder() {
        return Err(Refusal::forbidden("founder_fixed", "The founder cannot be removed"));
    }
    if actor.is_founder() {
        return Ok(());
    }
    parent_only(actor, "Only a parent may remove someone")?;
    if target.role == HouseholdMemberRole::Fledgling && !target.kind.is_helper() {
        return Ok(());
    }
    founder_only(actor, "Only the founder may remove this member")
}

/// The founder's own devices can never be revoked, whoever asks.
pub fn devices_can_be_revoked(target: &Person) -> Verdict {
    if target.is_founder() {
        return Err(Refusal::forbidden("founder_fixed", "Founder cannot be revoked"));
    }
    Ok(())
}

pub fn revoke_devices(actor: &Person, target: &Person) -> Verdict {
    devices_can_be_revoked(target)?;
    founder_only(actor, "Not the household founder")
}

/// Change what is shared about `target`, or read it. Kids only.
pub fn monitor(actor: &Person, target: &Person) -> Verdict {
    use_monitoring(actor)?;
    if target.kind.is_helper() {
        return Err(Refusal::forbidden(
            "not_monitorable",
            "Helper members cannot be monitoring targets",
        ));
    }
    if target.role != HouseholdMemberRole::User {
        return Err(Refusal::forbidden(
            "not_monitorable",
            "Monitoring applies only to kids; parents and fledgling members cannot be monitored",
        ));
    }
    Ok(())
}
