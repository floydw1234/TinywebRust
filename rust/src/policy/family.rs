//! What a family member may do in their own family.

use super::{Refusal, Verdict};
use crate::membership::MemberKey;
use crate::store::{Result, Store};
use crate::family::tables::MembershipKind;
use crate::family::tables::HouseholdMemberRole;

/// Every role but founder, which is never given.
const ASSIGNABLE: [HouseholdMemberRole; 3] = [
    HouseholdMemberRole::SuperUser,
    HouseholdMemberRole::User,
    HouseholdMemberRole::Fledgling,
];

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

/// Start a neighborhood, invite another family to one, or answer an
/// invitation. Who a neighborhood lets in is its own rule.
pub fn represent_in_neighborhoods(actor: &Person) -> Verdict {
    founder_only(actor, "Only the family's founder can do this for the family in a neighborhood")
}

/// The house name and which apps are on.
pub fn edit_house_config(actor: &Person) -> Verdict {
    parent_only(actor, "Only a household admin may update the household config")
}

/// Where the family's phones find the box.
pub fn change_address(actor: &Person) -> Verdict {
    founder_only(actor, "Only the founder may change the family's address")
}

/// Let someone new join, whatever role they get.
pub fn approve_newcomer(actor: &Person) -> Verdict {
    parent_only(actor, "Only household admins may let someone join")
}

pub fn approve_newcomer_as(actor: &Person, role: HouseholdMemberRole) -> Verdict {
    approve_newcomer(actor)?;
    match role {
        HouseholdMemberRole::Founder => {
            Err(Refusal::forbidden("founder_fixed", "Cannot assign founder role"))
        }
        HouseholdMemberRole::SuperUser => {
            founder_only(actor, "Only the founder may let someone join as a super user")
        }
        HouseholdMemberRole::User | HouseholdMemberRole::Fledgling => Ok(()),
    }
}

/// Roles `actor` may give someone who is joining.
pub fn newcomer_roles(actor: &Person) -> Vec<HouseholdMemberRole> {
    ASSIGNABLE
        .into_iter()
        .filter(|role| super::allowed(approve_newcomer_as(actor, *role)))
        .collect()
}

// -- Chores -----------------------------------------------------------

/// Add a chore; confirm, reopen or delete one.
pub fn manage_chores(actor: &Person) -> Verdict {
    parent_only(actor, "Only a parent may manage chores")
}

pub fn mark_chore_done(actor: &MemberKey, assigned_to: &[u8]) -> Verdict {
    if actor.as_slice() == assigned_to {
        Ok(())
    } else {
        Err(Refusal::forbidden("not_assigned", "Only the person it's assigned to may mark a chore done"))
    }
}

// -- TV and library ---------------------------------------------------

/// Who holds the remote, as seen by the person asking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Remote {
    TvOff,
    Mine,
    Theirs,
}

/// Fledglings watch; they never hold the remote or change playback.
pub fn use_remote(actor: &Person) -> Verdict {
    if actor.role == HouseholdMemberRole::Fledgling {
        return Err(Refusal::forbidden("not_for_fledglings", "Fledgling members may not control the TV"));
    }
    Ok(())
}

/// Anyone else turns the TV on; once on, its holder or a parent.
pub fn control_tv(actor: &Person, remote: Remote) -> Verdict {
    use_remote(actor)?;
    match remote {
        Remote::TvOff | Remote::Mine => Ok(()),
        Remote::Theirs => parent_only(
            actor,
            "Only the remote holder or a parent may control the TV while it is on",
        ),
    }
}

/// Name someone else as the holder: the holder or a parent may.
pub fn hand_over_remote(actor: &Person, remote: Remote) -> Verdict {
    use_remote(actor)?;
    match remote {
        Remote::Mine => Ok(()),
        Remote::Theirs => {
            parent_only(actor, "Only the remote holder or a parent may pass the remote")
        }
        Remote::TvOff => {
            parent_only(actor, "Only a parent may turn the TV on for another member")
        }
    }
}

/// Only whoever added a library item may issue versions of it.
pub fn edit_watch_item(actor: &MemberKey, added_by: &[u8]) -> Verdict {
    if actor.as_slice() == added_by {
        Ok(())
    } else {
        Err(Refusal::forbidden("not_yours", "Only the person who added this may change it"))
    }
}

/// Deleting is a version too, and takes a parent.
pub fn delete_watch_item(actor: &Person, added_by: &[u8]) -> Verdict {
    parent_only(actor, "Only a parent may delete a watch item")?;
    edit_watch_item(&actor.key, added_by)
}

// -- One person about another -----------------------------------------

/// Your own backup key, or as the founder anyone's.
pub fn clear_backup_key(actor: &Person, target: &MemberKey) -> Verdict {
    if actor.key == *target {
        return Ok(());
    }
    founder_only(actor, "Only the founder may clear another member's backup key")
}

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
    ASSIGNABLE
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

/// Take a phone off anyone in the family, the founder's own other phones
/// included.
pub fn revoke_devices(actor: &Person, _target: &Person) -> Verdict {
    founder_only(actor, "Not the household founder")
}

/// The founder signs with `actor_phone` to take `phone` off someone. Not
/// the one in their hand: that would leave a family nobody can run.
pub fn revoke_phone(actor: &Person, actor_phone: &MemberKey, target: &Person, phone: &MemberKey) -> Verdict {
    revoke_devices(actor, target)?;
    if actor_phone == phone {
        return Err(Refusal::forbidden(
            "phone_in_hand",
            "This is the phone you are using. Take it off from another of your phones",
        ));
    }
    Ok(())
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
