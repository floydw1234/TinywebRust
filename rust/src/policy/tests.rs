use super::family::{assignable_roles, set_role, Person};
use super::*;
use crate::family::tables::MembershipKind as Kind;
use crate::family::tables::HouseholdMemberRole as Role;

fn person(n: u8, role: Role, kind: Kind) -> Person {
    Person { key: [n; 32], role, kind }
}

#[test]
fn only_the_founder_decides_who_is_a_helper() {
    let founder = person(1, Role::Founder, Kind::Resident);
    let parent = person(2, Role::SuperUser, Kind::Resident);
    let kid = person(3, Role::User, Kind::Resident);
    assert!(allowed(set_role(&founder, &kid, Role::User, Kind::Helper)));
    let refusal = set_role(&parent, &kid, Role::User, Kind::Helper).unwrap_err();
    assert_eq!(refusal.code, "founder_only");
}

#[test]
fn a_helper_is_offered_no_fledgling_role() {
    let founder = person(1, Role::Founder, Kind::Resident);
    let helper = person(2, Role::User, Kind::Helper);
    assert_eq!(assignable_roles(&founder, &helper), [Role::SuperUser, Role::User]);
    assert_eq!(set_role(&founder, &helper, Role::Fledgling, Kind::Helper).unwrap_err().status, 400);
    // Made a resident in the same step, they can be one.
    assert!(allowed(set_role(&founder, &helper, Role::Fledgling, Kind::Resident)));
}

#[test]
fn nobody_outside_a_family_founder_announces_to_the_neighborhood() {
    for (role, may) in [
        (Some(Role::Founder), true),
        (Some(Role::SuperUser), false),
        (Some(Role::User), false),
        (None, false),
    ] {
        assert_eq!(allowed(neighborhood::post_announcement(role)), may, "{role:?}");
    }
}
