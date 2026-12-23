# BRIEF — approvals sign keys, not names

Decided by William, Dec 22, 2026, as its own change after the five join steps.
Branch: `wt-hoodkeys` here, `wt-hoodkeys-ios`, `wt-hoodkeys-android`.
**All three ship together**: a box and a phone on different sides of this
refuse each other's signatures.

## Change

`neighborhood_admit_digest` and `neighborhood_accept_digest` no longer include
the household name. A family is its founder's key. A member is called what the
family called itself when it accepted; an admission under another name no
longer blocks the join.

Names are therefore not proven by a signature. Roster sync keeps the name a
box already holds for a member, so a neighbor's box cannot rename another
family there. A box seeing a member for the first time takes the name it is
given.

## What it does to existing neighborhoods

Member rows signed before this do not verify, so boxes refuse them in sync.
Existing neighborhoods must be founded again (pre-release: accepted).

## Done when

The digests match the pinned values in `identity.rs` and in both apps, and the
suites pass.
