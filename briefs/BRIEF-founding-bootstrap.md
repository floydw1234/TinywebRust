# BRIEF — Founding bootstrap (hood dataset user_exists exemption)

Repo: ~/TinywebRust (work in worktree wt-foundboot from main).
Backlog item: founding bootstrap bug (diagnosed Dec 14, 2026).

## The problem

`src/api.rs` request auth (`validate_request_auth_at`, step 6) rejects
any caller whose key is not a registered user IN THE TARGET DATASET
(`store.user_exists`). The founding routes live on the hood dataset,
which is empty on a fresh box, so `POST /d/hood/neighborhood/found`
always fails with `User not registered` before its handler runs —
nobody can ever found. The existing tests and lab proof masked this
by seeding the founder into the hood store with `/setup/founder`
before founding.

The handlers carry their own authorization, so these two routes must
bootstrap:

- found: signed primary-dataset founder proof (clan founding
  signature + admit/accept self-admission pair) + household checks
  (`household_id` must equal the founder's household id).
- accept: caller must equal the pending admission's household
  founder pubkey (accept signature over the pending admission).

## ROUTES (route gate)

- `POST /neighborhood/found` — bootstrap-exempt from the dataset
  `user_exists` request-auth step; handler proofs are the
  authorization. Served as `POST /d/hood/neighborhood/found` through
  the `DatasetRouter`.
- `POST /neighborhood/accept` — bootstrap-exempt from the dataset
  `user_exists` request-auth step; handler proofs are the
  authorization. Served as `POST /d/hood/neighborhood/accept` through
  the `DatasetRouter`.

All other hood routes stay member-gated. Signature, digest, and
replay checks stay intact for the two bootstrap routes.

## Build

1. In the request-auth path, exempt ONLY `Route::NeighborhoodFound`
   and `Route::NeighborhoodAccept` from the `user_exists` step (keep
   signature/digest/replay checks intact for them).
2. On successful found, register the founding household founder as a
   user in the hood dataset store; on successful accept, register the
   accepting household founder likewise — so their subsequent
   admit/remove/clan/members calls pass normal auth.

## Investigate and REPORT (do not invent a fix)

How do ordinary members of a member household become registered
users of the hood dataset in the new flow (words redeem -> clan
payload import)? If no path exists, say so plainly in the report as
a follow-up gap.

## Proof bar

Tests MUST go through the full HTTP request path the way main builds
the router (fresh temp stores; founder key registered ONLY in the
primary dataset):

- found succeeds on an empty hood dataset;
- a second household can then be admitted and accept;
- both founders can call GET clan/members afterwards;
- an unregistered key with a bad founder proof still fails found;
- an unregistered key still gets `UserNotRegistered` on a
  non-bootstrap route.

Full cargo test suite green with exact counts.

## Report

Write `~/worker-logs/founding-bootstrap-report.md` with changes, test
counts, and the member-registration finding.

## REWORK — Williams membership model (Dec 14, 2026)

Williams rule: there are NO neighborhood users. A neighborhood
holds FAMILIES; each family has a home there (its household record
plus its member roster, attested by its own box/founder). People
use the neighborhood as members of their family, with their family
identity.

This supersedes Build item 2 and the "member-registration"
investigation above (that question is now answered by design:
ordinary members are never registered in the hood — they are on
their family's roster there):

1. Keep the bootstrap exemption for `POST /neighborhood/found`
   and `POST /neighborhood/accept` from the dataset `user_exists`
   step (handler proofs authorize as above).
2. REMOVE the register-founder-as-user writes on found/accept.
   Instead, on found and on accept, record the family's HOME in
   the hood dataset: the household row (already in
   `neighborhood_members`) PLUS the family's member roster — the
   member pubkeys of that household from its primary dataset —
   stored as a founder-signed roster record in the hood store.
3. Hood route auth: for neighborhood (hood dataset) routes,
   replace the per-person `user_exists` requirement with FAMILY
   MEMBERSHIP: the caller is authorized if their key is a member
   household's founder or appears in a member family's stored
   roster. Non-hood datasets keep `user_exists` exactly as today.
4. Roster updates: a household founder can push a refreshed
   signed roster for their own family (small route or reuse an
   existing signed-record path — pick the simplest consistent
   mechanism and document it in the report).
5. Tests through the full HTTP request path (router built as
   main builds it; fresh temp stores): founding founder AND an
   ordinary member of the founding family can call hood routes
   after founding; a member of a non-member family is rejected;
   after admit+accept, the second family's ordinary member can
   call hood routes; an unrelated key is rejected everywhere;
   non-hood dataset auth unchanged. Full cargo suite green with
   exact counts.
6. Report to `~/worker-logs/foundboot-rework-report.md`:
   mechanism chosen for roster storage/update, test counts,
   remaining gaps.
