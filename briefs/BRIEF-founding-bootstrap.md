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
