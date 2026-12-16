# Brief: converge the presence-challenge mint admin check onto its one owner (hoodadmin)

Evidence: ~/worker-logs/review-hoodpresence-report.md note 1 (Dec 16,
2026). `handle_enroll_presence_challenge` (rust/src/api.rs:5916)
hand-rolls the admin-standing rule — hood: `hood_member_role ==
Founder`; home: `member_is_admin` — instead of calling the
dataset-aware owner `Store::is_parent_class_member`
(rust/src/store.rs:2289). The review proved the hand-roll equivalent
today, so this is a convergence, not a behavior change: one owner for
admin standing, no copy-pasted rule left in the handler.

## Hierarchy fit / ownership

Admin standing (parent-class membership) is owned by
`Store::is_parent_class_member` in the store layer: home datasets
answer `is_household_parent` (rust/src/store.rs:12692, which delegates
to `member_is_admin`); hood datasets answer
`hood_member_role(...)` filtered by `HouseholdMemberRole::is_admin()`
(Founder|SuperUser, rust/src/store.rs:1221). Hood membership itself
stays owned by `hood_member_role` over member rows, clan config, and
verified roster copies (rust/src/store.rs:5073); device trust stays
owned by `device_is_trusted` over the addressed store's `devices`
table. API handlers read standing through the store owner; they never
reconstruct the dataset branch. Precedent already on the owner:
house-announcement posting (rust/src/api.rs:8890) and
rust/src/intercom.rs:286.

Equivalence (why no behavior changes):

- Home: `is_household_parent` is literally `member_is_admin`
  (rust/src/store.rs:12692-12693), and the owner's home branch is
  `is_household_parent`. Identical.
- Hood: `hood_member_role` only ever returns `Founder`, `User`, or
  `None` (return sites rust/src/store.rs:5089, 5097, 5101, 5128,
  5140-5144, 5146 — never `SuperUser`/`Fledgling`), so the owner's
  `is_admin()` filter intersects to Founder-only, exactly the
  hand-rolled `role == Some(Founder)`.
- Branch-key coupling: the hand-roll keys on `state.is_neighborhood`;
  the owner keys on the store's `dataset_kind`.
  `ApiState::with_neighborhood(true)` sets both together
  (rust/src/api.rs:1588-1596), every hood state is built that way,
  and the home default kind is `Home` — so the keys agree wherever
  the handler runs.
- Errors: both old branches already mapped a store error to
  `500 "Store error"` (plus a reject log line). The owner call keeps
  that shape; only the hood-branch log wording unifies into the
  home wording. HTTP behavior is unchanged.

## Change

1. `handle_enroll_presence_challenge`: replace the
   `is_neighborhood` hand-roll (rust/src/api.rs:5938-5960) with one
   `store.is_parent_class_member(&requester)` call, keeping the
   existing 401 (auth step) / 403 admin / 403 no-trusted-device /
   500 store-error mapping untouched. The trusted-device step after
   it is a different owner and stays as is.
2. Identical twin, same commit: the non-bootstrap branch of
   `handle_sync_pair_approve` (rust/src/api.rs:10434-10440) is the
   same hand-roll of the same rule (hood Founder-only / home
   `is_household_parent`) and converges the same way. The
   hood-pair-bootstrap branch above it is a different gate (local
   home-founder authorization) and is not touched.

Named, deliberately NOT touched:

- `handle_neighborhood_organizer_put` (rust/src/api.rs:15058-15074):
  founder-only on BOTH datasets (home side is
  `member_role_get == Founder`, stricter than parent-class).
  Routing it through the owner would admit home SuperUsers/helpers
  — a behavior change under a different rule. Needs its own brief
  if ever.
- Home-only admin checks with no hood branch (`member_is_admin` /
  `is_household_parent` alone: enroll-approve approver at
  rust/src/api.rs:6230, watch delete 9725, pair deny 10495,
  remote-invite get 14986, family visibility 15393/15512,
  monitoring 15606, parent-links 13964/14054, household config
  15919): on a hood dataset these read the `users` table, which has
  no hood rows, so they deny everyone today. Converging them would
  start admitting hood founders — a behavior change, not this
  cleanup. Named here so the scope limit is explicit, not silent.

## ROUTES

The presence-challenge mint route as it stands in this worktree's
rust/src/api.rs (each block a contiguous, byte-verbatim excerpt;
line numbers at base 02c1cff):

Route enum (lines 943-946):

```rust
    /// `POST /enroll/presence-challenge` — signed parent-minted
    /// single-use Bluetooth presence challenge for a pending
    /// enrollment.
    EnrollPresenceChallenge,
```

Path parse (lines 1158-1164):

```rust
        "/enroll/begin" => Route::EnrollBegin,
        "/enroll/approve" => Route::EnrollApprove,
        "/enroll/status" => Route::EnrollStatus,
        "/enroll/pending" => Route::EnrollPending,
        "/enroll/presence-challenge" => Route::EnrollPresenceChallenge,
        "/enroll/backup-approve" => Route::EnrollBackupApprove,
        "/enroll/remote-invite" => Route::EnrollRemoteInvite,
```

Allowed methods (lines 1320-1325):

```rust
        "/messages/submit" | "/gossip/message" | "/location/update" | "/enroll/begin"
        | "/enroll/approve" | "/enroll/presence-challenge" | "/enroll/backup-approve"
        | "/setup/founder" | "/devices/revoke"
        | "/content/submit" | "/push/register" | "/push/unregister" => {
            "POST, OPTIONS"
        }
```

Dispatch (lines 4334-4337):

```rust
        Route::EnrollPresenceChallenge => match request.method.as_str() {
            "POST" => handle_enroll_presence_challenge(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
```

`POST /enroll/presence-challenge` only; every other method is 405.
This change does not alter routes, methods, bodies, or status codes.

## NO SHORTCUTS (William, Dec 16, 2026)
No special cases fitted to one setup, no cross-scope state borrowed because it
is nearby, no second writer or second format for a record, no silent fallback
masking a broken path, no copy-pasted rule where one owner belongs. If the only
way to make it work is a shortcut, the model is wrong — fix the model and say
so in the report.

This change removes a copy-pasted rule; it adds no special case, no
fallback, and no second path. If the owner call cannot replace the
hand-roll without a behavior delta, the equivalence above is wrong
and the change must not land as-is.

## Proof

- Baseline at 02c1cff in this worktree (before the change): full
  `cargo test` in rust/ — lib 635 passed, 0 failed, 2 ignored;
  tinyweb bin 0; tinyweb-relay 9 passed; doc-tests 0.
- After the change: full `cargo test` green with exact tallies
  reported, plus the focused presence tests
  (`cargo test presence`) and hood tests. The existing home mint
  tests and pair-approve tests pin the unchanged HTTP behavior; they
  must pass unmodified.
- No existing test on this base pins hood Founder-only minting (the
  replicated-founder mint test lives on the unmerged
  wt-hoodpresence branch) and none pins the owner directly, so add
  one store-layer test at the owning layer
  (`Store::is_parent_class_member`: hood Founder admitted, hood
  ordinary member and stranger refused, home admin admitted, home
  user refused).
- Commit on wt-hoodadmin only. Do NOT merge, do NOT deploy.
  Report: ~/worker-logs/hoodadmin-converge-report.md, then touch
  /tmp/hoodadmin-converge.done.
