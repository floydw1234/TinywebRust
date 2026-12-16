# BRIEF — mainfix a71e55d (merge-resolution repair only)

Branch: `wt-mainfix` from `main` @ a71e55d ("merge wt-shimactor (review
MERGE-WITH-NOTES Dec 16)"). `main` does not compile:
`cargo check -p tinyweb --lib` fails with `unexpected closing delimiter`
at `rust/src/api.rs:1890` (function starting at line 1845).

This is a **merge-resolution repair only — no new behavior**. It
reconstructs the intended merged form of one function region from both
merge parents (`git show` of each parent), so neither side's logic is
dropped. Nothing is stubbed, deleted to make it compile, or re-routed.

## Hierarchy and ownership

- **Dataset (`Store`, `rust/src/store.rs`)** owns membership facts and
  the single actor gate **`Store::check_actor`** (parameterized by
  `DatasetKind`: `users` on home datasets, neighborhood roster +
  `neighborhood_members` on hood datasets; device trust from the local
  `devices` table). The merged `store.rs` already carries the
  wt-shimactor (b1e8a4a) form of `check_actor` verbatim and is **not
  touched** by this repair. The repaired handlers feed the roster that
  the hood branch of `check_actor` (`hood_family_member_authorized`)
  consults; under the Dec 16 amendment (`briefs/BRIEF-shim-actor-gate.md`)
  hood membership is roster plus `neighborhood_members` only — no hood
  `users` rows are written by the repaired code.
- **`rust/src/api.rs` handlers** own ingest sequencing:
  found/accept record the family's initial roster;
  `POST /neighborhood/roster` pushes refreshes. `record_family_home`
  owns the hood-store roster record (staleness check, set,
  founder-ensure) and the device-replication trigger for one family.
- **Box-local home carry** is owned by `HoodHomeStores`
  (`rust/src/hood_homes.rs`): household founder pubkey → that family's
  home `Store`, held on `ApiState.hood_homes`. Prior main (03b7763,
  wt-shimhomestore) deleted the single `ApiState.home_store` field;
  every home resolution goes through `hood_homes.get(founder)`, with
  no silent fallback to the primary dataset when the membership graph
  names a different household (no hosted home ⇒ no-op carry-over).
- **Repair fit**: no new state, field, fallback, or second writer.
  The repair only (a) removes the leftover closing brace of the
  hood-users block that wt-shimactor deliberately deleted, and
  (b) resolves the family's home store in the new
  `replicate_hood_family_devices_from_home` through the owning
  `hood_homes` index, per the 03b7763 conversion pattern already used
  by the sibling lines of the same merged function.

## What the bad resolution (a71e55d) did — per parent

Parents: first parent 03b7763 (prior main, wt-shimhomestore merged),
second parent b1e8a4a (wt-shimactor tip); merge base 2ccb672.

`record_family_home`:
- Kept, correctly: b1e8a4a's doc paragraph ("No hood `users` rows"),
  top-level founder-ensure `members`, staleness return, roster set,
  and the `replicate_hood_family_devices_from_home` call; and
  03b7763's `None`-branch roster read (`state.hood_homes.get(...)` +
  `member_role_founders_pubkey()`).
- **Duplicated/leftover**: the closing brace of the deleted
  hood-users registration block (`{ names…; store.user_register_with_role(…) }`,
  present in base and 03b7763, deleted in b1e8a4a) survived at
  line 1880 while its body was dropped — the parse error at 1890.
  Dropping that block's body is correct (the Dec 16 amendment
  supersedes 03b7763's hood_homes-adapted copy); only its brace is
  debris.
- **Dropped**: 03b7763's home-resolution conversion for the new
  device-replication helper (below).

`replicate_hood_family_devices_from_home` (new in b1e8a4a, extracted
from the inline block in 6e79c5c):
- Taken verbatim from b1e8a4a, including `&state.home_store`.
  03b7763 deleted that `ApiState` field, so as merged the helper
  references a field that does not exist (latent compile error behind
  the parse error) and, in model terms, would resolve a single
  primary alias instead of the founder-keyed index. Its doc comment's
  "`home_store` carry" wording is the same stale reference.
- Intended merged form: b1e8a4a's logic (home-is-family guard +
  `replicate_member_devices_from` per member) with the home store
  acquired via `state.hood_homes.get(household_founder)`, matching
  the conversion 03b7763 applied at every other call site and the
  already-merged `None` branch of `record_family_home` itself.

## ROUTES

Parser paths from `rust/src/api.rs` `route()` for every route whose
handler lives in or calls the repaired region (`record_family_home` /
`replicate_hood_family_devices_from_home`):

```
"/neighborhood/accept" => Route::NeighborhoodAccept,
"/neighborhood/found" => Route::NeighborhoodFound,
"/neighborhood/roster" => Route::NeighborhoodRoster,
```

(`POST` only, per `handle_request` dispatch. `handle_neighborhood_found`
calls `record_family_home` twice — idempotent re-found and fresh found;
`handle_neighborhood_accept` calls it once on accepted membership;
`handle_neighborhood_roster` calls `replicate_hood_family_devices_from_home`
directly after a successful roster set.)

One further caller is not a `route()` variant: `POST /neighborhoods/create`
is matched by literal path in the dataset-router pre-dispatch
(`request.path == "/neighborhoods/create"`) and its found-create branch
(`handle_neighborhood_found_create`) calls `record_family_home`.

## Verify

Foreground only, from `rust/`:

- `cargo test -p tinyweb --lib` — exact pass/fail counts in the report
  (expect ~590+ pass).
- `cargo build -p tinyweb` — must succeed.

Commit on `wt-mainfix` only; no merges.
