# BRIEF — one completeness gate for a neighborhood join (step 1 of 5)

Plan: model-comms `claude/2026-12-22-hood-join-architecture-plan.md`,
approved by William Dec 22, 2026. Branch: `wt-hoodgate`.

## Problem

"Is this join complete?" was answered by whichever handler ran last.
`neighborhood_member_accept` made a row `active` without looking at either
signature, and relied on every caller having checked them. It also only
worked after an admission, so the order of the two approvals was built in.

## Change

- `Store::neighborhood_member_try_complete` is the one rule: a `pending` row
  whose admission and acceptance both verify, for the same household, name
  and neighborhood, becomes `active`. Otherwise it says which is missing.
- `neighborhood_member_admit` and `neighborhood_member_accept` only record.
  Either may come first.
- Admitting a household whose membership ended clears its old acceptance;
  admitting one that is still pending keeps it.
- The admit, accept and both founding paths record, then ask the gate.
- Roster sync still merges rows completed on another box, after verifying
  both signatures.

No schema change, no wire change, no app change. `POST /neighborhood/accept`
without an admission still answers 404; that is step 2.

## Done when

- Admit-then-accept and accept-then-admit end in the same active row.
- The gate is the only local write of `status='active'`.
- A pending admission written by the previous build, in a version 3 database
  file, completes after reopening.
- `cargo test --manifest-path rust/Cargo.toml` passes.
