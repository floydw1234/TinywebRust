# Brief: neighborhoods founded before the hoodpubkey fix still have no hood users — register from the roster at load

## Gap (found live Dec 16, 2026, on William's dev hood after deploying wt-hoodpubkey)

wt-hoodpubkey made founding/joining register the family's members as hood
`users` (hex text) and added a load-time heal for BLOB pubkeys. But a
neighborhood founded BEFORE that fix has a roster
(`neighborhood_family_rosters`, the membership source of truth) and NO users
rows at all — nothing at load time derives the users from the roster, so
`user_exists`-gated hood features (watch.rs:208, groupcalls.rs:268, content
ingest) still refuse the founder with "member is not registered". Verified on
the live dev box after the deploy: hood users count = 0, roster = 1 household
with the founder's pubkey packed in member_pubkeys.

## Fix

At hood dataset load (the same init path that already runs
`heal_blob_pubkeys` — Store::init_schema or the dataset-open path it feeds),
derive hood users from `neighborhood_family_rosters`: for every roster row,
register each pubkey in `member_pubkeys` via the same
`user_register_with_role` the founding path uses (hex text, idempotent
ON CONFLICT DO NOTHING). Roles/display names: household founder pubkey gets
Founder; copy name/role from this box's primary roster when the member is
known there; otherwise a sensible default (the household name stands in, as
the founding path already does).

This keeps ONE writer for hood users (user_register_with_role) with the roster
as the source of truth — no second format, no second registration path with
different columns. Do NOT special-case any household or pubkey.

## Tests

- Seed a hood store with a roster-only founding (roster row present, users
  empty), run the load path, assert user_exists(founder) is true and a
  user_exists-gated actor check passes.
- Idempotence: a second load changes nothing (row count stable).
- A primary (non-hood) dataset load is unaffected (no roster table / no-op).

Full lib suite green.

## ROUTES

No routes change. Load-time derivation only.

## Paradigm note (William, Dec 16, 2026 — no shortcuts)

The roster owns hood membership; hood users are a derived registration the
feature gates read. Deriving them at load from the roster is the model fix —
not a data patch for one box.
