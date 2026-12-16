# Brief: neighborhood founding writes member pubkeys in the wrong storage format

## Live failure (Dec 15, 2026, William's founding test — the reason for this brief)

William founded a neighborhood on the dev box. The founding succeeded (clan_config
written), but every neighborhood feature then rejected him with "member is not
registered" (watch/events/reactions/group-calls actor checks), and content fetches
for his own device were refused.

Verified on the live dev box:
- Primary dataset: `SELECT typeof(pubkey) FROM users` = **text** (hex).
- Hood dataset: `SELECT typeof(pubkey) FROM users` = **blob** (raw bytes).
- `Store::user_exists` (store.rs ~11991) binds the **hex text** encoding, so a
  blob-typed row is invisible to it even though the row exists.

## Root cause to find and fix

One or more user-insert paths used by neighborhood founding/admission bind the
raw pubkey bytes instead of the hex text the rest of the store uses. Audit every
`INSERT INTO users` in store.rs (lines ~5349, ~7021, ~7127, ~11949 at c6a9a27)
and every other founding-written row (devices, neighborhood_members,
neighborhood_family_rosters — check the pubkey columns the founding/join paths
write there too) for the same class of mismatch.

## Fix requirements

1. Founding/join writes must store pubkeys exactly the way primary registration
   does (hex text in users.pubkey; match each table's established convention —
   note devices.device_pubkey is blob in the primary dataset, so follow each
   table's own primary-dataset convention, do not invent a new one).
2. Heal existing data: when a neighborhood dataset is loaded/opened, rewrite any
   blob-typed users.pubkey (and any other founding-written pubkey column found
   mismatched in requirement 1's audit) to the correct form. William's
   just-founded dev hood must come right on the next deploy with no manual SQL.
   The heal must be idempotent and must not touch correctly-typed rows.
3. Regression tests: an in-process founding (the existing founding test harness)
   followed by `user_exists(founder) == true` AND one user_exists-gated feature
   call (e.g. a watch or events actor check) passing against the founded hood
   store; plus a heal test that seeds a blob-typed row and verifies the rewrite.
4. Full lib test suite green.

## ROUTES

No routes change. The founding route (POST /neighborhoods/create, found mode)
and the user_exists-gated feature routes keep their shapes; only the storage
format of founding-written rows and a load-time heal change.

## Out of scope

The app-side habit of calling house-only routes (GET /household/devices)
against the neighborhood dataset is a separate app bug, not this brief.
