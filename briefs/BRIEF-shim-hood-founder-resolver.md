# BRIEF — Shim hood founder resolver (CB-8)

Repo: worktree `~/tw-wt-shimfounder`, branch `wt-shimfounder`, from `main` @ 2ccb672.
Theme: CB-8 — one hood founder resolver in `Store`; no client changes.

## Hierarchy fit

Neighborhood (hood) datasets hold **families** (`neighborhood_members`,
`neighborhood_family_rosters`, `clan_config`), not home-style per-person
authority in the hood `users` table. Request auth on a hood dataset is a
stack: TWREQUEST verification, then **membership** (family roster / founder
paths in `Store::hood_member_role`), then route handlers. Until replication
stages land consistently, three parallel “hood founder” definitions in
`api.rs` (`hood_neighborhood_founder`, `hood_seeded_founder_authorized`,
`hood_replicated_founder_authorized`) disagree with the neighborhood-founder
slice inside `Store::hood_member_role` — founders pass step 6 or enrolled on
one path and fail invite/admit/pair on another.

This change adds **`Store` as the single owner** of (1) the neighborhood
(clan) founder pubkey for a hood dataset and (2) bootstrap founder authority
(clan founder plus replicated household-founder roster attestation). `api.rs`
only locks the store and calls these methods; no second copy of roster-verify
or clan-json founder parsing in the API layer.

State touched: read-only resolution from existing hood tables and
`household_config.clan_config` JSON — no new tables or writers.

## Merge overlap (unmerged branches)

- **`wt-shimcb1` (0517df5):** Removes `hood_seeded_founder_authorized` and
  hood `/setup/founder`; keeps a **duplicate** `hood_replicated_founder_authorized`
  in `api.rs`. This branch centralizes replicated-founder in `Store` and keeps
  bootstrap until CB-1 merges; expect conflict in `api.rs` auth helpers and
  `validate_request_auth` step 6.
- **`wt-shimactor` (6e79c5c):** Hood feature actor paths in `api.rs` /
  `store.rs` around roster user registration. Overlap likely on
  `hood_member_role` and neighborhood handler auth; resolver methods should
  subsume actor-era founder checks without importing that branch.

## ROUTES

Parser paths from `rust/src/api.rs` `route()` whose hood founder checks
change (hood datasets: prefix `/d/<hood>/` on the wire):

Membership step 6 (`validate_request_auth_at_for_dataset` — bootstrap
founder via `Store::hood_bootstrap_founder_authorized`):

All TWREQUEST-signed routes; representative `route()` rows:

```
"/messages/submit" => Route::SubmitMessage,
"/content/submit" => Route::ContentSubmit,
"/lobby/presence" => Route::LobbyPresence,
"/lobby/signals" => Route::LobbySignals,
"/sync/pair/approve" => Route::SyncPairApprove,
"... (every path dispatched through validate_request_auth on hood datasets)"
```

Enrolled / parent gates using the same resolver:

```
"/sync/pair/approve" => Route::SyncPairApprove,
```

Neighborhood founder identity (`Store::hood_neighborhood_founder_pubkey`):

```
"/neighborhood/found" => Route::NeighborhoodFound,
"/neighborhood/admit" => Route::NeighborhoodAdmit,
"/neighborhood/invite" => Route::NeighborhoodInvite,
```

Bootstrap exempt (unchanged path table; handlers keep their own gates):

```
"/neighborhood/found" => Route::NeighborhoodFound,
"/neighborhood/accept" => Route::NeighborhoodAccept,
```

## Verify

`cd rust && cargo test --lib` foreground with exact pass counts in report.