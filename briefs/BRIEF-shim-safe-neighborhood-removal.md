# BRIEF — Shim safe neighborhood removal (server slice)

Repo: worktree `~/tw-wt-shimsaferemoval`, branch `wt-shimsaferemoval`, from `main` @ 35e7f9f.
Backlog: `shim-safe-neighborhood-removal`. Shim audit file
`~/workspace/tinywebrust/shim-audit-2026-12-15.md` was not present on this box.

## Hierarchy and ownership

- **Hood dataset (`Store`)** owns `neighborhood_members`, `neighborhood_family_rosters`,
  guest visits, hood mesh peers, and any legacy hood `users` rows left from founding
  registration. Roster + membership graph is the authority for hood auth; legacy hood
  `users` must not outlive a removed household.
- **API (`api.rs`)** owns signature verification, HTTP shape, router retirement
  (`DatasetRouter::retire_neighborhood_dataset`), and peer unpair on founder-initiated
  remove. It must not scatter tombstone + roster + user cleanup across handlers.
- **`Store::neighborhood_household_remove_safe`** is the single writer for ending one
  member household on this hood copy: tombstone the member row, drop the family roster,
  close visits, and **delete** legacy hood `users` rows for that household’s roster
  members (never `UPDATE` role/`membership_kind`/`is_active` in place — that is a
  forbidden kind mutation on a user record). The only household key is **hood id** =
  `household_founder_pubkey` (32-byte id; same as `household_id` hex in founding JSON).
  Tombstone fields (`status`, `removed_at`, `removed_signature`) travel with the verified
  remove/withdraw call; the store API does not take a parallel neighborhood-founder id
  or other scopes.

Overlap: does not depend on unmerged `wt-shimhomestore` / `wt-shimactor`. Touches the
same remove/withdraw and roster-sync paths as `hood-removal-purge` (already on main);
this slice replaces multi-call store shims with the one safe removal gate.

## ROUTES

Parser paths from `rust/src/api.rs` `route()` (hood datasets: wire path
`/d/<dataset>/…`; inner path below). Sync replication hooks the same member rows via
`/sync/roster` on hood datasets.

```
"/neighborhood/remove" => Route::NeighborhoodRemove,
"/neighborhood/withdraw" => Route::NeighborhoodWithdraw,
"/sync/roster" => Route::SyncRoster,
```

## Verify

`cd rust && cargo test --lib` foreground with exact pass counts in report.