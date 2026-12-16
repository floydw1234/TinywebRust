# BRIEF — Shim audit CB-3 (home store per hood membership graph)

Repo: worktree `~/tw-wt-shimhomestore`, branch `wt-shimhomestore`, from `main` @ 2ccb672.
Theme: CB-3 server slice (no client changes).

## Hierarchy and ownership

- **Primary dataset** (`DatasetRouter::primary`): the box’s household home store; owns
  `users`, devices, monitoring, visibility, and household config for that family only.
- **Neighborhood (hood) datasets** (`/d/<name>/`): shared space; own clan config,
  `neighborhood_members`, family rosters, guest visits, and hood mesh peers — never home
  `users` as authority.
- **Membership graph** (hood store): `neighborhood_members` + verified
  `neighborhood_family_rosters` map each member pubkey → `household_founder_pubkey`.
- **New box-local index** `HoodHomeStores`: maps `household_founder_pubkey` → that
  household’s home `Store` (+ scanner) for families this physical box actually hosts
  (today: the primary; extensible for additional home datasets). Hood `ApiState` holds
  this index instead of a single `home_store` aliasing primary for every hood.
- **Rule**: hood handlers resolve home through
  `hood_store.hood_household_founder_for_member(sender)` → `HoodHomeStores::get(founder)`.
  No silent fallback to primary when the graph names a different household. If this box
  does not host that family’s home, the operation is a no-op (carry-over) or uses hood-only
  paths (remote families).

Overlap: does not depend on unmerged `wt-shimactor` or `wt-shimcb1`. Touches the same
`ApiState` home-carry fields and `lib.rs` router wiring those branches also touch; this
branch only replaces single-primary wiring with the membership-index model.

## ROUTES

Parser paths from `rust/src/api.rs` `route()` for every route this slice touches
(served at root on primary, or under `/d/<hood>/` on hood datasets):

```
"/messages/submit" => Route::SubmitMessage,
"/content/submit" => Route::ContentSubmit,
"/sync/roster" => Route::SyncRoster,
"/neighborhood/found" => Route::NeighborhoodFound,
"/neighborhood/admit" => Route::NeighborhoodAdmit,
"/neighborhood/accept" => Route::NeighborhoodAccept,
"/neighborhood/remove" => Route::NeighborhoodRemove,
"/neighborhood/withdraw" => Route::NeighborhoodWithdraw,
"/neighborhood/visit/admit" => Route::NeighborhoodVisitAdmit,
"/neighborhood/visit/deny" => Route::NeighborhoodVisitDeny,
"/neighborhood/visit/revoke" => Route::NeighborhoodVisitRevoke,
```

## Verify

`cd rust && cargo test --lib` foreground with exact pass counts in report.