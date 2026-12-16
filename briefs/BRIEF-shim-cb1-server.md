# BRIEF — Shim audit CB-1 server slice (hood ≠ home founder setup)

Repo: worktree `~/tw-wt-shimcb1`, branch `wt-shimcb1`, from `main` @ 2a61b35.
Theme: T1 / CB-1 (server only; no client changes).

## Rule

A neighborhood (hood) dataset holds **families**, not home-style `users` rows.
`POST /setup/founder` (`founder_setup`) must be refused on any dataset with
`is_neighborhood` — authority on a hood comes only from clan config, roster
replication, and member-household paths (`Store::hood_member_role`), never from
seeding a founder into the hood `users` table.

Retire `hood_seeded_founder_authorized` (the parallel auth path that treated a
hood `users` Founder row from `/setup/founder` as neighborhood authority).

## ROUTES

Parser paths from `rust/src/api.rs` `route()` (served on primary as given, or
under `/d/<hood>/` for extra datasets):

| Method(s) | Route | Change |
| --- | --- | --- |
| POST | `/setup/founder` | Refuse when dataset `is_neighborhood` |
| POST | `/sync/pair/approve` | Hood parent gate: `hood_member_role` only (no seeded-founder bypass) |
| (all TWREQUEST routes on hood) | e.g. `/messages/submit`, `/content/submit`, `/groups`, … | Membership step: `hood_family_member_authorized` only (no `hood_seeded_founder_authorized`) |

Hood founding/member routes unchanged in path table; tests that used hood
`/setup/founder` seeding switch to primary founder + `POST /neighborhood/found`:

| Method(s) | Route |
| --- | --- |
| POST | `/neighborhood/found` |
| POST | `/neighborhood/admit` |
| POST | `/neighborhood/accept` |
| GET | `/neighborhood/members` |
| GET | `/neighborhood/clan` |
| PUT | `/neighborhood/organizer` |

Full `route()` rows for setup and hood auth touched:

```
"/setup/founder" => Route::SetupFounder,
"/neighborhood/members" => Route::NeighborhoodMembers,
"/neighborhood/admit" => Route::NeighborhoodAdmit,
"/neighborhood/accept" => Route::NeighborhoodAccept,
"/neighborhood/found" => Route::NeighborhoodFound,
"/neighborhood/clan" => Route::NeighborhoodClan,
"/neighborhood/organizer" => Route::NeighborhoodOrganizer,
"/sync/pair/approve" => Route::SyncPairApprove,
```

## Verify

`cd rust && cargo test --lib` foreground with exact pass counts in report.