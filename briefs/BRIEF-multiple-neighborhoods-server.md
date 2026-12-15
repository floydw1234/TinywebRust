# BRIEF — Multiple neighborhoods per family (server slice)

Repo: ~/TinywebRust (work in worktree `~/wt-multineighborhood`, branch
`wt-multineighborhood`, from `main`).
Spec of record: `~/workspace/tinywebrust/multiple-neighborhoods.md`
(task text; the file was not present on this box at start — this brief
records the settled rules from the task so the slice is reviewable
without it).

## Settled rules (do not relitigate)

- Neighborhoods belong to families, not people. There are no
  neighborhood users: a neighborhood holds family homes plus
  founder-signed rosters (shipped in the founding-bootstrap and
  roster-replication slices, already on `main`).
- The hood dataset is structural (always-on): every box serves
  `hood` out of the box with no env vars (hood-structural slice).
- Today a box serves ONE neighborhood dataset (`hood`). This slice
  makes the box create a neighborhood dataset ON DEMAND when a
  family founds or joins another neighborhood, so one family can
  be in several neighborhoods at once.

## The problem

`handle_neighborhood_found` writes one `clan_config` into the hood
store and refuses a second founding there with
`409 Neighborhood is already founded`. `lib.rs run()` only opens
the datasets named at startup (`config.datasets`, seeded from
`TINYWEB_DATASETS` plus the structural `hood`), and
`api::DatasetRouter` is a fixed list built once at startup. There
is no way to found a second neighborhood on a box, no way for a
restart to learn about one created at runtime, and no way for a
joining family to get a local dataset for a replicated copy.

## ROUTES (route gate — copied from the box parser)

Existing neighborhood routes are parsed in `rust/src/api.rs`
`route()` / `allowed_methods_for()` / `handle_request` dispatch.
They are already dataset-scoped: the `DatasetRouter` strips the
`/d/<dataset>` prefix and the inner path below is what `route()`
sees. After this slice every row is addressed per-neighborhood as
`/d/<dataset>/neighborhood/*` with `<dataset>` = `hood` or a
created `hood-<id>`; no inner path, method, or field name changes.

| Method(s) | Route (inner path, as in `route()`) | Served as |
| --- | --- | --- |
| POST | `/neighborhood/found` (`Route::NeighborhoodFound`) | `POST /d/<dataset>/neighborhood/found` |
| POST | `/neighborhood/admit` (`Route::NeighborhoodAdmit`) | `POST /d/<dataset>/neighborhood/admit` |
| POST | `/neighborhood/accept` (`Route::NeighborhoodAccept`) | `POST /d/<dataset>/neighborhood/accept` |
| POST | `/neighborhood/remove` (`Route::NeighborhoodRemove`) | `POST /d/<dataset>/neighborhood/remove` |
| POST | `/neighborhood/withdraw` (`Route::NeighborhoodWithdraw`) | `POST /d/<dataset>/neighborhood/withdraw` |
| POST | `/neighborhood/decline` (`Route::NeighborhoodDecline`) | `POST /d/<dataset>/neighborhood/decline` |
| GET | `/neighborhood/clan` (`Route::NeighborhoodClan`) | `GET /d/<dataset>/neighborhood/clan` |
| GET | `/neighborhood/members` (`Route::NeighborhoodMembers`) | `GET /d/<dataset>/neighborhood/members` |
| POST | `/neighborhood/roster` (`Route::NeighborhoodRoster`) | `POST /d/<dataset>/neighborhood/roster` |
| GET, PUT | `/neighborhood/organizer` (`Route::NeighborhoodOrganizer`) | `GET, PUT /d/<dataset>/neighborhood/organizer` |
| POST | `/neighborhood/invite` (`Route::NeighborhoodInvite`, primary only; refused on a neighborhood dataset by `frontdoor_refuse_neighborhood`) | `POST /neighborhood/invite` |

Field names are exactly the handlers' current ones (no new names
invented for these rows):

- `found`: `neighborhood_name`, `household_id`,
  `founding_household_name`, `founded_at`, `signature`,
  `admit_signature`, `accept_signature`, optional
  `family_roster` (`member_pubkeys`, `updated_at`, `signature`).
- `admit`: `neighborhood_founder_pubkey`,
  `household_founder_pubkey`, `household_name`, `admitted_at`,
  `admit_signature`, optional `organizer_pubkey`, `remote`.
- `accept`: `neighborhood_founder_pubkey`,
  `household_founder_pubkey`, `household_name`, `accepted_at`,
  `accept_signature`, optional `family_roster`, `remote`.
- `remove` / `withdraw`: `neighborhood_founder_pubkey`,
  `household_founder_pubkey`, `removed_at`, `signature`
  (see `neighborhood_remove_body`).
- `decline`: `invite_id`, `neighborhood_founder_pubkey`,
  `household_founder_pubkey`, `declined_at`, `signature`.
- `roster`: `household_founder_pubkey`, `family_roster`
  (`member_pubkeys`, `updated_at`, `signature`).
- `members` / `clan`: no body; TWREQUEST auth, family membership
  on a neighborhood dataset (`hood_family_member_authorized`).

### New creation / bootstrap route (this slice)

| Method | Route | Auth |
| --- | --- | --- |
| POST | `/neighborhoods/create` (node-level, answered by `DatasetRouter` before dataset dispatch, like `GET /datasets`) | TWREQUEST by the primary dataset's founder + the same founder proof as `found` (see below) |

Two modes, one route, distinguished by the body:

1. **Found mode** (default): body is exactly the `found` body
   above (`neighborhood_name`, `household_id`,
   `founding_household_name`, `founded_at`, `signature`,
   `admit_signature`, `accept_signature`, optional
   `family_roster`). The server verifies the clan-founding,
   admit, and accept signatures exactly as
   `handle_neighborhood_found` does, allocates the dataset (see
   naming below), creates and registers it, then founds the
   neighborhood inside it (clan-config + founding member row +
   family home roster) atomically. Reply `200`:
   `{neighborhood_dataset, dataset, clan_config, member}` where
   `clan_config` / `member` are the existing
   `clan_config_json` / `neighborhood_member_json` shapes and
   `neighborhood_dataset` is the field name the founding invite
   already carries. Idempotent for the same founding proof: a
   replayed identical founding returns the existing dataset.
2. **Join mode**: body carries the invite's own field names —
   `neighborhood_name`, `neighborhood_dataset`,
   `neighborhood_founder_pubkey`, `neighborhood_household_id`
   (exactly `parse_founding_payload` / `founding_invite_json`).
   The caller is the invited household's primary founder
   (TWREQUEST). The server creates the local replicated-copy
   dataset the same way (same registry, same persistence),
   named as under Naming below, and does NOT found it: sync /
   roster replication fills `clan_config`, member rows, and
   rosters. Reply `200`: `{neighborhood_dataset, dataset}` with
   the local dataset name (which may differ from the remote
   `neighborhood_dataset` when that name is already taken here
   by a different neighborhood).

No other route is added, removed, renamed, or re-shaped. The
shipped-app flow (`POST /d/hood/neighborhood/found` on the
structural dataset) is unchanged.

## Design choices (follow, and record deviations in the report)

1. **Naming.** The first neighborhood keeps the structural
   dataset name `hood`. Additional neighborhoods get
   `hood-<id>` where `<id>` is 12 lowercase hex chars from
   SHA-256 over (neighborhood founder pubkey bytes ||
   `neighborhood_name` || `founded_at` little-endian) — derived
   from the neighborhood's stable identity (its founder key and
   founding act), never from a human-typed name alone. Names
   satisfy `dataset_name_valid` (`[a-z0-9-]{1,32}`) and are
   checked against the reserved name `primary`. In join mode the
   remote `neighborhood_dataset` is used verbatim when free and
   not `hood`-colliding with a different local neighborhood;
   otherwise the same derivation from
   (`neighborhood_founder_pubkey`, `neighborhood_name`,
   `neighborhood_household_id`) picks the local name.
2. **Creation authorization.** Found mode requires the same
   founder proof as founding: TWREQUEST signature/digest/replay
   (bootstrap exemption does not apply here — the caller is a
   registered primary founder, checked against the primary
   store), `household_id` must equal the founder's household id,
   and the three body signatures must verify
   (`verify_clan_founding`, `verify_neighborhood_admit`,
   `verify_neighborhood_accept`). A bad proof creates nothing.
   Join mode requires TWREQUEST by the primary founder; the
   invite payload itself stays founder-signed by the remote
   neighborhood founder (verified when the invite was issued /
   delivered, unchanged).
3. **Persistence, no env vars.** A created dataset is persisted
   in the node's own state: dataset store under
   `state/datasets/<name>/` (existing `dataset_database_path` /
   `ensure_dataset_directories` layout) plus an entry in
   `state/neighborhood_datasets.json` (JSON array of dataset
   names, written atomically via tmp + rename). At startup
   `run()` loads that manifest (and, as recovery, scans
   `state/datasets/` for `hood` / `hood-*` directories) and
   merges every created name into `config.datasets` +
   `config.neighborhood_datasets` before opening stores — a
   restart restores every created neighborhood with no env vars,
   per the box-setup coherence rule. The structural `hood`
   ensure stays first and idempotent.
4. **Dynamic registration.** `DatasetRouter` extras become
   shared interior state (`Arc<RwLock<…>>`) so a dataset
   registered through one router clone is served by every clone
   the accept loop holds. New neighborhood `ApiState`s are built
   like `run()` builds extras: `is_neighborhood = true`,
   home-carry wired to the primary store, own blob dir under
   `state/datasets/<name>/blobs/`. `GET /datasets` lists every
   registered dataset with `kind: "neighborhood"` for these.
5. **Joining creates the local copy the same way.** Join mode
   above is the mechanism; the invite already carries
   `neighborhood_dataset` (`FoundingInvite.neighborhood_dataset`),
   so no invite change is needed. When the router is built with
   file-backed persistence, the joining family's box can call
   the same create route (or, later, the Front Door accept path
   can call the same registry function — the registry entry
   point is shared, and this slice tests the route).
6. **Isolation.** Datasets stay fully separate: each has its own
   `Store`, so rosters (`neighborhood_family_rosters`), members
   (`neighborhood_members`), founders (`clan_config`), and
   content never leak across neighborhoods. A key authorized by
   family membership in one neighborhood is not thereby
   authorized in another; tests prove this by cross-checking.

## Acceptance tests

- One box founds TWO neighborhoods (first via the shipped
  `POST /d/hood/neighborhood/found` flow or create, second via
  `POST /neighborhoods/create`) and both answer side by side
  (`GET /d/<ds>/neighborhood/clan`, `members`) with independent
  rosters: each neighborhood's founder/ordinary member passes
  there and fails in the other until admitted there.
- A restart restores both: rebuild the router from the persisted
  manifest + dataset stores (file-backed temp state dir) and
  both neighborhoods answer again.
- A second family joins one of them and gets a local dataset:
  admit + accept on the founding box, and join-mode create on
  the joining box yields a serving local dataset for that
  neighborhood only.
- The existing single-neighborhood suite (dataset `hood`,
  shipped-app request shapes) still passes unchanged.
- Full `cargo test` suite green, exact pass/fail counts in the
  report.

## Report

Write `~/worker-logs/multineighborhood-report.md`: dataset
naming + creation mechanism, persistence and restart behavior,
test counts, and what the iOS slice needs to know (create-route
shape, `neighborhood_dataset` reply field, per-neighborhood
`/d/<dataset>/` addressing).

Commit this brief separately from the implementation.
