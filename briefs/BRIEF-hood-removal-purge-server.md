# BRIEF — Hood removal purge (server slice)

Repo: TinyWebRust, work in worktree `~/tw-wt-serverpurge`, branch
`wt-serverpurge`, from `main` (`bcedc41`). Server side only (`rust/`).
Backlog item: `hood-removal-purge`.

Spec of record named by the task: `~/workspace/tinywebrust/cross-family-plan.md`,
section "Removal must purge the removed side" (William, Dec 15, 2026).
That file was not present on this box at start, so this brief records
the rule exactly as stated in the task; do not relitigate it.

## The rule

When a family is removed from a neighborhood, or withdraws from it,
their own box must retire its local copy of that neighborhood dataset:
stop serving it and stop replicating it. The founder-side dissolve
path retires it for everyone. The neighborhood dataset files must stay
recoverable — move them aside, do not hard-delete — per the wipe
pattern used Dec 15.

## The problem

Every member family's box holds its own copy of the neighborhood
dataset (`hood` structural, or a created `hood-<id>`), served by
`api::DatasetRouter` under `/d/<dataset>/` and replicated box-to-box
by roster/content sync (`sync.rs`, per-dataset mesh peers in that
dataset's own store).

Today, removal only tombstones a row on the box where the call lands:

- `neighborhood_remove_common` (in `rust/src/api.rs`) verifies the
  remove/withdraw signature, sets `neighborhood_members.status` to
  `removed` / `withdrawn`, deletes that family's roster copy on that
  box, and (founder removal only) unpairs the removed box there.
- When the tombstone replicates to the removed family's own box,
  `sync::maybe_stop_hood_replication_for_local_household` drops that
  hood store's mesh peers — but only for `removed`, not `withdrawn` —
  and the box keeps serving the whole hood dataset over HTTP. Its
  family can still read and write the neighborhood it is out of.
- Nothing ever unregisters a hood dataset from the `DatasetRouter`,
  removes it from `state/neighborhood_datasets.json` (the manifest
  startup uses to restore created neighborhoods), or moves its files
  aside. A restart resurrects it.
- There is no dissolve consequence: if the founding household itself
  is removed/withdrawn (the founder-side dissolve), member boxes keep
  serving their copies indefinitely.

## ROUTES (route gate — copied from the box parser)

Copied from `rust/src/api.rs` `route()` / `allowed_methods_for()` /
`handle_request` dispatch and `DatasetRouter::handle`. No route is
added, removed, renamed, or re-shaped by this slice. Neighborhood
routes are dataset-scoped: the router strips `/d/<dataset>` and the
inner path below is what `route()` sees. `<dataset>` is `hood` or a
created `hood-<id>`.

| Method(s) | Route (inner path, as in `route()`) | Served as |
| --- | --- | --- |
| POST | `/neighborhood/found` (`Route::NeighborhoodFound`) | `POST /d/<dataset>/neighborhood/found` |
| POST | `/neighborhood/admit` (`Route::NeighborhoodAdmit`) | `POST /d/<dataset>/neighborhood/admit` |
| POST | `/neighborhood/accept` (`Route::NeighborhoodAccept`) | `POST /d/<dataset>/neighborhood/accept` |
| GET | `/neighborhood/clan` (`Route::NeighborhoodClan`) | `GET /d/<dataset>/neighborhood/clan` |
| GET | `/neighborhood/members` (`Route::NeighborhoodMembers`) | `GET /d/<dataset>/neighborhood/members` |
| POST | `/neighborhood/remove` (`Route::NeighborhoodRemove`) | `POST /d/<dataset>/neighborhood/remove` |
| POST | `/neighborhood/withdraw` (`Route::NeighborhoodWithdraw`) | `POST /d/<dataset>/neighborhood/withdraw` |
| POST | `/neighborhood/decline` (`Route::NeighborhoodDecline`) | `POST /d/<dataset>/neighborhood/decline` |
| POST | `/neighborhood/invite` (`Route::NeighborhoodInvite`, primary only; refused on a neighborhood dataset) | `POST /neighborhood/invite` |
| POST | `/neighborhood/roster` (`Route::NeighborhoodRoster`) | `POST /d/<dataset>/neighborhood/roster` |
| GET, PUT | `/neighborhood/organizer` (`Route::NeighborhoodOrganizer`) | `GET, PUT /d/<dataset>/neighborhood/organizer` |
| POST | `/neighborhood/visit/knock` (`Route::NeighborhoodVisitKnock`) | `POST /d/<dataset>/neighborhood/visit/knock` |
| POST | `/neighborhood/visit/admit` (`Route::NeighborhoodVisitAdmit`) | `POST /d/<dataset>/neighborhood/visit/admit` |
| POST | `/neighborhood/visit/deny` (`Route::NeighborhoodVisitDeny`) | `POST /d/<dataset>/neighborhood/visit/deny` |
| POST | `/neighborhood/visit/leave` (`Route::NeighborhoodVisitLeave`) | `POST /d/<dataset>/neighborhood/visit/leave` |
| POST | `/neighborhood/visit/revoke` (`Route::NeighborhoodVisitRevoke`) | `POST /d/<dataset>/neighborhood/visit/revoke` |
| GET | `/neighborhood/visits` (`Route::NeighborhoodVisits`) | `GET /d/<dataset>/neighborhood/visits` |
| GET | `/datasets` (node-level, `DatasetRouter` before dispatch) | `GET /datasets` |
| POST | `/neighborhoods/create` (node-level, `DatasetRouter` before dispatch) | `POST /neighborhoods/create` |
| GET | `/sync/fingerprint`, `/sync/digests`, `/sync/blob-fingerprint`, `/sync/blob-ids`, `/sync/blob`, `/sync/status`, `/sync/peers`, `/sync/roster`, `/sync/pair/pending`, `/sync/pair/status`, `/sync/message-digests` (`Route::Sync*`) | under `/d/<dataset>/sync/*` on a hood dataset |
| POST | `/sync/checkin`, `/sync/pull`, `/sync/pair/request`, `/sync/pair/approve`, `/sync/pair/deny`, `/sync/message-pull` (`Route::Sync*`) | under `/d/<dataset>/sync/*` on a hood dataset |

Field names stay the handlers' current ones. In particular
`remove` / `withdraw` bodies are parsed by `neighborhood_remove_body`:
`neighborhood_founder_pubkey`, `household_founder_pubkey`,
`removed_at`, `signature` (64-byte hex; neighborhood founder over
`identity::neighborhood_remove_digest` for remove, household founder
over `identity::neighborhood_withdraw_digest` for withdraw), optional
`peer_node_pubkey`.

Retirement is observed through these same routes: after retirement
the dataset is gone from `GET /datasets` and every
`/d/<dataset>/...` request (hood routes and hood `/sync/*` included)
returns `404`. No new field or route reports it.

## Build

In `rust/src` (`api.rs` router/handlers, `sync.rs` replication hook,
`lib.rs` manifest/file helpers):

1. **Retire primitive on `DatasetRouter`.** Add a way to retire one
   neighborhood dataset by name: unregister it from the router (so
   `/d/<name>/` 404s and `GET /datasets` drops it), flag its
   `ApiState` retired (so a directly held state also refuses), remove
   its name from the created-neighborhoods manifest, and move its
   files aside recoverably: rename `state/datasets/<name>/` to
   `state/datasets/<name>.retired-<removed_at>` (never
   `remove_dir_all`; the retired name must not match
   `is_neighborhood_dataset_name`, so a restart scan does not revive
   it). In-memory datasets (unit tests) retire with no file step.
   The structural `hood` dataset retires the same way; on restart it
   may come back only as a fresh empty structural dataset, never with
   the retired neighborhood's data (its files were moved aside).
2. **Removal/withdraw hooks (the removed side).** When a
   `remove`/`withdraw` succeeds, and when a replicated tombstone
   arrives, check whether this box's own household (the primary
   dataset's founder, via the hood state's home store) is the
   tombstoned household with status `removed` or `withdrawn`. If so:
   drop the hood dataset's mesh peers (stop replicating — extend the
   existing `neighborhood_drop_mesh_peers` hook to `withdrawn` too)
   and retire the local dataset copy as in (1). The successful
   remove/withdraw response itself stays `200`; retirement applies to
   every later request. Boxes whose household is not the tombstoned
   one keep serving and replicating as before.
3. **Founder-side dissolve (for everyone).** The dissolve signal is
   the founding household's own tombstone: the founding household
   (`neighborhood_members` row whose founder is the clan-config
   `neighborhood_founder_pubkey`) reaches `removed`/`withdrawn`, via
   a direct remove/withdraw of the founder household or via a
   replicated tombstone. Every box that sees it retires its local
   copy as in (1), whatever household it belongs to.
4. **Replication stop.** The sync-side hook
   (`maybe_stop_hood_replication_for_local_household`) must fire for
   both `removed` and `withdrawn`, for the local-household case and
   for the founder-dissolve case, so a retired box stops pulling and
   serving roster/content sync for that hood. Router-side, retiring
   already makes hood `/sync/*` 404.
5. **Recoverable files.** Retirement never hard-deletes: dataset
   directory is renamed aside with its `storage/tinyweb.db` and
   `blobs/` intact, and the manifest entry is removed by rewriting
   the manifest without that name (atomic tmp + rename, as
   `save_created_neighborhood_datasets` already does). An operator
   can recover by renaming the directory back and re-adding the
   manifest entry.

## Acceptance

- `cargo test` green.
- API-level proof with two local nodes (two `DatasetRouter`s):
  found a hood with families A (founder) and B, replicate the hood
  state to B's box, remove B — B's box no longer serves the hood
  (`/d/hood/*` 404, absent from `GET /datasets`) while A's box is
  unaffected; same for B withdrawing on its own box; founder
  dissolve retires B's copy too.
- Retired dataset files exist under the `.retired-<ts>` name with the
  database intact; nothing is hard-deleted.
