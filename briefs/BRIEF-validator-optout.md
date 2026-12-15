# BRIEF — Per-neighborhood validator opt-out (server)

Repo: ~/TinywebRust (work in worktree `~/wt-valoptout`, branch
`wt-valoptout`, from `main`).
Task: box-owner validator opt-out on the tinyweb server (`rust/`).

## The rule (William, Dec 14, 2026 — do not relitigate)

Neighborhood membership makes a box a lightweight validator for the
neighborhood's encrypted data BY DEFAULT: the box validates, stores,
syncs, and forwards that dataset's records while holding no reading
keys. The box owner must be able to turn that role OFF per
neighborhood.

In short: every neighborhood dataset is validator-ON unless the box
owner lists it in the box's own validator-off config. OFF means this
box does not store, forward, or validate that neighborhood's dataset
at all.

## The problem

Per-dataset posture today has only FULL and LIGHT
(`rust/src/lib.rs` `DatasetPosture`, `dataset_posture` /
`extra_dataset_posture`, wired from `TINYWEB_LIGHT_DATASETS` /
`TINYWEB_FULL_DATASETS`). A joined neighborhood runs LIGHT by
default, and there is no posture below LIGHT: a member box always
pulls the neighborhood sync, ingests and stores its envelopes, and
serves them onward to peers. An owner who does not want their box
spending disk, bandwidth, or validation work on a neighborhood has
no switch short of leaving the neighborhood.

## Posture is box config — no grant needed

The validator posture is this box's own serving decision, in the
same family as LIGHT/FULL. It is NOT founder-signed dataset config
(`clan_config` and its signature checks do not apply): doing less
needs no grant, so no other family's permission, signature, or
replicated record is involved. The setting is never written into
the neighborhood dataset, never carried in a roster snapshot, and
never leaves the box. Validators never hold reading keys — that is
unchanged; this brief adds no key toggle of any kind.

## ROUTES (route gate)

No route is added, removed, renamed, or re-shaped. The change is a
posture gate in front of existing handlers. Rows below are copied
from `rust/src/api.rs` `route()` (the per-dataset path shown is
after the `DatasetRouter` strips the `/d/<name>/` prefix; the
node-level `GET /datasets` row is answered by `DatasetRouter`
itself).

Existing routes whose behavior changes when the dataset they serve
is validator-OFF (each refuses with 403 while OFF; unchanged while
ON):

| Method(s) | Route (under `/d/<name>`) |
| --- | --- |
| GET | `/d/<name>/sync/fingerprint` |
| POST | `/d/<name>/sync/checkin` |
| GET | `/d/<name>/sync/digests` |
| POST | `/d/<name>/sync/pull` |
| GET | `/d/<name>/sync/blob-fingerprint` |
| GET | `/d/<name>/sync/blob-ids` |
| GET | `/d/<name>/sync/blob` |
| GET | `/d/<name>/sync/roster` |
| GET | `/d/<name>/sync/message-digests` |
| POST | `/d/<name>/sync/message-pull` |
| POST | `/d/<name>/messages/submit` |
| GET | `/d/<name>/messages/recent` |
| GET | `/d/<name>/messages/conversation` |
| GET | `/d/<name>/messages/conversations` |
| POST | `/d/<name>/content/submit` |
| GET | `/d/<name>/content/recent` |

Existing routes that stay available while OFF (the owner and the
family still need to see and manage the posture itself):

| Method(s) | Route |
| --- | --- |
| GET | `/datasets` (node-level; the opted-out dataset is still listed, entry shape unchanged) |

Every other route on an opted-out dataset (including the
`/d/<name>/neighborhood/*` membership routes and the remaining
`/d/<name>/sync/pair/*` routes) also refuses with 403 while OFF:
the gate sits at the top of `handle_request` for that dataset's
`ApiState`, before route dispatch, so nothing on that dataset is
stored, served, or validated. Pairing alone moves no data, but
refusing it too keeps the OFF surface total and simple to audit.

Gossip ingest has no HTTP route row: it is the `IngestPipeline`
path (`ingest_envelope` / `ingest_message`) that the per-dataset
sync loops and the UDP gossip service feed. While OFF, that
pipeline refuses the dataset's envelopes and messages, so nothing
is stored and nothing is rebroadcast.

## Reads while OFF — exact behavior

While a neighborhood is OFF on this box:

- The box holds no live view of that dataset. Client reads and
  writes addressed to `/d/<name>/...` on THIS box are refused 403
  with a validator-opted-out message; they are never served from
  the stale local store.
- The family's own access flows via other member boxes: a member
  device reads and writes the neighborhood by talking to another
  member household's box that is still validator-ON, exactly as it
  would if this box were powered off. This box is simply out of
  the mesh for that dataset.
- Records already stored locally are kept on disk, untouched.
  Turning the validator back ON makes them readable again and the
  next sync round catches the box up on everything it missed.

## Build

In `rust/src` (`lib.rs` config/startup, `api.rs` `ApiState` /
`handle_request`, `gossip.rs` `IngestPipeline`, `sync.rs` rounds):

1. Box config, alongside LIGHT/FULL in `lib.rs`: a new
   `NodeConfig` list `validator_off_datasets` (dataset names) from
   `TINYWEB_VALIDATOR_OFF_DATASETS`, parsed with the same
   name rules as `TINYWEB_DATASETS`. Default: empty — every
   neighborhood dataset is validator-ON. Only neighborhood
   datasets can be opted out; naming the primary or a non-neighborhood
   dataset has no effect. The owner changes it by editing the
   box config and restarting, like LIGHT/FULL; no signature, no
   peer approval.
2. Posture plumbing: `validator_enabled_for(config, name)` (ON by
   default), an `ExtraDataset` validator flag, and
   `ApiState::with_validator_off(bool)` / `validator_off`. The
   `GET /datasets` entry shape is unchanged (an existing test pins
   its exact keys). Startup logs one line per opted-out dataset.
3. Sync pull stops: the per-dataset sync loop in `run()` is not
   started for an opted-out dataset, and
   `run_dataset_sync_rounds_with_home` returns without contacting
   any peer when the dataset is opted out.
4. Relay and ingest stop: while OFF, the dataset's sync-serving
   routes refuse 403 (table above), and its `IngestPipeline`
   refuses envelopes and messages before validation or storage,
   so the box neither stores nor forwards the dataset.
5. Catch-up: turning back ON (name removed from the off list)
   restarts normal LIGHT behavior; the ordinary fingerprint /
   digest / pull round pulls everything missed while OFF. No
   stored data is deleted in either direction.

Keep the gate keyed by dataset name on the box that serves it. Do
not replicate the posture, do not put it in any signed record, and
do not touch reading-key handling.

## Acceptance tests

(a) Default ON: with no validator config, a neighborhood dataset
    syncs, ingests, and serves exactly as today.
(b) OFF stops sync ingest/relay for that dataset in the
    two-store harness: a sync round pulls nothing, ingest refuses,
    and the sync-serving routes refuse 403.
(c) Back ON resumes and catches up: after re-enabling, one sync
    round pulls the records created while OFF.
(d) Other datasets are unaffected: the primary and a second
    neighborhood keep syncing while the first is OFF.
(e) Full `cargo test` suite green, exact counts in the report.

## Report

Write `~/worker-logs/validator-optout-report.md`: what changed,
the exact read behavior while OFF, the test counts from (e), and
the deploy note (a box only gains the switch when it runs the new
binary; existing stored data is untouched).

Commit the brief separately from the implementation.
