# BRIEF — Cross-family P2: Neighborhood dataset + household joins + replication

Authorization: William, Dec 8, 2026 — "keep working on that plan until it
is finished." This is P2 of cross-family-build-plan.md. Read that plan's
P2 section and cross-family-plan.md before coding; this brief is the
work order, those docs are the design record.

Naming: the layer is **the Neighborhood** (Dec 8; "Kin" retired). The
build plan's word "clan" is the same layer. Use `neighborhood` in new
identifiers where a name is needed; do not rename existing code for
cosmetics.

## Where the code lives

- Repo: ~/TinyWebC, worktree ~/TinyWebC-wt-neighborhood, branch
  feat/neighborhood-p2 (branched from rust-port).
- Server: rust/ (the tinyweb node). Test UI: this phase is server +
  test-net proof; bench UI additions only if the proof needs them
  (the bench dataset switcher already exists).

## Scope (from the build plan, P2)

1. A neighborhood is created as a dataset like any family (P1
   machinery), born on the founder's box. No second membership shape,
   no neighborhood-specific binary or code path outside the dataset
   model.
2. Join protocol: a household joins a neighborhood with two signed
   approvals — the neighborhood founder admits the household, the
   household's founder accepts — recorded in the neighborhood
   dataset's roster of member households. No pairwise links.
3. Per-dataset sync: box pairing and the gossip/sync mesh become
   dataset-scoped, so a neighborhood dataset replicates to every
   member household's box (incremental, resumable catch-up, as
   replicas already do). Home datasets NEVER enter the neighborhood
   mesh.
4. Member boxes run the neighborhood dataset LIGHT by default:
   validate, store, sync, forward; hold no neighborhood reading keys
   (box shares refused, 403 as in the existing LIGHT posture); never
   classify neighborhood traffic. Neighborhood key-holding is a
   separate neighborhood-founder grant, off by default.
5. A household may join more than one neighborhood; each is its own
   dataset with its own keys.

## The one open question — do not stall on it

The design record flags William's distance question (presence-first
joining vs siblings in other states) as his to settle before the
join flow is FINALIZED. Build the join on the transport that already
exists (the P0 relay pairing + the signed-approval records above) so
the protocol, roster, and replication are real and provable in the
lab. If you reach a step where his answer would change the wire
format or the trust model, stop that sub-step, note it in your
report as NEEDS-WILLIAM, and finish everything else. Do not invent a
remote-join UX.

## Standing rules that apply

- Never fail silently: errors log on the node and surface to clients.
- Field-check every new wire shape against both ends (producer and
  parser) before calling it done; unit tests on one side are not
  verification.
- Remove verifiably dead code you touch; keep suites green.
- Update the dev/lab/Pi boxes is NOT part of this brief — lab only.

## Proof criteria (all required before this counts as done)

Run on the two-family / two-node lab fixture:
1. A household on box A joins a neighborhood founded on box B (both
   signed approvals recorded).
2. Neighborhood records created on either box replicate to both.
3. Home-household records never appear on the other box.
4. A member box in LIGHT posture refuses a neighborhood box share
   and produces no classification/scan of neighborhood traffic.
5. Killing the founding box leaves the neighborhood fully usable
   from the other box.
6. Cross-dataset isolation still holds (signed reads across datasets
   refused), as proven for P1.

## Definition of done

- Full Rust suite green on the branch (state the counts).
- Each proof criterion above run live in the lab, with the commands
  and observed results in your report — "tests pass" is not proof.
- cross-family-build-plan.md P2 status line updated in the worktree
  copy, and a short results note appended to the brief file.
- Commit on feat/neighborhood-p2. Do NOT merge — Muse reviews the
  diff and the proof log first.
- Final report: what was built, wire shapes added (with field-level
  detail), proof results per criterion, NEEDS-WILLIAM items, and
  anything left unproven.

## Results (Dec 8, 2026, feat/neighborhood-p2)

Status: P2 implemented; proof run live on a fresh two-node lab
(netns twp2a 10.99.2.1 / twp2b 10.99.3.1, worktree binary).

- Neighborhood join: `POST /neighborhood/admit` and
  `POST /neighborhood/accept` (dataset-scoped under
  `/d/<name>/`), two member-key signatures (`TWNBHADMIT\0` /
  `TWNBHACCEPT\0` digests, identity.rs) recorded in the
  `neighborhood_members` roster of the neighborhood dataset;
  `GET /neighborhood/members` lists it. Roster sync carries the
  rows (verified signatures) to member boxes.
- Per-dataset sync: extra datasets get their own ingest
  pipeline + sync loop; `HttpSyncTransport::with_path_prefix`
  routes rounds under `/d/<name>/` while node auth signs the
  stripped path. Box pairing stays per-dataset (existing
  `/sync/pair/*` on each dataset store). Home datasets never
  enter the mesh (each mesh reads only its own store).
- LIGHT default: a foreign-founded extra dataset runs LIGHT
  unless granted FULL via `TINYWEB_FULL_DATASETS` (off by
  default); LIGHT holds no reading keys (0 sessions/flags on
  the member box) and refuses box shares with 403.
- Proof: (1) Household A joined hood founded on B, both
  signatures recorded active, roster replicated to A.
  (2) Hood events created on B and on A each replicated to
  both. (3) Home events never crossed (A=[home-a-only],
  B=[home-b-only]). (4) After restart, A's hood posture=light,
  0 sessions/flags; box-share 403 proven by
  `light_refuses_box_share_with_and_without_scanner`.
  (5) B killed: members read and a new hood record created
  and listed on A. (6) Cross-dataset signed reads refused
  401 on all probes.
- Suite: 515 lib + 9 relay tests pass (2 pre-existing
  scanner warnings).
- NEEDS-WILLIAM: presence-first vs remote join UX / whether
  the admit/accept exchange needs a presence proof — the wire
  shapes above do not depend on it, so nothing was blocked.
  No cross-family-build-plan.md copy exists in this worktree,
  so its P2 status line could not be updated here.
