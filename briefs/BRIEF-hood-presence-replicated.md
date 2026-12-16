# BRIEF — replicated-founder hood presence-challenge mint (hood-presence-replicated-founder, N1 Dec 16, 2026)

Base: `wt-hoodpresence` at `02c1cff` · Backlog item:
`hood-presence-replicated-founder` (follow-up N1 from the
`wt-round2fix` review, merged `ac2c61d`). Cousins already landed:
lobby presence for roster-replicated founders (`b97f648`), hood
enroll/presence family-membership auth (`a97a8a3`), hood
pair-bootstrap (`25ac55e`), sync-apply family-home device adoption
(`8750e77`). This brief settles the one gate those fixes did not
prove live: the trusted-device half of
`POST /enroll/presence-challenge` when the minter's hood membership
arrived on the receiving box **by replication only** (founder-signed
family roster + clan/member/device rows via roster sync), never by
local seeding in that hood store.

## Question

Can a household founder whose roster entry reached a receiving
hood store by replication mint a hood presence challenge on that
receiving box?

`handle_enroll_presence_challenge` (`rust/src/api.rs`, `02c1cff`)
gates in three steps, all on the dataset store of the addressed
dataset (`/d/hood/...` → hood store):

1. `validate_request_auth_at_for_dataset` step 6: hood membership
   via `Store::hood_family_member_authorized` — a replicated
   founder passes by design (`hood_member_role`: active member row,
   clan-config neighborhood founder, or self-attesting
   founder-signed roster copy via
   `hood_replicated_household_founder_authorized`).
2. Admin standing: hood datasets hand-roll
   `hood_member_role == Founder`; home datasets use
   `member_is_admin`.
3. Trusted device: enumerate `Store::device_list(requester)` on the
   dataset store and require one `Store::device_is_trusted` — on a
   hood store that is the hood `devices` table, whose rows are
   written only by the single writer `Store::roster_merge_device`
   via two legs: the roster-snapshot leg (sender hood store's
   `devices` exported by `roster_devices_list`, merged by
   `apply_peer_roster_snapshot_verified`) and the family-home
   adoption leg (`HoodHomeStores::adopt_family_devices_from_home`,
   only for families this box hosts at home).

Step 3 is the unproven half for a **remote-home** replicated
founder (e.g. neighborhood founder FA, home on box A, minting on
box B): the home-adoption leg structurally cannot supply FA's
device on B, so the mint stands or falls on the snapshot leg —
origin hood store actually holding FA's device row after
found-carry, export carrying it, and merge accepting it for a
member with no hood `users` row. Static reading predicts the
snapshot leg carries it; only the live two-box check below counts
as proof. The lobby-presence unit test
(`hood_replicated_founder_lobby_presence`) seeds devices manually
(`replicate_member_devices_from` in test setup) and mints no
presence challenge, so it does not settle this question.

Forbidden fixes (no-shortcuts rule, William Dec 16, 2026): waiving
the trusted-device check for hood/replicated founders; a
hood-specific parallel presence gate; borrowing the minter's home
store (a different dataset on this box, or the peer box) as a
fallback device source; forcing a synthetic roster push or direct
store writes to plant a device row; accepting roster membership
without a trusted device row; special-casing lobby, the founder
key, or this setup. No second writer or second format for any
record. If the check fails, the fix is at the model level only:
make the trusted-device/presence gate dataset-aware through the
ONE existing gate owner the admin gate uses (see Hierarchy fit) —
and say so in the report. If no such fix exists without a
shortcut, STOP: no code change beyond the regression test attempt;
report the design decision needed.

## ROUTES (copied verbatim from the box parser, `rust/src/api.rs`, `02c1cff`; `~/TinywebRust/rust/src/api.rs` is byte-identical at this base)

Route enum doc rows:

```rust
    /// `POST /enroll/begin` (Phase B3, DESIGN.md §5)
    EnrollBegin,
    /// `POST /enroll/presence-challenge` — signed parent-minted
    /// single-use Bluetooth presence challenge for a pending
    /// enrollment.
    EnrollPresenceChallenge,
    /// `POST /setup/founder` (first-run setup)
    SetupFounder,
    /// `GET /sync/roster` — node-signed household roster snapshot.
    SyncRoster,
    /// `POST /sync/pair/request` — a new box introduces itself.
    SyncPairRequest,
    /// `POST /sync/pair/approve` — parent approves a box pair.
    SyncPairApprove,
    /// `GET /neighborhood/members` — member households of this dataset.
    NeighborhoodMembers,
    /// `POST /neighborhood/admit` — neighborhood founder admits a household.
    NeighborhoodAdmit,
    /// `POST /neighborhood/found` — neighborhood founder founds the clan.
    NeighborhoodFound,
    /// `GET /neighborhood/clan` — clan-config + member households.
    NeighborhoodClan,
    /// `POST /neighborhood/invite` — neighborhood founder issues a founding invite (Front Door, primary).
    NeighborhoodInvite,
    /// `GET /frontdoor/inbox` — founder-only Front Door inbox.
    FrontdoorInbox,
    /// `POST /frontdoor/inbox/accept` — founder buy-in from the inbox.
    FrontdoorAccept,
```

`route()` path matches:

```rust
        "/enroll/begin" => Route::EnrollBegin,
        "/enroll/presence-challenge" => Route::EnrollPresenceChallenge,
        "/setup/founder" => Route::SetupFounder,
        "/sync/roster" => Route::SyncRoster,
        "/sync/pair/request" => Route::SyncPairRequest,
        "/sync/pair/approve" => Route::SyncPairApprove,
        "/neighborhood/members" => Route::NeighborhoodMembers,
        "/neighborhood/admit" => Route::NeighborhoodAdmit,
        "/neighborhood/found" => Route::NeighborhoodFound,
        "/neighborhood/clan" => Route::NeighborhoodClan,
        "/neighborhood/invite" => Route::NeighborhoodInvite,
        "/frontdoor/inbox" => Route::FrontdoorInbox,
        "/frontdoor/inbox/accept" => Route::FrontdoorAccept,
```

Method table (`allowed_methods_for`):

```rust
        "/messages/submit" | "/gossip/message" | "/location/update" | "/enroll/begin"
        | "/enroll/approve" | "/enroll/presence-challenge" | "/enroll/backup-approve"
        | "/setup/founder" | "/devices/revoke"
        | "/content/submit" | "/push/register" | "/push/unregister" => {
            "POST, OPTIONS"
        }
        "/sync/roster" => "GET, OPTIONS",
        "/sync/pair/request" | "/sync/pair/approve" | "/sync/pair/deny" => "POST, OPTIONS",
        "/neighborhood/members" => "GET, OPTIONS",
        "/neighborhood/admit" | "/neighborhood/accept" => "POST, OPTIONS",
        "/neighborhood/found" | "/neighborhood/remove" | "/neighborhood/withdraw"
        | "/neighborhood/decline" | "/neighborhood/invite" | "/neighborhood/roster" => "POST, OPTIONS",
        "/neighborhood/clan" => "GET, OPTIONS",
        "/frontdoor/inbox" => "GET, OPTIONS",
        "/frontdoor/inbox/deliver" | "/frontdoor/inbox/redeem" | "/frontdoor/inbox/accept"
        | "/frontdoor/inbox/decline" | "/frontdoor/inbox/declined" => "POST, OPTIONS",
```

Dispatch (`handle_request` match arms):

```rust
        Route::EnrollBegin => match request.method.as_str() {
            "POST" => handle_enroll_begin(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::EnrollPresenceChallenge => match request.method.as_str() {
            "POST" => handle_enroll_presence_challenge(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::SetupFounder => match request.method.as_str() {
            "POST" => handle_setup_founder(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::SyncRoster => match request.method.as_str() {
            "GET" => handle_sync_roster(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::SyncPairRequest => match request.method.as_str() {
            "POST" => handle_sync_pair_request(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::SyncPairApprove => match request.method.as_str() {
            "POST" => handle_sync_pair_approve(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::NeighborhoodMembers => match request.method.as_str() {
            "GET" => handle_neighborhood_members(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::NeighborhoodAdmit => match request.method.as_str() {
            "POST" => handle_neighborhood_admit(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::NeighborhoodFound => match request.method.as_str() {
            "POST" => handle_neighborhood_found(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::NeighborhoodClan => match request.method.as_str() {
            "GET" => handle_neighborhood_clan(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::NeighborhoodInvite => match request.method.as_str() {
            "POST" => handle_neighborhood_invite(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::FrontdoorInbox => match request.method.as_str() {
            "GET" => handle_frontdoor_inbox(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::FrontdoorAccept => match request.method.as_str() {
            "POST" => handle_frontdoor_accept(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
```

No route change is proposed. The check drives the founding
sequence (`setup/founder`, `neighborhood/found|admit|invite`,
`frontdoor/inbox|accept`, `sync/pair/request|approve`,
`sync/roster` peer pull, `neighborhood/clan|members` observation)
and then `enroll/begin` + `enroll/presence-challenge` on the
receiving hood. Any fix stays inside the mint handler's gate
composition behind `EnrollPresenceChallenge`, through the existing
Store gate owners below.

## Hierarchy fit (owners, as at `02c1cff`)

- Dataset kind is owned by the store: `Store::dataset_kind`
  (`Home`/`Neighborhood`, set at router construction via
  `ApiState::with_neighborhood`). Every dataset-aware gate reads
  it here; `ApiState::is_neighborhood` is the same fact flagged on
  the API state, not a second authority.
- Membership gate owner (one): `Store::actor_member_enrolled_at`
  (home: `users` row; hood: `hood_family_member_authorized` or
  active guest visit), consumed by `Store::check_actor` /
  `check_actor_member`. Request-auth step 6
  (`validate_request_auth_at_for_dataset`) and
  `dataset_is_enrolled`/`authenticate_enrolled` enforce the same
  membership facts at the HTTP layer.
- Admin/parent gate owner (one): `Store::is_parent_class_member`
  — dataset-kind driven: home →
  `is_household_parent` (≡ `member_is_admin`: founder/super_user
  role or helper kind); hood → `hood_member_role` with
  `is_admin()` (founder/super_user). This is the owner the house-
  announcement gate and intercom already use. The presence-mint
  handler currently hand-rolls a parallel
  `state.is_neighborhood` branch (hood: `Founder` exactly; home:
  `member_is_admin`) instead of calling this owner — a copied rule
  where one owner belongs, noted here because any fix must
  converge on the single owner, never add another copy.
- Device-trust owner (one): `Store::device_is_trusted` —
  certificate verification (signature + expiry, or backup
  blessing) against the addressed store's `devices` table. The
  mint's trusted-device half is an enumeration of this owner over
  `device_list(requester)`; `check_actor` is the same owner pinned
  to one presented device.
- Hood device rows have exactly one writer:
  `Store::roster_merge_device` (cert decode + verify, removed-
  member suppression, newer-wins upsert). Two existing legs feed
  it and keep doing so: roster-snapshot merge
  (`roster_merge_full` → `roster_merge_inner`, export =
  `roster_devices_list` over the sender hood store) and
  family-home adoption (`HoodHomeStores::adopt_family_devices_from_home`
  → `replicate_member_devices_from`, triggered by found/accept,
  roster-push, and sync-apply). Origin rows stay owned by the home
  dataset store (`device_add` at enrollment/setup); adoption
  never originates a device. Hood `users` rows are never written
  by replication (CB-1) and never consulted by hood gates.
- Hood membership records have one owner: `Store::hood_member_role`
  over `neighborhood_members`, founder-signed
  `neighborhood_family_rosters` (replicated copies stored only by
  `neighborhood_family_roster_merge_replicated` on verified
  signature), and the clan config (`hood_neighborhood_founder_pubkey`).
  Roster replication is the only writer that lands a remote
  founder's roster entry on a receiving box.
- Presence-challenge rows are owned by the dataset store:
  `Store::presence_challenge_create` / `presence_challenge_get`,
  keyed by pairing code hash, written only by the mint handler.
  Pending enrollments likewise (`pairing_create` via
  `handle_enroll_begin`) in the addressed dataset's store — the
  mint and the pending row must live in the same dataset by
  construction, which is why the check begins enrollment on the
  receiving hood.
- Pair trust is owned by the per-dataset pair table, written only
  by `handle_sync_pair_approve` → `Store::box_pair_approve`;
  roster-snapshot apply verifies the sender node against it
  (`is_paired_peer_node`). No cross-dataset trust borrow.

## Live check design (founding harness pattern)

Two scratch boxes by the `scripts/run_founding_scratch.sh` /
`scripts/labproof_founding.py` pattern (separate netns, own STUN
port, TLS self-signed per box, node keys under each scratch state
root), but on **fresh** netns/IPs/ports/state roots (API ports
>18000, never the standing founding scratch pair and never
floyd/prod). Identities and signed payloads reuse the founding
harness (`labproof_p2p3` helpers: `setup_founder`, `req`,
`node_req`; `labproof_founding` founding sigs/rosters/pairing) so
the only new surface is the mint attempts:

1. Primary founder setup on both boxes; FA founds the clan on A's
   hood with a founder-signed family roster; FA admits B; invite
   delivered box-to-box; FB accepts from B's Front Door inbox with
   its founder-signed roster (founding sequence, before pairing).
2. Pair hood A↔B (B approves via FB's box-local bootstrap on its
   still-empty hood store; A approves via FA), sync interval short.
3. Wait until replication has landed both ways, observed over
   `GET /d/hood/neighborhood/clan` + `members`: on B, FA's member
   row / clan config / roster copy present although FA never
   founded, accepted, or was seeded on B (record B's pre-pairing
   clan/members view as the replication witness); symmetric for FB
   on A.
4. Decisive mints, each against a fresh `POST /d/hood/enroll/begin`
   pending enrollment on the addressed hood:
   - FA → `POST /d/hood/enroll/presence-challenge` on **B**
     (replicated founder, remote home) — the N1 question.
   - FB → same on **A** (replicated founder, remote home) —
     symmetric decisive case.
   - FA → same on A (origin hood) — baseline that the origin hood
     store holds the founder's trusted device.
   - FB → same on B (locally accepted founder, home on B) —
     control for the home-adoption leg.
   - Never-invited stranger → B — must refuse (401/403, no nonce).
   - Ordinary non-founder roster member → must refuse at the
     admin step (403, no nonce).
   A 200 reply must carry a 64-hex `nonce` and `expires_at`; any
   other outcome is recorded verbatim (status + body) as the
   verdict evidence. No step seeds, pushes, or writes any store
   directly; sync replication is the only cross-box writer.

## Acceptance

- Live verdict with the decisive mints above, quoted statuses.
- Regression test at the owning layer (API handler tests in
  `rust/src/api.rs` beside `hood_replicated_founder_lobby_presence`
  and the presence-mint tests): receiving hood store populated
  **only** through the real replication path
  (`apply_peer_roster_snapshot_with_home` over a node-signed
  snapshot from the origin hood — no manual
  `replicate_member_devices_from` seeding, no direct roster/member
  writes on the receiving store), then `enroll/begin` +
  `enroll/presence-challenge` as the replicated founder on the
  receiving hood must mint (200 + nonce). Negatives: stranger
  refused; ordinary member refused; founder whose device row did
  not replicate refused at the device step (exact status asserted,
  whatever the live verdict fixes it to). If the live check fails,
  the same test is written first against the required behavior
  (dataset-aware gate through `Store::is_parent_class_member` /
  the `dataset_kind` owners above — no parallel gate, no waiver,
  no second device writer), then the minimal model-level fix makes
  it pass.
- Full cargo suite foreground (`PATH` including `~/.cargo/bin`),
  exact tallies reported. Scratch boxes stopped after the check;
  state roots under `/tmp` only.
- Report: `~/worker-logs/hoodpresence-check-report.md`; done file
  `/tmp/hoodpresence-check.done` only when verified complete. No
  merges/pushes/deploys; branch commits only (this brief first).

## Addendum (Dec 16, 2026) — committed live driver (review §6 note 3)

The fresh review of `8488a64` + `de682a6` (MERGE-WITH-NOTES) found
the decisive live driver (`/tmp/hoodpresence_check.py` +
`/tmp/run_hoodpresence_scratch.sh`) lived only in `/tmp`: after a
`/tmp` wipe the live evidence is perishable, and the committed repo
scripts run the founding proof, not this mint check. This addendum
commits that driver at its owner. No product code changes; nothing
under `rust/` is touched.

Hierarchy fit:

- `scripts/` layer only, following the existing labproof pattern:
  one driver `scripts/labproof_hoodpresence.py` and one runner
  `scripts/run_hoodpresence_scratch.sh`, mirroring
  `scripts/labproof_founding.py` / `scripts/run_founding_scratch.sh`.
  No second driver or runner format for this proof.
- The founding harness stays the sole owner of identities, founding
  signatures, founder-signed rosters, and hood pairing: the driver
  imports `labproof_founding` (and through it `labproof_p2p3`) and
  adds only the mint attempts, exactly as the `/tmp` driver did.
  Nothing is copy-pasted from the founding harness.
- Parameterisation is inherited, not forked: `labproof_founding`
  reads `FOUND_A_BASE` / `FOUND_B_BASE` / `FOUND_A_STATE` /
  `FOUND_B_STATE` at import, so the runner exports those same names
  pointing at the hoodpresence fixtures. A separate `HP_*` namespace
  would be a second format for the same proof and would require
  remapping the founding module's derived globals (hosts, ports,
  node keys) after import — rejected.
- Fresh scratch fixtures, disjoint from every standing pair:
  netns `twhoodpa`/`twhoodpb`, `10.99.50.2:18131` /
  `10.99.51.2:18132` (API ports; founding uses 18021/18022, purge
  18031/18032), state roots `/tmp/hoodpresence-a|b`, veth
  `veth-hpla/b`. Gossip ports stay `19021`/`19022` because
  `labproof_founding.pair_hood()` advertises them hardcoded in the
  pair requests; they are isolated per netns. Changing them means
  editing the founding owner, which is out of scope here.
- Location independence follows the founding pattern: the driver
  puts its own directory (`__file__`) on `sys.path` and the runner
  derives `ROOT` from its own path. No absolute worktree path.

Who owns the proof state:

- Product state owners are unchanged (see Hierarchy fit above):
  hood membership `Store::hood_member_role`, hood device rows the
  single writer `Store::roster_merge_device`, presence-challenge
  rows `Store::presence_challenge_create`, pair trust the
  per-dataset pair table. The driver owns no product state and
  writes no store directly; sync replication remains the only
  cross-box writer.
- The driver owns only its harness tally (`F.RESULTS` via the
  founding `report()`, plus the `MINT-RESULT` lines) and exits
  non-zero on any FAIL, per the labproof pattern. The runner owns
  only the scratch fixture allocation (netns/IPs/ports/state
  roots, wiped at each run start). Scratch state lives under
  `/tmp` only; boxes are stopped after the run.

No route text changes are proposed by this addendum — the driver
drives only existing routes. For reference, the mint-route rows
below are copied line-for-line verbatim from
`~/TinywebRust/rust/src/api.rs` (segments verified byte-identical
in this worktree's `rust/src/api.rs` at the same line numbers;
the files differ only by the `de682a6` regression test):

```rust
    /// `POST /enroll/presence-challenge` — signed parent-minted
    /// single-use Bluetooth presence challenge for a pending
    /// enrollment.
    EnrollPresenceChallenge,
```

```rust
        "/enroll/presence-challenge" => Route::EnrollPresenceChallenge,
```

```rust
        | "/enroll/approve" | "/enroll/presence-challenge" | "/enroll/backup-approve"
```

```rust
        Route::EnrollPresenceChallenge => match request.method.as_str() {
            "POST" => handle_enroll_presence_challenge(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
```
