# BRIEF — sync-apply family-home device adoption (Dec 16, 2026)

Base: TinywebRust main `b0dc90f` · Branch: `wt-deviceadoptfix` · Diagnosis:
`~/worker-logs/deviceadopt-diag-report.md` §5 (read in full; verdict: one
missing trigger at the sync-apply gate, not divergent writers). Prior live
evidence: `~/worker-logs/hoodpair-live-rerun-report.md` (replicated founder
FB reached hood lobby presence on B only after an explicit roster push).

## Hole

Devices are designed to live in hood stores, replicated from two sources
— roster sync or family-home replication (`rust/src/store.rs:5105`) —
and every adoption path converges on the single hood-copy writer
`Store::roster_merge_device` (`rust/src/store.rs:6058`). For a replicated
family whose home dataset sits on the receiving box, sync-apply
(`apply_peer_roster_snapshot_verified`, `rust/src/sync.rs:1385`) merges
membership and the founder-signed family roster but never runs the
family-home device leg, and the snapshot-device leg structurally cannot
supply those rows (the snapshot carries the *sender* hood store's rows;
the sender never held the receiving family's origin rows). Result: the
replicated founder passes membership auth but fails
`Store::check_actor`'s device half (`device_is_trusted` against the hood
store's `devices` table, `rust/src/store.rs:5120`) — the live 403
`acting device not enrolled/trusted`.

Found/accept (`record_family_home`, `rust/src/api.rs:1932`) and
roster-push (`handle_neighborhood_roster`, `rust/src/api.rs:11206`)
already run the home carry after the family roster lands. Sync-apply is
a roster ingest path that does not.

Forbidden fixes (no-shortcuts rule, William Dec 16, 2026): weakening
`check_actor`/`device_is_trusted` to accept roster membership without a
device row; special-casing lobby or the founder key; forcing a synthetic
roster push from sync (second roster writer; push needs a live founder
signature action); exporting home-store devices into the hood snapshot
at export time (second format/channel; exports would carry rows the
sender hood store does not hold). No new writer, no new format, no
special case for one setup. If the diagnosis's owner does not exist as
described, STOP and report instead of inventing a shortcut — verified
at `b0dc90f`: `HoodHomeStores` (`rust/src/hood_homes.rs`) already owns
founder→home resolution (`get`, line 87) and is already plumbed into
sync-apply (`rust/src/lib.rs:1919–1965` → `rust/src/sync.rs:1775`).

## ROUTES (copied verbatim from the box parser, `rust/src/api.rs`, `b0dc90f`)

Route enum doc rows:

```rust
    /// `GET /lobby/presence` — who is in a voice lobby room.
    LobbyPresence,
    /// `GET /sync/roster` — node-signed household roster snapshot.
    SyncRoster,
    /// `POST /neighborhood/roster` — household founder pushes a refreshed signed family roster.
    NeighborhoodRoster,
```

`route()` path matches:

```rust
        "/lobby/presence" => Route::LobbyPresence,
        "/sync/roster" => Route::SyncRoster,
        "/neighborhood/roster" => Route::NeighborhoodRoster,
```

Method table (`allowed_methods_for`):

```rust
        "/games" | "/game-chat" | "/photo-comments" | "/photo-posts" | "/events/rsvps" | "/lobby/presence"
        | "/lobby/signals" | "/announcements" | "/chores" => {
            "GET, OPTIONS"
        }
        "/sync/roster" => "GET, OPTIONS",
        "/neighborhood/found" | "/neighborhood/remove" | "/neighborhood/withdraw"
        | "/neighborhood/decline" | "/neighborhood/invite" | "/neighborhood/roster" => "POST, OPTIONS",
```

Dispatch (`handle_request` match arms):

```rust
        Route::LobbyPresence => match request.method.as_str() {
            "GET" => handle_lobby_presence(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::SyncRoster => match request.method.as_str() {
            "GET" => handle_sync_roster(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::NeighborhoodRoster => match request.method.as_str() {
            "POST" => handle_neighborhood_roster(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
```

No route change is proposed: `GET /sync/roster` export, `POST
/neighborhood/roster` push, and `GET /lobby/presence` consumption keep
their shapes; the fix is inside the sync-apply ingest gate behind
`SyncRoster`, joining the existing roster-push home carry.

## Hierarchy fit (owners, as at `b0dc90f`)

- Origin rows stay owned by the home dataset store: enrollment writes
  device rows only there (`Store::device_add`, `rust/src/store.rs:6433`;
  `founder_setup`; pairing completion; backup-blessed enrollment — all
  via `insert_device_row`). Adoption never originates a device.
- The hood copy stays owned by the hood dataset store through its single
  writer `Store::roster_merge_device` (`rust/src/store.rs:6058`):
  cert decode + member/device cert verify (or backup-blessing verify),
  removed-member suppression, `INSERT … ON CONFLICT` upsert, one
  `updated_at` precedence rule. Both legs already funnel here — snapshot
  merge (`roster_merge_full` → `roster_merge_inner`) and family-home
  copy (`replicate_member_devices_from`, `rust/src/store.rs:5158`) — and
  both keep doing so. No second writer.
- Founder→home resolution stays owned by `HoodHomeStores`
  (`rust/src/hood_homes.rs:87–95`): the box-local index both ingest
  gates already hold (`ApiState::hood_homes`; sync-apply's `hood_homes`
  parameter). The adoption trigger moves to this owner as
  `adopt_family_devices_from_home`: `get(founder)` → lock home →
  `member_role_is_founder` guard → per-member
  `hood_store.replicate_member_devices_from(&home, member, at)`.
  `rust/src/api.rs`'s `replicate_hood_family_devices_from_home` becomes a
  thin delegate over `&state.hood_homes` (api-layer `neighborhood_reject`
  logging stays at the api layer), so `record_family_home` and
  `handle_neighborhood_roster` are untouched and there is still exactly
  one adoption rule. sync.rs never calls api.rs (api sits above sync);
  fabricating an `ApiState` in sync or copy-pasting the helper body
  would each put a second owner on the rule — rejected.
- The trigger decision stays with whoever just landed the family
  roster — found/accept and roster-push today; sync-apply joins them as
  the third caller of the same trigger: three gates, one rule, one
  writer. In sync-apply the leg runs after the family-roster merge loop
  and the tombstone loop, gated on the *stored* roster
  (`neighborhood_family_roster_get` per verified snapshot founder; a
  tombstone-deleted roster adopts nothing), keyed to the stored roster's
  member list with `at = roster.updated_at` (parity with roster-push).
  Reading stored state level-triggered (not only when the replicated
  merge stored a new copy) makes repeated sync rounds idempotent heals:
  `roster_merge_device` already no-ops on non-newer rows. Households this
  box does not host resolve to the helper's existing no-op; their devices
  keep arriving via the snapshot leg. Store errors from the trigger
  surface as apply errors (the existing `?` pattern in that fn); the
  founder-check guard stays inside the one owner. Lock order is unchanged
  (hood lock already held at the gate; home lock taken inside the owner,
  as `record_family_home` and `maybe_stop_hood_replication_for_local_household`
  already nest).
- No export-side change: `roster_body_json` keeps emitting the sender
  hood store's rows. The two legs remain complementary (snapshot for
  remote families, home carry for the local family), both converging on
  `roster_merge_device`. Unsigned locally recorded rosters stay refused
  by the verified replicated merge; adoption keys off the stored roster,
  so it inherits that refusal — a signed roster landing is the trigger.

## Acceptance

Tests in `rust/src/sync.rs` beside
`roster_snapshot_replicates_neighborhood_family_rosters`: source hood
store with active member + founder-signed roster and **no** device row
for the local founder; destination hood store paired, with
`HoodHomeStores::with_entry(founder, home_store)` whose home store holds
the founder + enrolled device; apply via
`apply_peer_roster_snapshot_with_home` → assert hood
`device_is_trusted`/`check_actor` passes for the replicated founder
(the hoodpair-live-rerun gap: no explicit roster push). Negatives:
default (no-home) apply still lands roster but no device; tombstoned
local household adopts nothing and roster is deleted. Fresh
`cargo test` foreground with exact counts. Report:
`~/worker-logs/deviceadopt-fix-report.md`; done file
`/tmp/deviceadopt-fix.done` only when verified complete. No
merges/pushes; scratch nodes only on ports >18000; never touch
floyd/prod; no Mac simulator, ever.
