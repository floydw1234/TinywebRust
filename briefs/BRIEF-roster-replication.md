# BRIEF — Neighborhood roster replication between boxes

Repo: ~/TinywebRust (work in worktree ~/wt-rosterrepl from main 94a4994).
Backlog item: neighborhood roster replication (Dec 14, 2026).

## The problem

Founding now registers a family's home plus a founder-signed roster
in the neighborhood (hood) dataset (`neighborhood_family_rosters`,
`NeighborhoodFamilyRoster`, digest `identity::neighborhood_roster_digest`).
But the hood dataset sync/mesh path (`sync::roster_body_json` /
`apply_peer_roster_snapshot_verified`) carries only
`neighborhood_members` and `clan_config` — never the family rosters.
So a second box hosting the same neighborhood receives the member
household rows but no roster, and `Store::hood_family_member_authorized`
on that peer can only pass the household founder, not ordinary family
members. A peer box cannot check family membership on its own.

## Principle

Copies only. The home box stays the authority for its family's
roster; peers hold read-only copies and can always re-fetch. A peer
never originates or edits a roster — it only stores a copy after
verifying the household founder's signature, and a newer signed
roster replaces the copy.

## ROUTES (route gate)

None new. Replication reuses the existing hood dataset sync/mesh
path: the signed roster snapshot (`GET /sync/roster`,
`roster_snapshot_response_json`) that already carries
`neighborhood_members` and `clan_config` between paired peer boxes
serving the same dataset. No new route is needed because that
snapshot is already node-signed, freshness-checked, restricted to
paired peers, and already the channel for every other hood record;
adding a second channel would duplicate its trust checks. If a new
route were truly needed it would have to be listed and justified
here first — it is not.

Existing routes reused unchanged: `POST /neighborhood/found`,
`POST /neighborhood/accept`, `POST /neighborhood/roster` (founder
pushes a refreshed signed roster on the home box),
`POST /neighborhood/remove` and `POST /neighborhood/withdraw`.

## Build

1. Export: `roster_body_json` also emits
   `neighborhood_family_rosters`: per roster, the household founder
   pubkey, member pubkeys, `updated_at` (the signed sequence /
   timestamp), and the founder signature, all hex at the JSON layer.
2. Import: the peer parses that array and, per roster, verifies
   the household founder signature over
   `identity::neighborhood_roster_digest` before accepting. A
   forged, malformed, empty-signature, or unsigned roster is
   dropped and logged; it never reaches the store and never
   affects other rosters in the same snapshot.
3. Newer wins: a copy is stored only when its `updated_at` is
   strictly newer than the stored copy's. An older or equal copy
   never replaces a newer one, so a stale snapshot cannot roll a
   family back. This mirrors `handle_neighborhood_roster` and
   `record_family_home`, which already refuse non-newer rosters.
4. Removal drops the copy: when a household's member row is
   tombstoned (`removed` / `withdrawn`), its roster copy is
   deleted — on the peer when the tombstone replicates, and on
   the home box when the remove/withdraw handler tombstones it —
   so a removed household's keys stop passing hood auth and the
   roster stops being advertised.
5. Hood auth on a peer: no auth change is needed.
   `hood_family_member_authorized` already accepts a key that
   appears in an `active` member family's stored roster; once the
   copy lands, member keys pass on the peer exactly as on the home
   box. Non-hood datasets keep `user_exists` exactly as today.

Store support: add `neighborhood_family_roster_delete` and a
verified merge helper (`neighborhood_family_roster_merge_replicated`)
that enforces the signature and newer-wins rules in one place, so
the sync path cannot bypass them.

## Proof bar

Two-store / two-node style tests in the existing sync harness
(`roster_snapshot_response_json` + `apply_peer_roster_snapshot`
with `wire_paired_peer`, as in `roster_snapshot_carries_neighborhood_members`):

- founding on box A (active member row plus founder-signed roster),
  roster appears on box B after one snapshot round;
- a member key from the replicated roster passes
  `hood_family_member_authorized` on B, and an unrelated key fails;
- a forged or unsigned roster is rejected on B (no roster stored,
  member key not authorized);
- an updated roster (newer `updated_at`, new signature) supersedes
  the copy on B, and a stale older roster does not roll it back;
- a removal tombstone replicates and drops the roster copy on B,
  and the formerly-member key no longer passes hood auth on B.

Full cargo test suite green with exact counts.

## Report

Write `~/worker-logs/roster-replication-report.md` with the
mechanism, test counts, and remaining gaps.
