# BRIEF — Shim typed clan record (typed, signed clan founding record at the store boundary)

Repo: worktree `~/tw-wt-typedclan`, branch `wt-typedclan`, from `main`
@ fa87a90. Backlog: `shim-typed-clan-record`. Shim audit file
`~/workspace/tinywebrust/shim-audit-2026-12-15.md` was not present on
this box (checked Dec 16, 2026).

## Hierarchy and ownership

- **Hood dataset (`Store`)** owns the founding record. The clan
  founding record lives in the hood dataset's `household_config`
  table under key `clan_config`; **`ClanConfig` in `rust/src/store.rs`
  is the sole typed record** for it. One owner, one format:
  - parse: `ClanConfig::from_json_value` / `from_json_str` (already
    the only read parse since B2 `6ed8c69` — stored blob, sync wire
    value, and founder resolution all read through it);
  - serialize: new `ClanConfig::to_json_value` — the only writer of
    the JSON shape (replaces the copy in `api.rs`);
  - signature check mapping: new `ClanConfig::signature_valid()`
    calls `identity::verify_clan_founding` over its own fields —
    the one place that maps typed fields to the digest primitive
    (`identity.rs` keeps owning the digest bytes);
  - persistence: new `Store::clan_config_set(&ClanConfig)` (sole
    writer; serializes internally, `updated_by` = the record's
    founder, `updated_at` = `founded_at`), `Store::clan_config_get`
    (sole reader, over a now-private raw SQL read), and
    `Store::clan_config_clear()` (sole deleter, for founding
    rollback).
- **Signature verification stays at the ingest gates**, exactly as
  for every sibling signed record (`neighborhood_member_admit`,
  `neighborhood_family_roster_set`, founding invites): the founding
  handlers verify the founding signature over the request before
  constructing/persisting the record (401 preserved), and sync
  verifies an incoming snapshot's clan record before applying it.
  The store setters store typed records; they do not re-verify.
  What changes is only that those gates now call the one
  `signature_valid()` mapping instead of re-listing the fields.
- **`api.rs` owns HTTP only**: request normalization and defaults in
  the two founding handlers (`POST /neighborhoods/create` found
  mode, `POST /neighborhood/found`) stay handler-local — they are
  request shapes, not the stored record — but they construct a
  typed `ClanConfig` and hand it to `Store::clan_config_set`. The
  API-layer serializer `clan_config_json` is deleted; responses use
  `ClanConfig::to_json_value()` (identical fields).
- **`sync.rs` owns snapshot transport and precedence**, not the
  record format: emission goes through
  `store.clan_config_get().map(to_json_value)` or `Null`; ingest
  parses via `ClanConfig::from_json_value`, verifies via
  `signature_valid()`, applies precedence against the verified
  local record, and persists via `clan_config_set`.

## What retires (the remaining parsers/writers after B2)

1. `Store::clan_config_raw_set(raw_json: &str, …)` — untyped writer:
   any caller could store any string (partial, forged-signature, or
   extra-field blobs), which then read back as `None` — a second
   format silently masked as unfounded. Deleted; production callers
   (both founding handlers, sync apply) use `clan_config_set`.
   Tests that seeded fixtures through it now construct a typed
   `ClanConfig`; tests that plant a *corrupt* on-disk blob (partial
   clan blob cases) write it with direct SQL in the test, which is
   corruption injection simulating disk state, not a production
   writer.
2. `Store::clan_config_raw_get` (public raw read) — demoted to a
   private SQL read inside `clan_config_get`. Copy-between-stores
   test helpers now copy the typed record (`clan_config_get` →
   `clan_config_set`).
3. `api.rs::clan_config_json` — second serializer of the record
   shape. Deleted; `ClanConfig::to_json_value` is the only one.
4. `sync.rs::roster_body_json` raw passthrough (`clan_config_raw_get`
   + untyped `serde_json::from_str`, `Null` on parse failure) — the
   last unparsed emission B2 explicitly left ("Sync snapshot
   emission still passes the raw blob through unparsed"). A partial
   or malformed stored blob was shipped to peers as-is even though
   every reader treats it as unfounded. Now emission is typed or
   `Null`, so a blob is a full valid `ClanConfig` everywhere or
   nowhere, in both directions.
5. `DatasetRouter::rollback_unfounded`'s direct
   `DELETE FROM household_config WHERE key = 'clan_config'` — the
   clan row now clears through `Store::clan_config_clear`. (Its
   member/roster deletes are founding-transaction undo across
   other tables, not clan-record format, and stay as-is.)

Behavior changes, stated plainly:

- Sync emission of a partial/malformed stored clan blob changes
  from raw passthrough to `Null` (unfounded) — consistent with
  every reader; peers already refused such blobs at parse.
- Sync ingest no longer stores the wire JSON verbatim (unknown
  extra fields preserved); it stores the canonical typed
  serialization. Unknown fields were always ignored by the parse.
- Wire response shapes for founding/clan routes are unchanged:
  same fields, same values, produced by the moved serializer.

## ROUTES

Parser lines copied exactly from `route()` in `rust/src/api.rs`
(`~/TinywebRust`, identical at fa87a90). Hood datasets serve these
under `/d/<hood>/…`.

Router-level route (matched in `DatasetRouter::handle_dispatch`
before `route()`; its found mode writes the clan record and its
rollback clears it):

```
"/neighborhoods/create"
```

Exact-match parser lines from `route()`:

```
        "/sync/roster" => Route::SyncRoster,
        "/neighborhood/found" => Route::NeighborhoodFound,
        "/neighborhood/clan" => Route::NeighborhoodClan,
```

`"/sync/roster"` covers both directions: `GET` serves
`roster_snapshot_response_json` (emission above), and the same
snapshot shape is what sync ingest applies
(`apply_peer_roster_snapshot_verified`). The founder resolver read
(`Store::hood_neighborhood_founder_pubkey` → `clan_config_get`)
already goes through the one parse since B2 and is unchanged.

## Verify

`cd rust && cargo test` foreground with exact pass counts in report
(baseline at fa87a90: `cargo test --lib` 601 passed, 0 failed,
2 ignored). New coverage: `ClanConfig` JSON round-trip through the
one serializer/parser pair, and sync emission of a partial stored
blob as `Null`.
