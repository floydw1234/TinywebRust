# BRIEF — Shim API raw SQL (Store owns all SQL)

Repo: worktree `~/tw-wt-aprawsql`, branch `wt-aprawsql`, from
`main` @ fa87a90. Backlog: `shim-api-raw-sql`. Shim audit file
`~/workspace/tinywebrust/shim-audit-2026-12-15.md` was not present
on this box; scope below is from direct inventory of `api.rs` /
`store.rs` at base (worktree `api.rs` is byte-identical to
`~/TinywebRust/rust/src/api.rs`).

## Hierarchy and ownership

- **`Store` (`rust/src/store.rs`) owns all SQL** — schema, rows,
  and the derived-role rule for `users` rows. Handlers in
  `api.rs` own HTTP shape, auth gates, and JSON/protobuf mapping;
  they lock `ApiState.store` and call Store methods. They never
  borrow the raw `rusqlite::Connection`.
- **`Store::connection()` was the escape hatch** that let the API
  layer run SQL. Its only production callers were the four sites
  below (every other caller is `#[cfg(test)]` fixture code in
  this crate; no bin uses it). It becomes `#[cfg(test)]` so the
  boundary is compile-enforced: production handlers cannot
  borrow the connection, test fixtures still seed tables Store
  only reads. Test-module SQL in `api.rs` tests is unchanged.
- **Production raw SQL in `api.rs` at base is exactly four
  sites** (scan of all non-`store.rs` modules, production code
  only — no other module has any):
  1. `DatasetRouter::rollback_unfounded` (api.rs:2914) — three
     `DELETE`s (clan_config row; founder's `neighborhood_members`
     and `neighborhood_family_rosters` rows) with every error
     discarded via `let _ =`. The silent discard is the defect:
     a failed undo left a half-founded dataset served as live.
  2. `handle_get_users` (`GET /users`, api.rs:4931) — inline
     `SELECT pubkey, username, age FROM users WHERE is_active=1
     AND COALESCE(membership_kind,'resident') != 'helper' ORDER
     BY username`, plus a stray `let _ = store.users_member_role_init()`.
  3. `handle_household_devices` (`GET /household/devices`,
     api.rs:7379) — a second, drifted copy of the same listing
     (`SELECT pubkey, username FROM users WHERE is_active=1
     ORDER BY username`; its own comment claims it is "the same
     member listing as `GET /users`"). The drift is the helper
     filter and the `age` column.
  4. `blob_still_referenced` (api.rs:9253, called from
     `DELETE /watch/items/:id` cleanup) — inline
     `SELECT COUNT(*) FROM missed_notes WHERE voice_blob_id=?`,
     with `missed_notes_project_pending()` projection duplicated
     at the call site instead of inside the missed-notes owner.

### New Store owners (no second writer, no copy-pasted rule)

- **`Store::neighborhood_rollback_unfounded(founder)`** — the
  single writer that undoes a partial founding: one
  `BEGIN IMMEDIATE`…`COMMIT` transaction (rollback on error)
  deleting exactly the three row sets site 1 deleted. Errors
  surface as `store::Error`; the api caller logs with
  `eprintln!` (same pattern as `persist_created`) instead of
  discarding. Tables are initialized first, as in sibling
  Store methods, so a missing table is an error, not silence.
- **`Store::active_users_list(include_helpers)`** +
  **`ActiveUserRow { pubkey: [u8; 32], username: String,
  age: Option<i64> }`** — the one owner of the active-users
  listing both routes share. `include_helpers=false` is
  `GET /users` (residents: helpers excluded, as its comment
  already states); `true` is `GET /household/devices` (whole
  household directory, helpers included so a founder can revoke
  a helper's device). Ordering (`ORDER BY username`), active
  filter, and helper rule live in one SQL statement in Store;
  the method initializes the `users` role/kind columns first,
  like `roster_users_list`. Typed rows follow the
  `RosterUserRow` precedent: a stored pubkey that is not
  32-byte hex now fails the listing (500) instead of being
  echoed verbatim by `/users` or skipped by
  `/household/devices`. /users and household-devices error
  bodies become the sibling handlers' `"Store error"` (500
  status unchanged; the old `"Prepare error"`/`"DB error"`
  texts named SQL the handler no longer owns).
- **`Store::missed_notes_any_voice_blob(blob_id)`** — projects
  pending missed notes (as `missed_notes_for_callee` already
  does internally) and answers existence via
  `SELECT 1 … LIMIT 1`. `blob_still_referenced` keeps its
  fail-closed rule (Err ⇒ referenced) in api, where the
  keep-the-bytes decision belongs; the duplicate projection
  call at the api site goes away.
- **Home-founder derivation: one Store owner.** `api.rs`
  re-derived "the founder row" by listing every user and
  scanning for `role == Founder` at seven sites
  (`dataset_founder_pubkey`, `dataset_founder_id` home branch,
  `founding_founder_authorized`, the device-replication check
  in `replicate_hood_family_devices_from_home`, both
  `/neighborhoods/create` founder gates, and
  `handle_remote_invite_get`'s household id), while other
  handlers already used `Store::member_role_founders_pubkey`.
  Two derivations of one fact is the copy-paste defect. Fix:
  `member_role_founders_pubkey` becomes the single derivation
  (derived role, matching `roster_users_list`: role text
  `'founder'` and not fledgling, first by pubkey — deterministic
  where the old `LIMIT 1` was unordered; the single-founder
  invariant is already enforced by the roster-merge writers),
  plus `member_role_is_founder(pubkey)` for the two any-match
  sites, preserving their semantics exactly. Every api site
  above becomes a Store call under its existing lock, keeping
  its existing error mapping (`Err` ⇒ `None`/false at each
  site, gates unchanged in shape). Hood-founder resolution is
  untouched (already Store-owned since wt-shimfounder).
- **Deliberately unchanged:** `primary_family_member_pubkeys`
  (api.rs:1811) stays an api founding-projection rule over
  typed `RosterUserRow` fields (Store owns the derivation of
  `is_active`/`removed_at`/`membership_kind` on those rows).
  Its filter (active + not removed + resident, pubkey order)
  is a different listing from `active_users_list` (username
  order, no removed filter, feeds the signed family roster),
  so it is not the duplicate being removed. No route, method,
  or JSON field shape changes anywhere.

Overlap: builds on merged wt-shimfounder / wt-shimhoodstate /
wt-shimsaferemoval (base fa87a90). Touches the same founding
paths as those slices only where the founder scan moves.

## ROUTES

Router-level routes (matched in `DatasetRouter::handle_dispatch`
before `route()`):

```
"GET /datasets"
"/neighborhoods/create"
```

Exact-match parser lines from `route()` in
`rust/src/api.rs` (copied from `~/TinywebRust` at base; rows
touched by this slice — `/datasets`, organizer, invite and
remote-invite/redeem change only through the
`dataset_founder_pubkey`/`remote_household_id` helper bodies
delegating to Store):

```
        "/users" => Route::Users,
        "/enroll/remote-invite" => Route::EnrollRemoteInvite,
        "/enroll/remote-redeem" => Route::EnrollRemoteRedeem,
        "/neighborhood/organizer" => Route::NeighborhoodOrganizer,
        "/household/devices" => Route::HouseholdDevices,
        "/neighborhood/accept" => Route::NeighborhoodAccept,
        "/neighborhood/found" => Route::NeighborhoodFound,
        "/neighborhood/invite" => Route::NeighborhoodInvite,
        "/neighborhood/roster" => Route::NeighborhoodRoster,
```

Prefix parser lines from `route()` (verbatim):

```
            if let Some(rest) = path.strip_prefix("/watch/items/") {
                if !rest.is_empty() && !rest.contains('/') {
                    return Route::WatchItem {
                        item_id: rest.to_string(),
                    };
                }
            }
```

(`DELETE /watch/items/:id` blob-byte cleanup calls
`blob_still_referenced`, the missed-notes site.)

## Verify

`cd rust && cargo test --lib` foreground with exact pass counts
in report; plus a production-code grep gate: no
`.connection()` / `prepare` / `execute` / `query_row` /
`query_map` / `rusqlite` remains in `api.rs` outside
`#[cfg(test)]`.

## AMENDMENT (implementation finding, Dec 16, 2026)

`neighborhood_rollback_unfounded` is **not** one
`BEGIN IMMEDIATE` transaction, contrary to the first draft
above. The existing test
`found_create_failed_founding_leaves_no_half_created_dataset`
poisons `neighborhood_members` (table without the founder
column) so founding fails after the clan-config write; the
old code's independent statements deleted the clan config
while the member delete failed silently. Atomic rollback
would restore the clan config and strand the half-founded
dataset, defeating the compensation. Correct model: each
delete is an independent compensation — all are attempted,
the first error is surfaced (api logs it), nothing is
discarded. The defect being fixed was the silence, not the
independence.
