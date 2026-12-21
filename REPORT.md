# REPORT — submit-chain-double-lock (Wave 1, Dec 20, 2026)

## Bug

In `submit_envelope` (`rust/src/content/routes.rs`, the one way a member's record gets in via `handle_content_submit` → `submit_envelope`, also reused by the events and watch routes), the chain check and the envelope save ran under two separate acquisitions of the store lock, so two submits at the same instant could both pass the chain check with the same seq and both land.

## Exact two-lock split (pre-fix evidence)

Pre-fix `rust/src/content/routes.rs`:

- Lock acquisition 1 (check), lines 167–176: `let store = crate::store::lock_store(&state.store);` then `kind.check_submitted(&here, envelope, requester, now_epoch())`, after which the guard dropped. For game records this runs `ContentKind::check_submitted` (`rust/src/content/mod.rs:322-339`) → `RecordKind::check_follows` (`rust/src/games.rs:568-572`) → `check_chain` (`rust/src/games.rs:514-532`), which reads the projection via `Store::game_setout` / `Store::game_chain_len` (`rust/src/games/tables.rs:107-129`).
- Lock released; digest/expiry computed unlocked (old lines 185–188).
- Lock acquisition 2 (save), old lines 189–212: a fresh `lock_store(&state.store)`, then dedup (`gossip_store_has_seen`), `gossip_store_save_envelope`, `gossip_store_mark_seen`, optional `log_share`, and the read-table projection (`(table.project)(&store)`).
- (A third, earlier acquisition at old lines 127–140 read guest standing; the post-save `Then::FreeFiles` sweep at line 236 still takes the lock separately — it runs after the save is committed, is idempotent, and is not part of check-and-save.)

Between acquisitions 1 and 2 nothing serialized the pair: a second thread could run `check_chain` against the not-yet-updated projection, see the same next seq, and then also save.

## Which existing lock/store owns check+save, and why

`ApiState.store: Arc<Mutex<Store>>` (`rust/src/api.rs:191-192`), taken only through `crate::store::lock_store` (`rust/src/store.rs:320-338`). That single `Store` owns the one SQLite connection (`Store.conn`, `rust/src/store.rs:340-345`) behind both sides of the race: the envelope store (`gossip_store_save_envelope` / `gossip_store_has_seen` / `gossip_store_mark_seen`) and every read-table projection the chain check reads — for games, `game_records`, which `game_setout`/`game_chain_len` project-on-read from the same connection. It is therefore already the existing owner of both the check and the save; the fix holds its guard across both instead of adding any second lock, second writer, or parallel path.

## Fix

`rust/src/content/routes.rs` (`submit_envelope` only; no route, wire, or format change):

- The pure digest/expiry computations (`location_store_compute_digest_envelope`, `gossip_validation_expiration`) now happen before the lock.
- One `lock_store(&state.store)` guard now spans, in the original order and with identical refusal codes/messages: guest-standing check, relay refusal, members-may-submit refusal, `kind.check_submitted` (including `check_chain` against the projection), dedup, `gossip_store_save_envelope`, `gossip_store_mark_seen`, `log_share`, and the read-table projection. The guard drops before the post-save `Then` handling (wake spawn / tombstone sweep) and the gossip rebroadcast, exactly where the old save block ended.
- A second submit with the same seq now cannot run its chain check until the first has saved and projected, so it sees the advanced chain length and gets the unchanged refusal `400 "Record seq is not the next chain position"`.

No shortcuts: no special cases, no cross-scope state, no second writer or format, no fallback, no copied rule — only the existing owner's guard held across the existing check and save.

## Regression test

`rust/src/api/tests/game_routes.rs::concurrent_submits_with_the_same_seq_only_one_lands`: over four games, eight barrier-synchronized threads concurrently submit distinct seq-1 game-record envelopes (alternating the two players) through `submit_envelope`. It asserts exactly one `Accepted`, the other seven get status 400 with the identical chain-refusal text, and the stored chain is setout + exactly one move (`game_chain_len == 2`).

- Against the old split it failed on the first game: 4 of 8 concurrent seq-1 submits were accepted (`assertion left == right failed: game 21: only one seq-1 move may land, got [(202, "accepted"), (400, ...), (202, "accepted"), ...]`, left: 4, right: 1).
- With the fix it passes deterministically.

## Verification (fresh runs)

- `cargo test --lib concurrent_submits_with_the_same_seq_only_one_lands` (in `rust/`): 1 passed, 0 failed.
- `cargo test --lib` (in `rust/`): **723 passed, 0 failed, 3 ignored** (726 total). No relay code was touched; the relay refusal branch moved inside the same guard unchanged and is covered by this suite.
