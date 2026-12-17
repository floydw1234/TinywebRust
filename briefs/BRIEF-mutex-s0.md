# BRIEF — Store-mutex S0: site-tagged hold histogram (auth tripwire)

Branch: `wt-mutex-s0` from `main` @ `02c1cff`.
Task: implement ONLY step S0 of the store-mutex audit
(`~/worker-logs/store-mutex-audit-report.md`, §c S0), as directed by the
measurement reports (`~/worker-logs/store-mutex-measure-report.md` §4 and
`store-mutex-measure2-report.md` §6): the auth-hold tripwire (p99 > 2 ms)
cannot be evaluated from outside, so the binary must record store-`Mutex`
hold durations per named site, in-process. Do NOT do S1–S4 sharding or any
store redesign. Do NOT merge. Do NOT touch any real node.

## Scope (S0 only)

- Add one shared instrumentation owner at the `Mutex<Store>`
  guard/acquisition layer recording hold duration per named site.
- Site `auth` covers the three member-auth acquisitions that jointly define
  the auth hold: `authenticate` (`rust/src/api.rs:4752`) plus the two
  follow-up acquisitions in `authenticate_enrolled`
  (`rust/src/api.rs:9265,9273`). All three share one tag deliberately, so
  the tripwire reads one distribution (site=auth p99).
- Expose the histogram through a periodic structured log line (see
  "Diagnostics surface" below).
- Tests: a held instrumented guard records a site-tagged sample;
  uninstrumented paths (`Mutex::lock`, `sync::lock_store`) record nothing.
- Explicitly OUT: S1 (auth split), S2 (blob/sweep move), S3 (scan/verify
  move), S4 (stored digests), S5 (read pool), any new route or endpoint,
  any change to what any guard contains.

## Hierarchy and ownership

- **Store owns all SQL and every dataset row** (`rust/src/store.rs`);
  **the one `Mutex<Store>` per dataset is the consistency gate** (the
  single `Connection` requires single-owner access). This slice changes
  neither: no SQL moves, no guard contents change, no second writer, no
  second record format.
- **Instrumentation observes the gate and owns no dataset state of its
  own.** The new module (`rust/src/mutex_hold.rs`) owns only its
  observation counters (per-site counts, retained hold samples in
  microseconds, min/max/sum) keyed by `&'static str` site tags. It never
  reads or writes dataset rows; dataset state stays owned by `Store`.
- **One shared owner, not per-call-site copies:** all recording flows
  through `mutex_hold::lock_store_site` → `SiteGuard` (drop) → the single
  global registry. Call sites name their site; they own no histogram state.
- **State touched and owners:**
  - `rust/src/mutex_hold.rs` (new): owned by this slice; histogram
    registry + timed guard + snapshot/render.
  - `rust/src/lib.rs`: one `pub mod` line (module wiring) + one emit call
    inside the existing 60 s cleanup thread (that thread already owns
    periodic janitorial work; the emit is observation-only, after the
    cleanup guard is released).
  - `rust/src/api.rs`: three one-line acquisition swaps
    (`.lock().unwrap()` → `lock_store_site(..., SITE_AUTH)`), same
    poison semantics (unwrap), same guard contents.
  - `rust/src/bin/tinyweb-relay.rs`: one emit call in the existing main
    shutdown-wait loop (every 60 s) so relay-process samples are visible;
    same shared function, no new surface.
  - No migration, no schema, no config, no on-disk state.

## Diagnostics surface

The audit's S0 spec says "log per-endpoint p50/p99…" but **names no
existing internal diagnostics/log surface** (no route, no metrics
endpoint — verified by reading the audit's S0 paragraph in full). Per the
task direction, S0 therefore uses a **periodic structured log line** on the
node's existing `eprintln!` log surface (the same surface as the existing
`sync: …` / `api sync: …` lines): one `mutex_hold site=… count=… win=…
p50_us=… p99_us=… min_us=… max_us=… mean_us=…` line per site per 60 s cycle
(`mutex_hold sites=0` when no samples exist). No new route, no new thread,
no new writer for any record.

## ROUTES

**None — no routes touched.** This slice adds no endpoint, changes no
handler dispatch, and alters no request/response shape. Verified against
the box parser: `route()` at `~/TinywebRust/rust/src/api.rs:1145` with the
`Route` enum at `:907`. The three edited acquisitions live in the shared
auth helpers (`authenticate`, `authenticate_enrolled`), which run before
dispatch-specific logic but are not routes themselves; the periodic emit
runs on background threads, not on any request path.

## NO SHORTCUTS check

- No special case fitted to one setup: the timed guard + registry are
  site-generic; `auth` is the first tag, not a fork in the code.
- No cross-scope state borrowed: per-process counters only; nothing read
  from or written to any other dataset, node, or real-node port.
- No second writer or second format for a record: instrumentation writes
  only its own counters and log lines, never dataset rows.
- No silent fallback masking a broken path: poison semantics preserved
  (unwrap where the site unwrapped); uninstrumented paths record nothing
  rather than a fake zero; empty histogram renders `sites=0`, not zeros
  dressed as data.
- No copy-pasted rule where one owner belongs: one guard type, one
  registry, one render function shared by both binaries' periodic loops.
- If this proves impossible without one of the above, the model is wrong:
  fix the model (ownership, hierarchy, the shared gate) and say so in the
  report.

## Verification

- New unit tests in `mutex_hold.rs`: held guard records a site-tagged
  sample (count + magnitude); plain `.lock()` and `sync::lock_store`
  holds record nothing; nearest-rank p50/p99 math; sample-cap vs lifetime
  count; log-line format incl. the empty case.
- Fresh full `cargo test` run in the foreground with exact tallies in the
  completion report (`~/worker-logs/mutex-s0-instrument-report.md`).
