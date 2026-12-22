# BRIEF — Hood pairing query: the column that never reached shipped databases

Backlog thread: `hood-founder-admission-missing-step`. Base: TinywebRust main
`da1b5df`. Branch: `wt-hoodpairing`. Build + fresh review only — do NOT merge,
do NOT redeploy, do NOT re-run any accept.

## The live failure (verified Dec 22, 2026, from the dev node log, exact)

William's invite `5bcb91645ac88e46fe37e5fca6316968` cleared every earlier
gate: the outgoing row carried the name "Lab" and the invited founder pubkey,
his phone admitted in the same action (Lab row pending at 13:04:48 MST), and
the lab accept flipped Lab's member row to ACTIVE on the dev box
(accepted_at 13:05:53) — then the accept's pairing sub-step failed:

```
pairing the family's box failed: sqlite error: no such column:
household_founder_pubkey in SELECT id, node_pubkey, address, gossip_port,
api_port, tls_cert_sha256, status, requested_at, resolved_at
FROM box_pair_requests WHERE household_founder_pubkey = ? AND status = 'approved'
```

Resulting split state: dev shows Lab ACTIVE; the lab invite is still
`delivered`/unresolved; no pairing on either side; `box_pair_requests` empty
on both boxes.

## Diagnosis

### (a) The query, its owner, and what is actually broken

- The failing query is `Store::box_pair_of_family`
  (`rust/src/boxpairing/tables.rs`): "the box `household_founder`'s family
  joined with, while paired." It is reached from `box_pair_for_family` —
  pairing a family's new box first drops its old one
  (`box_pair_drop_family` → `box_pair_of_family`) — and from the withdraw
  path (`rust/src/neighborhood/routes.rs`, `box_pair_drop_family`).
- The live call site was the founding side: `POST /neighborhood/accept` →
  `pair_and_answer` (`rust/src/neighborhood/routes.rs`) →
  `box_pair_for_family`. The member accept commits BEFORE pairing, which is
  why dev kept Lab ACTIVE when pairing failed. The invited side has the
  same exposure one step later (`rust/src/frontdoor/routes.rs` pairs the
  founding box in its own joined hood store); it would have failed there
  next had the founding side answered 200.
- A pair request's identity is its `node_pubkey` (UNIQUE in the table); the
  creation path (`box_pair_upsert_request`) keys on it, and nothing in this
  fix changes that. `household_founder_pubkey` is the boxpairing module's
  own tag recording which family a paired box belongs to:
  `box_pair_for_family` stamps it after approving, `box_pair_drop_family`
  finds the family's box through `box_pair_of_family` and clears it. The
  column is part of the model's written shape — `rust/src/store/schema.sql`
  (the shape of a new database) defines `box_pair_requests` WITH
  `household_founder_pubkey BLOB`. The query is correct against the model.
- What is broken is schema DELIVERY. `rust/src/store/schema.rs`:
  `STEPS = [everything_before_versions, notification_tables]`, and
  `ADDED_COLUMNS` is consumed only inside step 1
  (`everything_before_versions`); `take()` runs only the steps after a
  database's `PRAGMA user_version`. The entry
  `("box_pair_requests", "household_founder_pubkey", "BLOB")` was appended
  to `ADDED_COLUMNS` in commit `db4d33f` (Dec 20) — one day AFTER the steps
  refactor `9c4f88f` (Dec 19) turned step 1 into a shipped step. Every
  already-created database had taken step 1 by then and never re-runs it.
  Verified read-only on Dec 22: dev hood DB, dev primary DB, and lab
  parents DB are ALL at `user_version = 2` with `box_pair_requests`
  columns `id, node_pubkey, address, gossip_port, api_port, status,
  requested_at, resolved_at, tls_cert_sha256` — no
  `household_founder_pubkey`. (`tls_cert_sha256` is present because that
  `ADDED_COLUMNS` entry predates these databases taking step 1.)
- `schema.rs`'s own header states the rule the append broke: "To change
  the schema, add a step at the end, and never edit one that has shipped."
  Appending to `ADDED_COLUMNS` edits step 1 in effect.

### The fix (one owner: `rust/src/store/schema.rs`)

Append a step 3 to `STEPS` that adds the column through the existing
idempotent `add_column` helper (`add_column(conn, "box_pair_requests",
"household_founder_pubkey", "BLOB")` — it checks `pragma_table_info` and
no-ops when the column is present). Fresh databases already get the column
from step 1, so step 3 no-ops for them and `schema.sql` /
`a_new_database_has_the_written_schema` stay green untouched. Shipped
databases at version 2 take step 3 on the next `init_schema()` — every
`Store::open` is followed by `init_schema()` (`rust/src/store.rs`), for the
primary store and every dataset store alike — so each live database gains
the column exactly once, at node start, before any request is served.

No query changes. No changes to `boxpairing/tables.rs`. No new column, no
second writer, no fallback in the pairing path. If you believe a different
fix is the honest one, argue it against this analysis in your report —
do not silently diverge.

### (b) Why the tests passed

Every test store is born fresh (temp dir or in-memory) at `user_version`
0, so step 1 runs and applies all of `ADDED_COLUMNS`, column included.
The end-to-end test `phone_invite_names_household_admits_and_accepts_end_to_end`
(`rust/src/api/tests.rs`) genuinely walks invite → admit → frontdoor
accept and asserts `box_pair_of_family` on BOTH boxes — against newborn
databases. The one tool that looks at shipped shapes,
`copies_of_real_databases` (`rust/src/store/schema_tests.rs`), is
`#[ignore]`d, manual, env-var driven, and only prints differences. No
gate test ever migrates a database that already sits at the shipped
version in the production shape (version 2, column absent). That is the
hole; the regression test below closes exactly it.

### (c) Resume path — no sixth invite

With the fix deployed on BOTH boxes, re-running the lab accept for invite
`5bcb91645ac88e46fe37e5fca6316968` (still `delivered`, expires Dec 23,
~13:04 MST) finishes the join. The design already provides for this:

- Founding side (`rust/src/neighborhood/routes.rs` accept handler): an
  explicit arm matches a member row already `active` with a joining box,
  the same household name, and an `accepted_at` newer than the recorded
  one, and runs `pair_and_answer` all the same — "Accepted already, but
  the family's box never heard back and asks again with a newer
  signature: pair it all the same." The accept signature is re-verified
  on every call and `accepted_at` must be current when a box is
  introduced, so the retry is a fresh founder-signed accept, not a replay.
- Invited side (`rust/src/frontdoor/routes.rs`): the invite is marked
  `accepted` only AFTER pairing succeeds, and the handler's own comment
  states "a retry of the acceptance finishes what failed";
  `join_neighborhood` is idempotent and the failed attempt's join was
  undone, so the retry re-joins cleanly, pairs the founding box in the
  joined hood store, resolves the invite, and returns 200.

Preconditions: the fix deployed on both boxes first (each side pairs in
its own store and would hit the same missing column), and the retry
before the invite expires. This brief does NOT run the retry — build and
review only; Muse runs it after merge + redeploy.

## Hierarchy and ownership

Schema delivery has one owner: `STEPS` in `rust/src/store/schema.rs`.
This change follows that module's own stated rule (append a step; never
edit a shipped one) and reuses its one column-adding helper. The
boxpairing module keeps sole ownership of `box_pair_requests` reads and
writes; no accessor, route, or app changes.

## ROUTES (copied from the box parser, rust/src/api/paths.rs)

The fix touches no route. These are the routes the accept flow walks and
the regression story is told against (both dispatched under the dataset
prefix `/d/<dataset>/...`):

- `"/neighborhood/accept" => Route::NeighborhoodAccept` — "`POST /neighborhood/accept` — household founder accepts admission" (paths.rs route table; handler `handle_neighborhood_accept`, neighborhood/routes.rs; its `pair_and_answer` is the live failure site)
- `"/frontdoor/inbox/accept" => Route::FrontdoorAccept` — "`POST /frontdoor/inbox/accept` — founder buy-in from the inbox" (paths.rs route table; handler in frontdoor/routes.rs; the resume path of section (c))

## Required regression test (red first)

Build a store in the PRODUCTION shape by hand — the pattern
`Store::upgrade_from_start` (rust/src/store.rs) exists for: "tests that
put it in an older shape by hand." Concretely: open a fresh file-backed
store, remove the column (`ALTER TABLE box_pair_requests DROP COLUMN
household_founder_pubkey`, or any construction that leaves the table
indistinguishable from the verified live shape: `user_version = 2`,
`tls_cert_sha256` present, `household_founder_pubkey` absent), set
`PRAGMA user_version = 2`, close. Reopen through the normal path
(`Store::open` + `init_schema`), then exercise the pairing owner end to
end: `box_pair_for_family` (pair a family's box), `box_pair_of_family`
(read it back by the household founder), `box_pair_drop_family` (drop
it). On main `da1b5df` this test MUST fail with the live error
(`no such column: household_founder_pubkey`); with step 3 it passes.

Demonstrate the red state: apply ONLY the test to a clean checkout of
main in a scratch worktree, run it, and include the failure output in
your report. Then the full gate in the branch worktree. Do not weaken
the existing end-to-end test; it stays green.

## Gate and report

- Gate: `cargo test --manifest-path rust/Cargo.toml` fully green.
- Report at `~/worker-logs/hoodpairing-report.md`: the red output, the
  green output, gate counts, the diff summary vs this brief, and the
  resume-path confirmation from section (c) re-checked against the
  final code.
- Write `/tmp/hoodpairing.done` only when the work is verified complete.

## NO SHORTCUTS (William, Dec 16, 2026)

No shortcuts or weak shims — no special cases fitted to one setup, no
cross-scope state borrowed because it is nearby, no second writer or
second format for a record, no silent fallback masking a broken path, no
copy-pasted rule where one owner belongs. If the only way to make it
work is a shortcut, the model is wrong — fix the model (ownership,
hierarchy, the shared gate) and say so in the report.

## Hard rules

Do NOT merge. Do NOT redeploy. Do NOT re-run any accept. Never touch
floyd (prod). Delete nothing on spark. No Mac or phone work.
