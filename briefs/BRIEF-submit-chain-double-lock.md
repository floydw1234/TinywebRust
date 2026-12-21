# BRIEF — submit-chain-double-lock (Wave 1, Dec 20, 2026)

Backlog: submit-chain-double-lock (p2). Found by Claude in content-kinds slice 1: the submit route checks the chain and saves under two separate locks — two moves at the same instant could both land with the same seq. Fix: check and save under one lock, with a concurrency test. Not yet reproduced; found by code reading.

## Hierarchy / ownership
The content submit path is the ONE way a member's record gets in (server `rust/src/content/routes.rs`: `handle_content_submit` -> `submit_envelope`). The chain check (`crate::games::check_chain` against the projection, per games.rs) and the envelope save/projection must become atomic under the single lock/store owner that already owns that state — do not add a second lock, a second writer, or a parallel path. State in your report exactly which existing lock/store owns the check+save, and why that is the existing owner.

## ROUTES (copied from the box parser, rust/src/content/routes.rs)
- POST /content/submit — `handle_content_submit(state, request)`: TWREQUEST-authenticated enrolled member, body is one signed Envelope protobuf; empty body 400, body > MAX_BODY_BYTES 413, invalid protobuf 400; success 202 {"status":"accepted"} or {"status":"duplicate"} via `submit_envelope`.
- No other route changes. No wire/format change.

## Work
1. Locate the exact two-lock split (file:line evidence) in submit_envelope / its callees.
2. Make chain-check + save atomic under the one existing owner lock. Keep all refusal codes/messages identical.
3. Add a concurrency/regression test that would fail on the old split (two concurrent submits with the same seq — only one accepted).
4. Run cargo test --lib (and relay tests if touched) fresh; report exact counts.
5. Write REPORT.md in the worktree root + a /tmp/submitlock.done marker only when verified complete.

## NO SHORTCUTS (verbatim in substance)
No shortcuts or weak shims — no special cases fitted to one setup, no cross-scope state borrowed because it is nearby, no second writer or second format for a record, no silent fallback masking a broken path, no copy-pasted rule where one owner belongs; if the only way to make it work is a shortcut, the model is wrong — fix the model (ownership, hierarchy, the shared gate) and say so in the report.
