# Brief: self-withdraw keeps a withdrawn flag (backlog hood-withdraw-flag)

Decision (William, Dec 16, 2026 — doc: ~/workspace/tinywebrust/neighborhood-founding-ux.md):
a family that withdraws ITSELF from a neighborhood keeps its local copy of the
neighborhood, flagged withdrawn. Rejoining is an explicit step, never automatic.
Being REMOVED by the neighborhood is different and unchanged: the removed side
purges (hood-removal-purge, already settled).

## Current behavior (diagnosed Dec 16, hoodwithdraw-diag)
Withdraw writes the tombstone, gossips it, peers apply it — then the withdrawing
box PURGES its local hood copy. The founding proof's rejoin check is therefore
EXPECTED-FAIL today.

## Change
1. On self-withdraw, the box keeps the neighborhood record and marks it
   withdrawn (a flag on the same record, written by the same single writer that
   owns neighborhood membership state — no second store, no second format).
2. A withdrawn neighborhood grants no access: roster gates treat withdrawn as
   not-a-member (same refusals as a non-member), but the record remains
   readable locally so the app can show it as withdrawn.
3. Rejoin goes through the existing join/approval path; approval clears the
   flag. No auto-rejoin on replication, no special case.
4. Removal path untouched: a roster that drops the family (removal by the
   neighborhood) still purges the local copy.

## Hierarchy fit / ownership
The flag lives on the neighborhood membership record owned by the box's store
layer — the same owner as the tombstone. API handlers read the flag through the
store; no raw SQL in the API layer, no app-side reconstruction.

## ROUTES
Copy the withdraw / join / roster rows from the box parser
(rust/src/api.rs route table) into the worker report and verify the changed
handlers against them field by field.

## NO SHORTCUTS (William, Dec 16, 2026)
No special cases fitted to one setup, no cross-scope state borrowed because it
is nearby, no second writer or second format for a record, no silent fallback
masking a broken path, no copy-pasted rule where one owner belongs. If the only
way to make it work is a shortcut, the model is wrong — fix the model and say
so in the report.

## Proof
- Full lib suite from rust/ (cargo test -p tinyweb --lib) green; exact counts.
- Update the founding proof harness: the rejoin-after-withdraw check becomes a
  real PASS check (withdraw -> record still present, flagged, access refused ->
  rejoin approved -> flag cleared, access restored). Run it live on two
  scratch boxes and report the counts.
- Commit on wt-withdrawflag. Report: ~/worker-logs/withdrawflag-report.md,
  then touch /tmp/withdrawflag.done.
