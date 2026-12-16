# BRIEF — Harness fix: B-applied gate before rejoin, founder-signed roster at found/accept

Repo: worktree `~/tw-wt-harnessfix`, branch `wt-harnessfix`, from
`wt-labproof3` @ `3bae1f5` (the reviewed withdraw-harness fix).
Tag for report/done: `harness-fix`. This brief is committed before any
code; the only code file changed after it is
`scripts/labproof_founding.py`. No product code (`rust/`) is touched, no
model question is decided here, no merges, no pushes.

## Hierarchy fit (who owns what — unchanged by this task)

`scripts/labproof_founding.py` is the **founding proof harness**: a
bench-side driver standing in for the founding client. It owns only its
own observation sequence and its own founder test identities. It is not
a product writer and introduces no second writer or second format for
any record. The existing owners keep their current roles:

- **The box (TinywebRust, unchanged owner):** hood founding/accept
  handlers, the single roster writer `record_family_home`, the single
  roster verifier `parse_family_roster_body`, snapshot export/import in
  `sync.rs`, the replicated roster merge in `store.rs`
  (`neighborhood_family_roster_merge_replicated`), and the
  retirement gate (`hood_retirement_due` / `maybe_retire_neighborhood`)
  are all product-owned and untouched. The peer refusal of an unsigned
  roster (`sync roster: refused neighborhood family roster …: founder
  signature invalid`) is correct by design and stays.
- **The roster merge (unchanged owner):** only a roster signed by the
  household founder's member key may replicate. An unsigned
  box-derived placeholder is local-only by design (see
  `~/worker-logs/unsignedroster-diag-report.md`, sections 1–2). This
  task does not loosen, special-case, or bypass that gate in any way.
- **The founding client / harness (this script):** the holder of the
  founder member keys, hence the only possible producer of a roster
  signature. The missing step is in the founding sequence here: supply
  the founder-signed `family_roster` at found/accept, exactly as
  `scripts/labproof_serverpurge.py` already does for household B (same
  record shape, same digest, same signing owner — the founder member
  key — no second format).
- **Harness observation (this script):** polls must observe state at
  its owner and must not credit a stale row. The rejoin poll's owner
  for "B applied the withdraw" is B's own members endpoint showing the
  retirement (HTTP 404 under current purge-on-withdraw semantics, or a
  `withdrawn`/`removed` row under a visible-tombstone model). The
  harness sequences its own polls; no product state is borrowed.

No shortcuts (William, Dec 16, 2026): no special cases fitted to one
setup, no cross-scope state borrowed because it is nearby, no second
writer or second format for a record, no silent fallback masking a
broken path, no copy-pasted rule where one owner belongs.

## Problem 1 — stale-read race (found by labproof-harness-rerun)

`~/worker-logs/labproof-harness-rerun-report.md` (fixed script
`3bae1f5` run verbatim twice on `b0dc90f`, ports 18731/18732): the
script-native EXPECTED-FAIL branch for rejoin-on-B never fired. After
observing the withdraw tombstone at A (first poll, same second), the
harness immediately ran admit/invite/accept and polled
`wait_status(B, …, "active")`, which read B's **pre-withdraw** `active`
row before B's 5s sync applied the tombstone and retired its hood
copy. Post-run probes showed B members at HTTP 404 (retired) in both
runs; the printed `PASS rejoin: active again on B hood` was a stale
read, classified EXPECTED-FAIL in that report, never claimed as a
pass. Owner of the defect: the harness observation sequence in
`scripts/labproof_founding.py` (the rejoin poll ordering), not the
product.

## Problem 2 — unsigned box-derived roster refused every round

`~/worker-logs/unsignedroster-diag-report.md` (verified diagnosis):
`scripts/labproof_founding.py` never signs a roster — the found
request and both frontdoor accepts carry no `family_roster` — so on A
both families take the derived/placeholder branch in
`record_family_home` (empty signature), and B's sync importer refuses
those copies every round (`founder signature invalid`). Member rows
and clan config still replicate; the roster copy itself never lands
on B. The serverpurge script already supplies FB's signed roster at
accept (its `roster_body`, lines 60–64, used at line 156); the
founding script is missing that same client step for both households.
Owner of the missing step: the founding client (this harness). The
box cannot sign — it holds no founder member private key — so no
box-side fix exists or is attempted.

## Fix (script only: `scripts/labproof_founding.py`)

1. **B-applied gate before rejoin.** After the withdraw tombstone is
   observed at its owner (A), and before any rejoin attempt (third
   invite / admit / accept), poll B's members endpoint (bounded poll,
   same 240s/`members()` status-explicit machinery as the existing
   `wait_status`) until B shows it has actually applied the withdraw:
   HTTP **404** (retired hood copy under purge-on-withdraw) or HTTP
   200 with the B row `withdrawn`/`removed` (visible-tombstone model).
   The pre-withdraw `(200, 'active')` row, a `(200, None)` absent row,
   and any other HTTP status are **not** applied evidence — polling
   continues; a non-404 error is never read as retirement. Report the
   gate with its explicit last `(http_status, member_status)`. If the
   bounded poll expires without applied evidence, the gate FAILs
   closed: the harness reports the FAIL and stops the tail — it never
   attempts rejoin on a stale row and never presents a stale
   `(200, 'active')` read as a rejoin pass.
2. **Rejoin-on-B reported as named EXPECTED-FAIL.** With the gate in
   place, the rejoin sequence runs only after B's retirement is
   observed. Under current purge-on-withdraw semantics B's hood stays
   retired (404), so the "active again on B hood" poll times out and
   the existing script-native branch reports
   `EXPECTED-FAIL rejoin: active again on B hood (pending model
   decision: purge-on-withdraw vs visible withdrawn tombstone)` with
   the last HTTP status — never a PASS, never silent, exit nonzero
   while it stands. If a future model makes rejoin genuinely show
   `active` on B after the gate, that PASS is earned post-gate, not
   stale. No other check is weakened.
3. **Founder-signed `family_roster` at found/accept.** Add a
   `roster_body(founder_ident, members, at)` helper identical in shape
   to `scripts/labproof_serverpurge.py:60-64` (digest
   `TWNBHROSTER\0 || founder_pk || le64(count) || sorted member pks ||
   le64(at)`, signed by the founder member key; same record, same
   signing owner, no second format). Supply:
   - FA at found: `"family_roster": roster_body(FA, [FA.member_pk], at)`
     in the `POST /d/hood/neighborhood/found` body, with
     `updated_at == founded_at` (Rust multi-hood test precedent).
     `[FA.member_pk]` is the family's resident set — the same set
     `primary_family_member_pubkeys` derives server-side; both bench
     families are founder-only.
   - FB at accept (initial and rejoin):
     `"family_roster": roster_body(FB, [FB.member_pk], aat)` in each
     `POST /frontdoor/inbox/accept` body, with that accept's timestamp
     (serverpurge accept precedent). B's Front Door handler forwards
     it verbatim to A's hood accept, which verifies it through the one
     verifier (`parse_family_roster_body`) and records it signed via
     the one writer (`record_family_home`); the next sync round then
     stores the copy on B through the unchanged merge.
   No route, handler, writer, verifier, or merge change is involved,
   and the unsigned derived placeholder remains what it was designed
   to be: local-only until the founder's signed roster arrives.

Exit codes unchanged: `0` only when every check passes (no FAIL, no
EXPECTED-FAIL); `1` on any FAIL or standing EXPECTED-FAIL; `2`
remains the pre-existing pair-approve bootstrap stop. The final tally
line names any EXPECTED-FAIL count separately. The docstring flow
summary is updated to state the gate and the signed rosters.

## Routes touched

Same routes as `briefs/BRIEF-withdraw-harness.md` (parser copied there
from the box parser in `rust/src/api.rs` `pub fn route`); no new
routes. This task changes only request bodies/polling on:
`POST /d/hood/neighborhood/found` (adds `family_roster`),
`POST /frontdoor/inbox/accept` on B (adds `family_roster`, forwarded
to `POST /d/hood/neighborhood/accept` on A), and
`GET /d/hood/neighborhood/members` on B (retirement gate poll).

## Scope and verify

- Only `scripts/labproof_founding.py` changes after this brief;
  `rust/` untouched. No merges, no pushes. Foreground only. Scratch
  nodes only on ports >18000; floyd/prod untouched; no Mac simulator,
  ever.
- Verify: `python3 -m py_compile scripts/labproof_founding.py` clean;
  foreground stubbed-logic checks (stale `(200,'active')` does not
  satisfy the gate; 404 does; gate timeout fails closed; signed
  roster digest/signature verify under the founder key and match the
  serverpurge construction byte-for-byte).
- Live verify: run the fixed script **foreground** against two TLS
  scratch boxes on ports 18931/18932 with the `b0dc90f` release binary
  (as in the rerun report), and report exact tallies. Success
  requires: zero `sync roster: refused neighborhood family roster`
  lines in B's node log, and the withdraw/rejoin section ending in
  the named EXPECTED-FAIL (gate observed `(404, None)` on B; rejoin
  poll `(404, None)`), never as a pass.
- Report: `~/worker-logs/harness-fix-report.md`; write
  `/tmp/harness-fix.done` only when verified complete.
