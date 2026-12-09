# BRIEF — Live lab proof for Neighborhood P2 + P3 (merged Dec 9)

P2 (d035aaa) and P3 (2e84b43) are merged to rust-port and deployed to
dev/lab, full suite 520 green — but NEITHER has its live lab proof yet.
Unit tests are not proof. This job runs the proof criteria from
BRIEF-p2-neighborhood.md and BRIEF-p3-helper-membership.md LIVE against
the two-node lab fixture (spark network namespaces twlab / twlab2;
nodes ~/tinyweb-node-lab and ~/tinyweb-node-lab2; both already running
the merged build — restart them on the current rust-port binary if
needed, kill and start as SEPARATE commands, never in one script).

Work in a fresh worktree ~/TinyWebC-wt-labproof on branch
feat/labproof-p2p3 from rust-port. Proof scripts/harness you write go
in that worktree (rust/tests/ or a scripts/ file, whichever fits the
existing lab harness — look at how previous lab proofs were driven,
e.g. start-lab-relayproof.sh and the P1 multidataset proof). Do NOT
merge. Do NOT touch the prod box, the dev household's data, or William's
dev node data — lab only.

P2 criteria (report PASS/FAIL + observed output for each):
1. Household on box A joins a neighborhood founded on box B; both
   signed approvals recorded in the neighborhood roster.
2. Neighborhood records created on either box replicate to both.
3. Home-household records never appear on the other box.
4. LIGHT member box refuses a neighborhood box share (403) and
   produces no classification/scan of neighborhood traffic.
5. Kill the founding box; neighborhood still fully usable from the
   other box. (Restart the lab founding box afterwards.)
6. Cross-dataset isolation: signed reads across datasets refused.

P3 criteria (same report style):
1. Helper administers: a role change AND an enrollment approval by
   the helper succeed.
2. Helper has no room and appears in no resident listing.
3. Helper cannot be set as a monitoring target (refused + logged).
4. A live resident enrollment still works unchanged.

If a criterion fails, diagnose to root cause in the report; fix ONLY
if the fix is small and clearly in the merged P2/P3 code, commit the
fix separately on the same branch, re-run the full cargo suite fresh,
and say so plainly. If it is not small, stop at diagnosis.

Finish: append a results section to this brief file IN THE WORKTREE,
commit everything on feat/labproof-p2p3, and give a final report:
per-criterion PASS/FAIL with the commands and observed results,
suite counts if you re-ran it, and anything left unproven.

## Results (Dec 9, 2026, feat/labproof-p2p3, live lab)

Harness: `scripts/labproof_p2p3.py` (phases setup/records/light/
afterkill/p3), run from the host against Box A `10.99.1.2:8001`
(twlab, ~/tinyweb-node-lab) and Box B `10.99.2.2:8002` (twlab2,
~/tinyweb-node-lab2). Identities are deterministic
(seed = sha256(label)): neighborhood founder NF
`1ed3b5fe...6b72`, household-A founder HF `878c6b84...8a1c`.
Fixture notes: twlab2 had no veth (loopback only), so a host-routed
veth pair was added (host 10.99.2.1, twlab2 10.99.2.2, cross routes
via the host, ip_forward=1) — lab fixture only. Both nodes were
restarted on the worktree binary (kill and start as separate
commands): A with `TINYWEB_DATASETS=parents,hood,housea`, B with
`TINYWEB_DATASETS=hood` (plus its existing light.env). The hood
replica on A was seeded with the same NF founder via
`/d/hood/setup/founder` (a replica with no enrolled parent cannot
approve a box pairing); the neighborhood roster, records, and caps
then replicated by the per-dataset sync itself. Household A for
P3 is the `housea` dataset founded by HF on box A.

### P2 — all PASS

1. PASS — `POST B /d/hood/neighborhood/admit` (NF) then
   `POST B /d/hood/neighborhood/accept` (HF) -> 200 active with
   both signatures; after sync, `GET A /d/hood/neighborhood/members`
   as NF -> 200 count 1, same active row, both
   `admit_signature`/`accept_signature` present.
2. PASS — event `hood-event-from-b` created on B (`POST /d/hood/events`
   -> 202) listed on A; `hood-event-from-a` created on A listed on B
   (wait loops over the 60 s sync rounds).
3. PASS — `housea-home-only` created on A housea (202); after a sync
   round it is in neither A nor B hood event lists and
   `GET B /d/housea/setup/status` -> 404.
4. PASS (after fix below) — After restarting A,
   `GET A /datasets` shows hood `posture: light` (log: `dataset
   "hood": ... posture=light (neighborhood default
   (foreign-founded))`). NF marked both boxes key-holders
   (`PUT B /d/hood/family/box-capabilities` -> 200), caps synced to
   A (A reader `69d0b755...` key_holder true), then a valid box
   share `POST A /d/hood/content/submit` -> 403 `Group key share
   rejected: this box runs light for this dataset and does not
   accept box shares`. Hood DB on A: sessions=0,
   monitoring_flags=0 (no classification/scan state).
5. PASS — B killed (confirmed down); on A: members list 200,
   new event `hood-event-after-b-kill` created 202 and listed.
   B was then restarted (separate command); after a sync round B
   lists all three hood events including the after-kill one.
6. PASS — Signed reads across datasets all 401 `User not
   registered`: HF->A `/d/hood/users`, NF->A `/d/housea/users`,
   NF->A primary `/users`, HF->B `/d/hood/users`.

### P3 (in housea on box A) — all PASS

1. PASS — Helper enrolled by HF via v3 (`membership_kind: helper`,
   role user). Helper then approves resident-two's enrollment
   (`POST /d/housea/enroll/approve` by helper device -> 200
   approved) and changes a role (`POST /d/housea/family/roles` by
   helper: resident-one user->fledgling -> 200).
2. PASS — `GET /d/housea/users` and `GET /d/housea/family/roles`
   `residents[]` exclude the helper; `members[]` includes it marked
   `membership_kind: helper`; `GET /d/housea/locations` has no
   helper entry (count 0).
3. PASS — Founder enables monitoring (`PUT /family/monitoring`
   -> 200), then `PUT /family/visibility` targeting the helper ->
   403 `Helper members cannot be monitoring targets`; node log:
   `api family-visibility: rejected put: helper target cannot be a
   monitoring target`.
4. PASS — Resident-one enrolled by the founder as resident (200),
   resident-two (by the helper) is listed in `/users`, and
   resident-one's fledgling role set by the helper is held in
   `/family/roles`. Full suite green (below).

### Fix made (small, in merged P2 code, separate commit b7ce653)

P2-4 first failed as a true LIGHT refusal: the box share got a
generic share error because an extra (neighborhood) dataset never
records the box's own reader pubkey in its own box_capabilities
(`household_record_own_reader_pubkey` was called only for the
primary store at startup), so a share addressed to that box is
never recognised as a box share on that dataset. Fix:
`rust/src/lib.rs` startup now self-asserts the reader for every
extra dataset as for the primary (+18 lines). After rebuild and
restarting both nodes, P2-4 passes with the exact LIGHT 403
above. Full cargo suite re-run fresh after the fix: **520 lib
tests passed, 0 failed (2 ignored) + 9 relay tests passed**.

### Left unproven / notes

- The A hood replica was founder-seeded with the same NF key
  before pairing (bootstrap limitation noted above); roster,
  event, and caps replication themselves were proven live, not
  seeded. A product flow for first-seeding a member box's
  neighborhood dataset is not specified in the briefs.
- No NEEDS-WILLIAM items. Prod and dev household data untouched;
  lab nodes were left running the worktree binary with the hood
  and housea datasets founded as described.
