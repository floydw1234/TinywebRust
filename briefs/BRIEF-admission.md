# BRIEF — hood-founder-admission-missing-step (Wave 9 member 1, server)

Backlog item: hood-founder-admission-missing-step (p1). Repo: TinywebRust, branch wt-admission, base main 1a23e85.

## Live failure (Dec 22, 2026, after Wave 8 landed)
The founder-signed accept of neighborhood invite 465d275c (lab parents joining dev Dev) passed the household-name gate and the cert gate (accept forwarding completed over the founding box public name, devbox.tinyweb.win), then the founding box refused: 404 "No pending admission for this household" (neighborhood/routes.rs handle_neighborhood_accept, ~line 312; dev log: "accept without prior admission"). The founding box expects a prior founder-admission record (POST /neighborhood/admit, neighborhood/routes.rs:134, digest in identity.rs neighborhood_admit_digest). Nothing in the phone-initiated invite flow records one. The invite expires Dec 23, 2026 09:25:07 MST.

## Task
1. DIAGNOSE from code first: who calls POST /neighborhood/admit today (server internally, iOS, Android, bench, proof scripts — grep all four trees on this machine); what the admission record means in the model (the neighborhood founder's approval of a join — settled decision: only the neighborhood founder approves joins); at which step of the phone-initiated flow (invite create on founding phone -> box-to-box delivery -> invited founder inbox accept -> forwarding to founding box /neighborhood/accept) the admission SHOULD be recorded, and by which owner.
2. FIX at that owner. Hierarchy fit: the admission is the founding neighborhood founder's approval record for a household, owned by the founding box's neighborhood dataset (neighborhood/tables.rs neighborhood_member_admit). State who owns the record in your report and why the fix sits there. Candidates from the backlog: the founding box records it when its founder creates the invite, or the founding phone app calls admit at invite creation. Pick the one the code/design supports; if the founding founder's signed invite creation already IS the approval, the box recording admission at invite-create (inside the same signed operation) is the natural owner — do not invent a second approval step for the founder.
3. Do NOT weaken the admission check itself: /neighborhood/accept must still refuse when no admission exists for a household that never went through an approved invite. The missing step is the bug, not the gate.
4. Tests: a full phone-flow-shaped test — founder-signed invite create (no separate admit call) -> delivery -> inbox accept -> forwarded /neighborhood/accept succeeds; and a negative test — accept with no invite/admission still 404s. Run the full gate (cargo test) in the foreground and report exact counts.
5. Live proof is post-merge (Muse redeploys dev+lab and re-runs invite 465d275c's accept); do not deploy, do not touch any running node, do not merge.

## ROUTES (copied from the box parser, rust/src/api/paths.rs)
- "/neighborhood/admit" => Route::NeighborhoodAdmit (POST, OPTIONS) — neighborhood founder admits a household (paths.rs:234, 369, 507)
- "/neighborhood/accept" => POST, OPTIONS (paths.rs:507) — handle_neighborhood_accept in neighborhood/routes.rs; 404 "No pending admission for this household" when no pending admission matches
- "/frontdoor/inbox/accept" => Route::FrontdoorAccept (paths.rs:270, 387) — founder buy-in from the inbox; forwards the acceptance to the founding box
- "/frontdoor/inbox/deliver" | "/frontdoor/inbox/redeem" | "/frontdoor/inbox/accept" share the POST, OPTIONS row (paths.rs:515)
Verify every field/digest you touch against neighborhood/routes.rs, frontdoor/routes.rs, identity.rs (neighborhood_admit_digest / verify_neighborhood_admit) and neighborhood/tables.rs before writing code.

## NO SHORTCUTS (William, Dec 16, 2026)
No shortcuts or weak shims — no special cases fitted to one setup, no cross-scope state borrowed because it is nearby, no second writer or second format for a record, no silent fallback masking a broken path, no copy-pasted rule where one owner belongs; if the only way to make it work is a shortcut, the model is wrong — fix the model (ownership, hierarchy, the shared gate) and say so in the report. State how the change fits the existing hierarchy and who owns the state it touches.

## Report
Write ~/worker-logs/admission-report.md and /tmp/admission.done when verified complete: diagnosis (who calls admit today, with file evidence), the owner chosen and why, diff summary, exact test counts, and what remains unproven (live two-box join).
