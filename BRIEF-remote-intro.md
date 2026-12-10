# BRIEF — Guarded founder-only remote introduction (server + bench slice)

Decision and full design: `remote-pairing-design.md` in ~/workspace/tinywebrust/
(William, Dec 9, 2026). Read it first; this brief is the build slice.

## Scope of this slice

Server (Rust, ~/TinyWebC worktree) + test UI (bench) only. iOS/Android follow
in later slices (coherence rule: same routes and record shapes on all three
clients — design the API so the phone slices are pure client work).

1. **Founder-signed remote-add switch.** Household config flag, default OFF,
   settable only by the founder's key (same trust path as the monitoring
   master switch / box key-holder flag). While OFF, every remote enrollment
   is refused.
2. **Remote invite.** Founder issues a single-use invite, ~15 min expiry,
   founder-signed, binding: invite id, joiner identity public key, role,
   sponsor, household (dataset) id. The joiner redeems it by completing the
   normal enrollment with the invite attached INSTEAD of the Bluetooth
   presence proof; the joiner still proves possession of their private key
   (existing challenge-response). Enrollment with an expired invite, a
   reused invite, a mismatched joiner key, or no invite (remote path) is
   refused and logged on the node — never fail silently.
3. **Neighborhood pairing unlock.** The existing two-founder household
   pairing stays as is for in-person. The remote (non-presence) variant is
   accepted only when one of the two approving founder keys is the
   designated organizer key (William's Floyd-family founder key — make it a
   named constant/config on the neighborhood dataset, not a hardcoded
   person; the DESIGN rule is "the neighborhood's founding organizer").
   All other remote pairings refused.
4. **Visible + reversible.** The enrollment record carries a remote flag;
   the roster shows the member as remote-added until a later in-person
   presence handshake with any member clears it (record the clearing the
   same way presence proofs are recorded today). Every remote add writes a
   signed record members can see (reuse the house announcement mechanism
   if it fits; otherwise a roster-visible field is enough for this slice —
   do not invent a new content type without flagging it in your report).
   Per-household cap: max 3 remote enrollments per day, max 1 outstanding
   invite; refusals logged.
5. **Bench flow.** Founder view: issue invite (shows the invite payload to
   hand to the joiner), see outstanding invite, see remote-added marks.
   Joiner view: redeem invite → normal waiting/approval screens.

## Contract checks (CTO rule — do these FIRST)

- Read the box's actual enrollment parser and the family-config parser
  before writing client code; list the exact fields/digests/signatures in
  your report.
- Reuse the existing enrollment and config record shapes; extend, don't
  fork.

## Proof (lab, two-family fixture — mandatory)

- Remote add completes end to end with a valid founder invite.
- Same enrollment refused: switch OFF; no invite; expired invite; reused
  invite; different joiner key. Each refusal visible in node log + client.
- Neighborhood remote pairing refused when the organizer key is not one of
  the two approvers; accepted when it is.
- Full cargo suite green; bench vitest + build green.

## Out of scope

iOS/Android clients, prod anything, changing the in-person flow, new
content types (flag if unavoidable).
