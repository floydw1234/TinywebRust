# BRIEF — Refresh `scripts/labproof_founding.py` to the CB-1 model

Repo: worktree `~/tw-wt-labproofrefresh`, branch `wt-labproofrefresh`, from
TinywebRust `main` @ `76412dd`. Tag for report/done: `labproofrefresh`.
This brief is committed before any code; the only code file changed after it
is `scripts/labproof_founding.py`. No product code (`rust/`) is touched.

## Problem

`scripts/labproof_founding.py` still contains the pre-CB-1 hood-seeding
sequence: it calls `POST /d/hood/setup/founder` on both boxes (A hood with
FA, B hood shell with FA) and pairs the hood datasets before founding, so
FA is hood-authorized on B before any clan exists. CB-1 (`0517df5`, brief
`briefs/BRIEF-shim-cb1-server.md`) retired that path on Dec 16: hood
datasets hold families, not home-style `users` rows, and
`POST /setup/founder` on a neighborhood dataset now replies
`409 Founder setup is not available on a neighborhood dataset`
(`handle_setup_founder`, `rust/src/api.rs`). The Dec 16 two-box proof
(`~/worker-logs/hoodpresence-proof2-report.md`) re-ran the live sequence on
`76412dd`, found this script stale in the same way, and deliberately did
not edit it. This task updates the script — script only — to the current
model.

## Model fit: who owns the state, and where the stop is

No shortcuts (William, Dec 16, 2026): no special cases fitted to one setup,
no cross-scope state borrowed because it is nearby, no second writer or
second format for a record, no silent fallback masking a broken path, no
copy-pasted rule where one owner belongs. If the only way to make it work
is a shortcut, the model is wrong — fix the model (ownership, hierarchy,
the shared gate) and say so in the report. This change is script-only by
task scope, so where the model has a hole the script names it and stops;
it does not shim it (see "Documented stop" below).

Existing hierarchy the refreshed script fits, unchanged:

- **Hood membership owner (one):** `Store::hood_member_role` /
  `Store::hood_family_member_authorized` (`rust/src/store.rs`). On a hood
  dataset, request-auth step 6 requires family membership through this
  resolver (`validate_request_auth_at_for_dataset`, `rust/src/api.rs`);
  there are no hood `users` to seed. The retired seeded-founder path
  (`hood_seeded_founder_authorized`) is not restored in any form.
- **Hood founding owner:** `POST /neighborhood/found` and
  `POST /neighborhood/accept` handlers carry their own signed
  authorization and are the only step-6 bootstrap exemptions
  (`Route::NeighborhoodFound | Route::NeighborhoodAccept`). Founding and
  admission therefore work on a fresh hood store with no prior membership.
- **Front Door owner (primary dataset):** invite issue, delivery, inbox,
  decline, and accept run on the primary dataset box-to-box
  (`/neighborhood/invite` on the founding box delivers into the invited
  box's `/frontdoor/inbox/deliver`; accept/decline forward signed bodies
  to the founding hood). This path needs no hood sync pairing, so the
  buy-in sequence runs before pairing.
- **Pair-trust owner:** the per-dataset pair table, written only by
  `handle_sync_pair_approve`. On a hood dataset the approver must pass
  `authenticate_enrolled` (step 6 via `hood_family_member_authorized`)
  and then `hood_member_role == Founder`. **This owner has no bootstrap
  rule.** On a fresh box B whose hood store is still empty (no clan
  config, no member row, no family roster), neither FA (neighborhood
  founder on A, a stranger to B's empty hood store) nor FB (B's primary
  founder, not yet replicated into B's hood store) is authorized, so
  approving the A→B pair request on B replies
  `401 User not registered` for both. That is the documented stop.

Rejected workarounds (all shortcuts, none used): re-seeding a founder
into B's hood store; founding the same clan locally on B to manufacture
membership; pairing on the primary dataset and inheriting hood trust
(pair/trust tables are per-dataset by design); writing B's store directly
from the harness. The server-side fix for the bootstrap hole — a pairing
bootstrap authorization owned at the shared gate, analogous to the
Found/Accept exemption — is a separate product brief; this task does not
invent it.

## New sequence (script-only change)

1. **Primary founder setup only:** `POST /setup/founder` on A (FA) and on
   B (FB). No hood founder-setup call anywhere in the script.
2. **Found on A hood first:** `POST /d/hood/neighborhood/found` (FA) →
   clan config + founding household active.
3. **Buy-in on A/B before pairing:** admit FB on A's hood (`pending`),
   invite #1 by box URL → delivered into B's Front Door inbox; ghost key
   gets nothing; B declines → cleanup forwarded, nothing about B persists
   in A's clan; re-invite #2, admit again, deliver, B accepts from its
   inbox (forwards accept to A's hood) → FB `active` on A.
4. **Pairing after found/admit/accept:** node pair requests both ways;
   approve B→A on A by FA (neighborhood founder post-founding, 200
   expected); approve A→B on B by FA, then by FB. On the current server
   both B-side approvals fail `401 User not registered` (empty hood
   store, no authorized pair-approver) → the script prints the documented
   stop message (below) and exits `2` without running the
   replication-dependent steps and without any seeded workaround.
5. **Only if pairing fully approves** (future server with a pairing
   bootstrap): clan config replicates to B; FB active on B; bulletin post
   on A appears on B; never-invited household gets 401 in the hood; B
   withdraws → tombstone replicates; B rejoins via a third invite;
   neighborhood founder removes B → tombstone replicates, A's member
   list has only the founding household active, and a new bulletin post
   on A no longer replicates to B. Exit `0` only when every check passes;
   exit `1` on any check failure short of the documented stop.

## Documented stop

When both B-side pair approvals reply `401`, the script stops with this
plain explicit message (never a silent pass, never a seeded workaround):

```
STOP bootstrap: POST /d/hood/sync/pair/approve on B (empty hood store) has no authorized pair-approver: FA and FB both 401 User not registered. Pairing bootstrap missing on this server; replication-dependent founding steps not run.
```

Exit code `2` distinguishes this stop from a check failure (`1`).

## ROUTES

Parser paths copied from the box parser in this worktree
(`pub fn route` in `rust/src/api.rs`, lines 1075–1243 at `76412dd`).
Served on the primary dataset as given, or under `/d/<hood>/` for the
hood dataset. Every route the refreshed script calls (directly or via
`scripts/labproof_p2p3.py` helpers `setup_founder` / `req` / `jhttp` /
`node_req` / `create_event` / `list_event_titles`):

```
"/health" => Route::Health,
"/setup/founder" => Route::SetupFounder,
"/users" => Route::Users,
"/events" => Route::Events,
"/neighborhood/members" => Route::NeighborhoodMembers,
"/neighborhood/admit" => Route::NeighborhoodAdmit,
"/neighborhood/found" => Route::NeighborhoodFound,
"/neighborhood/clan" => Route::NeighborhoodClan,
"/neighborhood/invite" => Route::NeighborhoodInvite,
"/neighborhood/withdraw" => Route::NeighborhoodWithdraw,
"/neighborhood/remove" => Route::NeighborhoodRemove,
"/sync/pair/request" => Route::SyncPairRequest,
"/sync/pair/approve" => Route::SyncPairApprove,
"/frontdoor/inbox" => Route::FrontdoorInbox,
"/frontdoor/inbox/accept" => Route::FrontdoorAccept,
"/frontdoor/inbox/decline" => Route::FrontdoorDecline,
```

Server-side forwards the script triggers but does not call directly
(box-to-box via `founding_post_json` in `rust/src/api.rs`):

```
"/neighborhood/accept" => Route::NeighborhoodAccept,
"/neighborhood/decline" => Route::NeighborhoodDecline,
"/frontdoor/inbox/deliver" => Route::FrontdoorDeliver,
```

| Call in refreshed script | Dataset prefix | Parser route |
| --- | --- | --- |
| `POST /setup/founder` (A: FA, B: FB; primary only) | primary | `Route::SetupFounder` |
| `GET /health` (pair requests) | primary | `Route::Health` |
| `POST /neighborhood/found` (A, FA) | `/d/hood` | `Route::NeighborhoodFound` |
| `POST /neighborhood/admit` (A, unsigned body-signature) | `/d/hood` | `Route::NeighborhoodAdmit` |
| `GET /neighborhood/members` (A/B polls) | `/d/hood` | `Route::NeighborhoodMembers` |
| `GET /neighborhood/clan` (B poll, post-pairing only) | `/d/hood` | `Route::NeighborhoodClan` |
| `POST /neighborhood/invite` (A, FA; direct delivery to B) | primary | `Route::NeighborhoodInvite` |
| `GET /frontdoor/inbox` (B as FB/GHOST, A as FA) | primary | `Route::FrontdoorInbox` |
| `POST /frontdoor/inbox/decline` (B, FB) | primary | `Route::FrontdoorDecline` |
| `POST /frontdoor/inbox/accept` (B, FB) | primary | `Route::FrontdoorAccept` |
| `POST /sync/pair/request` (node-signed, both ways) | `/d/hood` | `Route::SyncPairRequest` |
| `POST /sync/pair/approve` (A by FA; B by FA then FB) | `/d/hood` | `Route::SyncPairApprove` |
| `POST /events`, `GET /events` (bulletin, post-pairing only) | `/d/hood` | `Route::Events` |
| `GET /users` (ghost isolation check) | `/d/hood` | `Route::Users` |
| `POST /neighborhood/withdraw` (B founder-signed) | `/d/hood` | `Route::NeighborhoodWithdraw` |
| `POST /neighborhood/remove` (A, founder-signed) | `/d/hood` | `Route::NeighborhoodRemove` |

The retired hood founder-setup call is intentionally absent: the parser
path is the same `"/setup/founder" => Route::SetupFounder`, but on a
neighborhood dataset `handle_setup_founder` refuses it (409) and the
refreshed script never sends it under `/d/hood`.

## Scope and verify

- Only `scripts/labproof_founding.py` changes after this brief; `rust/`
  untouched. No merges, no pushes. Foreground only. Scratch nodes only on
  ports >18000; floyd/prod untouched; no Mac simulator.
- Verify: `python3 -m py_compile scripts/labproof_founding.py`
  foreground; grep proves no hood founder-setup call remains in the
  script; scratch-node run (two fresh state roots, ports >18000) reaches
  exactly the documented stop above or passes in full — the report states
  plainly which.
- Report: `~/worker-logs/labproofrefresh-report.md`; write
  `/tmp/labproofrefresh.done` only when verified complete.
