# BRIEF-round2-founding-debug — live neighborhood founding fails

Branch: `wt-round2fix` off `main`. Worker: Muse Code (spark).

## Problem (coordinator-verified)

William live-tested founding from his iPhone (family Floyd Dev, founder)
inviting Floyd Lab by box URL `https://localhost:8001`. Founding never
landed: the dev box hood store had 0 members / 0 rosters afterwards.

Two concrete failure signals:

1. His typed invite URL `https://localhost:8001` returned
   "target_box_url does not resolve to a tinyweb box" — a string that
   exists only in server `api.rs` `founding_validate_box` path
   (`handle_neighborhood_invite`). Yet neither node log contained any
   founding rejection line. Unexplained.
2. Dev node log showed 101x
   "enroll: rejected pending: unauthenticated lookup: User not registered"
   — the app polls `GET /enroll/pending` and something user-gates it.
   Neighborhood/family flows must NEVER depend on a per-user
   registration record (settled model: families and family membership
   only).

State has been reset since: both dev and lab hood datasets were wiped
fresh (old data preserved at `state/hood-backup-20261215` inside each
node dir, NOT under `datasets/`). Both nodes run the current `main`
build, health 200. Dev: `https://localhost:8000`, lab:
`https://localhost:8001` (self-signed, `curl -k`). The phone reaches
dev through the webui proxy at `dev.tinyweb.win`.

## Scope

1. Reproduce both failures through the real phone path (webui proxy)
   and/or box API; find root causes in code.
2. Fix on `wt-round2fix` at the correct layer; `cargo test` must pass
   (state the count).
3. Deploy the fixed build to dev and lab ONLY (never the Pi, never
   floyd) using each box's own start script; verify `/health` from a
   fresh connection.
4. PROVE it at the API level: found on dev, invite lab by URL, lab
   accepts, both boxes show the membership. THEN reset both boxes'
   neighborhood state to empty again (move the hood dataset dir OUT
   of `datasets/` and restart, as the coordinator did) so William
   founds live himself on a clean slate.
5. If any fix needs iOS changes, SPEC them (file, function, behavior)
   in the report — do not write Swift.
6. Write `~/worker-logs/round2-debug2-report.md`: root causes, fixes,
   test counts, the API-level proof transcript summary, and
   confirmation both boxes were reset empty and healthy.

Write the file `/tmp/round2-debug2.done` ONLY when all of the above
is verified complete.

## ROUTES (copied from the box parser routes touched)

From `rust/src/api.rs` `route()` (the box parser) — the routes this
brief touches:

```
"/enroll/pending" => Route::EnrollPending,
"/neighborhood/accept" => Route::NeighborhoodAccept,
"/neighborhood/found" => Route::NeighborhoodFound,
"/neighborhood/invite" => Route::NeighborhoodInvite,
"/frontdoor/inbox/deliver" => Route::FrontdoorDeliver,
"/frontdoor/inbox/redeem" => Route::FrontdoorRedeem,
"/frontdoor/inbox" => Route::FrontdoorInbox,
"/frontdoor/inbox/accept" => Route::FrontdoorAccept,
"/frontdoor/inbox/decline" => Route::FrontdoorDecline,
"/frontdoor/inbox/declined" => Route::FrontdoorDeclined,
```

Route-enum docs for those (same file):

```
/// `GET /enroll/pending` — signed approver lookup by pairing
/// code, or (no `code`) the list of pending enrollments.
EnrollPending,
```

Allowed-methods mapping (same file):

```
"/neighborhood/admit" | "/neighborhood/accept" => "POST, OPTIONS",
"/neighborhood/found" | "/neighborhood/remove" | "/neighborhood/withdraw"
| "/neighborhood/decline" | "/neighborhood/invite" | "/neighborhood/roster" => "POST, OPTIONS",
"/frontdoor/inbox" => "GET, OPTIONS",
"/frontdoor/inbox/deliver" | "/frontdoor/inbox/redeem" | "/frontdoor/inbox/accept"
| "/frontdoor/inbox/decline" | "/frontdoor/inbox/declined" => "POST, OPTIONS",
| "/enroll/status"
| "/enroll/pending"
```

## Notes

- An earlier worker on this task died at 14:29 with no output; ignore
  any partial state from it.
- Webui proxy API key lives in the webui env file; use it for
  reproduction, NEVER print it.
