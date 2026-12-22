# BRIEF — an acceptance may come before the admission (step 2 of 5)

Plan: model-comms `claude/2026-12-22-hood-join-architecture-plan.md`.
Branch: `wt-hoodjoin`, on top of `wt-hoodgate`.

## Problem

A family that accepted before the neighborhood founder's phone had signed
their admission got 404 "No pending admission", and nothing retried.

## Change

- An acceptance is kept in its own table, `neighborhood_acceptances` (schema
  step 4), with the box and family roster that came with it. Until the
  founder admits them a family has no member row, so it is on no list, in no
  sync snapshot, and a removal on record stays on record.
- `finish_join` is where admit and accept both end: complete, record the
  roster, pair the box, then let the acceptance go.
- An acceptance waits only if it answers an invite the founder sent to that
  household and that still stands (`invite_id` is now forwarded). Anything
  else is still 404. This route has no login, so otherwise anyone could
  queue up.
- Both invites become `awaiting_founder`, which does not expire. The founder
  is notified. The founder's app admits a family whose own box took delivery
  (`direct`); for a link, the founder must approve by hand, because holding
  the link does not prove knowing the three words.
- `accepted_at` must be current on arrival, always, and is not checked again
  (William, Dec 22, 2026). Before, it was checked only when a box came along.
- An acceptance dated at or before a removal is refused, and a removal drops
  any it outlives.
- The invited box joins and pairs its side at once, and looks for the
  approval every 30 seconds instead of every 5 minutes until the
  neighborhood has arrived.
- Declining while waiting takes the acceptance back (the reply names the
  neighborhood given up, `neighborhood_dataset`, so the app can drop it),
  and only counts once the founding box has confirmed.

## Done when

- Two boxes over HTTPS join in both orders (`phone_invite_end_to_end`).
- Strangers, other households, expired and cancelled invites, stale and
  replayed acceptances are refused and leave nothing behind.
- The full suite passes.
