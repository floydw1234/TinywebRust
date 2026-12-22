# BRIEF — unfinished joins are carried on (step 5 of 5)

Plan: model-comms `claude/2026-12-22-hood-join-architecture-plan.md`.
Branch: `wt-hoodjoin`.

## Problem

A join that stopped partway stayed there. Each fix helped only invites sent
after it.

## Change

`resume_joins` runs when a neighborhood starts being served and after every
sync round. It finishes any acceptance whose admission is now here, finishes
a completion that was cut short (pairing, roster), and settles sent invites
of families that are already members. It calls the same `finish_join` as the
admit and accept routes, so there is no second set of rules.

What the previous build left behind: a pending admission completes on the
family's next accept (step 1's test); an incoming invite saved without a name,
or with an old one, reads with the current name (step 3); a sent invite left
`delivered` after a join is settled here. A family whose accept failed taps
Accept once more: the failed attempt left no signature to act on.

Not looked for: a member row with both signatures that is still `pending`.
The plan gave it as an example, but no build could write one. The previous
build stored the acceptance and `active` in one statement, and an admission
clears any acceptance signature.

## Done when

Each of those, starting from rows as the previous build wrote them, ends
right without a new invite.
