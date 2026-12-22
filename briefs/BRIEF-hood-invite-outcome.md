# BRIEF — a sent invite learns that the family joined (step 4 of 5)

Plan: model-comms `claude/2026-12-22-hood-join-architecture-plan.md`.
Branch: `wt-hoodjoin`. Closes backlog `hood-outgoing-invite-row-never-resolved`.

## Problem

Only a decline ever resolved an outgoing invite. After a successful join the
founder's sent list said "delivered" forever.

## Change

Completing a join marks every unresolved invite sent to that family for that
neighborhood `accepted`, and the one it answered when that one named nobody.
Matching is by founder key, so it also works when an older box forwards no
`invite_id`.

## Done when

The founder's sent list says `accepted` after a join, in either order, and
invites to anyone else are untouched.
