# BRIEF — a sent invite learns that the family joined (step 4 of 5)

Plan: model-comms `claude/2026-12-22-hood-join-architecture-plan.md`.
Branch: `wt-hoodjoin`. Closes backlog `hood-outgoing-invite-row-never-resolved`.

## Problem

Only a decline ever resolved an outgoing invite. After a successful join the
founder's sent list said "delivered" forever.

## Change

Completing a join marks the invite the family answered `accepted`, through
`founding_invite_set_status`. Another invite to the same family stays as it
was until it expires (William's ruling, Dec 22, 2026).

- `invite_id` in the forwarded acceptance says which one.
- A family that accepted two while it waited answered both. Both are settled,
  or the first would ask the founder to approve it forever.
- An older box forwards no `invite_id`. If only one invite can have been
  answered it is that one; of two, neither is claimed.

## Done when

The founder's sent list says `accepted` after a join, in either order. Invites
to anyone else, and ones the family never answered, are untouched, also after
the check that runs with every sync.
