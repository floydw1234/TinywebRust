# BRIEF — Neighborhood P5 slice 1: shared spaces, server + bench

Plan: cross-family-build-plan.md (P5) and cross-family-plan.md in
~/workspace/tinywebrust/. Governing rule: "social life crosses, household
operations stay home." Coherence rule: same routes/record shapes on bench,
iPhone, Android; reuse House features re-aimed at the neighborhood dataset;
new UI only for what's genuinely new. This slice is server + bench only —
the phone slices follow P4's phone work; do not touch the app repos.

## Build

On the neighborhood dataset, reusing the existing house implementations:

1. **Bulletin Board**: the all-neighborhood chat (bulletin group chat),
   the photo wall, and announcements. The adults' group chat is pinned
   on the bulletin board.
2. **Events** on the neighborhood dataset with cross-household RSVPs
   (yes/no, same record shapes as home events).
3. **Games** between members of different households on the neighborhood
   dataset (game records already relay generically — wire the bench game
   room to the neighborhood dataset and prove a cross-household game).
4. **NOT in the neighborhood** (refuse/absent by construction): chores,
   lists, bedrooms, monitoring UI, utility room, location.

## Visibility carry-over (William's decision, Dec 9, 2026)

A kid's home visibility applies to their neighborhood activity ONLY while
surveillance is enabled for that kid, under exactly the home conditions:
household monitoring master ON + kid's monitored switch ON + their level
(none / recipients & times / full). Implementation: the kid's neighborhood
messages box-share to their HOME box (the kid's own household box) under
those conditions, so the existing home monitoring read API and classifier
pipeline work unchanged. No other household's box gets any parent view
into the kid. Surveillance off → the neighborhood messages are ordinary
E2E member messages, unreadable by the home box like everyone else's.

## Contract checks (first, per the CTO rule)

Read the parsers for every record type you re-aim (chat, photo posts,
events, RSVPs, announcements, games, box-share) and list exact fields in
your report. Reuse record shapes; extend only where the neighborhood
dataset id must be carried, and say so plainly if you do.

## Proof (lab two-family fixture — mandatory)

- Cousins on two households/boxes: neighborhood chat message crosses;
  photo posted on one box appears in the other household's bench;
  cross-household event RSVP lands; a game completes across households.
- Nothing from either home household is visible in the neighborhood
  space; a non-member key gets nothing.
- Carry-over: with surveillance ON for the kid, their neighborhood
  message is readable through the HOME box's monitoring API; with it
  OFF, it is not (and the home box holds no readable copy).
- Full cargo suite green; bench vitest + build green.

## Out of scope

Phone clients, prod, chores/lists in the neighborhood (never), the
remote-intro branch (separate worktree — do not touch it).
