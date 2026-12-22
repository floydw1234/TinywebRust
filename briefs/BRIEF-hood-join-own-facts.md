# BRIEF — a box reads its own family's facts when it needs them (step 3 of 5)

Plan: model-comms `claude/2026-12-22-hood-join-architecture-plan.md`.
Branch: `wt-hoodjoin`.

## Problem

The invited box copied its household name and founder key onto an invite once,
at delivery. A box that had no name yet kept a nameless invite forever, and a
rename made accept answer "names a different household".

## Change

`frontdoor_invites` keeps what the sender said. Every read of an incoming
invite fills in this family's current name, and its founder key when the
sender named none (`founding_invite_to_us`). Accept no longer compares names:
the founder key, when the invite has one, says who it is for.

Rows written by earlier builds need no change; their saved copy is ignored.

## Done when

A family that names itself, or renames itself, after delivery can accept the
invite it already has.
