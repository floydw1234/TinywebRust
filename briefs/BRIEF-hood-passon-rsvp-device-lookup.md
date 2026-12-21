# BRIEF — hood-passon-rsvp-device-lookup (Wave 2, server)

Backlog: `hood-passon-rsvp-device-lookup` (p2). Repo: TinywebRust, branch
`wt-hoodpasson`, worktree `~/tw-wt-hoodpasson`. Base: main 7632b19.

## The bug (grounded in the code, Dec 21, 2026)

A content record passed on by another box is accepted or refused by the
receiving box through each kind's `check_record` (rust/src/content/mod.rs —
"Check one record, whichever way it got here"). For RSVPs and announcements
the verify path resolves the acting member from the envelope's device key
against the RECEIVING dataset's store:

- rust/src/rsvp.rs:274 — `store.member_for_device_pubkey(&actor_device)`
  then `store.check_actor(...)`; on a miss it returns
  `Error::ActorNotEnrolled("device=… is not enrolled")`.
- rust/src/intercom.rs:296 — the same lookup for announcements.

A neighborhood dataset holds no devices: the other family's members were
never enrolled as devices in it. So every RSVP or announcement one box
passes on for a shared neighborhood is refused on the receiving box.
Cross-box neighborhood events are broken until this is fixed (found by
Claude, content-kinds slice 4 review, pre-existing).

## How this fits the hierarchy / who owns the state

- The box that hosts a dataset owns that dataset's membership record. For a
  family dataset that is the family's own members and their devices. For a
  neighborhood dataset, membership resolves from the NEIGHBORHOOD ROSTER —
  never from a users or devices table (settled design; see
  ~/workspace/tinywebrust/design-decisions-log.md and the neighborhood
  decisions in memory). The roster names members (people, by member key)
  across the paired families.
- The content-kind `check_record` is the ONE shared gate for a record,
  whichever way it arrived (direct submit or passed on). The fix belongs in
  how the actor is resolved for a neighborhood dataset inside that gate's
  verify path — the same place the family-dataset lookup already lives —
  not in the gossip/sync transport, and not as a per-route exception.
- The direct-submit hood path already binds the actor from family
  membership (`verify_event_rsvp_envelope_for_member`). The passed-on path
  has no caller to bind; the record itself, checked against the receiving
  box's neighborhood roster, must carry the resolution.

## What to build

1. When the receiving dataset is a neighborhood, resolve the acting member
   for a passed-on RSVP (type 180) and announcement (type 179) from the
   neighborhood roster held by this box: the envelope is signed by a device
   key; the roster/paired-family membership data this box holds must say
   which member that device belongs to and that the member belongs to this
   neighborhood. If the box holds no such evidence, the record is refused —
   honest refusal, no guessing.
2. Family-dataset behavior is unchanged: same lookup, same refusals.
3. A record from a device/member NOT in the neighborhood is still refused,
   with the same class of error as today.
4. Signature verification is unchanged and still happens before any
   membership resolution.

## ROUTES (copied from ~/workspace/tinywebrust/ANDROID-ROUTE-AUDIT.md)

| Route | iOS | Android | Box | Status |
|---|---|---|---|---|
| Type 179 announcement submit | Client.swift:41,1520-1524, Announcements.swift:56-128 | Announcements.kt:75-80, NodeClient.kt:776-780 | intercom.rs:21, api.rs:6493-6532 | MATCH |
| GET /announcements | Client.swift:1529-1539 | NodeClient.kt:1206-1211 | api.rs:958,8676-8701 | MATCH |
| Type 180 RSVP submit | EventRsvps.swift:58-86 | EventRsvps.kt:29-63 | rsvp.rs:22, api.rs:6535-6560 | MATCH |
| GET /events/rsvps | Client.swift:1984-1996 | NodeClient.kt:1154-1160 | api.rs:8714ff | MATCH |
| Gossip routes | — | — | box-only surface that neither phone calls (audit row 35) | box-only |

This item changes NO phone-facing route or wire shape. It changes only
whether the box accepts a passed-on record at the content-kind gate. If your
fix needs a route or wire change, STOP and say so in the report — that is a
different brief.

## Tests (all must pass; add what is missing)

- Passed-on RSVP authored by a member of the paired family, received into a
  neighborhood dataset: accepted.
- Passed-on announcement, same setup: accepted.
- Passed-on RSVP/announcement from a member NOT in the neighborhood:
  refused.
- Family-dataset passed-on and submitted records: behavior identical to
  today (existing suite covers most; add the neighborhood cases beside the
  existing rsvp/intercom tests).
- Full gate: `cargo test --manifest-path rust/Cargo.toml` green.

## NO SHORTCUTS (standing rule, William Dec 16, 2026)

No shortcuts or weak shims: no special cases fitted to one setup, no
cross-scope state borrowed because it is nearby, no second writer or second
format for a record, no silent fallback masking a broken path, no
copy-pasted rule where one owner belongs. If the only way to make it work
is a shortcut, the model is wrong — fix the model (ownership, hierarchy,
the shared gate) and say so in the report. In particular: do NOT fix this
by enrolling foreign devices into the neighborhood dataset, and do NOT
special-case the gossip ingest path around the content-kind gate.

## Deliverable

- Code + tests committed on branch `wt-hoodpasson` in this worktree.
- Report at `~/worker-logs/hoodpasson-report.md`: what changed (files), how
  actor resolution now works for a neighborhood dataset and who owns that
  state, test results (counts), anything left unproven.
- Touch `/tmp/hoodpasson.done` only when the work is verified complete
  (gate green, report written).
