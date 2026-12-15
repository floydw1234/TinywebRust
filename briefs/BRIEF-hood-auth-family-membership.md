# BRIEF — Hood auth resolves FAMILY MEMBERSHIP, not a hood user record

Repo: ~/TinywebRust (work in worktree `~/wt-hoodauth`, branch
`wt-hoodauth`, from `main`).
Task: systemic auth fix on the tinyweb server (`rust/`).

## The rule (William, Dec 15, 2026 — do not relitigate)

A neighborhood (hood) dataset holds FAMILIES, not individual users.
Families have homes there: a founder-signed family roster registered
on that dataset (`neighborhood_family_rosters`) for a family with a
home there (an `active` row in `neighborhood_members`). The hood
store's `users` table is never written and must stay that way
(`user_count` on a hood dataset stays 0).

So request auth on a hood dataset must resolve FAMILY MEMBERSHIP:
the caller's member key appears in a founder-signed family roster
registered on that dataset for a family with a home there. The
caller's rights are those of that family member (their role travels
from the roster: the household founder of an active family, and the
neighborhood founder, hold founder rights; other roster members
hold ordinary member rights).

## The problem

Williams live test (Dec 15, 2026) hit "User not registered" on the
photo wall, events, announcements, conversations, members, and
messages — every hood-dataset surface.

`validate_request_auth_at_for_dataset` in `rust/src/api.rs` already
branches on `is_neighborhood` for the first gate
(`Store::hood_family_member_authorized`), and founding families
registered that way can already read `/neighborhood/members` and
`/neighborhood/clan`. But the surfaces below that first gate still
resolve the caller in the DATASET'S OWN user store, which is empty
by design on a hood dataset:

- `authenticate_enrolled` / `is_enrolled` require a hood `users`
  row plus a hood device row, so every enrolled-gated read
  (photo wall, events, announcements, RSVPs, games, lobby, watch,
  calls, missed notes) refuses a roster-only member.
- The per-record verifiers (`verify_event_envelope` 162,
  `verify_photo_post_envelope` 184, `verify_house_announcement_envelope`
  179, blob 165, photo comment 176, reaction 163, RSVP 180, games,
  lobby, group key shares) check `store.user_exists(...)`,
  `store.device_is_trusted(...)`, `store.member_for_device_pubkey(...)`,
  and `store.is_household_parent(...)` against the hood store, so a
  roster-only member cannot post anything. The existing P5 tests
  only pass because their helpers register users and devices
  directly in the hood store — scaffolding the live box never has.
- `handle_get_conversation` re-checks `store.user_exists` for both
  parties and returns the literal "User not registered".
- Group creation and group membership checks require enrolled
  (hood-user) members, so the bulletin group cannot be built or
  used by roster-only families.

Founding/bootstrap routes (`/neighborhood/found`,
`/neighborhood/accept`), the Front Door routes, and all signature
and digest checks are NOT the problem and stay unchanged.

## ROUTES

Every `/d/<hood>` route family whose auth changes. Paths below are
the parser paths from `rust/src/api.rs` `route()`; on the wire each
is served under the `/d/<hood>` dataset prefix (the prefix is
stripped before dispatch, so TWREQUEST digests cover the stripped
path). Home/primary datasets keep today's behavior on every one of
these.

Request auth (all TWREQUEST-signed routes on a hood dataset —
the membership step of `validate_request_auth_at_for_dataset`):

| Method(s) | Route (under `/d/<hood>`) |
| --- | --- |
| POST | `/d/<hood>/messages/submit` |
| GET | `/d/<hood>/messages/recent` |
| GET | `/d/<hood>/messages/conversation` |
| GET | `/d/<hood>/messages/conversations` |
| GET | `/d/<hood>/users` |
| POST | `/d/<hood>/content/submit` |
| GET | `/d/<hood>/content/recent` |
| GET, POST | `/d/<hood>/groups` |
| POST | `/d/<hood>/groups/:id/members` |
| DELETE | `/d/<hood>/groups/:id/members/:pubkey` |
| GET | `/d/<hood>/groups/:id/share-recipients` |
| GET, POST | `/d/<hood>/events` |
| GET, PUT, POST, DELETE | `/d/<hood>/events/:id` |
| GET | `/d/<hood>/events/rsvps` |
| GET | `/d/<hood>/reactions` |
| GET | `/d/<hood>/locations` |
| PUT, GET, HEAD | `/d/<hood>/blobs/:id` |
| GET | `/d/<hood>/photo-comments` |
| GET | `/d/<hood>/photo-posts` |
| GET | `/d/<hood>/announcements` |
| GET | `/d/<hood>/games` |
| GET | `/d/<hood>/game-chat` |
| GET | `/d/<hood>/lobby/presence` |
| GET | `/d/<hood>/lobby/signals` |
| GET | `/d/<hood>/missed-notes` |
| GET | `/d/<hood>/calls/signals` |
| GET | `/d/<hood>/watch/items` |
| DELETE | `/d/<hood>/watch/items/:id` |
| GET | `/d/<hood>/watch/progress` |
| GET | `/d/<hood>/watch/tv` |
| GET | `/d/<hood>/watch/couch` |
| GET | `/d/<hood>/watch/chat` |
| GET | `/d/<hood>/neighborhood/members` |
| GET | `/d/<hood>/neighborhood/clan` |
| GET, PUT | `/d/<hood>/neighborhood/organizer` |

Enrolled-gated reads additionally change where
`authenticate_enrolled` / `is_enrolled` is the gate today (photo
wall, photo comments, events and event reads, RSVPs, announcements
list, games, game chat, lobby, watch, calls, missed notes, sync
peers): on a hood dataset, family membership in a registered
roster counts as enrolled.

Content-submit record families whose verifier membership, device,
and parent checks additionally resolve through the roster on a
hood dataset (via `POST /d/<hood>/content/submit`):

| Content type | Record |
| --- | --- |
| 25 | group key share |
| 35 | conversation metadata |
| 162 | calendar event |
| 163 | message reaction |
| 165 | blob announcement (photo wall upload) |
| 174, 175 | game record, game chat |
| 176 | photo comment |
| 177, 178 | lobby presence, lobby signal |
| 179 | house announcement |
| 180 | event RSVP |
| 184 | photo-wall post |

Unchanged on a hood dataset: founding/bootstrap
(`/neighborhood/found`, `/neighborhood/accept`,
`/neighborhood/admit`, `/neighborhood/roster`,
`/neighborhood/remove`, `/neighborhood/withdraw`,
`/neighborhood/decline`), Front Door routes, node/sync auth,
house-only routes already refused in the neighborhood
(`neighborhood_refuses_route`), and every signature, digest,
timestamp, nonce, and replay check.

## Invite/admit founder rule (Williams ruling, Dec 15)

Neighborhood invite/admit must require NEIGHBORHOOD founder status
only. Audit the invite and admit handlers for any family-founder
requirement and remove or align it; document what was found either
way.

## Build

In `rust/src`:

1. Add one hood member-resolution layer on `Store`: given a member
   key, resolve whether it belongs to a family with a home on this
   dataset (an `active` `neighborhood_members` row whose household
   founder has a registered `neighborhood_family_rosters` roster
   containing the key, with a valid founder signature when the
   roster carries one), and what role it holds there (household
   founder and neighborhood founder: founder; any other roster
   member: ordinary member). The neighborhood founder named by
   the clan config also resolves as founder.
2. Route every membership, enrollment, device-trust, and
   parent/role check that the hood surfaces above perform through
   that resolution when the store has no user row for the key.
   Home-dataset behavior is bit-identical: the roster fallback can
   only fire on a store that actually holds an active family home
   and a signed roster for the key.
3. Announcement (179) and RSVP (180) envelopes carry only a device
   key, so the hood path binds the verified envelope to the
   TWREQUEST-authenticated member at the API layer; the member's
   hood role decides the parent gate. Signature checks stay
   enforced exactly as today.
4. Do NOT write hood user records as a shortcut. No code path in
   this fix inserts into a hood dataset's `users` table;
   `user_count` on a hood dataset stays 0.
5. Non-member keys are still refused, loudly, on every surface
   above (the existing `User not registered` / 401-403 refusals).

## Acceptance tests

With a founded neighborhood and a member family whose members
exist ONLY as a roster (no hood users):

- a roster member posts a photo-wall record (184) and it reads
  back on the photo wall;
- a roster member creates and reads an event (162);
- an announcement (179) posts and reads back;
- bulletin messages post and read back;
- the members list reads back;
- a non-member key is refused on each of those surfaces;
- hood `user_count` remains 0;
- the home-dataset suite is unchanged;
- full `cargo test` suite green, with exact counts reported.

## Report

Write `~/worker-logs/hoodauth-report.md`: what changed, the audit
finding for the invite/admit founder rule, exact test counts, and
anything about existing boxes that still needs a deploy step.

Commit the brief separately from the implementation.
