# REPORT — P5 slice 1: shared spaces, server + bench

Branch: `feat/p5-spaces-s1`. Worktree only. Phone repos untouched.

## Summary

A neighborhood is an extra dataset (existing P1/P2 machinery) marked
as a neighborhood space. New server marking: `ApiState.is_neighborhood`
(builder `with_neighborhood`), wired at node startup from the new env
`TINYWEB_NEIGHBORHOOD_DATASETS` (comma names, subset of
`TINYWEB_DATASETS`). Kind is served additively: `GET /datasets` entries
gain `kind: "home" | "neighborhood"`, and `GET|POST /household/config`
replies gain `dataset_kind` with the same values. No route was forked
and no record shape was changed; no neighborhood dataset id is carried
inside any record, because the `/d/<name>/` prefix already routes it.

On a neighborhood dataset, the existing house implementations serve:
the bulletin group chat (`/groups`, `/messages/*`), the photo wall
(`GET /photo-posts`, blob + photo-post content), announcements
(`GET /announcements`, content type 179), events
(`POST /events`, `GET /events`) with cross-household RSVPs
(`POST /content/submit` type 180, `GET /events/rsvps`), and games
(content types 174/175, `GET /games`, `GET /game-chat`, the bench
game room wired to the neighborhood base).

Absent by construction in the neighborhood (404, logged on the node):
`GET /chores`, `/locations`, `/location/update`, `/location/:id`,
`/location/history/:id`, `/household/devices` (bedrooms/utility),
`/monitoring/*`, `/family/monitoring`, `/family/visibility`; content
types 181/182 (chores) and 164 (member location) are refused at
`POST /content/submit`. Lists have no route anywhere in this codebase,
so they are absent by the same construction. The gate is in
[api.rs](/home/william/TinyWebC-wt-p5s1/rust/src/api.rs) `neighborhood_refuses_route`
plus the content-type gate in `handle_content_submit`.

Visibility carry-over (William's Dec 9 decision): `ApiState` gains
`home_store`/`home_scanner` (`with_home_carry`), wired in
[lib.rs](/home/william/TinyWebC-wt-p5s1/rust/src/lib.rs) so each neighborhood
dataset points at this box's primary (home) store and shared scanner.
When a neighborhood group message is stored, `carry_neighborhood_message_to_home`
copies it into the home store and scans it there only when the sender
is a kid of that home (role `user`) at effective Full in the home
store — `visibility_effective_get` is exactly master ON + monitored
ON + level full, so the home conditions are reused, not re-implemented.
The kid's neighborhood session key reaches the home box by the existing
box-share path submitted on the home dataset (`POST /content/submit`,
type 25, to the home reader pubkey), so the home monitoring read API
and classifier work unchanged. With surveillance off, nothing is
copied and the home box holds no readable copy. No other household's
box learns anything: carry checks the sender against that box's own
home store only.

Bench: `webui/` imported from `port/webui` (as P4 did), plus a
Bulletin Board tab shown only in a neighborhood family. It shows the
pinned adults group chat, the neighborhood group chat, announcements,
and the photo wall, using the same routes as home. In a neighborhood
family the bench hides the Location, Monitoring, and House tabs.
Pure helpers in `webui/src/utils/bulletin.ts` (`isNeighborhoodKind`,
`pinnedAdultsGroup`, `bulletinGroup`) carry vitest coverage.

## Contract fields (read from the parsers, both ends checked)

Chat message (`Message`, message.proto): header {version, timestamp,
sender_pubkey, recipients_pubkey[], group_id}, payload_nonce,
ephemeral_pubkey, payload_ciphertext, keywraps[], signature,
session_id, message_index. Group chat rides sender sessions exactly
as at home; no field added.

Photo post (type 184, `parse_photo_post_payload` in photoposts.rs):
JSON {post_id, blob_id, caption, poster_member_pubkey,
poster_device_pubkey, created_at, signature}; post_id must equal the
derived id for blob_id. Blob announcement (type 165, content.proto
`BlobAnnouncement`): blob_id, size, kind, filename,
sender_member_pubkey, sender_device_pubkey, created_at, updated_at,
deleted, group_id, session_id, key_wraps[], signature,
actor_member_pubkey, actor_device_pubkey, library.

Calendar event (type 162, content.proto `CalendarEvent`): event_id,
title, notes, location, start_unix, end_unix, timezone, all_day,
rrule, created_by, actor_member_pubkey, actor_device_pubkey,
created_at, updated_at, deleted, signature. RSVP (type 180,
`parse_event_rsvp_payload`): JSON exactly {event, status} with status
`yes` or `no`; header carries device + version-clock timestamp.

Announcement (type 179, `parse_house_announcement_payload`): JSON
exactly {text}; server-side parent gate (`is_household_parent`,
founder/super_user) unchanged, so neighborhood adults post.

Game record (type 174, `GameRecord`): game_id, seq, kind
(setout/move/resign/finish), game_kind, actor_member_pubkey,
actor_device_pubkey, players[], payload, created_at, signature.
Game chat (type 175, `GameChat`): game_id, chat_id,
actor_member_pubkey, actor_device_pubkey, created_at, text, signature.

Box-share (type 25, `GroupKeyShare`): group_id, session_id,
sender_member_pubkey, sender_device_pubkey, recipient_member_pubkey,
recipient_device_pubkey, created_at, wrapped_key_hash, signature;
for a box share both recipient fields are the box reader pubkey.

Extension made: only the two additive kind fields above
(`/datasets[].kind`, `household_config.dataset_kind`). One existing
test asserted the exact `/datasets` key set; it was updated for `kind`.

## Lab proof

Rust two-family fixture (in-process, same handlers as HTTPS), new
tests in rust/src/api.rs:

- `p5_neighborhood_cross_household_chat_photo_event_rsvp_game_and_exclusions` PASS:
  cousins A/B (different households' members) in one neighborhood —
  bulletin group message from A decrypts for B; announcement by an
  adult appears; photo blob + post by A listed for B; event by A with
  RSVP `yes` by B lands; checkers game setout/move/finish across
  households completes and lists; `/chores`, `/locations`,
  `/household/devices`, `/monitoring/conversations`, `/family/monitoring`
  all 404 in the hood; an unknown key gets 401.
- `p5_neighborhood_carry_over_on_and_off` PASS: kid box-shares the
  neighborhood session to the home box; with monitoring ON the hood
  message is copied home, `GET /monitoring/thread` on the home box
  returns it, and the home box holds reader session state for it;
  after master monitoring OFF, a second hood message is not copied
  (home monitoring refuses 403, home holds only the first message).

Live HTTP proof, `scripts/labproof_p5s1.py` against this worktree's
binary in a throwaway netns (the shared twlab nodes were left alone,
running another branch): 17/17 PASS — home + hood founded, both
cousins enrolled, `/datasets` kinds correct, hood/home config kinds
correct, hood event by cousin A visible to cousin B, home-only event
absent from the hood, four house-only routes 404 in the hood while
`/chores` still serves at home, non-member read 401.

Suites: `cargo test` 523 passed, 0 failed, 2 ignored (521 before + 2
new P5 tests; relay bin 9 passed separately in the same run). Bench:
`npm test` (vitest) 120 passed (117 before + 3 new bulletin tests);
`npm run build` passes.

Not proven live: cross-box replication of the hood over sync (P2
already proved per-dataset replication; this slice reuses it), and
browser-driven bench clicks (bench behavior is vitest-covered; the
live script uses the same signed routes the bench uses).
