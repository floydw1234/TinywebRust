# BRIEF — Shim error taxonomy (audit CS-4)

Branch: `wt-errortax` in this worktree, based on `wt-mainfix` (`1be55c3`)
because TinywebRust `main` @ `a71e55d` does not compile. Do not merge
`main` or `wt-mainfix` into this branch; it is judged on its own tree
and rebased later. Audit:
`~/workspace/tinywebrust/shim-audit-2026-12-15.md` CS-4 (server evidence
lines in the task: `store.rs:4591, 4849, 11991, 11653` in the audit's
tree; the functions below are the same reads at their locations in
this tree, verified by inspection).

Problem: auth and config errors are reported as "not a member" or
default to "unrestricted". A storage failure looks like a permission
denial, and config errors fail OPEN instead of staying restrictive.

## Hierarchy and ownership

- **Dataset (`Store`, `rust/src/store.rs`) owns membership facts and
  the error taxonomy for membership/config reads.** One classification
  at that owner: every membership/config read below returns the
  owner's `Result<T, Error>` where
  - `Ok(Some(_))` / `Ok(true)` — the fact holds;
  - `Ok(None)` / `Ok(false)` — genuine absence (not a member, no
    published config); this is the only "not a member" outcome;
  - `Err(Error::Sqlite(_))` — storage/backend failure, surfaced as
    its own error, never collapsed to absence;
  - `Err(Error::InvalidArgument(_))` — malformed stored config
    (fail closed: callers propagate the error, never a default
    grant), and, at the `check_actor` gate only, the pre-existing
    genuine-absence contract `"member=<hex> is not registered"`
    that feature modules map to `ActorNotEnrolled` via
    `actor_gate_message`.
- **`Store::check_actor` / `check_actor_member`** remain the single
  feature-ingest gate (per `briefs/BRIEF-shim-actor-gate.md`):
  dataset-kind membership plus trusted device. They now propagate
  the membership read's storage error with `?` instead of seeing a
  swallowed `false` and reporting "is not registered".
- **`rust/src/api.rs` handlers own HTTP rendering only.** They do
  not re-interpret the classification: `Err(_)` from a touched read
  maps to the handler's existing store-error surface (`500 "Store
  error"` / `"Internal error"`, or `RequestAuthResult::Error` ->
  `500` in the `authenticate` paths); `Ok(false)`/`Ok(None)` keeps
  the handler's existing denial text and status byte-for-byte.
  No per-handler unwrap-or-default on a touched read remains.
- **Feature modules** (`watch`, `tv`, `events`, `chores`, `sync`,
  `intercom`, gossip ingest) keep consuming `Store` results through
  their existing error types (`chores::Error::Store`,
  `sync`'s `Err("store error: …")` strings, gossip's `?`).
- **No new state, no second writer, no fallback grant.** The only
  behavior changes are error surfacing and failing closed where a
  default previously granted.

## Collapse points found in this tree (the fix list)

Membership reads returning `bool`/`Option` that swallow storage
errors into absence:

- `Store::user_exists` (`store.rs:12192`): doc even says "any
  failure reads as `false`"; body `run.unwrap_or(false)`.
- `Store::hood_member_role` (`store.rs:4681`): `run.unwrap_or(None)`
  over `neighborhood_members_list` / `neighborhood_family_rosters_list`
  / `clan_config_raw_get` — any SQL failure reads as no role.
- `Store::hood_family_member_authorized` (`store.rs:4666`): `bool`
  over `hood_member_role`.
- `Store::hood_guest_authorized` (`store.rs:5034`):
  `run.unwrap_or(false)`.
- `Store::actor_member_enrolled_at` (`store.rs:2129`): `bool`
  composing the home/hood reads above; feeds `check_actor` /
  `check_actor_member`, which then report "is not registered" for
  storage failures.
- `Store::hood_household_founder_for_member` (`store.rs:4762`):
  `.ok()?` on both lists -> `None` (no household) on storage error.
- `Store::hood_host_approver` (`store.rs:5087`): roster/role reads
  matched with `matches!(Ok(...))`, storage error -> `false`.
- `Store::has_active_hood_families` (`store.rs:4792`):
  `unwrap_or(false)`.
- `Store::is_parent_class_member` hood branch (`store.rs:2145`)
  already returns `Result` but wraps `hood_member_role` in `Ok(...)`;
  becomes a `?` propagation once the role read is checked.

Config read failing OPEN:

- `Store::household_enabled_apps` (`store.rs:11853`): a stored
  `enabled_apps` value that does not parse falls back to
  `DEFAULT_ENABLED_APPS` (every app enabled = "unrestricted").
  Absent row -> defaults is the documented pre-publish state
  (Dashboard: "a household is unrestricted only before a config is
  first published") and stays; parse failure becomes `Err`.
- Clan config inside `hood_member_role`: the storage read
  (`clan_config_raw_get`, already `Result`) now propagates its
  error; malformed JSON / bad founder hex attests nothing from the
  config source (restrictive, no default grant) while other
  membership sources are still consulted. That distinction —
  storage error vs malformed content — is made once, at the Store.

API helpers composing the touched reads (become `Result`-returning;
their callers propagate as above): `validate_request_auth_at_for_dataset`
step 6 (storage -> `RequestAuthResult::Error`, distinct from
`UserNotRegistered`; `authenticate` and its direct callers render
`Error` as `500`, genuine absence stays `401 "User not registered"`),
`dataset_member_exists`, `hood_guest_only`, `is_enrolled`,
`dataset_is_enrolled` / `authenticate_enrolled`, `is_host_approver` /
`require_host_approver`, `hood_family_key`, `hood_active_family`,
`hood_replicated_founder_authorized` (test-only helper),
`stream_token_member` (storage -> `Err`, genuine token/member
absence -> `Ok(None)` -> existing `401`).

Direct touched-read sites in handlers and other modules (each
converted `Err -> 500/store error`, `Ok(false) ->` existing denial):
`user_exists` in api.rs auth gates (login, location submit,
enroll approve/begin sponsor, backup-key, parent-links, family
roles get/set, visibility put, monitoring, remote invite/redeem),
`sync.rs::ingest_pulled_message`, `chores.rs` chore-definition kid
check (`store.user_exists(...)?` into `chores::Error::Store`),
`store.rs::gossip_ingest_sender_is_authorized` and roster-merge
backup-key gate internally, and `carry_neighborhood_message_to_home`
(best-effort post-submit copy: storage error is logged as a storage
error and the copy is skipped — never silently read as "sender has
no household", and never fails an already-authenticated submit).

Sibling authorization decisions in the same gates: the
`member_is_admin` / `is_household_parent` / `is_parent_class_member`
`.unwrap_or(false)` sites in api.rs auth handlers (presence-challenge,
enroll approve, house announcement submit, watch-item delete,
sync-pair approve, family remote-add/monitoring/config gates) become
`Err -> 500`, `Ok(v) -> v`. These reads already return `Result` at
the Store; only the handler rendering changes.

Explicitly not touched (stated boundary, not a silent omission):
`clan_config_get` in api.rs and the founding/dataset-router discovery
reads, where `None` = unfounded drives dataset creation and founding
is separately gated by signed proofs; `clan_config_raw_get` already
returns `Result` at the Store owner. Role/kind defaults for genuine
absence (`member_role_get` unknown -> `User`, least privilege)
already propagate storage errors and stay.

## ROUTES

Parser lines copied verbatim from `route()` in `rust/src/api.rs`
for every route whose handler consumes a membership or config read
touched above — directly, via `authenticate` /
`authenticate_enrolled` / `validate_request_auth_at_for_dataset`
step 6, via `Store::check_actor` in feature verify functions
(`POST /content/submit`), or via `GET /household/config`:

```
"/gossip/message" => Route::GossipMessage,
"/messages/submit" => Route::SubmitMessage,
"/messages/recent" => Route::RecentMessages,
"/messages/conversation" => Route::Conversation,
"/messages/conversations" => Route::Conversations,
"/users" => Route::Users,
"/location/update" => Route::LocationUpdate,
"/auth/login" => Route::Login,
"/enroll/approve" => Route::EnrollApprove,
"/enroll/pending" => Route::EnrollPending,
"/enroll/presence-challenge" => Route::EnrollPresenceChallenge,
"/enroll/backup-approve" => Route::EnrollBackupApprove,
"/enroll/remote-invite" => Route::EnrollRemoteInvite,
"/enroll/remote-invite/cancel" => Route::EnrollRemoteInviteCancel,
"/enroll/remote-redeem" => Route::EnrollRemoteRedeem,
"/family/remote-add" => Route::FamilyRemoteAdd,
"/neighborhood/organizer" => Route::NeighborhoodOrganizer,
"/members/backup-key" => Route::MembersBackupKey,
"/groups" => Route::Groups,
"/content/submit" => Route::ContentSubmit,
"/content/recent" => Route::ContentRecent,
"/devices" => Route::Devices,
"/household/devices" => Route::HouseholdDevices,
"/events" => Route::Events,
"/reactions" => Route::Reactions,
"/locations" => Route::Locations,
"/household/config" => Route::HouseholdConfig,
"/family/parent-links" => Route::FamilyParentLinks,
"/family/roles" => Route::FamilyRoles,
"/family/visibility" => Route::FamilyVisibility,
"/monitoring/conversations" => Route::MonitoringConversations,
"/monitoring/thread" => Route::MonitoringThread,
"/monitoring/messages" => Route::MonitoringMessages,
"/monitoring/flags" => Route::MonitoringFlags,
"/family/monitoring" => Route::FamilyMonitoring,
"/family/box-capabilities" => Route::FamilyBoxCapabilities,
"/family/remove" => Route::FamilyRemove,
"/watch/items" => Route::WatchItems,
"/watch/progress" => Route::WatchProgress,
"/watch/stream-token" => Route::WatchStreamToken,
"/calls/signals" => Route::CallSignals,
"/calls/turn-credentials" => Route::CallTurnCredentials,
"/calls/stats" => Route::CallStats,
"/push/register" => Route::PushRegister,
"/push/unregister" => Route::PushUnregister,
"/watch/tv" => Route::WatchTv,
"/watch/couch" => Route::WatchCouch,
"/watch/chat" => Route::WatchChat,
"/missed-notes" => Route::MissedNotes,
"/games" => Route::Games,
"/game-chat" => Route::GameChat,
"/photo-comments" => Route::PhotoComments,
"/photo-posts" => Route::PhotoPosts,
"/events/rsvps" => Route::EventRsvps,
"/lobby/presence" => Route::LobbyPresence,
"/lobby/signals" => Route::LobbySignals,
"/announcements" => Route::Announcements,
"/chores" => Route::Chores,
"/sync/status" => Route::SyncStatus,
"/sync/peers" => Route::SyncPeers,
"/sync/pair/pending" => Route::SyncPairPending,
"/sync/pair/approve" => Route::SyncPairApprove,
"/sync/pair/deny" => Route::SyncPairDeny,
"/neighborhood/members" => Route::NeighborhoodMembers,
"/neighborhood/accept" => Route::NeighborhoodAccept,
"/neighborhood/found" => Route::NeighborhoodFound,
"/neighborhood/clan" => Route::NeighborhoodClan,
"/neighborhood/visit/knock" => Route::NeighborhoodVisitKnock,
"/neighborhood/visit/admit" => Route::NeighborhoodVisitAdmit,
"/neighborhood/visit/deny" => Route::NeighborhoodVisitDeny,
"/neighborhood/visit/leave" => Route::NeighborhoodVisitLeave,
"/neighborhood/visit/revoke" => Route::NeighborhoodVisitRevoke,
"/neighborhood/visits" => Route::NeighborhoodVisits,
```

Prefix routes matched by the `route()` fallback (verbatim fallback
arms) whose handlers consume a touched read via `authenticate` /
`authenticate_enrolled` / `dataset_is_enrolled` /
`stream_token_member`:

```
"/blobs/" => Route::Blob { blob_id },
"/events/" => Route::Event { event_id },
"/watch/items/" => Route::WatchItem { item_id },
"/groups/" share-recipients => Route::GroupShareRecipients { group_id },
"/groups/" members => Route::GroupMembers { group_id },
"/groups/" members/:member => Route::GroupMember { group_id, member },
"/location/history/" => Route::LocationHistory { user_id },
"/location/" => Route::Location { user_id },
```

Notes: `/neighborhood/found` and `/neighborhood/accept` are exempt
from step-6 membership in `validate_request_auth_at_for_dataset`
(bootstrap routes with their own signed proofs) — listed because
their handlers still read membership/config state. `sync.rs`'s
`ingest_pulled_message` (a touched `user_exists` consumer) runs in
the client-side sync catch-up engine, not in a `route()` handler;
it is converted to the same taxonomy (`Err` -> `"store error: …"`).
`POST /content/submit` reaches `Store::check_actor` through the
feature modules' verify functions.

## Regression tests (at the Store owner, `rust/src/store.rs`)

1. **Storage failure surfaces as its own error, never
   not-a-member:** break the underlying table on an in-memory store
   (`users` dropped for the home read; `neighborhood_members`
   replaced for the hood read) and assert `user_exists`,
   `hood_member_role`, `hood_family_member_authorized`,
   `actor_member_enrolled_at`, and `check_actor` return
   `Err(Error::Sqlite(_))` — not `Ok(false)`/`Ok(None)` and not the
   "is not registered" `InvalidArgument`. Also assert
   `validate_request_auth_at_for_dataset` step 6 maps the same
   failure to `RequestAuthResult::Error`, distinct from
   `UserNotRegistered` (in api.rs tests if convenient).
2. **Config read failure stays restrictive:** store a malformed
   `enabled_apps` JSON value and assert `household_enabled_apps`
   returns `Err` (never `Ok(DEFAULT_ENABLED_APPS)`); assert an
   absent row still returns the defaults (pre-publish only). For
   clan config in `hood_member_role`: malformed clan JSON grants
   no founder role from the config source.
3. **Genuine not-a-member stays not-a-member:** on a healthy store,
   unknown key -> `user_exists` `Ok(false)`, `hood_member_role`
   `Ok(None)`, `hood_family_member_authorized` `Ok(false)`,
   `check_actor` `Err(InvalidArgument("… is not registered"))`;
   enrolled member (and hood founder/member) -> `Ok(true)` /
   `Ok(Some(role))` unchanged.

## Verify

Foreground only, from `rust/`:

- `cargo test -p tinyweb --lib` — exact pass/fail counts in report.
- `cargo build -p tinyweb` — must succeed.

Commit the brief alone first, then the implementation, on
`wt-errortax` only; no merges.
