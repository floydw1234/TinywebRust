# BRIEF — Withdraw harness: poll the tombstone at its owner, rejoin EXPECTED-FAIL

Repo: worktree `~/tw-wt-withdrawharness`, branch `wt-withdrawharness`, from
`wt-labproofrefresh` @ `016b915`. Tag for report/done: `withdraw-harness`.
This brief is committed before any code; the only code file changed after it
is `scripts/labproof_founding.py`. No product code (`rust/`) is touched, and
the model question below is not decided here.

## Problem (verified diagnosis)

`~/worker-logs/hoodwithdraw-diag-report.md` (hoodwithdraw-diag, verified on
two independent scratch pairs, ports 18621/18622 and 18521/18522):

- The withdraw tombstone **is written on A** (200 `withdrawn` response,
  `removed_at: 1797430211`), **gossiped A→B**, and **applied on B** through
  the same single Store gate — B's retired database holds the identical row
  (same `removed_at`, same 64-byte signature) as A's withdraw response.
- B then **retires its own hood copy by design**: `hood_retirement_due`
  (`rust/src/api.rs:1594`) fires when a locally hosted household's row is
  `removed` **or** `withdrawn`; the router retires the dataset before
  serving the next non-remove/withdraw request (`rust/src/api.rs:2944`–
  `2948`), unregisters it and moves its files aside
  (`rust/src/api.rs:2735`). After retirement,
  `GET /d/hood/neighborhood/members` on B returns
  `404 {"error":"Not Found"}` forever (probes: A as FA `200` with member
  rows; B as FA and as FB both `404 {"error":"Not Found"}`;
  `GET /datasets` on B lists only `primary`).
- The script polls exactly that B endpoint expecting a `withdrawn` member
  row (`wait_status(B, ..., "withdrawn")`), and its `members()` helper
  discards the HTTP status, mapping the 404 body to `[]`, so
  `member_status` returns `None` for the full 240s poll:
  `FAIL withdraw: tombstone replicated to B hood last=None`. The poll can
  never succeed after retirement, regardless of auth identity. The same
  wrong-owner poll produces the downstream
  `rejoin: active again on B hood last=None` and
  `remove: tombstone replicated to B ... last=None` FAILs.

## Hierarchy fit: the harness observes at the owner, it does not write

The founding proof script is a **harness, not a product writer**: it must
observe the tombstone at its owner. State owners in the existing hierarchy,
unchanged by this task:

- **Member-row tombstone write (one owner):**
  `Store::neighborhood_household_remove_safe` (`rust/src/store.rs:4644`,
  tombstone write at `rust/src/store.rs:4657`), called from
  `neighborhood_remove_common` (`rust/src/api.rs:11725`) after signature
  verification. The withdraw is executed on A (`POST /d/hood/
  neighborhood/withdraw` on A), so **A's hood roster is the owner view**
  of the tombstone row. No second writer is introduced.
- **Replication of the row:** roster snapshot export/apply in `sync.rs`
  (export emits every member row verbatim, tombstones included,
  `rust/src/sync.rs:866`–`884`; apply verifies signatures and delegates
  tombstones to the same gate, `rust/src/sync.rs:1201`–`1207`,
  `1531`–`1544`). Already proven by the diagnosis; this task changes no
  product behavior and claims no new replication proof.
- **Local-copy retirement on tombstone:** router gate
  `hood_retirement_due`/`maybe_retire_neighborhood` in `api.rs`, plus
  mesh-peer drop in `sync.rs` (`1347`, `1376`–`1379`). Product-owned;
  untouched here.
- **Script expectation (this harness):** `labproof_founding.py` owns only
  its own polling/reporting. Polling B's members endpoint for a tombstone
  row observes at the wrong owner — after retirement there is no dataset
  to list. The fix moves tombstone observation to the owner (A) and makes
  every members poll HTTP-status-explicit.

No shortcuts (William, Dec 16, 2026): no special cases fitted to one setup,
no cross-scope state borrowed because it is nearby, no second writer or
second format for a record, no silent fallback masking a broken path, no
copy-pasted rule where one owner belongs. Mapping a 404 to `[]` was exactly
such a silent fallback; it is removed, not shimmed around.

## Open model question — explicitly not decided here

The retirement gate treats `withdrawn` identically to `removed` (purge
local copy + drop mesh peers), while the withdraw path documents that
withdrawal may be followed by rejoin and deliberately does not unpair
(comment at `rust/src/api.rs:11746`, "withdrawal may be followed by
rejoin"). Under current **purge-on-withdraw** semantics, rejoin-on-B can
never show `active` again on B's hood (the dataset is retired; the poll
404s). Whether the intended model is purge-on-withdraw or a visible
withdrawn tombstone + rejoin replication on B is **William's model
decision** (purge-on-withdraw vs visible withdrawn tombstone). This task
does not decide it and touches no product code. The harness reports the
consequence honestly under current semantics (below) instead of papering
over it.

## Fix (script only: `scripts/labproof_founding.py`)

1. **Status-explicit members polling.** `members()` returns the HTTP
   status alongside any rows and never presents a non-200 response as an
   empty roster; `member_status()` propagates `(http_status, status)`;
   `wait_status()` succeeds only on `200` with the wanted row status and
   otherwise records the last `(http_status, member_status)` in its
   detail, so a failure reads e.g. `last=(404, None)` — never a bare
   `last=None` that hides a 404. Single-view checks that read members
   (decline "nothing persists", accept "active on A", remove "A member
   list") require HTTP 200 explicitly: an error status fails closed,
   it does not pass as an absent row.
2. **Withdraw tombstone polled at its owner (A).** After the withdraw
   POST on A succeeds (200 `withdrawn` — unchanged check), poll A's
   roster/members view (`GET /d/hood/neighborhood/members` on A) for
   `withdrawn`. Report name states the owner view
   (`withdraw: tombstone at owner (A roster/members view)`); it does not
   claim visibility on B's retired dataset.
3. **Rejoin-on-B is a named EXPECTED-FAIL under current semantics.**
   The rejoin sequence (third invite, admit, accept) is unchanged. The
   "active again on B hood" poll still polls **B** (that is the
   expectation in question): if B shows `active`, it reports PASS (the
   model will have changed). If the poll times out — expected under
   purge-on-withdraw, last state `(404, None)` — it reports
   `EXPECTED-FAIL rejoin: active again on B hood (pending model
   decision: purge-on-withdraw vs visible withdrawn tombstone)` with
   the last HTTP status in the detail. EXPECTED-FAIL is never a PASS:
   it is tallied separately from passes and keeps the overall exit
   nonzero while it stands. No other check is weakened to compensate.
4. **Same root cause, remove tombstone:** the remove-tombstone poll has
   the identical wrong-owner defect — retirement fires on `removed` too,
   before the next GET is served, so B's members endpoint can never
   return a `removed` row under either model. Poll A's owner view for
   `removed` (report renamed to the owner view, no B-visibility claim);
   the existing checks "A member list has only the founding household
   active" (now status-explicit) and "replication to B stopped (new post
   absent on B)" are unchanged. This is stated here, not slipped in as a
   silent relaxation: the B-row observation was impossible, and the
   replication-stopped bulletin check still covers B-side behavior.

Exit codes: `0` only when every check passes (no FAIL, no EXPECTED-FAIL);
`1` on any FAIL or standing EXPECTED-FAIL; `2` remains the pre-existing
pair-approve bootstrap stop. The final tally line names any EXPECTED-FAIL
count separately.

## ROUTES

Parser copied verbatim from the box parser in `~/TinywebRust/rust/src/
api.rs` (`pub fn route`, lines 1114–1282). Served on the primary dataset
as given, or under `/d/<hood>/` for the hood dataset. Routes this script
calls (directly or via `scripts/labproof_p2p3.py` helpers): `/health`,
`/setup/founder`, `/users`, `/events`, `/neighborhood/members`,
`/neighborhood/admit`, `/neighborhood/found`, `/neighborhood/clan`,
`/neighborhood/invite`, `/neighborhood/withdraw`, `/neighborhood/remove`,
`/sync/pair/request`, `/sync/pair/approve`, `/frontdoor/inbox`,
`/frontdoor/inbox/accept`, `/frontdoor/inbox/decline`.

```
pub fn route(path: &str) -> Route {
    match path {
        "/gossip/message" => Route::GossipMessage,
        "/gossip/peers" => Route::GossipPeers,
        "/health" => Route::Health,
        "/node/info" => Route::NodeInfo,
        "/messages/submit" => Route::SubmitMessage,
        "/messages/recent" => Route::RecentMessages,
        "/messages/conversation" => Route::Conversation,
        "/messages/conversations" => Route::Conversations,
        "/users" => Route::Users,
        "/location/update" => Route::LocationUpdate,
        "/auth/login" => Route::Login,
        "/enroll/begin" => Route::EnrollBegin,
        "/enroll/approve" => Route::EnrollApprove,
        "/enroll/status" => Route::EnrollStatus,
        "/enroll/pending" => Route::EnrollPending,
        "/enroll/presence-challenge" => Route::EnrollPresenceChallenge,
        "/enroll/backup-approve" => Route::EnrollBackupApprove,
        "/enroll/remote-invite" => Route::EnrollRemoteInvite,
        "/enroll/remote-invite/cancel" => Route::EnrollRemoteInviteCancel,
        "/enroll/remote-redeem" => Route::EnrollRemoteRedeem,
        "/family/remote-add" => Route::FamilyRemoteAdd,
        "/neighborhood/organizer" => Route::NeighborhoodOrganizer,
        "/members/backup-key" => Route::MembersBackupKey,
        "/setup/founder" => Route::SetupFounder,
        "/setup/status" => Route::SetupStatus,
        "/groups" => Route::Groups,
        "/content/submit" => Route::ContentSubmit,
        "/content/recent" => Route::ContentRecent,
        "/devices" => Route::Devices,
        "/devices/revoke" => Route::RevokeDevice,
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
        "/sync/fingerprint" => Route::SyncFingerprint,
        "/sync/checkin" => Route::SyncCheckin,
        "/sync/digests" => Route::SyncDigests,
        "/sync/pull" => Route::SyncPull,
        "/sync/blob-fingerprint" => Route::SyncBlobFingerprint,
        "/sync/blob-ids" => Route::SyncBlobIds,
        "/sync/blob" => Route::SyncBlob,
        "/sync/status" => Route::SyncStatus,
        "/sync/peers" => Route::SyncPeers,
        "/sync/roster" => Route::SyncRoster,
        "/sync/pair/request" => Route::SyncPairRequest,
        "/sync/pair/pending" => Route::SyncPairPending,
        "/sync/pair/approve" => Route::SyncPairApprove,
        "/sync/pair/deny" => Route::SyncPairDeny,
        "/sync/pair/status" => Route::SyncPairStatus,
        "/sync/message-digests" => Route::SyncMessageDigests,
        "/sync/message-pull" => Route::SyncMessagePull,
        "/neighborhood/members" => Route::NeighborhoodMembers,
        "/neighborhood/admit" => Route::NeighborhoodAdmit,
        "/neighborhood/accept" => Route::NeighborhoodAccept,
        "/neighborhood/found" => Route::NeighborhoodFound,
        "/neighborhood/clan" => Route::NeighborhoodClan,
        "/neighborhood/remove" => Route::NeighborhoodRemove,
        "/neighborhood/withdraw" => Route::NeighborhoodWithdraw,
        "/neighborhood/decline" => Route::NeighborhoodDecline,
        "/neighborhood/invite" => Route::NeighborhoodInvite,
        "/neighborhood/roster" => Route::NeighborhoodRoster,
        "/neighborhood/visit/knock" => Route::NeighborhoodVisitKnock,
        "/neighborhood/visit/admit" => Route::NeighborhoodVisitAdmit,
        "/neighborhood/visit/deny" => Route::NeighborhoodVisitDeny,
        "/neighborhood/visit/leave" => Route::NeighborhoodVisitLeave,
        "/neighborhood/visit/revoke" => Route::NeighborhoodVisitRevoke,
        "/neighborhood/visits" => Route::NeighborhoodVisits,
        "/frontdoor/inbox/deliver" => Route::FrontdoorDeliver,
        "/frontdoor/inbox/redeem" => Route::FrontdoorRedeem,
        "/frontdoor/inbox" => Route::FrontdoorInbox,
        "/frontdoor/inbox/accept" => Route::FrontdoorAccept,
        "/frontdoor/inbox/decline" => Route::FrontdoorDecline,
        "/frontdoor/inbox/declined" => Route::FrontdoorDeclined,
        _ => {
            if let Some(rest) = path.strip_prefix("/blobs/") {
                if !rest.is_empty() && !rest.contains('/') {
                    return Route::Blob {
                        blob_id: rest.to_string(),
                    };
                }
            }
            if let Some(rest) = path.strip_prefix("/events/") {
                if !rest.is_empty() && !rest.contains('/') {
                    return Route::Event {
                        event_id: rest.to_string(),
                    };
                }
            }
            if let Some(rest) = path.strip_prefix("/watch/items/") {
                if !rest.is_empty() && !rest.contains('/') {
                    return Route::WatchItem {
                        item_id: rest.to_string(),
                    };
                }
            }
            if let Some(rest) = path.strip_prefix("/groups/") {
                let parts: Vec<&str> = rest.split('/').collect();
                match parts.as_slice() {
                    [id, "share-recipients"] if !id.is_empty() => {
                        return Route::GroupShareRecipients {
                            group_id: id.to_string(),
                        };
                    }
                    [id, "members"] if !id.is_empty() => {
                        return Route::GroupMembers {
                            group_id: id.to_string(),
                        };
                    }
                    [id, "members", member] if !id.is_empty() && !member.is_empty() => {
                        return Route::GroupMember {
                            group_id: id.to_string(),
                            member: member.to_string(),
                        };
                    }
                    _ => {}
                }
            }
            if let Some(rest) = path.strip_prefix("/location/history/") {
                if !rest.is_empty() && !rest.contains('/') {
                    return Route::LocationHistory {
                        user_id: rest.to_string(),
                    };
                }
            }
            if let Some(rest) = path.strip_prefix("/location/") {
                if !rest.is_empty() && !rest.contains('/') {
                    return Route::Location {
                        user_id: rest.to_string(),
                    };
                }
            }
            Route::NotFound
        }
    }
}
```

| Call in changed script | Dataset prefix | Parser route |
| --- | --- | --- |
| `GET /neighborhood/members` (owner poll on A; B rejoin poll) | `/d/hood` | `Route::NeighborhoodMembers` |
| `POST /neighborhood/withdraw` (B founder-signed, executed on A) | `/d/hood` | `Route::NeighborhoodWithdraw` |
| `POST /neighborhood/remove` (A founder-signed) | `/d/hood` | `Route::NeighborhoodRemove` |
| `POST /neighborhood/admit` (A, unsigned body-signature) | `/d/hood` | `Route::NeighborhoodAdmit` |
| `POST /neighborhood/found` (A, FA) | `/d/hood` | `Route::NeighborhoodFound` |
| `GET /neighborhood/clan` (B poll, post-pairing only) | `/d/hood` | `Route::NeighborhoodClan` |
| `POST /neighborhood/invite` (A, FA; direct delivery to B) | primary | `Route::NeighborhoodInvite` |
| `GET /frontdoor/inbox` (B as FB/GHOST, A as FA) | primary | `Route::FrontdoorInbox` |
| `POST /frontdoor/inbox/accept` (B, FB) | primary | `Route::FrontdoorAccept` |
| `POST /frontdoor/inbox/decline` (B, FB) | primary | `Route::FrontdoorDecline` |
| `POST /sync/pair/request` (node-signed, both ways) | `/d/hood` | `Route::SyncPairRequest` |
| `POST /sync/pair/approve` (A by FA; B by FA then FB) | `/d/hood` | `Route::SyncPairApprove` |
| `POST /events`, `GET /events` (bulletin, post-pairing only) | `/d/hood` | `Route::Events` |
| `GET /users` (ghost isolation check) | `/d/hood` | `Route::Users` |
| `POST /setup/founder` (primary only: A FA, B FB) | primary | `Route::SetupFounder` |
| `GET /health` (pair requests) | primary | `Route::Health` |

## Scope and verify

- Only `scripts/labproof_founding.py` changes after this brief; `rust/`
  untouched. No merges, no pushes. Foreground only. Scratch nodes only on
  ports >18000 (none are started for this verification); floyd/prod
  untouched; no Mac simulator, ever.
- Verify: `python3 -m py_compile scripts/labproof_founding.py` clean;
  foreground dry review of the changed polling logic against the diag
  report's exact responses with `h.req` stubbed (A: `200` with
  `withdrawn` row at `removed_at 1797430211`; B: `404 {"error":"Not
  Found"}`): owner poll finds `withdrawn` on A; B 404 is recorded as
  HTTP 404, never as an empty roster; a members error on A fails the
  decline/accept single-view checks closed; rejoin-on-B under the 404
  replay reports EXPECTED-FAIL (not PASS) with nonzero overall state.
- Report: `~/worker-logs/withdraw-harness-report.md`; write
  `/tmp/withdraw-harness.done` only when verified complete.
