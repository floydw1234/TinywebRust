# BRIEF — Shim hood-state unify (one build_dataset_state)

Repo: worktree `~/tw-wt-shimhoodstate`, branch `wt-shimhoodstate`, from
`main` @ 03b7763 (includes merged `wt-shimhomestore` per-household home
stores). Theme: Dec 15 shim audit CS-2 (server only; no client changes).

## Hierarchy and ownership

- **Primary dataset** (`DatasetRouter::primary`): the box's household home
  dataset. It is the template source for every box-global field a hood
  state carries: `validation_config`, wake/TURN services, reader pubkey,
  node identity (`node_address`, ports, `node_pubkey`), and
  `tls_cert_sha256`. One physical box = one identity.
- **Hood (neighborhood) datasets** (`/d/<name>/`): shared space, own
  `Store` + `blob_dir` per dataset. `is_neighborhood = true`; home
  resolution goes through `hood_homes` (membership graph, CB-3 shape),
  never a single-primary alias.
- **Box dataset policy** (posture inputs): classifier on/off, LIGHT/FULL
  founder-id lists, validator opt-out dataset names, and the shared box
  scanner. Today these live only in `lib.rs` startup locals
  (`NodeConfig` + `SharedApiServices`), so the runtime creation path in
  `api.rs` cannot see them. After this change the policy is owned by
  `DatasetRouter` (set once at startup from `NodeConfig` + the shared
  scanner) and lives beside the states it governs.
- **One builder owns dataset-state construction**:
  `DatasetRouter::build_dataset_state` in `rust/src/api.rs`. It is the
  single place that copies box-global fields from the primary template,
  derives LIGHT posture + scanner gating from the one posture rule,
  derives `validator_off` from the one validator rule, and wires
  `hood_homes`. Startup extras and runtime-created hoods call it with
  their own store/blob dir; per-dataset identity inputs are the dataset
  name, `is_neighborhood`, and the dataset founder id.
- **Posture rules move to `api.rs`** (with `DatasetPosture`):
  `extra_dataset_posture` / `dataset_posture` take explicit policy
  inputs instead of `&NodeConfig`; `lib.rs` startup logging, scanner
  construction, and sync-loop arming call the same functions. The
  validator rule likewise lives once in `api.rs`; `lib.rs`
  `validator_enabled_for(&NodeConfig, name)` delegates to it.
- **Dataset founder id for posture** has one derivation from a store:
  clan founder (`clan_config`) if present, else the home founder row.
  Startup derivation reads it from the restored store. Runtime creation
  passes the authenticated founding founder (`found`: the requester;
  `join`: `neighborhood_founder_pubkey` from the invite body) — the same
  identity that founding then persists as `clan_config`, so a restart
  derives the same id from disk. (Boundary, stated plainly: a joined
  hood restarted before its `clan_config` has replicated has no founder
  identity on this box yet — the manifest stores names only — so startup
  derivation sees none. The builder rule is still one rule; the input
  identity is not yet on the box.)
- **Deleted, not wrapped**: `lib.rs` `build_dataset_api_state`
  (field-by-field construction from `SharedApiServices` for every
  dataset) and `api.rs` `DatasetRouter::build_neighborhood_state`
  (subset copy from primary: no scanner, never LIGHT, never
  validator-off) both go away. The primary state itself is still built
  once in `lib.rs` (it is the template, and the only dataset with a
  gossip service); every extra — startup-restored or runtime-created —
  is built by `build_dataset_state`. Store/file opening for a created
  hood stays as file creation only; it sets no `ApiState` fields.
- **Unchanged by this slice**: extras keep `gossip: None` in `ApiState`
  on both paths (per-dataset sync pipelines are `lib.rs` startup wiring,
  not `ApiState` state); `relay_mode` stays `false` in the builder (the
  relay binary builds its own caller states); replay caches stay fresh
  per dataset. No route, method, or field shape changes.

Defect being fixed (audit CS-2): the same hood behaved differently
before and after reboot — validator opt-out, scanner, and LIGHT posture
were honored for startup-restored hoods and ignored for on-demand hoods.

Overlap: builds on merged CB-3 (`hood_homes` on `ApiState` +
`DatasetRouter::with_hood_homes`). Does not depend on unmerged
`wt-hoodloadreg` (hood user derivation at load).

## ROUTES

Every route below is served on the primary at root and on a hood under
`/d/<hood>/` (the router strips the prefix and calls `handle_request`
with the hood state), so every handler reads hood state built by one of
the two paths. `handle_request` also reads hood state at its gates
(retired, `validator_off`, `is_neighborhood` house-only refusal) before
dispatch, so even refused house-only routes read it. Parser lines are
copied exactly from `route()` in `rust/src/api.rs`.

Router-level routes (matched in `DatasetRouter::handle_dispatch`
before `route()`; both read primary + hood states):

```
"GET /datasets"
"/neighborhoods/create"
```

Exact-match parser lines from `route()`:

```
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

Prefix parser lines from `route()` (verbatim, leading fallback arm omitted):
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
```

## Verify

`cd rust && cargo test --lib` foreground with exact pass counts in report.
