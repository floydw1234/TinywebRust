# BRIEF — dev-vite-impl: node-side bench static serving + dev gate (implementation)

Backlog item: `dev-vite-bypass`. Design of record: `~/tw-wt-devvite/docs/dev-vite-bypass-design.md`; original brief: `~/tw-wt-devvite/briefs/BRIEF-dev-vite-bypass.md` (read-only reference, do not merge that branch). This worktree: `wt-devvite-impl` off TinyWebRust `main` `bcedc41`.

## Scope (node-side §§A–E only)

- **A. Bench static serving:** disabled by default (`TINYWEB_BENCH_DIR` / `--bench-dir`); `GET /` → `index.html`, hashed assets, SPA fallback for non-API HTML GETs, correct `Content-Type`, `Cache-Control: no-cache` for `index.html` and immutable for hashed assets, `GET`/`HEAD` only, traversal/dotfile/directory guard, API precedence over static.
- **B. `/api` prefix:** when bench enabled, `/api/<p>` → `<p>` (strip once, incl. `/api/d/<name>/...`); root paths unchanged; signing/digests unchanged.
- **C. Dev gate:** replicate Vite `apiKeyGate` semantics on bench surface (static + `/api/*`): `X-Api-Key` or `tw_dev_key` cookie; `GET /?key=` → 302 + `Set-Cookie: tw_dev_key=...; Path=/; HttpOnly; Secure; SameSite=Lax`; fail closed (no key → 401); `TINYWEB_DEV_KEY` env only (never CLI, never logged, constant-time compare); root node traffic not gated; TWREQUEST-header pass and blob `stream_token` exemption per design §3.
- **D. Blob exemption:** `/blobs/<id>?stream_token=` (both `/api` and root forms) passes gate; node validates token; `HEAD`/`Range` keep working.
- **E. No changes** to routes/records/digests/auth/TLS/sync; no tunnel/DNS/Cloudflare; no Vite changes.

Verification: scratch node only, V0–V5 per design §6 (V6 only if no tunnel change needed). Hard stops: no tunnel/DNS/ingress config, no restart/redeploy of dev/lab/Pi nodes, never floyd/prod, no Mac simulator.

## ROUTES (copied verbatim from `rust/src/api.rs` in this worktree before any code)

### `route()` (`rust/src/api.rs:1039`)

```rust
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

### `allowed_methods_for` (`rust/src/api.rs:1209`)

```rust
/// `Access-Control-Allow-Methods` for the global OPTIONS handler
/// in gossipApi.c.
fn allowed_methods_for(path: &str) -> &'static str {
    match path {
        "/members/backup-key" => "GET, POST, DELETE, OPTIONS",
        "/messages/submit" | "/gossip/message" | "/location/update" | "/enroll/begin"
        | "/enroll/approve" | "/enroll/presence-challenge" | "/enroll/backup-approve"
        | "/setup/founder" | "/devices/revoke"
        | "/content/submit" | "/push/register" | "/push/unregister" => {
            "POST, OPTIONS"
        }
        "/groups" => "GET, POST, OPTIONS",
        _ if path.starts_with("/groups/") => "GET, POST, DELETE, OPTIONS",
        "/events" => "GET, POST, OPTIONS",
        "/reactions" => "GET, OPTIONS",
        "/locations" => "GET, OPTIONS",
        "/household/config" => "GET, POST, OPTIONS",
        "/family/parent-links" => "GET, POST, DELETE, OPTIONS",
        "/family/roles" => "GET, POST, OPTIONS",
        "/family/visibility" => "GET, PUT, OPTIONS",
        "/monitoring/conversations" | "/monitoring/thread" | "/monitoring/messages"
        | "/monitoring/flags" => "GET, OPTIONS",
        "/family/monitoring" => "GET, PUT, OPTIONS",
        "/family/remote-add" => "GET, PUT, OPTIONS",
        "/enroll/remote-invite" => "GET, POST, OPTIONS",
        "/enroll/remote-invite/cancel" => "POST, OPTIONS",
        "/enroll/remote-redeem" => "POST, OPTIONS",
        "/neighborhood/organizer" => "GET, PUT, OPTIONS",
        "/family/box-capabilities" => "GET, PUT, OPTIONS",
        "/family/remove" => "POST, OPTIONS",
        "/watch/items" | "/watch/progress" => "GET, OPTIONS",
        _ if path.starts_with("/watch/items/") => "DELETE, OPTIONS",
        "/watch/stream-token" => "POST, OPTIONS",
        "/calls/signals" => "GET, OPTIONS",
        "/calls/turn-credentials" => "GET, OPTIONS",
        "/calls/stats" => "POST, OPTIONS",
        "/watch/tv" | "/watch/couch" | "/watch/chat" => "GET, OPTIONS",
        "/missed-notes" => "GET, OPTIONS",
        "/games" | "/game-chat" | "/photo-comments" | "/photo-posts" | "/events/rsvps" | "/lobby/presence"
        | "/lobby/signals" | "/announcements" | "/chores" => {
            "GET, OPTIONS"
        }
        "/sync/fingerprint" => "GET, OPTIONS",
        "/sync/checkin" => "POST, OPTIONS",
        "/sync/digests" => "GET, OPTIONS",
        "/sync/pull" => "POST, OPTIONS",
        "/sync/blob-fingerprint" | "/sync/blob-ids" | "/sync/blob" => "GET, OPTIONS",
        "/sync/status" | "/sync/peers" => "GET, OPTIONS",
        "/sync/roster" => "GET, OPTIONS",
        "/sync/pair/request" | "/sync/pair/approve" | "/sync/pair/deny" => "POST, OPTIONS",
        "/sync/pair/pending" | "/sync/pair/status" => "GET, OPTIONS",
        "/sync/message-digests" => "GET, OPTIONS",
        "/sync/message-pull" => "POST, OPTIONS",
        "/neighborhood/members" => "GET, OPTIONS",
        "/neighborhood/admit" | "/neighborhood/accept" => "POST, OPTIONS",
        "/neighborhood/found" | "/neighborhood/remove" | "/neighborhood/withdraw"
        | "/neighborhood/decline" | "/neighborhood/invite" | "/neighborhood/roster" => "POST, OPTIONS",
        "/neighborhood/clan" => "GET, OPTIONS",
        "/neighborhood/visit/knock" | "/neighborhood/visit/admit" | "/neighborhood/visit/deny"
        | "/neighborhood/visit/leave" | "/neighborhood/visit/revoke" => "POST, OPTIONS",
        "/neighborhood/visits" => "GET, OPTIONS",
        "/frontdoor/inbox" => "GET, OPTIONS",
        "/frontdoor/inbox/deliver" | "/frontdoor/inbox/redeem" | "/frontdoor/inbox/accept"
        | "/frontdoor/inbox/decline" | "/frontdoor/inbox/declined" => "POST, OPTIONS",
        _ if path.starts_with("/blobs/") => "GET, HEAD, PUT, OPTIONS",
        _ if path.starts_with("/events/") => "GET, POST, PUT, DELETE, OPTIONS",
        "/content/recent" => "GET, OPTIONS",
        "/gossip/peers"
        | "/health"
        | "/node/info"
        | "/messages/recent"
        | "/messages/conversation"
        | "/messages/conversations"
        | "/users"
        | "/devices"
        | "/household/devices"
        | "/enroll/status"
        | "/enroll/pending"
        | "/setup/status" => "GET, OPTIONS",
        _ if path.starts_with("/location/") => "GET, OPTIONS",
        _ => "GET, POST, OPTIONS",
    }
}
```

### `DatasetRouter::handle` (`rust/src/api.rs:1951`)

```rust
    pub fn handle(&self, request: &Request) -> Response {
        // Node-level listing; non-GET falls through to the
        // primary dataset's normal routing below.
        if request.method == "GET" && request.path == "/datasets" {
            return self.handle_datasets();
        }
        if request.path == "/neighborhoods/create" {
            if request.method != "POST" {
                return Response::json_error(405, "Method Not Allowed");
            }
            return self.handle_neighborhoods_create(request);
        }
        if let Some(rest) = request.path.strip_prefix("/d/") {
            let (name, remainder) = match rest.split_once('/') {
                Some((name, tail)) => (name, format!("/{tail}")),
                None => (rest, "/".to_string()),
            };
            if name.is_empty() {
                return Response::json_error(404, "Not Found");
            }
            let state = self.dataset_state(name);
            return match state {
                Some(state) => {
                    // Query lives in its own field (see Request),
                    // so only the path is rewritten.
                    let mut routed = request.clone();
                    routed.path = remainder;
                    handle_request(&state, &routed)
                }
                None => Response::json_error(404, "Not Found"),
            };
        }
        handle_request(&self.primary, request)
    }
```
