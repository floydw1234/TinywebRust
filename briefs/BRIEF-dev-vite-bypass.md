# BRIEF — dev-vite-bypass: dev phone path bypasses the Vite dev server (tunnel straight to the node like prod)

Backlog item: `dev-vite-bypass`. Repo: TinyWeb Rust (`~/tw-wt-devvite`, branch `wt-devvite` off `main` `bcedc41` for this design pass; implementation lands on its own worktree off `main` — do not reuse the design worktree). Design of record: `docs/dev-vite-bypass-design.md` in this repo — READ IT FIRST. This brief is DESIGN + IMPLEMENTATION for the node side only. The Cloudflare ingress flip is a separate later step (see §7) and is NOT part of this brief's execution.

## The problem

Today the dev phone/bench path is:

```
phone / browser -> https://dev.tinyweb.win -> Cloudflare tunnel -> Vite dev server :5173
  Vite :5173 serves the bench (webui, React test UI), proxies /api/* to the node
  on :8000 (prefix stripped), enforces the TW_DEV_KEY gate, and exempts
  /api/blobs/* stream_token media.
node :8000 (HTTPS, self-signed) serves the API only — no bench, no gate.
```

Prod goes tunnel straight to the node. Dev still depends on a Vite dev server staying up, with HMR, a Node process, and a proxy hop that can silently break playback and founding flows. The goal: the node itself serves the bench and enforces the gate, so a later ingress change can point `dev.tinyweb.win` straight at the node process — no Vite in the path.

A straight-to-node tunnel today would lose two things Vite provides: (1) the bench page/assets, and (2) the `TW_DEV_KEY` gate. It would also change the `/api` prefix contract and the blob-media exemption. The node must grow all of that first, proven on a scratch node, before anyone touches the tunnel.

## Settled facts (coordinator scoping, Dec 9, 2026 — do not relitigate)

1. Dev ingress today: `dev.tinyweb.win` → Cloudflare tunnel → Vite `:5173`.
2. Vite serves the bench, proxies `/api/*` → node `:8000` with the `/api` prefix stripped, enforces the `TW_DEV_KEY` gate, and exempts `/api/blobs/*` `stream_token` media.
3. The node binary (`rust/`, `tinyweb::run()` in `rust/src/lib.rs`, dispatch in `rust/src/api.rs`) currently serves HTTPS API only on `TINYWEB_API_PORT` (default 8000). It has no static file serving and no dev-key gate. Verify this against the code; do not assume.
4. The bench lives in `webui/` on the `port/webui` branch (Vite + React). This worktree has no `webui/` — the bench is a build artifact (`vite build` → `dist/`), not a runtime dependency. The node serves the built output; it never runs Vite.
5. Never touch floyd/prod, never restart or reconfigure dev/lab/Pi nodes or `cloudflared` as part of this brief's node work. Tunnel/ingress changes are §7, separately approved.

## Build (node side only — no production code in the design pass; implementation follows this brief)

### A. Bench static serving in the node

- Serve the pre-built bench (`webui/dist/` from `vite build`) from the node process, disabled by default. Prod/family boxes must never serve the bench unless an operator explicitly enables it.
- Operator config follows the existing `TINYWEB_*` env + flag pattern in `rust/src/lib.rs` (`apply_env_overrides`, `NodeConfig`): a bench-dir setting (e.g. `TINYWEB_BENCH_DIR`) and an explicit enable. No hard-coded absolute paths, no bench bytes baked into the binary unless the design doc says why disk-serving fails.
- Required behavior: `GET /` → bench `index.html`; hashed assets under their build paths; SPA fallback (unknown non-API GET paths that accept HTML → `index.html`); correct `Content-Type` per extension; `Cache-Control: no-cache` for `index.html`, long immutable caching for hashed assets; `GET`/`HEAD` only for static; path-traversal guard (no `..` escape, no dotfile leak, no directory listing); unknown static paths never shadow API routes.
- Precedence is part of the contract: API/dataset routing wins over static fallback. `/datasets`, `/d/<name>/...`, and every `route()` path must dispatch exactly as today.

### B. `/api` prefix compatibility

- The bench client defaults to base `/api` (see `webui/src/api.ts`: base URL stored in `localStorage` `tinyweb_node_base`, default `"/api"`, signing always uses the path the node sees). After the bypass, browser calls still arrive as `/api/<node-path>`.
- The node must accept `/api/<path>` on the bench surface and dispatch it as `<path>` (prefix stripped once), including `/api/d/<name>/...` → `/d/<name>/...`. Root paths (`/<path>`) keep working unchanged for direct/LAN and box-to-box callers.
- Signing is unaffected: TWREQUEST digests cover the node path, never the `/api`-prefixed browser URL. Do not change any digest, header, or replay behavior.

### C. Dev-key gate in the node (replaces the Vite gate)

- Replicate the Vite gate semantics exactly (source: `webui/vite.config.ts` `apiKeyGate` on `origin/port/webui` — read it, do not paraphrase from this brief):
  - Allow with an `X-Api-Key` header equal to the key, or a `tw_dev_key` cookie equal to the key.
  - First-visit bootstrap: `GET /?key=<key>` sets the `tw_dev_key` cookie (`Path=/; HttpOnly; Secure; SameSite=Lax`) and redirects (302) to `/`.
  - Fail closed: no key configured → 401 for gated traffic. Never fail open, never log the key, never bake the key into code, the repo, or the bench bundle.
  - Exemption: blob media with a stream token bypasses the gate and is validated by the node itself (see §D).
- Gate scope must not break the node: apply the gate to the bench surface (static + `/api/*`). Node-native root traffic (TWREQUEST-signed member calls, node-signed sync, direct LAN health checks) keeps its existing auth and must not be silently gated off — the design doc (§3) fixes the exact scope; implement what it says and test the boundary.
- Key supply without secrets in code: env/operator config only, following the `TINYWEB_WAKE_SECRET` precedent (`TINYWEB_*` env override, `None` disables). The same key value currently in `webui/.env.local` (`TW_DEV_KEY`, gitignored) is reused via the node's operator env/systemd `EnvironmentFile` — never committed, never printed in logs or reports. Rotation = change operator env + restart the dev node only. Constant-time comparison.

### D. Blob / stream_token exemption (keep media working)

- Players (`AVPlayer`, `<video>`) cannot send the key header or a cookie. A request to the blob path carrying `?stream_token=` must pass the gate and be validated by the node's existing token check (scoped to that one blob, 6h expiry, SHA-256 stored — see ROUTES and `handle_blob_get` below).
- Both URL forms must work after the bypass: `/api/blobs/<id>?stream_token=...` (bench surface, prefix stripped) and `/blobs/<id>?stream_token=...` (direct). `HEAD` probes and `Range` requests (206/`Content-Range`/`Accept-Ranges`) must keep working through the gate exemption.
- A token never authorizes any other endpoint or any other blob. Gate exemption requires the token parameter to be present; token validity is the node's job (401 on any mismatch/expiry/unknown, exactly as today).

### E. What does NOT change

- No route, record, digest, or auth changes. No new record types. No changes to `route()`, handlers, store, sync, gossip, or TLS identity except the additive bench/gate layer and its config.
- No tunnel, DNS, or Cloudflare changes. No Vite changes (Vite stays runnable for rollback until §7 is separately approved and proven).
- Bench rebuild workflow: `vite build` output is refreshed by the operator; the node never invokes Node/Vite at runtime. Document the rebuild + restart-free (or restart-required) refresh behavior in the REPORT.

## ROUTES (copied from the box parser, `rust/src/api.rs` — verbatim, do not invent)

The bench proxies `/api/*` (prefix stripped) to the node, so every `handle_request` route below is in scope via `/api/<path>`, plus the dataset prefix and the blob dispatch. Verbatim from `route()` (`rust/src/api.rs:1039`):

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

Verbatim `allowed_methods_for` (`rust/src/api.rs:1209`) — the gate must not break global `OPTIONS` preflight:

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

Verbatim `DatasetRouter::handle` dataset prefix (`rust/src/api.rs:1951`) — `/api/d/<name>/...` must strip to this:

```rust
    /// Dispatch one parsed request to the dataset that owns it.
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

Verbatim `handle_request` head (global `OPTIONS` first, then gates, then dispatch; `rust/src/api.rs:3086`):

```rust
pub fn handle_request(state: &ApiState, request: &Request) -> Response {
    // Global CORS preflight (gossipApi.c, must be first).
    if request.method == "OPTIONS" {
        let mut response = Response::empty(200);
        response.extra_headers = vec![
            (
                "Access-Control-Allow-Methods".to_string(),
                allowed_methods_for(&request.path).to_string(),
            ),
            (
                "Access-Control-Allow-Headers".to_string(),
                "Content-Type, X-User-Pubkey, X-Signature, X-Timestamp".to_string(),
            ),
            ("Access-Control-Max-Age".to_string(), "86400".to_string()),
        ];
        return response;
    }

    if state.validator_off {
        eprintln!(
            "api validator: refused {} {} (validator opted out for this dataset on this box)",
            request.method, request.path
        );
        return Response::json_error(
            403,
            "validator opted out for this dataset on this box; use another member box for this neighborhood",
        );
    }

    if state.is_neighborhood && neighborhood_refuses_route(&route(&request.path)) {
        eprintln!(
            "api neighborhood: refused house-only route {} {} (absent in the neighborhood)",
            request.method, request.path
        );
        return Response::json_error(404, "Not Found in the neighborhood");
    }

    if state.relay_mode && !relay_allows_route(&route(&request.path), &request.method) {
        eprintln!(
            "relay: refused route {} {} (relay serves encrypted traffic only)",
            request.method, request.path
        );
        return Response::json_error(403, "relay serves encrypted traffic only");
    }

    match route(&request.path) {
        Route::GossipMessage => {
            if request.method == "POST" {
                handle_gossip_message(state, request)
            } else {
                Response::json_error(405, "Method Not Allowed")
            }
        }
        Route::GossipPeers => {
            if request.method == "GET" {
                handle_get_peers(state)
            } else {
                Response::json_error(405, "Method Not Allowed")
            }
        }
        Route::Health => {
            if request.method == "GET" {
                Response::json(200, node_info_body(state).to_string())
            } else {
                Response::json_error(405, "Method Not Allowed")
            }
        }
        Route::NodeInfo => {
            if request.method == "GET" {
                Response::json(200, node_info_body(state).to_string())
            } else {
                Response::json_error(405, "Method Not Allowed")
            }
        }
        Route::SubmitMessage => match request.method.as_str() {
```

Verbatim blob + watch-token dispatch (`rust/src/api.rs:3325`):

```rust
        Route::Blob { blob_id } => match request.method.as_str() {
            "PUT" => handle_blob_put(state, request, &blob_id),
            "GET" => handle_blob_get(state, request, &blob_id),
            // HEAD is the GET answer with no body on the wire:
            // media players probe stream URLs this way, and a
            // 405 here reads to them as a dead stream.
            "HEAD" => {
                let mut response = handle_blob_get(state, request, &blob_id);
                response.suppress_body = true;
                response
            }
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::HouseholdConfig => match request.method.as_str() {
            "GET" => handle_household_config_get(state, request),
            "POST" => handle_household_config_set(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::FamilyParentLinks => match request.method.as_str() {
            "GET" => handle_family_parent_links_get(state, request),
            "POST" => handle_family_parent_links_add(state, request),
            "DELETE" => handle_family_parent_links_remove(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::FamilyRoles => match request.method.as_str() {
            "GET" => handle_family_roles_get(state, request),
            "POST" => handle_family_roles_set(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::FamilyVisibility => match request.method.as_str() {
            "GET" => handle_family_visibility_get(state, request),
            "PUT" => handle_family_visibility_put(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::MonitoringConversations => match request.method.as_str() {
            "GET" => handle_monitoring_conversations(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::MonitoringThread => match request.method.as_str() {
            "GET" => handle_monitoring_thread(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::MonitoringMessages => match request.method.as_str() {
            "GET" => handle_monitoring_messages(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::MonitoringFlags => match request.method.as_str() {
            "GET" => handle_monitoring_flags(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::FamilyMonitoring => match request.method.as_str() {
            "GET" => handle_family_monitoring_get(state, request),
            "PUT" => handle_family_monitoring_put(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::FamilyBoxCapabilities => match request.method.as_str() {
            "GET" => handle_family_box_capabilities_get(state, request),
            "PUT" => handle_family_box_capabilities_put(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::FamilyRemove => match request.method.as_str() {
            "POST" => handle_family_remove(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::WatchItems => match request.method.as_str() {
            "GET" => handle_watch_items(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::WatchItem { item_id } => match request.method.as_str() {
            "DELETE" => handle_watch_item_delete(state, request, &item_id),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::WatchProgress => match request.method.as_str() {
            "GET" => handle_watch_progress(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::WatchStreamToken => match request.method.as_str() {
            "POST" => handle_watch_stream_token(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
```

Verbatim stream-token branch of `handle_blob_get` (`rust/src/api.rs:8233`) — the gate exemption hands off to this check:

```rust
/// `GET /blobs/:id` — download one blob's ciphertext.
/// Enrolled members only; an unknown (or tombstoned, or
/// announced-but-never-uploaded) id is a 404. Possession of
/// a key wrap is the decryption gate, exactly as with
/// messages: the node cannot tell whether the caller can
/// decrypt, and does not try.
fn handle_blob_get(state: &ApiState, request: &Request, blob_id_hex: &str) -> Response {
    // Playback token: only when no signed-auth headers are
    // present, `?stream_token=` authenticates as the issuing
    // member for this blob only. Any token failure is 401.
    // A token never authorizes any other endpoint or blob.
    let (_requester, blob_id) = if !has_auth_headers(request)
        && request.query_var("stream_token").is_some()
    {
        let blob_id = match parse_blob_id("get", blob_id_hex) {
            Ok(id) => id,
            Err(_) => return Response::json_error(401, "Invalid stream token"),
        };
        match stream_token_member(state, request, &blob_id, now_epoch()) {
            Some(k) => (k, blob_id),
            None => return Response::json_error(401, "Invalid stream token"),
        }
    } else {
        let requester = match authenticate_enrolled(state, request, "get") {
            Ok(k) => k,
            Err(r) => return r,
        };
        let blob_id = match parse_blob_id("get", blob_id_hex) {
            Ok(id) => id,
            Err(r) => return r,
        };
        (requester, blob_id)
    };
    let announced = {
```

There are NO static-bench routes and NO dev-gate routes in the parser today (`/`, `/index.html`, `/assets/*`, `/?key=` do not exist node-side). That absence is the work in §A/§C. If implementation adds any route, list it in the REPORT as new, with its exact path/method/gate behavior.

## Proof (scratch node — mandatory, before any tunnel change)

Automated proof against a scratch node (fresh `state/` dir, alternate API/bench ports, bench built from `webui/`), never against dev/lab/Pi/floyd. The full matrix is in `docs/dev-vite-bypass-design.md` §6; at minimum:

- Bench: `GET /` without key → 401; `GET /?key=<key>` → 302 + `Set-Cookie`; with cookie → 200 `index.html`; hashed asset → 200 with immutable caching; SPA fallback → 200 `index.html`; traversal (`/../`, `/%2e%2e/`) → 404/401, never file bytes; `POST` to static → 405.
- Gate: wrong/absent key → 401 (page, asset, and `/api/*`); `X-Api-Key` header → pass; no key configured → fail-closed 401; key never appears in node logs.
- API compat: `/api/health` and `/health` both → 200 with key/signed as scoped; `/api/d/<name>/...` dispatches to the dataset; unknown `/api/...` → JSON 404, never SPA HTML.
- Blob exemption: mint a token (`POST /watch/stream-token` as an enrolled member), then `GET [/api]/blobs/<id>?stream_token=...` with NO key → 200; `Range` → 206; `HEAD` → headers, no body; no token → gate 401; token for another blob / expired / unknown → node 401; token on a non-blob route → no exemption.
- No regression: full `cargo test` green (state the count); bench `vitest` + `vite build` green; direct root-path TWREQUEST-signed call and node sync routes behave exactly as before with the gate enabled.

Never present unit-green as live proof — the scratch-node HTTP run is the proof. No tunnel change is authorized by this brief.

## Out of scope

Phone app changes (spec them in the REPORT if the phone path needs a key/header change — do not write Swift/Kotlin), prod/floyd, Cloudflare/DNS (see §7), Vite removal, HMR replacement (static build staleness is accepted; see design doc risks).

## §7 — Later step (describe only, DO NOT DO in this brief)

After the scratch proof passes and William approves: split the Cloudflare ingress so `dev.tinyweb.win` points straight at the node bench surface instead of Vite `:5173` (same hostname, new origin), keep Vite runnable for instant rollback, and re-run the §Proof matrix through `https://dev.tinyweb.win` from a phone + browser. Rollback = restore the Vite origin. This brief authorizes none of that.

## Report

Write `~/worker-logs/dev-vite-bypass-report.md`: config added, gate scope decision, every new path/method, the scratch-node proof transcript summary (status codes + byte counts), test counts, and any phone-side spec. Touch `/tmp/dev-vite-bypass.done` only when the proof is verified complete.
