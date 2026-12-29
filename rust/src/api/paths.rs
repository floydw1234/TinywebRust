//! Which route a path is, and who and what each route is open to.

/// Shared-space routes an active neighborhood guest may use
/// (brief §2/§3.2): bulletin/groups and messages, photo wall,
/// events and RSVPs, and announcements read. Every other hood
/// route stays member-only, so a guest fails member powers,
/// family admin, monitoring, and hood admin by construction.
/// House-only routes are already refused for everyone on a hood
/// dataset by `neighborhood_refuses_route`.
pub(crate) fn guest_shared_route(r: &Route, method: &str) -> bool {
    match r {
        Route::Groups
        | Route::ContentSubmit
        | Route::ContentRecent
        | Route::SubmitMessage
        | Route::RecentMessages
        | Route::GroupMessages
        | Route::SavedGroupKeys
        | Route::Conversation
        | Route::Conversations
        | Route::PhotoPosts
        | Route::PhotoComments
        | Route::Events
        | Route::EventRsvps
        | Route::Announcements
        | Route::Reactions
        | Route::NeighborhoodVisits => true,
        Route::Event { .. } => method == "GET" || method == "POST",
        Route::Blob { .. } => method == "GET" || method == "PUT" || method == "HEAD",
        _ => false,
    }
}

/// Hood reads a withdrawn household founder may still make:
/// the neighborhood record itself (`clan`/`members`), so the
/// app can show the neighborhood as withdrawn. Every other
/// hood route stays member-gated for a withdrawn household —
/// the step-6 check below refuses exactly as for a non-member.
pub(crate) fn withdrawn_readable_route(r: &Route, method: &str) -> bool {
    method == "GET"
        && matches!(r, Route::NeighborhoodClan | Route::NeighborhoodMembers)
}

/// The routes the C dispatcher knows, in dispatch order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Route {
    /// `GET /health` (gossipApi.c)
    Health,
    /// `GET /node/info` — node identity incl. TLS cert pin.
    NodeInfo,
    /// `POST /messages/submit` (messagesApi.c)
    SubmitMessage,
    /// `GET /messages/recent` (userMessagesApi.c)
    RecentMessages,
    /// `GET /messages/conversation` (userMessagesApi.c)
    Conversation,
    /// `GET /messages/conversations` (userMessagesApi.c)
    Conversations,
    /// `GET /users` (userMessagesApi.c)
    Users,
    /// `POST /auth/login` (authApi.c)
    Login,
    /// `POST /enroll/begin` (Phase B3, DESIGN.md §5)
    EnrollBegin,
    /// `POST /enroll/approve` (Phase B3, DESIGN.md §5)
    EnrollApprove,
    /// `GET /enroll/status` (Phase B3, DESIGN.md §5)
    EnrollStatus,
    /// `GET /enroll/pending` — signed approver lookup by pairing
    /// code, or (no `code`) the list of pending enrollments.
    EnrollPending,
    /// `POST /enroll/presence-challenge` — signed parent-minted
    /// single-use Bluetooth presence challenge for a pending
    /// enrollment.
    EnrollPresenceChallenge,
    /// `POST /enroll/backup-approve` — backup-key device blessing (Brief BK1).
    EnrollBackupApprove,
    /// `GET|POST /enroll/remote-invite` — founder-signed remote invite.
    EnrollRemoteInvite,
    /// `POST /enroll/remote-invite/cancel` — founder cancels the invite.
    EnrollRemoteInviteCancel,
    /// `POST /enroll/remote-redeem` — joiner redeems with the word key.
    EnrollRemoteRedeem,
    /// `GET|PUT /family/remote-add` — founder-only remote-add switch.
    FamilyRemoteAdd,
    /// `GET|POST|DELETE /members/backup-key` — per-member backup key (Brief BK1).
    MembersBackupKey,
    /// `POST /setup/founder` (first-run setup)
    SetupFounder,
    /// `GET /setup/status` (first-run setup)
    SetupStatus,
    /// `GET|POST /groups` (Phase C1, DESIGN.md §5)
    Groups,
    /// `POST /groups/:id/members` (Phase C1, DESIGN.md §5)
    GroupMembers { group_id: String },
    /// `DELETE /groups/:id/members/:pubkey` (Phase C1)
    GroupMember { group_id: String, member: String },
    /// `GET /devices` (Phase C1, DESIGN.md §5)
    Devices,
    /// `POST /devices/revoke` (Phase C1, DESIGN.md §5)
    RevokeDevice,
    WebSigninBegin,
    WebSigninStatus,
    WebSigninApprove,
    WebPasses,
    WebPassRevoke,
    WebMe,
    WebSignout,
    /// `GET /household/devices` (Phase C4, DESIGN.md §5)
    HouseholdDevices,
    /// `POST /content/submit` (Phase C2, DESIGN.md §5)
    ContentSubmit,
    /// `GET /content/recent` (Phase C2, DESIGN.md §5)
    ContentRecent,
    /// `GET /groups/keys`: the group keys this person saved.
    SavedGroupKeys,
    /// `GET /messages/group`: a page of a group's messages.
    GroupMessages,
    /// `GET /sync/message-months`: what each month's messages add up to.
    SyncMessageMonths,
    /// `GET /groups/:id/share-recipients` (Phase C2)
    GroupShareRecipients { group_id: String },
    /// `GET|POST /events` (Phase C3, DESIGN.md §5)
    Events,
    /// `GET|PUT|POST|DELETE /events/:id` (Phase C3)
    Event { event_id: String },
    /// `GET /reactions` — current reactions for one thread context.
    Reactions,
    /// `GET /locations` — current location per sharing member.
    Locations,
    /// `PUT|GET /blobs/:id` — blob ciphertext transfer (Phase D1).
    Blob { blob_id: String },
    /// `GET|POST /household/config` — enabled Apps (Phase D1).
    HouseholdConfig,
    /// `GET|POST /box/address`: where phones find this box.
    BoxAddress,
    /// `GET|POST /family/roles` — flat household member roles.
    FamilyRoles,
    /// `GET|PUT /family/visibility` — parental visibility per child.
    FamilyVisibility,
    /// `GET /monitoring/conversations` — a kid's conversations (metadata).
    MonitoringConversations,
    /// `GET /monitoring/thread` — one thread's stored records (Full).
    MonitoringThread,
    /// `GET /monitoring/messages` — recent records across a kid's threads (Full).
    MonitoringMessages,
    /// `GET /monitoring/flags` — a kid's flag inbox (metadata).
    MonitoringFlags,
    /// `GET|PUT /family/monitoring` — founder-only monitoring switch.
    FamilyMonitoring,
    /// `POST /family/remove` — remove a household member.
    FamilyRemove,
    /// `GET /family/neighborhoods` — the neighborhoods this family is in.
    FamilyNeighborhoods,
    /// `GET|POST /family/id` — the family's own id, given once by its founder.
    FamilyId,
    /// `GET /watch/items` — Watch library listing.
    WatchItems,
    /// `DELETE /watch/items/:id` — remove one library item.
    WatchItem { item_id: String },

/// `GET /watch/progress` — own Watch resume progress.
    WatchProgress,
    /// `POST /watch/stream-token` — issue a playback token.
    WatchStreamToken,
    /// `GET /calls/signals` — call signals addressed to the caller.
    CallSignals,
    /// `GET /calls/turn-credentials` — fresh TURN iceServers.
    CallTurnCredentials,
    /// `POST /calls/stats` — finished-call summary.
    CallStats,
    /// `POST /push/register` — register the caller's push token.
    PushRegister,
    /// `POST /push/unregister` — delete the caller's push token.
    PushUnregister,
    /// `POST /push/notices` — what happened for the caller, for their phone to show.
    PushNotices,
    /// `GET /watch/tv` — current living-room TV state.
    WatchTv,
    /// `GET /watch/couch` — currently seated members for the TV session.
    WatchCouch,
    /// `GET /watch/chat` — couch chat lines for one session.
    WatchChat,
    /// `GET /missed-notes` — missed-call notes for the caller.
    MissedNotes,
    /// `GET /games` — every game record held (the game-room tables).
    Games,
    /// `POST /world/ticket` — a one-time ticket to open the block world's socket.
    WorldTicket,
    /// `GET /world` — whether this box has Block Builder (boxes without it answer 404).
    WorldInfo,
    /// `GET /game-chat` — match-chat lines for one game.
    GameChat,
    /// `GET /photo-comments` — comments on one photo blob.
    PhotoComments,
    /// `GET /photo-posts` — photo-wall posts (live photo blobs + posts).
    PhotoPosts,
    /// `GET /events/rsvps` — RSVPs for one calendar event.
    EventRsvps,
    /// `GET /lobby/presence` — who is in a voice lobby room.
    LobbyPresence,
    /// `GET /lobby/signals` — pending lobby mesh signals.
    LobbySignals,
    /// `GET /announcements` — parent house intercom feed.
    Announcements,
    /// `GET /chores` — household chore chart with folded state.
    Chores,
    /// `GET /sync/fingerprint` — this box's household sync fingerprint.
    SyncFingerprint,
    /// `GET /sync/digests` — every record digest this box holds.
    SyncDigests,
    /// `POST /sync/pull` — serve the records a peer lacks, by digest.
    SyncPull,
    /// `GET /sync/blob-fingerprint` — this box's blob-set fingerprint.
    SyncBlobFingerprint,
    /// `GET /sync/blob-ids` — every blob id this box holds.
    SyncBlobIds,
    /// `GET /sync/blob?id=` — one blob's ciphertext, raw.
    SyncBlob,
    /// `GET /sync/status` — per-peer sync state for the app.
    SyncStatus,
    /// `GET /sync/roster` — node-signed household roster snapshot.
    SyncRoster,
    /// `POST /sync/pair/request` — a new box introduces itself.
    SyncPairRequest,
    /// `GET /sync/pair/status` — requesting box polls approval.
    SyncPairStatus,
    /// `GET /sync/message-digests` — every chat message digest held.
    SyncMessageDigests,
    /// `POST /sync/message-pull` — serve chat messages by digest.
    SyncMessagePull,
    /// `GET /neighborhood/members` — member households of this dataset.
    NeighborhoodMembers,
    /// `POST /neighborhood/admit` — neighborhood founder admits a household.
    NeighborhoodAdmit,
    /// `POST /neighborhood/accept` — household founder accepts admission.
    NeighborhoodAccept,
    /// `GET /neighborhood/clan` — clan-config + member households.
    NeighborhoodClan,
    /// `POST /neighborhood/remove` — neighborhood founder removes a household.
    NeighborhoodRemove,
    /// `POST /neighborhood/withdraw` — household founder withdraws.
    NeighborhoodWithdraw,
    /// `POST /neighborhood/decline` — decline cleanup on the founding hood.
    NeighborhoodDecline,
    /// `POST /neighborhood/invite` — neighborhood founder issues a founding invite (Front Door, primary).
    NeighborhoodInvite,
    /// `GET /neighborhood/family` — a member family's box says who lives there now (box-to-box).
    NeighborhoodFamily,
    /// `POST /neighborhood/box` — a member family's box says where it is now.
    NeighborhoodBox,
    /// `POST /neighborhood/news` — another member box has something new.
    NeighborhoodNews,
    /// `POST /neighborhood/notice` — another box says something happened for people of a family here (box-to-box).
    NeighborhoodNotice,
    /// `POST /neighborhood/visit/knock` — visitor knocks on a host family's home.
    NeighborhoodVisitKnock,
    /// `POST /neighborhood/visit/admit` — host founder admits a knocked guest.
    NeighborhoodVisitAdmit,
    /// `POST /neighborhood/visit/deny` — host founder denies a knock.
    NeighborhoodVisitDeny,
    /// `GET /neighborhood/visits` — visits by host family or by visitor.
    NeighborhoodVisits,
    /// `POST /frontdoor/inbox/deliver` — box-to-box invitation delivery.
    FrontdoorDeliver,
    /// `GET /frontdoor/inbox` — founder-only Front Door inbox.
    FrontdoorInbox,
    /// `POST /frontdoor/inbox/accept` — founder buy-in from the inbox.
    FrontdoorAccept,
    /// `POST /frontdoor/inbox/decline` — founder declines from the inbox.
    FrontdoorDecline,
    /// `POST /frontdoor/inbox/declined` — founding box learns of a decline.
    FrontdoorDeclined,
    /// No route matched: C replies 404.
    NotFound,
}

/// Match a path to its route: exact matches first, then the
/// prefixed routes.
pub fn route(path: &str) -> Route {
    match path {
        "/health" => Route::Health,
        "/node/info" => Route::NodeInfo,
        "/messages/submit" => Route::SubmitMessage,
        "/messages/recent" => Route::RecentMessages,
        "/messages/group" => Route::GroupMessages,
        "/groups/keys" => Route::SavedGroupKeys,
        "/messages/conversation" => Route::Conversation,
        "/messages/conversations" => Route::Conversations,
        "/users" => Route::Users,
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
        "/members/backup-key" => Route::MembersBackupKey,
        "/setup/founder" => Route::SetupFounder,
        "/setup/status" => Route::SetupStatus,
        "/groups" => Route::Groups,
        "/content/submit" => Route::ContentSubmit,
        "/content/recent" => Route::ContentRecent,
        "/devices" => Route::Devices,
        "/devices/revoke" => Route::RevokeDevice,
        "/web/signin/begin" => Route::WebSigninBegin,
        "/web/signin/status" => Route::WebSigninStatus,
        "/web/signin/approve" => Route::WebSigninApprove,
        "/web/passes" => Route::WebPasses,
        "/web/passes/revoke" => Route::WebPassRevoke,
        "/web/me" => Route::WebMe,
        "/web/signout" => Route::WebSignout,
        "/household/devices" => Route::HouseholdDevices,
        "/events" => Route::Events,
        "/reactions" => Route::Reactions,
        "/locations" => Route::Locations,
        "/household/config" => Route::HouseholdConfig,
        "/box/address" => Route::BoxAddress,
        "/family/roles" => Route::FamilyRoles,
        "/family/visibility" => Route::FamilyVisibility,
        "/monitoring/conversations" => Route::MonitoringConversations,
        "/monitoring/thread" => Route::MonitoringThread,
        "/monitoring/messages" => Route::MonitoringMessages,
        "/monitoring/flags" => Route::MonitoringFlags,
        "/family/monitoring" => Route::FamilyMonitoring,
        "/family/remove" => Route::FamilyRemove,
        "/family/neighborhoods" => Route::FamilyNeighborhoods,
        "/family/id" => Route::FamilyId,
        "/watch/items" => Route::WatchItems,
        "/watch/progress" => Route::WatchProgress,
        "/watch/stream-token" => Route::WatchStreamToken,
        "/calls/signals" => Route::CallSignals,
        "/calls/turn-credentials" => Route::CallTurnCredentials,
        "/calls/stats" => Route::CallStats,
        "/push/register" => Route::PushRegister,
        "/push/unregister" => Route::PushUnregister,
        "/push/notices" => Route::PushNotices,
        "/watch/tv" => Route::WatchTv,
        "/watch/couch" => Route::WatchCouch,
        "/watch/chat" => Route::WatchChat,
        "/missed-notes" => Route::MissedNotes,
        "/games" => Route::Games,
        "/world/ticket" => Route::WorldTicket,
        "/world" => Route::WorldInfo,
        "/game-chat" => Route::GameChat,
        "/photo-comments" => Route::PhotoComments,
        "/photo-posts" => Route::PhotoPosts,
        "/events/rsvps" => Route::EventRsvps,
        "/lobby/presence" => Route::LobbyPresence,
        "/lobby/signals" => Route::LobbySignals,
        "/announcements" => Route::Announcements,
        "/chores" => Route::Chores,
        "/sync/fingerprint" => Route::SyncFingerprint,
        "/sync/digests" => Route::SyncDigests,
        "/sync/pull" => Route::SyncPull,
        "/sync/blob-fingerprint" => Route::SyncBlobFingerprint,
        "/sync/blob-ids" => Route::SyncBlobIds,
        "/sync/blob" => Route::SyncBlob,
        "/sync/status" => Route::SyncStatus,
        "/sync/roster" => Route::SyncRoster,
        "/sync/pair/request" => Route::SyncPairRequest,
        "/sync/pair/status" => Route::SyncPairStatus,
        "/sync/message-months" => Route::SyncMessageMonths,
        "/sync/message-digests" => Route::SyncMessageDigests,
        "/sync/message-pull" => Route::SyncMessagePull,
        "/neighborhood/members" => Route::NeighborhoodMembers,
        "/neighborhood/admit" => Route::NeighborhoodAdmit,
        "/neighborhood/accept" => Route::NeighborhoodAccept,
        "/neighborhood/clan" => Route::NeighborhoodClan,
        "/neighborhood/remove" => Route::NeighborhoodRemove,
        "/neighborhood/withdraw" => Route::NeighborhoodWithdraw,
        "/neighborhood/decline" => Route::NeighborhoodDecline,
        "/neighborhood/invite" => Route::NeighborhoodInvite,
        "/neighborhood/family" => Route::NeighborhoodFamily,
        "/neighborhood/box" => Route::NeighborhoodBox,
        "/neighborhood/news" => Route::NeighborhoodNews,
        "/neighborhood/notice" => Route::NeighborhoodNotice,
        "/neighborhood/visit/knock" => Route::NeighborhoodVisitKnock,
        "/neighborhood/visit/admit" => Route::NeighborhoodVisitAdmit,
        "/neighborhood/visit/deny" => Route::NeighborhoodVisitDeny,
        "/neighborhood/visits" => Route::NeighborhoodVisits,
        "/frontdoor/inbox/deliver" => Route::FrontdoorDeliver,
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
            Route::NotFound
        }
    }
}

/// `Access-Control-Allow-Methods` for the global OPTIONS handler
/// in gossipApi.c.
pub(crate) fn allowed_methods_for(path: &str) -> &'static str {
    match path {
        "/members/backup-key" => "GET, POST, DELETE, OPTIONS",
        "/messages/submit" | "/enroll/begin"
        | "/enroll/approve" | "/enroll/presence-challenge" | "/enroll/backup-approve"
        | "/setup/founder" | "/devices/revoke"
        | "/web/signin/begin" | "/web/signin/approve" | "/web/passes/revoke" | "/web/signout"
        | "/content/submit" | "/push/register" | "/push/unregister" | "/push/notices"
        | "/world/ticket" => {
            "POST, OPTIONS"
        }
        "/groups" => "GET, POST, OPTIONS",
        _ if path.starts_with("/groups/") => "GET, POST, DELETE, OPTIONS",
        "/events" => "GET, POST, OPTIONS",
        "/reactions" => "GET, OPTIONS",
        "/locations" => "GET, OPTIONS",
        "/household/config" | "/box/address" => "GET, POST, OPTIONS",
        "/family/roles" => "GET, POST, OPTIONS",
        "/family/visibility" => "GET, PUT, OPTIONS",
        "/monitoring/conversations" | "/monitoring/thread" | "/monitoring/messages"
        | "/monitoring/flags" => "GET, OPTIONS",
        "/family/monitoring" => "GET, PUT, OPTIONS",
        "/family/remote-add" => "GET, PUT, OPTIONS",
        "/enroll/remote-invite" => "GET, POST, OPTIONS",
        "/enroll/remote-invite/cancel" => "POST, OPTIONS",
        "/enroll/remote-redeem" => "POST, OPTIONS",
        "/family/neighborhoods" => "GET, OPTIONS",
        "/family/id" => "GET, POST, OPTIONS",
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
        "/sync/digests" => "GET, OPTIONS",
        "/sync/pull" => "POST, OPTIONS",
        "/sync/blob-fingerprint" | "/sync/blob-ids" | "/sync/blob" => "GET, OPTIONS",
        "/sync/status" => "GET, OPTIONS",
        "/sync/roster" => "GET, OPTIONS",
        "/sync/pair/request" => "POST, OPTIONS",
        "/sync/pair/status" => "GET, OPTIONS",
        "/sync/message-months" | "/sync/message-digests" => "GET, OPTIONS",
        "/sync/message-pull" => "POST, OPTIONS",
        "/neighborhood/members" | "/neighborhood/family" => "GET, OPTIONS",
        "/neighborhood/admit" | "/neighborhood/accept" => "POST, OPTIONS",
        "/neighborhood/remove" | "/neighborhood/withdraw"
        | "/neighborhood/decline" | "/neighborhood/invite"
        | "/neighborhood/box" | "/neighborhood/news" | "/neighborhood/notice" => "POST, OPTIONS",
        "/neighborhood/clan" => "GET, OPTIONS",
        "/neighborhood/visit/knock" | "/neighborhood/visit/admit" | "/neighborhood/visit/deny" => {
            "POST, OPTIONS"
        }
        "/neighborhood/visits" => "GET, OPTIONS",
        "/frontdoor/inbox" => "GET, OPTIONS",
        "/frontdoor/inbox/deliver" | "/frontdoor/inbox/accept"
        | "/frontdoor/inbox/decline" | "/frontdoor/inbox/declined" => "POST, OPTIONS",
        _ if path.starts_with("/blobs/") => "GET, HEAD, PUT, OPTIONS",
        _ if path.starts_with("/events/") => "GET, POST, PUT, DELETE, OPTIONS",
        "/content/recent" => "GET, OPTIONS",
        "/health"
        | "/node/info"
        | "/messages/recent"
        | "/messages/group"
        | "/groups/keys"
        | "/messages/conversation"
        | "/messages/conversations"
        | "/users"
        | "/devices"
        | "/household/devices"
        | "/web/signin/status"
        | "/web/passes"
        | "/web/me"
        | "/enroll/status"
        | "/enroll/pending"
        | "/setup/status" => "GET, OPTIONS",
        _ => "GET, POST, OPTIONS",
    }
}

/// Whether the relay serves this route at all (relay gate).
pub(crate) fn relay_allows_route(route: &Route, method: &str) -> bool {
    match route {
        Route::Health
        | Route::NodeInfo
        | Route::SubmitMessage
        | Route::RecentMessages
        | Route::Conversation
        | Route::Conversations
        | Route::Users
        | Route::GroupShareRecipients { .. }
        | Route::ContentSubmit
        | Route::ContentRecent
        | Route::Blob { .. }
        | Route::CallSignals
        | Route::SyncFingerprint
        | Route::SyncDigests
        | Route::SyncPull
        | Route::SyncBlobFingerprint
        | Route::SyncBlobIds
        | Route::SyncBlob
        | Route::SyncRoster
        | Route::SyncStatus
        | Route::SyncPairRequest
        | Route::SyncPairStatus
        | Route::SyncMessageMonths
        | Route::SyncMessageDigests
        | Route::SyncMessagePull => true,
        // Group definitions live on the family box; the relay
        // only ever reads the list, never creates.
        Route::Groups => method == "GET",
        _ => false,
    }
}

/// Whether a neighborhood needs to know who lives in its families to
/// answer this route. Boxes prove themselves by their own keys, and a
/// family's box must be able to answer without asking anyone.
pub(crate) fn asks_who_lives_here(r: &Route) -> bool {
    !matches!(
        r,
        Route::Health
            | Route::NodeInfo
            | Route::NeighborhoodFamily
            | Route::NeighborhoodBox
            | Route::NeighborhoodNews
            | Route::NeighborhoodNotice
            | Route::NeighborhoodAccept
            | Route::SyncFingerprint
            | Route::SyncDigests
            | Route::SyncPull
            | Route::SyncBlobFingerprint
            | Route::SyncBlobIds
            | Route::SyncBlob
            | Route::SyncRoster
            | Route::SyncPairRequest
            | Route::SyncPairStatus
            | Route::SyncMessageMonths
            | Route::SyncMessageDigests
            | Route::SyncMessagePull
    )
}

/// P5: house-only routes absent from a neighborhood dataset by
/// construction. Lists have no route in this codebase at all, so
/// they are absent everywhere; the routes below are the concrete
/// house-only surfaces (chores, bedrooms/utility via household
/// devices, monitoring UI, location). Phones and notification settings
/// are kept by the family alone. Letting a person or a phone in,
/// or taking one off, is their family's business too: a neighborhood
/// holds families, not people.
pub(crate) fn neighborhood_refuses_route(r: &Route) -> bool {
    matches!(
        r,
        Route::Chores
            | Route::WorldTicket
            | Route::WorldInfo
            | Route::BoxAddress
            | Route::Locations
            | Route::HouseholdDevices
            | Route::MonitoringConversations
            | Route::MonitoringThread
            | Route::MonitoringMessages
            | Route::MonitoringFlags
            | Route::FamilyMonitoring
            | Route::FamilyVisibility
            | Route::FamilyNeighborhoods
            | Route::FamilyId
            | Route::PushRegister
            | Route::PushUnregister
            | Route::PushNotices
            | Route::EnrollBegin
            | Route::EnrollApprove
            | Route::EnrollStatus
            | Route::EnrollPending
            | Route::EnrollPresenceChallenge
            | Route::EnrollBackupApprove
            | Route::EnrollRemoteInvite
            | Route::EnrollRemoteInviteCancel
            | Route::EnrollRemoteRedeem
            | Route::FamilyRemoteAdd
            | Route::MembersBackupKey
            | Route::RevokeDevice
            | Route::FamilyRemove
            | Route::WebSigninBegin
            | Route::WebSigninStatus
            | Route::WebSigninApprove
            | Route::WebPasses
            | Route::WebPassRevoke
            | Route::WebMe
            | Route::WebSignout
    )
}
