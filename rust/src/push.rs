//! Push wake-ups for incoming calls, and notices of everything else.
//!
//! A closed phone app can only be woken by Apple/Google push.
//! The hosted control plane (`POST /v1/wake`) holds the APNs/FCM
//! sender credentials and sends a push that says only whether it
//! is a call or a notice ([`WakeKind`]); this box's job is to hold
//! each enrolled device's push token (`push_tokens` in the store,
//! registered via `POST /push/register`) and ask the control plane
//! to wake a member's devices. A box can only wake its own family's
//! tokens because only enrolled devices can register here. What
//! happened stays on the box: a phone that is woken asks for it
//! (`POST /push/notices`), so Apple and Google never see it.
//!
//! Wake-ups are fire-and-forget: the HTTP call runs on a spawned
//! thread off the signal-submit request path, outcomes are
//! logged with a `push:` prefix, and a wake failure never
//! affects the signal submit's response. Tokens and the wake
//! secret are never logged in full (8-char token prefix only).

pub(crate) mod routes;
pub(crate) mod tables;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::api::hex_encode;
use crate::family::tables::HouseholdMemberRole;
use crate::store::{Store, PUBKEY_SIZE};
use crate::push::tables::{NotificationControlRecord, PushTokenRecord};

/// Default hosted control-plane wake endpoint.
pub const DEFAULT_WAKE_URL: &str = "https://tinyweb.win/v1/wake";

/// Platforms a push token may belong to. An iPhone has two tokens:
/// `apns` rings it (Apple requires a call for every such push) and
/// `apns-alert` shows a notification.
pub const PUSH_PLATFORMS: [&str; 3] = ["apns", "apns-alert", "fcm"];
/// APNs/FCM environment values a push token may carry.
pub const PUSH_ENVIRONMENTS: [&str; 2] = ["sandbox", "production"];
/// Environment used when registration omits one.
pub const DEFAULT_PUSH_ENVIRONMENT: &str = "sandbox";

/// Whether `platform` is a valid push platform.
pub fn is_valid_platform(platform: &str) -> bool {
    PUSH_PLATFORMS.contains(&platform)
}

/// Whether `environment` is a valid push environment.
pub fn is_valid_environment(environment: &str) -> bool {
    PUSH_ENVIRONMENTS.contains(&environment)
}

/// First 8 chars of a token, the only form ever logged.
pub fn token_prefix(token: &str) -> String {
    token.chars().take(8).collect()
}

// ---------------------------------------------------------------------------
// Notification decision point (Wave 6, notifications-design.md)
//
// This module is the single owner of "should this event notify
// this user, and how". Every non-call event that should notify
// goes through [`decide`] / [`notify_members`]; no feature code
// sends a push on its own. Defaults live ONLY in
// [`default_decision`]; a stored control record (one per (user,
// family), in that family's own store) overrides them per
// category. Location is never a category. A neighborhood asks
// its families to notify their own people
// (`crate::neighborhood::notices`).
// ---------------------------------------------------------------------------

/// How an event should notify one user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Decision {
    Off,
    Digest,
    Instant,
}

impl Decision {
    pub fn as_str(self) -> &'static str {
        match self {
            Decision::Off => "off",
            Decision::Digest => "digest",
            Decision::Instant => "instant",
        }
    }

    pub fn from_str(text: &str) -> Option<Decision> {
        match text {
            "off" => Some(Decision::Off),
            "digest" => Some(Decision::Digest),
            "instant" => Some(Decision::Instant),
            _ => None,
        }
    }
}

/// What happened. One variant per row of the design's control
/// table; `category` wire names are the stored/JSON names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Category {
    Call,
    DirectMessage,
    GroupMessage,
    GroupMention,
    Announcement,
    FrontdoorJoinRequest,
    NeighborhoodInvite,
    NeighborhoodKnock,
    WatchInvite,
    GameInvite,
    YourTurn,
    GameEnded,
    CalendarReminder,
    CalendarAdded,
    PhotoWall,
    Bulletin,
}

impl Category {
    pub fn as_str(self) -> &'static str {
        match self {
            Category::Call => "call",
            Category::DirectMessage => "direct_message",
            Category::GroupMessage => "group_message",
            Category::GroupMention => "group_mention",
            Category::Announcement => "announcement",
            Category::FrontdoorJoinRequest => "frontdoor_join_request",
            Category::NeighborhoodInvite => "neighborhood_invite",
            Category::NeighborhoodKnock => "neighborhood_knock",
            Category::WatchInvite => "watch_invite",
            Category::GameInvite => "game_invite",
            Category::YourTurn => "your_turn",
            Category::GameEnded => "game_ended",
            Category::CalendarReminder => "calendar_reminder",
            Category::CalendarAdded => "calendar_added",
            Category::PhotoWall => "photo_wall",
            Category::Bulletin => "bulletin",
        }
    }

    /// The category stored under `text`, the inverse of [`Category::as_str`].
    pub fn from_str(text: &str) -> Option<Category> {
        Some(match text {
            "call" => Category::Call,
            "direct_message" => Category::DirectMessage,
            "group_message" => Category::GroupMessage,
            "group_mention" => Category::GroupMention,
            "announcement" => Category::Announcement,
            "frontdoor_join_request" => Category::FrontdoorJoinRequest,
            "neighborhood_invite" => Category::NeighborhoodInvite,
            "neighborhood_knock" => Category::NeighborhoodKnock,
            "watch_invite" => Category::WatchInvite,
            "game_invite" => Category::GameInvite,
            "your_turn" => Category::YourTurn,
            "game_ended" => Category::GameEnded,
            "calendar_reminder" => Category::CalendarReminder,
            "calendar_added" => Category::CalendarAdded,
            "photo_wall" => Category::PhotoWall,
            "bulletin" => Category::Bulletin,
            _ => return None,
        })
    }

    /// What a phone shows for it. `who` did it, as this family calls them.
    fn says(self, who: &str) -> String {
        let text = match self {
            Category::Call => format!("{who} called"),
            Category::DirectMessage => format!("New message from {who}"),
            Category::GroupMessage => format!("New group message from {who}"),
            Category::GroupMention => format!("{who} mentioned you"),
            Category::Announcement => format!("New announcement from {who}"),
            Category::FrontdoorJoinRequest => "Someone wants to join the family".to_string(),
            Category::NeighborhoodInvite => "Your family is invited to a neighborhood".to_string(),
            Category::NeighborhoodKnock => "Someone is at your door".to_string(),
            Category::WatchInvite => format!("{who} is starting something to watch together"),
            Category::GameInvite => format!("{who} invited you to a game"),
            Category::YourTurn => "It's your turn".to_string(),
            Category::GameEnded => "Your game has ended".to_string(),
            Category::CalendarReminder => "Something on the calendar is coming up".to_string(),
            Category::CalendarAdded => format!("{who} added something to the calendar"),
            Category::PhotoWall => format!("{who} added a photo to the wall"),
            Category::Bulletin => format!("{who} posted on the bulletin board"),
        };
        let mut letters = text.chars();
        letters.next().map(|first| first.to_uppercase().chain(letters).collect()).unwrap_or_default()
    }

    /// Message categories a per-person mute applies to.
    fn is_message(self) -> bool {
        matches!(
            self,
            Category::DirectMessage | Category::GroupMessage | Category::GroupMention
        )
    }

    /// Categories aimed at one person by name: in the
    /// neighborhood quiet tier these still buzz (Dec 21 #5).
    fn is_personal(self) -> bool {
        matches!(
            self,
            Category::DirectMessage
                | Category::GroupMention
                | Category::GameInvite
                | Category::YourTurn
                | Category::WatchInvite
                | Category::NeighborhoodInvite
        )
    }

    /// What another box of a neighborhood may ask this one to notify its
    /// people of. Calls, and who joins the family, are the family's own.
    pub(crate) fn happens_in_a_neighborhood(self) -> bool {
        matches!(
            self,
            Category::DirectMessage
                | Category::GroupMessage
                | Category::GroupMention
                | Category::Announcement
                | Category::NeighborhoodKnock
                | Category::WatchInvite
                | Category::GameInvite
                | Category::YourTurn
                | Category::GameEnded
                | Category::CalendarReminder
                | Category::CalendarAdded
                | Category::PhotoWall
                | Category::Bulletin
        )
    }

    /// Waiting-person alerts that follow the founder/super
    /// role, not a personal toggle (design: Controls).
    fn is_role_scoped(self) -> bool {
        matches!(
            self,
            Category::FrontdoorJoinRequest | Category::NeighborhoodKnock
        )
    }
}

/// Whether `role` counts as a kid for the stricter bundle:
/// the `user` (kid) role, and fledglings stricter still.
fn is_kid_role(role: HouseholdMemberRole) -> bool {
    matches!(role, HouseholdMemberRole::User | HouseholdMemberRole::Fledgling)
}

/// THE defaults, the one place they live (notifications-design.md
/// Dec 17 + Dec 21). Family scope is the left column of the
/// design; a neighborhood dataset defaults to the quieter tier
/// (badge/digest) except knocks, personally-aimed invites,
/// messages to you, game invites to you, and your-turn, which
/// buzz in any scope. Kids (`user`/`fledgling` roles) start from
/// the adult table with every Instant quieted to Digest, calls
/// excepted. There is no location row, by design.
pub fn default_decision(
    category: Category,
    neighborhood: bool,
    role: HouseholdMemberRole,
) -> Decision {
    use Decision::*;
    let adult = match (category, neighborhood) {
        (Category::Call, _) => Instant,
        (Category::DirectMessage, _) => Instant,
        (Category::GroupMessage, _) => Digest,
        (Category::GroupMention, _) => Instant,
        // Family announcement instant; neighborhood (street) Digest (Dec 21 #1).
        (Category::Announcement, false) => Instant,
        (Category::Announcement, true) => Digest,
        (Category::FrontdoorJoinRequest, _) => Instant,
        // Founder-aimed neighborhood invites buzz like a knock (Dec 21 #2).
        (Category::NeighborhoodInvite, _) => Instant,
        (Category::NeighborhoodKnock, _) => Instant,
        (Category::WatchInvite, _) => Instant,
        (Category::GameInvite, _) => Instant,
        (Category::YourTurn, _) => Instant,
        (Category::GameEnded, _) => Digest,
        // One reminder, none on add.
        (Category::CalendarReminder, _) => Digest,
        (Category::CalendarAdded, _) => Off,
        (Category::PhotoWall, _) => Off,
        (Category::Bulletin, _) => Digest,
    };
    if is_kid_role(role) && adult == Instant && category != Category::Call {
        Digest
    } else {
        adult
    }
}

/// Whether `minute_of_day` falls in quiet hours
/// (`start`/`end` minutes of day; overnight ranges wrap).
pub fn in_quiet_hours(start: u32, end: u32, minute_of_day: u32) -> bool {
    if start == end {
        return false;
    }
    if start < end {
        minute_of_day >= start && minute_of_day < end
    } else {
        minute_of_day >= start || minute_of_day < end
    }
}

/// Local minute of day for quiet-hours checks (box wall clock).
pub fn local_minute_of_day() -> u32 {
    use chrono::Timelike as _;
    let now = chrono::Local::now();
    now.hour() * 60 + now.minute()
}

/// One event judged for one user. `record` is that user's
/// stored record in THIS dataset (`None` = never written).
pub struct DecisionInput<'a> {
    pub neighborhood: bool,
    pub category: Category,
    pub role: HouseholdMemberRole,
    pub record: Option<&'a NotificationControlRecord>,
    /// The event is aimed at this user personally (Dec 21 #5).
    pub personal: bool,
    /// The sender is in this user's per-person mute list.
    pub sender_muted: bool,
    pub minute_of_day: u32,
}

/// THE decision point: instant / digest / off for one
/// (dataset scope, category, user) — applying, in order: the
/// role gate for waiting-person alerts, the per-person mute,
/// the stored record over [`default_decision`], the
/// personal-involvement override over a defaulted quiet tier
/// (an explicit user choice is never overridden), and quiet
/// hours, which hold everything except calls (held = Digest,
/// queued, never dropped).
pub fn decide(input: &DecisionInput) -> Decision {
    if input.category.is_role_scoped() && !input.role.is_admin() {
        return Decision::Off;
    }
    if input.sender_muted && input.category.is_message() {
        return Decision::Off;
    }
    let explicit = input
        .record
        .and_then(|r| r.categories.get(input.category.as_str()))
        .and_then(|v| Decision::from_str(v));
    let mut decision = explicit.unwrap_or_else(|| {
        default_decision(input.category, input.neighborhood, input.role)
    });
    if input.personal
        && explicit.is_none()
        && input.category.is_personal()
        && decision == Decision::Digest
    {
        decision = Decision::Instant;
    }
    if input.category != Category::Call {
        if let Some(record) = input.record {
            if let (Some(start), Some(end)) = (record.quiet_start, record.quiet_end) {
                if in_quiet_hours(start, end, input.minute_of_day)
                    && decision == Decision::Instant
                {
                    decision = Decision::Digest;
                }
            }
        }
    }
    decision
}

/// [`decide`] with role and record loaded from `member`'s family
/// (`store`) — the form event paths call per target. `neighborhood`:
/// it happened in one of the family's neighborhoods.
pub fn decide_for_member(
    store: &Store,
    neighborhood: bool,
    category: Category,
    member: &[u8; PUBKEY_SIZE],
    personal: bool,
    sender: Option<&[u8; PUBKEY_SIZE]>,
    minute_of_day: u32,
) -> Decision {
    let record = store.notification_control_get(member).ok().flatten();
    let sender_muted = match (sender, &record) {
        (Some(sender), Some(record)) => record.muted_senders.contains(sender),
        _ => false,
    };
    decide(&DecisionInput {
        neighborhood,
        category,
        // Unknown reads as the kid role, the stricter default.
        role: store.member_role_get(member).unwrap_or(HouseholdMemberRole::User),
        record: record.as_ref(),
        personal,
        sender_muted,
        minute_of_day,
    })
}

/// Every member key this dataset may notify (announcements,
/// watch): home = active users incl. helpers; hood = everyone in
/// its member families.
pub fn dataset_member_pubkeys(
    store: &Store,
    neighborhood: bool,
) -> crate::store::Result<Vec<[u8; PUBKEY_SIZE]>> {
    let mut out: Vec<[u8; PUBKEY_SIZE]> = Vec::new();
    let mut push = |key: [u8; PUBKEY_SIZE]| {
        if !out.contains(&key) {
            out.push(key);
        }
    };
    if neighborhood {
        for key in store.membership().enrolled_members(crate::store::now_epoch())? {
            push(key);
        }
    } else {
        for user in store.active_users_list(true)? {
            push(user.pubkey);
        }
    }
    Ok(out)
}

/// Notify `targets` of something that happened in the dataset of
/// `state`: a family notifies its own people, a neighborhood has their
/// families do it.
pub(crate) fn notify(
    state: &crate::api::ApiState,
    category: Category,
    actor: &[u8; PUBKEY_SIZE],
    targets: &[[u8; PUBKEY_SIZE]],
    personal: bool,
) {
    if state.is_neighborhood {
        crate::neighborhood::notices::tell_families(state, category, actor, targets, personal);
        return;
    }
    notify_members(
        state.wake_service.as_ref(),
        &state.store,
        None,
        category,
        actor,
        targets,
        personal,
        local_minute_of_day(),
    );
}

/// Act on one event for each target. `store` is the family they live in,
/// and `neighborhood` names the one of its neighborhoods it happened in.
/// Anything but Off is written down in the family's queue, where the
/// target's phones read what happened ([`notices_for`]). Instant also
/// wakes those phones now (spawned, fire-and-forget, like call wakes);
/// Digest, and an Instant whose wake did not get out, waits for the
/// periodic digest flush ([`flush_digest_queue`]). A row is marked
/// delivered only once a wake was handed over — never faked as sent.
/// The actor is never notified of their own event. Returns each
/// target's decision, for tests and logs.
pub fn notify_members(
    wake_service: Option<&Arc<WakeService>>,
    store: &Arc<Mutex<Store>>,
    neighborhood: Option<&str>,
    category: Category,
    actor: &[u8; PUBKEY_SIZE],
    targets: &[[u8; PUBKEY_SIZE]],
    personal: bool,
    minute_of_day: u32,
) -> Vec<([u8; PUBKEY_SIZE], Decision)> {
    let mut outcomes = Vec::new();
    for target in targets {
        if target == actor {
            continue;
        }
        let (decision, queued) = {
            let store_guard = crate::store::lock_store(store);
            let decision = decide_for_member(
                &store_guard,
                neighborhood.is_some(),
                category,
                target,
                personal,
                Some(actor),
                minute_of_day,
            );
            let queued = if decision == Decision::Off {
                None
            } else {
                store_guard
                    .notification_digest_enqueue(
                        target,
                        category.as_str(),
                        Some(actor),
                        neighborhood.unwrap_or(""),
                        crate::store::now_epoch(),
                    )
                    .map_err(|e| eprintln!("push: digest queue failed member={}: {e}", key_prefix(target)))
                    .ok()
            };
            (decision, queued)
        };
        eprintln!(
            "push: notify category={} member={} decision={}",
            category.as_str(),
            key_prefix(target),
            decision.as_str()
        );
        if decision == Decision::Instant {
            if let (Some(service), Some(id)) = (wake_service, queued) {
                let (service, store, target) = (service.clone(), store.clone(), *target);
                std::thread::spawn(move || {
                    notice_member(&service, &store, &target, &[id]);
                });
            }
        }
        outcomes.push((*target, decision));
    }
    outcomes
}

/// Wake `member`'s phones for the queued rows `ids`, and mark those
/// delivered if a wake was handed over. Returns how many were.
fn notice_member(
    service: &WakeService,
    store: &Arc<Mutex<Store>>,
    member: &[u8; PUBKEY_SIZE],
    ids: &[i64],
) -> usize {
    if !service.wake_member(store, member, WakeKind::Notice) {
        eprintln!(
            "push: notice wake not handed to transport member={} queued={} (rows kept)",
            key_prefix(member),
            ids.len()
        );
        return 0;
    }
    let marked = crate::store::lock_store(store).notification_digest_mark_delivered(ids);
    marked.unwrap_or_else(|e| {
        eprintln!("push: mark-delivered failed member={}: {e} (rows kept)", key_prefix(member));
        0
    })
}

/// How long the box remembers a notice.
pub const NOTICE_KEPT_SECONDS: u64 = 24 * 60 * 60;
/// How far back a phone that has never asked is told.
pub const FIRST_NOTICES_SECONDS: u64 = 60 * 60;

/// One thing a phone may show.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    pub id: i64,
    /// The family or the neighborhood it happened in.
    pub title: String,
    pub text: String,
    pub created_at: u64,
}

/// What happened for `member` since the notice numbered `after`, oldest
/// first, and the number to ask after next time. A phone that has not
/// asked before, or whose number this box never gave out, hears of the
/// last hour. What is returned needs no further wake, so it is marked
/// delivered.
pub fn notices_for(
    store: &Store,
    member: &[u8; PUBKEY_SIZE],
    after: Option<i64>,
    now: u64,
) -> crate::store::Result<(Vec<Notice>, i64)> {
    let latest = store.notification_digest_latest_id()?;
    let after = after.filter(|id| (0..=latest).contains(id));
    let since = match after {
        Some(_) => 0,
        None => now.saturating_sub(FIRST_NOTICES_SECONDS),
    };
    let rows = store.notification_digest_after(member, after.unwrap_or(0), since)?;
    let people = store.active_users_list(true)?;
    let family = store.household_name()?;
    let notices = rows
        .iter()
        .filter_map(|row| {
            let at_home = row.neighborhood.is_empty();
            let who = people
                .iter()
                .find(|p| Some(p.pubkey) == row.actor_pubkey)
                .map(|p| p.username.as_str())
                .filter(|name| !name.is_empty())
                .unwrap_or(if at_home { "someone" } else { "a neighbor" });
            let title = match (at_home, family.as_str()) {
                (false, _) => row.neighborhood.as_str(),
                (true, "") => "TinyWeb",
                (true, name) => name,
            };
            Some(Notice {
                id: row.id,
                title: title.to_string(),
                text: Category::from_str(&row.category)?.says(who),
                created_at: row.created_at,
            })
        })
        .collect();
    store.notification_digest_mark_delivered(&rows.iter().map(|r| r.id).collect::<Vec<_>>())?;
    Ok((notices, latest))
}

/// How often the digest flush drains each dataset's queue.
/// The design doc specifies no numeric interval ("a few times
/// a day at most, one combined notice"); this is the single
/// named cadence at the owner (see briefs/BRIEF-notifdigest.md).
pub const DIGEST_FLUSH_INTERVAL: Duration = Duration::from_secs(15 * 60);

/// Drain one dataset's digest queue: group its queued rows
/// per member, wake each member once through the existing
/// wake transport (exactly like `Instant`), and mark delivered
/// ONLY the rows that were included in a wake attempt that was
/// actually handed to the transport. A failed or absent wake
/// service leaves every row queued — never drain on failure,
/// never fake a send. Rows queued after the snapshot are not
/// in the snapshot's id list, so they survive to the next
/// flush. Someone in their quiet hours is left alone until those
/// end, and what is older than [`NOTICE_KEPT_SECONDS`] is
/// forgotten. Returns how many rows were drained.
pub fn flush_digest_queue(
    wake_service: Option<&Arc<WakeService>>,
    store: &Arc<Mutex<Store>>,
    now: u64,
    minute_of_day: u32,
) -> usize {
    if let Err(e) = crate::store::lock_store(store)
        .notification_digest_forget_before(now.saturating_sub(NOTICE_KEPT_SECONDS))
    {
        eprintln!("push: forgetting old notices failed: {e}");
    }
    let Some(service) = wake_service else {
        return 0;
    };
    let pending = {
        let store_guard = crate::store::lock_store(store);
        match store_guard.notification_digest_pending_all() {
            Ok(rows) => rows,
            Err(e) => {
                eprintln!("push: digest flush listing failed: {e}");
                return 0;
            }
        }
    };
    if pending.is_empty() {
        return 0;
    }
    // Group row ids per member, preserving first-seen order.
    let mut groups: Vec<([u8; PUBKEY_SIZE], Vec<i64>)> = Vec::new();
    for row in &pending {
        match groups.iter_mut().find(|(m, _)| m == &row.member_pubkey) {
            Some((_, ids)) => ids.push(row.id),
            None => groups.push((row.member_pubkey, vec![row.id])),
        }
    }
    let mut drained = 0usize;
    for (member, ids) in &groups {
        let quiet = crate::store::lock_store(store)
            .notification_control_get(member)
            .ok()
            .flatten()
            .and_then(|record| Some((record.quiet_start?, record.quiet_end?)))
            .is_some_and(|(start, end)| in_quiet_hours(start, end, minute_of_day));
        if quiet {
            continue;
        }
        drained += notice_member(service, store, member, ids);
    }
    drained
}

/// First 8 hex chars of a pubkey, for logs.
fn key_prefix(key: &[u8; PUBKEY_SIZE]) -> String {
    hex_encode(&key[..4])
}

/// Why a phone is woken. It is all the push says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WakeKind {
    /// Someone is calling: ring.
    Call,
    /// Something else happened: show a notification.
    Notice,
}

impl WakeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            WakeKind::Call => "call",
            WakeKind::Notice => "notice",
        }
    }

    /// Whether a token of `platform` can take this. Every push to an
    /// iPhone's `apns` token rings as a call, so only calls go there.
    fn goes_to(self, platform: &str) -> bool {
        match self {
            WakeKind::Call => platform != "apns-alert",
            WakeKind::Notice => platform != "apns",
        }
    }
}

/// One wake attempt: ask the control plane to wake one token.
/// Returns whether the control plane reported the token dead
/// (`{"dead": true}`), so the caller can prune it.
pub trait WakeSender: Send + Sync {
    fn send_wake(
        &self,
        url: &str,
        secret: &str,
        kind: WakeKind,
        to: &PushTokenRecord,
    ) -> Result<bool, String>;
}

/// Production [`WakeSender`]: a small blocking POST via `ureq`
/// (rustls), with a bounded timeout. The wake call is small and
/// infrequent, so no async runtime is involved.
pub struct UreqWakeSender;

impl WakeSender for UreqWakeSender {
    fn send_wake(
        &self,
        url: &str,
        secret: &str,
        kind: WakeKind,
        to: &PushTokenRecord,
    ) -> Result<bool, String> {
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(10))
            .build();
        let body = serde_json::json!({
            "kind": kind.as_str(),
            "platform": to.platform,
            "token": to.token,
            "environment": to.environment,
        });
        let response = agent
            .post(url)
            .set("X-Tinyweb-Wake-Secret", secret)
            .send_json(body);
        let (refused, response) = match response {
            Ok(r) => (None, r),
            // A non-2xx reply can still carry {"dead": true}.
            Err(ureq::Error::Status(code, r)) => (Some(code), r),
            Err(e) => return Err(e.to_string()),
        };
        let value: serde_json::Value = response
            .into_json()
            .map_err(|e| format!("wake response is not JSON: {e}"))?;
        let dead = value.get("dead").and_then(|v| v.as_bool()).unwrap_or(false);
        match refused {
            // Not sent, and the token may be fine: it is tried again. The
            // service's own reason goes in the log, so a refusal says why
            // (for example a wake service that does not know a platform).
            Some(code) if !dead => Err(refusal_text(code, &value)),
            _ => Ok(dead),
        }
    }
}

/// What the log says of a wake the service turned down: its status, and
/// its `error`/`detail` words when it gave any. Never the token.
fn refusal_text(code: u16, reply: &serde_json::Value) -> String {
    let said: Vec<&str> = ["error", "detail"]
        .iter()
        .filter_map(|field| reply.get(*field).and_then(|v| v.as_str()))
        .map(str::trim)
        .filter(|words| !words.is_empty())
        .collect();
    if said.is_empty() {
        format!("the wake service answered {code}")
    } else {
        format!("the wake service answered {code}: {}", said.join(": "))
    }
}

/// Wake configuration plus its sender: the wake URL and the
/// shared secret proving this box may ask the control plane to
/// wake its family's tokens. Built only when a secret is
/// configured; `None` on `ApiState` disables wake-ups while
/// registration endpoints keep working.
pub struct WakeService {
    url: String,
    secret: String,
    sender: Arc<dyn WakeSender>,
}

impl WakeService {
    /// Production service using the blocking `ureq` sender.
    pub fn new(url: impl Into<String>, secret: impl Into<String>) -> Self {
        WakeService::with_sender(url, secret, Arc::new(UreqWakeSender))
    }

    /// Service with an injected sender (the test seam; tests
    /// also point the production sender at a local listener).
    pub fn with_sender(
        url: impl Into<String>,
        secret: impl Into<String>,
        sender: Arc<dyn WakeSender>,
    ) -> Self {
        WakeService {
            url: url.into(),
            secret: secret.into(),
            sender,
        }
    }

    /// Wake every phone of `member` that can take a wake of this
    /// `kind`: one POST per token, pruning tokens the control plane reports
    /// dead. Runs synchronously; the caller spawns it off the
    /// request path. Never fails outward: every outcome is only
    /// logged (`push:` prefix, token prefixes only). Returns
    /// whether at least one wake was actually handed to the
    /// transport and accepted (the digest flush drains only on
    /// `true`; the fire-and-forget caller ignores it).
    pub fn wake_member(
        &self,
        store: &Arc<Mutex<Store>>,
        member: &[u8; PUBKEY_SIZE],
        kind: WakeKind,
    ) -> bool {
        let mut tokens: Vec<PushTokenRecord> = {
            let store = crate::store::lock_store(&store);
            match store.push_tokens_for_member(member) {
                Ok(rows) => rows,
                Err(e) => {
                    eprintln!(
                        "push: wake lookup failed member={}: {e}",
                        key_prefix(member)
                    );
                    return false;
                }
            }
        };
        tokens.retain(|row| kind.goes_to(&row.platform));
        if tokens.is_empty() {
            eprintln!("push: no tokens for a {} member={}", kind.as_str(), key_prefix(member));
            return false;
        }
        let mut handed_to_transport = false;
        for row in &tokens {
            let prefix = token_prefix(&row.token);
            match self.sender.send_wake(&self.url, &self.secret, kind, row) {
                Ok(true) => {
                    handed_to_transport = true;
                    let pruned = {
                        let store = crate::store::lock_store(&store);
                        store.push_token_delete(&row.device_pubkey, &row.platform)
                    };
                    match pruned {
                        Ok(_) => eprintln!(
                            "push: pruned dead token platform={} token={prefix} member={}",
                            row.platform,
                            key_prefix(member)
                        ),
                        Err(e) => eprintln!(
                            "push: dead-token prune failed platform={} token={prefix}: {e}",
                            row.platform
                        ),
                    }
                }
                Ok(false) => {
                    handed_to_transport = true;
                    eprintln!(
                        "push: {} wake sent platform={} token={prefix} member={}",
                        kind.as_str(),
                        row.platform,
                        key_prefix(member)
                    );
                }
                Err(e) => eprintln!(
                    "push: wake failed platform={} token={prefix} member={}: {e}",
                    row.platform,
                    key_prefix(member)
                ),
            }
        }
        handed_to_transport
    }

    /// Fire-and-forget entry point for the call-signal submit
    /// path: ring `member`'s phones off the request path.
    pub fn spawn_ring_member(
        service: Arc<WakeService>,
        store: Arc<Mutex<Store>>,
        member: [u8; PUBKEY_SIZE],
    ) {
        std::thread::spawn(move || {
            service.wake_member(&store, &member, WakeKind::Call);
        });
    }
}

/// Wake configuration read from the environment: where wakes go
/// and the secret proving this box may send them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WakeConfig {
    pub url: String,
    pub secret: Option<String>,
}

impl WakeConfig {
    /// Build the wake service, or `None` when no secret is
    /// configured (wake-ups disabled; registration still works).
    pub fn service(&self) -> Option<Arc<WakeService>> {
        self.secret
            .as_ref()
            .map(|secret| Arc::new(WakeService::new(self.url.clone(), secret.clone())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(
        neighborhood: bool,
        category: Category,
        role: HouseholdMemberRole,
    ) -> DecisionInput<'static> {
        DecisionInput {
            neighborhood,
            category,
            role,
            record: None,
            personal: false,
            sender_muted: false,
            minute_of_day: 12 * 60,
        }
    }

    fn record_with(
        categories: &[(&str, &str)],
        quiet: Option<(u32, u32)>,
    ) -> NotificationControlRecord {
        NotificationControlRecord {
            member_pubkey: [7u8; PUBKEY_SIZE],
            categories: categories
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            muted_senders: Vec::new(),
            quiet_start: quiet.map(|q| q.0),
            quiet_end: quiet.map(|q| q.1),
            content_preview: false,
            updated_at: 0,
            updated_by: None,
        }
    }

    #[test]
    fn decision_defaults_family_vs_neighborhood() {
        use HouseholdMemberRole::*;
        // Family instant tier (adult).
        for cat in [
            Category::Call,
            Category::DirectMessage,
            Category::GroupMention,
            Category::Announcement,
            Category::GameInvite,
            Category::YourTurn,
            Category::WatchInvite,
            Category::NeighborhoodKnock,
            Category::NeighborhoodInvite,
        ] {
            assert_eq!(decide(&input(false, cat, Founder)), Decision::Instant, "{cat:?}");
        }
        // Family digest/off tier.
        assert_eq!(decide(&input(false, Category::GroupMessage, Founder)), Decision::Digest);
        assert_eq!(decide(&input(false, Category::Bulletin, Founder)), Decision::Digest);
        assert_eq!(decide(&input(false, Category::CalendarReminder, Founder)), Decision::Digest);
        assert_eq!(decide(&input(false, Category::CalendarAdded, Founder)), Decision::Off);
        assert_eq!(decide(&input(false, Category::PhotoWall, Founder)), Decision::Off);
        // Neighborhood quiet tier: announcements/bulletin digest...
        assert_eq!(decide(&input(true, Category::Announcement, Founder)), Decision::Digest);
        assert_eq!(decide(&input(true, Category::Bulletin, Founder)), Decision::Digest);
        assert_eq!(decide(&input(true, Category::GroupMessage, Founder)), Decision::Digest);
        // ...but knocks and founder-aimed invites still buzz.
        assert_eq!(decide(&input(true, Category::NeighborhoodKnock, Founder)), Decision::Instant);
        assert_eq!(decide(&input(true, Category::NeighborhoodInvite, Founder)), Decision::Instant);
    }

    #[test]
    fn decision_kid_bundle_is_stricter() {
        use HouseholdMemberRole::*;
        // Kid (user role): instant defaults quiet to digest, calls stay instant.
        assert_eq!(decide(&input(false, Category::DirectMessage, User)), Decision::Digest);
        assert_eq!(decide(&input(false, Category::Announcement, User)), Decision::Digest);
        assert_eq!(decide(&input(false, Category::Call, User)), Decision::Instant);
        assert_eq!(decide(&input(false, Category::PhotoWall, User)), Decision::Off);
        assert_eq!(decide(&input(true, Category::GameInvite, Fledgling)), Decision::Digest);
        // Adults keep the instant tier.
        assert_eq!(decide(&input(false, Category::DirectMessage, SuperUser)), Decision::Instant);
    }

    #[test]
    fn decision_personal_involvement_overrides_quiet_tier() {
        use HouseholdMemberRole::*;
        // A kid in a neighborhood would digest a game invite by
        // default; aimed at them personally it buzzes (Dec 21 #5).
        let mut i = input(true, Category::GameInvite, User);
        i.personal = true;
        assert_eq!(decide(&i), Decision::Instant);
        let mut i = input(true, Category::YourTurn, User);
        i.personal = true;
        assert_eq!(decide(&i), Decision::Instant);
        // Ambient street noise does not lift.
        let mut i = input(true, Category::Announcement, User);
        i.personal = true;
        assert_eq!(decide(&i), Decision::Digest);
        // An explicit user choice is never overridden.
        let record = record_with(&[("game_invite", "off")], None);
        let mut i = input(true, Category::GameInvite, User);
        i.record = Some(&record);
        i.personal = true;
        assert_eq!(decide(&i), Decision::Off);
    }

    #[test]
    fn decision_quiet_hours_hold_except_calls() {
        use HouseholdMemberRole::*;
        let record = record_with(&[], Some((22 * 60, 7 * 60)));
        let mut i = input(false, Category::DirectMessage, Founder);
        i.record = Some(&record);
        i.minute_of_day = 23 * 60;
        assert_eq!(decide(&i), Decision::Digest, "held, not dropped");
        i.minute_of_day = 12 * 60;
        assert_eq!(decide(&i), Decision::Instant);
        // Calls ring through quiet hours.
        let mut i = input(false, Category::Call, Founder);
        i.record = Some(&record);
        i.minute_of_day = 23 * 60;
        assert_eq!(decide(&i), Decision::Instant);
        // Overnight wrap.
        assert!(in_quiet_hours(22 * 60, 7 * 60, 3 * 60));
        assert!(!in_quiet_hours(22 * 60, 7 * 60, 12 * 60));
        assert!(in_quiet_hours(9 * 60, 17 * 60, 12 * 60));
    }

    #[test]
    fn decision_role_gate_mute_and_record_override() {
        use HouseholdMemberRole::*;
        // Waiting-person alerts follow the role: a kid never gets them.
        assert_eq!(decide(&input(false, Category::FrontdoorJoinRequest, User)), Decision::Off);
        assert_eq!(decide(&input(true, Category::NeighborhoodKnock, User)), Decision::Off);
        assert_eq!(decide(&input(true, Category::NeighborhoodKnock, SuperUser)), Decision::Instant);
        // A founder may silence their own knock alerts explicitly.
        let record = record_with(&[("neighborhood_knock", "off")], None);
        let mut i = input(true, Category::NeighborhoodKnock, Founder);
        i.record = Some(&record);
        assert_eq!(decide(&i), Decision::Off);
        // Per-person mute silences message categories only.
        let mut i = input(false, Category::DirectMessage, Founder);
        i.sender_muted = true;
        assert_eq!(decide(&i), Decision::Off);
        let mut i = input(false, Category::Announcement, Founder);
        i.sender_muted = true;
        assert_eq!(decide(&i), Decision::Instant);
        // Stored choice beats the default both ways.
        let record = record_with(&[("photo_wall", "instant"), ("direct_message", "digest")], None);
        let mut i = input(false, Category::PhotoWall, Founder);
        i.record = Some(&record);
        assert_eq!(decide(&i), Decision::Instant);
        let mut i = input(false, Category::DirectMessage, Founder);
        i.record = Some(&record);
        assert_eq!(decide(&i), Decision::Digest);
    }

    struct RecordingWakeSender {
        tokens: Mutex<Vec<String>>,
        fail: bool,
    }

    const NOON: u32 = 12 * 60;

    impl WakeSender for RecordingWakeSender {
        fn send_wake(
            &self,
            _url: &str,
            _secret: &str,
            _kind: WakeKind,
            to: &PushTokenRecord,
        ) -> Result<bool, String> {
            self.tokens.lock().unwrap().push(to.token.clone());
            if self.fail {
                Err("transport down".to_string())
            } else {
                Ok(false)
            }
        }
    }

    fn flush_store() -> Arc<Mutex<Store>> {
        let store = Store::open_in_memory().unwrap();
        store.init_schema().unwrap();
        Arc::new(Mutex::new(store))
    }

    fn register_token(store: &Arc<Mutex<Store>>, member: &[u8; PUBKEY_SIZE], device: u8, token: &str) {
        let store = crate::store::lock_store(store);
        store
            .push_token_upsert(member, &[device; PUBKEY_SIZE], "fcm", token, "sandbox", 1)
            .unwrap();
    }

    fn enqueue(store: &Arc<Mutex<Store>>, member: &[u8; PUBKEY_SIZE], category: &str) {
        let store = crate::store::lock_store(store);
        store.notification_digest_enqueue(member, category, None, "", 100).unwrap();
    }

    fn pending_count(store: &Arc<Mutex<Store>>, member: &[u8; PUBKEY_SIZE]) -> usize {
        let store = crate::store::lock_store(store);
        store.notification_digest_pending(member).unwrap().len()
    }

    fn wake_service(fail: bool) -> (Arc<WakeService>, Arc<RecordingWakeSender>) {
        let sender = Arc::new(RecordingWakeSender { tokens: Mutex::new(Vec::new()), fail });
        let service = Arc::new(WakeService::with_sender(
            "http://127.0.0.1/v1/wake",
            "test-secret",
            sender.clone(),
        ));
        (service, sender)
    }

    #[test]
    fn digest_flush_wakes_once_per_member_and_drains_only_woken() {
        assert_eq!(DIGEST_FLUSH_INTERVAL, Duration::from_secs(15 * 60));
        let store = flush_store();
        let a = [9u8; PUBKEY_SIZE];
        let b = [8u8; PUBKEY_SIZE];
        register_token(&store, &a, 1, "token-a-12345678");
        register_token(&store, &b, 2, "token-b-12345678");
        enqueue(&store, &a, "announcement");
        enqueue(&store, &a, "bulletin");
        enqueue(&store, &b, "bulletin");
        let (service, sender) = wake_service(false);
        assert_eq!(flush_digest_queue(Some(&service), &store, 200, NOON), 3);
        // One wake per member (one token each), not one per row.
        assert_eq!(sender.tokens.lock().unwrap().len(), 2);
        assert_eq!(pending_count(&store, &a), 0);
        assert_eq!(pending_count(&store, &b), 0);
        // A second flush has nothing to do and wakes nobody.
        assert_eq!(flush_digest_queue(Some(&service), &store, 200, NOON), 0);
        assert_eq!(sender.tokens.lock().unwrap().len(), 2);
    }

    #[test]
    fn digest_flush_failed_or_absent_wake_leaves_rows_queued() {
        let store = flush_store();
        let a = [9u8; PUBKEY_SIZE];
        register_token(&store, &a, 1, "token-a-12345678");
        enqueue(&store, &a, "announcement");
        // Absent wake service: no attempt, nothing drained.
        assert_eq!(flush_digest_queue(None, &store, 200, NOON), 0);
        assert_eq!(pending_count(&store, &a), 1);
        // Failing transport: attempt made, nothing drained.
        let (service, sender) = wake_service(true);
        assert_eq!(flush_digest_queue(Some(&service), &store, 200, NOON), 0);
        assert_eq!(sender.tokens.lock().unwrap().len(), 1);
        assert_eq!(pending_count(&store, &a), 1);
    }

    #[test]
    fn digest_flush_member_without_tokens_keeps_rows_other_member_drains() {
        let store = flush_store();
        let a = [9u8; PUBKEY_SIZE];
        let b = [8u8; PUBKEY_SIZE];
        register_token(&store, &a, 1, "token-a-12345678");
        enqueue(&store, &a, "announcement");
        enqueue(&store, &b, "bulletin");
        let (service, sender) = wake_service(false);
        assert_eq!(flush_digest_queue(Some(&service), &store, 200, NOON), 1);
        assert_eq!(sender.tokens.lock().unwrap().len(), 1);
        assert_eq!(pending_count(&store, &a), 0);
        assert_eq!(pending_count(&store, &b), 1, "no wake handed to transport, row kept");
    }

    #[test]
    fn digest_flush_leaves_quiet_hours_alone_and_forgets_after_a_day() {
        let store = flush_store();
        let a = [9u8; PUBKEY_SIZE];
        register_token(&store, &a, 1, "token-a-12345678");
        enqueue(&store, &a, "announcement");
        let mut record = record_with(&[], Some((22 * 60, 7 * 60)));
        record.member_pubkey = a;
        crate::store::lock_store(&store).notification_control_put(&record).unwrap();
        let (service, sender) = wake_service(false);
        assert_eq!(flush_digest_queue(Some(&service), &store, 200, 23 * 60), 0);
        assert!(sender.tokens.lock().unwrap().is_empty());
        assert_eq!(pending_count(&store, &a), 1, "held, not dropped");
        assert_eq!(flush_digest_queue(Some(&service), &store, 200, NOON), 1);
        // Wake service or not, a day later it is gone.
        enqueue(&store, &a, "announcement");
        assert_eq!(flush_digest_queue(None, &store, 100 + NOTICE_KEPT_SECONDS, NOON), 0);
        assert_eq!(pending_count(&store, &a), 1);
        assert_eq!(flush_digest_queue(None, &store, 101 + NOTICE_KEPT_SECONDS, NOON), 0);
        assert_eq!(pending_count(&store, &a), 0);
    }

    /// Apple makes every push to an iPhone's `apns` token ring as a call.
    #[test]
    fn a_notice_never_goes_where_it_would_ring() {
        let store = flush_store();
        let a = [9u8; PUBKEY_SIZE];
        for (platform, device) in [("apns", 1), ("apns-alert", 1), ("fcm", 2)] {
            crate::store::lock_store(&store)
                .push_token_upsert(&a, &[device; PUBKEY_SIZE], platform, platform, "sandbox", 1)
                .unwrap();
        }
        let (service, sender) = wake_service(false);
        assert!(service.wake_member(&store, &a, WakeKind::Notice));
        assert_eq!(*sender.tokens.lock().unwrap(), ["apns-alert", "fcm"]);
        sender.tokens.lock().unwrap().clear();
        assert!(service.wake_member(&store, &a, WakeKind::Call));
        assert_eq!(*sender.tokens.lock().unwrap(), ["apns", "fcm"]);
        // An iPhone that only takes calls is not woken, so the notice waits.
        for (platform, device) in [("apns-alert", 1), ("fcm", 2)] {
            crate::store::lock_store(&store).push_token_delete(&[device; PUBKEY_SIZE], platform).unwrap();
        }
        assert!(!service.wake_member(&store, &a, WakeKind::Notice));
    }

    #[test]
    fn a_phone_is_told_what_it_has_not_seen() {
        let store = flush_store();
        let store = store.lock().unwrap();
        let (me, kim, stranger) = ([9u8; PUBKEY_SIZE], [8u8; PUBKEY_SIZE], [7u8; PUBKEY_SIZE]);
        store.user_register_with_role(&kim, "Kim", HouseholdMemberRole::SuperUser).unwrap();
        let now = 100_000;
        let add = |category: Category, actor: &[u8; PUBKEY_SIZE], hood: &str, at: u64| {
            store.notification_digest_enqueue(&me, category.as_str(), Some(actor), hood, at).unwrap()
        };
        add(Category::DirectMessage, &kim, "", now - FIRST_NOTICES_SECONDS - 1);
        let first = add(Category::DirectMessage, &kim, "", now - 10);
        let second = add(Category::DirectMessage, &stranger, "Maple Street", now - 5);
        store.notification_digest_enqueue(&kim, "bulletin", Some(&me), "", now).unwrap();
        let shown = |after: Option<i64>| {
            let (notices, latest) = notices_for(&store, &me, after, now).unwrap();
            (notices.into_iter().map(|n| (n.id, n.title, n.text)).collect::<Vec<_>>(), latest)
        };
        let say = |id: i64, title: &str, text: &str| (id, title.to_string(), text.to_string());
        // The first time: the last hour, and nobody else's.
        let all = vec![
            say(first, "TinyWeb", "New message from Kim"),
            say(second, "Maple Street", "New message from a neighbor"),
        ];
        let (got, latest) = shown(None);
        assert_eq!(got, all);
        assert_eq!(shown(Some(first)).0, all[1..]);
        assert_eq!(shown(Some(latest)), (vec![], latest));
        // Told is told: only the one it never heard of still waits.
        assert_eq!(store.notification_digest_pending(&me).unwrap().len(), 1);
        // A number from before the box was reset does not silence the phone.
        assert_eq!(shown(Some(latest + 500)).0, all);
        // Numbers are not used twice, even after the old ones are forgotten.
        store.notification_digest_forget_before(now + 1).unwrap();
        assert_eq!(shown(Some(latest)), (vec![], latest));
        assert!(add(Category::YourTurn, &kim, "", now) > latest);
        store.household_set_name("The Finches", &me, 1).unwrap();
        assert_eq!(shown(Some(latest)).0[0].1, "The Finches");
    }

    #[test]
    fn validation_and_prefixes() {
        assert!(is_valid_platform("apns"));
        assert!(is_valid_platform("apns-alert"));
        assert!(is_valid_platform("fcm"));
        assert!(!is_valid_platform("webpush"));
        assert!(is_valid_environment("sandbox"));
        assert!(is_valid_environment("production"));
        assert!(!is_valid_environment("staging"));
        assert_eq!(token_prefix("abcdefghijklmnop"), "abcdefgh");
        assert_eq!(token_prefix("short"), "short");
        assert_eq!(DEFAULT_WAKE_URL, "https://tinyweb.win/v1/wake");
        assert_eq!(DEFAULT_PUSH_ENVIRONMENT, "sandbox");
    }
}
