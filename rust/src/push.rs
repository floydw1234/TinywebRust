//! Push wake-ups for incoming calls.
//!
//! A closed phone app can only be woken by Apple/Google push.
//! The hosted control plane (`POST /v1/wake`) holds the APNs/FCM
//! sender credentials and sends a content-free wake
//! (`{"kind":"call-wake"}`); this box's job is to hold each
//! enrolled device's push token (`push_tokens` in the store,
//! registered via `POST /push/register`) and, when a call INVITE
//! arrives for a member, ask the control plane to wake that
//! member's devices. A box can only wake its own family's
//! tokens because only enrolled devices can register here.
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

/// Platforms a push token may belong to.
pub const PUSH_PLATFORMS: [&str; 2] = ["apns", "fcm"];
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
// dataset), in that dataset's own store) overrides them per
// category. Location is never a category.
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
    FrontdoorUpdate,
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
    Membership,
}

/// Every category, in control-table order.
pub const CATEGORIES: &[Category] = &[
    Category::Call,
    Category::DirectMessage,
    Category::GroupMessage,
    Category::GroupMention,
    Category::Announcement,
    Category::FrontdoorJoinRequest,
    Category::FrontdoorUpdate,
    Category::NeighborhoodInvite,
    Category::NeighborhoodKnock,
    Category::WatchInvite,
    Category::GameInvite,
    Category::YourTurn,
    Category::GameEnded,
    Category::CalendarReminder,
    Category::CalendarAdded,
    Category::PhotoWall,
    Category::Bulletin,
    Category::Membership,
];

impl Category {
    pub fn as_str(self) -> &'static str {
        match self {
            Category::Call => "call",
            Category::DirectMessage => "direct_message",
            Category::GroupMessage => "group_message",
            Category::GroupMention => "group_mention",
            Category::Announcement => "announcement",
            Category::FrontdoorJoinRequest => "frontdoor_join_request",
            Category::FrontdoorUpdate => "frontdoor_update",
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
            Category::Membership => "membership",
        }
    }

    pub fn from_str(text: &str) -> Option<Category> {
        CATEGORIES.iter().copied().find(|c| c.as_str() == text)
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
        (Category::FrontdoorUpdate, _) => Digest,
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
        (Category::Membership, _) => Digest,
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

/// `member`'s role in THIS dataset: home stores read the flat
/// household role; hood stores read the roster role (no hood
/// `users` rows exist by construction). Unknown reads as the
/// kid (`user`) role, the stricter default. On a hood dataset
/// this alone can only ever say Founder or kid `User`: the
/// roster carries pubkeys, not roles, so it cannot tell a
/// family's super users (adults) from its kids. Callers judging
/// a person — as opposed to their hood standing — use
/// [`role_in_scope`], which reads the role from its owner.
pub fn role_in_dataset(store: &Store, member: &[u8; PUBKEY_SIZE]) -> HouseholdMemberRole {
    match store.dataset_kind() {
        crate::store::DatasetKind::Home => {
            store.member_role_get(member).unwrap_or(HouseholdMemberRole::User)
        }
        crate::store::DatasetKind::Neighborhood => store
            .hood_member_role(member)
            .ok()
            .flatten()
            .unwrap_or(HouseholdMemberRole::User),
    }
}

/// The role that judges `member` for a notification in this
/// dataset's scope. Household roles are owned by the family's
/// home store, so on a neighborhood dataset the member's own
/// family role is read through `homes` (the box-local index of
/// home stores) whenever this box hosts that family's home:
/// a host family's super user is then judged a super user, not
/// reclassified as a kid by the pubkey-only hood roster, for
/// every category alike. When no home for the member's family
/// lives on this box the dataset's own reading stands — Founder
/// for a household or neighborhood founder, kid `User` for
/// anyone else — the stricter, quieter default, never louder.
pub fn role_in_scope(
    store: &Store,
    homes: Option<&crate::hood_homes::HoodHomeStores>,
    member: &[u8; PUBKEY_SIZE],
) -> HouseholdMemberRole {
    if store.dataset_kind() == crate::store::DatasetKind::Neighborhood {
        if let Some(role) = homes.and_then(|h| h.family_role_for_member(store, member)) {
            return role;
        }
    }
    role_in_dataset(store, member)
}

/// [`decide`] with role and record loaded from this dataset's
/// store for `member` — the form event paths call per target.
pub fn decide_for_member(
    store: &Store,
    homes: Option<&crate::hood_homes::HoodHomeStores>,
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
        role: role_in_scope(store, homes, member),
        record: record.as_ref(),
        personal,
        sender_muted,
        minute_of_day,
    })
}

/// Every member key this dataset may notify (announcements,
/// watch): home = active users incl. helpers; hood = active
/// households' founders plus their roster keys and the
/// neighborhood founder, deduplicated.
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
        for row in store.neighborhood_members_list()? {
            if row.status == "active" {
                push(row.household_founder_pubkey);
            }
        }
        for roster in store.neighborhood_family_rosters_list()? {
            for key in &roster.member_pubkeys {
                push(*key);
            }
        }
        if let Ok(Some(founder)) = store.hood_neighborhood_founder_pubkey_checked() {
            push(founder);
        }
    } else {
        for user in store.active_users_list(true)? {
            push(user.pubkey);
        }
    }
    Ok(out)
}

/// Act on one event for each target: Instant wakes the target's
/// devices through the existing wake transport (spawned,
/// fire-and-forget, exactly like call wakes); Digest is queued
/// in this dataset's digest table, held until the periodic
/// digest flush ([`flush_digest_queue`]) wakes the member
/// through that same transport and only then drains the row —
/// queued, never faked as sent; Off does nothing. The
/// actor is never notified of their own event. Returns each
/// target's decision, for tests and logs.
pub fn notify_members(
    wake_service: Option<&Arc<WakeService>>,
    store: &Arc<Mutex<Store>>,
    homes: Option<&crate::hood_homes::HoodHomeStores>,
    neighborhood: bool,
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
        let decision = {
            let store_guard = crate::store::lock_store(store);
            let decision = decide_for_member(
                &store_guard,
                homes,
                neighborhood,
                category,
                target,
                personal,
                Some(actor),
                minute_of_day,
            );
            if decision == Decision::Digest {
                if let Err(e) = store_guard.notification_digest_enqueue(
                    target,
                    category.as_str(),
                    Some(actor),
                    crate::store::now_epoch(),
                ) {
                    eprintln!("push: digest queue failed member={}: {e}", key_prefix(target));
                }
            }
            decision
        };
        eprintln!(
            "push: notify category={} member={} decision={}",
            category.as_str(),
            key_prefix(target),
            decision.as_str()
        );
        if decision == Decision::Instant {
            if let Some(service) = wake_service {
                WakeService::spawn_wake_member(service.clone(), store.clone(), *target);
            }
        }
        outcomes.push((*target, decision));
    }
    outcomes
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
/// flush. Returns how many rows were drained.
pub fn flush_digest_queue(
    wake_service: Option<&Arc<WakeService>>,
    store: &Arc<Mutex<Store>>,
) -> usize {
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
        if !service.wake_member(store, member) {
            eprintln!(
                "push: digest flush wake not handed to transport member={} queued={} (rows kept)",
                key_prefix(member),
                ids.len()
            );
            continue;
        }
        let marked = {
            let store_guard = crate::store::lock_store(store);
            store_guard.notification_digest_mark_delivered(ids)
        };
        match marked {
            Ok(n) => {
                drained += n;
                eprintln!(
                    "push: digest flush woke member={} drained={n}",
                    key_prefix(member)
                );
            }
            Err(e) => {
                eprintln!(
                    "push: digest flush mark-delivered failed member={}: {e} (rows kept)",
                    key_prefix(member)
                );
            }
        }
    }
    drained
}

/// First 8 hex chars of a pubkey, for logs.
fn key_prefix(key: &[u8; PUBKEY_SIZE]) -> String {
    hex_encode(&key[..4])
}

/// One wake attempt: ask the control plane to wake one token.
/// Returns whether the control plane reported the token dead
/// (`{"dead": true}`), so the caller can prune it.
pub trait WakeSender: Send + Sync {
    fn send_wake(
        &self,
        url: &str,
        secret: &str,
        platform: &str,
        token: &str,
        environment: &str,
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
        platform: &str,
        token: &str,
        environment: &str,
    ) -> Result<bool, String> {
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(10))
            .build();
        let body = serde_json::json!({
            "platform": platform,
            "token": token,
            "environment": environment,
        });
        let response = agent
            .post(url)
            .set("X-Tinyweb-Wake-Secret", secret)
            .send_json(body);
        let response = match response {
            Ok(r) => r,
            // A non-2xx reply can still carry {"dead": true}.
            Err(ureq::Error::Status(_, r)) => r,
            Err(e) => return Err(e.to_string()),
        };
        let value: serde_json::Value = response
            .into_json()
            .map_err(|e| format!("wake response is not JSON: {e}"))?;
        Ok(value.get("dead").and_then(|v| v.as_bool()).unwrap_or(false))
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

    /// Wake every push token belonging to `member`: one POST
    /// per token, pruning tokens the control plane reports
    /// dead. Runs synchronously; the caller spawns it off the
    /// request path. Never fails outward: every outcome is only
    /// logged (`push:` prefix, token prefixes only). Returns
    /// whether at least one wake was actually handed to the
    /// transport and accepted (the digest flush drains only on
    /// `true`; the fire-and-forget caller ignores it).
    pub fn wake_member(&self, store: &Arc<Mutex<Store>>, member: &[u8; PUBKEY_SIZE]) -> bool {
        let tokens: Vec<PushTokenRecord> = {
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
        if tokens.is_empty() {
            eprintln!("push: no tokens for member={}", key_prefix(member));
            return false;
        }
        let mut handed_to_transport = false;
        for row in &tokens {
            let prefix = token_prefix(&row.token);
            match self
                .sender
                .send_wake(&self.url, &self.secret, &row.platform, &row.token, &row.environment)
            {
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
                        "push: wake sent platform={} token={prefix} member={}",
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
    /// path: spawn the wake attempts off the request path.
    pub fn spawn_wake_member(
        service: Arc<WakeService>,
        store: Arc<Mutex<Store>>,
        member: [u8; PUBKEY_SIZE],
    ) {
        std::thread::spawn(move || {
            service.wake_member(&store, &member);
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
    /// `TINYWEB_WAKE_URL` (default [`DEFAULT_WAKE_URL`]) and
    /// `TINYWEB_WAKE_SECRET` (no default; unset/empty disables
    /// wake-ups).
    pub fn from_env() -> Self {
        let url = std::env::var("TINYWEB_WAKE_URL")
            .ok()
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| DEFAULT_WAKE_URL.to_string());
        let secret = std::env::var("TINYWEB_WAKE_SECRET")
            .ok()
            .filter(|v| !v.is_empty());
        WakeConfig { url, secret }
    }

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

    impl WakeSender for RecordingWakeSender {
        fn send_wake(
            &self,
            _url: &str,
            _secret: &str,
            _platform: &str,
            token: &str,
            _environment: &str,
        ) -> Result<bool, String> {
            self.tokens.lock().unwrap().push(token.to_string());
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
            .push_token_upsert(member, &[device; PUBKEY_SIZE], "apns", token, "sandbox", 1)
            .unwrap();
    }

    fn enqueue(store: &Arc<Mutex<Store>>, member: &[u8; PUBKEY_SIZE], category: &str) {
        let store = crate::store::lock_store(store);
        store.notification_digest_enqueue(member, category, None, 100).unwrap();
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
        assert_eq!(flush_digest_queue(Some(&service), &store), 3);
        // One wake per member (one token each), not one per row.
        assert_eq!(sender.tokens.lock().unwrap().len(), 2);
        assert_eq!(pending_count(&store, &a), 0);
        assert_eq!(pending_count(&store, &b), 0);
        // A second flush has nothing to do and wakes nobody.
        assert_eq!(flush_digest_queue(Some(&service), &store), 0);
        assert_eq!(sender.tokens.lock().unwrap().len(), 2);
    }

    #[test]
    fn digest_flush_failed_or_absent_wake_leaves_rows_queued() {
        let store = flush_store();
        let a = [9u8; PUBKEY_SIZE];
        register_token(&store, &a, 1, "token-a-12345678");
        enqueue(&store, &a, "announcement");
        // Absent wake service: no attempt, nothing drained.
        assert_eq!(flush_digest_queue(None, &store), 0);
        assert_eq!(pending_count(&store, &a), 1);
        // Failing transport: attempt made, nothing drained.
        let (service, sender) = wake_service(true);
        assert_eq!(flush_digest_queue(Some(&service), &store), 0);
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
        assert_eq!(flush_digest_queue(Some(&service), &store), 1);
        assert_eq!(sender.tokens.lock().unwrap().len(), 1);
        assert_eq!(pending_count(&store, &a), 0);
        assert_eq!(pending_count(&store, &b), 1, "no wake handed to transport, row kept");
    }

    #[test]
    fn validation_and_prefixes() {
        assert!(is_valid_platform("apns"));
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
