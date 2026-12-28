//! Browsers a member lets in from their phone.
//!
//! A browser makes its own key and shows it in a QR code; the member's
//! phone, which alone holds the member key, signs a **web pass** for that
//! key: a time-limited statement (`identity::web_pass_digest`, its own
//! domain) that the browser may act for the member in one narrow scope.
//! The box keeps the pass apart from the member's devices. A browser
//! is never a device: it gets no message keys, it counts for no
//! distribution, and it can do only what [`Scope`] names, on the routes
//! that ask for it. The member revokes it from the phone, or the browser
//! signs itself out.
//!
//! The box keeps every pass, in force or not, so a record a browser
//! signed is always shown as the member's ([`tables`]).

pub(crate) mod routes;
pub(crate) mod tables;

/// Longest a pass may last: about a month, then the phone is asked again.
pub const MAX_PASS_SECONDS: u64 = 30 * 24 * 60 * 60;
/// How long a browser's request waits for a phone before it is gone.
pub const SIGNIN_REQUEST_SECONDS: u64 = 5 * 60;
/// Requests waiting at once on one box; past this a new one is refused
/// until older ones expire. One address may add only a few
/// (`api::intake`), so a stranger cannot fill it alone.
pub const MAX_WAITING_REQUESTS: u64 = 256;
/// Longest label a browser may give itself.
pub const MAX_LABEL_BYTES: usize = 80;

/// What a web pass lets a browser do.
///
/// A browser is never a device and never holds a message key, so no
/// scope reaches anything encrypted: messages, group chats, key
/// shares, photos, calls. And no scope lets anyone or anything in:
/// enrollment, invitations, join codes, neighborhood admission, member
/// and backup keys, and approving another browser stay with the
/// phones, because [`Scope::covers_route`] names none of those routes
/// and the box refuses every route it does not name
/// (`api::handle_box_request`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// Add movies and shows to the Living Room: announce a library file,
    /// upload its bytes, add the library item, and list the library.
    LivingRoomUploads,
    /// The family's house as the apps show it, without what is
    /// encrypted: the Kitchen (events, answers, chores, house
    /// announcements), the Game Room (games and their chat), and the
    /// Living Room (the library, uploads, watching, the TV and couch
    /// chat). Everything [`Scope::LivingRoomUploads`] covers, and more.
    Household,
}

/// The records a household pass may sign: every record the apps make
/// in the clear, none that is encrypted or that only a phone can mean
/// (where it is, a call it is in).
pub const HOUSEHOLD_CONTENT_TYPES: [u32; 15] = [
    crate::events::CONTENT_CALENDAR_EVENT,
    crate::rsvp::CONTENT_EVENT_RSVP,
    crate::chores::CONTENT_CHORE_DEFINITION,
    crate::chores::CONTENT_CHORE_UPDATE,
    crate::intercom::CONTENT_HOUSE_ANNOUNCEMENT,
    crate::games::CONTENT_GAME_RECORD,
    crate::games::CONTENT_GAME_CHAT,
    crate::blobs::CONTENT_BLOB_ANNOUNCEMENT,
    crate::watch::CONTENT_WATCH_LIBRARY_ITEM,
    crate::watch::CONTENT_WATCH_PROGRESS,
    crate::tv::CONTENT_TV_STATE,
    crate::tv::CONTENT_COUCH_SEAT,
    crate::tv::CONTENT_COUCH_CHAT,
    // Photo wall: posts and comments travel in the clear, and so do the
    // photos themselves (the phones' key wrap is to their own device only).
    crate::photoposts::CONTENT_PHOTO_POST,
    crate::photocomments::CONTENT_PHOTO_COMMENT,
];

impl Scope {
    pub fn as_str(self) -> &'static str {
        match self {
            Scope::LivingRoomUploads => "living-room-uploads",
            Scope::Household => "household",
        }
    }

    pub fn parse(text: &str) -> Option<Scope> {
        [Scope::LivingRoomUploads, Scope::Household].into_iter().find(|s| s.as_str() == text)
    }

    /// Whether a pass for this scope may do everything `other` covers.
    pub fn includes(self, other: Scope) -> bool {
        self == other || self == Scope::Household
    }

    /// The records a browser with this pass may sign.
    pub fn allows_content_type(self, content_type: u32) -> bool {
        match self {
            Scope::LivingRoomUploads => {
                content_type == crate::blobs::CONTENT_BLOB_ANNOUNCEMENT
                    || content_type == crate::watch::CONTENT_WATCH_LIBRARY_ITEM
            }
            Scope::Household => HOUSEHOLD_CONTENT_TYPES.contains(&content_type),
        }
    }

    /// Whether a browser with this pass may make `method` on `route`.
    /// The one list of what a browser reaches: a route not named here
    /// is refused to every browser, whatever its handler would do.
    pub fn covers_route(self, route: &crate::api::paths::Route, method: &str) -> bool {
        use crate::api::paths::Route as R;
        let uploads = match route {
            R::WebMe => method == "GET",
            R::WebSignout => method == "POST",
            R::WatchItems => method == "GET",
            R::ContentSubmit => method == "POST",
            R::Blob { .. } => method == "PUT",
            _ => false,
        };
        if uploads || self == Scope::LivingRoomUploads {
            return uploads;
        }
        match route {
            // Who lives here and how the house is set up, read only:
            // the family directory every member's phone reads (who is
            // whose parent, which phone holds the TV remote). Changing
            // any of it stays with the phones.
            R::Users
            | R::HouseholdDevices
            | R::HouseholdConfig
            | R::FamilyRoles
            | R::FamilyId
            | R::FamilyNeighborhoods => method == "GET",
            // Records addressed to the member, read only; what is
            // encrypted stays unreadable without a device's keys.
            R::ContentRecent => method == "GET",
            // Kitchen.
            R::Events => method == "GET" || method == "POST",
            R::Event { .. } => matches!(method, "GET" | "PUT" | "POST" | "DELETE"),
            R::EventRsvps | R::Chores | R::Announcements => method == "GET",
            // Game Room.
            R::Games | R::GameChat => method == "GET",
            // The block world: a ticket to open its socket.
            R::WorldTicket => method == "POST",
            R::WorldInfo => method == "GET",
            // Living Room.
            R::Blob { .. } => method == "GET" || method == "HEAD",
            R::WatchItem { .. } => method == "DELETE",
            R::WatchProgress | R::WatchTv | R::WatchCouch | R::WatchChat => method == "GET",
            R::WatchStreamToken => method == "POST",
            // Photo wall.
            R::PhotoPosts | R::PhotoComments => method == "GET",
            _ => false,
        }
    }
}

/// A pass as the box holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebPass {
    pub browser_pubkey: [u8; 32],
    pub member_pubkey: [u8; 32],
    pub scope: Scope,
    pub label: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub signature: Vec<u8>,
    pub revoked_at: Option<u64>,
}

/// When a record was signed, as its envelope says: what a pass is
/// judged at for that record. A record with no header was signed at no
/// time any pass covers.
pub fn signed_at(envelope: &crate::proto::Envelope) -> u64 {
    envelope.header.as_ref().map(|h| h.timestamp).unwrap_or(0)
}

impl WebPass {
    /// Whether the pass covered a record signed at `signed_at`: the
    /// member's signature holds, the pass had begun and not ended, and
    /// it was not taken back at or before then. A record a browser
    /// signed while it was let in stays the member's after the pass
    /// ends; signing out stops new ones, it does not undo old ones.
    pub fn covered_at(&self, signed_at: u64) -> bool {
        self.issued_at <= signed_at
            && self.revoked_at.is_none_or(|revoked| signed_at < revoked)
            && self.issued_at <= self.expires_at
            && self.expires_at - self.issued_at <= MAX_PASS_SECONDS
            && signed_at < self.expires_at
            && crate::identity::verify_web_pass_signature(
                &self.member_pubkey,
                &self.browser_pubkey,
                self.scope.as_str(),
                &self.label,
                self.issued_at,
                self.expires_at,
                &self.signature,
            )
            .is_ok()
    }

    /// Whether the member's signature still holds and the pass is in
    /// force at `now`: not revoked, not expired, no longer than
    /// [`MAX_PASS_SECONDS`].
    pub fn in_force(&self, now: u64) -> bool {
        self.revoked_at.is_none()
            && self.issued_at <= self.expires_at
            && self.expires_at - self.issued_at <= MAX_PASS_SECONDS
            && now < self.expires_at
            && crate::identity::verify_web_pass_signature(
                &self.member_pubkey,
                &self.browser_pubkey,
                self.scope.as_str(),
                &self.label,
                self.issued_at,
                self.expires_at,
                &self.signature,
            )
            .is_ok()
    }
}
