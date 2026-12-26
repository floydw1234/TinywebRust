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

pub(crate) mod routes;
pub(crate) mod tables;

/// Longest a pass may last: about a month, then the phone is asked again.
pub const MAX_PASS_SECONDS: u64 = 30 * 24 * 60 * 60;
/// How long a browser's request waits for a phone before it is gone.
pub const SIGNIN_REQUEST_SECONDS: u64 = 5 * 60;
/// Requests waiting at once on one box; past this a new one is refused
/// until older ones expire.
pub const MAX_WAITING_REQUESTS: u64 = 32;
/// Longest label a browser may give itself.
pub const MAX_LABEL_BYTES: usize = 80;

/// What a web pass lets a browser do. One scope today.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// Add movies and shows to the Living Room: announce a library file,
    /// upload its bytes, add the library item, and list the library.
    LivingRoomUploads,
}

impl Scope {
    pub fn as_str(self) -> &'static str {
        match self {
            Scope::LivingRoomUploads => "living-room-uploads",
        }
    }

    pub fn parse(text: &str) -> Option<Scope> {
        (text == Scope::LivingRoomUploads.as_str()).then_some(Scope::LivingRoomUploads)
    }

    /// The records a browser with this pass may sign.
    pub fn allows_content_type(self, content_type: u32) -> bool {
        match self {
            Scope::LivingRoomUploads => {
                content_type == crate::blobs::CONTENT_BLOB_ANNOUNCEMENT
                    || content_type == crate::watch::CONTENT_WATCH_LIBRARY_ITEM
            }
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

impl WebPass {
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
