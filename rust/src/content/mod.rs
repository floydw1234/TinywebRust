//! Content types: each one declares its own rules, in its own module.
//!
//! A content type says who may carry and read it ([`Rules`]), checks a
//! record that a member submits and one that another box passes on, and
//! folds stored records into its own read table. The submit route,
//! gossip ingest, box sync and the read routes ask [`kind`] and hold no
//! per-type rules themselves.
//!
//! To add a type, write its [`ContentKind`] beside its records and list
//! it in [`KINDS`].

pub(crate) mod routes;

use std::fmt;
use std::path::Path;

use crate::policy;
use crate::proto::{Envelope, GroupKeyShare};
use crate::scanner::BoxScanner;
use crate::store::{Store, PUBKEY_SIZE};

/// Every content type this box checks and stores.
static KINDS: &[&dyn ContentKind] = &[
    &crate::sessions::ShareKind,
    &crate::sessions::MetadataKind,
    &crate::sessions::saved::SavedKeyKind,
    &crate::events::EventKind,
    &crate::reactions::ReactionKind,
    &crate::locations::LocationKind,
    &crate::blobs::BlobKind,
    &crate::watch::ItemKind,
    &crate::watch::ProgressKind,
    &crate::tv::StateKind,
    &crate::tv::SeatKind,
    &crate::tv::ChatKind,
    &crate::calls::CallSignalKind,
    &crate::missed::NoteKind,
    &crate::groupcalls::NoteKind,
    &crate::games::RecordKind,
    &crate::games::ChatKind,
    &crate::photocomments::CommentKind,
    &crate::photoposts::PostKind,
    &crate::lobby::LobbyPresenceKind,
    &crate::lobby::LobbySignalKind,
    &crate::intercom::AnnouncementKind,
    &crate::rsvp::RsvpKind,
    &crate::chores::DefinitionKind,
    &crate::chores::UpdateKind,
    &crate::scanner::FlagKind,
];

/// The owner of `content_type`, or `None` if this box does not know it.
pub fn kind(content_type: u32) -> Option<&'static dyn ContentKind> {
    KINDS.iter().copied().find(|k| k.rules().content_type == content_type)
}

/// Every read table.
pub fn read_tables() -> impl Iterator<Item = ReadTable> {
    kinds().filter_map(|k| k.rules().table)
}

/// Every content type.
pub fn kinds() -> impl Iterator<Item = &'static dyn ContentKind> {
    KINDS.iter().copied()
}

/// Who may carry and read a content type. Every field is required, so a
/// new type has to answer each question.
#[derive(Debug, Clone, Copy)]
pub struct Rules {
    pub content_type: u32,
    /// What log lines call one of these: "game record".
    pub name: &'static str,
    /// The same at the start of a refusal a phone shows: "Game record".
    pub title: &'static str,
    /// What refusals call the member a record belongs to: "Game record
    /// actor".
    pub author: &'static str,
    /// `None` for a type phones read straight from the stored envelopes.
    pub table: Option<ReadTable>,
    /// Exists only in a family's own dataset, never in a neighborhood.
    pub house_only: bool,
    /// Members make these. If not, they only arrive from other boxes.
    pub members_may_submit: bool,
    /// A visiting guest may submit it.
    pub guests_may_submit: bool,
    /// A visiting guest may read it.
    pub guests_may_read: bool,
    /// The relay, which carries only sealed content, accepts it.
    pub relayed: bool,
    /// Every member may read every stored record, older versions included,
    /// whoever sent it. Not for a type whose own endpoint shows a member
    /// less than that (where people were, what they watched, who called).
    pub members_read_all: bool,
}

/// Where a type's records are read from.
#[derive(Debug, Clone, Copy)]
pub struct ReadTable {
    pub name: &'static str,
    /// Fold stored records that are not in the table yet, returning how
    /// many were new.
    pub project: fn(&Store) -> crate::store::Result<usize>,
    /// Box sync offers only the records this table holds, so replaced
    /// versions are not passed around. If not, it offers every stored
    /// one.
    pub current_only: bool,
}

/// The box a member submits a record to.
pub struct Here<'a> {
    pub store: &'a Store,
    /// Where uploaded files are kept.
    pub blob_dir: &'a Path,
    /// Holds the box's own reading key, if it has one.
    pub scanner: Option<&'a BoxScanner>,
    /// The box runs light: it may hold no reading keys.
    pub light: bool,
}

/// A record that stands up, and what follows from it.
#[derive(Debug, Clone, PartialEq)]
pub struct Sound {
    /// The member it belongs to.
    pub owner: Vec<u8>,
    /// How long this box keeps it, whether a member submits it here
    /// or another box passes it on.
    pub keep: Keep,
    /// What to do once it is stored, when a member submits it here.
    pub then: Option<Then>,
}

impl Sound {
    /// A record by `owner`, kept for the usual time, with nothing more to do.
    pub fn by(owner: impl Into<Vec<u8>>) -> Self {
        Sound { owner: owner.into(), keep: Keep::Usual, then: None }
    }

    pub fn keeping(self, keep: Keep) -> Self {
        Sound { keep, ..self }
    }

    pub fn then(self, then: Option<Then>) -> Self {
        Sound { then, ..self }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Then {
    /// Log that this key share went out.
    LogShare(GroupKeyShare),
    /// Wake this member's phones.
    Wake([u8; PUBKEY_SIZE]),
    /// Delete the files of blobs that are gone.
    FreeFiles,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Keep {
    /// As long as the box keeps messages.
    Usual,
    /// Until this time, however long messages are kept.
    Until(u64),
    /// As long as messages, and at least until this time.
    AtLeastUntil(u64),
}

impl Keep {
    /// When the record expires, given when a message would.
    pub fn expires_at(self, usual: u64) -> u64 {
        match self {
            Keep::Usual => usual,
            Keep::Until(time) => time,
            Keep::AtLeastUntil(time) => usual.max(time),
        }
    }
}

/// The longest text a person may put in one place. Phones show the
/// refusal instead of keeping limits of their own.
pub struct TextLimit {
    /// What the person calls it: "announcement".
    pub what: &'static str,
    pub longest: Length,
}

#[derive(Debug, Clone, Copy)]
pub enum Length {
    Characters(usize),
    Bytes(usize),
}

impl TextLimit {
    pub fn check(&self, text: &str) -> Result<(), TooLong> {
        let fits = match self.longest {
            Length::Characters(most) => text.chars().count() <= most,
            Length::Bytes(most) => text.len() <= most,
        };
        if fits { Ok(()) } else { Err(TooLong { what: self.what }) }
    }
}

/// Text over its [`TextLimit`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TooLong {
    what: &'static str,
}

/// In words a person can read. It leaves the number out: phones take a
/// number like 500 for an error code and hide the sentence.
impl fmt::Display for TooLong {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "That {} is too long.", self.what)
    }
}

impl From<TooLong> for Refusal {
    fn from(e: TooLong) -> Self {
        Refusal { status: 400, message: e.to_string(), code: Some("too_long") }
    }
}

/// Why a record does not stand up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rejection {
    /// Something is wrong with the record.
    Record(String),
    /// The record is sound, but a permission rule said no.
    Rule(policy::Refusal),
    /// The record is sound, but a person wrote too much in it.
    TooLong(TooLong),
}

impl Rejection {
    pub fn record(reason: impl fmt::Display) -> Self {
        Rejection::Record(reason.to_string())
    }

    /// The answer to the member who submitted it. `title` is
    /// [`Rules::title`].
    pub fn refusal(self, title: &str) -> Refusal {
        match self {
            Rejection::Record(reason) => Refusal::new(403, format!("{title} rejected: {reason}")),
            Rejection::Rule(refusal) => refusal.into(),
            Rejection::TooLong(e) => e.into(),
        }
    }
}

impl fmt::Display for Rejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Rejection::Record(reason) => f.write_str(reason),
            Rejection::Rule(refusal) => f.write_str(refusal.message),
            Rejection::TooLong(e) => e.fmt(f),
        }
    }
}

/// The answer to a member whose record is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub status: u16,
    pub message: String,
    /// Set when a permission rule said no: see [`policy::Refusal`].
    pub code: Option<&'static str>,
}

impl Refusal {
    pub fn new(status: u16, message: impl Into<String>) -> Self {
        Refusal { status, message: message.into(), code: None }
    }
}

impl From<policy::Refusal> for Refusal {
    fn from(r: policy::Refusal) -> Self {
        Refusal { status: r.status, message: r.message.to_string(), code: Some(r.code) }
    }
}

impl From<crate::store::Error> for Refusal {
    fn from(e: crate::store::Error) -> Self {
        Refusal::new(500, format!("Store error: {e}"))
    }
}

pub trait ContentKind: Sync {
    fn rules(&self) -> &'static Rules;

    /// Check one record, whichever way it got here: well formed, signed
    /// by the device it names, and allowed. This is all that is asked of a record another box
    /// passes on, since those can arrive in any order.
    fn check_record(&self, store: &Store, envelope: &Envelope, now: u64) -> Result<Sound, Rejection>;

    /// [`ContentKind::check_record`] for a record `requester` submits.
    /// Differs only for a type whose records name no member.
    fn check_record_from(
        &self,
        store: &Store,
        envelope: &Envelope,
        _requester: &[u8; PUBKEY_SIZE],
        now: u64,
    ) -> Result<Sound, Rejection> {
        self.check_record(store, envelope, now)
    }

    /// Whether this member may submit this type at all, asked before
    /// looking at the record. Most types are open to every member.
    fn may_submit(
        &self,
        _store: &Store,
        _requester: &[u8; PUBKEY_SIZE],
    ) -> crate::store::Result<policy::Verdict> {
        Ok(Ok(()))
    }

    /// Whether a sound record a member submits may follow what this box
    /// already holds. Most types have nothing to follow.
    fn check_follows(&self, _here: &Here, _envelope: &Envelope) -> Result<(), Refusal> {
        Ok(())
    }

    /// A member submits this envelope: it must be sound, their own, and
    /// next in order.
    fn check_submitted(
        &self,
        here: &Here,
        envelope: &Envelope,
        requester: &[u8; PUBKEY_SIZE],
        now: u64,
    ) -> Result<Sound, Refusal> {
        self.may_submit(here.store, requester)??;
        let Rules { title, author, .. } = self.rules();
        let sound = self
            .check_record_from(here.store, envelope, requester, now)
            .map_err(|e| e.refusal(title))?;
        if sound.owner != requester {
            return Err(Refusal::new(403, format!("{author} must be the requesting member")));
        }
        self.check_follows(here, envelope)?;
        Ok(sound)
    }

    /// Which record this is, for log lines. Never its content.
    fn record_id(&self, envelope: &Envelope) -> String {
        let digest = crate::validation::compute_envelope_signing_digest(envelope).unwrap_or_default();
        digest.iter().map(|b| format!("{b:02x}")).collect()
    }
}

#[cfg(test)]
mod tests;
