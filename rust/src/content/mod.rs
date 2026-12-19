//! Content types: each one declares its own rules, in its own module.
//!
//! A content type says who may carry and read it ([`Rules`]), checks a
//! record that a member submits and one that another box passes on, and
//! folds stored records into its own read table. The submit route,
//! gossip ingest, box sync and the read routes ask [`kind`] and hold no
//! per-type rules themselves.
//!
//! Types move here one feature at a time. One that has not moved is
//! still listed in the old per-type matches in `api.rs`, `gossip.rs`
//! and `store.rs`, and in exactly one of the two places.

use crate::proto::Envelope;
use crate::store::{Store, PUBKEY_SIZE};

/// Every content type that has moved.
static KINDS: &[&dyn ContentKind] = &[&crate::games::RecordKind, &crate::games::ChatKind];

/// The owner of `content_type`, or `None` if it has not moved here (or
/// is not a type this box knows).
pub fn kind(content_type: u32) -> Option<&'static dyn ContentKind> {
    KINDS.iter().copied().find(|k| k.rules().content_type == content_type)
}

/// Every content type that has moved.
pub fn kinds() -> impl Iterator<Item = &'static dyn ContentKind> {
    KINDS.iter().copied()
}

/// Who may carry and read a content type. Every field is required, so a
/// new type has to answer each question.
#[derive(Debug, Clone, Copy)]
pub struct Rules {
    pub content_type: u32,
    /// What log lines and refusals call one of these: "game record".
    pub name: &'static str,
    /// The read table its records are folded into. Box sync compares
    /// the records this table holds.
    pub table: &'static str,
    /// Exists only in a family's own dataset, never in a neighborhood.
    pub house_only: bool,
    /// A visiting guest may submit it.
    pub guests_may_submit: bool,
    /// A visiting guest may read it.
    pub guests_may_read: bool,
    /// The relay, which carries only sealed content, accepts it.
    pub relayed: bool,
    /// Every member may read every record, whoever sent it.
    pub members_read_all: bool,
}

/// Why a submitted record is refused: the HTTP status and the sentence
/// the phone gets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub status: u16,
    pub message: String,
}

impl Refusal {
    pub fn new(status: u16, message: impl Into<String>) -> Self {
        Refusal { status, message: message.into() }
    }
}

impl From<crate::store::Error> for Refusal {
    fn from(e: crate::store::Error) -> Self {
        Refusal::new(500, format!("Store error: {e}"))
    }
}

pub trait ContentKind: Sync {
    fn rules(&self) -> &'static Rules;

    /// A member submits this envelope: check the record, that it is
    /// their own, and that it may follow what this box already holds.
    fn check_submitted(
        &self,
        store: &Store,
        envelope: &Envelope,
        requester: &[u8; PUBKEY_SIZE],
        now: u64,
    ) -> Result<(), Refusal>;

    /// Another box passes this envelope on: check the record. Records
    /// can arrive in any order, so order is not checked here.
    fn check_passed_on(&self, store: &Store, envelope: &Envelope, now: u64) -> Result<(), String>;

    /// Fold stored records of this type into [`Rules::table`],
    /// returning how many were new.
    fn project(&self, store: &Store) -> crate::store::Result<usize>;

    /// Which record this is, for log lines. Never its content.
    fn record_id(&self, envelope: &Envelope) -> String;
}

#[cfg(test)]
mod tests;
