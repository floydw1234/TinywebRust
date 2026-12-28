//! Who reads what is said in a conversation without being in it.
//!
//! [`Oversight::of`] is the one place this is decided, for group chats
//! (`sessions::compute_distribution`) and one-on-one chats alike. It
//! looks at the settings as they are now, so a change of any of them
//! (the household switch, a kid's switch or level, who is a parent)
//! holds from the next message on.

use std::collections::BTreeSet;

use crate::family::tables::HouseholdMemberRole;
use crate::proto::{ChatReader, ChatReaders, Message, OversightCopies};
use crate::store::{Result, Store, PUBKEY_SIZE};
use crate::visibility::tables::VisibilityLevel;

type Key = [u8; PUBKEY_SIZE];

/// The readers of one conversation who are not in it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Oversight {
    /// The kids in the conversation at effective `full`.
    pub monitored: Vec<Key>,
    /// Parents who read the content, because of a kid at `full`.
    pub full_parents: Vec<Key>,
    /// Parents who see only who talked and when.
    pub metadata_parents: Vec<Key>,
    /// Readers of key-holder boxes, only with a kid at `full`.
    pub box_readers: Vec<Key>,
}

impl Oversight {
    /// Kids are members of role `user`; parents are the admins as a
    /// class. A parent who is in the conversation is an ordinary member
    /// of it, so is not listed.
    pub fn of(store: &Store, members: &[Key]) -> Result<Oversight> {
        let mut out = Oversight::default();
        let mut some_metadata = false;
        for member in members {
            if store.member_role_get(member)? != HouseholdMemberRole::User {
                continue;
            }
            match store.visibility_effective_get(member)? {
                VisibilityLevel::Full if !out.monitored.contains(member) => out.monitored.push(*member),
                VisibilityLevel::RecipientsAndTimes => some_metadata = true,
                _ => {}
            }
        }
        let parents: Vec<Key> = store
            .admin_member_pubkeys()?
            .into_iter()
            .filter(|parent| !members.contains(parent))
            .collect();
        // Whoever reads the content needs no metadata records.
        if !out.monitored.is_empty() {
            out.full_parents = parents;
            out.box_readers = store.household_box_reader_pubkeys()?;
        } else if some_metadata {
            out.metadata_parents = parents;
        }
        Ok(out)
    }

    /// Everyone who gets a copy of a one-on-one message.
    fn copy_readers(&self) -> BTreeSet<Key> {
        self.full_parents.iter().chain(&self.box_readers).copied().collect()
    }

    /// What the two people in a one-on-one chat are told, and what their
    /// phones seal copies for: the same list, so nobody reads the chat
    /// without the two in it being told.
    pub fn chat_readers(&self) -> ChatReaders {
        let reader = |is_box| move |key: &Key| ChatReader { pubkey: key.to_vec(), is_box };
        ChatReaders {
            readers: self
                .full_parents
                .iter()
                .map(reader(false))
                .chain(self.box_readers.iter().map(reader(true)))
                .collect(),
            monitored: self.monitored.iter().map(|key| key.to_vec()).collect(),
        }
    }

    /// Whether `copies` are for exactly the readers this conversation
    /// has now: nobody left out, nobody extra, each one well formed.
    pub fn matches(&self, copies: &OversightCopies) -> bool {
        let sealed_for: BTreeSet<Key> = copies
            .keywraps
            .iter()
            .filter(|wrap| wrap.key_nonce.len() == 24 && wrap.wrapped_key.len() == WRAPPED_KEY_SIZE)
            .filter_map(|wrap| Key::try_from(wrap.recipient_pubkey.as_slice()).ok())
            .collect();
        sealed_for.len() == copies.keywraps.len() && sealed_for == self.copy_readers()
    }
}

/// A 32-byte message key and its 16-byte tag.
const WRAPPED_KEY_SIZE: usize = 48;

/// Everyone a one-on-one message is between, sender first.
pub fn people_in(message: &Message) -> Vec<Key> {
    let Some(header) = &message.header else { return Vec::new() };
    let mut out: Vec<Key> = Vec::new();
    for key in std::iter::once(&header.sender_pubkey).chain(&header.recipients_pubkey) {
        if let Ok(key) = Key::try_from(key.as_slice()) {
            if !out.contains(&key) {
                out.push(key);
            }
        }
    }
    out
}

/// Whether someone who joins is told that parents in this family can read
/// chats (Will, Dec 28): a kid's friend, let in as a fledgling, while a
/// parent does read some kid's chats. The chats themselves say who.
pub fn newcomer_is_told(store: &Store, newcomer: &Key) -> Result<bool> {
    if !store.member_is_fledgling(newcomer)? {
        return Ok(false);
    }
    let everyone: Vec<Key> = store.member_roles_list()?.into_iter().map(|row| row.0).collect();
    Ok(!Oversight::of(store, &everyone)?.monitored.is_empty())
}
