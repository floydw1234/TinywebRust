//! Group keys a person saves on the box for their next phone
//! (`CONTENT_SAVED_GROUP_KEY`), and the keys their phones were given.
//!
//! A group message is locked under a key of the phone that wrote it, and
//! each other phone was given that key once. A new phone of the same
//! person has none of them. So each phone saves what it holds, sealed to
//! the person's own key, as one-on-one messages are: a new phone reads
//! groups as far back as it reads the rest. The box can open none of it.

use rusqlite::params;
use prost::Message as _;
use serde_json::json;

use crate::api::auth::authenticate_enrolled;
use crate::api::{ApiState, Request, Response};
use crate::content::{ContentKind, Here, ReadTable, Refusal, Rejection, Rules, Sound};
use crate::proto::{Envelope, SavedGroupKey};
use crate::sessions::{CONTENT_GROUP_KEY_SHARE, GROUP_ID_SIZE, SESSION_ID_SIZE};
use crate::store::{Result, Store, PUBKEY_SIZE};
use crate::validation::sha256;
use crate::hex_encode;
use crate::sync::hex_decode;

/// `CONTENT_SAVED_GROUP_KEY` (`envelope.proto`).
pub const CONTENT_SAVED_GROUP_KEY: u32 = 186;

/// How many sessions one request may ask the keys of.
pub const MOST_SESSIONS: usize = 100;

/// The most messages a session had when its key was first saved.
const MOST_EARLIER: u64 = 30_000;

/// What sealing adds to the earlier keys: a nonce and a tag.
const SEALED_OVERHEAD: usize = 24 + 16;

/// Everything about the record that a box can check. The envelope's own
/// signature, by the person's key, was checked before.
fn read(envelope: &Envelope) -> std::result::Result<SavedGroupKey, String> {
    let header = envelope.header.as_ref().ok_or("envelope has no header")?;
    if header.sender_pubkey.len() != PUBKEY_SIZE || header.recipients_pubkey != [header.sender_pubkey.clone()] {
        return Err("a saved key is for the person who saves it".into());
    }
    let saved = SavedGroupKey::decode(envelope.payload_ciphertext.as_slice()).map_err(|e| format!("payload does not decode: {e}"))?;
    if saved.group_id.len() != GROUP_ID_SIZE || saved.group_id != header.group_id {
        return Err("group_id is not the header's".into());
    }
    if saved.session_id.len() != SESSION_ID_SIZE {
        return Err("session_id is not 16 bytes".into());
    }
    if saved.sender_member_pubkey.len() != PUBKEY_SIZE || saved.sender_device_pubkey.len() != PUBKEY_SIZE {
        return Err("the session's sender is not two 32 byte keys".into());
    }
    let expected = if saved.start_index == 0 { 0 } else { SEALED_OVERHEAD + 32 * saved.start_index.min(MOST_EARLIER) as usize };
    if saved.start_index > MOST_EARLIER || saved.earlier.len() != expected {
        return Err("the earlier keys do not fit start_index".into());
    }
    let [wrap] = envelope.keywraps.as_slice() else {
        return Err("a saved key has exactly one key wrap".into());
    };
    if wrap.recipient_pubkey != header.sender_pubkey || sha256(&wrap.wrapped_key) != saved.wrapped_key_hash.as_slice() {
        return Err("the key wrap is not the one that was signed".into());
    }
    Ok(saved)
}

pub struct SavedKeyKind;

impl ContentKind for SavedKeyKind {
    fn rules(&self) -> &'static Rules {
        &Rules {
            content_type: CONTENT_SAVED_GROUP_KEY,
            name: "saved group key",
            title: "Saved group key",
            author: "Saved group key owner",
            table: Some(ReadTable {
                name: "saved_group_keys",
                project: Store::saved_group_keys_project_pending,
                current_only: true,
            }),
            house_only: false,
            members_may_submit: true,
            guests_may_submit: true,
            guests_may_read: true,
            relayed: false,
            members_read_all: false,
        }
    }

    fn check_record(&self, store: &Store, envelope: &Envelope, now: u64) -> std::result::Result<Sound, Rejection> {
        read(envelope).map_err(Rejection::record)?;
        let owner = envelope.header.as_ref().map(|h| h.sender_pubkey.clone()).unwrap_or_default();
        let key = <[u8; PUBKEY_SIZE]>::try_from(owner.as_slice()).map_err(|_| Rejection::record("no owner"))?;
        if !store.membership().is_member_or_guest(&key, now).map_err(|e| Rejection::record(e))? {
            return Err(Rejection::record("the owner does not belong here"));
        }
        Ok(Sound::by(owner))
    }

    /// Only keys the person has: of their own sessions, or given to one
    /// of their phones here.
    fn check_follows(&self, here: &Here, envelope: &Envelope) -> std::result::Result<(), Refusal> {
        let saved = read(envelope).map_err(|e| Refusal::new(400, e))?;
        let owner = envelope.header.as_ref().map(|h| h.sender_pubkey.as_slice()).unwrap_or_default();
        if saved.sender_member_pubkey != owner && !here.store.was_given_session(owner, &saved.session_id)? {
            return Err(Refusal::new(403, "This key was never yours"));
        }
        // The one that is there opens as much or more.
        if here.store.saved_group_key_start(owner, &saved.session_id)?.is_some_and(|start| start <= saved.start_index) {
            return Err(Refusal::new(409, "Already saved"));
        }
        Ok(())
    }
}

impl Store {
    pub fn saved_group_keys_project_pending(&self) -> Result<usize> {
        self.project_new_whole_envelopes(CONTENT_SAVED_GROUP_KEY, "saved_group_keys_meta", &|envelope, digest| {
            let Ok(saved) = read(envelope) else { return Ok(false) };
            let owner = envelope.header.as_ref().map(|h| h.sender_pubkey.as_slice()).unwrap_or_default();
            let changed = self.conn.execute(
                "INSERT INTO saved_group_keys (member_pubkey, session_id, group_id, start_index, envelope_digest, envelope) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(member_pubkey, session_id) DO UPDATE SET group_id = excluded.group_id, start_index = excluded.start_index, envelope_digest = excluded.envelope_digest, envelope = excluded.envelope WHERE excluded.start_index < saved_group_keys.start_index",
                params![owner, saved.session_id, saved.group_id, saved.start_index as i64, &digest[..], envelope.encode_to_vec()],
            )?;
            Ok(changed > 0)
        })
    }

    fn saved_group_key_start(&self, owner: &[u8], session_id: &[u8]) -> Result<Option<u64>> {
        let mut stmt = self.conn.prepare_cached("SELECT start_index FROM saved_group_keys WHERE member_pubkey = ?1 AND session_id = ?2")?;
        let mut rows = stmt.query(params![owner, session_id])?;
        Ok(rows.next()?.map(|row| row.get::<_, i64>(0)).transpose()?.map(|start| start as u64))
    }

    /// Whether a key of this session was shared with a phone of this person.
    fn was_given_session(&self, person: &[u8], session_id: &[u8]) -> Result<bool> {
        Ok(self
            .conn
            .prepare_cached("SELECT EXISTS (SELECT 1 FROM group_key_shares WHERE session_id = ?1 AND recipient_member_pubkey = ?2)")?
            .query_row(params![session_id, person], |row| row.get(0))?)
    }

    fn saved_group_keys(&self, owner: &[u8; PUBKEY_SIZE], sessions: &[Vec<u8>]) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let mut stmt = self.conn.prepare_cached("SELECT session_id, envelope FROM saved_group_keys WHERE member_pubkey = ?1 AND session_id = ?2")?;
        let mut out = Vec::new();
        for session in sessions {
            for row in stmt.query_map(params![&owner[..], session], |row| Ok((row.get(0)?, row.get(1)?)))? {
                out.push(row?);
            }
        }
        Ok(out)
    }

    /// The group keys this phone was given, newest first, of just these
    /// sessions if any are named. They come from the log of shares,
    /// which is never cleared, and from the envelopes, for what another
    /// box passed on before shares from there were logged too.
    pub fn shares_for_phone(&self, phone: &[u8; PUBKEY_SIZE], sessions: Option<&[Vec<u8>]>, limit: u32) -> Result<Vec<Envelope>> {
        let mut found: Vec<Vec<u8>> = Vec::new();
        match sessions {
            Some(sessions) => {
                let mut stmt = self.conn.prepare_cached("SELECT envelope FROM group_key_shares WHERE recipient_device_pubkey = ?1 AND session_id = ?2 ORDER BY id DESC LIMIT 3")?;
                for session in sessions {
                    for row in stmt.query_map(params![&phone[..], session], |row| row.get(0))? {
                        found.push(row?);
                    }
                }
            }
            None => {
                let mut stmt = self.conn.prepare_cached("SELECT envelope FROM group_key_shares WHERE recipient_device_pubkey = ?1 ORDER BY id DESC LIMIT ?2")?;
                for row in stmt.query_map(params![&phone[..], i64::from(limit)], |row| row.get(0))? {
                    found.push(row?);
                }
            }
        }
        for stored in self.gossip_store_fetch_addressed(phone, CONTENT_GROUP_KEY_SHARE, limit)? {
            found.push(stored);
        }
        let mut seen = std::collections::BTreeSet::new();
        let mut out: Vec<Envelope> = Vec::new();
        for bytes in found {
            let Ok(envelope) = Envelope::decode(bytes.as_slice()) else { continue };
            let Ok(share) = crate::proto::GroupKeyShare::decode(envelope.payload_ciphertext.as_slice()) else { continue };
            let asked = sessions.is_none_or(|sessions| sessions.contains(&share.session_id));
            if asked && seen.insert(sha256(&bytes)) {
                out.push(envelope);
            }
        }
        out.sort_by_key(|e| std::cmp::Reverse(e.header.as_ref().map(|h| h.timestamp)));
        out.truncate(limit as usize);
        Ok(out)
    }
}

/// The `sessions` of a request: `Ok(None)` when it names none.
pub(crate) fn asked_sessions(request: &Request) -> std::result::Result<Option<Vec<Vec<u8>>>, Response> {
    let Some(named) = request.query_var("sessions") else { return Ok(None) };
    let sessions: Option<Vec<Vec<u8>>> = named
        .split(',')
        .filter(|s| !s.is_empty())
        .map(|s| hex_decode(s).filter(|id| id.len() == SESSION_ID_SIZE))
        .collect();
    match sessions {
        Some(sessions) if sessions.len() <= MOST_SESSIONS => Ok(Some(sessions)),
        _ => Err(Response::json_error(400, "Invalid sessions")),
    }
}

/// `GET /groups/keys?sessions=<hex>,...`: the requester's own saved keys
/// of these sessions.
pub(crate) fn handle_saved_group_keys(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate_enrolled(state, request, "saved group keys") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let sessions = match asked_sessions(request) {
        Ok(Some(sessions)) => sessions,
        Ok(None) => return Response::json_error(400, "Missing sessions"),
        Err(r) => return r,
    };
    let found = {
        let store = crate::store::lock_store(&state.store);
        store.saved_group_keys(&requester, &sessions)
    };
    let Ok(found) = found else { return Response::json_error(500, "Store error") };
    let keys: Vec<_> = found
        .iter()
        .map(|(session, envelope)| json!({ "session_id": hex_encode(session), "envelope": hex_encode(envelope) }))
        .collect();
    Response::json(200, json!({ "keys": keys }).to_string())
}
