//! What the living-room TV shows, who is on the couch, and what they say.

use rusqlite::params;
use prost::Message as _;

use crate::store::{GOSSIP_SEEN_DIGEST_SIZE, PUBKEY_SIZE, Result, Store};
use crate::proto::{CouchChat, CouchSeat, TvState};

/// One row of the `tv_state` projection: the single held
/// version of the living-room TV state (Watch Together).
/// Derived from `CONTENT_TV_STATE` envelopes; only the
/// newest version is ever held (single row).
#[derive(Debug, Clone, PartialEq)]
pub struct TvStateRecord {
    pub item_id: Vec<u8>,
    pub status: String,
    pub position_seconds: u64,
    pub playback_rate: f64,
    pub stamped_at: u64,
    pub remote_member_pubkey: Vec<u8>,
    pub remote_device_pubkey: Vec<u8>,
    pub session_id: Vec<u8>,
    pub updated_at: u64,
    pub actor_member_pubkey: Vec<u8>,
    pub actor_device_pubkey: Vec<u8>,
    pub envelope_digest: [u8; GOSSIP_SEEN_DIGEST_SIZE],
    pub payload: Vec<u8>,
}

/// One row of the `couch_seats` projection: the newest held
/// seat version of one member in one viewing session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CouchSeatRecord {
    pub session_id: Vec<u8>,
    pub seated: bool,
    pub updated_at: u64,
    pub actor_member_pubkey: Vec<u8>,
    pub actor_device_pubkey: Vec<u8>,
    pub envelope_digest: [u8; GOSSIP_SEEN_DIGEST_SIZE],
    pub payload: Vec<u8>,
}

/// One row of the `couch_chat` projection: one live chat
/// line during a viewing. Append-only; kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CouchChatRecord {
    pub session_id: Vec<u8>,
    pub message_id: Vec<u8>,
    pub kind: String,
    pub text: String,
    pub created_at: u64,
    pub actor_member_pubkey: Vec<u8>,
    pub actor_device_pubkey: Vec<u8>,
    pub envelope_digest: [u8; GOSSIP_SEEN_DIGEST_SIZE],
    pub payload: Vec<u8>,
}

impl Store {
    pub fn tv_state_project_pending(&self) -> Result<usize> {
        self.project_new_envelopes(crate::tv::CONTENT_TV_STATE, "tv_state_meta", &|payload, digest| {
            let record = match TvState::decode(payload) { Ok(r) => r, Err(e) => { eprintln!("tv: projection skipped: {e}"); return Ok(false); } };
            self.tv_state_apply_version(&record, digest)
        })
    }

    pub fn couch_seats_project_pending(&self) -> Result<usize> {
        self.project_new_envelopes(crate::tv::CONTENT_COUCH_SEAT, "couch_seats_meta", &|payload, digest| {
            let record = match CouchSeat::decode(payload) { Ok(r) => r, Err(e) => { eprintln!("tv: projection skipped: {e}"); return Ok(false); } };
            self.couch_seat_apply_version(&record, digest)
        })
    }

    pub fn couch_chat_project_pending(&self) -> Result<usize> {
        self.project_new_envelopes(crate::tv::CONTENT_COUCH_CHAT, "couch_chat_meta", &|payload, digest| {
            let record = match CouchChat::decode(payload) { Ok(r) => r, Err(e) => { eprintln!("tv: projection skipped: {e}"); return Ok(false); } };
            self.couch_chat_apply(&record, digest)
        })
    }

    pub fn tv_state_apply_version(&self, record: &TvState, envelope_digest: &[u8; GOSSIP_SEEN_DIGEST_SIZE]) -> Result<bool> {
        if let Some(current) = self.tv_state_row()? {
            if record.updated_at < current.updated_at { return Ok(false); }
            if record.updated_at == current.updated_at {
                if record.encode_to_vec() == current.payload { return Ok(false); }
                if envelope_digest[..] <= current.envelope_digest[..] { return Ok(false); }
            }
        }
        self.conn.execute(
            "INSERT INTO tv_state (id, item_id, status, position_seconds, playback_rate, stamped_at, remote_member_pubkey, remote_device_pubkey, session_id, updated_at, actor_member_pubkey, actor_device_pubkey, envelope_digest, payload) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET item_id=excluded.item_id, status=excluded.status, position_seconds=excluded.position_seconds, playback_rate=excluded.playback_rate, stamped_at=excluded.stamped_at, remote_member_pubkey=excluded.remote_member_pubkey, remote_device_pubkey=excluded.remote_device_pubkey, session_id=excluded.session_id, updated_at=excluded.updated_at, actor_member_pubkey=excluded.actor_member_pubkey, actor_device_pubkey=excluded.actor_device_pubkey, envelope_digest=excluded.envelope_digest, payload=excluded.payload",
            params![&record.item_id[..], record.status, record.position_seconds as i64, crate::tv::tv_playback_rate_effective(record.playback_rate), record.stamped_at as i64, &record.remote_member_pubkey[..], &record.remote_device_pubkey[..], &record.session_id[..], record.updated_at as i64, &record.actor_member_pubkey[..], &record.actor_device_pubkey[..], &envelope_digest[..], record.encode_to_vec()],
        )?;
        Ok(true)
    }

    fn tv_state_row(&self) -> Result<Option<TvStateRecord>> {
        let mut stmt = self.conn.prepare("SELECT item_id, status, position_seconds, playback_rate, stamped_at, remote_member_pubkey, remote_device_pubkey, session_id, updated_at, actor_member_pubkey, actor_device_pubkey, envelope_digest, payload FROM tv_state WHERE id = 1")?;
        let mut rows = stmt.query(params![])?;
        match rows.next()? { Some(row) => Ok(Some(tv_state_from_row(row)?)), None => Ok(None) }
    }

    /// The single held TV state (projection brought current
    /// first), `Ok(None)` when no state has ever been held.
    pub fn tv_state_get(&self) -> Result<Option<TvStateRecord>> {
        self.tv_state_project_pending()?;
        self.tv_state_row()
    }

    pub fn couch_seat_apply_version(&self, record: &CouchSeat, envelope_digest: &[u8; GOSSIP_SEEN_DIGEST_SIZE]) -> Result<bool> {
        if record.session_id.len() != crate::tv::ID_SIZE || record.actor_member_pubkey.len() != PUBKEY_SIZE { return Ok(false); }
        if let Some(current) = self.couch_seat_row(&record.actor_member_pubkey, &record.session_id)? {
            if record.updated_at < current.updated_at { return Ok(false); }
            if record.updated_at == current.updated_at {
                if record.encode_to_vec() == current.payload { return Ok(false); }
                if envelope_digest[..] <= current.envelope_digest[..] { return Ok(false); }
            }
        }
        self.conn.execute(
            "INSERT INTO couch_seats (actor_member_pubkey, session_id, seated, updated_at, actor_device_pubkey, envelope_digest, payload) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(actor_member_pubkey, session_id) DO UPDATE SET seated=excluded.seated, updated_at=excluded.updated_at, actor_device_pubkey=excluded.actor_device_pubkey, envelope_digest=excluded.envelope_digest, payload=excluded.payload",
            params![&record.actor_member_pubkey[..], &record.session_id[..], record.seated as i64, record.updated_at as i64, &record.actor_device_pubkey[..], &envelope_digest[..], record.encode_to_vec()],
        )?;
        Ok(true)
    }

    fn couch_seat_row(&self, member: &[u8], session_id: &[u8]) -> Result<Option<CouchSeatRecord>> {
        let mut stmt = self.conn.prepare("SELECT session_id, seated, updated_at, actor_member_pubkey, actor_device_pubkey, envelope_digest, payload FROM couch_seats WHERE actor_member_pubkey = ? AND session_id = ?")?;
        let mut rows = stmt.query(params![member, session_id])?;
        match rows.next()? { Some(row) => Ok(Some(couch_seat_from_row(row)?)), None => Ok(None) }
    }

    pub fn couch_seat_get(&self, member: &[u8], session_id: &[u8]) -> Result<Option<CouchSeatRecord>> {
        self.couch_seats_project_pending()?;
        self.couch_seat_row(member, session_id)
    }

    /// Currently seated members for `session_id`: newest
    /// record per member, only `seated = true`, and only
    /// seats with `updated_at` within the last
    /// [`crate::tv::COUCH_SEAT_FRESH_SECONDS`] of `now`
    /// (clients heartbeat; stale seats vanish). Ordered by
    /// member pubkey.
    pub fn couch_seats_current(&self, session_id: &[u8], now: u64) -> Result<Vec<CouchSeatRecord>> {
        self.couch_seats_project_pending()?;
        let cutoff = now.saturating_sub(crate::tv::COUCH_SEAT_FRESH_SECONDS);
        let mut stmt = self.conn.prepare("SELECT session_id, seated, updated_at, actor_member_pubkey, actor_device_pubkey, envelope_digest, payload FROM couch_seats WHERE session_id = ? AND seated = 1 AND updated_at >= ? ORDER BY actor_member_pubkey ASC")?;
        let rows = stmt.query_map(params![session_id, cutoff as i64], couch_seat_from_row)?;
        let mut out = Vec::new();
        for r in rows { out.push(r?); }
        Ok(out)
    }

    pub fn couch_chat_apply(&self, record: &CouchChat, envelope_digest: &[u8; GOSSIP_SEEN_DIGEST_SIZE]) -> Result<bool> {
        if record.session_id.len() != crate::tv::ID_SIZE || record.message_id.len() != crate::tv::ID_SIZE { return Ok(false); }
        let exists: bool = {
            let mut stmt = self.conn.prepare("SELECT 1 FROM couch_chat WHERE envelope_digest = ? LIMIT 1")?;
            let mut rows = stmt.query(params![&envelope_digest[..]])?;
            rows.next()?.is_some()
        };
        if exists { return Ok(false); }
        self.conn.execute(
            "INSERT INTO couch_chat (session_id, message_id, kind, text, created_at, actor_member_pubkey, actor_device_pubkey, envelope_digest, payload) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            params![&record.session_id[..], &record.message_id[..], record.kind, record.text, record.created_at as i64, &record.actor_member_pubkey[..], &record.actor_device_pubkey[..], &envelope_digest[..], record.encode_to_vec()],
        )?;
        Ok(true)
    }

    /// Chat lines for `session_id` with `created_at > since`,
    /// ordered by `created_at` then `message_id`. Lines for
    /// old sessions are kept (storage is tiny).
    pub fn couch_chat_list(&self, session_id: &[u8], since: u64) -> Result<Vec<CouchChatRecord>> {
        self.couch_chat_project_pending()?;
        let mut stmt = self.conn.prepare("SELECT session_id, message_id, kind, text, created_at, actor_member_pubkey, actor_device_pubkey, envelope_digest, payload FROM couch_chat WHERE session_id = ? AND created_at > ? ORDER BY created_at ASC, message_id ASC")?;
        let rows = stmt.query_map(params![session_id, since as i64], couch_chat_from_row)?;
        let mut out = Vec::new();
        for r in rows { out.push(r?); }
        Ok(out)
    }
}

fn tv_state_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<TvStateRecord> {
    let digest_blob: Vec<u8> = row.get(11)?;
    let mut envelope_digest = [0u8; GOSSIP_SEEN_DIGEST_SIZE];
    if digest_blob.len() == GOSSIP_SEEN_DIGEST_SIZE { envelope_digest.copy_from_slice(&digest_blob); }
    Ok(TvStateRecord {
        item_id: row.get::<_, Option<Vec<u8>>>(0)?.unwrap_or_default(), status: row.get(1)?,
        position_seconds: row.get::<_, i64>(2)? as u64,
        playback_rate: crate::tv::tv_playback_rate_effective(row.get::<_, f64>(3)?),
        stamped_at: row.get::<_, i64>(4)? as u64,
        remote_member_pubkey: row.get::<_, Option<Vec<u8>>>(5)?.unwrap_or_default(),
        remote_device_pubkey: row.get::<_, Option<Vec<u8>>>(6)?.unwrap_or_default(),
        session_id: row.get::<_, Option<Vec<u8>>>(7)?.unwrap_or_default(),
        updated_at: row.get::<_, i64>(8)? as u64,
        actor_member_pubkey: row.get::<_, Option<Vec<u8>>>(9)?.unwrap_or_default(),
        actor_device_pubkey: row.get::<_, Option<Vec<u8>>>(10)?.unwrap_or_default(),
        envelope_digest, payload: row.get(12)?,
    })
}

fn couch_seat_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<CouchSeatRecord> {
    let digest_blob: Vec<u8> = row.get(5)?;
    let mut envelope_digest = [0u8; GOSSIP_SEEN_DIGEST_SIZE];
    if digest_blob.len() == GOSSIP_SEEN_DIGEST_SIZE { envelope_digest.copy_from_slice(&digest_blob); }
    Ok(CouchSeatRecord {
        session_id: row.get(0)?, seated: row.get::<_, i64>(1)? != 0,
        updated_at: row.get::<_, i64>(2)? as u64, actor_member_pubkey: row.get(3)?,
        actor_device_pubkey: row.get(4)?, envelope_digest, payload: row.get(6)?,
    })
}

fn couch_chat_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<CouchChatRecord> {
    let digest_blob: Vec<u8> = row.get(7)?;
    let mut envelope_digest = [0u8; GOSSIP_SEEN_DIGEST_SIZE];
    if digest_blob.len() == GOSSIP_SEEN_DIGEST_SIZE { envelope_digest.copy_from_slice(&digest_blob); }
    Ok(CouchChatRecord {
        session_id: row.get(0)?, message_id: row.get(1)?, kind: row.get(2)?, text: row.get(3)?,
        created_at: row.get::<_, i64>(4)? as u64, actor_member_pubkey: row.get(5)?,
        actor_device_pubkey: row.get(6)?, envelope_digest, payload: row.get(8)?,
    })
}
