//! The film library, how far each member has watched, and playback tokens.

use rusqlite::params;
use prost::Message as _;

use crate::store::{blob_to_array, GOSSIP_SEEN_DIGEST_SIZE, PUBKEY_SIZE, Result, Store};
use crate::proto::{WatchLibraryItem, WatchProgress};

/// One row of the `watch_items` projection: the newest held
/// version of one Watch library item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchItemRecord {
    pub item_id: Vec<u8>,
    pub title: String,
    pub kind: String,
    pub show_title: String,
    pub season: u32,
    pub episode: u32,
    pub runtime_seconds: u64,
    pub media_blob_id: Vec<u8>,
    pub poster_blob_id: Vec<u8>,
    pub format: String,
    pub added_by_member_pubkey: Vec<u8>,
    pub added_by_device_pubkey: Vec<u8>,
    pub created_at: u64,
    pub updated_at: u64,
    pub deleted: bool,
    pub envelope_digest: [u8; GOSSIP_SEEN_DIGEST_SIZE],
    pub payload: Vec<u8>,
}

/// One row of the `watch_progress` projection: the newest
/// held version of one member's progress on one item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchProgressRecord {
    pub item_id: Vec<u8>,
    pub position_seconds: u64,
    pub watched: bool,
    pub updated_at: u64,
    pub actor_member_pubkey: Vec<u8>,
    pub actor_device_pubkey: Vec<u8>,
    pub envelope_digest: [u8; GOSSIP_SEEN_DIGEST_SIZE],
    pub payload: Vec<u8>,
}

/// One row of the `stream_tokens` table: a short-lived,
/// narrowly-scoped token authorizing `GET /blobs/:id` for one
/// blob without signed headers. Only SHA-256 of the 32-byte
/// token is stored, so a database leak does not leak usable
/// tokens. A token is issued by `POST /watch/stream-token`,
/// bound to one member and one blob, and dies at `expires_at`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamTokenRecord {
    /// SHA-256 of the 32-byte token (the lookup key).
    pub token_hash: [u8; 32],
    /// The member the token was issued to.
    pub member_pubkey: [u8; PUBKEY_SIZE],
    /// The single blob the token authorizes.
    pub blob_id: Vec<u8>,
    /// Token creation time (epoch seconds).
    pub created_at: u64,
    /// Token expiry (epoch seconds); lookups at or after
    /// this instant are refused.
    pub expires_at: u64,
}

impl Store {
    /// Store a newly issued stream token (the store half of
    /// `POST /watch/stream-token`). `token_hash` is SHA-256 of
    /// the 32-byte token; the token itself is never stored.
    pub fn stream_token_create(
        &self,
        token_hash: &[u8; 32],
        member_pubkey: &[u8; PUBKEY_SIZE],
        blob_id: &[u8],
        now: u64,
        expires_at: u64,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO stream_tokens (token_hash, member_pubkey, blob_id, created_at, expires_at) VALUES (?, ?, ?, ?, ?)",
            params![&token_hash[..], &member_pubkey[..], blob_id, now as i64, expires_at as i64],
        )?;
        Ok(())
    }

    /// The stream token recorded for a token hash, `Ok(None)`
    /// when unknown.
    pub fn stream_token_get(
        &self,
        token_hash: &[u8; 32],
    ) -> Result<Option<StreamTokenRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT token_hash, member_pubkey, blob_id, created_at, expires_at FROM stream_tokens WHERE token_hash = ?",
        )?;
        let mut rows = stmt.query(params![&token_hash[..]])?;
        match rows.next()? {
            Some(row) => Ok(Some(stream_token_from_row(row)?)),
            None => Ok(None),
        }
    }

    /// Delete one stream token (lazy sweep of an expired
    /// token on lookup). Returns whether a row changed.
    pub fn stream_token_delete(&self, token_hash: &[u8; 32]) -> Result<bool> {
        let changed = self.conn.execute(
            "DELETE FROM stream_tokens WHERE token_hash = ?",
            params![&token_hash[..]],
        )?;
        Ok(changed > 0)
    }

    pub fn watch_items_project_pending(&self) -> Result<usize> {
        self.project_new_envelopes(crate::watch::CONTENT_WATCH_LIBRARY_ITEM, "watch_items_meta", &|payload, digest| {
            let record = match WatchLibraryItem::decode(payload) { Ok(r) => r, Err(e) => { eprintln!("watch: projection skipped: {e}"); return Ok(false); } };
            self.watch_item_apply_version(&record, digest)
        })
    }

    pub fn watch_progress_project_pending(&self) -> Result<usize> {
        self.project_new_envelopes(crate::watch::CONTENT_WATCH_PROGRESS, "watch_progress_meta", &|payload, digest| {
            let record = match WatchProgress::decode(payload) { Ok(r) => r, Err(e) => { eprintln!("watch: projection skipped: {e}"); return Ok(false); } };
            self.watch_progress_apply_version(&record, digest)
        })
    }

    pub fn watch_item_apply_version(&self, record: &WatchLibraryItem, envelope_digest: &[u8; GOSSIP_SEEN_DIGEST_SIZE]) -> Result<bool> {
        if record.item_id.len() != 16 { return Ok(false); }
        if let Some(current) = self.watch_item_row(&record.item_id)? {
            if record.updated_at < current.updated_at { return Ok(false); }
            if record.updated_at == current.updated_at {
                if record.encode_to_vec() == current.payload { return Ok(false); }
                if envelope_digest[..] <= current.envelope_digest[..] { return Ok(false); }
            }
        }
        self.conn.execute(
            "INSERT INTO watch_items (item_id, title, kind, show_title, season, episode, runtime_seconds, media_blob_id, poster_blob_id, format, added_by_member_pubkey, added_by_device_pubkey, created_at, updated_at, deleted, envelope_digest, payload) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(item_id) DO UPDATE SET title=excluded.title, kind=excluded.kind, show_title=excluded.show_title, season=excluded.season, episode=excluded.episode, runtime_seconds=excluded.runtime_seconds, media_blob_id=excluded.media_blob_id, poster_blob_id=excluded.poster_blob_id, format=excluded.format, updated_at=excluded.updated_at, deleted=excluded.deleted, envelope_digest=excluded.envelope_digest, payload=excluded.payload",
            params![&record.item_id[..], record.title, record.kind, record.show_title, record.season as i64, record.episode as i64, record.runtime_seconds as i64, &record.media_blob_id[..], &record.poster_blob_id[..], record.format, &record.added_by_member_pubkey[..], &record.added_by_device_pubkey[..], record.created_at as i64, record.updated_at as i64, record.deleted as i64, &envelope_digest[..], record.encode_to_vec()],
        )?;
        Ok(true)
    }

    fn watch_item_row(&self, item_id: &[u8]) -> Result<Option<WatchItemRecord>> {
        let mut stmt = self.conn.prepare("SELECT item_id, title, kind, show_title, season, episode, runtime_seconds, media_blob_id, poster_blob_id, format, added_by_member_pubkey, added_by_device_pubkey, created_at, updated_at, deleted, envelope_digest, payload FROM watch_items WHERE item_id = ?")?;
        let mut rows = stmt.query(params![item_id])?;
        match rows.next()? { Some(row) => Ok(Some(watch_item_from_row(row)?)), None => Ok(None) }
    }

    pub fn watch_item_get(&self, item_id: &[u8]) -> Result<Option<WatchItemRecord>> {
        self.watch_items_project_pending()?;
        self.watch_item_row(item_id)
    }

    pub fn watch_items_list(&self, include_deleted: bool) -> Result<Vec<WatchItemRecord>> {
        self.watch_items_project_pending()?;
        let mut stmt = self.conn.prepare("SELECT item_id, title, kind, show_title, season, episode, runtime_seconds, media_blob_id, poster_blob_id, format, added_by_member_pubkey, added_by_device_pubkey, created_at, updated_at, deleted, envelope_digest, payload FROM watch_items WHERE (deleted = 0 OR ?) ORDER BY created_at ASC, item_id ASC")?;
        let rows = stmt.query_map(params![include_deleted as i64], watch_item_from_row)?;
        let mut out = Vec::new();
        for r in rows { out.push(r?); }
        Ok(out)
    }

    /// The live (non-tombstoned) item whose media or poster is `blob_id`.
    pub fn watch_item_by_blob(&self, blob_id: &[u8]) -> Result<Option<WatchItemRecord>> {
        Ok(self.watch_items_list(false)?.into_iter().find(|i| i.media_blob_id == blob_id || i.poster_blob_id == blob_id))
    }

    /// Resolve a live watch item by `item_id` bytes or, when
    /// `id` is 32 bytes, by media/poster blob id.
    pub fn watch_item_resolve(&self, id: &[u8]) -> Result<Option<WatchItemRecord>> {
        self.watch_items_project_pending()?;
        if let Some(row) = self.watch_item_row(id)? {
            if !row.deleted {
                return Ok(Some(row));
            }
            return Ok(None);
        }
        if id.len() == 32 {
            if let Some(row) = self.watch_item_by_blob(id)? {
                return Ok(Some(row));
            }
        }
        Ok(None)
    }

    pub fn watch_progress_apply_version(&self, record: &WatchProgress, envelope_digest: &[u8; GOSSIP_SEEN_DIGEST_SIZE]) -> Result<bool> {
        if record.item_id.len() != 16 || record.actor_member_pubkey.len() != PUBKEY_SIZE { return Ok(false); }
        if let Some(current) = self.watch_progress_row(&record.actor_member_pubkey, &record.item_id)? {
            if record.updated_at < current.updated_at { return Ok(false); }
            if record.updated_at == current.updated_at {
                if record.encode_to_vec() == current.payload { return Ok(false); }
                if envelope_digest[..] <= current.envelope_digest[..] { return Ok(false); }
            }
        }
        self.conn.execute(
            "INSERT INTO watch_progress (actor_member_pubkey, item_id, position_seconds, watched, updated_at, actor_device_pubkey, envelope_digest, payload) VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(actor_member_pubkey, item_id) DO UPDATE SET position_seconds=excluded.position_seconds, watched=excluded.watched, updated_at=excluded.updated_at, actor_device_pubkey=excluded.actor_device_pubkey, envelope_digest=excluded.envelope_digest, payload=excluded.payload",
            params![&record.actor_member_pubkey[..], &record.item_id[..], record.position_seconds as i64, record.watched as i64, record.updated_at as i64, &record.actor_device_pubkey[..], &envelope_digest[..], record.encode_to_vec()],
        )?;
        Ok(true)
    }

    fn watch_progress_row(&self, member: &[u8], item_id: &[u8]) -> Result<Option<WatchProgressRecord>> {
        let mut stmt = self.conn.prepare("SELECT actor_member_pubkey, item_id, position_seconds, watched, updated_at, actor_device_pubkey, envelope_digest, payload FROM watch_progress WHERE actor_member_pubkey = ? AND item_id = ?")?;
        let mut rows = stmt.query(params![member, item_id])?;
        match rows.next()? { Some(row) => Ok(Some(watch_progress_from_row(row)?)), None => Ok(None) }
    }

    pub fn watch_progress_get(&self, member: &[u8], item_id: &[u8]) -> Result<Option<WatchProgressRecord>> {
        self.watch_progress_project_pending()?;
        self.watch_progress_row(member, item_id)
    }

    /// Only `member`'s own progress rows, ordered by item id.
    pub fn watch_progress_for_member(&self, member: &[u8]) -> Result<Vec<WatchProgressRecord>> {
        self.watch_progress_project_pending()?;
        let mut stmt = self.conn.prepare("SELECT actor_member_pubkey, item_id, position_seconds, watched, updated_at, actor_device_pubkey, envelope_digest, payload FROM watch_progress WHERE actor_member_pubkey = ? ORDER BY item_id ASC")?;
        let rows = stmt.query_map(params![member], watch_progress_from_row)?;
        let mut out = Vec::new();
        for r in rows { out.push(r?); }
        Ok(out)
    }
}

fn stream_token_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<StreamTokenRecord> {
    let hash_blob: Vec<u8> = row.get(0)?;
    let member_blob: Vec<u8> = row.get(1)?;
    Ok(StreamTokenRecord {
        token_hash: blob_to_array(&hash_blob),
        member_pubkey: blob_to_array(&member_blob),
        blob_id: row.get(2)?,
        created_at: row.get::<_, i64>(3)? as u64,
        expires_at: row.get::<_, i64>(4)? as u64,
    })
}

fn watch_item_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<WatchItemRecord> {
    let digest_blob: Vec<u8> = row.get(15)?;
    let mut envelope_digest = [0u8; GOSSIP_SEEN_DIGEST_SIZE];
    if digest_blob.len() == GOSSIP_SEEN_DIGEST_SIZE { envelope_digest.copy_from_slice(&digest_blob); }
    Ok(WatchItemRecord {
        item_id: row.get(0)?, title: row.get(1)?, kind: row.get(2)?, show_title: row.get(3)?,
        season: row.get::<_, i64>(4)? as u32, episode: row.get::<_, i64>(5)? as u32,
        runtime_seconds: row.get::<_, i64>(6)? as u64, media_blob_id: row.get(7)?,
        poster_blob_id: row.get::<_, Option<Vec<u8>>>(8)?.unwrap_or_default(),
        format: row.get(9)?, added_by_member_pubkey: row.get(10)?,
        added_by_device_pubkey: row.get(11)?, created_at: row.get::<_, i64>(12)? as u64,
        updated_at: row.get::<_, i64>(13)? as u64, deleted: row.get::<_, i64>(14)? != 0,
        envelope_digest, payload: row.get(16)?,
    })
}

fn watch_progress_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<WatchProgressRecord> {
    let digest_blob: Vec<u8> = row.get(6)?;
    let mut envelope_digest = [0u8; GOSSIP_SEEN_DIGEST_SIZE];
    if digest_blob.len() == GOSSIP_SEEN_DIGEST_SIZE { envelope_digest.copy_from_slice(&digest_blob); }
    Ok(WatchProgressRecord {
        actor_member_pubkey: row.get(0)?, item_id: row.get(1)?,
        position_seconds: row.get::<_, i64>(2)? as u64, watched: row.get::<_, i64>(3)? != 0,
        updated_at: row.get::<_, i64>(4)? as u64, actor_device_pubkey: row.get(5)?,
        envelope_digest, payload: row.get(7)?,
    })
}
