//! The games held by a dataset: records and match chat, read from the
//! envelopes that carry them.

use prost::Message as _;
use rusqlite::params;

use crate::proto::{GameChat, GameRecord};
use crate::store::{Result, Store, GOSSIP_SEEN_DIGEST_SIZE, PUBKEY_SIZE};

/// One row of the `game_records` projection: one entry in
/// one game's signed chain. Append-only; the board state is
/// the chain replayed in seq order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GameRecordRow {
    pub game_id: Vec<u8>,
    pub seq: u64,
    pub kind: String,
    pub game_kind: String,
    pub actor_member_pubkey: Vec<u8>,
    pub actor_device_pubkey: Vec<u8>,
    pub players: Vec<Vec<u8>>,
    pub payload: Vec<u8>,
    pub created_at: u64,
    pub envelope_digest: [u8; GOSSIP_SEEN_DIGEST_SIZE],
    pub payload_bytes: Vec<u8>,
}

/// One row of the `game_chats` projection: one match-chat
/// line scoped to a game. Append-only; kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GameChatRow {
    pub game_id: Vec<u8>,
    pub chat_id: Vec<u8>,
    pub text: String,
    pub created_at: u64,
    pub actor_member_pubkey: Vec<u8>,
    pub actor_device_pubkey: Vec<u8>,
    pub envelope_digest: [u8; GOSSIP_SEEN_DIGEST_SIZE],
    pub payload: Vec<u8>,
}

impl Store {
    pub fn game_records_project_pending(&self) -> Result<usize> {
        self.project_new_envelopes(super::CONTENT_GAME_RECORD, "game_records_meta", &|payload, digest| {
            let record = match GameRecord::decode(payload) { Ok(r) => r, Err(e) => { eprintln!("games: projection skipped: {e}"); return Ok(false); } };
            self.game_record_apply(&record, digest)
        })
    }

    pub fn game_chats_project_pending(&self) -> Result<usize> {
        self.project_new_envelopes(super::CONTENT_GAME_CHAT, "game_chats_meta", &|payload, digest| {
            let record = match GameChat::decode(payload) { Ok(r) => r, Err(e) => { eprintln!("games: projection skipped: {e}"); return Ok(false); } };
            self.game_chat_apply(&record, digest)
        })
    }

    pub fn game_record_apply(&self, record: &GameRecord, envelope_digest: &[u8; GOSSIP_SEEN_DIGEST_SIZE]) -> Result<bool> {
        if record.game_id.len() != super::GAME_ID_SIZE { return Ok(false); }
        if record.players.iter().any(|p| p.len() != PUBKEY_SIZE) { return Ok(false); }
        let exists: bool = {
            let mut stmt = self.conn.prepare("SELECT 1 FROM game_records WHERE envelope_digest = ? LIMIT 1")?;
            let mut rows = stmt.query(params![&envelope_digest[..]])?;
            rows.next()?.is_some()
        };
        if exists { return Ok(false); }
        let mut players_blob = Vec::with_capacity(record.players.len() * PUBKEY_SIZE);
        for p in &record.players { players_blob.extend_from_slice(p); }
        self.conn.execute(
            "INSERT INTO game_records (game_id, seq, kind, game_kind, actor_member_pubkey, actor_device_pubkey, players, payload, created_at, envelope_digest, payload_bytes) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            params![&record.game_id[..], record.seq as i64, record.kind, record.game_kind, &record.actor_member_pubkey[..], &record.actor_device_pubkey[..], &players_blob[..], &record.payload[..], record.created_at as i64, &envelope_digest[..], record.encode_to_vec()],
        )?;
        Ok(true)
    }

    pub fn game_chat_apply(&self, record: &GameChat, envelope_digest: &[u8; GOSSIP_SEEN_DIGEST_SIZE]) -> Result<bool> {
        if record.game_id.len() != super::GAME_ID_SIZE || record.chat_id.len() != super::CHAT_ID_SIZE { return Ok(false); }
        let exists: bool = {
            let mut stmt = self.conn.prepare("SELECT 1 FROM game_chats WHERE envelope_digest = ? LIMIT 1")?;
            let mut rows = stmt.query(params![&envelope_digest[..]])?;
            rows.next()?.is_some()
        };
        if exists { return Ok(false); }
        self.conn.execute(
            "INSERT INTO game_chats (game_id, chat_id, text, created_at, actor_member_pubkey, actor_device_pubkey, envelope_digest, payload) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            params![&record.game_id[..], &record.chat_id[..], record.text, record.created_at as i64, &record.actor_member_pubkey[..], &record.actor_device_pubkey[..], &envelope_digest[..], record.encode_to_vec()],
        )?;
        Ok(true)
    }

    /// Every game record held, grouped by game and ordered
    /// by seq — the tables in the game room. Games are the
    /// family's business: any member may read the whole set.
    pub fn game_records_all(&self) -> Result<Vec<GameRecordRow>> {
        self.game_records_project_pending()?;
        let mut stmt = self.conn.prepare(
            "SELECT game_id, seq, kind, game_kind, actor_member_pubkey, actor_device_pubkey, players, payload, created_at, envelope_digest, payload_bytes FROM game_records ORDER BY game_id ASC, seq ASC",
        )?;
        let rows = stmt.query_map(params![], game_record_from_row)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// The setout row of one game, if the game is set out.
    pub fn game_setout(&self, game_id: &[u8]) -> Result<Option<GameRecordRow>> {
        self.game_records_project_pending()?;
        let mut stmt = self.conn.prepare(
            "SELECT game_id, seq, kind, game_kind, actor_member_pubkey, actor_device_pubkey, players, payload, created_at, envelope_digest, payload_bytes FROM game_records WHERE game_id = ? AND seq = 0",
        )?;
        let mut rows = stmt.query(params![game_id])?;
        match rows.next()? {
            Some(row) => Ok(Some(game_record_from_row(row)?)),
            None => Ok(None),
        }
    }

    /// How many records the chain for `game_id` currently
    /// holds — the next record's seq.
    pub fn game_chain_len(&self, game_id: &[u8]) -> Result<u64> {
        self.game_records_project_pending()?;
        let mut stmt = self.conn.prepare("SELECT COUNT(*) FROM game_records WHERE game_id = ?")?;
        let mut rows = stmt.query(params![game_id])?;
        match rows.next()? {
            Some(row) => Ok(row.get::<_, i64>(0)? as u64),
            None => Ok(0),
        }
    }

    /// Chat lines for one game with `created_at > since`,
    /// oldest first.
    pub fn game_chats_for_game(&self, game_id: &[u8], since: u64) -> Result<Vec<GameChatRow>> {
        self.game_chats_project_pending()?;
        let mut stmt = self.conn.prepare(
            "SELECT game_id, chat_id, text, created_at, actor_member_pubkey, actor_device_pubkey, envelope_digest, payload FROM game_chats WHERE game_id = ? AND created_at > ? ORDER BY created_at ASC, chat_id ASC",
        )?;
        let rows = stmt.query_map(params![game_id, since as i64], game_chat_from_row)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }
}

fn game_record_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<GameRecordRow> {
    let digest_blob: Vec<u8> = row.get(9)?;
    let mut envelope_digest = [0u8; GOSSIP_SEEN_DIGEST_SIZE];
    if digest_blob.len() == GOSSIP_SEEN_DIGEST_SIZE { envelope_digest.copy_from_slice(&digest_blob); }
    let players_blob: Vec<u8> = row.get(6)?;
    let players = players_blob.chunks_exact(PUBKEY_SIZE).map(|c| c.to_vec()).collect();
    Ok(GameRecordRow {
        game_id: row.get(0)?, seq: row.get::<_, i64>(1)? as u64, kind: row.get(2)?, game_kind: row.get(3)?,
        actor_member_pubkey: row.get(4)?, actor_device_pubkey: row.get(5)?, players,
        payload: row.get(7)?, created_at: row.get::<_, i64>(8)? as u64, envelope_digest, payload_bytes: row.get(10)?,
    })
}

fn game_chat_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<GameChatRow> {
    let digest_blob: Vec<u8> = row.get(6)?;
    let mut envelope_digest = [0u8; GOSSIP_SEEN_DIGEST_SIZE];
    if digest_blob.len() == GOSSIP_SEEN_DIGEST_SIZE { envelope_digest.copy_from_slice(&digest_blob); }
    Ok(GameChatRow {
        game_id: row.get(0)?, chat_id: row.get(1)?, text: row.get(2)?,
        created_at: row.get::<_, i64>(3)? as u64, actor_member_pubkey: row.get(4)?,
        actor_device_pubkey: row.get(5)?, envelope_digest, payload: row.get(7)?,
    })
}
