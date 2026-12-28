//! Sender sessions, and the keys shared for them.

use rusqlite::params;

use crate::store::{PUBKEY_SIZE, Result, Store};

/// One share of a sender session that went through this box.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShareReach {
    pub sender_device: [u8; PUBKEY_SIZE],
    /// A key-holder box's reader is named as both member and device.
    pub recipient_member: [u8; PUBKEY_SIZE],
    pub recipient_device: [u8; PUBKEY_SIZE],
}

/// One row of the `sessions` table (Phase B4, DESIGN.md §9):
/// one device's ratchet state for one sender session. The row
/// is keyed by (session, owning device) because every device
/// keeps its own copy of the state: the sender's device holds
/// the `own` row it encrypts with, and every recipient device
/// holds a `received` row it decrypts with. `chain_key` is the
/// current hash-ratchet chain key (the session root key before
/// the first message); it only ever moves forward.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionRecord {
    /// 16-byte session identifier.
    pub session_id: Vec<u8>,
    /// The device whose local state this row is.
    pub owner_device_pubkey: [u8; PUBKEY_SIZE],
    /// 16-byte conversation (group) identifier.
    pub group_id: Vec<u8>,
    /// The member who sends in this session.
    pub sender_member_pubkey: [u8; PUBKEY_SIZE],
    /// The device of that member which sends in this session.
    pub sender_device_pubkey: [u8; PUBKEY_SIZE],
    /// `own` (we send) or `received` (we read).
    pub direction: String,
    /// Current ratchet chain key (32 bytes).
    pub chain_key: Vec<u8>,
    /// Index of the next message under the current chain key.
    pub next_index: u64,
    /// Row creation time (epoch seconds).
    pub created_at: u64,
    /// Last state advance (epoch seconds).
    pub updated_at: u64,
}

impl Store {
    /// Insert or replace one device's ratchet state for a
    /// session. Saving is how a session is created (with
    /// `next_index` 0 and the root key as `chain_key`) and how
    /// every advance is persisted.
    #[allow(clippy::too_many_arguments)]
    pub fn session_save(
        &self,
        session_id: &[u8],
        owner_device_pubkey: &[u8; PUBKEY_SIZE],
        group_id: &[u8],
        sender_member_pubkey: &[u8; PUBKEY_SIZE],
        sender_device_pubkey: &[u8; PUBKEY_SIZE],
        direction: &str,
        chain_key: &[u8],
        next_index: u64,
        now: u64,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO sessions (session_id, owner_device_pubkey, group_id, sender_member_pubkey, sender_device_pubkey, direction, chain_key, next_index, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(session_id, owner_device_pubkey) DO UPDATE SET chain_key = excluded.chain_key, next_index = excluded.next_index, updated_at = excluded.updated_at",
            params![
                session_id,
                &owner_device_pubkey[..],
                group_id,
                &sender_member_pubkey[..],
                &sender_device_pubkey[..],
                direction,
                chain_key,
                next_index as i64,
                now as i64,
                now as i64
            ],
        )?;
        Ok(())
    }

    /// One device's ratchet state for a session, `Ok(None)`
    /// when this device holds no state for it (it never
    /// received a share, or the session is not its own).
    pub fn session_get(
        &self,
        session_id: &[u8],
        owner_device_pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<Option<SessionRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT session_id, owner_device_pubkey, group_id, sender_member_pubkey, sender_device_pubkey, direction, chain_key, next_index, created_at, updated_at FROM sessions WHERE session_id = ? AND owner_device_pubkey = ?",
        )?;
        let mut rows = stmt.query(params![session_id, &owner_device_pubkey[..]])?;
        match rows.next()? {
            Some(row) => Ok(Some(session_from_row(row)?)),
            None => Ok(None),
        }
    }

    /// Whether any device holds ratchet state for this
    /// session (any row for the session id, any owner).
    pub fn session_exists(&self, session_id: &[u8]) -> Result<bool> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM sessions WHERE session_id = ?",
            params![session_id],
            |row| row.get(0),
        )?;
        Ok(count > 0)
    }

    /// Advance a stored session's ratchet state after a
    /// message was encrypted or decrypted under it. Returns
    /// whether a row was updated.
    pub fn session_update_state(
        &self,
        session_id: &[u8],
        owner_device_pubkey: &[u8; PUBKEY_SIZE],
        chain_key: &[u8],
        next_index: u64,
        now: u64,
    ) -> Result<bool> {
        let changed = self.conn.execute(
            "UPDATE sessions SET chain_key = ?, next_index = ?, updated_at = ? WHERE session_id = ? AND owner_device_pubkey = ?",
            params![
                chain_key,
                next_index as i64,
                now as i64,
                session_id,
                &owner_device_pubkey[..]
            ],
        )?;
        Ok(changed > 0)
    }

    /// Cache the derived message key for an index the
    /// receiver ratchet skipped over, so the message can
    /// still be decrypted when it arrives out of order.
    pub fn session_skipped_key_put(
        &self,
        session_id: &[u8],
        owner_device_pubkey: &[u8; PUBKEY_SIZE],
        message_index: u64,
        message_key: &[u8],
    ) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO session_skipped_keys (session_id, owner_device_pubkey, message_index, message_key) VALUES (?, ?, ?, ?)",
            params![
                session_id,
                &owner_device_pubkey[..],
                message_index as i64,
                message_key
            ],
        )?;
        Ok(())
    }

    /// A cached skipped message key, `Ok(None)` when the
    /// index was never skipped (or was already consumed).
    pub fn session_skipped_key_get(
        &self,
        session_id: &[u8],
        owner_device_pubkey: &[u8; PUBKEY_SIZE],
        message_index: u64,
    ) -> Result<Option<Vec<u8>>> {
        let mut stmt = self.conn.prepare(
            "SELECT message_key FROM session_skipped_keys WHERE session_id = ? AND owner_device_pubkey = ? AND message_index = ?",
        )?;
        let mut rows = stmt.query(params![
            session_id,
            &owner_device_pubkey[..],
            message_index as i64
        ])?;
        match rows.next()? {
            Some(row) => Ok(Some(row.get(0)?)),
            None => Ok(None),
        }
    }

    /// Drop a cached skipped key (after it was used, so a
    /// replayed message cannot be decrypted twice).
    pub fn session_skipped_key_remove(
        &self,
        session_id: &[u8],
        owner_device_pubkey: &[u8; PUBKEY_SIZE],
        message_index: u64,
    ) -> Result<()> {
        self.conn.execute(
            "DELETE FROM session_skipped_keys WHERE session_id = ? AND owner_device_pubkey = ? AND message_index = ?",
            params![
                session_id,
                &owner_device_pubkey[..],
                message_index as i64
            ],
        )?;
        Ok(())
    }

    /// How many skipped keys are cached for one device's
    /// session state.
    pub fn session_skipped_key_count(
        &self,
        session_id: &[u8],
        owner_device_pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<u64> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM session_skipped_keys WHERE session_id = ? AND owner_device_pubkey = ?",
            params![session_id, &owner_device_pubkey[..]],
            |row| row.get(0),
        )?;
        Ok(count as u64)
    }

    /// Record a group key share envelope in the audit table
    /// (who shared which session to which device, and the
    /// exact envelope bytes). Called when a share is built
    /// (sender side) and when one is accepted (recipient
    /// side).
    #[allow(clippy::too_many_arguments)]
    pub fn share_record_insert(
        &self,
        session_id: &[u8],
        group_id: &[u8],
        sender_member_pubkey: &[u8; PUBKEY_SIZE],
        sender_device_pubkey: &[u8; PUBKEY_SIZE],
        recipient_member_pubkey: &[u8; PUBKEY_SIZE],
        recipient_device_pubkey: &[u8; PUBKEY_SIZE],
        envelope_bytes: &[u8],
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO group_key_shares (session_id, group_id, sender_member_pubkey, sender_device_pubkey, recipient_member_pubkey, recipient_device_pubkey, envelope) VALUES (?, ?, ?, ?, ?, ?, ?)",
            params![
                session_id,
                group_id,
                &sender_member_pubkey[..],
                &sender_device_pubkey[..],
                &recipient_member_pubkey[..],
                &recipient_device_pubkey[..],
                envelope_bytes
            ],
        )?;
        Ok(())
    }

    /// Where one session's shares went through this box, from the
    /// share log. Empty when none of its shares came through here.
    pub fn session_share_reach(
        &self,
        session_id: &[u8],
    ) -> Result<Vec<ShareReach>> {
        let mut stmt = self.conn.prepare(
            "SELECT sender_device_pubkey, recipient_member_pubkey, recipient_device_pubkey FROM group_key_shares WHERE session_id = ?",
        )?;
        let rows = stmt.query_map(params![session_id], |row| {
            Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?, row.get::<_, Vec<u8>>(2)?))
        })?;
        let mut out = Vec::new();
        for r in rows {
            let (sender, member, device) = r?;
            if let (Ok(sender_device), Ok(recipient_member), Ok(recipient_device)) =
                (sender.try_into(), member.try_into(), device.try_into())
            {
                out.push(ShareReach { sender_device, recipient_member, recipient_device });
            }
        }
        Ok(out)
    }

    /// All recorded share envelopes for one session, oldest
    /// first, as serialized `Envelope` bytes.
    pub fn shares_for_session(&self, session_id: &[u8]) -> Result<Vec<Vec<u8>>> {
        let mut stmt = self
            .conn
            .prepare("SELECT envelope FROM group_key_shares WHERE session_id = ? ORDER BY id ASC")?;
        let rows = stmt.query_map(params![session_id], |row| row.get::<_, Vec<u8>>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }
}

fn session_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<SessionRecord> {
    fn key32(blob: Vec<u8>) -> [u8; PUBKEY_SIZE] {
        let mut key = [0u8; PUBKEY_SIZE];
        if blob.len() == PUBKEY_SIZE {
            key.copy_from_slice(&blob);
        }
        key
    }
    Ok(SessionRecord {
        session_id: row.get(0)?,
        owner_device_pubkey: key32(row.get(1)?),
        group_id: row.get(2)?,
        sender_member_pubkey: key32(row.get(3)?),
        sender_device_pubkey: key32(row.get(4)?),
        direction: row.get(5)?,
        chain_key: row.get(6)?,
        next_index: row.get::<_, i64>(7)? as u64,
        created_at: row.get::<_, i64>(8)? as u64,
        updated_at: row.get::<_, i64>(9)? as u64,
    })
}
