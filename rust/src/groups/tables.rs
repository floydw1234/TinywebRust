//! Groups, and the key sessions each has used up.

use rusqlite::params;

use crate::store::{PUBKEY_SIZE, Result, Store};

/// One row of the `groups` table (Phase C1): a named group
/// conversation. Membership itself lives in
/// `conversation_members` (Phase B4); this record carries the
/// group's name and creator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupRecord {
    /// The conversation id (16 bytes, `sessions::GROUP_ID_SIZE`).
    pub group_id: Vec<u8>,
    /// Display name chosen at creation.
    pub name: String,
    /// The member who created the group.
    pub creator_pubkey: [u8; PUBKEY_SIZE],
    /// Creation time (epoch seconds).
    pub created_at: u64,
    /// When the group was archived (its creator was removed),
    /// if ever. Archived groups stay in the store; their rows
    /// and history are never deleted.
    pub archived_at: Option<u64>,
    /// Whether this is the dataset's bulletin: the one group
    /// conversation that belongs to the dataset itself (the
    /// family's Living Room chat, the neighborhood's Bulletin
    /// Board). The box is its only membership writer; see
    /// [`Store::group_bulletin_get`].
    pub is_bulletin: bool,
}

impl Store {
    /// Archive every group created by `member`: flag the row
    /// (`archived_at`), never delete it or its history.
    pub fn groups_archive_for_creator(
        &self,
        member_pubkey: &[u8; PUBKEY_SIZE],
        now: u64,
    ) -> Result<usize> {
        let changed = self.conn.execute(
            "UPDATE groups SET archived_at=? WHERE creator_pubkey=? AND archived_at IS NULL AND is_bulletin = 0",
            params![now as i64, &member_pubkey[..]],
        )?;
        Ok(changed)
    }

    /// Add a member to a conversation's member list (the
    /// membership the share distribution helper consults).
    pub fn conversation_member_add(
        &self,
        group_id: &[u8],
        member_pubkey: &[u8; PUBKEY_SIZE],
        now: u64,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO conversation_members (group_id, member_pubkey, joined_at) VALUES (?, ?, ?) ON CONFLICT(group_id, member_pubkey) DO NOTHING",
            params![group_id, &member_pubkey[..], now as i64],
        )?;
        Ok(())
    }

    /// Remove a member from a conversation. Returns whether
    /// a row was removed.
    pub fn conversation_member_remove(
        &self,
        group_id: &[u8],
        member_pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<bool> {
        let changed = self.conn.execute(
            "DELETE FROM conversation_members WHERE group_id = ? AND member_pubkey = ?",
            params![group_id, &member_pubkey[..]],
        )?;
        Ok(changed > 0)
    }

    /// A conversation's members, in join order.
    pub fn conversation_members(
        &self,
        group_id: &[u8],
    ) -> Result<Vec<[u8; PUBKEY_SIZE]>> {
        let mut stmt = self.conn.prepare(
            "SELECT member_pubkey FROM conversation_members WHERE group_id = ? ORDER BY joined_at ASC, member_pubkey ASC",
        )?;
        let rows = stmt.query_map(params![group_id], |row| row.get::<_, Vec<u8>>(0))?;
        let mut out = Vec::new();
        for r in rows {
            let v = r?;
            if v.len() == PUBKEY_SIZE {
                let mut key = [0u8; PUBKEY_SIZE];
                key.copy_from_slice(&v);
                out.push(key);
            }
        }
        Ok(out)
    }

    /// Record a new group. Membership rows are written
    /// separately via [`Store::conversation_member_add`].
    pub fn group_create(
        &self,
        group_id: &[u8],
        name: &str,
        creator_pubkey: &[u8; PUBKEY_SIZE],
        now: u64,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO groups (group_id, name, creator_pubkey, created_at) VALUES (?, ?, ?, ?)",
            params![group_id, name, &creator_pubkey[..], now as i64],
        )?;
        Ok(())
    }

    /// One group record, `Ok(None)` when the id is unknown.
    pub fn group_get(&self, group_id: &[u8]) -> Result<Option<GroupRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT group_id, name, creator_pubkey, created_at, archived_at, is_bulletin FROM groups WHERE group_id = ?",
        )?;
        let mut rows = stmt.query(params![group_id])?;
        match rows.next()? {
            Some(row) => Ok(Some(group_from_row(row)?)),
            None => Ok(None),
        }
    }

    /// The dataset's bulletin group, `Ok(None)` until the box
    /// has created it. One per dataset (unique index).
    pub fn group_bulletin_get(&self) -> Result<Option<GroupRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT group_id, name, creator_pubkey, created_at, archived_at, is_bulletin FROM groups WHERE is_bulletin = 1",
        )?;
        let mut rows = stmt.query([])?;
        match rows.next()? {
            Some(row) => Ok(Some(group_from_row(row)?)),
            None => Ok(None),
        }
    }

    /// Record the dataset's bulletin group. Only the box calls
    /// this (`api::reconcile_dataset_bulletin`); a second
    /// bulletin is refused by the unique index.
    pub fn group_create_bulletin(
        &self,
        group_id: &[u8],
        name: &str,
        creator_pubkey: &[u8; PUBKEY_SIZE],
        now: u64,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO groups (group_id, name, creator_pubkey, created_at, is_bulletin) VALUES (?, ?, ?, ?, 1)",
            params![group_id, name, &creator_pubkey[..], now as i64],
        )?;
        Ok(())
    }

    /// Give the dataset's bulletin the name the box now uses for
    /// it. Only the name changes: the group id, its members and its
    /// messages stay as they are.
    pub fn group_bulletin_rename(&self, name: &str) -> Result<()> {
        self.conn.execute("UPDATE groups SET name = ? WHERE is_bulletin = 1", params![name])?;
        Ok(())
    }

    /// All groups a member belongs to, oldest first.
    pub fn groups_for_member(
        &self,
        member_pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<Vec<GroupRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT g.group_id, g.name, g.creator_pubkey, g.created_at, g.archived_at, g.is_bulletin FROM groups g JOIN conversation_members cm ON cm.group_id = g.group_id WHERE cm.member_pubkey = ? ORDER BY g.created_at ASC, g.group_id ASC",
        )?;
        let rows = stmt.query_map(params![&member_pubkey[..]], group_from_row)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// The (member, device) pairs that currently hold sender
    /// ("own") session state for a group — the existing senders
    /// a membership change forces to rotate.
    pub fn group_own_senders(
        &self,
        group_id: &[u8],
    ) -> Result<Vec<([u8; PUBKEY_SIZE], [u8; PUBKEY_SIZE])>> {
        let mut stmt = self.conn.prepare(
            "SELECT DISTINCT sender_member_pubkey, sender_device_pubkey FROM sessions WHERE group_id = ? AND direction = 'own' ORDER BY sender_member_pubkey ASC, sender_device_pubkey ASC",
        )?;
        let rows = stmt.query_map(params![group_id], |row| {
            Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
        })?;
        let mut out = Vec::new();
        for r in rows {
            let (member, device) = r?;
            if member.len() == PUBKEY_SIZE && device.len() == PUBKEY_SIZE {
                let mut m = [0u8; PUBKEY_SIZE];
                m.copy_from_slice(&member);
                let mut d = [0u8; PUBKEY_SIZE];
                d.copy_from_slice(&device);
                out.push((m, d));
            }
        }
        Ok(out)
    }

    /// Retire every sender session the store knows for a group
    /// (the rotation trigger a membership change fires, Phase
    /// C1): the session ids are recorded in
    /// `group_retired_sessions` — the submit path refuses
    /// further messages under them — and the senders' local
    /// "own" ratchet rows are deleted, so a sender sharing this
    /// store cannot encrypt under a retired session either and
    /// must start a fresh one (whose distribution is computed
    /// from the new membership). Recipients' "received" rows
    /// are untouched: history stays readable by those who held
    /// it, exactly as DESIGN.md §9 prescribes. Returns the
    /// session ids retired by this call (already-retired ids
    /// are not returned again).
    pub fn group_retire_sessions(
        &self,
        group_id: &[u8],
        now: u64,
    ) -> Result<Vec<Vec<u8>>> {
        let mut stmt = self.conn.prepare(
            "SELECT session_id FROM sessions WHERE group_id = ?
             UNION SELECT session_id FROM group_key_shares WHERE group_id = ?
             UNION SELECT ms.session_id FROM message_sessions ms JOIN user_messages m ON m.id = ms.message_id WHERE m.group_id = ?",
        )?;
        let rows = stmt.query_map(params![group_id, group_id, group_id], |row| {
            row.get::<_, Vec<u8>>(0)
        })?;
        let mut known: Vec<Vec<u8>> = Vec::new();
        for r in rows {
            known.push(r?);
        }
        let mut retired = Vec::new();
        for session_id in &known {
            let changed = self.conn.execute(
                "INSERT OR IGNORE INTO group_retired_sessions (session_id, group_id, retired_at) VALUES (?, ?, ?)",
                params![&session_id[..], group_id, now as i64],
            )?;
            if changed > 0 {
                retired.push(session_id.clone());
            }
        }
        self.conn.execute(
            "DELETE FROM sessions WHERE group_id = ? AND direction = 'own'",
            params![group_id],
        )?;
        Ok(retired)
    }

    /// Whether a session id has been retired by a group
    /// membership change (the submit path's rotation check).
    pub fn group_session_is_retired(&self, session_id: &[u8]) -> Result<bool> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM group_retired_sessions WHERE session_id = ?",
            params![session_id],
            |row| row.get(0),
        )?;
        Ok(count > 0)
    }
}

fn group_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<GroupRecord> {
    let creator_blob: Vec<u8> = row.get(2)?;
    let mut creator_pubkey = [0u8; PUBKEY_SIZE];
    if creator_blob.len() == PUBKEY_SIZE {
        creator_pubkey.copy_from_slice(&creator_blob);
    }
    let archived_at: Option<i64> = row.get(4).unwrap_or(None);
    Ok(GroupRecord {
        group_id: row.get(0)?,
        name: row.get(1)?,
        creator_pubkey,
        created_at: row.get::<_, i64>(3)? as u64,
        archived_at: archived_at.map(|v| v as u64),
        is_bulletin: row.get::<_, i64>(5)? != 0,
    })
}
