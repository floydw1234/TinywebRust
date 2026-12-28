//! The switch, the messages a parent may read, and what the scanner flagged.

use rusqlite::params;

use crate::store::{
    GOSSIP_SEEN_DIGEST_SIZE, location_store_compute_digest_envelope, PUBKEY_SIZE, Result, Store,
};
use crate::proto::{Message, MessageRecipientKeyWrap};
use crate::messages::tables::{RawMessageRow, IS_DIRECT};

/// One conversation of a monitored kid (Brief S4): metadata
/// only — membership and message headers, never a body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MonitoringConversation {
    pub group_id: Vec<u8>,
    /// `"dm"` (one counterparty, no `groups` row) or `"group"`.
    pub kind: String,
    /// Every other member of the conversation.
    pub counterparties: Vec<[u8; PUBKEY_SIZE]>,
    /// Newest message timestamp in the conversation (unix secs, 0 if none).
    pub last_activity: u64,
    pub message_count: u64,
}

/// One person a monitored kid writes with one on one: metadata only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MonitoringDirectChat {
    pub with: [u8; PUBKEY_SIZE],
    /// Newest message timestamp (unix secs).
    pub last_activity: u64,
    pub message_count: u64,
}

/// One stored message record for the monitoring thread/recent
/// reads (Brief S4): the `user_messages` row id plus the
/// message exactly as stored (ciphertext + keywraps).
#[derive(Debug, Clone, PartialEq)]
pub struct MonitoringMessageRecord {
    pub id: i64,
    pub message: Message,
    /// The key copies sealed for its readers, if it is one on one.
    pub copies: Vec<MessageRecipientKeyWrap>,
}

/// A `flag_id` / `message_id` value from `monitoring_flags`,
/// kept in its stored form so S3-written rows read back
/// whether they stored an integer id, bytes, or text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MonitoringFlagRef {
    Integer(i64),
    Bytes(Vec<u8>),
    Text(String),
}

/// One row of `monitoring_flags` (Brief S3/S4, content type 183).
#[derive(Debug, Clone, PartialEq)]
pub struct MonitoringFlag {
    pub flag_id: Option<MonitoringFlagRef>,
    pub child_member: Vec<u8>,
    pub group_id: Option<Vec<u8>>,
    pub message_id: Option<MonitoringFlagRef>,
    pub sender_member: Option<Vec<u8>>,
    pub category: String,
    pub score: f64,
    pub created_at: u64,
}

/// One row of the `monitoring_flags` table (Brief S3): one flag
/// minted by a key-holder box's auto-scan. Derived from
/// `CONTENT_MONITORING_FLAG` envelopes in `gossip_envelopes`
/// (the source of truth) and rebuildable at any time via
/// [`Store::monitoring_flags_project_pending`]. Carries no
/// message content — only the flag record fields.
#[derive(Debug, Clone, PartialEq)]
pub struct MonitoringFlagRow {
    /// Deterministic flag id (hex).
    pub flag_id: String,
    /// The monitored kid the flag is about.
    pub child_member: [u8; PUBKEY_SIZE],
    /// Conversation id (empty for a direct message).
    pub group_id: Vec<u8>,
    /// Stored message record id (message digest).
    pub message_id: [u8; 32],
    /// The member who sent the flagged message.
    pub sender_member: [u8; PUBKEY_SIZE],
    /// Safety category (see `crate::scanner::SAFETY_CATEGORIES`).
    pub category: String,
    /// Classifier score for the category.
    pub score: f64,
    /// Flag creation time (epoch seconds).
    pub created_at: u64,
    /// Digest of the envelope that carried the flag.
    pub envelope_digest: [u8; GOSSIP_SEEN_DIGEST_SIZE],
    /// The flag's serialized JSON body.
    pub payload: Vec<u8>,
}

/// Household-wide monitoring switch (William, Nov 22, 2026).
/// Stored as `household_settings` key `monitoring_enabled`
/// (`"0"`/`"1"`); absent row means OFF.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MonitoringSetting {
    pub enabled: bool,
    pub set_by: Option<[u8; PUBKEY_SIZE]>,
    pub updated_at: u64,
}

impl Default for MonitoringSetting {
    fn default() -> Self {
        Self { enabled: false, set_by: None, updated_at: 0 }
    }
}

impl Store {
    /// Current monitoring switch; absent row reads OFF.
    pub fn monitoring_get(&self) -> Result<MonitoringSetting> {
        let mut stmt = self.conn.prepare(
            "SELECT value, set_by, updated_at FROM household_settings WHERE key = 'monitoring_enabled'",
        )?;
        let mut rows = stmt.query(params![])?;
        match rows.next()? {
            Some(row) => {
                let value: String = row.get(0)?;
                let set_by: Option<Vec<u8>> = row.get(1)?;
                let updated_at: i64 = row.get(2)?;
                Ok(MonitoringSetting {
                    enabled: value == "1",
                    set_by: set_by.and_then(|b| <[u8; PUBKEY_SIZE]>::try_from(b.as_slice()).ok()),
                    updated_at: updated_at as u64,
                })
            }
            None => Ok(MonitoringSetting::default()),
        }
    }

    pub fn monitoring_set(&self, enabled: bool, set_by: &[u8; PUBKEY_SIZE], now: u64) -> Result<()> {
        self.conn.execute(
            "INSERT INTO household_settings (key, value, set_by, updated_at) VALUES ('monitoring_enabled', ?, ?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value, set_by = excluded.set_by, updated_at = excluded.updated_at",
            params![if enabled { "1" } else { "0" }, &set_by[..], now as i64],
        )?;
        Ok(())
    }

    pub fn monitoring_enabled(&self) -> Result<bool> {
        Ok(self.monitoring_get()?.enabled)
    }

    /// Merge a peer monitoring value: only founder-attributed, strictly newer wins.
    pub fn roster_merge_monitoring(&self, incoming: &MonitoringSetting) -> Result<bool> {
        let Some(set_by) = incoming.set_by else { return Ok(false) };
        let Some(founder) = self.member_role_founders_pubkey()? else { return Ok(false) };
        if set_by != founder {
            return Ok(false);
        }
        let local = self.monitoring_get()?;
        if incoming.updated_at <= local.updated_at {
            return Ok(false);
        }
        self.monitoring_set(incoming.enabled, &set_by, incoming.updated_at)?;
        Ok(true)
    }

    /// Whether `child` belongs to `group_id` (a membership row,
    /// or participation in a stored message of the group).
    pub fn monitoring_child_in_conversation(
        &self,
        child: &[u8; PUBKEY_SIZE],
        group_id: &[u8],
    ) -> Result<bool> {
        if self.conversation_members(group_id)?.contains(child) {
            return Ok(true);
        }
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM user_messages WHERE group_id = ? AND (sender_pubkey = ? OR recipient_pubkey = ? OR id IN (SELECT message_id FROM message_recipients WHERE recipient_pubkey = ?) OR id IN (SELECT message_id FROM message_session_recipients WHERE recipient_pubkey = ?))",
            params![group_id, &child[..], &child[..], &child[..], &child[..]],
            |row| row.get(0),
        )?;
        Ok(count > 0)
    }

    /// The kid's conversations (Brief S4 endpoint 1), newest
    /// activity first. Metadata only: membership rows and
    /// message headers — payload columns are never read here.
    pub fn monitoring_conversations(
        &self,
        child: &[u8; PUBKEY_SIZE],
    ) -> Result<Vec<MonitoringConversation>> {
        let mut group_ids: Vec<Vec<u8>> = Vec::new();
        let push_gid = |gid: Vec<u8>, group_ids: &mut Vec<Vec<u8>>| {
            if !gid.is_empty() && !group_ids.contains(&gid) {
                group_ids.push(gid);
            }
        };
        {
            let mut stmt = self.conn.prepare(
                "SELECT group_id FROM conversation_members WHERE member_pubkey = ? ORDER BY group_id ASC",
            )?;
            let rows = stmt.query_map(params![&child[..]], |row| row.get::<_, Vec<u8>>(0))?;
            for r in rows {
                push_gid(r?, &mut group_ids);
            }
        }
        {
            let mut stmt = self.conn.prepare(
                "SELECT DISTINCT group_id FROM user_messages WHERE group_id IS NOT NULL AND (sender_pubkey = ? OR recipient_pubkey = ? OR id IN (SELECT message_id FROM message_recipients WHERE recipient_pubkey = ?) OR id IN (SELECT message_id FROM message_session_recipients WHERE recipient_pubkey = ?))",
            )?;
            let rows = stmt.query_map(
                params![&child[..], &child[..], &child[..], &child[..]],
                |row| row.get::<_, Vec<u8>>(0),
            )?;
            for r in rows {
                push_gid(r?, &mut group_ids);
            }
        }
        let mut out = Vec::new();
        for gid in &group_ids {
            let members = self.conversation_members(gid)?;
            let mut counterparties: Vec<[u8; PUBKEY_SIZE]> = members
                .iter()
                .copied()
                .filter(|m| m != child)
                .collect();
            if counterparties.is_empty() {
                let mut stmt = self.conn.prepare(
                    "SELECT sender_pubkey FROM user_messages WHERE group_id = ? UNION SELECT recipient_pubkey FROM user_messages WHERE group_id = ?",
                )?;
                let rows = stmt.query_map(params![gid, gid], |row| row.get::<_, Vec<u8>>(0))?;
                for r in rows {
                    let v = r?;
                    if v.len() == PUBKEY_SIZE {
                        let mut pk = [0u8; PUBKEY_SIZE];
                        pk.copy_from_slice(&v);
                        if pk != *child && !counterparties.contains(&pk) {
                            counterparties.push(pk);
                        }
                    }
                }
                counterparties.sort();
            }
            let (count, last): (i64, i64) = self.conn.query_row(
                "SELECT COUNT(*), COALESCE(MAX(timestamp), 0) FROM user_messages WHERE group_id = ?",
                params![gid],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;
            let has_group_row = self.group_get(gid)?.is_some();
            let kind = if has_group_row || counterparties.len() > 1 {
                "group"
            } else {
                "dm"
            }
            .to_string();
            out.push(MonitoringConversation {
                group_id: gid.clone(),
                kind,
                counterparties,
                last_activity: last as u64,
                message_count: count as u64,
            });
        }
        out.sort_by(|a, b| {
            b.last_activity
                .cmp(&a.last_activity)
                .then_with(|| a.group_id.cmp(&b.group_id))
        });
        Ok(out)
    }

    fn monitoring_records(&self, raw: &[RawMessageRow]) -> Result<Vec<MonitoringMessageRecord>> {
        let mut out = Vec::new();
        for r in raw {
            if let Some(message) = self.reconstruct_message(r)? {
                let copies = self.message_oversight(r.id)?;
                out.push(MonitoringMessageRecord { id: r.id, message, copies });
            }
        }
        Ok(out)
    }

    /// Stored records of one group the kid belongs to (Brief S4
    /// endpoint 2), in chronological order. `before` pages
    /// backwards: only records with `id < before`. Without it,
    /// the newest `limit` records. Callers gate membership.
    pub fn monitoring_thread(
        &self,
        group_id: &[u8],
        limit: u32,
        before: Option<i64>,
    ) -> Result<Vec<MonitoringMessageRecord>> {
        let rows: Vec<RawMessageRow> = {
            let mut stmt = self.conn.prepare(
                "SELECT id, version, timestamp, sender_pubkey, recipient_pubkey, group_id, payload_nonce, ephemeral_pubkey, encrypted_payload, signature FROM user_messages WHERE group_id = ? AND (? IS NULL OR id < ?) ORDER BY timestamp DESC, id DESC LIMIT ?",
            )?;
            let mapped = stmt.query_map(
                params![group_id, before, before, limit as i64],
                |row| {
                    Ok(RawMessageRow {
                        id: row.get(0)?,
                        version: row.get::<_, i64>(1)? as u32,
                        timestamp: row.get::<_, i64>(2)? as u64,
                        sender: row.get(3)?,
                        recipient: row.get(4)?,
                        group_id: row.get(5)?,
                        payload_nonce: row.get(6)?,
                        ephemeral_pubkey: row.get(7)?,
                        encrypted_payload: row.get(8)?,
                        signature: row.get(9)?,
                    })
                },
            )?;
            let mut v = Vec::new();
            for r in mapped {
                v.push(r?);
            }
            v
        };
        let mut records = self.monitoring_records(&rows)?;
        records.reverse();
        Ok(records)
    }

    /// Who the kid writes with one on one, newest activity first.
    pub fn monitoring_direct_chats(
        &self,
        child: &[u8; PUBKEY_SIZE],
    ) -> Result<Vec<MonitoringDirectChat>> {
        let mut stmt = self.conn.prepare(&format!(
            "SELECT partner, MAX(timestamp), COUNT(*) FROM (
                SELECT m.id, m.timestamp, m.recipient_pubkey AS partner FROM user_messages m WHERE m.sender_pubkey = ?1 AND {IS_DIRECT}
                UNION SELECT m.id, m.timestamp, mr.recipient_pubkey FROM user_messages m JOIN message_recipients mr ON mr.message_id = m.id WHERE m.sender_pubkey = ?1 AND {IS_DIRECT}
                UNION SELECT m.id, m.timestamp, m.sender_pubkey FROM user_messages m WHERE (m.recipient_pubkey = ?1 OR m.id IN (SELECT message_id FROM message_recipients WHERE recipient_pubkey = ?1)) AND {IS_DIRECT}
             ) WHERE partner != ?1 GROUP BY partner ORDER BY MAX(timestamp) DESC, partner",
        ))?;
        let rows = stmt.query_map(params![&child[..]], |row| {
            Ok(MonitoringDirectChat {
                with: row.get(0)?,
                last_activity: row.get::<_, i64>(1)? as u64,
                message_count: row.get::<_, i64>(2)? as u64,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// The one-on-one messages between the kid and one person, in
    /// chronological order, paged like [`Store::monitoring_thread`].
    pub fn monitoring_direct_thread(
        &self,
        child: &[u8; PUBKEY_SIZE],
        with: &[u8; PUBKEY_SIZE],
        limit: u32,
        before: Option<i64>,
    ) -> Result<Vec<MonitoringMessageRecord>> {
        let rows: Vec<RawMessageRow> = {
            let to = |key: &str| {
                format!("(m.recipient_pubkey = {key} OR m.id IN (SELECT message_id FROM message_recipients WHERE recipient_pubkey = {key}))")
            };
            let mut stmt = self.conn.prepare(&format!(
                "SELECT m.id, m.version, m.timestamp, m.sender_pubkey, m.recipient_pubkey, m.group_id, m.payload_nonce, m.ephemeral_pubkey, m.encrypted_payload, m.signature FROM user_messages m WHERE ((m.sender_pubkey = ?1 AND {}) OR (m.sender_pubkey = ?2 AND {})) AND {IS_DIRECT} AND (?3 IS NULL OR m.id < ?3) ORDER BY m.timestamp DESC, m.id DESC LIMIT ?4",
                to("?2"),
                to("?1"),
            ))?;
            let mapped = stmt.query_map(params![&child[..], &with[..], before, limit as i64], |row| {
                Ok(RawMessageRow {
                    id: row.get(0)?,
                    version: row.get::<_, i64>(1)? as u32,
                    timestamp: row.get::<_, i64>(2)? as u64,
                    sender: row.get(3)?,
                    recipient: row.get(4)?,
                    group_id: row.get(5)?,
                    payload_nonce: row.get(6)?,
                    ephemeral_pubkey: row.get(7)?,
                    encrypted_payload: row.get(8)?,
                    signature: row.get(9)?,
                })
            })?;
            mapped.collect::<rusqlite::Result<_>>()?
        };
        let mut records = self.monitoring_records(&rows)?;
        records.reverse();
        Ok(records)
    }

    /// Recent stored records across all the kid's conversations
    /// (Brief S4 endpoint 3), newest first.
    pub fn monitoring_recent_messages(
        &self,
        child: &[u8; PUBKEY_SIZE],
        limit: u32,
    ) -> Result<Vec<MonitoringMessageRecord>> {
        let rows: Vec<RawMessageRow> = {
            let mut stmt = self.conn.prepare(
                "SELECT id, version, timestamp, sender_pubkey, recipient_pubkey, group_id, payload_nonce, ephemeral_pubkey, encrypted_payload, signature FROM user_messages WHERE sender_pubkey = ? OR recipient_pubkey = ? OR id IN (SELECT message_id FROM message_recipients WHERE recipient_pubkey = ?) OR id IN (SELECT message_id FROM message_session_recipients WHERE recipient_pubkey = ?) OR group_id IN (SELECT group_id FROM conversation_members WHERE member_pubkey = ?) ORDER BY timestamp DESC, id DESC LIMIT ?",
            )?;
            let mapped = stmt.query_map(
                params![
                    &child[..],
                    &child[..],
                    &child[..],
                    &child[..],
                    &child[..],
                    limit as i64
                ],
                |row| {
                    Ok(RawMessageRow {
                        id: row.get(0)?,
                        version: row.get::<_, i64>(1)? as u32,
                        timestamp: row.get::<_, i64>(2)? as u64,
                        sender: row.get(3)?,
                        recipient: row.get(4)?,
                        group_id: row.get(5)?,
                        payload_nonce: row.get(6)?,
                        ephemeral_pubkey: row.get(7)?,
                        encrypted_payload: row.get(8)?,
                        signature: row.get(9)?,
                    })
                },
            )?;
            let mut v = Vec::new();
            for r in mapped {
                v.push(r?);
            }
            v
        };
        self.monitoring_records(&rows)
    }

    /// Record one flag (the S3 scanner's write; also the seed
    /// seam for tests). `message_id` is the `user_messages` row
    /// id the flag jumps to.
    #[allow(clippy::too_many_arguments)]
    pub fn monitoring_flag_insert(
        &self,
        flag_id: &[u8],
        child_member: &[u8; PUBKEY_SIZE],
        group_id: Option<&[u8]>,
        message_id: i64,
        sender_member: Option<&[u8; PUBKEY_SIZE]>,
        category: &str,
        score: f64,
        created_at: u64,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO monitoring_flags (flag_id, child_member, group_id, message_id, sender_member, category, score, created_at, envelope_id, envelope_digest, payload) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            params![
                flag_id,
                &child_member[..],
                group_id,
                message_id,
                sender_member.map(|k| &k[..]),
                category,
                score,
                created_at as i64,
                0i64,
                &b""[..],
                &b""[..]
            ],
        )?;
        Ok(())
    }

    /// A kid's flags, newest first (Brief S4 endpoint 4).
    pub fn monitoring_flags_for_child(
        &self,
        child: &[u8; PUBKEY_SIZE],
    ) -> Result<Vec<MonitoringFlag>> {
        let mut stmt = self.conn.prepare(
            "SELECT flag_id, child_member, group_id, message_id, sender_member, category, score, created_at FROM monitoring_flags WHERE child_member = ? ORDER BY created_at DESC, flag_id ASC",
        )?;
        let rows = stmt.query_map(params![&child[..]], |row| {
            use rusqlite::types::Value;
            let flag_ref = |v: Value| -> Option<MonitoringFlagRef> {
                match v {
                    Value::Null => None,
                    Value::Integer(i) => Some(MonitoringFlagRef::Integer(i)),
                    Value::Text(t) => Some(MonitoringFlagRef::Text(t)),
                    Value::Blob(b) => Some(MonitoringFlagRef::Bytes(b)),
                    Value::Real(_) => None,
                }
            };
            Ok((
                flag_ref(row.get(0)?),
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, Option<Vec<u8>>>(2)?,
                flag_ref(row.get(3)?),
                row.get::<_, Option<Vec<u8>>>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, f64>(6)?,
                row.get::<_, i64>(7)?,
            ))
        })?;
        let mut out = Vec::new();
        for r in rows {
            let (flag_id, child_member, group_id, message_id, sender_member, category, score, created_at) = r?;
            out.push(MonitoringFlag {
                flag_id,
                child_member,
                group_id,
                message_id,
                sender_member,
                category,
                score,
                created_at: created_at as u64,
            });
        }
        Ok(out)
    }

    /// Fold every `CONTENT_MONITORING_FLAG` envelope stored since
    /// the last projection pass into the `monitoring_flags` table,
    /// in envelope order. Dedupe is by (message, category, child):
    /// the same message scanned on two boxes mints the identical
    /// deterministic record, so it lands once. Returns how many
    /// flags actually landed.
    pub fn monitoring_flags_project_pending(&self) -> Result<usize> {
        let watermark: i64 = {
            let mut stmt = self
                .conn
                .prepare("SELECT value FROM monitoring_flags_meta WHERE key = 'last_envelope_id'")?;
            let mut rows = stmt.query(params![])?;
            match rows.next()? {
                Some(row) => row.get(0)?,
                None => 0,
            }
        };
        let mut stmt = self.conn.prepare(
            "SELECT id, version, content_type, schema_version, timestamp, sender, group_id, payload_nonce, ephemeral_pubkey, encrypted_payload, signature FROM gossip_envelopes WHERE content_type = ? AND id > ? ORDER BY id ASC",
        )?;
        let rows = stmt.query_map(
            params![crate::scanner::CONTENT_MONITORING_FLAG as i64, watermark],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, Vec<u8>>(5)?,
                    row.get::<_, Option<Vec<u8>>>(6)?,
                    row.get::<_, Vec<u8>>(7)?,
                    row.get::<_, Vec<u8>>(8)?,
                    row.get::<_, Vec<u8>>(9)?,
                    row.get::<_, Vec<u8>>(10)?,
                ))
            },
        )?;
        let mut raw = Vec::new();
        for r in rows {
            raw.push(r?);
        }
        drop(stmt);
        let mut max_id = watermark;
        let mut applied = 0usize;
        for (id, v, ct, sv, ts, sender, gid, nonce, eph, payload, sig) in &raw {
            max_id = max_id.max(*id);
            let envelope = self.reconstruct_envelope(
                *id, *v as u32, *ct as u32, *sv as u32, *ts as u64, sender, gid.as_deref(), nonce,
                eph, payload, sig,
            )?;
            let Some(envelope) = envelope else {
                eprintln!(
                    "monitoring_flags: projection skipped envelope {id}: cannot reconstruct"
                );
                continue;
            };
            let flag = match crate::scanner::verify_flag_envelope(&envelope) {
                Ok(f) => f,
                Err(e) => {
                    eprintln!("monitoring_flags: projection skipped envelope {id}: {e}");
                    continue;
                }
            };
            let digest = location_store_compute_digest_envelope(&envelope);
            if self.monitoring_flag_apply(&flag, *id, &digest, &envelope.payload_ciphertext)? {
                applied += 1;
            }
        }
        if max_id > watermark {
            self.conn.execute(
                "INSERT INTO monitoring_flags_meta (key, value) VALUES ('last_envelope_id', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![max_id],
            )?;
        }
        Ok(applied)
    }

    fn monitoring_flag_apply(
        &self,
        flag: &crate::scanner::FlagRecord,
        envelope_id: i64,
        envelope_digest: &[u8; GOSSIP_SEEN_DIGEST_SIZE],
        payload: &[u8],
    ) -> Result<bool> {
        {
            let mut stmt = self.conn.prepare(
                "SELECT 1 FROM monitoring_flags WHERE message_id = ? AND category = ? AND child_member = ? LIMIT 1",
            )?;
            let mut rows = stmt.query(params![
                &flag.message_id[..],
                flag.category,
                &flag.child_member[..]
            ])?;
            if rows.next()?.is_some() {
                return Ok(false);
            }
        }
        self.conn.execute(
            "INSERT INTO monitoring_flags (flag_id, child_member, group_id, message_id, sender_member, category, score, created_at, envelope_id, envelope_digest, payload) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            params![
                flag.flag_id,
                &flag.child_member[..],
                &flag.group_id[..],
                &flag.message_id[..],
                &flag.sender_member[..],
                flag.category,
                flag.score,
                flag.created_at as i64,
                envelope_id,
                &envelope_digest[..],
                payload,
            ],
        )?;
        Ok(true)
    }

    /// Flags currently held for one stored message (projection
    /// brought current first).
    pub fn monitoring_flags_for_message(
        &self,
        message_id: &[u8; 32],
    ) -> Result<Vec<MonitoringFlagRow>> {
        self.monitoring_flags_project_pending()?;
        let mut stmt = self.conn.prepare(
            "SELECT flag_id, child_member, group_id, message_id, sender_member, category, score, created_at, envelope_digest, payload FROM monitoring_flags WHERE message_id = ? ORDER BY category ASC, child_member ASC",
        )?;
        let rows = stmt.query_map(params![&message_id[..]], monitoring_flag_from_row)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Flags in the flagged inbox: for one kid, or for every kid
    /// when `child` is `None`, newest first. This is the read the
    /// S4 inbox serves; it carries no message content, only the
    /// flag records.
    pub fn monitoring_flags_list(
        &self,
        child: Option<&[u8; PUBKEY_SIZE]>,
        limit: usize,
    ) -> Result<Vec<MonitoringFlagRow>> {
        self.monitoring_flags_project_pending()?;
        let mut out = Vec::new();
        match child {
            Some(child) => {
                let mut stmt = self.conn.prepare(
                    "SELECT flag_id, child_member, group_id, message_id, sender_member, category, score, created_at, envelope_digest, payload FROM monitoring_flags WHERE child_member = ? ORDER BY created_at DESC, flag_id ASC LIMIT ?",
                )?;
                let rows = stmt.query_map(
                    params![&child[..], limit as i64],
                    monitoring_flag_from_row,
                )?;
                for r in rows {
                    out.push(r?);
                }
            }
            None => {
                let mut stmt = self.conn.prepare(
                    "SELECT flag_id, child_member, group_id, message_id, sender_member, category, score, created_at, envelope_digest, payload FROM monitoring_flags ORDER BY created_at DESC, flag_id ASC LIMIT ?",
                )?;
                let rows = stmt.query_map(params![limit as i64], monitoring_flag_from_row)?;
                for r in rows {
                    out.push(r?);
                }
            }
        }
        Ok(out)
    }
}

fn monitoring_flag_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<MonitoringFlagRow> {
    let child: Vec<u8> = row.get(1)?;
    let message: Vec<u8> = row.get(3)?;
    let sender: Vec<u8> = row.get(4)?;
    let digest_blob: Vec<u8> = row.get(8)?;
    let mut child_member = [0u8; PUBKEY_SIZE];
    if child.len() == PUBKEY_SIZE {
        child_member.copy_from_slice(&child);
    }
    let mut message_id = [0u8; 32];
    if message.len() == 32 {
        message_id.copy_from_slice(&message);
    }
    let mut sender_member = [0u8; PUBKEY_SIZE];
    if sender.len() == PUBKEY_SIZE {
        sender_member.copy_from_slice(&sender);
    }
    let mut envelope_digest = [0u8; GOSSIP_SEEN_DIGEST_SIZE];
    if digest_blob.len() == GOSSIP_SEEN_DIGEST_SIZE {
        envelope_digest.copy_from_slice(&digest_blob);
    }
    Ok(MonitoringFlagRow {
        flag_id: row.get(0)?,
        child_member,
        group_id: row.get(2)?,
        message_id,
        sender_member,
        category: row.get(5)?,
        score: row.get(6)?,
        created_at: row.get::<_, i64>(7)? as u64,
        envelope_digest,
        payload: row.get(9)?,
    })
}
