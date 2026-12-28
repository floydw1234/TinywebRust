//! The messages a dataset holds.

use rusqlite::params;
use prost::Message as _;

use crate::proto::{
    ConversationList, ConversationSummary, Message, MessageHeader, MessageRecipientKeyWrap,
    OversightCopies,
};
use crate::store::{GOSSIP_SEEN_DIGEST_SIZE, invalid, PUBKEY_SIZE, Result, Store};
use crate::validation::sha256;

/// `message_store_compute_digest`: SHA-256 of the serialized message,
/// without its oversight copies. They are no part of what was said, and
/// only some boxes and apps know of them, so the same message has the
/// same digest everywhere.
pub fn message_store_compute_digest(message: &Message) -> [u8; GOSSIP_SEEN_DIGEST_SIZE] {
    if message.oversight.is_none() {
        return sha256(&message.encode_to_vec());
    }
    let mut said = message.clone();
    said.oversight = None;
    sha256(&said.encode_to_vec())
}

/// SQL: whether `user_messages` row `m` is one person writing to another,
/// not a group's post or one under a sender session.
pub(crate) const IS_DIRECT: &str = "(m.group_id IS NULL OR length(m.group_id) = 0) AND NOT EXISTS (SELECT 1 FROM message_sessions ms WHERE ms.message_id = m.id)";

#[allow(dead_code)]
pub(crate) struct RawMessageRow {
    pub(crate) id: i64,
    pub(crate) version: u32,
    pub(crate) timestamp: u64,
    pub(crate) sender: Vec<u8>,
    pub(crate) recipient: Vec<u8>,
    pub(crate) group_id: Option<Vec<u8>>,
    pub(crate) payload_nonce: Vec<u8>,
    pub(crate) ephemeral_pubkey: Vec<u8>,
    pub(crate) encrypted_payload: Vec<u8>,
    pub(crate) signature: Vec<u8>,
}

impl Store {
    /// `message_store_has_seen`: delegates to the gossip seen table.
    pub fn message_store_has_seen(
        &self,
        digest: &[u8; GOSSIP_SEEN_DIGEST_SIZE],
    ) -> Result<bool> {
        self.gossip_store_has_seen(digest)
    }

    /// `message_store_mark_seen`: delegates to the gossip seen table.
    pub fn message_store_mark_seen(
        &self,
        digest: &[u8; GOSSIP_SEEN_DIGEST_SIZE],
        expires_at: u64,
    ) -> Result<()> {
        self.gossip_store_mark_seen(digest, expires_at)
    }

    /// `message_store_save`. The primary recipient column is the
    /// first header recipient; all keywraps go to
    /// `message_recipients`. Runs in a transaction, as in C;
    /// individual keywrap insert failures are logged-and-skipped
    /// in C and likewise ignored here.
    pub fn message_store_save(&mut self, message: &Message, expires_at: u64) -> Result<()> {
        let header = message
            .header
            .as_ref()
            .ok_or_else(|| invalid("message header missing"))?;
        if header.sender_pubkey.len() != PUBKEY_SIZE {
            return Err(invalid("invalid sender_pubkey length"));
        }
        if header.recipients_pubkey.is_empty() {
            return Err(invalid("no recipients"));
        }
        if header.recipients_pubkey[0].len() != PUBKEY_SIZE {
            return Err(invalid("invalid primary recipient_pubkey"));
        }
        if message.payload_nonce.len() != 24 {
            return Err(invalid("invalid payload_nonce"));
        }
        if message.ephemeral_pubkey.len() != PUBKEY_SIZE {
            return Err(invalid("invalid ephemeral_pubkey"));
        }
        if message.payload_ciphertext.is_empty() {
            return Err(invalid("invalid payload_ciphertext"));
        }
        if message.signature.len() != 64 {
            return Err(invalid("invalid signature"));
        }
        let group_id: Option<&[u8]> = if header.group_id.is_empty() {
            None
        } else {
            Some(&header.group_id[..])
        };
        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO user_messages(version, timestamp, sender_pubkey, recipient_pubkey, group_id, payload_nonce, ephemeral_pubkey, encrypted_payload, signature, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);",
            params![
                header.version as i64,
                header.timestamp as i64,
                &header.sender_pubkey[..],
                &header.recipients_pubkey[0][..],
                group_id,
                &message.payload_nonce[..],
                &message.ephemeral_pubkey[..],
                &message.payload_ciphertext[..],
                &message.signature[..],
                expires_at as i64,
            ],
        )?;
        let message_id = tx.last_insert_rowid();
        // Sender-session messages (Phase B4) carry their session
        // id + ratchet index in a side table, so the frozen
        // `user_messages` shape does not change.
        if !message.session_id.is_empty() {
            tx.execute(
                "INSERT INTO message_sessions(message_id, session_id, message_index) VALUES (?, ?, ?);",
                params![message_id, &message.session_id[..], message.message_index as i64],
            )?;
            // Session messages carry no keywraps, so the full
            // recipient list (the conversation's members at send
            // time) is recorded in its own side table; without
            // it, reconstruction could only recover the primary
            // recipient and other members would never see the
            // message in their recent/conversation reads
            // (Phase C1).
            for recipient in &header.recipients_pubkey {
                if recipient.len() != PUBKEY_SIZE {
                    continue;
                }
                tx.execute(
                    "INSERT INTO message_session_recipients(message_id, recipient_pubkey) VALUES (?, ?);",
                    params![message_id, &recipient[..]],
                )?;
            }
        }
        for wrap in &message.keywraps {
            if wrap.recipient_pubkey.len() != PUBKEY_SIZE {
                continue;
            }
            // Preserve signed header order: ord is the wrap
            // recipient's index in header.recipients_pubkey
            // (NULL when absent, keeping legacy fallback).
            let ord = header
                .recipients_pubkey
                .iter()
                .position(|r| r == &wrap.recipient_pubkey)
                .map(|i| i as i64);
            let _ = tx.execute(
                "INSERT INTO message_recipients(message_id, recipient_pubkey, key_nonce, wrapped_key, ord) VALUES (?, ?, ?, ?, ?);",
                params![
                    message_id,
                    &wrap.recipient_pubkey[..],
                    &wrap.key_nonce[..],
                    &wrap.wrapped_key[..],
                    ord
                ],
            );
        }
        // Kept apart from the recipients: a parent who may read a
        // message is not someone it was sent to.
        for wrap in message.oversight.iter().flat_map(|copies| &copies.keywraps) {
            tx.execute(
                "INSERT INTO message_oversight(message_id, reader_pubkey, key_nonce, wrapped_key) VALUES (?, ?, ?, ?);",
                params![message_id, &wrap.recipient_pubkey[..], &wrap.key_nonce[..], &wrap.wrapped_key[..]],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Lift the end date of every stored message. Returns how many had one.
    pub fn messages_keep_for_good(&self) -> Result<usize> {
        let never = crate::validation::NEVER_EXPIRES as i64;
        Ok(self.conn.execute("UPDATE user_messages SET expires_at = ?1 WHERE expires_at < ?1", params![never])?)
    }

    fn query_message_rows(
        &self,
        sql: &str,
        args: &[&[u8]],
        limit: u32,
    ) -> Result<Vec<RawMessageRow>> {
        let mut stmt = self.conn.prepare(sql)?;
        let mut all: Vec<&dyn rusqlite::ToSql> = Vec::new();
        for a in args {
            all.push(a as &dyn rusqlite::ToSql);
        }
        let limit_val = limit as i64;
        all.push(&limit_val as &dyn rusqlite::ToSql);
        let rows = stmt.query_map(all.as_slice(), |row| {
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
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub(crate) fn reconstruct_message(&self, raw: &RawMessageRow) -> Result<Option<Message>> {
        if raw.sender.len() != PUBKEY_SIZE
            || raw.payload_nonce.len() != 24
            || raw.ephemeral_pubkey.len() != PUBKEY_SIZE
            || raw.signature.len() != 64
        {
            return Ok(None);
        }
        // Signed order first (ord, backfilled above from rowid
        // order for legacy rows); any row still NULL falls back
        // to the old recipient_pubkey order.
        let mut stmt = self.conn.prepare(
            "SELECT recipient_pubkey, key_nonce, wrapped_key FROM message_recipients WHERE message_id = ? ORDER BY (ord IS NULL), ord, recipient_pubkey;",
        )?;
        let rows = stmt.query_map(params![raw.id], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, Vec<u8>>(2)?,
            ))
        })?;
        let mut recipients: Vec<Vec<u8>> = Vec::new();
        let mut keywraps: Vec<MessageRecipientKeyWrap> = Vec::new();
        for r in rows {
            let (pk, nonce, key) = r?;
            if pk.len() != PUBKEY_SIZE || nonce.len() != 24 {
                continue;
            }
            recipients.push(pk.clone());
            keywraps.push(MessageRecipientKeyWrap {
                recipient_pubkey: pk,
                key_nonce: nonce,
                wrapped_key: key,
            });
        }
        // Sender-session fields (Phase B4), when this message
        // was stored with them.
        let (session_id, message_index) = {
            let mut stmt = self.conn.prepare(
                "SELECT session_id, message_index FROM message_sessions WHERE message_id = ?",
            )?;
            let mut rows = stmt.query(params![raw.id])?;
            match rows.next()? {
                Some(row) => (
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, i64>(1)? as u64,
                ),
                None => (Vec::new(), 0),
            }
        };
        // A session message's recipient list lives in its side
        // table (it has no keywraps to recover it from); when
        // present it is the authoritative header recipient list.
        if !session_id.is_empty() {
            let mut stmt = self.conn.prepare(
                "SELECT recipient_pubkey FROM message_session_recipients WHERE message_id = ? ORDER BY id ASC",
            )?;
            let rows = stmt.query_map(params![raw.id], |row| row.get::<_, Vec<u8>>(0))?;
            let mut session_recipients: Vec<Vec<u8>> = Vec::new();
            for r in rows {
                let pk = r?;
                if pk.len() == PUBKEY_SIZE {
                    session_recipients.push(pk);
                }
            }
            if !session_recipients.is_empty() {
                recipients = session_recipients;
            }
        }
        Ok(Some(Message {
            header: Some(MessageHeader {
                version: raw.version,
                timestamp: raw.timestamp,
                sender_pubkey: raw.sender.clone(),
                recipients_pubkey: recipients,
                group_id: raw.group_id.clone().unwrap_or_default(),
            }),
            payload_nonce: raw.payload_nonce.clone(),
            ephemeral_pubkey: raw.ephemeral_pubkey.clone(),
            payload_ciphertext: raw.encrypted_payload.clone(),
            keywraps,
            signature: raw.signature.clone(),
            session_id,
            message_index,
            // Never handed out with the message itself.
            oversight: None,
        }))
    }

    /// The copies of one stored message's key, for its readers.
    pub(crate) fn message_oversight(&self, message_id: i64) -> Result<Vec<MessageRecipientKeyWrap>> {
        let mut stmt = self.conn.prepare(
            "SELECT reader_pubkey, key_nonce, wrapped_key FROM message_oversight WHERE message_id = ? ORDER BY reader_pubkey",
        )?;
        let rows = stmt.query_map(params![message_id], |row| {
            Ok(MessageRecipientKeyWrap {
                recipient_pubkey: row.get(0)?,
                key_nonce: row.get(1)?,
                wrapped_key: row.get(2)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    fn messages_from_rows(&self, raw: &[RawMessageRow]) -> Result<Vec<Message>> {
        let mut out = Vec::new();
        for r in raw {
            if let Some(m) = self.reconstruct_message(r)? {
                out.push(m);
            }
        }
        Ok(out)
    }

    /// `message_store_fetch_recent`: messages the user sent, is the
    /// primary recipient of, is a keywrap recipient of, or is a
    /// recorded recipient of (sender-session group messages,
    /// Phase C1).
    pub fn message_store_fetch_recent(
        &self,
        user_pubkey: &[u8; PUBKEY_SIZE],
        limit: u32,
    ) -> Result<Vec<Message>> {
        let raw = self.query_message_rows(
            "SELECT id, version, timestamp, sender_pubkey, recipient_pubkey, group_id, payload_nonce, ephemeral_pubkey, encrypted_payload, signature FROM user_messages WHERE sender_pubkey = ? OR recipient_pubkey = ? OR id IN (SELECT message_id FROM message_recipients WHERE recipient_pubkey = ?) OR id IN (SELECT message_id FROM message_session_recipients WHERE recipient_pubkey = ?) ORDER BY timestamp DESC LIMIT ?;",
            &[
                &user_pubkey[..],
                &user_pubkey[..],
                &user_pubkey[..],
                &user_pubkey[..],
            ],
            limit,
        )?;
        self.messages_from_rows(&raw)
    }

    /// `message_store_fetch_conversation`, both directions,
    /// including multi-recipient messages via the junction table.
    /// Private messages only, like the conversation list: a group
    /// message (one with a group id or a sender session) is no part
    /// of a chat between two of its members. Returning them made
    /// every Group Chat post from either person show in their
    /// one-to-one chat as "could not decrypt" on the iPhone and the
    /// web app (Dec 26, 2026); group chats read them through
    /// `/messages/recent`.
    pub fn message_store_fetch_conversation(
        &self,
        user1_pubkey: &[u8; PUBKEY_SIZE],
        user2_pubkey: &[u8; PUBKEY_SIZE],
        limit: u32,
    ) -> Result<Vec<Message>> {
        let raw = self.query_message_rows(
            &format!("SELECT DISTINCT m.id, m.version, m.timestamp, m.sender_pubkey, m.recipient_pubkey, m.group_id, m.payload_nonce, m.ephemeral_pubkey, m.encrypted_payload, m.signature FROM user_messages m LEFT JOIN message_recipients mr ON m.id = mr.message_id WHERE (((m.sender_pubkey = ? AND m.recipient_pubkey = ?) OR (m.sender_pubkey = ? AND m.recipient_pubkey = ?)) OR ((m.sender_pubkey = ? AND mr.recipient_pubkey = ?) OR (m.sender_pubkey = ? AND mr.recipient_pubkey = ?))) AND {IS_DIRECT} ORDER BY m.timestamp DESC LIMIT ?;"),
            &[
                &user1_pubkey[..],
                &user2_pubkey[..],
                &user2_pubkey[..],
                &user1_pubkey[..],
                &user1_pubkey[..],
                &user2_pubkey[..],
                &user2_pubkey[..],
                &user1_pubkey[..],
            ],
            limit,
        )?;
        self.messages_from_rows(&raw)
    }

    /// `message_store_fetch_conversations`: conversation partners
    /// with last-message timestamps (`unread_count` always 0, as
    /// in C: "Future use"). Private chats only: a group post (one
    /// with a group id, such as the Bulletin Board's) is no chat
    /// with its sender, nor with the poster's own key.
    pub fn message_store_fetch_conversations(
        &self,
        user_pubkey: &[u8; PUBKEY_SIZE],
        limit: u32,
    ) -> Result<ConversationList> {
        let mut stmt = self.conn.prepare(
            "SELECT partner, MAX(timestamp) as last_ts FROM (  SELECT * FROM (SELECT recipient_pubkey as partner, timestamp FROM user_messages WHERE sender_pubkey = ? AND group_id IS NULL ORDER BY timestamp DESC LIMIT 1000)  UNION ALL  SELECT * FROM (SELECT sender_pubkey as partner, timestamp FROM user_messages WHERE recipient_pubkey = ? AND group_id IS NULL ORDER BY timestamp DESC LIMIT 1000)  UNION ALL  SELECT * FROM (SELECT sender_pubkey as partner, timestamp FROM user_messages WHERE id IN (SELECT message_id FROM message_recipients WHERE recipient_pubkey = ?) AND group_id IS NULL ORDER BY timestamp DESC LIMIT 1000)  UNION ALL  SELECT * FROM (SELECT sender_pubkey as partner, timestamp FROM user_messages WHERE id IN (SELECT message_id FROM message_session_recipients WHERE recipient_pubkey = ?) AND group_id IS NULL ORDER BY timestamp DESC LIMIT 1000)) GROUP BY partner ORDER BY last_ts DESC LIMIT ?;",
        )?;
        let rows = stmt.query_map(
            params![
                &user_pubkey[..],
                &user_pubkey[..],
                &user_pubkey[..],
                &user_pubkey[..],
                limit as i64
            ],
            |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, i64>(1)? as u64,
                ))
            },
        )?;
        let mut conversations = Vec::new();
        for r in rows {
            let (partner, last_ts) = r?;
            conversations.push(ConversationSummary {
                partner_pubkey: partner,
                last_message_timestamp: last_ts,
                unread_count: 0,
                last_message_preview: Vec::new(),
            });
        }
        let total_count = conversations.len() as u32;
        Ok(ConversationList {
            conversations,
            total_count,
        })
    }

    /// Every stored message, oldest first, whole: with its oversight
    /// copies, so another of the family's boxes keeps them too
    /// (message sync).
    pub(crate) fn message_store_all_messages(&self) -> Result<Vec<Message>> {
        let raw = self.query_message_rows(
            "SELECT id, version, timestamp, sender_pubkey, recipient_pubkey, group_id, payload_nonce, ephemeral_pubkey, encrypted_payload, signature FROM user_messages ORDER BY id ASC LIMIT ?;",
            &[],
            u32::MAX,
        )?;
        let mut out = Vec::new();
        for r in &raw {
            if let Some(mut message) = self.reconstruct_message(r)? {
                let keywraps = self.message_oversight(r.id)?;
                if !keywraps.is_empty() {
                    message.oversight = Some(OversightCopies { keywraps });
                }
                out.push(message);
            }
        }
        Ok(out)
    }

    /// Every stored message's digest (`message_store_compute_digest`
    /// over the reconstructed message), oldest first.
    pub fn message_store_all_digests(&self) -> Result<Vec<[u8; 32]>> {
        Ok(self
            .message_store_all_messages()?
            .iter()
            .map(message_store_compute_digest)
            .collect())
    }

    /// The stored messages whose digest is in `wanted`, oldest first.
    pub fn message_store_fetch_by_digests(
        &self,
        wanted: &[[u8; 32]],
    ) -> Result<Vec<Message>> {
        let wanted: std::collections::BTreeSet<&[u8; 32]> = wanted.iter().collect();
        Ok(self
            .message_store_all_messages()?
            .into_iter()
            .filter(|m| wanted.contains(&message_store_compute_digest(m)))
            .collect())
    }
}
