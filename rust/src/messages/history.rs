//! Reading chats that go back years: one page of one chat at a time,
//! never the whole table, and what boxes compare to stay in step.

use rusqlite::params;

use crate::messages::tables::{message_store_compute_digest, RawMessageRow, IS_DIRECT};
use crate::proto::{ConversationList, ConversationSummary, Message};
use crate::store::{Result, Store, PUBKEY_SIZE};
use crate::validation::sha256;

type Key = [u8; PUBKEY_SIZE];

/// The columns [`RawMessageRow`] is read from, of row `m`.
const COLUMNS: &str = "m.id, m.version, m.timestamp, m.sender_pubkey, m.recipient_pubkey, m.group_id, m.payload_nonce, m.ephemeral_pubkey, m.encrypted_payload, m.signature";

/// SQL: row `m` was addressed to `?1`, one of several.
const ADDRESSED: &str = "(EXISTS (SELECT 1 FROM message_session_recipients sr WHERE sr.message_id = m.id AND sr.recipient_pubkey = ?1) OR EXISTS (SELECT 1 FROM message_recipients mr WHERE mr.message_id = m.id AND mr.recipient_pubkey = ?1))";

/// A stretch of time whose messages boxes compare in one go: 30 days.
pub const MONTH_SECONDS: u64 = 2_592_000;

/// A place in a chat, between two messages. Messages of the same second
/// are told apart by their row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Place {
    timestamp: u64,
    row: i64,
}

impl Place {
    /// Newer than everything.
    const END: Place = Place { timestamp: i64::MAX as u64, row: i64::MAX };

    pub fn parse(text: &str) -> Option<Place> {
        let (timestamp, row) = text.split_once('.')?;
        let place = Place { timestamp: timestamp.parse().ok()?, row: row.parse().ok()? };
        (place.timestamp <= i64::MAX as u64 && place.row >= 0).then_some(place)
    }
}

impl std::fmt::Display for Place {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}", self.timestamp, self.row)
    }
}

/// Some messages of one chat, newest first.
#[derive(Debug, Default)]
pub struct Page {
    pub messages: Vec<Message>,
    /// Where the page before this one ends, `None` at the chat's beginning.
    pub older: Option<Place>,
}

/// One month of messages, as boxes compare it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Month {
    pub month: u64,
    pub count: usize,
    pub hash: [u8; 32],
}

impl Store {
    /// The page of the chat between two people that ends before `before`.
    pub fn direct_page(&self, one: &Key, other: &Key, before: Option<Place>, limit: u32) -> Result<Page> {
        let mut branches = vec!["m.sender_pubkey = ?1 AND m.recipient_pubkey = ?2", "m.sender_pubkey = ?2 AND m.recipient_pubkey = ?1"];
        if self.has_shared_directs()? {
            branches.push("m.sender_pubkey = ?1 AND m.recipient_pubkey <> ?2 AND EXISTS (SELECT 1 FROM message_recipients mr WHERE mr.message_id = m.id AND mr.recipient_pubkey = ?2)");
            branches.push("m.sender_pubkey = ?2 AND m.recipient_pubkey <> ?1 AND EXISTS (SELECT 1 FROM message_recipients mr WHERE mr.message_id = m.id AND mr.recipient_pubkey = ?1)");
        }
        if one == other {
            branches.truncate(1);
        }
        let direct: Vec<String> = branches.iter().map(|who| format!("{who} AND {IS_DIRECT}")).collect();
        self.page(&direct, &[&one[..], &other[..]], before, limit)
    }

    /// The page of a group that ends before `before`, as `reader` may
    /// have it: what they wrote, and what was addressed to them when it
    /// was sent. Someone who joined later has nothing from before.
    pub fn group_page(&self, reader: &Key, group_id: &[u8], before: Option<Place>, limit: u32) -> Result<Page> {
        let theirs = format!("m.group_id = ?2 AND (m.sender_pubkey = ?1 OR m.recipient_pubkey = ?1 OR {ADDRESSED})");
        self.page(&[theirs], &[&reader[..], group_id], before, limit)
    }

    /// The newest rows before a place that match any branch. Each branch
    /// is read by itself, along an index in time order, so what is never
    /// shown is never read.
    fn page(&self, branches: &[String], args: &[&[u8]; 2], before: Option<Place>, limit: u32) -> Result<Page> {
        let before = before.unwrap_or(Place::END);
        let wanted = i64::from(limit) + 1;
        let each: Vec<String> = branches
            .iter()
            .map(|which| format!("SELECT * FROM (SELECT {COLUMNS} FROM user_messages m WHERE {which} AND m.timestamp <= ?3 AND (m.timestamp < ?3 OR m.id < ?4) ORDER BY m.timestamp DESC, m.id DESC LIMIT ?5)"))
            .collect();
        let sql = format!("SELECT * FROM ({}) ORDER BY timestamp DESC, id DESC LIMIT ?5", each.join(" UNION ALL "));
        let mut stmt = self.conn.prepare_cached(&sql)?;
        let rows = stmt.query_map(params![args[0], args[1], before.timestamp as i64, before.row, wanted], raw_row)?;
        let mut rows = rows.collect::<rusqlite::Result<Vec<_>>>()?;
        let more = rows.len() > limit as usize;
        rows.truncate(limit as usize);
        let older = rows.last().filter(|_| more).map(|r| Place { timestamp: r.timestamp, row: r.id });
        Ok(Page { messages: self.messages_from_rows(&rows)?, older })
    }

    /// The newest messages `reader` wrote or was sent, over all chats.
    pub fn message_store_fetch_recent(&self, reader: &Key, limit: u32) -> Result<Vec<Message>> {
        // Most people are in most of what is said in a family, so
        // walking back from now soon finds enough. Someone with few
        // messages would walk through everyone's, so theirs are looked
        // up by who they are for.
        const FEW: i64 = 5000;
        let addressed: i64 = self.conn.prepare_cached(
            "SELECT (SELECT COUNT(*) FROM (SELECT 1 FROM message_session_recipients WHERE recipient_pubkey = ?1 LIMIT ?2)) + (SELECT COUNT(*) FROM (SELECT 1 FROM message_recipients WHERE recipient_pubkey = ?1 LIMIT ?2))",
        )?.query_row(params![&reader[..], FEW], |row| row.get(0))?;
        let sql = if addressed < FEW {
            let newest = |column: &str| format!("SELECT * FROM (SELECT id FROM user_messages WHERE {column} = ?1 ORDER BY timestamp DESC, id DESC LIMIT ?2)");
            format!("SELECT {COLUMNS} FROM user_messages m WHERE m.id IN ({} UNION {} UNION SELECT message_id FROM message_session_recipients WHERE recipient_pubkey = ?1 UNION SELECT message_id FROM message_recipients WHERE recipient_pubkey = ?1) ORDER BY m.timestamp DESC, m.id DESC LIMIT ?2", newest("sender_pubkey"), newest("recipient_pubkey"))
        } else {
            format!("SELECT {COLUMNS} FROM user_messages m INDEXED BY idx_user_messages_timestamp WHERE (m.sender_pubkey = ?1 OR m.recipient_pubkey = ?1 OR {ADDRESSED}) ORDER BY m.timestamp DESC, m.id DESC LIMIT ?2")
        };
        let mut stmt = self.conn.prepare_cached(&sql)?;
        let rows = stmt.query_map(params![&reader[..], i64::from(limit)], raw_row)?;
        let rows = rows.collect::<rusqlite::Result<Vec<_>>>()?;
        self.messages_from_rows(&rows)
    }

    /// Everyone `person` has a chat with, and when it was last written
    /// in, newest first. A group's post is no chat with its writer.
    pub fn message_store_fetch_conversations(&self, person: &Key, limit: u32) -> Result<ConversationList> {
        let mut last: std::collections::BTreeMap<Vec<u8>, u64> = Default::default();
        for (mine, theirs) in [("sender_pubkey", "recipient_pubkey"), ("recipient_pubkey", "sender_pubkey")] {
            // From one name to the next along the index, not over every message.
            let sql = format!(
                "WITH RECURSIVE partner(key) AS (
                    SELECT MIN({theirs}) FROM user_messages WHERE {mine} = ?1
                    UNION ALL
                    SELECT (SELECT MIN({theirs}) FROM user_messages WHERE {mine} = ?1 AND {theirs} > partner.key) FROM partner WHERE partner.key IS NOT NULL
                 )
                 SELECT key, (SELECT m.timestamp FROM user_messages m WHERE m.{mine} = ?1 AND m.{theirs} = partner.key AND {IS_DIRECT} ORDER BY m.timestamp DESC LIMIT 1) FROM partner WHERE key IS NOT NULL"
            );
            let mut stmt = self.conn.prepare_cached(&sql)?;
            let rows = stmt.query_map(params![&person[..]], |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Option<i64>>(1)?)))?;
            for row in rows {
                if let (key, Some(at)) = row? {
                    let known = last.entry(key).or_default();
                    *known = (*known).max(at as u64);
                }
            }
        }
        if self.has_shared_directs()? {
            let mut stmt = self.conn.prepare_cached(&format!(
                "SELECT m.sender_pubkey, MAX(m.timestamp) FROM message_recipients mr JOIN user_messages m ON m.id = mr.message_id WHERE mr.recipient_pubkey = ?1 AND {IS_DIRECT} GROUP BY m.sender_pubkey"
            ))?;
            let rows = stmt.query_map(params![&person[..]], |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, i64>(1)?)))?;
            for row in rows {
                let (key, at) = row?;
                let known = last.entry(key).or_default();
                *known = (*known).max(at as u64);
            }
        }
        let mut chats: Vec<(Vec<u8>, u64)> = last.into_iter().collect();
        chats.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        chats.truncate(limit as usize);
        let conversations: Vec<ConversationSummary> = chats
            .into_iter()
            .map(|(partner_pubkey, last_message_timestamp)| ConversationSummary {
                partner_pubkey,
                last_message_timestamp,
                unread_count: 0,
                last_message_preview: Vec::new(),
            })
            .collect();
        let total_count = conversations.len() as u32;
        Ok(ConversationList { conversations, total_count })
    }

    /// The newest message of every chat `reader` is in, one-on-one and
    /// in groups: what the list of chats says was last written.
    pub fn newest_of_each_chat(&self, reader: &Key) -> Result<Vec<Message>> {
        let mut newest = Vec::new();
        for chat in self.message_store_fetch_conversations(reader, 100)?.conversations {
            if let Ok(partner) = Key::try_from(chat.partner_pubkey.as_slice()) {
                newest.extend(self.direct_page(reader, &partner, None, 1)?.messages);
            }
        }
        let mut stmt = self.conn.prepare_cached("SELECT group_id FROM conversation_members WHERE member_pubkey = ?1")?;
        let groups = stmt.query_map(params![&reader[..]], |row| row.get::<_, Vec<u8>>(0))?.collect::<rusqlite::Result<Vec<_>>>()?;
        for group in groups {
            newest.extend(self.group_page(reader, &group, None, 1)?.messages);
        }
        Ok(newest)
    }

    /// Whether any one-on-one message here went to more than one person,
    /// as very old apps could send them. No app does today, and finding
    /// such messages costs a look at every message of a person, so it is
    /// asked once and then remembered.
    fn has_shared_directs(&self) -> Result<bool> {
        if let Some(known) = self.shared_directs.get() {
            return Ok(known);
        }
        let any = self.conn.query_row(
            &format!("SELECT EXISTS (SELECT 1 FROM message_recipients mr JOIN user_messages m ON m.id = mr.message_id WHERE mr.recipient_pubkey <> m.recipient_pubkey AND mr.recipient_pubkey <> m.sender_pubkey AND {IS_DIRECT})"),
            [],
            |row| row.get(0),
        )?;
        self.shared_directs.set(Some(any));
        Ok(any)
    }

    /// Write down the digest of each stored message that has none yet:
    /// one just stored, or all from before digests were kept.
    pub(crate) fn message_digests_fill(&self) -> Result<usize> {
        let mut filled = 0;
        loop {
            let rows = {
                let mut stmt = self.conn.prepare_cached(&format!("SELECT {COLUMNS} FROM user_messages m WHERE m.digest IS NULL ORDER BY m.id LIMIT 1000"))?;
                let rows = stmt.query_map([], raw_row)?;
                rows.collect::<rusqlite::Result<Vec<_>>>()?
            };
            if rows.is_empty() {
                return Ok(filled);
            }
            let tx = self.conn.unchecked_transaction()?;
            for row in &rows {
                // One that can't be put together is never given to anyone; an empty
                // digest says that it was looked at.
                let digest = self.reconstruct_message(row)?.map(|m| message_store_compute_digest(&m).to_vec()).unwrap_or_default();
                tx.prepare_cached("UPDATE user_messages SET digest = ?1 WHERE id = ?2")?.execute(params![digest, row.id])?;
            }
            tx.commit()?;
            filled += rows.len();
        }
    }

    pub(crate) fn message_with_digest_exists(&self, digest: &[u8; 32]) -> Result<bool> {
        Ok(self.conn.prepare_cached("SELECT EXISTS (SELECT 1 FROM user_messages WHERE digest = ?1)")?.query_row(params![&digest[..]], |row| row.get(0))?)
    }

    /// The digests of the messages from `from` up to, not including, `until`, in order.
    pub fn message_digests_between(&self, from: u64, until: u64) -> Result<Vec<[u8; 32]>> {
        let mut stmt = self.conn.prepare_cached("SELECT DISTINCT digest FROM user_messages WHERE timestamp >= ?1 AND timestamp < ?2 AND length(digest) = 32 ORDER BY digest")?;
        let rows = stmt.query_map(params![from.min(i64::MAX as u64) as i64, until.min(i64::MAX as u64) as i64], |row| row.get::<_, [u8; 32]>(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn message_digests_of_month(&self, month: u64) -> Result<Vec<[u8; 32]>> {
        self.message_digests_between(month.saturating_mul(MONTH_SECONDS), month.saturating_add(1).saturating_mul(MONTH_SECONDS))
    }

    /// What each month holds, for another box to compare with its own.
    pub fn message_months(&self) -> Result<Vec<Month>> {
        let mut stmt = self.conn.prepare_cached("SELECT DISTINCT timestamp / ?1, digest FROM user_messages WHERE length(digest) = 32 ORDER BY 1, 2")?;
        let mut rows = stmt.query(params![MONTH_SECONDS as i64])?;
        let mut months: Vec<(u64, Vec<u8>)> = Vec::new();
        while let Some(row) = rows.next()? {
            let (month, digest) = (row.get::<_, i64>(0)? as u64, row.get::<_, [u8; 32]>(1)?);
            match months.last_mut() {
                Some((last, digests)) if *last == month => digests.extend(digest),
                _ => months.push((month, digest.to_vec())),
            }
        }
        Ok(months.into_iter().map(|(month, digests)| Month { month, count: digests.len() / 32, hash: sha256(&digests) }).collect())
    }

    /// The stored messages with these digests, whole: with their
    /// oversight copies, so another of the family's boxes keeps them too.
    pub fn message_store_fetch_by_digests(&self, wanted: &[[u8; 32]]) -> Result<Vec<Message>> {
        let mut stmt = self.conn.prepare_cached(&format!("SELECT {COLUMNS} FROM user_messages m WHERE m.digest = ?1 LIMIT 1"))?;
        let mut out = Vec::new();
        for digest in wanted {
            for row in stmt.query_map(params![&digest[..]], raw_row)? {
                let row = row?;
                if let Some(mut message) = self.reconstruct_message(&row)? {
                    let keywraps = self.message_oversight(row.id)?;
                    if !keywraps.is_empty() {
                        message.oversight = Some(crate::proto::OversightCopies { keywraps });
                    }
                    out.push(message);
                }
            }
        }
        Ok(out)
    }

    #[cfg(test)]
    pub fn message_store_fetch_conversation(&self, one: &Key, other: &Key, limit: u32) -> Result<Vec<Message>> {
        Ok(self.direct_page(one, other, None, limit)?.messages)
    }

    /// Every stored message, oldest first, whole.
    #[cfg(test)]
    pub(crate) fn message_store_all_messages(&self) -> Result<Vec<Message>> {
        let digests: Vec<[u8; 32]> = {
            let mut stmt = self.conn.prepare("SELECT digest FROM user_messages ORDER BY id")?;
            let rows = stmt.query_map([], |row| row.get(0))?;
            rows.collect::<rusqlite::Result<_>>()?
        };
        self.message_store_fetch_by_digests(&digests)
    }

    #[cfg(test)]
    pub fn message_store_all_digests(&self) -> Result<Vec<[u8; 32]>> {
        self.message_digests_between(0, i64::MAX as u64)
    }
}

fn raw_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawMessageRow> {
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
}
