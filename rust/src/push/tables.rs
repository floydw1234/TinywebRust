//! Which phones can be woken, what each person wants to hear of, and
//! what they have not heard yet.

use rusqlite::params;

use crate::store::{blob_to_array, PUBKEY_SIZE, Result, Store};

/// One row of the `push_tokens` table: one device's push
/// token for waking a closed phone app (APNs/FCM). Registered
/// by `POST /push/register`, keyed by (device, platform) so a
/// device holds at most one token per platform.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushTokenRecord {
    pub member_pubkey: [u8; PUBKEY_SIZE],
    pub device_pubkey: [u8; PUBKEY_SIZE],
    /// One of [`crate::push::PUSH_PLATFORMS`].
    pub platform: String,
    pub token: String,
    /// `sandbox` or `production`.
    pub environment: String,
    pub updated_at: u64,
}

impl Store {
    /// Upsert one device's push token on (device, platform):
    /// a re-registration replaces token/environment/member and
    /// stamps `updated_at` (the store half of
    /// `POST /push/register`).
    pub fn push_token_upsert(
        &self,
        member_pubkey: &[u8; PUBKEY_SIZE],
        device_pubkey: &[u8; PUBKEY_SIZE],
        platform: &str,
        token: &str,
        environment: &str,
        now: u64,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO push_tokens (member_pubkey, device_pubkey, platform, token, environment, updated_at) VALUES (?, ?, ?, ?, ?, ?) \
             ON CONFLICT(device_pubkey, platform) DO UPDATE SET member_pubkey = excluded.member_pubkey, token = excluded.token, environment = excluded.environment, updated_at = excluded.updated_at",
            params![&member_pubkey[..], &device_pubkey[..], platform, token, environment, now as i64],
        )?;
        Ok(())
    }

    /// The push token recorded for (device, platform),
    /// `Ok(None)` when none.
    pub fn push_token_get(
        &self,
        device_pubkey: &[u8; PUBKEY_SIZE],
        platform: &str,
    ) -> Result<Option<PushTokenRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT member_pubkey, device_pubkey, platform, token, environment, updated_at FROM push_tokens WHERE device_pubkey = ? AND platform = ?",
        )?;
        let mut rows = stmt.query(params![&device_pubkey[..], platform])?;
        match rows.next()? {
            Some(row) => Ok(Some(push_token_from_row(row)?)),
            None => Ok(None),
        }
    }

    /// Every push token belonging to `member_pubkey`, ordered
    /// by device then platform (the wake trigger's work list).
    pub fn push_tokens_for_member(
        &self,
        member_pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<Vec<PushTokenRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT member_pubkey, device_pubkey, platform, token, environment, updated_at FROM push_tokens WHERE member_pubkey = ? ORDER BY device_pubkey ASC, platform ASC",
        )?;
        let rows = stmt.query_map(params![&member_pubkey[..]], push_token_from_row)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Delete the (device, platform) row. Returns whether a
    /// row changed (unregister and dead-token pruning).
    pub fn push_token_delete(
        &self,
        device_pubkey: &[u8; PUBKEY_SIZE],
        platform: &str,
    ) -> Result<bool> {
        let changed = self.conn.execute(
            "DELETE FROM push_tokens WHERE device_pubkey = ? AND platform = ?",
            params![&device_pubkey[..], platform],
        )?;
        Ok(changed > 0)
    }
}

/// One row of `notification_controls`: the stored half of a
/// member's notification controls, kept by their family. They also
/// decide what the family's neighborhoods may notify them of. Only explicitly set categories are
/// stored; everything else reads as the push module's defaults.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotificationControlRecord {
    pub member_pubkey: [u8; PUBKEY_SIZE],
    /// Explicit per-category choices: category name -> level
    /// name (`instant` | `digest` | `off`), as written.
    pub categories: std::collections::BTreeMap<String, String>,
    /// Members whose messages this user has muted (hex keys).
    pub muted_senders: Vec<[u8; PUBKEY_SIZE]>,
    /// Quiet-hours start/end as minutes of day, both set or both `None`.
    pub quiet_start: Option<u32>,
    pub quiet_end: Option<u32>,
    /// Founder-controlled content-preview opt-in.
    pub content_preview: bool,
    pub updated_at: u64,
    pub updated_by: Option<[u8; PUBKEY_SIZE]>,
}

/// One thing a member is notified of (`notification_digest_queue`),
/// kept for a day so their phones can ask what happened. It is
/// undelivered until a wake for it was handed over, or a phone
/// was told.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DigestQueueEntry {
    pub id: i64,
    pub member_pubkey: [u8; PUBKEY_SIZE],
    pub category: String,
    pub actor_pubkey: Option<[u8; PUBKEY_SIZE]>,
    /// The neighborhood it happened in, by name; empty for home.
    pub neighborhood: String,
    pub created_at: u64,
}

impl Store {
    /// A neighborhood holds no phones and nobody's notification settings:
    /// each family's box notifies its own people
    /// (`crate::neighborhood::notices`).
    pub(crate) fn drop_phone_tables(&self) -> Result<()> {
        Ok(self.conn.execute_batch(
            "DROP TABLE IF EXISTS push_tokens;
             DROP TABLE IF EXISTS notification_controls;
             DROP TABLE IF EXISTS notification_digest_queue;",
        )?)
    }

    /// The stored control record for `member` in this dataset,
    /// `Ok(None)` when never written (defaults then apply).
    pub fn notification_control_get(
        &self,
        member: &[u8; PUBKEY_SIZE],
    ) -> Result<Option<NotificationControlRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT member_pubkey, categories, muted_senders, quiet_start, quiet_end, content_preview, updated_at, updated_by FROM notification_controls WHERE member_pubkey = ?",
        )?;
        let mut rows = stmt.query(params![&member[..]])?;
        match rows.next()? {
            Some(row) => Ok(Some(notification_control_from_row(row)?)),
            None => Ok(None),
        }
    }

    /// The one write of a control record: upsert the whole row
    /// for `member` in this dataset. Callers merge partial
    /// updates into the stored record before calling, so this
    /// stays the single writer and single format.
    pub fn notification_control_put(&self, record: &NotificationControlRecord) -> Result<()> {
        let categories = serde_json::to_string(&record.categories)
            .map_err(|_| crate::store::invalid("control categories do not serialize"))?;
        let muted: Vec<String> = record
            .muted_senders
            .iter()
            .map(|k| crate::store::hex_encode_bytes(k))
            .collect();
        let muted = serde_json::to_string(&muted)
            .map_err(|_| crate::store::invalid("muted senders do not serialize"))?;
        self.conn.execute(
            "INSERT INTO notification_controls (member_pubkey, categories, muted_senders, quiet_start, quiet_end, content_preview, updated_at, updated_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT(member_pubkey) DO UPDATE SET categories = excluded.categories, muted_senders = excluded.muted_senders, quiet_start = excluded.quiet_start, quiet_end = excluded.quiet_end, content_preview = excluded.content_preview, updated_at = excluded.updated_at, updated_by = excluded.updated_by",
            params![
                &record.member_pubkey[..],
                categories,
                muted,
                record.quiet_start.map(|m| m as i64),
                record.quiet_end.map(|m| m as i64),
                record.content_preview as i64,
                record.updated_at as i64,
                record.updated_by.as_ref().map(|k| &k[..]),
            ],
        )?;
        Ok(())
    }

    /// Write down one event for `member`. Returns its id.
    pub fn notification_digest_enqueue(
        &self,
        member: &[u8; PUBKEY_SIZE],
        category: &str,
        actor: Option<&[u8; PUBKEY_SIZE]>,
        neighborhood: &str,
        now: u64,
    ) -> Result<i64> {
        self.conn.execute(
            "INSERT INTO notification_digest_queue (member_pubkey, category, actor_pubkey, neighborhood, created_at, delivered) VALUES (?, ?, ?, ?, ?, 0)",
            params![&member[..], category, actor.map(|k| &k[..]), neighborhood, now as i64],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// The highest id ever given to an entry, 0 before the first.
    pub fn notification_digest_latest_id(&self) -> Result<i64> {
        Ok(self.conn.query_row(
            "SELECT COALESCE((SELECT seq FROM sqlite_sequence WHERE name = 'notification_digest_queue'), 0)",
            [],
            |row| row.get(0),
        )?)
    }

    /// Entries for `member` numbered after `after` and not older than
    /// `since`, delivered or not: the newest fifty, oldest first.
    pub fn notification_digest_after(
        &self,
        member: &[u8; PUBKEY_SIZE],
        after: i64,
        since: u64,
    ) -> Result<Vec<DigestQueueEntry>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, member_pubkey, category, actor_pubkey, created_at, neighborhood FROM notification_digest_queue WHERE member_pubkey = ? AND id > ? AND created_at >= ? ORDER BY id DESC LIMIT 50",
        )?;
        let rows = stmt.query_map(params![&member[..], after, since as i64], digest_entry_from_row)?;
        let mut out = rows.collect::<rusqlite::Result<Vec<_>>>()?;
        out.reverse();
        Ok(out)
    }

    /// Forget the entries written before `before`.
    pub fn notification_digest_forget_before(&self, before: u64) -> Result<usize> {
        Ok(self.conn.execute(
            "DELETE FROM notification_digest_queue WHERE created_at < ?",
            params![before as i64],
        )?)
    }

    /// Undelivered digest entries for `member`, oldest first.
    pub fn notification_digest_pending(
        &self,
        member: &[u8; PUBKEY_SIZE],
    ) -> Result<Vec<DigestQueueEntry>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, member_pubkey, category, actor_pubkey, created_at, neighborhood FROM notification_digest_queue WHERE member_pubkey = ? AND delivered = 0 ORDER BY id ASC",
        )?;
        let rows = stmt.query_map(params![&member[..]], digest_entry_from_row)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Every undelivered digest entry in this dataset, oldest
    /// first: the digest flush's work list for one dataset.
    pub fn notification_digest_pending_all(&self) -> Result<Vec<DigestQueueEntry>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, member_pubkey, category, actor_pubkey, created_at, neighborhood FROM notification_digest_queue WHERE delivered = 0 ORDER BY id ASC",
        )?;
        let rows = stmt.query_map([], digest_entry_from_row)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Mark the given digest rows delivered (the drain half of
    /// the digest flush, called only after a wake for the row's
    /// member was handed to the transport). Returns how many
    /// rows changed.
    pub fn notification_digest_mark_delivered(&self, ids: &[i64]) -> Result<usize> {
        let mut changed = 0usize;
        for id in ids {
            changed += self.conn.execute(
                "UPDATE notification_digest_queue SET delivered = 1 WHERE id = ? AND delivered = 0",
                params![id],
            )?;
        }
        Ok(changed)
    }
}

fn digest_entry_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<DigestQueueEntry> {
    let member_blob: Vec<u8> = row.get(1)?;
    let actor_blob: Option<Vec<u8>> = row.get(3)?;
    Ok(DigestQueueEntry {
        id: row.get(0)?,
        member_pubkey: blob_to_array(&member_blob),
        category: row.get(2)?,
        actor_pubkey: actor_blob.as_deref().map(blob_to_array),
        created_at: row.get::<_, i64>(4)? as u64,
        neighborhood: row.get(5)?,
    })
}

fn notification_control_from_row(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<NotificationControlRecord> {
    let member_blob: Vec<u8> = row.get(0)?;
    let categories_text: String = row.get(1)?;
    let muted_text: String = row.get(2)?;
    let updated_by_blob: Option<Vec<u8>> = row.get(7)?;
    // Stored JSON is written only by `notification_control_put`;
    // a row that does not parse reads as empty rather than
    // guessing at a second format.
    let categories: std::collections::BTreeMap<String, String> =
        serde_json::from_str(&categories_text).unwrap_or_default();
    let muted_hex: Vec<String> = serde_json::from_str(&muted_text).unwrap_or_default();
    let muted_senders = muted_hex
        .iter()
        .filter_map(|h| crate::store::hex_text_to_pubkey(h))
        .collect();
    Ok(NotificationControlRecord {
        member_pubkey: blob_to_array(&member_blob),
        categories,
        muted_senders,
        quiet_start: row.get::<_, Option<i64>>(3)?.map(|m| m as u32),
        quiet_end: row.get::<_, Option<i64>>(4)?.map(|m| m as u32),
        content_preview: row.get::<_, i64>(5)? != 0,
        updated_at: row.get::<_, i64>(6)? as u64,
        updated_by: updated_by_blob.as_deref().map(blob_to_array),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn test_store() -> Store {
        let store = Store::open_in_memory().unwrap();
        store.init_schema().unwrap();
        store
    }

    #[test]
    fn control_record_round_trip_and_per_dataset_isolation() {
        let home = test_store();
        let hood = test_store();
        let member = [9u8; PUBKEY_SIZE];
        // Missing record in both datasets reads as no record.
        assert!(home.notification_control_get(&member).unwrap().is_none());
        let record = NotificationControlRecord {
            member_pubkey: member,
            categories: BTreeMap::from([
                ("direct_message".to_string(), "off".to_string()),
                ("photo_wall".to_string(), "instant".to_string()),
            ]),
            muted_senders: vec![[3u8; PUBKEY_SIZE]],
            quiet_start: Some(22 * 60),
            quiet_end: Some(7 * 60),
            content_preview: true,
            updated_at: 123,
            updated_by: Some([5u8; PUBKEY_SIZE]),
        };
        home.notification_control_put(&record).unwrap();
        assert_eq!(home.notification_control_get(&member).unwrap(), Some(record));
        // The other dataset's store holds nothing for this
        // member: controls are never borrowed across scopes.
        assert!(hood.notification_control_get(&member).unwrap().is_none());
    }

    #[test]
    fn digest_queue_round_trip() {
        let store = test_store();
        let member = [9u8; PUBKEY_SIZE];
        let actor = [4u8; PUBKEY_SIZE];
        store
            .notification_digest_enqueue(&member, "announcement", Some(&actor), "", 100)
            .unwrap();
        store
            .notification_digest_enqueue(&member, "bulletin", None, "", 101)
            .unwrap();
        let pending = store.notification_digest_pending(&member).unwrap();
        assert_eq!(pending.len(), 2);
        assert_eq!(pending[0].category, "announcement");
        assert_eq!(pending[0].actor_pubkey, Some(actor));
        assert_eq!(pending[1].category, "bulletin");
        assert!(store
            .notification_digest_pending(&[8u8; PUBKEY_SIZE])
            .unwrap()
            .is_empty());
    }

    #[test]
    fn digest_pending_all_and_mark_delivered_drains_only_marked() {
        let store = test_store();
        let other_store = test_store();
        let a = [9u8; PUBKEY_SIZE];
        let b = [8u8; PUBKEY_SIZE];
        store.notification_digest_enqueue(&a, "announcement", None, "", 100).unwrap();
        store.notification_digest_enqueue(&b, "bulletin", None, "", 101).unwrap();
        store.notification_digest_enqueue(&a, "bulletin", None, "", 102).unwrap();
        // Per-dataset isolation: the other store holds nothing.
        assert!(other_store.notification_digest_pending_all().unwrap().is_empty());
        let all = store.notification_digest_pending_all().unwrap();
        assert_eq!(all.len(), 3);
        assert_eq!(all[0].member_pubkey, a);
        assert_eq!(all[1].member_pubkey, b);
        // Drain only A's rows; B's stay queued.
        let a_ids: Vec<i64> = all.iter().filter(|r| r.member_pubkey == a).map(|r| r.id).collect();
        assert_eq!(store.notification_digest_mark_delivered(&a_ids).unwrap(), 2);
        // Re-marking is a no-op (already delivered).
        assert_eq!(store.notification_digest_mark_delivered(&a_ids).unwrap(), 0);
        let left = store.notification_digest_pending_all().unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].member_pubkey, b);
        assert!(store.notification_digest_pending(&a).unwrap().is_empty());
        assert_eq!(store.notification_digest_pending(&b).unwrap().len(), 1);
    }
}

fn push_token_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<PushTokenRecord> {
    let member_blob: Vec<u8> = row.get(0)?;
    let device_blob: Vec<u8> = row.get(1)?;
    Ok(PushTokenRecord {
        member_pubkey: blob_to_array(&member_blob),
        device_pubkey: blob_to_array(&device_blob),
        platform: row.get(2)?,
        token: row.get(3)?,
        environment: row.get(4)?,
        updated_at: row.get::<_, i64>(5)? as u64,
    })
}
