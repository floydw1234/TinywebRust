//! House announcements.

use rusqlite::params;

use crate::store::{GOSSIP_SEEN_DIGEST_SIZE, location_store_compute_digest_envelope, Result, Store};

/// One row of the `house_announcements` projection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HouseAnnouncementRow {
    pub text: String,
    pub created_at: u64,
    pub actor_member_pubkey: Vec<u8>,
    pub actor_device_pubkey: Vec<u8>,
    pub envelope_id: i64,
    pub envelope_digest: [u8; GOSSIP_SEEN_DIGEST_SIZE],
    pub payload: Vec<u8>,
    /// How long the poster asked it to show, read from the signed payload.
    pub show_for_seconds: u64,
}

impl HouseAnnouncementRow {
    /// The Unix second this message stops showing.
    pub fn show_until(&self) -> u64 {
        crate::intercom::show_until(self.created_at, self.show_for_seconds)
    }
}

impl Store {
    pub fn house_announcements_project_pending(&self) -> Result<usize> {
        let watermark: i64 = {
            let mut stmt = self
                .conn
                .prepare("SELECT value FROM house_announcements_meta WHERE key = 'last_envelope_id'")?;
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
            params![crate::intercom::CONTENT_HOUSE_ANNOUNCEMENT as i64, watermark],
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
                    "house_announcements: projection skipped envelope {id}: cannot reconstruct"
                );
                continue;
            };
            // The one verify path is the only attribution: an
            // envelope it refuses is skipped, never re-attributed.
            let record = match crate::intercom::verify_house_announcement_envelope(
                self,
                &envelope,
                u64::MAX,
            ) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("house_announcements: projection skipped envelope {id}: {e}");
                    continue;
                }
            };
            let digest = location_store_compute_digest_envelope(&envelope);
            if self.house_announcement_apply(&record, *id, &digest, &envelope.payload_ciphertext)? {
                applied += 1;
            }
        }
        if max_id > watermark {
            self.conn.execute(
                "INSERT INTO house_announcements_meta (key, value) VALUES ('last_envelope_id', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![max_id],
            )?;
        }
        Ok(applied)
    }

    fn house_announcement_apply(
        &self,
        record: &crate::intercom::HouseAnnouncementRecord,
        envelope_id: i64,
        envelope_digest: &[u8; GOSSIP_SEEN_DIGEST_SIZE],
        payload: &[u8],
    ) -> Result<bool> {
        {
            let mut stmt = self
                .conn
                .prepare("SELECT 1 FROM house_announcements WHERE envelope_digest = ? LIMIT 1")?;
            let mut rows = stmt.query(params![&envelope_digest[..]])?;
            if rows.next()?.is_some() {
                return Ok(false);
            }
        }
        self.conn.execute(
            "INSERT INTO house_announcements (text, created_at, actor_member_pubkey, actor_device_pubkey, envelope_id, envelope_digest, payload) VALUES (?, ?, ?, ?, ?, ?, ?)",
            params![
                record.text,
                record.created_at as i64,
                &record.actor_member_pubkey[..],
                &record.actor_device_pubkey[..],
                envelope_id,
                &envelope_digest[..],
                payload,
            ],
        )?;
        Ok(true)
    }

    /// The newest messages that still show at `now`, at most `limit`
    /// (never more than the list cap). Expired ones are left out before
    /// the cap is counted, so short messages never push out a live
    /// longer one; they stay stored.
    pub fn house_announcements_list(&self, limit: usize, now: u64) -> Result<Vec<HouseAnnouncementRow>> {
        self.house_announcements_project_pending()?;
        let cap = limit.min(crate::intercom::ANNOUNCEMENTS_LIST_CAP);
        let oldest_that_can_show = now.saturating_sub(crate::intercom::LONGEST_SHOW_FOR_SECONDS);
        let mut stmt = self.conn.prepare(
            "SELECT text, created_at, actor_member_pubkey, actor_device_pubkey, envelope_id, envelope_digest, payload FROM house_announcements WHERE created_at > ? ORDER BY envelope_id DESC",
        )?;
        let rows = stmt.query_map(params![oldest_that_can_show.min(i64::MAX as u64) as i64], |row| {
            let mut digest = [0u8; GOSSIP_SEEN_DIGEST_SIZE];
            let blob: Vec<u8> = row.get(5)?;
            digest.copy_from_slice(&blob);
            Ok(HouseAnnouncementRow {
                text: row.get(0)?,
                created_at: row.get::<_, i64>(1)? as u64,
                actor_member_pubkey: row.get(2)?,
                actor_device_pubkey: row.get(3)?,
                envelope_id: row.get(4)?,
                envelope_digest: digest,
                payload: row.get(6)?,
                show_for_seconds: 0,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            let mut row = r?;
            // Every stored payload passed the same parse on arrival.
            let Ok(payload) = crate::intercom::parse_house_announcement_payload(&row.payload) else {
                continue;
            };
            row.show_for_seconds = payload.show_for_seconds;
            if !crate::intercom::still_shows(row.created_at, row.show_for_seconds, now) {
                continue;
            }
            out.push(row);
            if out.len() >= cap {
                break;
            }
        }
        Ok(out)
    }
}
