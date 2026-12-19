//! Comments under photos.

use rusqlite::params;

use crate::store::{GOSSIP_SEEN_DIGEST_SIZE, location_store_compute_digest_envelope, Result, Store};

/// One row of the `photo_comments` projection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhotoCommentRow {
    pub photo_blob_id: Vec<u8>,
    pub comment_id: Vec<u8>,
    pub text: String,
    pub created_at: u64,
    pub actor_member_pubkey: Vec<u8>,
    pub actor_device_pubkey: Vec<u8>,
    pub envelope_id: i64,
    pub envelope_digest: [u8; GOSSIP_SEEN_DIGEST_SIZE],
    pub payload: Vec<u8>,
}

impl Store {
    pub fn photo_comments_project_pending(&self) -> Result<usize> {
        let watermark: i64 = {
            let mut stmt = self
                .conn
                .prepare("SELECT value FROM photo_comments_meta WHERE key = 'last_envelope_id'")?;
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
            params![crate::photocomments::CONTENT_PHOTO_COMMENT as i64, watermark],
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
                eprintln!("photo_comments: projection skipped envelope {id}: cannot reconstruct");
                continue;
            };
            let record = match crate::photocomments::parse_photo_comment_payload(
                &envelope.payload_ciphertext,
            ) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("photo_comments: projection skipped envelope {id}: {e}");
                    continue;
                }
            };
            let digest = location_store_compute_digest_envelope(&envelope);
            if self.photo_comment_apply(&record, *id, &digest)? {
                applied += 1;
            }
        }
        if max_id > watermark {
            self.conn.execute(
                "INSERT INTO photo_comments_meta (key, value) VALUES ('last_envelope_id', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![max_id],
            )?;
        }
        Ok(applied)
    }

    fn photo_comment_apply(
        &self,
        record: &crate::photocomments::PhotoCommentRecord,
        envelope_id: i64,
        envelope_digest: &[u8; GOSSIP_SEEN_DIGEST_SIZE],
    ) -> Result<bool> {
        let exists: bool = {
            let mut stmt = self
                .conn
                .prepare("SELECT 1 FROM photo_comments WHERE envelope_digest = ? LIMIT 1")?;
            let mut rows = stmt.query(params![&envelope_digest[..]])?;
            rows.next()?.is_some()
        };
        if exists {
            return Ok(false);
        }
        self.conn.execute(
            "INSERT INTO photo_comments (photo_blob_id, comment_id, text, created_at, actor_member_pubkey, actor_device_pubkey, envelope_id, envelope_digest, payload) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            params![
                &record.photo_blob_id[..],
                &record.comment_id[..],
                record.text,
                record.created_at as i64,
                &record.actor_member_pubkey[..],
                &record.actor_device_pubkey[..],
                envelope_id,
                &envelope_digest[..],
                crate::photocomments::photo_comment_payload_json(record),
            ],
        )?;
        Ok(true)
    }

    pub fn photo_comments_for_blob(&self, photo_id: &[u8; 32], since: u64) -> Result<Vec<PhotoCommentRow>> {
        self.photo_comments_project_pending()?;
        let mut stmt = self.conn.prepare(
            "SELECT photo_blob_id, comment_id, text, created_at, actor_member_pubkey, actor_device_pubkey, envelope_id, envelope_digest, payload FROM photo_comments WHERE photo_blob_id = ? AND created_at > ? ORDER BY envelope_id ASC",
        )?;
        let rows = stmt.query_map(params![&photo_id[..], since as i64], |row| {
            let mut digest = [0u8; GOSSIP_SEEN_DIGEST_SIZE];
            let blob: Vec<u8> = row.get(7)?;
            digest.copy_from_slice(&blob);
            Ok(PhotoCommentRow {
                photo_blob_id: row.get(0)?,
                comment_id: row.get(1)?,
                text: row.get(2)?,
                created_at: row.get::<_, i64>(3)? as u64,
                actor_member_pubkey: row.get(4)?,
                actor_device_pubkey: row.get(5)?,
                envelope_id: row.get(6)?,
                envelope_digest: digest,
                payload: row.get(8)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }
}
