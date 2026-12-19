//! What is on the photo wall.

use rusqlite::params;

use crate::store::{GOSSIP_SEEN_DIGEST_SIZE, location_store_compute_digest_envelope, Result, Store};

/// One row of the `photo_posts` projection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhotoPostRow {
    pub post_id: Vec<u8>,
    pub blob_id: Vec<u8>,
    pub caption: String,
    pub poster_member_pubkey: Vec<u8>,
    pub poster_device_pubkey: Vec<u8>,
    pub created_at: u64,
    pub envelope_id: i64,
    pub envelope_digest: [u8; GOSSIP_SEEN_DIGEST_SIZE],
    pub payload: Vec<u8>,
}

/// One row of the photo-wall listing: a live photo blob
/// left-joined with its post (if any) and comment count.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhotoWallRow {
    pub post_id: Option<Vec<u8>>,
    pub blob_id: Vec<u8>,
    pub caption: String,
    pub poster_member_pubkey: Vec<u8>,
    pub poster_device_pubkey: Vec<u8>,
    pub created_at: u64,
    pub blob_created_at: u64,
    pub size: u64,
    pub kind: String,
    pub filename: String,
    pub comment_count: i64,
}

impl Store {
    pub fn photo_posts_project_pending(&self) -> Result<usize> {
        let watermark: i64 = {
            let mut stmt = self
                .conn
                .prepare("SELECT value FROM photo_posts_meta WHERE key = 'last_envelope_id'")?;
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
            params![crate::photoposts::CONTENT_PHOTO_POST as i64, watermark],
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
                eprintln!("photo_posts: projection skipped envelope {id}: cannot reconstruct");
                continue;
            };
            let record = match crate::photoposts::parse_photo_post_payload(
                &envelope.payload_ciphertext,
            ) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("photo_posts: projection skipped envelope {id}: {e}");
                    continue;
                }
            };
            let digest = location_store_compute_digest_envelope(&envelope);
            if self.photo_post_apply(&record, *id, &digest)? {
                applied += 1;
            }
        }
        if max_id > watermark {
            self.conn.execute(
                "INSERT INTO photo_posts_meta (key, value) VALUES ('last_envelope_id', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![max_id],
            )?;
        }
        Ok(applied)
    }

    fn photo_post_apply(
        &self,
        record: &crate::photoposts::PhotoPostRecord,
        envelope_id: i64,
        envelope_digest: &[u8; GOSSIP_SEEN_DIGEST_SIZE],
    ) -> Result<bool> {
        let exists: bool = {
            let mut stmt = self
                .conn
                .prepare("SELECT 1 FROM photo_posts WHERE envelope_digest = ? LIMIT 1")?;
            let mut rows = stmt.query(params![&envelope_digest[..]])?;
            rows.next()?.is_some()
        };
        if exists {
            return Ok(false);
        }
        // Later created_at replaces; older or equal does not.
        let current_created: Option<i64> = {
            let mut stmt = self
                .conn
                .prepare("SELECT created_at FROM photo_posts WHERE blob_id = ?")?;
            let mut rows = stmt.query(params![&record.blob_id[..]])?;
            match rows.next()? {
                Some(row) => Some(row.get(0)?),
                None => None,
            }
        };
        if let Some(cur) = current_created {
            if (record.created_at as i64) <= cur {
                return Ok(false);
            }
        }
        self.conn.execute(
            "INSERT INTO photo_posts (blob_id, post_id, caption, poster_member_pubkey, poster_device_pubkey, created_at, envelope_id, envelope_digest, payload) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(blob_id) DO UPDATE SET post_id = excluded.post_id, caption = excluded.caption, poster_member_pubkey = excluded.poster_member_pubkey, poster_device_pubkey = excluded.poster_device_pubkey, created_at = excluded.created_at, envelope_id = excluded.envelope_id, envelope_digest = excluded.envelope_digest, payload = excluded.payload",
            params![
                &record.blob_id[..],
                &record.post_id[..],
                record.caption,
                &record.poster_member_pubkey[..],
                &record.poster_device_pubkey[..],
                record.created_at as i64,
                envelope_id,
                &envelope_digest[..],
                crate::photoposts::photo_post_payload_json(record),
            ],
        )?;
        Ok(true)
    }

    pub fn photo_posts_list(&self) -> Result<Vec<PhotoPostRow>> {
        self.photo_posts_project_pending()?;
        let mut stmt = self.conn.prepare(
            "SELECT post_id, blob_id, caption, poster_member_pubkey, poster_device_pubkey, created_at, envelope_id, envelope_digest, payload FROM photo_posts ORDER BY created_at DESC, blob_id DESC",
        )?;
        let rows = stmt.query_map(params![], |row| {
            let mut digest = [0u8; GOSSIP_SEEN_DIGEST_SIZE];
            let blob: Vec<u8> = row.get(7)?;
            if blob.len() == GOSSIP_SEEN_DIGEST_SIZE {
                digest.copy_from_slice(&blob);
            }
            Ok(PhotoPostRow {
                post_id: row.get(0)?,
                blob_id: row.get(1)?,
                caption: row.get(2)?,
                poster_member_pubkey: row.get(3)?,
                poster_device_pubkey: row.get(4)?,
                created_at: row.get::<_, i64>(5)? as u64,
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

    pub fn photo_wall_posts(&self) -> Result<Vec<PhotoWallRow>> {
        self.blobs_project_pending()?;
        self.photo_posts_project_pending()?;
        self.photo_comments_project_pending()?;
        let mut stmt = self.conn.prepare(
            "SELECT b.blob_id, p.post_id, COALESCE(p.caption, ''), COALESCE(p.poster_member_pubkey, b.sender_member_pubkey), COALESCE(p.poster_device_pubkey, b.sender_device_pubkey), COALESCE(p.created_at, b.created_at), b.created_at, b.size, b.kind, b.filename, (SELECT COUNT(*) FROM photo_comments c WHERE c.photo_blob_id = b.blob_id) FROM blobs b LEFT JOIN photo_posts p ON p.blob_id = b.blob_id WHERE b.kind = 'photo' AND b.deleted = 0 ORDER BY COALESCE(p.created_at, b.created_at) DESC, b.blob_id DESC",
        )?;
        let rows = stmt.query_map(params![], |row| {
            Ok(PhotoWallRow {
                blob_id: row.get(0)?,
                post_id: row.get(1)?,
                caption: row.get(2)?,
                poster_member_pubkey: row.get(3)?,
                poster_device_pubkey: row.get(4)?,
                created_at: row.get::<_, i64>(5)? as u64,
                blob_created_at: row.get::<_, i64>(6)? as u64,
                size: row.get::<_, i64>(7)? as u64,
                kind: row.get(8)?,
                filename: row.get(9)?,
                comment_count: row.get(10)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }
}
