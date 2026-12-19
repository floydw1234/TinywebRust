//! The files a dataset knows of. Their bytes are kept beside the database.

use rusqlite::params;
use prost::Message as _;

use crate::store::{GOSSIP_SEEN_DIGEST_SIZE, location_store_compute_digest_envelope, Result, Store};
use crate::proto::BlobAnnouncement;

/// One row of the `blobs` projection (Phase D1): the newest
/// held version of one blob announcement. Derived from
/// `CONTENT_BLOB_ANNOUNCEMENT` envelopes in
/// `gossip_envelopes` (the source of truth) and rebuildable
/// at any time via [`Store::blobs_project_pending`]. The
/// ciphertext bytes themselves live out of band on disk,
/// named by `blob_id`; this row is only the index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobRecord {
    /// SHA-256 of the ciphertext (32 bytes).
    pub blob_id: Vec<u8>,
    /// Announced ciphertext size in bytes.
    pub size: u64,
    /// Coarse class claimed by the sender (photo/video/file).
    pub kind: String,
    /// Original filename metadata (may be empty).
    pub filename: String,
    /// The member who sent the blob.
    pub sender_member_pubkey: Vec<u8>,
    /// The device that sent it.
    pub sender_device_pubkey: Vec<u8>,
    /// Conversation id (16 bytes) or empty.
    pub group_id: Vec<u8>,
    /// Sender-session id (16 bytes) or empty.
    pub session_id: Vec<u8>,
    /// Creation time of the first version (epoch seconds).
    pub created_at: u64,
    /// The version clock: `updated_at` of the held version.
    pub updated_at: u64,
    /// True when the held version is a tombstone.
    pub deleted: bool,
    /// Digest of the envelope that carried the held version.
    pub envelope_digest: [u8; GOSSIP_SEEN_DIGEST_SIZE],
    /// The held version's serialized `BlobAnnouncement`.
    pub payload: Vec<u8>,
    /// Watch library mode (raw file bytes, no key wraps).
    pub library: bool,
}

impl Store {
    /// Fold every `CONTENT_BLOB_ANNOUNCEMENT` envelope stored
    /// since the last projection pass into the blobs table,
    /// in envelope order. Returns how many versions changed
    /// the projection. Called before every blobs read and
    /// every blob verification, so gossip arrivals project
    /// exactly like API submissions.
    pub fn blobs_project_pending(&self) -> Result<usize> {
        let watermark: i64 = {
            let mut stmt = self
                .conn
                .prepare("SELECT value FROM blobs_meta WHERE key = 'last_envelope_id'")?;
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
            params![crate::blobs::CONTENT_BLOB_ANNOUNCEMENT as i64, watermark],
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
                *id, *v as u32, *ct as u32, *sv as u32, *ts as u64, sender,
                gid.as_deref(), nonce, eph, payload, sig,
            )?;
            let Some(envelope) = envelope else {
                eprintln!("blobs: projection skipped envelope {id}: stored row cannot be reconstructed");
                continue;
            };
            let record = match BlobAnnouncement::decode(envelope.payload_ciphertext.as_slice()) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("blobs: projection skipped envelope {id}: payload does not decode as BlobAnnouncement: {e}");
                    continue;
                }
            };
            let digest = location_store_compute_digest_envelope(&envelope);
            if self.blob_apply_version(&record, &digest)? {
                applied += 1;
            }
        }
        if max_id > watermark {
            self.conn.execute(
                "INSERT INTO blobs_meta (key, value) VALUES ('last_envelope_id', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![max_id],
            )?;
        }
        Ok(applied)
    }

    /// Apply one blob version under the version rule: per
    /// blob id a strictly newer `updated_at` wins; at the
    /// same clock an identical payload is a no-op and a
    /// different payload wins only on greater envelope
    /// digest (deterministic convergence). The sender is
    /// immutable. Returns whether the projection changed.
    pub fn blob_apply_version(
        &self,
        record: &BlobAnnouncement,
        envelope_digest: &[u8; GOSSIP_SEEN_DIGEST_SIZE],
    ) -> Result<bool> {
        if record.blob_id.len() != crate::blobs::BLOB_ID_SIZE {
            return Ok(false);
        }
        if let Some(current) = self.blob_row(&record.blob_id)? {
            if current.sender_member_pubkey != record.sender_member_pubkey {
                eprintln!("blobs: projection ignored version naming a different sender");
                return Ok(false);
            }
            if record.updated_at < current.updated_at {
                return Ok(false);
            }
            if record.updated_at == current.updated_at {
                if record.encode_to_vec() == current.payload {
                    return Ok(false);
                }
                if envelope_digest[..] <= current.envelope_digest[..] {
                    return Ok(false);
                }
            }
        }
        self.conn.execute(
            "INSERT INTO blobs (blob_id, size, kind, filename, sender_member_pubkey, sender_device_pubkey, group_id, session_id, created_at, updated_at, deleted, envelope_digest, payload) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(blob_id) DO UPDATE SET size = excluded.size, kind = excluded.kind, filename = excluded.filename, sender_device_pubkey = excluded.sender_device_pubkey, group_id = excluded.group_id, session_id = excluded.session_id, updated_at = excluded.updated_at, deleted = excluded.deleted, envelope_digest = excluded.envelope_digest, payload = excluded.payload",
            params![
                &record.blob_id[..],
                record.size as i64,
                record.kind,
                record.filename,
                &record.sender_member_pubkey[..],
                &record.sender_device_pubkey[..],
                &record.group_id[..],
                &record.session_id[..],
                record.created_at as i64,
                record.updated_at as i64,
                record.deleted as i64,
                &envelope_digest[..],
                record.encode_to_vec(),
            ],
        )?;
        Ok(true)
    }

    fn blob_row(&self, blob_id: &[u8]) -> Result<Option<BlobRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT blob_id, size, kind, filename, sender_member_pubkey, sender_device_pubkey, group_id, session_id, created_at, updated_at, deleted, envelope_digest, payload FROM blobs WHERE blob_id = ?",
        )?;
        let mut rows = stmt.query(params![blob_id])?;
        match rows.next()? {
            Some(row) => Ok(Some(blob_from_row(row)?)),
            None => Ok(None),
        }
    }

    /// One blob's held announcement version (projection
    /// brought current first), `Ok(None)` when unknown. A
    /// tombstone IS returned (with `deleted` set).
    pub fn blob_get(&self, blob_id: &[u8]) -> Result<Option<BlobRecord>> {
        self.blobs_project_pending()?;
        self.blob_row(blob_id)
    }

    /// All held blob announcements, ordered by blob id.
    /// Tombstones are excluded unless `include_deleted`.
    pub fn blobs_list(&self, include_deleted: bool) -> Result<Vec<BlobRecord>> {
        self.blobs_project_pending()?;
        let mut stmt = self.conn.prepare(
            "SELECT blob_id, size, kind, filename, sender_member_pubkey, sender_device_pubkey, group_id, session_id, created_at, updated_at, deleted, envelope_digest, payload FROM blobs WHERE (deleted = 0 OR ?) ORDER BY blob_id ASC",
        )?;
        let rows = stmt.query_map(params![include_deleted as i64], blob_from_row)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }
}

fn blob_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<BlobRecord> {
    let digest_blob: Vec<u8> = row.get(11)?;
    let mut envelope_digest = [0u8; GOSSIP_SEEN_DIGEST_SIZE];
    if digest_blob.len() == GOSSIP_SEEN_DIGEST_SIZE {
        envelope_digest.copy_from_slice(&digest_blob);
    }
    let payload: Vec<u8> = row.get(12)?;
    let library = BlobAnnouncement::decode(payload.as_slice()).map(|a| a.library).unwrap_or(false);
    Ok(BlobRecord {
        blob_id: row.get(0)?,
        size: row.get::<_, i64>(1)? as u64,
        kind: row.get(2)?,
        filename: row.get(3)?,
        sender_member_pubkey: row.get(4)?,
        sender_device_pubkey: row.get(5)?,
        group_id: row.get::<_, Option<Vec<u8>>>(6)?.unwrap_or_default(),
        session_id: row.get::<_, Option<Vec<u8>>>(7)?.unwrap_or_default(),
        created_at: row.get::<_, i64>(8)? as u64,
        updated_at: row.get::<_, i64>(9)? as u64,
        deleted: row.get::<_, i64>(10)? != 0,
        envelope_digest,
        payload,
        library,
    })
}
