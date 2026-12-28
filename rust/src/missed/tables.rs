//! Notes left for someone who missed a call.

use rusqlite::params;
use prost::Message as _;

use crate::store::{GOSSIP_SEEN_DIGEST_SIZE, location_store_compute_digest_envelope, Result, Store};
use crate::proto::MissedCallNote;

/// One row of the `missed_notes` projection: one missed-call
/// note addressed to a callee. Append-only — every missed
/// call is its own row, read back newest first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MissedNoteRecord {
    pub call_id: Vec<u8>,
    pub caller_member_pubkey: Vec<u8>,
    pub caller_device_pubkey: Vec<u8>,
    pub callee_member_pubkey: Vec<u8>,
    pub created_at: u64,
    pub voice_blob_id: Vec<u8>,
    pub voice_duration_seconds: u64,
    pub voice_format: String,
    pub envelope_digest: [u8; GOSSIP_SEEN_DIGEST_SIZE],
    pub payload_bytes: Vec<u8>,
}

impl Store {
    /// Fold every held missed-note envelope not yet projected
    /// into `missed_notes`, in envelope order. Append-only: a
    /// re-projected envelope is never duplicated (guarded by
    /// envelope digest). Notes are sticky — no pruning.
    pub fn missed_notes_project_pending(&self) -> Result<usize> {
        let watermark: i64 = {
            let mut stmt = self
                .conn
                .prepare("SELECT value FROM missed_notes_meta WHERE key = 'last_envelope_id'")?;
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
            params![crate::missed::CONTENT_MISSED_CALL_NOTE as i64, watermark],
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
                eprintln!("missed: projection skipped envelope {id}: cannot reconstruct");
                continue;
            };
            let digest = location_store_compute_digest_envelope(&envelope);
            let record = match MissedCallNote::decode(envelope.payload_ciphertext.as_slice()) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("missed: projection skipped envelope {id}: {e}");
                    continue;
                }
            };
            let exists: bool = {
                let mut stmt = self
                    .conn
                    .prepare("SELECT 1 FROM missed_notes WHERE envelope_digest = ? LIMIT 1")?;
                let mut rows = stmt.query(params![&digest[..]])?;
                rows.next()?.is_some()
            };
            if exists {
                continue;
            }
            self.conn.execute(
                "INSERT INTO missed_notes (call_id, caller_member_pubkey, caller_device_pubkey, callee_member_pubkey, created_at, voice_blob_id, voice_duration_seconds, voice_format, envelope_digest, payload_bytes) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                params![
                    &record.call_id[..],
                    &record.caller_member_pubkey[..],
                    &record.caller_device_pubkey[..],
                    &record.callee_member_pubkey[..],
                    record.created_at as i64,
                    &record.voice_blob_id[..],
                    record.voice_duration_seconds as i64,
                    record.voice_format,
                    &digest[..],
                    envelope.payload_ciphertext
                ],
            )?;
            applied += 1;
        }
        if max_id > watermark {
            self.conn.execute(
                "INSERT INTO missed_notes_meta (key, value) VALUES ('last_envelope_id', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![max_id],
            )?;
        }
        Ok(applied)
    }

    /// Notes addressed to `callee` with `created_at > since`,
    /// newest first. A member only ever receives their own
    /// notes: the API layer passes the authenticated member.
    pub fn missed_notes_for_callee(
        &self,
        callee: &[u8],
        since: u64,
    ) -> Result<Vec<MissedNoteRecord>> {
        self.missed_notes_project_pending()?;
        let mut stmt = self.conn.prepare(
            "SELECT call_id, caller_member_pubkey, caller_device_pubkey, callee_member_pubkey, created_at, voice_blob_id, voice_duration_seconds, voice_format, envelope_digest, payload_bytes FROM missed_notes WHERE callee_member_pubkey = ? AND created_at > ? ORDER BY created_at DESC, id DESC",
        )?;
        let rows = stmt.query_map(params![callee, since as i64], missed_note_from_row)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Whether `member` may hear `blob_id`. A voice message is for the two
    /// people of the call; any other file is not this table's to refuse.
    /// Only a note from the person who uploaded the file (`uploader`) makes
    /// it one, or anybody could hide a picture by naming it in a note.
    pub fn may_hear(&self, blob_id: &[u8], uploader: &[u8], member: &[u8]) -> Result<bool> {
        self.missed_notes_project_pending()?;
        let mut stmt = self.conn.prepare(
            "SELECT callee_member_pubkey FROM missed_notes WHERE voice_blob_id = ? AND caller_member_pubkey = ?",
        )?;
        let called: Vec<Vec<u8>> =
            stmt.query_map(params![blob_id, uploader], |row| row.get(0))?.collect::<rusqlite::Result<_>>()?;
        Ok(called.is_empty() || member == uploader || called.iter().any(|callee| callee == member))
    }

    /// Whether any missed note references `voice_blob_id`
    /// (pending envelopes are projected first, as in
    /// [`Self::missed_notes_for_callee`]). Callers deciding
    /// blob-byte reclamation fail closed on `Err`.
    pub fn missed_notes_any_voice_blob(&self, voice_blob_id: &[u8]) -> Result<bool> {
        self.missed_notes_project_pending()?;
        let mut stmt = self.conn.prepare(
            "SELECT 1 FROM missed_notes WHERE voice_blob_id = ? LIMIT 1",
        )?;
        let mut rows = stmt.query(params![voice_blob_id])?;
        Ok(rows.next()?.is_some())
    }
}

fn missed_note_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<MissedNoteRecord> {
    let digest_blob: Vec<u8> = row.get(8)?;
    let mut envelope_digest = [0u8; GOSSIP_SEEN_DIGEST_SIZE];
    if digest_blob.len() == GOSSIP_SEEN_DIGEST_SIZE { envelope_digest.copy_from_slice(&digest_blob); }
    Ok(MissedNoteRecord {
        call_id: row.get(0)?, caller_member_pubkey: row.get(1)?,
        caller_device_pubkey: row.get(2)?, callee_member_pubkey: row.get(3)?,
        created_at: row.get::<_, i64>(4)? as u64,
        voice_blob_id: row.get::<_, Option<Vec<u8>>>(5)?.unwrap_or_default(),
        voice_duration_seconds: row.get::<_, i64>(6)? as u64,
        voice_format: row.get(7)?,
        envelope_digest, payload_bytes: row.get(9)?,
    })
}
