//! Signals that set up calls, and how finished calls went.

use rusqlite::params;
use prost::Message as _;

use crate::store::{
    blob_to_array, GOSSIP_SEEN_DIGEST_SIZE, location_store_compute_digest_envelope, PUBKEY_SIZE,
    Result, Store,
};
use crate::proto::CallSignal;

/// One row of the `call_signals` projection: one transient
/// WebRTC setup note (Calls C1). Signals are append-only relay
/// traffic — every note is its own row, oldest first — and
/// rows past the retention horizon are pruned on projection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallSignalRecord {
    pub call_id: Vec<u8>,
    pub kind: String,
    pub from_member_pubkey: Vec<u8>,
    pub from_device_pubkey: Vec<u8>,
    pub to_member_pubkey: Vec<u8>,
    pub to_device_pubkey: Vec<u8>,
    pub media_fingerprint: String,
    pub payload: String,
    pub created_at: u64,
    pub envelope_digest: [u8; GOSSIP_SEEN_DIGEST_SIZE],
    pub payload_bytes: Vec<u8>,
}

/// One row of the `call_stats` table: one finished-call
/// summary reported by a phone via `POST /calls/stats`.
#[derive(Debug, Clone, PartialEq)]
pub struct CallStatsRecord {
    pub id: i64,
    pub call_id: String,
    /// `caller` or `callee`.
    pub role: String,
    pub duration_seconds: f64,
    /// `direct`, `relayed`, or `unknown`.
    pub path: String,
    pub packets_lost_pct: f64,
    pub jitter_ms: f64,
    pub rtt_ms: f64,
    pub ended_reason: String,
    pub member_pubkey: [u8; PUBKEY_SIZE],
    pub device_pubkey: [u8; PUBKEY_SIZE],
    pub received_at: u64,
}

impl Store {
    /// Insert one finished-call summary (`POST /calls/stats`).
    pub fn call_stats_insert(&self, record: &CallStatsRecord) -> Result<i64> {
        self.conn.execute(
            "INSERT INTO call_stats (call_id, role, duration_seconds, path, packets_lost_pct, jitter_ms, rtt_ms, ended_reason, member_pubkey, device_pubkey, received_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            params![
                record.call_id,
                record.role,
                record.duration_seconds,
                record.path,
                record.packets_lost_pct,
                record.jitter_ms,
                record.rtt_ms,
                record.ended_reason,
                &record.member_pubkey[..],
                &record.device_pubkey[..],
                record.received_at as i64
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Every call-stats row reported by `member`, oldest first.
    pub fn call_stats_for_member(
        &self,
        member_pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<Vec<CallStatsRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, call_id, role, duration_seconds, path, packets_lost_pct, jitter_ms, rtt_ms, ended_reason, member_pubkey, device_pubkey, received_at FROM call_stats WHERE member_pubkey = ? ORDER BY received_at ASC, id ASC",
        )?;
        let rows = stmt.query_map(params![&member_pubkey[..]], call_stats_from_row)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Fold every held call-signal envelope not yet projected
    /// into `call_signals`, in envelope order. Append-only: a
    /// re-projected envelope is never duplicated (guarded by
    /// envelope digest). Rows past the retention horizon (by
    /// the newest projected `created_at`) are pruned here, so
    /// the table holds no call history.
    pub fn call_signals_project_pending(&self) -> Result<usize> {
        let watermark: i64 = {
            let mut stmt = self
                .conn
                .prepare("SELECT value FROM call_signals_meta WHERE key = 'last_envelope_id'")?;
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
            params![crate::calls::CONTENT_CALL_SIGNAL as i64, watermark],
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
        let mut newest: u64 = 0;
        for (id, v, ct, sv, ts, sender, gid, nonce, eph, payload, sig) in &raw {
            max_id = max_id.max(*id);
            let envelope = self.reconstruct_envelope(
                *id, *v as u32, *ct as u32, *sv as u32, *ts as u64, sender,
                gid.as_deref(), nonce, eph, payload, sig,
            )?;
            let Some(envelope) = envelope else {
                eprintln!("calls: projection skipped envelope {id}: cannot reconstruct");
                continue;
            };
            let digest = location_store_compute_digest_envelope(&envelope);
            let record = match CallSignal::decode(envelope.payload_ciphertext.as_slice()) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("calls: projection skipped envelope {id}: {e}");
                    continue;
                }
            };
            newest = newest.max(record.created_at);
            let exists: bool = {
                let mut stmt = self
                    .conn
                    .prepare("SELECT 1 FROM call_signals WHERE envelope_digest = ? LIMIT 1")?;
                let mut rows = stmt.query(params![&digest[..]])?;
                rows.next()?.is_some()
            };
            if exists {
                continue;
            }
            self.conn.execute(
                "INSERT INTO call_signals (call_id, kind, from_member_pubkey, from_device_pubkey, to_member_pubkey, to_device_pubkey, media_fingerprint, payload, created_at, envelope_digest, payload_bytes) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                params![
                    &record.call_id[..],
                    record.kind,
                    &record.from_member_pubkey[..],
                    &record.from_device_pubkey[..],
                    &record.to_member_pubkey[..],
                    &record.to_device_pubkey[..],
                    record.media_fingerprint,
                    record.payload,
                    record.created_at as i64,
                    &digest[..],
                    envelope.payload_ciphertext
                ],
            )?;
            applied += 1;
        }
        if max_id > watermark {
            self.conn.execute(
                "INSERT INTO call_signals_meta (key, value) VALUES ('last_envelope_id', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![max_id],
            )?;
        }
        if newest > 0 {
            let cutoff = newest.saturating_sub(crate::calls::CALL_SIGNAL_RETENTION_SECONDS) as i64;
            self.conn.execute(
                "DELETE FROM call_signals WHERE created_at < ?",
                params![cutoff],
            )?;
        }
        Ok(applied)
    }

    /// Signals addressed to `to_device` (and member
    /// `to_member`) with `created_at > since`, oldest first.
    /// A member only ever receives their own signals: the API
    /// layer passes the authenticated member and their own
    /// trusted devices.
    pub fn call_signals_for_device(
        &self,
        to_member: &[u8],
        to_device: &[u8],
        since: u64,
    ) -> Result<Vec<CallSignalRecord>> {
        self.call_signals_project_pending()?;
        let mut stmt = self.conn.prepare(
            "SELECT call_id, kind, from_member_pubkey, from_device_pubkey, to_member_pubkey, to_device_pubkey, media_fingerprint, payload, created_at, envelope_digest, payload_bytes FROM call_signals WHERE to_member_pubkey = ? AND to_device_pubkey = ? AND created_at > ? ORDER BY created_at ASC, id ASC",
        )?;
        let rows = stmt.query_map(
            params![to_member, to_device, since as i64],
            call_signal_from_row,
        )?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }
}

fn call_stats_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<CallStatsRecord> {
    let member_blob: Vec<u8> = row.get(9)?;
    let device_blob: Vec<u8> = row.get(10)?;
    Ok(CallStatsRecord {
        id: row.get(0)?,
        call_id: row.get(1)?,
        role: row.get(2)?,
        duration_seconds: row.get(3)?,
        path: row.get(4)?,
        packets_lost_pct: row.get(5)?,
        jitter_ms: row.get(6)?,
        rtt_ms: row.get(7)?,
        ended_reason: row.get(8)?,
        member_pubkey: blob_to_array(&member_blob),
        device_pubkey: blob_to_array(&device_blob),
        received_at: row.get::<_, i64>(11)? as u64,
    })
}

fn call_signal_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<CallSignalRecord> {
    let digest_blob: Vec<u8> = row.get(9)?;
    let mut envelope_digest = [0u8; GOSSIP_SEEN_DIGEST_SIZE];
    if digest_blob.len() == GOSSIP_SEEN_DIGEST_SIZE { envelope_digest.copy_from_slice(&digest_blob); }
    Ok(CallSignalRecord {
        call_id: row.get(0)?, kind: row.get(1)?,
        from_member_pubkey: row.get(2)?, from_device_pubkey: row.get(3)?,
        to_member_pubkey: row.get(4)?, to_device_pubkey: row.get(5)?,
        media_fingerprint: row.get(6)?, payload: row.get(7)?,
        created_at: row.get::<_, i64>(8)? as u64,
        envelope_digest, payload_bytes: row.get(10)?,
    })
}
