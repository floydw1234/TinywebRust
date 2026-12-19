//! Who is in the voice lobby, and the signals that connect them.

use rusqlite::params;

use crate::store::{GOSSIP_SEEN_DIGEST_SIZE, location_store_compute_digest_envelope, Result, Store};

/// Latest lobby presence per member in one room.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LobbyPresenceRow {
    pub room: String,
    pub action: String,
    pub ts: u64,
    pub actor_member_pubkey: Vec<u8>,
    pub actor_device_pubkey: Vec<u8>,
    pub envelope_digest: [u8; GOSSIP_SEEN_DIGEST_SIZE],
    pub payload: Vec<u8>,
}

/// One pending lobby mesh signal for one device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LobbySignalRow {
    pub room: String,
    pub kind: String,
    pub to_device_pubkey: Vec<u8>,
    pub to_member_pubkey: Vec<u8>,
    pub from_member_pubkey: Vec<u8>,
    pub from_device_pubkey: Vec<u8>,
    pub data: String,
    pub ts: u64,
    pub envelope_digest: [u8; GOSSIP_SEEN_DIGEST_SIZE],
    pub payload: Vec<u8>,
}

impl Store {
    pub fn lobby_presence_project_pending(&self) -> Result<usize> {
        let watermark: i64 = {
            let mut stmt = self
                .conn
                .prepare("SELECT value FROM lobby_presence_meta WHERE key = 'last_envelope_id'")?;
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
            params![crate::lobby::CONTENT_LOBBY_PRESENCE as i64, watermark],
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
                eprintln!("lobby: projection skipped presence envelope {id}: cannot reconstruct");
                continue;
            };
            let record = match crate::lobby::parse_lobby_presence_payload(&envelope.payload_ciphertext)
            {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("lobby: projection skipped presence envelope {id}: {e}");
                    continue;
                }
            };
            let digest = location_store_compute_digest_envelope(&envelope);
            if self.lobby_presence_apply(&record, &digest)? {
                applied += 1;
            }
        }
        if max_id > watermark {
            self.conn.execute(
                "INSERT INTO lobby_presence_meta (key, value) VALUES ('last_envelope_id', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![max_id],
            )?;
        }
        Ok(applied)
    }

    fn lobby_presence_apply(
        &self,
        record: &crate::lobby::LobbyPresenceRecord,
        envelope_digest: &[u8; GOSSIP_SEEN_DIGEST_SIZE],
    ) -> Result<bool> {
        let current_ts: Option<i64> = {
            let mut stmt = self.conn.prepare(
                "SELECT ts FROM lobby_presence WHERE room = ? AND actor_member_pubkey = ?",
            )?;
            let mut rows = stmt.query(params![record.room, &record.actor_member_pubkey[..]])?;
            match rows.next()? {
                Some(row) => Some(row.get(0)?),
                None => None,
            }
        };
        if let Some(ts) = current_ts {
            if record.ts as i64 <= ts {
                return Ok(false);
            }
        }
        self.conn.execute(
            "INSERT INTO lobby_presence (room, actor_member_pubkey, action, ts, actor_device_pubkey, envelope_digest, payload) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(room, actor_member_pubkey) DO UPDATE SET action = excluded.action, ts = excluded.ts, actor_device_pubkey = excluded.actor_device_pubkey, envelope_digest = excluded.envelope_digest, payload = excluded.payload",
            params![
                record.room,
                &record.actor_member_pubkey[..],
                record.action,
                record.ts as i64,
                &record.actor_device_pubkey[..],
                &envelope_digest[..],
                crate::lobby::lobby_presence_payload_json(record),
            ],
        )?;
        Ok(true)
    }

    pub fn lobby_presence_for_room(&self, room: &str, now: u64) -> Result<Vec<LobbyPresenceRow>> {
        self.lobby_presence_project_pending()?;
        let mut stmt = self.conn.prepare(
            "SELECT room, action, ts, actor_member_pubkey, actor_device_pubkey, envelope_digest, payload FROM lobby_presence WHERE room = ? ORDER BY actor_member_pubkey ASC",
        )?;
        let rows = stmt.query_map(params![room], |row| {
            let mut digest = [0u8; GOSSIP_SEEN_DIGEST_SIZE];
            let blob: Vec<u8> = row.get(5)?;
            digest.copy_from_slice(&blob);
            Ok(LobbyPresenceRow {
                room: row.get(0)?,
                action: row.get(1)?,
                ts: row.get::<_, i64>(2)? as u64,
                actor_member_pubkey: row.get(3)?,
                actor_device_pubkey: row.get(4)?,
                envelope_digest: digest,
                payload: row.get(6)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            let row = r?;
            if crate::lobby::lobby_member_present(&row.action, row.ts, now) {
                out.push(row);
            }
        }
        Ok(out)
    }

    pub fn lobby_signals_project_pending(&self) -> Result<usize> {
        let watermark: i64 = {
            let mut stmt = self
                .conn
                .prepare("SELECT value FROM lobby_signals_meta WHERE key = 'last_envelope_id'")?;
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
            params![crate::lobby::CONTENT_LOBBY_SIGNAL as i64, watermark],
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
                eprintln!("lobby: projection skipped signal envelope {id}: cannot reconstruct");
                continue;
            };
            let record = match crate::lobby::parse_lobby_signal_payload(&envelope.payload_ciphertext)
            {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("lobby: projection skipped signal envelope {id}: {e}");
                    continue;
                }
            };
            let digest = location_store_compute_digest_envelope(&envelope);
            let exists: bool = {
                let mut stmt = self
                    .conn
                    .prepare("SELECT 1 FROM lobby_signals WHERE envelope_digest = ? LIMIT 1")?;
                let mut rows = stmt.query(params![&digest[..]])?;
                rows.next()?.is_some()
            };
            if exists {
                continue;
            }
            self.conn.execute(
                "INSERT INTO lobby_signals (room, kind, to_device_pubkey, to_member_pubkey, from_member_pubkey, from_device_pubkey, data, ts, envelope_digest, payload) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                params![
                    record.room,
                    record.kind,
                    &record.to_device_pubkey[..],
                    &record.to_member_pubkey[..],
                    &record.from_member_pubkey[..],
                    &record.from_device_pubkey[..],
                    record.data,
                    record.ts as i64,
                    &digest[..],
                    crate::lobby::lobby_signal_payload_json(&record),
                ],
            )?;
            applied += 1;
        }
        if max_id > watermark {
            self.conn.execute(
                "INSERT INTO lobby_signals_meta (key, value) VALUES ('last_envelope_id', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![max_id],
            )?;
        }
        Ok(applied)
    }

    pub fn lobby_signals_for_device(
        &self,
        to_member: &[u8; 32],
        to_device: &[u8; 32],
        since: u64,
        now: u64,
    ) -> Result<Vec<LobbySignalRow>> {
        self.lobby_signals_project_pending()?;
        let cutoff = now.saturating_sub(crate::lobby::LOBBY_SIGNAL_RETENTION_SECONDS) as i64;
        self.conn.execute(
            "DELETE FROM lobby_signals WHERE ts < ?",
            params![cutoff],
        )?;
        let mut stmt = self.conn.prepare(
            "SELECT room, kind, to_device_pubkey, to_member_pubkey, from_member_pubkey, from_device_pubkey, data, ts, envelope_digest, payload FROM lobby_signals WHERE to_member_pubkey = ? AND to_device_pubkey = ? AND ts > ? ORDER BY ts ASC, id ASC",
        )?;
        let rows = stmt.query_map(
            params![&to_member[..], &to_device[..], since as i64],
            |row| {
                let mut digest = [0u8; GOSSIP_SEEN_DIGEST_SIZE];
                let blob: Vec<u8> = row.get(8)?;
                if blob.len() == GOSSIP_SEEN_DIGEST_SIZE {
                    digest.copy_from_slice(&blob);
                }
                Ok(LobbySignalRow {
                    room: row.get(0)?,
                    kind: row.get(1)?,
                    to_device_pubkey: row.get(2)?,
                    to_member_pubkey: row.get(3)?,
                    from_member_pubkey: row.get(4)?,
                    from_device_pubkey: row.get(5)?,
                    data: row.get(6)?,
                    ts: row.get::<_, i64>(7)? as u64,
                    envelope_digest: digest,
                    payload: row.get(9)?,
                })
            },
        )?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Pending lobby signals addressed to a member on any of
    /// their devices. Hood datasets hold no device rows by
    /// design, so the per-device fetch can never run there;
    /// signals are addressed to member+device, and a hood
    /// member authenticated by family roster polls by member
    /// key alone. Home datasets keep the per-device fetch.
    pub fn lobby_signals_for_member(
        &self,
        to_member: &[u8; 32],
        since: u64,
        now: u64,
    ) -> Result<Vec<LobbySignalRow>> {
        self.lobby_signals_project_pending()?;
        let cutoff = now.saturating_sub(crate::lobby::LOBBY_SIGNAL_RETENTION_SECONDS) as i64;
        self.conn.execute(
            "DELETE FROM lobby_signals WHERE ts < ?",
            params![cutoff],
        )?;
        let mut stmt = self.conn.prepare(
            "SELECT room, kind, to_device_pubkey, to_member_pubkey, from_member_pubkey, from_device_pubkey, data, ts, envelope_digest, payload FROM lobby_signals WHERE to_member_pubkey = ? AND ts > ? ORDER BY ts ASC, id ASC",
        )?;
        let rows = stmt.query_map(
            params![&to_member[..], since as i64],
            |row| {
                let mut digest = [0u8; GOSSIP_SEEN_DIGEST_SIZE];
                let blob: Vec<u8> = row.get(8)?;
                if blob.len() == GOSSIP_SEEN_DIGEST_SIZE {
                    digest.copy_from_slice(&blob);
                }
                Ok(LobbySignalRow {
                    room: row.get(0)?,
                    kind: row.get(1)?,
                    to_device_pubkey: row.get(2)?,
                    to_member_pubkey: row.get(3)?,
                    from_member_pubkey: row.get(4)?,
                    from_device_pubkey: row.get(5)?,
                    data: row.get(6)?,
                    ts: row.get::<_, i64>(7)? as u64,
                    envelope_digest: digest,
                    payload: row.get(9)?,
                })
            },
        )?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }
}
