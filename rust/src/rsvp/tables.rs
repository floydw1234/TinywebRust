//! Who is coming to each event.

use rusqlite::params;

use crate::store::{
    GOSSIP_SEEN_DIGEST_SIZE, location_store_compute_digest_envelope, PUBKEY_SIZE, Result, Store,
};

/// One row of the `event_rsvps` projection: the newest held
/// RSVP per member for one calendar event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventRsvpRow {
    pub event_id: Vec<u8>,
    pub status: String,
    pub updated_at: u64,
    pub actor_member_pubkey: Vec<u8>,
    pub actor_device_pubkey: Vec<u8>,
    pub envelope_digest: [u8; GOSSIP_SEEN_DIGEST_SIZE],
    pub payload: Vec<u8>,
}

impl Store {
    pub fn event_rsvps_project_pending(&self) -> Result<usize> {
        let watermark: i64 = {
            let mut stmt = self
                .conn
                .prepare("SELECT value FROM event_rsvps_meta WHERE key = 'last_envelope_id'")?;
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
            params![crate::rsvp::CONTENT_EVENT_RSVP as i64, watermark],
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
                eprintln!("rsvp: projection skipped envelope {id}: cannot reconstruct");
                continue;
            };
            let parsed = match crate::rsvp::parse_event_rsvp_payload(&envelope.payload_ciphertext)
            {
                Ok((event_id, status)) => (event_id, status),
                Err(e) => {
                    eprintln!("rsvp: projection skipped envelope {id}: {e}");
                    continue;
                }
            };
            let (event_id, status) = parsed;
            let actor_device = match <[u8; PUBKEY_SIZE]>::try_from(
                envelope
                    .header
                    .as_ref()
                    .map(|h| h.sender_pubkey.as_slice())
                    .unwrap_or(&[]),
            ) {
                Ok(d) => d,
                Err(_) => {
                    eprintln!("rsvp: projection skipped envelope {id}: bad sender key");
                    continue;
                }
            };
            // Same actor resolution as the ingest gate (owned by
            // the store): a held device binding names the member; a
            // passed-on hood record whose binding does not survive
            // is attributed to its signing device. Anything else is
            // skipped, as before.
            let now = crate::store::now_epoch();
            let actor_member = match self.actor_member_for_device(&actor_device, now) {
                Ok(Some(member)) => member,
                Ok(None) => match self.hood_passed_on_device_actor(&actor_device) {
                    Ok(Some(actor)) => actor,
                    Ok(None) => {
                        eprintln!("rsvp: projection skipped envelope {id}: unknown device");
                        continue;
                    }
                    Err(e) => {
                        eprintln!("rsvp: projection skipped envelope {id}: {e}");
                        continue;
                    }
                },
                Err(e) => {
                    eprintln!("rsvp: projection skipped envelope {id}: {e}");
                    continue;
                }
            };
            let record = crate::rsvp::EventRsvpRecord {
                event_id,
                status,
                updated_at: envelope.header.as_ref().map(|h| h.timestamp).unwrap_or(0),
                actor_member_pubkey: actor_member,
                actor_device_pubkey: actor_device,
            };
            let digest = location_store_compute_digest_envelope(&envelope);
            if self.event_rsvp_apply(&record, &digest)? {
                applied += 1;
            }
        }
        if max_id > watermark {
            self.conn.execute(
                "INSERT INTO event_rsvps_meta (key, value) VALUES ('last_envelope_id', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![max_id],
            )?;
        }
        Ok(applied)
    }

    fn event_rsvp_apply(
        &self,
        record: &crate::rsvp::EventRsvpRecord,
        envelope_digest: &[u8; GOSSIP_SEEN_DIGEST_SIZE],
    ) -> Result<bool> {
        let payload = crate::rsvp::event_rsvp_payload_json(&record.event_id, &record.status);
        if let Some(current) = self.event_rsvp_row(&record.event_id, &record.actor_member_pubkey)? {
            if record.updated_at < current.updated_at {
                return Ok(false);
            }
            if record.updated_at == current.updated_at {
                if payload == current.payload {
                    return Ok(false);
                }
                if envelope_digest[..] <= current.envelope_digest[..] {
                    return Ok(false);
                }
            }
        }
        self.conn.execute(
            "INSERT INTO event_rsvps (event_id, actor_member_pubkey, status, updated_at, actor_device_pubkey, envelope_digest, payload) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(event_id, actor_member_pubkey) DO UPDATE SET status = excluded.status, updated_at = excluded.updated_at, actor_device_pubkey = excluded.actor_device_pubkey, envelope_digest = excluded.envelope_digest, payload = excluded.payload",
            params![
                &record.event_id[..],
                &record.actor_member_pubkey[..],
                record.status,
                record.updated_at as i64,
                &record.actor_device_pubkey[..],
                &envelope_digest[..],
                payload,
            ],
        )?;
        Ok(true)
    }

    fn event_rsvp_row(
        &self,
        event_id: &[u8; crate::events::EVENT_ID_SIZE],
        actor_member_pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<Option<EventRsvpRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT event_id, status, updated_at, actor_member_pubkey, actor_device_pubkey, envelope_digest, payload FROM event_rsvps WHERE event_id = ? AND actor_member_pubkey = ?",
        )?;
        let mut rows = stmt.query(params![&event_id[..], &actor_member_pubkey[..]])?;
        match rows.next()? {
            Some(row) => {
                let mut digest = [0u8; GOSSIP_SEEN_DIGEST_SIZE];
                let blob: Vec<u8> = row.get(5)?;
                digest.copy_from_slice(&blob);
                Ok(Some(EventRsvpRow {
                    event_id: row.get(0)?,
                    status: row.get(1)?,
                    updated_at: row.get::<_, i64>(2)? as u64,
                    actor_member_pubkey: row.get(3)?,
                    actor_device_pubkey: row.get(4)?,
                    envelope_digest: digest,
                    payload: row.get(6)?,
                }))
            }
            None => Ok(None),
        }
    }

    pub fn event_rsvps_for_event(
        &self,
        event_id: &[u8; crate::events::EVENT_ID_SIZE],
    ) -> Result<Vec<EventRsvpRow>> {
        self.event_rsvps_project_pending()?;
        let mut stmt = self.conn.prepare(
            "SELECT event_id, status, updated_at, actor_member_pubkey, actor_device_pubkey, envelope_digest, payload FROM event_rsvps WHERE event_id = ? ORDER BY actor_member_pubkey ASC",
        )?;
        let rows = stmt.query_map(params![&event_id[..]], |row| {
            let mut digest = [0u8; GOSSIP_SEEN_DIGEST_SIZE];
            let blob: Vec<u8> = row.get(5)?;
            digest.copy_from_slice(&blob);
            Ok(EventRsvpRow {
                event_id: row.get(0)?,
                status: row.get(1)?,
                updated_at: row.get::<_, i64>(2)? as u64,
                actor_member_pubkey: row.get(3)?,
                actor_device_pubkey: row.get(4)?,
                envelope_digest: digest,
                payload: row.get(6)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }
}
