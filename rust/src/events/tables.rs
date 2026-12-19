//! The calendar held by a dataset.

use rusqlite::params;
use prost::Message as _;

use crate::store::{
    GOSSIP_SEEN_DIGEST_SIZE, location_store_compute_digest_envelope, PUBKEY_SIZE, Result, Store,
};
use crate::proto::CalendarEvent;

/// One row of the `events` projection (Phase C3): the newest
/// held version of one calendar event. The projection is
/// derived from `CONTENT_CALENDAR_EVENT` envelopes in
/// `gossip_envelopes` (the source of truth) and is rebuildable
/// at any time via [`Store::events_project_pending`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventRecord {
    /// The stable event id (16 bytes).
    pub event_id: Vec<u8>,
    /// Event title.
    pub title: String,
    /// Free-text notes (iCalendar DESCRIPTION).
    pub notes: String,
    /// Free-text location.
    pub location: String,
    /// Start instant (epoch seconds).
    pub start_unix: i64,
    /// End instant (epoch seconds).
    pub end_unix: i64,
    /// IANA timezone the start/end wall times belong to.
    pub timezone: String,
    /// All-day event (iCalendar VALUE=DATE form).
    pub all_day: bool,
    /// iCalendar RRULE value; empty for a one-off event.
    pub rrule: String,
    /// The member who created the event (immutable across
    /// versions).
    pub created_by: [u8; PUBKEY_SIZE],
    /// Creation time of the first version (epoch seconds).
    pub created_at: u64,
    /// The version clock: `updated_at` of the held version.
    pub updated_at: u64,
    /// True when the held version is a tombstone.
    pub deleted: bool,
    /// Digest of the envelope that carried the held version
    /// (the same-clock tiebreak, so boxes converge).
    pub envelope_digest: [u8; GOSSIP_SEEN_DIGEST_SIZE],
    /// The held version's serialized `CalendarEvent` record.
    pub payload: Vec<u8>,
}

impl Store {
    /// Fold every `CONTENT_CALENDAR_EVENT` envelope stored
    /// since the last projection pass into the events table,
    /// in envelope order. Returns how many versions actually
    /// changed the projection. Called before every events
    /// read and every event verification, so envelopes that
    /// arrived via gossip are projected exactly like envelopes
    /// submitted over the API. The high-water mark lives in
    /// `events_meta`; deleting the projection tables and
    /// re-running this rebuilds the calendar from the envelope
    /// store alone.
    pub fn events_project_pending(&self) -> Result<usize> {
        let watermark: i64 = {
            let mut stmt = self
                .conn
                .prepare("SELECT value FROM events_meta WHERE key = 'last_envelope_id'")?;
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
            params![crate::events::CONTENT_CALENDAR_EVENT as i64, watermark],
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
                *id,
                *v as u32,
                *ct as u32,
                *sv as u32,
                *ts as u64,
                sender,
                gid.as_deref(),
                nonce,
                eph,
                payload,
                sig,
            )?;
            let Some(envelope) = envelope else {
                eprintln!(
                    "events: projection skipped envelope {id}: stored row cannot be reconstructed"
                );
                continue;
            };
            let event = match CalendarEvent::decode(envelope.payload_ciphertext.as_slice()) {
                Ok(e) => e,
                Err(e) => {
                    eprintln!(
                        "events: projection skipped envelope {id}: payload does not decode as CalendarEvent: {e}"
                    );
                    continue;
                }
            };
            let digest = location_store_compute_digest_envelope(&envelope);
            if self.event_apply_version(&event, &digest)? {
                applied += 1;
            }
        }
        if max_id > watermark {
            self.conn.execute(
                "INSERT INTO events_meta (key, value) VALUES ('last_envelope_id', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![max_id],
            )?;
        }
        Ok(applied)
    }

    /// Apply one event version to the projection under the
    /// version rule: a strictly newer `updated_at` wins; at
    /// the same `updated_at` an identical payload is a no-op
    /// and a different payload wins only when its envelope
    /// digest is greater (a deterministic tiebreak, so every
    /// box converges on the same version). Returns whether
    /// the projection changed. Does NOT run the pending
    /// projection pass — callers that need current state use
    /// [`Store::event_get`] / [`Store::events_list_range`].
    pub fn event_apply_version(
        &self,
        event: &CalendarEvent,
        envelope_digest: &[u8; GOSSIP_SEEN_DIGEST_SIZE],
    ) -> Result<bool> {
        if let Some(current) = self.event_row(&event.event_id)? {
            // The creator is immutable: a version naming a
            // different creator is not this event, whatever its
            // clock says (verification rejects these at ingest;
            // the projection upholds it on its own too).
            if event.created_by != current.created_by {
                let id_hex: String = event
                    .event_id
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect();
                eprintln!(
                    "events: projection ignored version of event {id_hex} naming a different creator"
                );
                return Ok(false);
            }
            if event.updated_at < current.updated_at {
                return Ok(false);
            }
            if event.updated_at == current.updated_at {
                if event.encode_to_vec() == current.payload {
                    return Ok(false);
                }
                if envelope_digest[..] <= current.envelope_digest[..] {
                    return Ok(false);
                }
            }
        }
        self.conn.execute(
            "INSERT INTO events (event_id, title, notes, location, start_unix, end_unix, timezone, all_day, rrule, created_by, created_at, updated_at, deleted, envelope_digest, payload) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(event_id) DO UPDATE SET title = excluded.title, notes = excluded.notes, location = excluded.location, start_unix = excluded.start_unix, end_unix = excluded.end_unix, timezone = excluded.timezone, all_day = excluded.all_day, rrule = excluded.rrule, updated_at = excluded.updated_at, deleted = excluded.deleted, envelope_digest = excluded.envelope_digest, payload = excluded.payload",
            params![
                &event.event_id[..],
                event.title,
                event.notes,
                event.location,
                event.start_unix,
                event.end_unix,
                event.timezone,
                event.all_day as i64,
                event.rrule,
                &event.created_by[..],
                event.created_at as i64,
                event.updated_at as i64,
                event.deleted as i64,
                &envelope_digest[..],
                event.encode_to_vec(),
            ],
        )?;
        Ok(true)
    }

    /// The projection row for one event, without running the
    /// pending projection pass.
    fn event_row(&self, event_id: &[u8]) -> Result<Option<EventRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT event_id, title, notes, location, start_unix, end_unix, timezone, all_day, rrule, created_by, created_at, updated_at, deleted, envelope_digest, payload FROM events WHERE event_id = ?",
        )?;
        let mut rows = stmt.query(params![event_id])?;
        match rows.next()? {
            Some(row) => Ok(Some(event_from_row(row)?)),
            None => Ok(None),
        }
    }

    /// One event's currently held version (projection brought
    /// current first), `Ok(None)` when the id is unknown.
    pub fn event_get(&self, event_id: &[u8]) -> Result<Option<EventRecord>> {
        self.events_project_pending()?;
        self.event_row(event_id)
    }

    /// Events in a range, newest version per id, ordered by
    /// start then id. Range rule: the range is half-open
    /// `[from, to)` over event starts — a one-off event is in
    /// the range when `from <= start < to`; a recurring event
    /// (non-empty RRULE) is in the range when its series start
    /// is before `to` (occurrences are not expanded in this
    /// phase, so a series that began earlier is surfaced for
    /// any range it may reach into). Tombstones are excluded
    /// unless `include_deleted` is set.
    pub fn events_list_range(
        &self,
        from: i64,
        to: i64,
        include_deleted: bool,
    ) -> Result<Vec<EventRecord>> {
        self.events_project_pending()?;
        let mut stmt = self.conn.prepare(
            "SELECT event_id, title, notes, location, start_unix, end_unix, timezone, all_day, rrule, created_by, created_at, updated_at, deleted, envelope_digest, payload FROM events WHERE (deleted = 0 OR ?1) AND ((rrule = '' AND start_unix >= ?2 AND start_unix < ?3) OR (rrule <> '' AND start_unix < ?3)) ORDER BY start_unix ASC, event_id ASC",
        )?;
        let rows = stmt.query_map(
            params![include_deleted as i64, from, to],
            event_from_row,
        )?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }
}

fn event_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<EventRecord> {
    let creator_blob: Vec<u8> = row.get(9)?;
    let mut created_by = [0u8; PUBKEY_SIZE];
    if creator_blob.len() == PUBKEY_SIZE {
        created_by.copy_from_slice(&creator_blob);
    }
    let digest_blob: Vec<u8> = row.get(13)?;
    let mut envelope_digest = [0u8; GOSSIP_SEEN_DIGEST_SIZE];
    if digest_blob.len() == GOSSIP_SEEN_DIGEST_SIZE {
        envelope_digest.copy_from_slice(&digest_blob);
    }
    Ok(EventRecord {
        event_id: row.get(0)?,
        title: row.get(1)?,
        notes: row.get(2)?,
        location: row.get(3)?,
        start_unix: row.get(4)?,
        end_unix: row.get(5)?,
        timezone: row.get(6)?,
        all_day: row.get::<_, i64>(7)? != 0,
        rrule: row.get(8)?,
        created_by,
        created_at: row.get::<_, i64>(10)? as u64,
        updated_at: row.get::<_, i64>(11)? as u64,
        deleted: row.get::<_, i64>(12)? != 0,
        envelope_digest,
        payload: row.get(14)?,
    })
}
