//! Where each member last shared their location.

use rusqlite::params;
use prost::Message as _;

use crate::store::{
    GOSSIP_SEEN_DIGEST_SIZE, location_store_compute_digest_envelope, PUBKEY_SIZE, Result, Store,
};
use crate::proto::MemberLocation;

/// One row of the `member_locations` projection: the newest
/// held version of one member's location. Derived from
/// `CONTENT_MEMBER_LOCATION` envelopes in `gossip_envelopes`
/// (the source of truth) and rebuildable at any time via
/// [`Store::locations_project_pending`]. Only the newest
/// version per member is ever held — there is no history.
/// A row with `sharing_off` is the tombstone marker: it keeps
/// the version clock so older fixes stay rejected, but it is
/// not a location and reads never return it.
#[derive(Debug, Clone, PartialEq)]
pub struct LocationRecord {
    /// The member whose location this is.
    pub actor_member_pubkey: [u8; PUBKEY_SIZE],
    /// Latitude in degrees; meaningless when `sharing_off`.
    pub latitude: f64,
    /// Longitude in degrees; meaningless when `sharing_off`.
    pub longitude: f64,
    /// Accuracy radius in meters; meaningless when `sharing_off`.
    pub accuracy: f64,
    /// True when the held version is a sharing-off tombstone.
    pub sharing_off: bool,
    /// The version clock: `updated_at` of the held version.
    pub updated_at: u64,
    /// Digest of the envelope that carried the held version
    /// (the same-clock tiebreak, so boxes converge).
    pub envelope_digest: [u8; GOSSIP_SEEN_DIGEST_SIZE],
    /// The held version's serialized `MemberLocation` record.
    pub payload: Vec<u8>,
}

impl Store {
    /// Fold every `CONTENT_MEMBER_LOCATION` envelope stored
    /// since the last projection pass into the member_locations
    /// table, in envelope order. Returns how many versions
    /// actually changed the projection. Called before every
    /// locations read and every location verification, so
    /// envelopes that arrived via gossip are projected exactly
    /// like envelopes submitted over the API.
    pub fn locations_project_pending(&self) -> Result<usize> {
        let watermark: i64 = {
            let mut stmt = self
                .conn
                .prepare("SELECT value FROM member_locations_meta WHERE key = 'last_envelope_id'")?;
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
            params![crate::locations::CONTENT_MEMBER_LOCATION as i64, watermark],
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
                    "locations: projection skipped envelope {id}: stored row cannot be reconstructed"
                );
                continue;
            };
            let location = match MemberLocation::decode(envelope.payload_ciphertext.as_slice()) {
                Ok(l) => l,
                Err(e) => {
                    eprintln!(
                        "locations: projection skipped envelope {id}: payload does not decode as MemberLocation: {e}"
                    );
                    continue;
                }
            };
            let digest = location_store_compute_digest_envelope(&envelope);
            if self.location_apply_version(&location, &digest)? {
                applied += 1;
            }
        }
        if max_id > watermark {
            self.conn.execute(
                "INSERT INTO member_locations_meta (key, value) VALUES ('last_envelope_id', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![max_id],
            )?;
        }
        Ok(applied)
    }

    /// Apply one location version to the projection under the
    /// version rule: per member a strictly newer `updated_at`
    /// wins; at the same `updated_at` an identical payload is
    /// a no-op and a different payload wins only when its
    /// envelope digest is greater (a deterministic tiebreak,
    /// so every box converges). A `sharing_off` version is
    /// held as the tombstone marker (it keeps the version
    /// clock; reads never return it), so the projection holds
    /// no location for that member. Returns whether the
    /// projection changed. Does NOT run the pending projection
    /// pass — callers that need current state use
    /// [`Store::location_get`] / [`Store::locations_list`].
    pub fn location_apply_version(
        &self,
        location: &MemberLocation,
        envelope_digest: &[u8; GOSSIP_SEEN_DIGEST_SIZE],
    ) -> Result<bool> {
        if location.actor_member_pubkey.len() != PUBKEY_SIZE {
            return Ok(false);
        }
        let mut actor = [0u8; PUBKEY_SIZE];
        actor.copy_from_slice(&location.actor_member_pubkey);
        if let Some(current) = self.location_row(&actor)? {
            if location.updated_at < current.updated_at {
                return Ok(false);
            }
            if location.updated_at == current.updated_at {
                if location.encode_to_vec() == current.payload {
                    return Ok(false);
                }
                if envelope_digest[..] <= current.envelope_digest[..] {
                    return Ok(false);
                }
            }
        }
        self.conn.execute(
            "INSERT INTO member_locations (actor_member_pubkey, latitude, longitude, accuracy, sharing_off, updated_at, envelope_digest, payload) VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(actor_member_pubkey) DO UPDATE SET latitude = excluded.latitude, longitude = excluded.longitude, accuracy = excluded.accuracy, sharing_off = excluded.sharing_off, updated_at = excluded.updated_at, envelope_digest = excluded.envelope_digest, payload = excluded.payload",
            params![
                &location.actor_member_pubkey[..],
                location.latitude,
                location.longitude,
                location.accuracy,
                location.sharing_off as i64,
                location.updated_at as i64,
                &envelope_digest[..],
                location.encode_to_vec(),
            ],
        )?;
        Ok(true)
    }

    fn location_row(
        &self,
        actor_member_pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<Option<LocationRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT actor_member_pubkey, latitude, longitude, accuracy, sharing_off, updated_at, envelope_digest, payload FROM member_locations WHERE actor_member_pubkey = ?",
        )?;
        let mut rows = stmt.query(params![&actor_member_pubkey[..]])?;
        match rows.next()? {
            Some(row) => Ok(Some(location_from_row(row)?)),
            None => Ok(None),
        }
    }

    /// One member's currently held location version (projection
    /// brought current first), `Ok(None)` when no version is
    /// held. A tombstone version IS returned here (with
    /// `sharing_off` set): the version rule needs its clock.
    /// Readers that want locations use [`Store::locations_list`].
    pub fn location_get(
        &self,
        actor_member_pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<Option<LocationRecord>> {
        self.locations_project_pending()?;
        self.location_row(actor_member_pubkey)
    }

    /// The current location of every member who is sharing:
    /// the newest version per member, tombstones excluded,
    /// ordered by member pubkey. Members with no record are
    /// absent, exactly like members whose newest version is a
    /// tombstone.
    pub fn locations_list(&self) -> Result<Vec<LocationRecord>> {
        self.locations_project_pending()?;
        let mut stmt = self.conn.prepare(
            "SELECT actor_member_pubkey, latitude, longitude, accuracy, sharing_off, updated_at, envelope_digest, payload FROM member_locations WHERE sharing_off = 0 ORDER BY actor_member_pubkey ASC",
        )?;
        let rows = stmt.query_map(params![], location_from_row)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }
}

fn location_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<LocationRecord> {
    let actor_blob: Vec<u8> = row.get(0)?;
    let mut actor_member_pubkey = [0u8; PUBKEY_SIZE];
    if actor_blob.len() == PUBKEY_SIZE {
        actor_member_pubkey.copy_from_slice(&actor_blob);
    }
    let digest_blob: Vec<u8> = row.get(6)?;
    let mut envelope_digest = [0u8; GOSSIP_SEEN_DIGEST_SIZE];
    if digest_blob.len() == GOSSIP_SEEN_DIGEST_SIZE {
        envelope_digest.copy_from_slice(&digest_blob);
    }
    Ok(LocationRecord {
        actor_member_pubkey,
        latitude: row.get(1)?,
        longitude: row.get(2)?,
        accuracy: row.get(3)?,
        sharing_off: row.get::<_, i64>(4)? != 0,
        updated_at: row.get::<_, i64>(5)? as u64,
        envelope_digest,
        payload: row.get(7)?,
    })
}
