//! Where each member last shared their location.

use rusqlite::params;
use prost::Message as _;

use crate::store::{
    CONTENT_LOCATION_UPDATE, GOSSIP_SEEN_DIGEST_SIZE, invalid,
    location_store_compute_digest_envelope, PUBKEY_SIZE, Result, Store,
};
use crate::proto::{
    ClientRequest, ClientRequestHeader, ClientRequestKeyWrap, Envelope, EnvelopeHeader,
    MemberLocation, RecipientKeyWrap,
};
use crate::validation::sha256;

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

/// `location_store_compute_digest_client_request`.
pub fn location_store_compute_digest_client_request(
    request: &ClientRequest,
) -> [u8; GOSSIP_SEEN_DIGEST_SIZE] {
    sha256(&request.encode_to_vec())
}

/// Serialized location payload (`location_store_get_latest` outputs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocationData {
    /// Prost encoding of a `ClientRequest` or an `Envelope`.
    pub data: Vec<u8>,
    /// True if `data` is an `Envelope`, false if a `ClientRequest`.
    pub is_envelope: bool,
}

struct RawLocationRow {
    id: i64,
    timestamp: u64,
    payload_nonce: Vec<u8>,
    ephemeral_pubkey: Vec<u8>,
    encrypted_payload: Vec<u8>,
    signature: Vec<u8>,
    is_envelope: bool,
}

impl Store {
    /// `location_store_has_seen`: delegates to the gossip seen table.
    pub fn location_store_has_seen(
        &self,
        digest: &[u8; GOSSIP_SEEN_DIGEST_SIZE],
    ) -> Result<bool> {
        self.gossip_store_has_seen(digest)
    }

    /// `location_store_mark_seen`: delegates to the gossip seen table.
    pub fn location_store_mark_seen(
        &self,
        digest: &[u8; GOSSIP_SEEN_DIGEST_SIZE],
        expires_at: u64,
    ) -> Result<()> {
        self.gossip_store_mark_seen(digest, expires_at)
    }

    /// `location_store_save` (HTTP API path, `is_envelope = 0`).
    /// Keywrap insert failure aborts the transaction, as in C.
    pub fn location_store_save(
        &mut self,
        request: &ClientRequest,
        expires_at: u64,
    ) -> Result<()> {
        let header = request
            .header
            .as_ref()
            .ok_or_else(|| invalid("client request header missing"))?;
        if header.sender_pubkey.len() != PUBKEY_SIZE {
            return Err(invalid("invalid sender_pubkey length"));
        }
        if header.recipients_pubkey.is_empty() {
            return Err(invalid("no recipients"));
        }
        if request.payload_nonce.len() != 24 {
            return Err(invalid("invalid payload_nonce"));
        }
        if request.ephemeral_pubkey.len() != PUBKEY_SIZE {
            return Err(invalid("invalid ephemeral_pubkey"));
        }
        if request.payload_ciphertext.is_empty() {
            return Err(invalid("invalid payload_ciphertext"));
        }
        if request.signature.len() != 64 {
            return Err(invalid("invalid signature"));
        }
        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO location_updates(user_pubkey, timestamp, payload_nonce, ephemeral_pubkey, encrypted_payload, signature, expires_at, is_envelope) VALUES (?, ?, ?, ?, ?, ?, ?, 0);",
            params![
                &header.sender_pubkey[..],
                header.timestamp as i64,
                &request.payload_nonce[..],
                &request.ephemeral_pubkey[..],
                &request.payload_ciphertext[..],
                &request.signature[..],
                expires_at as i64,
            ],
        )?;
        let location_id = tx.last_insert_rowid();
        for wrap in &request.keywraps {
            if wrap.recipient_pubkey.len() != PUBKEY_SIZE {
                continue;
            }
            tx.execute(
                "INSERT INTO location_keywraps(location_id, recipient_pubkey, key_nonce, wrapped_key) VALUES (?, ?, ?, ?);",
                params![
                    location_id,
                    &wrap.recipient_pubkey[..],
                    &wrap.key_nonce[..],
                    &wrap.wrapped_key[..]
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// `location_store_save_envelope` (gossip path, `is_envelope = 1`).
    pub fn location_store_save_envelope(
        &mut self,
        envelope: &Envelope,
        expires_at: u64,
    ) -> Result<()> {
        let header = envelope
            .header
            .as_ref()
            .ok_or_else(|| invalid("envelope header missing"))?;
        if header.sender_pubkey.len() != PUBKEY_SIZE {
            return Err(invalid("invalid sender_pubkey length"));
        }
        if envelope.payload_nonce.len() != 24 {
            return Err(invalid("invalid payload_nonce"));
        }
        if envelope.ephemeral_pubkey.len() != PUBKEY_SIZE {
            return Err(invalid("invalid ephemeral_pubkey"));
        }
        if envelope.payload_ciphertext.is_empty() {
            return Err(invalid("invalid payload_ciphertext"));
        }
        if envelope.signature.len() != 64 {
            return Err(invalid("invalid signature"));
        }
        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO location_updates(user_pubkey, timestamp, payload_nonce, ephemeral_pubkey, encrypted_payload, signature, expires_at, is_envelope) VALUES (?, ?, ?, ?, ?, ?, ?, 1);",
            params![
                &header.sender_pubkey[..],
                header.timestamp as i64,
                &envelope.payload_nonce[..],
                &envelope.ephemeral_pubkey[..],
                &envelope.payload_ciphertext[..],
                &envelope.signature[..],
                expires_at as i64,
            ],
        )?;
        let location_id = tx.last_insert_rowid();
        for wrap in &envelope.keywraps {
            if wrap.recipient_pubkey.len() != PUBKEY_SIZE {
                continue;
            }
            tx.execute(
                "INSERT INTO location_keywraps(location_id, recipient_pubkey, key_nonce, wrapped_key) VALUES (?, ?, ?, ?);",
                params![
                    location_id,
                    &wrap.recipient_pubkey[..],
                    &wrap.key_nonce[..],
                    &wrap.wrapped_key[..]
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    fn location_keywraps(
        &self,
        location_id: i64,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>, Vec<u8>)>> {
        let mut stmt = self.conn.prepare(
            "SELECT recipient_pubkey, key_nonce, wrapped_key FROM location_keywraps WHERE location_id = ?;",
        )?;
        let rows = stmt.query_map(params![location_id], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, Vec<u8>>(2)?,
            ))
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    fn query_location_rows(
        &self,
        sql: &str,
        args: &[&dyn rusqlite::ToSql],
    ) -> Result<Vec<RawLocationRow>> {
        let mut stmt = self.conn.prepare(sql)?;
        let rows = stmt.query_map(args, |row| {
            Ok(RawLocationRow {
                id: row.get(0)?,
                timestamp: row.get::<_, i64>(1)? as u64,
                payload_nonce: row.get(2)?,
                ephemeral_pubkey: row.get(3)?,
                encrypted_payload: row.get(4)?,
                signature: row.get(5)?,
                is_envelope: row.get::<_, i64>(6)? != 0,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Rebuild the serialized payload for one location row. The C
    /// reconstruction hard-codes header version 1, content type
    /// `CONTENT_LOCATION_UPDATE` and schema version 1, because
    /// `location_updates` stores none of them; mirrored here.
    fn reconstruct_location(
        &self,
        user_pubkey: &[u8; PUBKEY_SIZE],
        raw: &RawLocationRow,
    ) -> Result<Option<LocationData>> {
        if raw.payload_nonce.len() != 24
            || raw.ephemeral_pubkey.len() != PUBKEY_SIZE
            || raw.signature.len() != 64
        {
            return Ok(None);
        }
        let wraps = self.location_keywraps(raw.id)?;
        let mut recipients: Vec<Vec<u8>> = Vec::new();
        for (pk, _, _) in &wraps {
            if pk.len() == PUBKEY_SIZE {
                recipients.push(pk.clone());
            }
        }
        if raw.is_envelope {
            let keywraps: Vec<RecipientKeyWrap> = wraps
                .into_iter()
                .filter(|(pk, _, _)| pk.len() == PUBKEY_SIZE)
                .map(|(pk, nonce, key)| RecipientKeyWrap {
                    recipient_pubkey: pk,
                    key_nonce: nonce,
                    wrapped_key: key,
                })
                .collect();
            let env = Envelope {
                header: Some(EnvelopeHeader {
                    version: 1,
                    content_type: CONTENT_LOCATION_UPDATE,
                    schema_version: 1,
                    timestamp: raw.timestamp,
                    sender_pubkey: user_pubkey.to_vec(),
                    recipients_pubkey: recipients,
                    group_id: Vec::new(),
                }),
                payload_nonce: raw.payload_nonce.clone(),
                ephemeral_pubkey: raw.ephemeral_pubkey.clone(),
                payload_ciphertext: raw.encrypted_payload.clone(),
                keywraps,
                signature: raw.signature.clone(),
            };
            Ok(Some(LocationData {
                data: env.encode_to_vec(),
                is_envelope: true,
            }))
        } else {
            let keywraps: Vec<ClientRequestKeyWrap> = wraps
                .into_iter()
                .filter(|(pk, _, _)| pk.len() == PUBKEY_SIZE)
                .map(|(pk, nonce, key)| ClientRequestKeyWrap {
                    recipient_pubkey: pk,
                    key_nonce: nonce,
                    wrapped_key: key,
                })
                .collect();
            let req = ClientRequest {
                header: Some(ClientRequestHeader {
                    version: 1,
                    content_type: CONTENT_LOCATION_UPDATE,
                    schema_version: 1,
                    timestamp: raw.timestamp,
                    sender_pubkey: user_pubkey.to_vec(),
                    recipients_pubkey: recipients,
                    group_id: Vec::new(),
                }),
                payload_nonce: raw.payload_nonce.clone(),
                ephemeral_pubkey: raw.ephemeral_pubkey.clone(),
                payload_ciphertext: raw.encrypted_payload.clone(),
                keywraps,
                signature: raw.signature.clone(),
            };
            Ok(Some(LocationData {
                data: req.encode_to_vec(),
                is_envelope: false,
            }))
        }
    }

    /// `location_store_get_latest`: `Ok(None)` is C's "not found"
    /// (return 1).
    pub fn location_store_get_latest(
        &self,
        user_pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<Option<LocationData>> {
        let user: &[u8] = &user_pubkey[..];
        let rows = self.query_location_rows(
            "SELECT id, timestamp, payload_nonce, ephemeral_pubkey, encrypted_payload, signature, is_envelope FROM location_updates WHERE user_pubkey = ? ORDER BY timestamp DESC LIMIT 1;",
            &[&user],
        )?;
        match rows.into_iter().next() {
            Some(raw) => self.reconstruct_location(user_pubkey, &raw),
            None => Ok(None),
        }
    }

    /// `location_store_get_history`, newest first.
    pub fn location_store_get_history(
        &self,
        user_pubkey: &[u8; PUBKEY_SIZE],
        limit: u32,
        offset: u32,
    ) -> Result<Vec<LocationData>> {
        let user: &[u8] = &user_pubkey[..];
        let limit_val = limit as i64;
        let offset_val = offset as i64;
        let rows = self.query_location_rows(
            "SELECT id, timestamp, payload_nonce, ephemeral_pubkey, encrypted_payload, signature, is_envelope FROM location_updates WHERE user_pubkey = ? ORDER BY timestamp DESC LIMIT ? OFFSET ?;",
            &[&user, &limit_val, &offset_val],
        )?;
        let mut out = Vec::new();
        for raw in &rows {
            if let Some(d) = self.reconstruct_location(user_pubkey, raw)? {
                out.push(d);
            }
        }
        Ok(out)
    }
}
