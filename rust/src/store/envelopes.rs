//! The signed envelopes a dataset holds, and which have been seen.

use rusqlite::params;
use prost::Message as _;

use crate::store::{
    GOSSIP_SEEN_DIGEST_SIZE, invalid, location_store_compute_digest_envelope, PUBKEY_SIZE, Result,
    Store,
};
use crate::proto::{Envelope, EnvelopeHeader, RecipientKeyWrap, StoredEnvelope};

impl Store {
    /// `gossip_store_cleanup`: delete rows with
    /// `expires_at <= now_epoch` from gossip_envelopes (a missing table
    /// ignored, as in C) and gossip_seen (error if missing, as in C).
    /// Messages have no end: nothing deletes one for its age.
    pub fn gossip_store_cleanup(&self, now_epoch: u64) -> Result<()> {
        let now = now_epoch as i64;
        let _ = self.conn.execute(
            "DELETE FROM gossip_envelopes WHERE expires_at <= ?;",
            params![now],
        );
        self.conn.execute(
            "DELETE FROM gossip_seen WHERE expires_at <= ?;",
            params![now],
        )?;
        Ok(())
    }

    /// `gossip_store_has_seen` (also backs `message_store_has_seen`
    /// and `location_store_has_seen`, which delegate to it in C).
    pub fn gossip_store_has_seen(
        &self,
        digest: &[u8; GOSSIP_SEEN_DIGEST_SIZE],
    ) -> Result<bool> {
        let mut stmt = self
            .conn
            .prepare("SELECT 1 FROM gossip_seen WHERE digest = ? LIMIT 1")?;
        let mut rows = stmt.query(params![&digest[..]])?;
        Ok(rows.next()?.is_some())
    }

    /// `gossip_store_mark_seen` (`INSERT OR REPLACE`).
    pub fn gossip_store_mark_seen(
        &self,
        digest: &[u8; GOSSIP_SEEN_DIGEST_SIZE],
        expires_at: u64,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO gossip_seen (digest, expires_at) VALUES (?, ?);",
            params![&digest[..], expires_at as i64],
        )?;
        Ok(())
    }

    /// `gossip_store_save_envelope`. Header fields and the encrypted
    /// payload are stored in separate columns; keywraps go to the
    /// recipients junction table. Invalid keywraps abort the save.
    pub fn gossip_store_save_envelope(
        &self,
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
        let group_id: Option<&[u8]> = if header.group_id.is_empty() {
            None
        } else {
            Some(&header.group_id[..])
        };
        self.conn.execute_batch("BEGIN IMMEDIATE")?;
        self.conn.execute(
            "INSERT INTO gossip_envelopes(version, content_type, schema_version, timestamp, sender, group_id, payload_nonce, ephemeral_pubkey, encrypted_payload, signature, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);",
            params![
                header.version as i64,
                header.content_type as i64,
                header.schema_version as i64,
                header.timestamp as i64,
                &header.sender_pubkey[..],
                group_id,
                &envelope.payload_nonce[..],
                &envelope.ephemeral_pubkey[..],
                &envelope.payload_ciphertext[..],
                &envelope.signature[..],
                expires_at as i64,
            ],
        )?;
        let envelope_id = self.conn.last_insert_rowid();
        let mut skipped = 0usize;
        for wrap in &envelope.keywraps {
            if wrap.recipient_pubkey.len() != PUBKEY_SIZE {
                skipped += 1;
                continue;
            }
            if wrap.key_nonce.len() != 24 {
                skipped += 1;
                continue;
            }
            if wrap.wrapped_key.is_empty() {
                skipped += 1;
                continue;
            }
            self.conn.execute(
                "INSERT INTO gossip_envelope_recipients(envelope_id, recipient_pubkey, key_nonce, wrapped_key) VALUES (?, ?, ?, ?);",
                params![
                    envelope_id,
                    &wrap.recipient_pubkey[..],
                    &wrap.key_nonce[..],
                    &wrap.wrapped_key[..]
                ],
            )?;
        }
        if skipped > 0 {
            let _ = self.conn.execute_batch("ROLLBACK");
            eprintln!(
                "gossip_store_save_envelope: skipped {skipped} invalid keywrap rows (envelope not stored)"
            );
            return Err(invalid("envelope had invalid keywrap rows"));
        }
        self.conn.execute_batch("COMMIT")?;
        Ok(())
    }

    /// `gossip_store_fetch_recent_envelopes`. Preserves the C quirk:
    /// `envelope` carries only the `encrypted_payload` column here,
    /// not a serialized envelope (unlike the for-user variant).
    #[cfg(test)]
    pub fn gossip_store_fetch_recent_envelopes(
        &self,
        limit: u32,
    ) -> Result<Vec<StoredEnvelope>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, version, content_type, schema_version, timestamp, sender, encrypted_payload, expires_at FROM gossip_envelopes ORDER BY timestamp DESC LIMIT ?;",
        )?;
        let rows = stmt.query_map(params![limit as i64], |row| {
            let sender: Vec<u8> = row.get(5)?;
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, i64>(4)?,
                sender,
                row.get::<_, Vec<u8>>(6)?,
                row.get::<_, i64>(7)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, version, content_type, schema_version, timestamp, sender, payload, exp) =
                row?;
            out.push(StoredEnvelope {
                id: id as u64,
                version: version as u32,
                content_type: content_type as u32,
                schema_version: schema_version as u32,
                timestamp: timestamp as u64,
                // C zero-fills sender unless the blob is exactly 32 bytes.
                sender: if sender.len() == PUBKEY_SIZE {
                    sender
                } else {
                    vec![0u8; PUBKEY_SIZE]
                },
                envelope: payload,
                expires_at: exp as u64,
            });
        }
        Ok(out)
    }

    fn envelope_keywraps(
        &self,
        envelope_id: i64,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>, Vec<u8>)>> {
        let mut stmt = self.conn.prepare(
            "SELECT recipient_pubkey, key_nonce, wrapped_key FROM gossip_envelope_recipients WHERE envelope_id = ?;",
        )?;
        let rows = stmt.query_map(params![envelope_id], |row| {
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

    /// `reconstruct_envelope_from_db` (`schema.c`). Returns `None`
    /// for malformed rows, which the C fetch then skips.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn reconstruct_envelope(
        &self,
        id: i64,
        version: u32,
        content_type: u32,
        schema_version: u32,
        timestamp: u64,
        sender: &[u8],
        group_id: Option<&[u8]>,
        payload_nonce: &[u8],
        ephemeral_pubkey: &[u8],
        encrypted_payload: &[u8],
        signature: &[u8],
    ) -> Result<Option<Envelope>> {
        if sender.len() != PUBKEY_SIZE
            || payload_nonce.len() != 24
            || ephemeral_pubkey.len() != PUBKEY_SIZE
            || signature.len() != 64
        {
            return Ok(None);
        }
        let wraps = self.envelope_keywraps(id)?;
        let mut recipients: Vec<Vec<u8>> = Vec::new();
        let mut keywraps: Vec<RecipientKeyWrap> = Vec::new();
        for (pk, nonce, key) in wraps {
            if pk.len() != PUBKEY_SIZE {
                continue;
            }
            recipients.push(pk.clone());
            keywraps.push(RecipientKeyWrap {
                recipient_pubkey: pk,
                key_nonce: nonce,
                wrapped_key: key,
            });
        }
        Ok(Some(Envelope {
            header: Some(EnvelopeHeader {
                version,
                content_type,
                schema_version,
                timestamp,
                sender_pubkey: sender.to_vec(),
                recipients_pubkey: recipients,
                group_id: group_id.map(|g| g.to_vec()).unwrap_or_default(),
            }),
            payload_nonce: payload_nonce.to_vec(),
            ephemeral_pubkey: ephemeral_pubkey.to_vec(),
            payload_ciphertext: encrypted_payload.to_vec(),
            keywraps,
            signature: signature.to_vec(),
        }))
    }

    /// Every stored envelope with its signing digest and
    /// content type — the raw material for box-to-box sync
    /// (see `crate::sync`). Digests are computed from the
    /// reconstructed envelopes, exactly as a peer box holding
    /// the same records would compute them, so two boxes can
    /// compare what they hold without exchanging the records
    /// themselves. Rows that fail reconstruction (bad lengths)
    /// are skipped: they could never verify at ingest on a
    /// peer either.
    pub fn gossip_store_envelopes_with_digests(
        &self,
    ) -> Result<Vec<(u32, [u8; 32], Envelope)>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, version, content_type, schema_version, timestamp, sender, group_id, payload_nonce, ephemeral_pubkey, encrypted_payload, signature FROM gossip_envelopes ORDER BY id ASC;",
        )?;
        let rows = stmt.query_map(params![], |row| {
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
        })?;
        let mut raw = Vec::new();
        for r in rows {
            raw.push(r?);
        }
        let mut out = Vec::new();
        for (id, v, ct, sv, ts, sender, gid, nonce, eph, payload, sig) in &raw {
            // Node announcements are node-layer presence,
            // not household records: sync never counts,
            // offers, or pulls them (the ingest pipeline
            // refuses them as household content, so counting
            // them would keep two boxes permanently out of
            // sync over a record neither may store).
            if *ct as u32 == crate::gossip::CONTENT_NODE_REGISTRATION {
                continue;
            }
            let env = self.reconstruct_envelope(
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
            let Some(env) = env else { continue };
            if let Some(digest) =
                crate::validation::compute_envelope_signing_digest(&env)
            {
                out.push((*ct as u32, digest, env));
            }
        }
        Ok(out)
    }

    /// Whether a gossip content type's sync fingerprint slice
    /// is the set of currently held versions (projection) rather
    /// than every envelope row in `gossip_envelopes`.
    pub fn gossip_store_uses_projection_for_sync(content_type: u32) -> bool {
        crate::content::kind(content_type)
            .and_then(|k| k.rules().table)
            .is_some_and(|t| t.current_only)
    }

    /// Seen digests (serialized-envelope SHA-256) for every
    /// envelope that counts as a currently held record — the
    /// same view the read path uses after projections catch up.
    fn gossip_store_sync_projection_seen_digests(
        &self,
    ) -> Result<std::collections::BTreeSet<[u8; 32]>> {
        let mut projection_failures = 0usize;
        let mut run = |name: &str, f: Result<usize>| {
            if let Err(e) = f {
                projection_failures += 1;
                eprintln!("sync projection {name} failed: {e:?}");
            }
        };
        for table in crate::content::read_tables().filter(|t| t.current_only) {
            run(table.name, (table.project)(self));
        }
        if projection_failures > 0 {
            return Err(invalid(&format!(
                "{projection_failures} projection passes failed; sync fingerprint unavailable"
            )));
        }
        let mut out = std::collections::BTreeSet::new();
        for table in crate::content::read_tables().filter(|t| t.current_only) {
            for digest in self.envelope_digests_from_table(table.name)? {
                out.insert(digest);
            }
        }
        Ok(out)
    }

    fn envelope_digests_from_table(&self, table: &str) -> Result<Vec<[u8; 32]>> {
        let sql = format!("SELECT envelope_digest FROM {table}");
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(params![], |row| {
            let blob: Vec<u8> = row.get(0)?;
            if blob.len() != GOSSIP_SEEN_DIGEST_SIZE {
                return Err(rusqlite::Error::InvalidColumnType(
                    0,
                    "envelope_digest".into(),
                    rusqlite::types::Type::Blob,
                ));
            }
            let mut digest = [0u8; GOSSIP_SEEN_DIGEST_SIZE];
            digest.copy_from_slice(&blob);
            Ok(digest)
        })?;
        let mut out = Vec::new();
        for r in rows {
            match r {
                Ok(digest) => out.push(digest),
                Err(e) => {
                    eprintln!("sync: skipped bad envelope_digest in {table}: {e}");
                }
            }
        }
        Ok(out)
    }

    /// Fold a freshly stored envelope into the read tables, the
    /// same pass [`crate::api::handle_content_submit`] runs after
    /// storage (gossip ingest and box sync ingest included).
    #[cfg(test)]
    pub fn gossip_ingest_fold_projections(&self, content_type: u32) -> Result<()> {
        self.gossip_ingest_fold_projections_reporting(content_type)
            .map(|_| ())
    }

    /// [`Store::gossip_ingest_fold_projections`], reporting whether
    /// `content_type` is one of the folded types (`Ok(true)`) or has
    /// no projection here (`Ok(false)`).
    pub(crate) fn gossip_ingest_fold_projections_reporting(
        &self,
        content_type: u32,
    ) -> Result<bool> {
        let Some(table) = crate::content::kind(content_type).and_then(|k| k.rules().table) else {
            return Ok(false);
        };
        (table.project)(self)?;
        Ok(true)
    }

    /// Every stored envelope's signing digest, paired with
    /// its content type — the household sync fingerprint's
    /// raw material (see `crate::sync`). For versioned record
    /// types this is only the digest of each currently held
    /// version (matching the read projections), not every
    /// superseded row still present in `gossip_envelopes`.
    pub fn gossip_store_envelope_digests(&self) -> Result<Vec<(u32, [u8; 32])>> {
        let current_seen = self.gossip_store_sync_projection_seen_digests()?;
        let mut out = Vec::new();
        for (ct, signing_digest, env) in self.gossip_store_envelopes_with_digests()? {
            if ct == crate::gossip::CONTENT_NODE_REGISTRATION {
                continue;
            }
            if Self::gossip_store_uses_projection_for_sync(ct) {
                let seen = location_store_compute_digest_envelope(&env);
                if !current_seen.contains(&seen) {
                    continue;
                }
            }
            out.push((ct, signing_digest));
        }
        Ok(out)
    }

    /// The stored envelopes whose signing digests are in
    /// `wanted` — how a box serves a peer's pull list
    /// (crate::sync::missing). Digests the box does not hold
    /// are simply absent from the result; the caller reports
    /// them as unfulfilled.
    pub fn gossip_store_fetch_envelopes_by_digests(
        &self,
        wanted: &[[u8; 32]],
    ) -> Result<Vec<(u32, [u8; 32], Envelope)>> {
        let want: std::collections::BTreeSet<&[u8; 32]> = wanted.iter().collect();
        Ok(self
            .gossip_store_envelopes_with_digests()?
            .into_iter()
            .filter(|(_, digest, _)| want.contains(digest))
            .collect())
    }

    /// `gossip_store_fetch_recent_envelopes_for_user`: envelopes the
    /// user sent or is a recipient of, newest first. Here `envelope`
    /// is the prost-serialized reconstructed envelope, as in C.
    pub fn gossip_store_fetch_recent_envelopes_for_user(
        &self,
        user_pubkey: &[u8; PUBKEY_SIZE],
        limit: u32,
    ) -> Result<Vec<StoredEnvelope>> {
        let mut stmt = self.conn.prepare(
            "SELECT DISTINCT e.id, e.version, e.content_type, e.schema_version, e.timestamp, e.sender, e.group_id, e.payload_nonce, e.ephemeral_pubkey, e.encrypted_payload, e.signature, e.expires_at FROM gossip_envelopes e LEFT JOIN gossip_envelope_recipients r ON e.id = r.envelope_id WHERE e.sender = ? OR r.recipient_pubkey = ? ORDER BY e.timestamp DESC LIMIT ?;",
        )?;
        let rows = stmt.query_map(
            params![&user_pubkey[..], &user_pubkey[..], limit as i64],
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
                    row.get::<_, i64>(11)?,
                ))
            },
        )?;
        let mut raw = Vec::new();
        for r in rows {
            raw.push(r?);
        }
        let mut out = Vec::new();
        for (id, v, ct, sv, ts, sender, gid, nonce, eph, payload, sig, exp) in &raw {
            let env = self.reconstruct_envelope(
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
            if let Some(env) = env {
                out.push(StoredEnvelope {
                    id: *id as u64,
                    version: *v as u32,
                    content_type: *ct as u32,
                    schema_version: *sv as u32,
                    timestamp: *ts as u64,
                    sender: sender.clone(),
                    envelope: env.encode_to_vec(),
                    expires_at: *exp as u64,
                });
            }
        }
        Ok(out)
    }

    /// Recent envelopes of one content type, household-wide,
    /// newest first. Broadcast record types (signed household
    /// records with no per-recipient keywraps) are read this
    /// way: the for-user fetch only matches a record when the
    /// fetcher sent it or holds a keywrap, which for these
    /// types means a member never sees another member's
    /// records.
    pub fn gossip_store_fetch_recent_envelopes_by_type(
        &self,
        content_type: u32,
        limit: u32,
    ) -> Result<Vec<StoredEnvelope>> {
        let mut stmt = self.conn.prepare(
            "SELECT e.id, e.version, e.content_type, e.schema_version, e.timestamp, e.sender, e.group_id, e.payload_nonce, e.ephemeral_pubkey, e.encrypted_payload, e.signature, e.expires_at FROM gossip_envelopes e WHERE e.content_type = ? ORDER BY e.timestamp DESC LIMIT ?;",
        )?;
        let rows = stmt.query_map(
            params![content_type as i64, limit as i64],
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
                    row.get::<_, i64>(11)?,
                ))
            },
        )?;
        let mut raw = Vec::new();
        for r in rows {
            raw.push(r?);
        }
        let mut out = Vec::new();
        for (id, v, ct, sv, ts, sender, gid, nonce, eph, payload, sig, exp) in &raw {
            let env = self.reconstruct_envelope(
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
            if let Some(env) = env {
                out.push(StoredEnvelope {
                    id: *id as u64,
                    version: *v as u32,
                    content_type: *ct as u32,
                    schema_version: *sv as u32,
                    timestamp: *ts as u64,
                    sender: sender.clone(),
                    envelope: env.encode_to_vec(),
                    expires_at: *exp as u64,
                });
            }
        }
        Ok(out)
    }

    /// Stored envelopes of one type addressed to this key, newest first.
    pub(crate) fn gossip_store_fetch_addressed(&self, to: &[u8; PUBKEY_SIZE], content_type: u32, limit: u32) -> Result<Vec<Vec<u8>>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT e.id, e.version, e.schema_version, e.timestamp, e.sender, e.group_id, e.payload_nonce, e.ephemeral_pubkey, e.encrypted_payload, e.signature FROM gossip_envelope_recipients r JOIN gossip_envelopes e ON e.id = r.envelope_id WHERE r.recipient_pubkey = ?1 AND e.content_type = ?2 ORDER BY e.timestamp DESC LIMIT ?3",
        )?;
        let mut rows = stmt.query(params![&to[..], content_type as i64, limit as i64])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            let bytes = |i: usize| row.get::<_, Vec<u8>>(i);
            let envelope = self.reconstruct_envelope(
                row.get(0)?, row.get::<_, i64>(1)? as u32, content_type, row.get::<_, i64>(2)? as u32, row.get::<_, i64>(3)? as u64,
                &bytes(4)?, row.get::<_, Option<Vec<u8>>>(5)?.as_deref(), &bytes(6)?, &bytes(7)?, &bytes(8)?, &bytes(9)?,
            )?;
            out.extend(envelope.map(|e| e.encode_to_vec()));
        }
        Ok(out)
    }

    /// Hand `apply` every stored envelope of this type that `meta_table`
    /// has not seen yet. Returns how many it kept.
    pub(crate) fn project_new_envelopes(
        &self,
        content_type: u32,
        meta_table: &str,
        apply: &dyn Fn(&[u8], &[u8; GOSSIP_SEEN_DIGEST_SIZE]) -> Result<bool>,
    ) -> Result<usize> {
        self.project_new_whole_envelopes(content_type, meta_table, &|envelope, digest| apply(&envelope.payload_ciphertext, digest))
    }

    /// The same, for records that are more than their payload.
    pub(crate) fn project_new_whole_envelopes(
        &self,
        content_type: u32,
        meta_table: &str,
        apply: &dyn Fn(&Envelope, &[u8; GOSSIP_SEEN_DIGEST_SIZE]) -> Result<bool>,
    ) -> Result<usize> {
        // meta_table is a fixed internal name, never user input.
        let watermark: i64 = {
            let mut stmt = self.conn.prepare(&format!("SELECT value FROM {meta_table} WHERE key = 'last_envelope_id'"))?;
            let mut rows = stmt.query(params![])?;
            match rows.next()? { Some(row) => row.get(0)?, None => 0 }
        };
        let mut stmt = self.conn.prepare(
            "SELECT id, version, content_type, schema_version, timestamp, sender, group_id, payload_nonce, ephemeral_pubkey, encrypted_payload, signature FROM gossip_envelopes WHERE content_type = ? AND id > ? ORDER BY id ASC",
        )?;
        let rows = stmt.query_map(params![content_type as i64, watermark], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?, row.get::<_, i64>(2)?, row.get::<_, i64>(3)?, row.get::<_, i64>(4)?, row.get::<_, Vec<u8>>(5)?, row.get::<_, Option<Vec<u8>>>(6)?, row.get::<_, Vec<u8>>(7)?, row.get::<_, Vec<u8>>(8)?, row.get::<_, Vec<u8>>(9)?, row.get::<_, Vec<u8>>(10)?))
        })?;
        let mut raw = Vec::new();
        for r in rows { raw.push(r?); }
        drop(stmt);
        let mut max_id = watermark;
        let mut applied = 0usize;
        for (id, v, ct, sv, ts, sender, gid, nonce, eph, payload, sig) in &raw {
            max_id = max_id.max(*id);
            let envelope = self.reconstruct_envelope(*id, *v as u32, *ct as u32, *sv as u32, *ts as u64, sender, gid.as_deref(), nonce, eph, payload, sig)?;
            let Some(envelope) = envelope else { eprintln!("{meta_table}: projection skipped envelope {id}: cannot reconstruct"); continue; };
            let digest = location_store_compute_digest_envelope(&envelope);
            if apply(&envelope, &digest)? { applied += 1; }
        }
        if max_id > watermark {
            self.conn.execute(&format!("INSERT INTO {meta_table} (key, value) VALUES ('last_envelope_id', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value"), params![max_id])?;
        }
        Ok(applied)
    }
}
