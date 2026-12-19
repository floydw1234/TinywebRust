//! The chore chart.

use rusqlite::params;

use crate::store::{
    GOSSIP_SEEN_DIGEST_SIZE, invalid, location_store_compute_digest_envelope, PUBKEY_SIZE, Result,
    Store,
};

/// One chore definition row held in the projection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChoreDefinitionRow {
    pub chore_id: i64,
    pub title: String,
    pub kid_member_pubkey: Vec<u8>,
    pub repeat: String,
    pub created_at: u64,
    pub creator_member_pubkey: Vec<u8>,
    pub creator_device_pubkey: Vec<u8>,
    pub deleted: bool,
    pub envelope_digest: [u8; GOSSIP_SEEN_DIGEST_SIZE],
    pub payload: Vec<u8>,
}

impl Store {
    fn chores_meta_watermark(&self, key: &str) -> Result<i64> {
        let mut stmt = self
            .conn
            .prepare("SELECT value FROM chores_meta WHERE key = ?")?;
        let mut rows = stmt.query(params![key])?;
        match rows.next()? {
            Some(row) => Ok(row.get(0)?),
            None => Ok(0),
        }
    }

    fn chores_set_meta_watermark(&self, key: &str, value: i64) -> Result<()> {
        self.conn.execute(
            "INSERT INTO chores_meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    pub fn chores_definitions_project_pending(&self) -> Result<usize> {
        let watermark = self.chores_meta_watermark("def_last_envelope_id")?;
        let mut stmt = self.conn.prepare(
            "SELECT id, version, content_type, schema_version, timestamp, sender, group_id, payload_nonce, ephemeral_pubkey, encrypted_payload, signature FROM gossip_envelopes WHERE content_type = ? AND id > ? ORDER BY id ASC",
        )?;
        let rows = stmt.query_map(
            params![crate::chores::CONTENT_CHORE_DEFINITION as i64, watermark],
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
                eprintln!("chores: projection skipped definition envelope {id}: cannot reconstruct");
                continue;
            };
            let record = match crate::chores::verify_chore_definition_envelope(
                self,
                &envelope,
                u64::MAX / 2,
            ) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("chores: projection skipped definition envelope {id}: {e}");
                    continue;
                }
            };
            let digest = location_store_compute_digest_envelope(&envelope);
            if self.chore_definition_apply(*id, &record, &digest, &envelope.payload_ciphertext)? {
                applied += 1;
            }
        }
        if max_id > watermark {
            self.chores_set_meta_watermark("def_last_envelope_id", max_id)?;
        }
        Ok(applied)
    }

    fn chore_definition_apply(
        &self,
        chore_id: i64,
        record: &crate::chores::ChoreDefinitionRecord,
        envelope_digest: &[u8; GOSSIP_SEEN_DIGEST_SIZE],
        payload: &[u8],
    ) -> Result<bool> {
        {
            let mut stmt = self
                .conn
                .prepare("SELECT 1 FROM chore_definitions WHERE envelope_digest = ? LIMIT 1")?;
            let mut rows = stmt.query(params![&envelope_digest[..]])?;
            if rows.next()?.is_some() {
                return Ok(false);
            }
        }
        self.conn.execute(
            "INSERT INTO chore_definitions (chore_id, title, kid_member_pubkey, repeat, created_at, creator_member_pubkey, creator_device_pubkey, deleted, envelope_digest, payload) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?)",
            params![
                chore_id,
                record.title,
                &record.kid_member_pubkey[..],
                record.repeat.as_str(),
                record.created_at as i64,
                &record.actor_member_pubkey[..],
                &record.actor_device_pubkey[..],
                &envelope_digest[..],
                payload,
            ],
        )?;
        Ok(true)
    }

    pub fn chores_updates_project_pending(&self) -> Result<usize> {
        let _ = self.chores_definitions_project_pending()?;
        let watermark = self.chores_meta_watermark("update_last_envelope_id")?;
        let mut stmt = self.conn.prepare(
            "SELECT id, version, content_type, schema_version, timestamp, sender, group_id, payload_nonce, ephemeral_pubkey, encrypted_payload, signature FROM gossip_envelopes WHERE content_type = ? AND id > ? ORDER BY id ASC",
        )?;
        let rows = stmt.query_map(
            params![crate::chores::CONTENT_CHORE_UPDATE as i64, watermark],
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
                eprintln!("chores: projection skipped update envelope {id}: cannot reconstruct");
                continue;
            };
            let record = match crate::chores::verify_chore_update_envelope(
                self,
                &envelope,
                u64::MAX / 2,
            ) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("chores: projection skipped update envelope {id}: {e}");
                    continue;
                }
            };
            let digest = location_store_compute_digest_envelope(&envelope);
            if self.chore_update_apply(*id, &record, &digest, &envelope.payload_ciphertext)? {
                applied += 1;
            }
        }
        if max_id > watermark {
            self.chores_set_meta_watermark("update_last_envelope_id", max_id)?;
        }
        Ok(applied)
    }

    fn chore_update_apply(
        &self,
        envelope_id: i64,
        record: &crate::chores::ChoreUpdateRecord,
        envelope_digest: &[u8; GOSSIP_SEEN_DIGEST_SIZE],
        payload: &[u8],
    ) -> Result<bool> {
        {
            let mut stmt = self
                .conn
                .prepare("SELECT 1 FROM chore_updates WHERE envelope_digest = ? LIMIT 1")?;
            let mut rows = stmt.query(params![&envelope_digest[..]])?;
            if rows.next()?.is_some() {
                return Ok(false);
            }
        }
        self.conn.execute(
            "INSERT INTO chore_updates (chore_id, action, created_at, actor_member_pubkey, actor_device_pubkey, envelope_id, envelope_digest, payload) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            params![
                record.chore_id,
                record.action.as_str(),
                record.created_at as i64,
                &record.actor_member_pubkey[..],
                &record.actor_device_pubkey[..],
                envelope_id,
                &envelope_digest[..],
                payload,
            ],
        )?;
        if record.action == crate::chores::ChoreAction::Delete {
            self.conn.execute(
                "UPDATE chore_definitions SET deleted = 1 WHERE chore_id = ?",
                params![record.chore_id],
            )?;
        }
        Ok(true)
    }

    pub fn chore_definition_lookup(&self, chore_id: i64) -> Result<Option<ChoreDefinitionRow>> {
        self.chores_definitions_project_pending()?;
        let mut stmt = self.conn.prepare(
            "SELECT chore_id, title, kid_member_pubkey, repeat, created_at, creator_member_pubkey, creator_device_pubkey, deleted, envelope_digest, payload FROM chore_definitions WHERE chore_id = ?",
        )?;
        let mut rows = stmt.query(params![chore_id])?;
        if let Some(row) = rows.next()? {
            let mut digest = [0u8; GOSSIP_SEEN_DIGEST_SIZE];
            let blob: Vec<u8> = row.get(8)?;
            digest.copy_from_slice(&blob);
            Ok(Some(ChoreDefinitionRow {
                chore_id: row.get(0)?,
                title: row.get(1)?,
                kid_member_pubkey: row.get(2)?,
                repeat: row.get(3)?,
                created_at: row.get::<_, i64>(4)? as u64,
                creator_member_pubkey: row.get(5)?,
                creator_device_pubkey: row.get(6)?,
                deleted: row.get::<_, i64>(7)? != 0,
                envelope_digest: digest,
                payload: row.get(9)?,
            }))
        } else {
            Ok(self.chore_definition_lookup_gossip(chore_id)?)
        }
    }

    fn chore_definition_lookup_gossip(&self, chore_id: i64) -> Result<Option<ChoreDefinitionRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, version, content_type, schema_version, timestamp, sender, group_id, payload_nonce, ephemeral_pubkey, encrypted_payload, signature FROM gossip_envelopes WHERE id = ? AND content_type = ?",
        )?;
        let mut rows = stmt.query(params![
            chore_id,
            crate::chores::CONTENT_CHORE_DEFINITION as i64
        ])?;
        let Some(row) = rows.next()? else {
            return Ok(None);
        };
        let (id, v, ct, sv, ts, sender, gid, nonce, eph, payload, sig) = (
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
        );
        let envelope = self.reconstruct_envelope(
            id, v as u32, ct as u32, sv as u32, ts as u64, &sender, gid.as_deref(), &nonce, &eph,
            &payload, &sig,
        )?;
        let Some(envelope) = envelope else {
            return Ok(None);
        };
        let (title, kid, repeat) = crate::chores::parse_chore_definition_payload(
            &envelope.payload_ciphertext,
        )
        .map_err(|e| invalid(&format!("{e}")))?;
        let actor_device = <[u8; PUBKEY_SIZE]>::try_from(sender.as_slice())
            .map_err(|_| invalid("stored chore definition sender is not 32 bytes"))?;
        let creator_member = self
            .member_for_device_pubkey(&actor_device)?
            .unwrap_or(actor_device);
        let digest = location_store_compute_digest_envelope(&envelope);
        Ok(Some(ChoreDefinitionRow {
            chore_id: id,
            title,
            kid_member_pubkey: kid.to_vec(),
            repeat: repeat.as_str().to_string(),
            created_at: ts as u64,
            creator_member_pubkey: creator_member.to_vec(),
            creator_device_pubkey: sender,
            deleted: false,
            envelope_digest: digest,
            payload: envelope.payload_ciphertext,
        }))
    }

    pub fn chores_list(&self) -> Result<Vec<crate::chores::ChoreViewRow>> {
        self.chores_updates_project_pending()?;
        let mut stmt = self.conn.prepare(
            "SELECT chore_id, title, kid_member_pubkey, repeat, created_at, creator_member_pubkey FROM chore_definitions WHERE deleted = 0 ORDER BY chore_id ASC",
        )?;
        let defs = stmt.query_map(params![], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Vec<u8>>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, i64>(4)? as u64,
                row.get::<_, Vec<u8>>(5)?,
            ))
        })?;
        let mut out = Vec::new();
        for d in defs {
            let (chore_id, title, kid, repeat, created_at, creator) = d?;
            let actions = self.chore_update_actions(chore_id)?;
            let state = crate::chores::fold_chore_state(&actions);
            if state.is_empty() {
                continue;
            }
            out.push(crate::chores::ChoreViewRow {
                chore_id,
                title,
                kid_member_pubkey: kid,
                repeat,
                state,
                created_at,
                creator_member_pubkey: creator,
            });
        }
        Ok(out)
    }

    fn chore_update_actions(&self, chore_id: i64) -> Result<Vec<crate::chores::ChoreAction>> {
        let mut stmt = self.conn.prepare(
            "SELECT action FROM chore_updates WHERE chore_id = ? ORDER BY envelope_id ASC",
        )?;
        let rows = stmt.query_map(params![chore_id], |row| row.get::<_, String>(0))?;
        let mut out = Vec::new();
        for action in rows {
            let s: String = action?;
            let parsed = match s.as_str() {
                "mark_done" => crate::chores::ChoreAction::MarkDone,
                "confirm" => crate::chores::ChoreAction::Confirm,
                "reopen" => crate::chores::ChoreAction::Reopen,
                "delete" => crate::chores::ChoreAction::Delete,
                _ => continue,
            };
            out.push(parsed);
        }
        Ok(out)
    }
}
