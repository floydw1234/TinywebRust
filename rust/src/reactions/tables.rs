//! The reactions held by a dataset.

use rusqlite::params;
use prost::Message as _;

use crate::store::{
    GOSSIP_SEEN_DIGEST_SIZE, location_store_compute_digest_envelope, PUBKEY_SIZE, Result, Store,
};
use crate::proto::MessageReaction;

/// One row of the `reactions` projection: the newest held
/// version of one member's reaction to one message. Derived
/// from `CONTENT_MESSAGE_REACTION` envelopes in
/// `gossip_envelopes` (the source of truth) and rebuildable
/// at any time via [`Store::reactions_project_pending`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReactionRecord {
    /// The message id being reacted to.
    pub target_id: String,
    /// DM partner member id or group id the target lives in.
    pub context: String,
    /// Reaction emoji; empty when `removed`.
    pub emoji: String,
    /// True when the held version takes the reaction back.
    pub removed: bool,
    /// The reacting member.
    pub actor_member_pubkey: [u8; PUBKEY_SIZE],
    /// The version clock: `updated_at` of the held version.
    pub updated_at: u64,
    /// Digest of the envelope that carried the held version
    /// (the same-clock tiebreak, so boxes converge).
    pub envelope_digest: [u8; GOSSIP_SEEN_DIGEST_SIZE],
    /// The held version's serialized `MessageReaction` record.
    pub payload: Vec<u8>,
}

impl Store {
    /// Fold every `CONTENT_MESSAGE_REACTION` envelope stored
    /// since the last projection pass into the reactions table,
    /// in envelope order. Returns how many versions actually
    /// changed the projection. Called before every reactions
    /// read and every reaction verification, so envelopes that
    /// arrived via gossip are projected exactly like envelopes
    /// submitted over the API.
    pub fn reactions_project_pending(&self) -> Result<usize> {
        let watermark: i64 = {
            let mut stmt = self
                .conn
                .prepare("SELECT value FROM reactions_meta WHERE key = 'last_envelope_id'")?;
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
            params![crate::reactions::CONTENT_MESSAGE_REACTION as i64, watermark],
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
                    "reactions: projection skipped envelope {id}: stored row cannot be reconstructed"
                );
                continue;
            };
            let reaction = match MessageReaction::decode(envelope.payload_ciphertext.as_slice()) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!(
                        "reactions: projection skipped envelope {id}: payload does not decode as MessageReaction: {e}"
                    );
                    continue;
                }
            };
            let digest = location_store_compute_digest_envelope(&envelope);
            if self.reaction_apply_version(&reaction, &digest)? {
                applied += 1;
            }
        }
        if max_id > watermark {
            self.conn.execute(
                "INSERT INTO reactions_meta (key, value) VALUES ('last_envelope_id', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![max_id],
            )?;
        }
        Ok(applied)
    }

    /// Apply one reaction version to the projection under the
    /// version rule: per (target_id, reacting member) a
    /// strictly newer `updated_at` wins; at the same
    /// `updated_at` an identical payload is a no-op and a
    /// different payload wins only when its envelope digest is
    /// greater (a deterministic tiebreak, so every box
    /// converges). Returns whether the projection changed.
    /// Does NOT run the pending projection pass — callers that
    /// need current state use [`Store::reaction_get`] /
    /// [`Store::reactions_for_context`].
    pub fn reaction_apply_version(
        &self,
        reaction: &MessageReaction,
        envelope_digest: &[u8; GOSSIP_SEEN_DIGEST_SIZE],
    ) -> Result<bool> {
        if reaction.actor_member_pubkey.len() != PUBKEY_SIZE {
            return Ok(false);
        }
        let mut actor = [0u8; PUBKEY_SIZE];
        actor.copy_from_slice(&reaction.actor_member_pubkey);
        if let Some(current) = self.reaction_row(&reaction.target_id, &actor)? {
            if reaction.updated_at < current.updated_at {
                return Ok(false);
            }
            if reaction.updated_at == current.updated_at {
                if reaction.encode_to_vec() == current.payload {
                    return Ok(false);
                }
                if envelope_digest[..] <= current.envelope_digest[..] {
                    return Ok(false);
                }
            }
        }
        self.conn.execute(
            "INSERT INTO reactions (target_id, actor_member_pubkey, context, emoji, removed, updated_at, envelope_digest, payload) VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(target_id, actor_member_pubkey) DO UPDATE SET context = excluded.context, emoji = excluded.emoji, removed = excluded.removed, updated_at = excluded.updated_at, envelope_digest = excluded.envelope_digest, payload = excluded.payload",
            params![
                reaction.target_id,
                &reaction.actor_member_pubkey[..],
                reaction.context,
                reaction.emoji,
                reaction.removed as i64,
                reaction.updated_at as i64,
                &envelope_digest[..],
                reaction.encode_to_vec(),
            ],
        )?;
        Ok(true)
    }

    fn reaction_row(
        &self,
        target_id: &str,
        actor_member_pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<Option<ReactionRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT target_id, context, emoji, removed, actor_member_pubkey, updated_at, envelope_digest, payload FROM reactions WHERE target_id = ? AND actor_member_pubkey = ?",
        )?;
        let mut rows = stmt.query(params![target_id, &actor_member_pubkey[..]])?;
        match rows.next()? {
            Some(row) => Ok(Some(reaction_from_row(row)?)),
            None => Ok(None),
        }
    }

    /// One (target, member) pair's currently held reaction
    /// version (projection brought current first), `Ok(None)`
    /// when no version is held.
    pub fn reaction_get(
        &self,
        target_id: &str,
        actor_member_pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<Option<ReactionRecord>> {
        self.reactions_project_pending()?;
        self.reaction_row(target_id, actor_member_pubkey)
    }

    /// Current reactions in one thread context (a DM partner
    /// member id or a group id), newest version per
    /// (target, member), ordered by target then member.
    /// Removed reactions are excluded unless `include_removed`.
    pub fn reactions_for_context(
        &self,
        context: &str,
        include_removed: bool,
        since: u64,
    ) -> Result<Vec<ReactionRecord>> {
        self.reactions_project_pending()?;
        let mut stmt = self.conn.prepare(
            "SELECT target_id, context, emoji, removed, actor_member_pubkey, updated_at, envelope_digest, payload FROM reactions WHERE context = ? AND (removed = 0 OR ?) AND updated_at >= ? ORDER BY target_id ASC, actor_member_pubkey ASC",
        )?;
        let rows = stmt.query_map(params![context, include_removed as i64, since as i64], reaction_from_row)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Current reactions on one target message, newest version
    /// per reacting member. Removed reactions are excluded
    /// unless `include_removed`.
    pub fn reactions_for_target(
        &self,
        target_id: &str,
        include_removed: bool,
    ) -> Result<Vec<ReactionRecord>> {
        self.reactions_project_pending()?;
        let mut stmt = self.conn.prepare(
            "SELECT target_id, context, emoji, removed, actor_member_pubkey, updated_at, envelope_digest, payload FROM reactions WHERE target_id = ? AND (removed = 0 OR ?) ORDER BY actor_member_pubkey ASC",
        )?;
        let rows = stmt.query_map(params![target_id, include_removed as i64], reaction_from_row)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }
}

fn reaction_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<ReactionRecord> {
    let actor_blob: Vec<u8> = row.get(4)?;
    let mut actor_member_pubkey = [0u8; PUBKEY_SIZE];
    if actor_blob.len() == PUBKEY_SIZE {
        actor_member_pubkey.copy_from_slice(&actor_blob);
    }
    let digest_blob: Vec<u8> = row.get(6)?;
    let mut envelope_digest = [0u8; GOSSIP_SEEN_DIGEST_SIZE];
    if digest_blob.len() == GOSSIP_SEEN_DIGEST_SIZE {
        envelope_digest.copy_from_slice(&digest_blob);
    }
    Ok(ReactionRecord {
        target_id: row.get(0)?,
        context: row.get(1)?,
        emoji: row.get(2)?,
        removed: row.get::<_, i64>(3)? != 0,
        actor_member_pubkey,
        updated_at: row.get::<_, i64>(5)? as u64,
        envelope_digest,
        payload: row.get(7)?,
    })
}
