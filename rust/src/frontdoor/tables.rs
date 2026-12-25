//! Invites sent and received.

use rusqlite::params;

use crate::store::{blob_to_array, PUBKEY_SIZE, Result, Store};

/// One durable Front Door founding invitation (founding flow):
/// a row on the issuing founder's box (`outgoing`) or on the
/// invited founder's box (`incoming`). Reuses the remote-intro
/// word-key machinery: only `verifier_hash` of the word key is
/// stored, never the words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoundingInvite {
    pub invite_id: String,
    /// `outgoing` or `incoming`.
    pub direction: String,
    pub neighborhood_name: String,
    /// Hood dataset name on both boxes (e.g. `hood`).
    pub neighborhood_dataset: String,
    pub neighborhood_founder_pubkey: [u8; PUBKEY_SIZE],
    pub neighborhood_id: [u8; crate::identity::NEIGHBORHOOD_ID_SIZE],
    pub founding_box_url: String,
    pub founding_tls_cert_sha256: Option<String>,
    /// Invited household founder, when known (the invited box reads
    /// it from its own records; the founding box learns it from the
    /// delivery response, or from the acceptance).
    pub invited_household_founder_pubkey: Option<[u8; PUBKEY_SIZE]>,
    /// The invited family's own id, when known, learned the same ways:
    /// what the founder's admission names.
    pub invited_family_id: Option<[u8; crate::identity::FAMILY_ID_SIZE]>,
    pub invited_household_name: String,
    /// JSON array snapshot of member families shown in the
    /// pending-join view: `[{"household_founder_pubkey": hex,
    /// "household_name": str}]`.
    pub member_families_json: String,
    pub target_box_url: String,
    /// `direct` (box-to-box delivered) or `words` (link + 3 words).
    pub transport: String,
    /// `pending`, `delivered`, `awaiting_founder`, `accepted`,
    /// `declined`, `burned`, `expired`, or `cancelled`.
    /// `awaiting_founder`: the family accepted and the neighborhood's
    /// founder has not approved them yet. It does not expire.
    pub status: String,
    pub verifier_hash: [u8; 32],
    pub sealed_payload: String,
    pub failed_attempts: u32,
    /// Issuer member signature over `identity::remote_invite_digest`.
    pub signature: Vec<u8>,
    pub created_at: u64,
    pub expires_at: u64,
    pub resolved_at: Option<u64>,
}

impl FoundingInvite {
    /// Whether it can no longer be answered. An acceptance given in
    /// time stands for as long as it waits.
    pub fn is_expired(&self, now: u64) -> bool {
        self.status != "awaiting_founder" && now >= self.expires_at
    }

    /// Sent, and neither side is done with it.
    pub fn is_unresolved(&self) -> bool {
        matches!(self.status.as_str(), "pending" | "delivered" | "awaiting_founder")
    }
}

impl Store {
    /// The sole writer of a new `frontdoor_invites` row. The row
    /// keeps what the sender said; `invite` comes back as every
    /// reader sees it ([`Self::founding_invite_to_us`]).
    pub fn founding_invite_create(&self, invite: &mut FoundingInvite) -> Result<()> {
        self.conn.execute(
            "INSERT INTO frontdoor_invites (invite_id, direction, neighborhood_name, neighborhood_dataset, neighborhood_founder_pubkey, neighborhood_id, founding_box_url, founding_tls_cert_sha256, invited_household_founder_pubkey, invited_family_id, invited_household_name, member_families_json, target_box_url, transport, status, verifier_hash, sealed_payload, failed_attempts, signature, created_at, expires_at, resolved_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            params![invite.invite_id, invite.direction, invite.neighborhood_name, invite.neighborhood_dataset, &invite.neighborhood_founder_pubkey[..], &invite.neighborhood_id[..], invite.founding_box_url, invite.founding_tls_cert_sha256, invite.invited_household_founder_pubkey.map(|k| k.to_vec()), invite.invited_family_id.map(|k| k.to_vec()), invite.invited_household_name, invite.member_families_json, invite.target_box_url, invite.transport, invite.status, &invite.verifier_hash[..], invite.sealed_payload, invite.failed_attempts as i64, &invite.signature[..], invite.created_at as i64, invite.expires_at as i64, invite.resolved_at.map(|v| v as i64)],
        )?;
        self.founding_invite_to_us(invite)
    }

    /// An incoming invite is to the family living here, so what the
    /// family is called and who founded it are read from its own
    /// records, now, whatever the sender wrote or an earlier build
    /// saved. The sender's name for a family that has none stands, and
    /// so does a founder key the sender named: it says which family the
    /// invite is for, and accepting checks it.
    fn founding_invite_to_us(&self, invite: &mut FoundingInvite) -> Result<()> {
        if invite.direction == "incoming" {
            let own = self.household_name()?;
            if !own.trim().is_empty() {
                invite.invited_household_name = own.trim().to_string();
            }
            if invite.invited_household_founder_pubkey.is_none() {
                invite.invited_household_founder_pubkey = self.member_role_founders_pubkey()?;
            }
            // The family's own id, once its founder has given it one.
            invite.invited_family_id = self
                .family_id()?
                .filter(|own| Some(own.household_founder_pubkey) == invite.invited_household_founder_pubkey)
                .map(|own| own.id);
        }
        Ok(())
    }

    pub fn founding_invite_get(&self, invite_id: &str) -> Result<Option<FoundingInvite>> {
        let mut stmt = self.conn.prepare(
            "SELECT * FROM frontdoor_invites WHERE invite_id = ?",
        )?;
        let mut rows = stmt.query(params![invite_id])?;
        match rows.next()? {
            Some(row) => {
                let mut invite = founding_invite_from_row(row)?;
                self.founding_invite_to_us(&mut invite)?;
                Ok(Some(invite))
            }
            None => Ok(None),
        }
    }

    pub fn founding_invites_list(&self) -> Result<Vec<FoundingInvite>> {
        let mut stmt = self.conn.prepare(
            "SELECT * FROM frontdoor_invites ORDER BY created_at ASC, invite_id ASC",
        )?;
        let rows = stmt.query_map([], founding_invite_from_row)?;
        let mut out = Vec::new();
        for row in rows {
            let mut invite = row?;
            self.founding_invite_to_us(&mut invite)?;
            out.push(invite);
        }
        Ok(out)
    }

    /// Move an invite to a new status. Only an unresolved one moves
    /// ([`FoundingInvite::is_unresolved`]).
    pub fn founding_invite_set_status(
        &self,
        invite_id: &str,
        status: &str,
        resolved_at: Option<u64>,
    ) -> Result<bool> {
        let changed = self.conn.execute(
            "UPDATE frontdoor_invites SET status=?, resolved_at=? WHERE invite_id=? AND status IN ('pending','delivered','awaiting_founder')",
            params![status, resolved_at.map(|v| v as i64), invite_id],
        )?;
        Ok(changed > 0)
    }

    /// Record the household name and invited founder pubkey the
    /// invited box resolved for an outgoing invite, as handed back
    /// in its delivery response: the founding box keeps what it is
    /// handed so the founder's app can complete the admission. One
    /// call records both fields; a field the response did not hand
    /// back (`None`) leaves the stored value untouched. Sibling of
    /// [`Self::founding_invite_mark_delivered`]; the invite record
    /// keeps this one writer module.
    pub fn founding_invite_record_household(
        &self,
        invite_id: &str,
        household_name: Option<&str>,
        founder_pubkey: Option<&[u8; PUBKEY_SIZE]>,
        family_id: Option<&[u8; crate::identity::FAMILY_ID_SIZE]>,
    ) -> Result<bool> {
        let changed = self.conn.execute(
            "UPDATE frontdoor_invites SET invited_household_name=COALESCE(?, invited_household_name), invited_household_founder_pubkey=COALESCE(?, invited_household_founder_pubkey), invited_family_id=COALESCE(?, invited_family_id) WHERE invite_id=?",
            params![household_name, founder_pubkey.map(|k| k.to_vec()), family_id.map(|k| k.to_vec()), invite_id],
        )?;
        Ok(changed > 0)
    }

    /// The invites the household answered by joining at `joined_at`: the
    /// one its acceptance names, and any it accepted while it waited for
    /// the founder. When nothing says which (an older box names none), the
    /// only one it can have been. An invite it never answered is not among
    /// them, and stands until it expires.
    pub fn founding_invites_answered(
        &self,
        neighborhood_founder: &[u8; PUBKEY_SIZE],
        neighborhood_id: &[u8; crate::identity::NEIGHBORHOOD_ID_SIZE],
        household_founder: &[u8; PUBKEY_SIZE],
        named: Option<&str>,
        joined_at: u64,
    ) -> Result<Vec<String>> {
        let mut sent = self.founding_invites_list()?;
        sent.retain(|i| {
            i.direction == "outgoing"
                && i.neighborhood_founder_pubkey == *neighborhood_founder
                && i.neighborhood_id == *neighborhood_id
                && match &i.invited_household_founder_pubkey {
                    Some(invited) => invited == household_founder,
                    None => named == Some(i.invite_id.as_str()),
                }
        });
        // Settled ones count too: with one of two already accepted, the
        // other is not "the only one".
        let mut candidates = sent.iter().filter(|i| {
            i.created_at <= joined_at.saturating_add(crate::sync::NODE_AUTH_WINDOW_SECONDS)
                && i.resolved_at.is_none_or(|at| at >= joined_at)
        });
        let only = match (named, candidates.next(), candidates.next()) {
            (None, Some(only), None) => Some(only.invite_id.as_str()),
            _ => None,
        };
        Ok(sent
            .iter()
            .filter(|i| {
                let id = Some(i.invite_id.as_str());
                i.status == "awaiting_founder" || id == named || id == only
            })
            .map(|i| i.invite_id.clone())
            .collect())
    }

    /// Record successful box-to-box delivery of an outgoing invite.
    pub fn founding_invite_mark_delivered(&self, invite_id: &str) -> Result<bool> {
        let changed = self.conn.execute(
            "UPDATE frontdoor_invites SET transport='direct', status='delivered' WHERE invite_id=? AND status='pending'",
            params![invite_id],
        )?;
        Ok(changed > 0)
    }

    /// Count one wrong-words redemption attempt; burns the
    /// invite (status `burned`) at `max_failures`, mirroring
    /// [`Store::remote_invite_record_failed_attempt`].
    /// Returns `(failed_attempts, burned)`.
    pub fn founding_invite_record_failed_attempt(
        &self,
        invite_id: &str,
        max_failures: u32,
    ) -> Result<(u32, bool)> {
        self.conn.execute(
            "UPDATE frontdoor_invites SET failed_attempts = failed_attempts + 1 WHERE invite_id = ? AND status IN ('pending','delivered')",
            params![invite_id],
        )?;
        let count: i64 = self.conn.query_row(
            "SELECT failed_attempts FROM frontdoor_invites WHERE invite_id = ?",
            params![invite_id],
            |row| row.get(0),
        )?;
        let count = count.max(0) as u32;
        let burned = count >= max_failures;
        if burned {
            self.conn.execute(
                "UPDATE frontdoor_invites SET status='burned' WHERE invite_id = ? AND status IN ('pending','delivered')",
                params![invite_id],
            )?;
        }
        Ok((count, burned))
    }
}

fn founding_invite_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<FoundingInvite> {
    let founder_blob: Vec<u8> = row.get("neighborhood_founder_pubkey")?;
    let invited_blob: Option<Vec<u8>> = row.get("invited_household_founder_pubkey")?;
    let verifier_blob: Vec<u8> = row.get("verifier_hash")?;
    let resolved: Option<i64> = row.get("resolved_at")?;
    Ok(FoundingInvite {
        invite_id: row.get("invite_id")?,
        direction: row.get("direction")?,
        neighborhood_name: row.get("neighborhood_name")?,
        neighborhood_dataset: row.get("neighborhood_dataset")?,
        neighborhood_founder_pubkey: blob_to_array(&founder_blob),
        neighborhood_id: blob_to_array(&row.get::<_, Vec<u8>>("neighborhood_id")?),
        founding_box_url: row.get("founding_box_url")?,
        founding_tls_cert_sha256: row.get("founding_tls_cert_sha256")?,
        invited_household_founder_pubkey: invited_blob
            .and_then(|b| <[u8; PUBKEY_SIZE]>::try_from(b.as_slice()).ok()),
        invited_family_id: row
            .get::<_, Option<Vec<u8>>>("invited_family_id")?
            .and_then(|b| <[u8; crate::identity::FAMILY_ID_SIZE]>::try_from(b.as_slice()).ok()),
        invited_household_name: row.get("invited_household_name")?,
        member_families_json: row.get("member_families_json")?,
        target_box_url: row.get("target_box_url")?,
        transport: row.get("transport")?,
        status: row.get("status")?,
        verifier_hash: <[u8; 32]>::try_from(verifier_blob.as_slice()).unwrap_or([0u8; 32]),
        sealed_payload: row.get("sealed_payload")?,
        failed_attempts: row.get::<_, i64>("failed_attempts")?.max(0) as u32,
        signature: row.get("signature")?,
        created_at: row.get::<_, i64>("created_at")? as u64,
        expires_at: row.get::<_, i64>("expires_at")? as u64,
        resolved_at: resolved.map(|v| v as u64),
    })
}
