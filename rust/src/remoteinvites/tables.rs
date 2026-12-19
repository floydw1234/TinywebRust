//! Remote invites, and the switch that allows them.

use rusqlite::params;

use crate::store::{hex_encode_pubkey, PUBKEY_SIZE, Result, Store};
use crate::family::tables::{HouseholdMemberRole, MembershipKind};
use crate::monitoring::tables::MonitoringSetting;

/// One founder-signed remote enrollment invite (remote-intro,
/// UX revision 2): single-use, 24 hour expiry, no joiner key bound
/// (the joiner's key is bound at redemption), one enrolled
/// role/kind, its sponsor and one household id. The founder member
/// signature over `identity::remote_invite_digest` is stored as
/// the visible signed record of the remote add. The box stores
/// only `verifier_hash` (`SHA256` of the word key for the 3 invite
/// words) and the sealed link payload (ciphertext) — never the
/// words or the word key in plaintext.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteInvite {
    pub invite_id: String,
    /// Issuing founder member key (the signature key).
    pub issuer: [u8; PUBKEY_SIZE],
    pub role: HouseholdMemberRole,
    /// Enrollment sponsor: the fledgling sponsor the founder
    /// picked, or the issuing founder for other roles.
    pub sponsor: [u8; PUBKEY_SIZE],
    pub membership_kind: MembershipKind,
    pub household_id: String,
    pub expires_at: u64,
    pub created_at: u64,
    pub signature: Vec<u8>,
    /// `SHA256` of the word key; never the words themselves.
    pub verifier_hash: [u8; 32],
    /// Sealed (AES-GCM ciphertext) invite payload carried in the
    /// link; undecryptable without the 3 words.
    pub sealed_payload: String,
    /// Wrong-words redemption attempts counted by the box.
    pub failed_attempts: u32,
    /// `pending`, `used`, `expired`, `cancelled`, or `burned`.
    pub status: String,
    pub used_at: Option<u64>,
}

impl Store {
    pub fn remote_invite_create(&self, invite: &RemoteInvite) -> Result<()> {
        self.conn.execute(
            "INSERT INTO remote_invites (invite_id, joiner_member_pubkey, role, sponsor, membership_kind, household_id, expires_at, created_at, signature, status, used_at, issuer, verifier_hash, sealed_payload, failed_attempts) VALUES (?, NULL, ?, ?, ?, ?, ?, ?, ?, 'pending', NULL, ?, ?, ?, 0)",
            params![invite.invite_id, invite.role.as_str(), &invite.sponsor[..], invite.membership_kind.as_str(), invite.household_id, invite.expires_at as i64, invite.created_at as i64, &invite.signature[..], &invite.issuer[..], &invite.verifier_hash[..], invite.sealed_payload],
        )?;
        Ok(())
    }

    pub fn remote_invite_get(&self, invite_id: &str) -> Result<Option<RemoteInvite>> {
        let mut stmt = self.conn.prepare(
            "SELECT invite_id, joiner_member_pubkey, role, sponsor, membership_kind, household_id, expires_at, created_at, signature, status, used_at, issuer, verifier_hash, sealed_payload, failed_attempts FROM remote_invites WHERE invite_id = ?",
        )?;
        let mut rows = stmt.query(params![invite_id])?;
        match rows.next()? {
            Some(row) => Ok(Some(remote_invite_from_row(row)?)),
            None => Ok(None),
        }
    }

    /// The one outstanding (pending, unexpired) invite, if any.
    pub fn remote_invite_outstanding(&self, now: u64) -> Result<Option<RemoteInvite>> {
        let mut stmt = self.conn.prepare(
            "SELECT invite_id, joiner_member_pubkey, role, sponsor, membership_kind, household_id, expires_at, created_at, signature, status, used_at, issuer, verifier_hash, sealed_payload, failed_attempts FROM remote_invites WHERE status = 'pending' AND expires_at > ? ORDER BY created_at DESC LIMIT 1",
        )?;
        let mut rows = stmt.query(params![now as i64])?;
        match rows.next()? {
            Some(row) => Ok(Some(remote_invite_from_row(row)?)),
            None => Ok(None),
        }
    }

    /// Founder cancels the outstanding invite. Only a pending
    /// invite can be cancelled; returns whether a row changed.
    pub fn remote_invite_cancel(&self, invite_id: &str) -> Result<bool> {
        let changed = self.conn.execute(
            "UPDATE remote_invites SET status='cancelled' WHERE invite_id = ? AND status = 'pending'",
            params![invite_id],
        )?;
        Ok(changed > 0)
    }

    /// Count one wrong-words redemption attempt. At `max_failures`
    /// the invite is burned (status `burned`) in the same update.
    /// Returns `(failed_attempts, burned)`.
    pub fn remote_invite_record_failed_attempt(
        &self,
        invite_id: &str,
        max_failures: u32,
    ) -> Result<(u32, bool)> {
        self.conn.execute(
            "UPDATE remote_invites SET failed_attempts = failed_attempts + 1 WHERE invite_id = ? AND status = 'pending'",
            params![invite_id],
        )?;
        let count: i64 = self.conn.query_row(
            "SELECT failed_attempts FROM remote_invites WHERE invite_id = ?",
            params![invite_id],
            |row| row.get(0),
        )?;
        let count = count.max(0) as u32;
        let burned = count >= max_failures;
        if burned {
            self.conn.execute(
                "UPDATE remote_invites SET status='burned' WHERE invite_id = ? AND status = 'pending'",
                params![invite_id],
            )?;
        }
        Ok((count, burned))
    }

    pub fn remote_invite_mark_expired(&self, invite_id: &str) -> Result<bool> {
        let changed = self.conn.execute(
            "UPDATE remote_invites SET status='expired' WHERE invite_id = ? AND status = 'pending'",
            params![invite_id],
        )?;
        Ok(changed > 0)
    }

    /// Remote enrollments completed since `since` (daily cap).
    pub fn remote_invite_used_count_since(&self, since: u64) -> Result<usize> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM remote_invites WHERE status = 'used' AND used_at >= ?",
            params![since as i64],
            |row| row.get(0),
        )?;
        Ok(count as usize)
    }

    /// Founder-signed remote-add switch (default OFF), stored as
    /// `household_config` key `remote_add_enabled`.
    pub fn remote_add_get(&self) -> Result<MonitoringSetting> {
        let mut stmt = self.conn.prepare(
            "SELECT value, updated_by, updated_at FROM household_config WHERE key = 'remote_add_enabled'",
        )?;
        let mut rows = stmt.query(params![])?;
        match rows.next()? {
            Some(row) => {
                let value: String = row.get(0)?;
                let set_by: Option<Vec<u8>> = row.get(1)?;
                let updated_at: i64 = row.get(2)?;
                Ok(MonitoringSetting {
                    enabled: value == "1",
                    set_by: set_by.and_then(|b| <[u8; PUBKEY_SIZE]>::try_from(b.as_slice()).ok()),
                    updated_at: updated_at as u64,
                })
            }
            None => Ok(MonitoringSetting::default()),
        }
    }

    pub fn remote_add_set(&self, enabled: bool, set_by: &[u8; PUBKEY_SIZE], now: u64) -> Result<()> {
        self.conn.execute(
            "INSERT INTO household_config (key, value, updated_by, updated_at) VALUES ('remote_add_enabled', ?, ?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_by = excluded.updated_by, updated_at = excluded.updated_at",
            params![if enabled { "1" } else { "0" }, &set_by[..], now as i64],
        )?;
        Ok(())
    }

    pub fn remote_add_enabled(&self) -> Result<bool> {
        Ok(self.remote_add_get()?.enabled)
    }

    pub fn member_remote_status(&self, member: &[u8; PUBKEY_SIZE]) -> Result<(bool, Option<u64>)> {
        let hex = hex_encode_pubkey(member);
        let mut stmt = self
            .conn
            .prepare("SELECT remote_added, remote_cleared_at FROM users WHERE pubkey = ?")?;
        let mut rows = stmt.query(params![hex])?;
        match rows.next()? {
            Some(row) => Ok((
                row.get::<_, i64>(0)? != 0,
                row.get::<_, Option<i64>>(1)?.map(|v| v as u64),
            )),
            None => Ok((false, None)),
        }
    }
}

fn remote_invite_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RemoteInvite> {
    let sponsor: Vec<u8> = row.get(3)?;
    let issuer: Option<Vec<u8>> = row.get(11)?;
    let verifier: Option<Vec<u8>> = row.get(12)?;
    let role_text: String = row.get(2)?;
    let kind_text: String = row.get(4)?;
    let used_at: Option<i64> = row.get(10)?;
    let sponsor_key = <[u8; PUBKEY_SIZE]>::try_from(sponsor.as_slice())
        .map_err(|_| rusqlite::Error::InvalidColumnType(3, "sponsor".into(), rusqlite::types::Type::Blob))?;
    Ok(RemoteInvite {
        invite_id: row.get(0)?,
        issuer: issuer
            .and_then(|b| <[u8; PUBKEY_SIZE]>::try_from(b.as_slice()).ok())
            .unwrap_or(sponsor_key),
        role: HouseholdMemberRole::from_db(&role_text).unwrap_or(HouseholdMemberRole::User),
        sponsor: sponsor_key,
        membership_kind: MembershipKind::from_db(&kind_text).unwrap_or_default(),
        household_id: row.get(5)?,
        expires_at: row.get::<_, i64>(6)? as u64,
        created_at: row.get::<_, i64>(7)? as u64,
        signature: row.get(8)?,
        verifier_hash: verifier
            .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
            .unwrap_or([0u8; 32]),
        sealed_payload: row.get::<_, Option<String>>(13)?.unwrap_or_default(),
        failed_attempts: row.get::<_, Option<i64>>(14)?.unwrap_or(0).max(0) as u32,
        status: row.get(9)?,
        used_at: used_at.map(|v| v as u64),
    })
}
