//! Each member's backup key.

use rusqlite::params;
use sha2::{Digest, Sha256};
use prost::Message as _;

use crate::store::{
    blob_to_array, blob_to_opt_pubkey, hex_encode_pubkey, invalid, PUBKEY_SIZE, Result, Store,
};
use crate::proto::DeviceCertificate;
use crate::devices::tables::insert_device_row_with_backup;
use crate::enroll::tables::{EnrollmentRecord, insert_enrollment_row};

/// One per-member backup-key record (Brief BK1). `backup_pubkey`
/// is `None` for a clear tombstone: the row stays so roster merge
/// can propagate the clear and refuse older registrations.
/// `signature` is the member key over
/// `crate::identity::backup_registration_digest` (empty for a
/// tombstone, whose authority is `set_by` being the member or
/// the founder).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupKeyRow {
    pub member_pubkey: [u8; PUBKEY_SIZE],
    pub backup_pubkey: Option<[u8; PUBKEY_SIZE]>,
    pub set_by: [u8; PUBKEY_SIZE],
    pub updated_at: u64,
    pub signature: Vec<u8>,
}

impl Store {
    /// Record a household recovery key (the printed backup
    /// card's public half) at founding setup. Called by the
    /// founding bootstrap; the matching secret never touches
    /// the node. Setup still records this key (see SETUP_API.md);
    /// nothing reads it back to approve an enrollment.
    pub fn recovery_approver_add(
        &self,
        recovery_pubkey: &[u8; PUBKEY_SIZE],
        label: &str,
        now: u64,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO recovery_approvers (recovery_pubkey, label, created_at) VALUES (?, ?, ?) ON CONFLICT(recovery_pubkey) DO NOTHING",
            params![&recovery_pubkey[..], label, now as i64],
        )?;
        Ok(())
    }

    /// Register or replace a member's backup key. The caller
    /// (API layer) has verified the member signature; this stores
    /// it so roster merge can re-verify on other boxes.
    pub fn backup_key_set(
        &self,
        member_pubkey: &[u8; PUBKEY_SIZE],
        backup_pubkey: &[u8; PUBKEY_SIZE],
        set_by: &[u8; PUBKEY_SIZE],
        updated_at: u64,
        signature: &[u8],
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO backup_keys (member_pubkey, backup_pubkey, set_by, updated_at, signature) VALUES (?, ?, ?, ?, ?) ON CONFLICT(member_pubkey) DO UPDATE SET backup_pubkey=excluded.backup_pubkey, set_by=excluded.set_by, updated_at=excluded.updated_at, signature=excluded.signature",
            params![&member_pubkey[..], &backup_pubkey[..], &set_by[..], updated_at as i64, signature],
        )?;
        Ok(())
    }

    /// The full backup-key row for a member (including a clear
    /// tombstone), `Ok(None)` when never recorded.
    pub fn backup_key_record_get(
        &self,
        member_pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<Option<BackupKeyRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT member_pubkey, backup_pubkey, set_by, updated_at, signature FROM backup_keys WHERE member_pubkey = ?",
        )?;
        let mut rows = stmt.query(params![&member_pubkey[..]])?;
        match rows.next()? {
            Some(row) => {
                let member: Vec<u8> = row.get(0)?;
                let backup: Option<Vec<u8>> = row.get(1)?;
                let set_by: Vec<u8> = row.get(2)?;
                if member.len() != PUBKEY_SIZE || set_by.len() != PUBKEY_SIZE {
                    return Ok(None);
                }
                Ok(Some(BackupKeyRow {
                    member_pubkey: blob_to_array(&member),
                    backup_pubkey: backup.and_then(|b| blob_to_opt_pubkey(Some(b))),
                    set_by: blob_to_array(&set_by),
                    updated_at: row.get::<_, i64>(3)? as u64,
                    signature: row.get(4)?,
                }))
            }
            None => Ok(None),
        }
    }

    /// The active backup-key row for a member: `None` when no
    /// key is registered or it was cleared (fails closed).
    pub fn backup_key_get(
        &self,
        member_pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<Option<BackupKeyRow>> {
        Ok(self
            .backup_key_record_get(member_pubkey)?
            .filter(|r| r.backup_pubkey.is_some()))
    }

    /// Every backup-key row (including tombstones) for roster export.
    pub fn backup_keys_list(&self) -> Result<Vec<BackupKeyRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT member_pubkey, backup_pubkey, set_by, updated_at, signature FROM backup_keys ORDER BY member_pubkey ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            let member: Vec<u8> = row.get(0)?;
            let backup: Option<Vec<u8>> = row.get(1)?;
            let set_by: Vec<u8> = row.get(2)?;
            Ok((member, backup, set_by, row.get::<_, i64>(3)?, row.get::<_, Vec<u8>>(4)?))
        })?;
        let mut out = Vec::new();
        for r in rows {
            let (member, backup, set_by, updated_at, signature) = r?;
            if member.len() == PUBKEY_SIZE && set_by.len() == PUBKEY_SIZE {
                out.push(BackupKeyRow {
                    member_pubkey: blob_to_array(&member),
                    backup_pubkey: backup.and_then(|b| blob_to_opt_pubkey(Some(b))),
                    set_by: blob_to_array(&set_by),
                    updated_at: updated_at as u64,
                    signature,
                });
            }
        }
        Ok(out)
    }

    /// Clear a member's backup key, leaving a tombstone so the
    /// clear propagates by roster merge and older registrations
    /// cannot resurrect it. Returns whether an active key was cleared.
    pub fn backup_key_clear(
        &self,
        member_pubkey: &[u8; PUBKEY_SIZE],
        set_by: &[u8; PUBKEY_SIZE],
        now: u64,
    ) -> Result<bool> {
        if self.backup_key_get(member_pubkey)?.is_none() {
            return Ok(false);
        }
        self.conn.execute(
            "INSERT INTO backup_keys (member_pubkey, backup_pubkey, set_by, updated_at, signature) VALUES (?, NULL, ?, ?, ?) ON CONFLICT(member_pubkey) DO UPDATE SET backup_pubkey=NULL, set_by=excluded.set_by, updated_at=excluded.updated_at, signature=excluded.signature",
            params![&member_pubkey[..], &set_by[..], now as i64, &[] as &[u8]],
        )?;
        Ok(true)
    }

    /// Merge one backup-key row from a peer roster. A
    /// registration is accepted only when `set_by` is the member
    /// and the stored member signature verifies over the
    /// registration digest — the relaying box is never trusted.
    /// A clear tombstone is accepted only from the member or
    /// the founder. Strictly newer `updated_at` wins.
    pub fn roster_merge_backup_key(&self, row: &BackupKeyRow) -> Result<bool> {
        if let Some(local) = self.backup_key_record_get(&row.member_pubkey)? {
            if row.updated_at <= local.updated_at {
                return Ok(false);
            }
        }
        match row.backup_pubkey {
            Some(backup) => {
                if row.set_by != row.member_pubkey {
                    eprintln!(
                        "roster merge: refused backup key for member {}: set_by is not the member",
                        hex_encode_pubkey(&row.member_pubkey)
                    );
                    return Ok(false);
                }
                if !self.user_exists(&row.member_pubkey)? {
                    eprintln!(
                        "roster merge: refused backup key for unregistered member {}",
                        hex_encode_pubkey(&row.member_pubkey)
                    );
                    return Ok(false);
                }
                if crate::identity::verify_backup_registration(
                    &row.member_pubkey,
                    &backup,
                    row.updated_at,
                    &row.signature,
                )
                .is_err()
                {
                    return Ok(false);
                }
                self.backup_key_set(
                    &row.member_pubkey,
                    &backup,
                    &row.set_by,
                    row.updated_at,
                    &row.signature,
                )?;
            }
            None => {
                let founder = self.member_role_founders_pubkey()?;
                if row.set_by != row.member_pubkey && Some(row.set_by) != founder {
                    eprintln!(
                        "roster merge: refused backup-key clear for member {}: set_by is neither member nor founder",
                        hex_encode_pubkey(&row.member_pubkey)
                    );
                    return Ok(false);
                }
                self.conn.execute(
                    "INSERT INTO backup_keys (member_pubkey, backup_pubkey, set_by, updated_at, signature) VALUES (?, NULL, ?, ?, ?) ON CONFLICT(member_pubkey) DO UPDATE SET backup_pubkey=NULL, set_by=excluded.set_by, updated_at=excluded.updated_at, signature=excluded.signature",
                    params![&row.member_pubkey[..], &row.set_by[..], row.updated_at as i64, &[] as &[u8]],
                )?;
            }
        }
        Ok(true)
    }

    /// Enroll a device blessed by the member's registered backup
    /// key (Brief BK1): verifies the blessing against the stored
    /// registration, then writes the device row and enrollment
    /// audit record in one transaction. The stored certificate
    /// carries the backup blessing signature and `backup_pubkey`
    /// records which key blessed it, so trust checks re-verify
    /// the blessing (never the member cert signature) and survive
    /// later backup rotation or clearing. The member's user row
    /// and role are untouched — standing follows the member record.
    #[allow(clippy::too_many_arguments)]
    pub fn device_enroll_backup_blessed(
        &self,
        member_pubkey: &[u8; PUBKEY_SIZE],
        device_pubkey: &[u8; PUBKEY_SIZE],
        label: &str,
        timestamp: u64,
        signature: &[u8],
        now: u64,
    ) -> Result<()> {
        let Some(row) = self.backup_key_get(member_pubkey)? else {
            return Err(invalid("no backup key registered for member"));
        };
        let backup_pubkey = row.backup_pubkey.expect("active row has a backup key");
        crate::identity::verify_backup_blessing(
            &backup_pubkey,
            member_pubkey,
            device_pubkey,
            label,
            timestamp,
            signature,
        )
        .map_err(|e| invalid(&format!("backup blessing rejected: {e}")))?;
        if self.device_get(member_pubkey, device_pubkey)?.is_some() {
            return Err(invalid("device already enrolled or revoked"));
        }
        let cert = DeviceCertificate {
            member_pubkey: member_pubkey.to_vec(),
            device_pubkey: device_pubkey.to_vec(),
            label: label.to_string(),
            issued_at: timestamp,
            expires_at: 0,
            signature: signature.to_vec(),
        };
        let cert_bytes = cert.encode_to_vec();
        let cert_hash: [u8; 32] = Sha256::digest(&cert_bytes).into();
        let tx = self.conn.unchecked_transaction()?;
        insert_device_row_with_backup(
            &tx,
            &cert,
            &cert_bytes,
            &cert_hash,
            now,
            Some(&backup_pubkey),
        )?;
        insert_enrollment_row(
            &tx,
            &EnrollmentRecord {
                id: 0,
                member_pubkey: *member_pubkey,
                device_pubkey: *device_pubkey,
                cert_hash,
                approver_kind: "backup".to_string(),
                approver_member_pubkey: None,
                approver_device_pubkey: None,
                approval_signature: signature.to_vec(),
                approval_timestamp: timestamp,
                created_at: now,
            },
        )?;
        tx.commit()?;
        Ok(())
    }
}
