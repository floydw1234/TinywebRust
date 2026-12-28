//! The phones each member has, and the ones taken off.

use rusqlite::{Connection, params};
#[cfg(test)]
use sha2::{Digest, Sha256};
use prost::Message as _;

use crate::store::{blob_to_opt_pubkey, hex_encode_pubkey, DatasetKind, PUBKEY_SIZE, Result, Store};
#[cfg(test)]
use crate::store::invalid;
use crate::proto::DeviceCertificate;
#[cfg(test)]
use crate::proto::DeviceRevocation;

/// Lifecycle status of a row in the `devices` table
/// (DESIGN.md §3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceStatus {
    /// The member's certificate for this device is on record
    /// and has not been revoked.
    Active,
    /// The device was revoked. The row is kept as an audit
    /// trail; the device is not trusted.
    Revoked,
}

impl DeviceStatus {
    pub(crate) fn as_str(&self) -> &'static str {
        match self {
            DeviceStatus::Active => "active",
            DeviceStatus::Revoked => "revoked",
        }
    }

    /// Parse a stored status. Anything that is not exactly
    /// `active` reads as [`DeviceStatus::Revoked`] — an
    /// unrecognized status must fail closed, never grant trust.
    fn from_db(text: &str) -> DeviceStatus {
        if text == DeviceStatus::Active.as_str() {
            DeviceStatus::Active
        } else {
            DeviceStatus::Revoked
        }
    }
}

/// One row of the `devices` table: a device key a member has
/// vouched for with a device certificate (DESIGN.md §3.1),
/// recorded by enrollment. The certificate itself is stored
/// (serialized `DeviceCertificate` protobuf plus its SHA-256)
/// so trust checks can re-verify it instead of trusting the
/// row's say-so.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceEntry {
    /// The member who vouched for the device.
    pub member_pubkey: [u8; PUBKEY_SIZE],
    /// The device's public key.
    pub device_pubkey: [u8; PUBKEY_SIZE],
    /// The device label from its certificate.
    pub label: String,
    /// Serialized `DeviceCertificate` protobuf, as stored.
    pub cert: Vec<u8>,
    /// SHA-256 of `cert`.
    pub cert_hash: [u8; 32],
    /// Active or revoked (revocation keeps the row).
    pub status: DeviceStatus,
    /// Certificate `issued_at` (epoch seconds).
    pub issued_at: u64,
    /// Certificate `expires_at` (epoch seconds; 0 = never).
    pub expires_at: u64,
    /// When the device was revoked, if it was.
    pub revoked_at: Option<u64>,
    /// Row creation time (epoch seconds).
    pub created_at: u64,
    /// Last row modification (epoch seconds).
    pub updated_at: u64,
    /// Backup pubkey that blessed this device (Brief BK1), when
    /// enrolled by backup blessing instead of a member-signed
    /// certificate. The stored cert then carries the backup
    /// key's blessing signature, re-verified against this key.
    pub backup_pubkey: Option<[u8; PUBKEY_SIZE]>,
}

impl DeviceEntry {
    /// When this phone was taken off, or `None` while it was not. One whose
    /// row lost the time counts as taken off when the row last changed.
    pub fn taken_off_at(&self) -> Option<u64> {
        (self.status == DeviceStatus::Revoked).then(|| self.revoked_at.unwrap_or(self.updated_at))
    }
}

/// Insert (or refresh) a device row from an already-verified
/// certificate: the write half of [`Store::device_add`], shared
/// with the enrollment completion transaction so both paths
/// store exactly the same row.
pub(crate) fn insert_device_row(
    conn: &Connection,
    cert: &DeviceCertificate,
    cert_bytes: &[u8],
    cert_hash: &[u8; 32],
    now: u64,
) -> Result<()> {
    insert_device_row_with_backup(conn, cert, cert_bytes, cert_hash, now, None)
}

pub(crate) fn insert_device_row_with_backup(
    conn: &Connection,
    cert: &DeviceCertificate,
    cert_bytes: &[u8],
    cert_hash: &[u8; 32],
    now: u64,
    backup_pubkey: Option<&[u8; PUBKEY_SIZE]>,
) -> Result<()> {
    conn.execute(
        "INSERT INTO devices (member_pubkey, device_pubkey, label, cert, cert_hash, status, issued_at, expires_at, revoked_at, created_at, updated_at, backup_pubkey) VALUES (?, ?, ?, ?, ?, 'active', ?, ?, NULL, ?, ?, ?) ON CONFLICT(member_pubkey, device_pubkey) DO UPDATE SET label=excluded.label, cert=excluded.cert, cert_hash=excluded.cert_hash, status='active', issued_at=excluded.issued_at, expires_at=excluded.expires_at, revoked_at=NULL, updated_at=excluded.updated_at, backup_pubkey=excluded.backup_pubkey",
        params![
            &cert.member_pubkey[..],
            &cert.device_pubkey[..],
            cert.label,
            cert_bytes,
            &cert_hash[..],
            cert.issued_at as i64,
            cert.expires_at as i64,
            now as i64,
            now as i64,
            backup_pubkey.map(|k| &k[..]),
        ],
    )?;
    Ok(())
}

impl Store {
    /// Revoke every active device of a member. Returns how many
    /// devices were revoked. Rows are kept (audit), never deleted.
    pub fn device_revoke_all(
        &self,
        member_pubkey: &[u8; PUBKEY_SIZE],
        revoked_at: u64,
    ) -> Result<usize> {
        // Collect the member's device keys first so their trust rows
        // can be deleted with the revocation (H6).
        let device_keys: Vec<[u8; PUBKEY_SIZE]> = self
            .device_list(member_pubkey)?
            .into_iter()
            .map(|d| d.device_pubkey)
            .collect();
        let changed = self.conn.execute(
            "UPDATE devices SET status='revoked', revoked_at=?, updated_at=? WHERE member_pubkey=? AND status='active'",
            params![revoked_at as i64, revoked_at as i64, &member_pubkey[..]],
        )?;
        for key in &device_keys {
            self.phone_was_taken_off(member_pubkey, key, revoked_at)?;
        }
        Ok(changed)
    }

    /// End everything a phone could still reach once it was taken off its
    /// person: what this box trusts it for, the notices sent to it, the
    /// films it may be playing, and the computers the person signed in
    /// (that sign-in is made with the person's key, so nothing says which
    /// phone made it).
    pub(crate) fn phone_was_taken_off(
        &self,
        member_pubkey: &[u8; PUBKEY_SIZE],
        device_pubkey: &[u8; PUBKEY_SIZE],
        at: u64,
    ) -> Result<()> {
        if self.node_trust_remove(device_pubkey)? {
            eprintln!(
                "store: removed node_trust for revoked device {}",
                hex_encode_pubkey(device_pubkey)
            );
        }
        self.conn.execute("DELETE FROM push_tokens WHERE device_pubkey = ?", params![&device_pubkey[..]])?;
        self.conn.execute("DELETE FROM stream_tokens WHERE member_pubkey = ?", params![&member_pubkey[..]])?;
        self.conn.execute(
            "UPDATE web_passes SET revoked_at = ? WHERE member_pubkey = ? AND revoked_at IS NULL",
            params![at as i64, &member_pubkey[..]],
        )?;
        Ok(())
    }

    #[cfg(test)]
    /// Record a member's device certificate (enrollment's write
    /// path). The certificate is verified first — signature and
    /// expiry at `now` — and an invalid one is rejected (the
    /// `identity` module logs the reason) and never stored.
    ///
    /// Re-adding a certificate for an already-known
    /// (member, device) pair replaces the stored certificate
    /// and returns the device to `active`: a fresh vouch from
    /// the member key is exactly what re-issuance means. The
    /// original `created_at` is kept.
    pub fn device_add(&self, cert: &DeviceCertificate, now: u64) -> Result<()> {
        crate::identity::verify_device_certificate(cert, now).map_err(|e| {
            invalid(&format!("device certificate rejected: {e}"))
        })?;
        // Verification has established both pubkeys are 32 bytes.
        let cert_bytes = cert.encode_to_vec();
        let cert_hash: [u8; 32] = Sha256::digest(&cert_bytes).into();
        insert_device_row(&self.conn, cert, &cert_bytes, &cert_hash, now)
    }

    /// The recorded device for (member, device), `Ok(None)` when
    /// the pair was never enrolled.
    pub fn device_get(
        &self,
        member_pubkey: &[u8; PUBKEY_SIZE],
        device_pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<Option<DeviceEntry>> {
        if self.dataset_kind() == DatasetKind::Neighborhood {
            return Ok(self
                .neighbor_devices(member_pubkey)?
                .into_iter()
                .find(|d| d.device_pubkey == *device_pubkey));
        }
        let mut stmt = self.conn.prepare(
            "SELECT member_pubkey, device_pubkey, label, cert, cert_hash, status, issued_at, expires_at, revoked_at, created_at, updated_at, backup_pubkey FROM devices WHERE member_pubkey = ? AND device_pubkey = ?",
        )?;
        let mut rows = stmt.query(params![&member_pubkey[..], &device_pubkey[..]])?;
        match rows.next()? {
            Some(row) => Ok(Some(device_from_row(row)?)),
            None => Ok(None),
        }
    }

    /// The enrolled member that owns `device_pubkey`, when an
    /// active device row exists.
    pub fn member_for_device_pubkey(
        &self,
        device_pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<Option<[u8; PUBKEY_SIZE]>> {
        if self.dataset_kind() == DatasetKind::Neighborhood {
            return self.neighbor_with_device(device_pubkey);
        }
        let mut stmt = self.conn.prepare(
            "SELECT member_pubkey FROM devices WHERE device_pubkey = ? AND status = 'active' LIMIT 1",
        )?;
        let mut rows = stmt.query(params![&device_pubkey[..]])?;
        match rows.next()? {
            Some(row) => {
                let bytes: Vec<u8> = row.get(0)?;
                Ok(<[u8; PUBKEY_SIZE]>::try_from(bytes.as_slice()).ok())
            }
            None => Ok(None),
        }
    }

    /// All devices recorded for a member, oldest certificate
    /// first, including revoked ones (the audit trail).
    pub fn device_list(&self, member_pubkey: &[u8; PUBKEY_SIZE]) -> Result<Vec<DeviceEntry>> {
        if self.dataset_kind() == DatasetKind::Neighborhood {
            return self.neighbor_devices(member_pubkey);
        }
        let mut stmt = self.conn.prepare(
            "SELECT member_pubkey, device_pubkey, label, cert, cert_hash, status, issued_at, expires_at, revoked_at, created_at, updated_at, backup_pubkey FROM devices WHERE member_pubkey = ? ORDER BY issued_at ASC, device_pubkey ASC",
        )?;
        let rows = stmt.query_map(params![&member_pubkey[..]], device_from_row)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Revoke a device: a status flip to `revoked`, never a
    /// delete, so the enrollment record stays auditable.
    /// Returns whether an active device was actually revoked
    /// (unknown pairs and already-revoked devices report
    /// `false`).
    pub fn device_revoke(
        &self,
        member_pubkey: &[u8; PUBKEY_SIZE],
        device_pubkey: &[u8; PUBKEY_SIZE],
        revoked_at: u64,
    ) -> Result<bool> {
        let changed = self.conn.execute(
            "UPDATE devices SET status='revoked', revoked_at=?, updated_at=? WHERE member_pubkey=? AND device_pubkey=? AND status='active'",
            params![
                revoked_at as i64,
                revoked_at as i64,
                &member_pubkey[..],
                &device_pubkey[..]
            ],
        )?;
        if changed > 0 {
            self.phone_was_taken_off(member_pubkey, device_pubkey, revoked_at)?;
        }
        Ok(changed > 0)
    }

    #[cfg(test)]
    /// Apply a signed device revocation (the gossiped record):
    /// the member-key signature is verified first (rejections
    /// are logged by the `identity` module), then the device is
    /// revoked at the revocation's `revoked_at`. Returns
    /// whether an active device was revoked.
    pub fn device_apply_revocation(&self, revocation: &DeviceRevocation) -> Result<bool> {
        crate::identity::verify_device_revocation(revocation).map_err(|e| {
            invalid(&format!("device revocation rejected: {e}"))
        })?;
        // Verification has established both pubkeys are 32 bytes.
        let member_pubkey: [u8; PUBKEY_SIZE] = revocation
            .member_pubkey
            .as_slice()
            .try_into()
            .expect("verified length");
        let device_pubkey: [u8; PUBKEY_SIZE] = revocation
            .device_pubkey
            .as_slice()
            .try_into()
            .expect("verified length");
        self.device_revoke(&member_pubkey, &device_pubkey, revocation.revoked_at)
    }

    /// Is this device currently trusted for this member? True
    /// only when a device row exists, is `active`, and its
    /// stored certificate still verifies at `now` — signature
    /// and expiry are re-checked on every call, so a tampered
    /// row or a lapsed certificate stops trusting (and the
    /// failed verification is logged by the `identity`
    /// module). This is the helper ingest/API paths ask before
    /// treating a device key as its member.
    pub fn device_is_trusted(
        &self,
        member_pubkey: &[u8; PUBKEY_SIZE],
        device_pubkey: &[u8; PUBKEY_SIZE],
        now: u64,
    ) -> Result<bool> {
        let Some(entry) = self.device_get(member_pubkey, device_pubkey)? else {
            return Ok(false);
        };
        if entry.status != DeviceStatus::Active {
            return Ok(false);
        }
        let cert = match DeviceCertificate::decode(entry.cert.as_slice()) {
            Ok(cert) => cert,
            Err(e) => {
                eprintln!(
                    "identity: stored device certificate member={} device={} does not decode: {e}",
                    hex_encode_pubkey(member_pubkey),
                    hex_encode_pubkey(device_pubkey)
                );
                return Ok(false);
            }
        };
        // The stored certificate must be for exactly this pair;
        // a row whose certificate names other keys is corrupt.
        if cert.member_pubkey != member_pubkey[..] || cert.device_pubkey != device_pubkey[..] {
            eprintln!(
                "identity: stored device certificate member={} device={} names different keys",
                hex_encode_pubkey(member_pubkey),
                hex_encode_pubkey(device_pubkey)
            );
            return Ok(false);
        }
        // Backup-blessed device (Brief BK1): the stored cert
        // carries the backup key's blessing signature instead of
        // a member signature, so verify it as a blessing against
        // the backup key recorded at enrollment (a tampered row
        // does not become trusted, and later backup rotation or
        // clearing does not untrust an enrolled device). Running
        // it through the member-certificate verifier first would
        // only log a spurious rejection for every such device.
        if let Some(backup_pubkey) = entry.backup_pubkey {
            if cert.expires_at != 0 && now >= cert.expires_at {
                return Ok(false);
            }
            return Ok(crate::identity::verify_backup_blessing(
                &backup_pubkey,
                member_pubkey,
                device_pubkey,
                &cert.label,
                cert.issued_at,
                &cert.signature,
            )
            .is_ok());
        }
        Ok(crate::identity::verify_device_certificate(&cert, now).is_ok())
    }
}

pub(crate) fn device_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<DeviceEntry> {
    let member_blob: Vec<u8> = row.get(0)?;
    let device_blob: Vec<u8> = row.get(1)?;
    let hash_blob: Vec<u8> = row.get(4)?;
    let mut member_pubkey = [0u8; PUBKEY_SIZE];
    if member_blob.len() == PUBKEY_SIZE {
        member_pubkey.copy_from_slice(&member_blob);
    }
    let mut device_pubkey = [0u8; PUBKEY_SIZE];
    if device_blob.len() == PUBKEY_SIZE {
        device_pubkey.copy_from_slice(&device_blob);
    }
    let mut cert_hash = [0u8; 32];
    if hash_blob.len() == 32 {
        cert_hash.copy_from_slice(&hash_blob);
    }
    let status_text: String = row.get(5)?;
    Ok(DeviceEntry {
        member_pubkey,
        device_pubkey,
        label: row.get(2)?,
        cert: row.get(3)?,
        cert_hash,
        status: DeviceStatus::from_db(&status_text),
        issued_at: row.get::<_, i64>(6)? as u64,
        expires_at: row.get::<_, i64>(7)? as u64,
        revoked_at: row.get::<_, Option<i64>>(8)?.map(|v| v as u64),
        created_at: row.get::<_, i64>(9)? as u64,
        updated_at: row.get::<_, i64>(10)? as u64,
        backup_pubkey: blob_to_opt_pubkey(row.get(11)?),
    })
}
