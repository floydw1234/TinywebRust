//! Pairing codes, presence checks, and who was let in by whom.

use rusqlite::{Connection, params};
use sha2::{Digest, Sha256};
use prost::Message as _;

use crate::family::tables::{HouseholdMemberRole, MembershipKind};
use crate::store::{
    blob_to_array, blob_to_opt_pubkey, Error, hex_encode_pubkey, invalid, PUBKEY_SIZE, Result,
    Store,
};
use crate::proto::DeviceCertificate;
use crate::devices::tables::insert_device_row;

/// Role, membership kind and fledgling sponsor chosen at enrollment approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnrollMemberRole {
    pub role: HouseholdMemberRole,
    pub membership_kind: MembershipKind,
    pub fledgling_sponsor_member_pubkey: Option<[u8; PUBKEY_SIZE]>,
}

impl EnrollMemberRole {
    pub fn plain_user() -> Self {
        Self {
            role: HouseholdMemberRole::User,
            membership_kind: MembershipKind::Resident,
            fledgling_sponsor_member_pubkey: None,
        }
    }
}

/// One row of the `pairing_codes` table (Phase B3 enrollment,
/// DESIGN.md §3.2/§4.2): a pending join request. The table is
/// server-side only and never gossiped; the code itself is never
/// stored, only its SHA-256 (`code_hash`), so a database leak
/// does not leak usable codes. A pairing is created by the
/// joining device's `/enroll/begin`, completed exactly once by
/// an approved `/enroll/approve`, and otherwise dies at
/// `expires_at` (~10 minutes after creation).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingRecord {
    /// SHA-256 of the pairing code (the lookup key).
    pub code_hash: [u8; 32],
    /// The joining member key (from the device certificate).
    pub member_pubkey: [u8; PUBKEY_SIZE],
    /// The joining device key (from the device certificate).
    pub device_pubkey: [u8; PUBKEY_SIZE],
    /// Display name the member will be registered under.
    pub display_name: String,
    /// Serialized `DeviceCertificate` protobuf, as submitted.
    pub cert: Vec<u8>,
    /// SHA-256 of `cert` (the value approvals bind).
    pub cert_hash: [u8; 32],
    /// `pending`, `used`, or `expired`.
    pub status: String,
    /// Pairing creation time (epoch seconds).
    pub created_at: u64,
    /// Pairing expiry (epoch seconds); approvals at or after
    /// this instant are rejected.
    pub expires_at: u64,
    /// When the pairing was completed, if it was.
    pub used_at: Option<u64>,
    /// Optional invite tag the joiner carried from the parent's
    /// invite QR (32 lowercase hex chars), or `None` when the
    /// begin was untagged. Identification only, never a capability.
    pub invite_id: Option<String>,
    /// When true, the joiner is enrolling as a fledgling member
    /// (set on begin and/or confirmed on approve).
    pub is_fledgling: bool,
    /// The sponsor kid's member key when [`is_fledgling`].
    pub fledgling_sponsor_member_pubkey: Option<[u8; PUBKEY_SIZE]>,
    /// Founder-signed remote invite id attached at begin, if any.
    pub remote_invite_id: Option<String>,
}

/// One row of the `presence_challenges` table: a single-use
/// Bluetooth presence challenge bound to one pending enrollment.
/// The enrollment is identified by its canonical id — the pairing
/// `code_hash` (SHA-256 of the normalized pairing code, the
/// `pairing_codes` primary key). Only SHA-256 of the 32-byte nonce
/// is stored, so a database leak does not leak usable nonces. At
/// most one live challenge exists per enrollment: minting a new
/// one replaces the old. A challenge is consumed exactly once by
/// a successful presence-verified approval and otherwise dies at
/// `expires_at` (2 minutes after creation).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresenceChallengeRecord {
    /// Canonical enrollment id: the pairing `code_hash`.
    pub code_hash: [u8; 32],
    /// SHA-256 of the 32-byte nonce (the lookup/comparison key).
    pub nonce_hash: [u8; 32],
    /// `pending`, `used`, or `expired`.
    pub status: String,
    /// Challenge creation time (epoch seconds).
    pub created_at: u64,
    /// Challenge expiry (epoch seconds).
    pub expires_at: u64,
    /// When the challenge was consumed, if it was.
    pub used_at: Option<u64>,
}

/// One row of the `enrollments` table (Phase B3): the audit
/// record of one completed enrollment — the UserRegistration
/// (content type 1) and device certificate (content type 3) a
/// member/device pair entered the household with, and who
/// authorized it. For a parent approval, `approval_signature`
/// is the approver's device key over the enrollment approval
/// digest (see `crate::identity::enrollment_approval_digest`);
/// for the founding bootstrap
/// (`approver_kind = "founder"`) there is no approver and the
/// signature is empty — the setup-time CLI is the authorization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollmentRecord {
    /// Row id (0 before insertion).
    pub id: i64,
    /// The enrolled member key.
    pub member_pubkey: [u8; PUBKEY_SIZE],
    /// The enrolled device key.
    pub device_pubkey: [u8; PUBKEY_SIZE],
    /// SHA-256 of the enrolled device certificate.
    pub cert_hash: [u8; 32],
    /// `founder` or `parent`.
    pub approver_kind: String,
    /// Approving parent's member key (parent approvals only).
    pub approver_member_pubkey: Option<[u8; PUBKEY_SIZE]>,
    /// Approving parent's device key (parent approvals only).
    pub approver_device_pubkey: Option<[u8; PUBKEY_SIZE]>,
    /// The approval signature over the enrollment approval
    /// digest (empty for the founding bootstrap).
    pub approval_signature: Vec<u8>,
    /// Timestamp the approval signature covers.
    pub approval_timestamp: u64,
    /// When the enrollment completed (epoch seconds).
    pub created_at: u64,
}

/// The approver half of a pairing completion, handed to
/// [`Store::pairing_complete`] after the API layer has verified
/// the approval signature and the approver's standing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingApproval {
    /// Always `parent`.
    pub approver_kind: String,
    /// Approving parent's member key (parent approvals only).
    pub approver_member_pubkey: Option<[u8; PUBKEY_SIZE]>,
    /// Approving parent's device key (parent approvals only).
    pub approver_device_pubkey: Option<[u8; PUBKEY_SIZE]>,
    /// The verified approval signature, stored as evidence.
    pub approval_signature: Vec<u8>,
    /// Timestamp the approval signature covers.
    pub approval_timestamp: u64,
}

/// Outcome of [`Store::pairing_complete`]: the completion is
/// atomic, so a pairing either enrolls fully or not at all, and
/// a code completes at most once however many approvals race.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairingCompleteOutcome {
    /// User row, device row, and enrollment record written;
    /// the pairing is now `used`.
    Completed,
    /// No pairing exists for the code hash.
    UnknownCode,
    /// The pairing was already completed.
    AlreadyUsed,
    /// The pairing expired before completion.
    Expired,
}

/// Insert one enrollment audit row; returns its row id. Shared
/// by [`Store::pairing_complete`] and [`Store::founder_setup`]
/// (each inside its own transaction).
pub(crate) fn insert_enrollment_row(conn: &Connection, record: &EnrollmentRecord) -> Result<i64> {
    conn.execute(
        "INSERT INTO enrollments (member_pubkey, device_pubkey, cert_hash, approver_kind, approver_member_pubkey, approver_device_pubkey, approval_signature, approval_timestamp, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        params![
            &record.member_pubkey[..],
            &record.device_pubkey[..],
            &record.cert_hash[..],
            record.approver_kind,
            record.approver_member_pubkey.as_ref().map(|k| &k[..]),
            record.approver_device_pubkey.as_ref().map(|k| &k[..]),
            record.approval_signature,
            record.approval_timestamp as i64,
            record.created_at as i64,
        ],
    )?;
    Ok(conn.last_insert_rowid())
}

impl Store {
    /// Open a pending pairing for a joining device (the store
    /// half of `/enroll/begin`). The certificate is verified
    /// first — signature and expiry at `now` — and an invalid
    /// one is rejected (the `identity` module logs the reason)
    /// and never stored. `code_hash` is the SHA-256 of the code
    /// the joining device displays; the code itself is never
    /// stored. Opening a new pairing for a (member, device)
    /// pair retires any earlier still-pending pairing for the
    /// same pair, so only the freshest code can complete.
    pub fn pairing_create(
        &self,
        code_hash: &[u8; 32],
        cert: &DeviceCertificate,
        display_name: &str,
        now: u64,
        expires_at: u64,
        invite_id: Option<&str>,
        is_fledgling: bool,
        fledgling_sponsor_member_pubkey: Option<&[u8; PUBKEY_SIZE]>,
    ) -> Result<()> {
        crate::identity::verify_device_certificate(cert, now).map_err(|e| {
            invalid(&format!("device certificate rejected: {e}"))
        })?;
        // Verification has established both pubkeys are 32 bytes.
        let cert_bytes = cert.encode_to_vec();
        let cert_hash: [u8; 32] = Sha256::digest(&cert_bytes).into();
        self.conn.execute(
            "UPDATE pairing_codes SET status='expired' WHERE member_pubkey = ? AND device_pubkey = ? AND status = 'pending'",
            params![&cert.member_pubkey[..], &cert.device_pubkey[..]],
        )?;
        self.conn.execute(
            "INSERT INTO pairing_codes (code_hash, member_pubkey, device_pubkey, display_name, cert, cert_hash, status, created_at, expires_at, used_at, invite_id, is_fledgling, fledgling_sponsor_member_pubkey) VALUES (?, ?, ?, ?, ?, ?, 'pending', ?, ?, NULL, ?, ?, ?)",
            params![
                &code_hash[..],
                &cert.member_pubkey[..],
                &cert.device_pubkey[..],
                display_name,
                cert_bytes,
                &cert_hash[..],
                now as i64,
                expires_at as i64,
                invite_id,
                if is_fledgling { 1i64 } else { 0i64 },
                fledgling_sponsor_member_pubkey.map(|k| &k[..]),
            ],
        )?;
        Ok(())
    }

    /// The pairing recorded for a code hash, `Ok(None)` when the
    /// code is unknown.
    pub fn pairing_get(&self, code_hash: &[u8; 32]) -> Result<Option<PairingRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT code_hash, member_pubkey, device_pubkey, display_name, cert, cert_hash, status, created_at, expires_at, used_at, invite_id, is_fledgling, fledgling_sponsor_member_pubkey, remote_invite_id FROM pairing_codes WHERE code_hash = ?",
        )?;
        let mut rows = stmt.query(params![&code_hash[..]])?;
        match rows.next()? {
            Some(row) => Ok(Some(pairing_from_row(row)?)),
            None => Ok(None),
        }
    }

    /// Count still-pending pairings (for enrollment begin caps).
    pub fn pairing_pending_count(&self) -> Result<usize> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM pairing_codes WHERE status = 'pending'",
            [],
            |row| row.get(0),
        )?;
        Ok(count as usize)
    }

    /// Count still-pending pairings for one joining member.
    pub fn pairing_pending_count_for_member(
        &self,
        member_pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<usize> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM pairing_codes WHERE status = 'pending' AND member_pubkey = ?",
            params![&member_pubkey[..]],
            |row| row.get(0),
        )?;
        Ok(count as usize)
    }

    /// All still-pending pairings, oldest first. Expiry is not
    /// applied here: the caller marks a pairing expired when it
    /// notices it past `expires_at` (as `pairing_get` callers do).
    pub fn pairing_list_pending(&self) -> Result<Vec<PairingRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT code_hash, member_pubkey, device_pubkey, display_name, cert, cert_hash, status, created_at, expires_at, used_at, invite_id, is_fledgling, fledgling_sponsor_member_pubkey, remote_invite_id FROM pairing_codes WHERE status = 'pending' ORDER BY created_at, code_hash",
        )?;
        let rows = stmt.query_map([], pairing_from_row)?;
        let mut records = Vec::new();
        for row in rows {
            records.push(row?);
        }
        Ok(records)
    }

    /// Mark a still-pending pairing expired. Returns whether a
    /// row changed.
    pub fn pairing_mark_expired(&self, code_hash: &[u8; 32]) -> Result<bool> {
        let changed = self.conn.execute(
            "UPDATE pairing_codes SET status='expired' WHERE code_hash = ? AND status = 'pending'",
            params![&code_hash[..]],
        )?;
        Ok(changed > 0)
    }

    /// Mint (or replace) the live presence challenge for an
    /// enrollment (the store half of
    /// `POST /enroll/presence-challenge`). `code_hash` is the
    /// canonical enrollment id; `nonce_hash` is SHA-256 of the
    /// 32-byte nonce. One live challenge per enrollment: any
    /// previous row for this enrollment is replaced.
    pub fn presence_challenge_create(
        &self,
        code_hash: &[u8; 32],
        nonce_hash: &[u8; 32],
        now: u64,
        expires_at: u64,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO presence_challenges (code_hash, nonce_hash, status, created_at, expires_at, used_at) VALUES (?, ?, 'pending', ?, ?, NULL) ON CONFLICT(code_hash) DO UPDATE SET nonce_hash=excluded.nonce_hash, status='pending', created_at=excluded.created_at, expires_at=excluded.expires_at, used_at=NULL",
            params![&code_hash[..], &nonce_hash[..], now as i64, expires_at as i64],
        )?;
        Ok(())
    }

    /// The presence challenge for an enrollment, if any.
    pub fn presence_challenge_get(
        &self,
        code_hash: &[u8; 32],
    ) -> Result<Option<PresenceChallengeRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT code_hash, nonce_hash, status, created_at, expires_at, used_at FROM presence_challenges WHERE code_hash = ?",
        )?;
        let mut rows = stmt.query(params![&code_hash[..]])?;
        match rows.next()? {
            Some(row) => Ok(Some(presence_challenge_from_row(row)?)),
            None => Ok(None),
        }
    }

    /// Mark a still-pending presence challenge expired.
    pub fn presence_challenge_mark_expired(&self, code_hash: &[u8; 32]) -> Result<bool> {
        let changed = self.conn.execute(
            "UPDATE presence_challenges SET status='expired' WHERE code_hash = ? AND status = 'pending'",
            params![&code_hash[..]],
        )?;
        Ok(changed > 0)
    }

    /// Like [`Self::pairing_complete`], but also consumes the live
    /// presence challenge and updates pairing fledgling markers in
    /// the same transaction (parent approve path).
    pub fn pairing_complete_with_presence(
        &self,
        code_hash: &[u8; 32],
        approval: &PairingApproval,
        enroll_role: EnrollMemberRole,
        now: u64,
    ) -> Result<PairingCompleteOutcome> {
        self.pairing_complete_inner(code_hash, approval, enroll_role, now, true, None)
    }

    pub fn pairing_complete(
        &self,
        code_hash: &[u8; 32],
        approval: &PairingApproval,
        enroll_role: EnrollMemberRole,
        now: u64,
    ) -> Result<PairingCompleteOutcome> {
        self.pairing_complete_inner(code_hash, approval, enroll_role, now, false, None)
    }

    /// Remote completion: consumes the founder-signed invite in
    /// the same transaction and marks the member remote-added.
    pub fn pairing_complete_remote(
        &self,
        code_hash: &[u8; 32],
        approval: &PairingApproval,
        enroll_role: EnrollMemberRole,
        now: u64,
        remote_invite_id: &str,
    ) -> Result<PairingCompleteOutcome> {
        self.pairing_complete_inner(
            code_hash,
            approval,
            enroll_role,
            now,
            false,
            Some(remote_invite_id.to_string()),
        )
    }

    fn pairing_complete_inner(
        &self,
        code_hash: &[u8; 32],
        approval: &PairingApproval,
        enroll_role: EnrollMemberRole,
        now: u64,
        consume_presence: bool,
        remote_invite_id: Option<String>,
    ) -> Result<PairingCompleteOutcome> {
        let Some(record) = self.pairing_get(code_hash)? else {
            return Ok(PairingCompleteOutcome::UnknownCode);
        };
        match record.status.as_str() {
            "used" => return Ok(PairingCompleteOutcome::AlreadyUsed),
            "expired" => return Ok(PairingCompleteOutcome::Expired),
            _ => {}
        }
        if now >= record.expires_at {
            let _ = self.pairing_mark_expired(code_hash);
            return Ok(PairingCompleteOutcome::Expired);
        }
        let cert = DeviceCertificate::decode(record.cert.as_slice())
            .map_err(|e| invalid(&format!("stored pairing certificate does not decode: {e}")))?;
        crate::identity::verify_device_certificate(&cert, now).map_err(|e| {
            invalid(&format!("device certificate rejected at completion: {e}"))
        })?;
        if cert.member_pubkey != record.member_pubkey[..]
            || cert.device_pubkey != record.device_pubkey[..]
        {
            return Err(invalid(
                "stored pairing certificate names different keys than the pairing",
            ));
        }
        let role = enroll_role.role;
        if role == HouseholdMemberRole::Founder {
            return Err(invalid(
                "founder cannot be created by enrollment completion; Store::founder_setup is the only founder writer",
            ));
        }
        let sponsor = enroll_role.fledgling_sponsor_member_pubkey;
        let is_fledgling = role == HouseholdMemberRole::Fledgling;
        if is_fledgling && enroll_role.membership_kind.is_helper() {
            eprintln!(
                "store pairing: refused helper+fledgling enrollment member={}",
                hex_encode_pubkey(&record.member_pubkey)
            );
            return Err(invalid("helper members cannot be fledglings"));
        }
        let kind = enroll_role.membership_kind;
        let tx = self.conn.unchecked_transaction()?;
        if consume_presence {
            let changed = tx.execute(
                "UPDATE presence_challenges SET status='used', used_at = ? WHERE code_hash = ? AND status = 'pending'",
                params![now as i64, &code_hash[..]],
            )?;
            if changed == 0 {
                return Err(invalid(
                    "presence challenge not available at enrollment completion",
                ));
            }
        }
        let pairing_fledgling = if is_fledgling { 1i64 } else { 0i64 };
        tx.execute(
            "UPDATE pairing_codes SET is_fledgling = ?, fledgling_sponsor_member_pubkey = ? WHERE code_hash = ?",
            params![
                pairing_fledgling,
                sponsor.as_ref().map(|k| &k[..]),
                &code_hash[..],
            ],
        )?;
        let created = tx.execute(
            "INSERT INTO users (pubkey, username, is_active, is_fledgling, fledgling_sponsor_pubkey, role, membership_kind) VALUES (?, ?, 1, ?, ?, ?, ?) ON CONFLICT(pubkey) DO NOTHING",
            params![
                hex_encode_pubkey(&record.member_pubkey),
                record.display_name,
                if is_fledgling { 1i64 } else { 0i64 },
                sponsor.as_ref().map(hex_encode_pubkey),
                role.as_str(),
                kind.as_str(),
            ],
        )?;
        // Only a newly created user takes the approved role/fledgling
        // columns. An existing member adding another device keeps
        // their current role, sponsor, and fledgling flag (H1).
        if created > 0 {
            tx.execute(
                "UPDATE users SET is_fledgling = ?, fledgling_sponsor_pubkey = ?, role = ?, membership_kind = ?, updated_at = ? WHERE pubkey = ?",
                params![
                    if is_fledgling { 1i64 } else { 0i64 },
                    sponsor.as_ref().map(hex_encode_pubkey),
                    role.as_str(),
                    kind.as_str(),
                    now as i64,
                    hex_encode_pubkey(&record.member_pubkey),
                ],
            )?;
        }
        if let Some(invite_id) = &remote_invite_id {
            let changed = tx.execute(
                "UPDATE remote_invites SET status='used', used_at = ? WHERE invite_id = ? AND status = 'pending'",
                params![now as i64, invite_id],
            )?;
            if changed == 0 {
                return Err(invalid("remote invite not available at enrollment completion"));
            }
        }
        if remote_invite_id.is_some() {
            tx.execute(
                "UPDATE users SET remote_added = 1, remote_cleared_at = NULL WHERE pubkey = ?",
                params![hex_encode_pubkey(&record.member_pubkey)],
            )?;
        } else if consume_presence {
            // An in-person presence handshake clears a prior remote mark.
            tx.execute(
                "UPDATE users SET remote_added = 0, remote_cleared_at = ? WHERE pubkey = ? AND remote_added != 0",
                params![now as i64, hex_encode_pubkey(&record.member_pubkey)],
            )?;
        }
        insert_device_row(&tx, &cert, &record.cert, &record.cert_hash, now)?;
        insert_enrollment_row(
            &tx,
            &EnrollmentRecord {
                id: 0,
                member_pubkey: record.member_pubkey,
                device_pubkey: record.device_pubkey,
                cert_hash: record.cert_hash,
                approver_kind: approval.approver_kind.clone(),
                approver_member_pubkey: approval.approver_member_pubkey,
                approver_device_pubkey: approval.approver_device_pubkey,
                approval_signature: approval.approval_signature.clone(),
                approval_timestamp: approval.approval_timestamp,
                created_at: now,
            },
        )?;
        let changed = tx.execute(
            "UPDATE pairing_codes SET status='used', used_at = ? WHERE code_hash = ? AND status = 'pending'",
            params![now as i64, &code_hash[..]],
        )?;
        if changed == 0 {
            // Another completion won the race between the check
            // above and this transaction; dropping `tx` rolls
            // the whole enrollment back.
            return Ok(PairingCompleteOutcome::AlreadyUsed);
        }
        tx.commit()?;
        Ok(PairingCompleteOutcome::Completed)
    }

    /// The single founding writer, shared by `POST /setup/founder`
    /// and the `bootstrap-founder` CLI: founder user, first device,
    /// optional recovery approver, and the `founder` enrollment audit
    /// row commit together — and only on an empty household (checked
    /// inside the transaction). Enrollment completion
    /// (`pairing_complete_*`) refuses the Founder role outright, so no
    /// other path can write these records.
    pub fn founder_setup(
        &self,
        member_pubkey: &[u8; PUBKEY_SIZE],
        display_name: &str,
        cert: &DeviceCertificate,
        cert_bytes: &[u8],
        cert_hash: &[u8; 32],
        recovery_pubkey: Option<&[u8; PUBKEY_SIZE]>,
        family_id: Option<&crate::family::tables::FamilyId>,
        now: u64,
    ) -> Result<()> {
        if cert.member_pubkey != member_pubkey[..] {
            return Err(invalid(
                "device certificate names a different member than the founder",
            ));
        }
        crate::identity::verify_device_certificate(cert, now)
            .map_err(|e| invalid(&format!("device certificate rejected: {e}")))?;
        if let Some(record) = family_id {
            if record.household_founder_pubkey != *member_pubkey || !record.signature_valid() {
                return Err(invalid("the family id is not signed by the founder"));
            }
        }
        let tx = self.conn.unchecked_transaction()?;
        let existing: i64 = tx.query_row("SELECT COUNT(*) FROM users", [], |row| row.get(0))?;
        if existing > 0 {
            return Err(Error::FounderHouseholdNotEmpty {
                count: existing as u64,
            });
        }
        tx.execute(
            "INSERT INTO users (pubkey, username, is_active, role) VALUES (?, ?, 1, ?)",
            params![
                hex_encode_pubkey(member_pubkey),
                display_name,
                HouseholdMemberRole::Founder.as_str(),
            ],
        )?;
        insert_device_row(&tx, cert, cert_bytes, cert_hash, now)?;
        if let Some(recovery_pubkey) = recovery_pubkey {
            tx.execute(
                "INSERT INTO recovery_approvers (recovery_pubkey, label, created_at) VALUES (?, ?, ?)",
                params![&recovery_pubkey[..], "backup card", now as i64],
            )?;
        }
        // A family is founded with its id, so it never has to be given one.
        if let Some(record) = family_id {
            tx.execute(
                "INSERT INTO household_config (key, value, updated_by, updated_at) VALUES ('family_id', ?, ?, ?)",
                params![record.to_json().to_string(), &member_pubkey[..], record.created_at as i64],
            )?;
        }
        let device_pubkey: [u8; PUBKEY_SIZE] = cert
            .device_pubkey
            .as_slice()
            .try_into()
            .map_err(|_| invalid("device certificate device_pubkey length invalid"))?;
        insert_enrollment_row(
            &tx,
            &EnrollmentRecord {
                id: 0,
                member_pubkey: *member_pubkey,
                device_pubkey,
                cert_hash: *cert_hash,
                approver_kind: "founder".to_string(),
                approver_member_pubkey: None,
                approver_device_pubkey: None,
                approval_signature: Vec::new(),
                approval_timestamp: now,
                created_at: now,
            },
        )?;
        tx.commit()?;
        Ok(())
    }

    /// All enrollment records for a member, oldest first (the
    /// audit trail of how each of their devices joined).
    pub fn enrollments_for_member(
        &self,
        member_pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<Vec<EnrollmentRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, member_pubkey, device_pubkey, cert_hash, approver_kind, approver_member_pubkey, approver_device_pubkey, approval_signature, approval_timestamp, created_at FROM enrollments WHERE member_pubkey = ? ORDER BY id ASC",
        )?;
        let rows = stmt.query_map(params![&member_pubkey[..]], enrollment_from_row)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }
}

fn pairing_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<PairingRecord> {
    let code_blob: Vec<u8> = row.get(0)?;
    let member_blob: Vec<u8> = row.get(1)?;
    let device_blob: Vec<u8> = row.get(2)?;
    let hash_blob: Vec<u8> = row.get(5)?;
    Ok(PairingRecord {
        code_hash: blob_to_array(&code_blob),
        member_pubkey: blob_to_array(&member_blob),
        device_pubkey: blob_to_array(&device_blob),
        display_name: row.get(3)?,
        cert: row.get(4)?,
        cert_hash: blob_to_array(&hash_blob),
        status: row.get(6)?,
        created_at: row.get::<_, i64>(7)? as u64,
        expires_at: row.get::<_, i64>(8)? as u64,
        used_at: row.get::<_, Option<i64>>(9)?.map(|v| v as u64),
        invite_id: row.get(10)?,
        is_fledgling: row.get::<_, i64>(11)? != 0,
        fledgling_sponsor_member_pubkey: row
            .get::<_, Option<Vec<u8>>>(12)?
            .and_then(|blob| <[u8; PUBKEY_SIZE]>::try_from(blob.as_slice()).ok()),
        remote_invite_id: row.get(13)?,
    })
}

fn presence_challenge_from_row(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<PresenceChallengeRecord> {
    let code_blob: Vec<u8> = row.get(0)?;
    let nonce_blob: Vec<u8> = row.get(1)?;
    Ok(PresenceChallengeRecord {
        code_hash: blob_to_array(&code_blob),
        nonce_hash: blob_to_array(&nonce_blob),
        status: row.get(2)?,
        created_at: row.get::<_, i64>(3)? as u64,
        expires_at: row.get::<_, i64>(4)? as u64,
        used_at: row.get::<_, Option<i64>>(5)?.map(|v| v as u64),
    })
}

fn enrollment_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<EnrollmentRecord> {
    let member_blob: Vec<u8> = row.get(1)?;
    let device_blob: Vec<u8> = row.get(2)?;
    let hash_blob: Vec<u8> = row.get(3)?;
    Ok(EnrollmentRecord {
        id: row.get(0)?,
        member_pubkey: blob_to_array(&member_blob),
        device_pubkey: blob_to_array(&device_blob),
        cert_hash: blob_to_array(&hash_blob),
        approver_kind: row.get(4)?,
        approver_member_pubkey: blob_to_opt_pubkey(row.get(5)?),
        approver_device_pubkey: blob_to_opt_pubkey(row.get(6)?),
        approval_signature: row.get(7)?,
        approval_timestamp: row.get::<_, i64>(8)? as u64,
        created_at: row.get::<_, i64>(9)? as u64,
    })
}
