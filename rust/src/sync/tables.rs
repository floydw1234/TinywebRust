//! The roster one box passes another, and folding it in.

use rusqlite::params;
use prost::Message as _;

use crate::store::{hex_encode_pubkey, hex_text_to_pubkey, invalid, PUBKEY_SIZE, Result, Store};
use crate::family::tables::{HouseholdMemberRole, MembershipKind, ParentLinkRow};
use crate::devices::tables::{device_from_row, DeviceEntry, DeviceStatus};
use crate::store::peers::NodeTrustEntry;
use crate::visibility::tables::VisibilitySettingRow;
use crate::monitoring::tables::MonitoringSetting;
use crate::backupkeys::tables::BackupKeyRow;
use crate::household::tables::BoxCapabilitiesSetting;

/// One member row for roster replication (every registered
/// user, active or not — merges never delete locals).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RosterUserRow {
    pub pubkey: [u8; PUBKEY_SIZE],
    pub username: String,
    pub is_active: bool,
    pub created_at: u64,
    pub updated_at: u64,
    /// Limited household member (guest of a sponsor kid); syncs via roster.
    pub is_fledgling: bool,
    /// Sponsor member when [`is_fledgling`] (the kid who vouched for them).
    pub fledgling_sponsor_member_pubkey: Option<[u8; PUBKEY_SIZE]>,
    /// Assigned flat role (`founder` | `super_user` | `user` | `fledgling`).
    pub role: HouseholdMemberRole,
    /// Membership kind alongside role (`resident` | `helper`).
    /// A helper has admin powers but is not a resident: no room,
    /// excluded from resident rosters, location and monitoring.
    /// Helpers never propagate to a neighborhood (P2 seam: only
    /// `resident` rows may be projected into a neighborhood roster).
    pub membership_kind: MembershipKind,
    /// Removal tombstone: when the member was removed (epoch
    /// seconds), if ever. `Some` means removed — it wins over
    /// any older active state in roster merges.
    pub removed_at: Option<u64>,
    /// Member who removed this member, when removed.
    pub removed_by: Option<[u8; PUBKEY_SIZE]>,
}

/// Outcome counters from [`Store::roster_merge`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RosterMergeReport {
    pub users_inserted: usize,
    pub users_updated: usize,
    pub devices_inserted: usize,
    pub devices_updated: usize,
    pub trust_inserted: usize,
    pub trust_updated: usize,
    /// Trust entries dropped on import (key not an active device / registered member).
    pub trust_skipped: usize,
    /// Device rows skipped on import (bad/expired cert, removed member, ...).
    pub devices_skipped: usize,
    /// Trust rows removed because a snapshot reported the device revoked.
    pub trust_removed: usize,
    pub parent_links_inserted: usize,
    pub visibility_inserted: usize,
    pub visibility_updated: usize,
    pub monitoring_applied: bool,
    pub box_capabilities_applied: bool,
    /// Backup-key rows applied by roster merge (registrations and clears).
    pub backup_keys_applied: usize,
}

enum RosterUserMerge {
    Inserted,
    Updated,
    Unchanged,
}

/// Whether a device another box tells of was let in by the member it is
/// for: by their own signature, or by the backup key that blessed it.
pub(crate) fn device_vouched(entry: &DeviceEntry, now: u64) -> Result<()> {
    let cert = crate::proto::DeviceCertificate::decode(entry.cert.as_slice())
        .map_err(|e| invalid(&format!("roster device cert decode: {e}")))?;
    if cert.member_pubkey != entry.member_pubkey[..]
        || cert.device_pubkey != entry.device_pubkey[..]
    {
        return Err(invalid("roster device cert names different keys than the row"));
    }
    // A backup-blessed device's stored certificate carries
    // the backup key's blessing signature, not a member-key
    // certificate signature, so it is verified as a blessing
    // (against the backup key recorded at enrollment, as in
    // `device_is_trusted`) rather than as a member certificate.
    // The recorded key is the one that actually blessed the
    // device: demanding it still be the member's currently
    // registered backup key would refuse the device on every
    // roster round after any backup rotation or clearing,
    // even though the blessing itself still verifies. The
    // blessing signature remains fully checked (member,
    // device, label and issued_at are all digest-bound), so a
    // tampered or forged certificate still fails here.
    if let Some(backup_pubkey) = entry.backup_pubkey {
        if cert.expires_at != 0 && now >= cert.expires_at {
            return Err(invalid("roster backup-blessed device certificate expired"));
        }
        crate::identity::verify_backup_blessing(
            &backup_pubkey,
            &entry.member_pubkey,
            &entry.device_pubkey,
            &cert.label,
            cert.issued_at,
            &cert.signature,
        )
        .map_err(|e| invalid(&format!("roster backup blessing rejected: {e}")))?;
    } else {
        crate::identity::verify_device_certificate(&cert, now)
            .map_err(|_| invalid("roster device cert rejected"))?;
    }
    Ok(())
}

impl Store {
    /// Every user row for a roster snapshot export.
    pub fn roster_users_list(&self) -> Result<Vec<RosterUserRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT pubkey, username, is_active, created_at, updated_at, is_fledgling, fledgling_sponsor_pubkey, role, removed_at, removed_by, membership_kind FROM users ORDER BY pubkey ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            let hex: String = row.get(0)?;
            let pubkey = hex_text_to_pubkey(&hex)
                .ok_or_else(|| rusqlite::Error::InvalidQuery)?;
            let is_fledgling = row.get::<_, i64>(5)? != 0;
            let sponsor_hex: Option<String> = row.get(6)?;
            let fledgling_sponsor_member_pubkey = sponsor_hex
                .as_deref()
                .and_then(hex_text_to_pubkey);
            let role_text: String = row.get(7)?;
            let mut role =
                HouseholdMemberRole::from_db(&role_text).unwrap_or(HouseholdMemberRole::User);
            if is_fledgling {
                role = HouseholdMemberRole::Fledgling;
            }
            let removed_at: Option<i64> = row.get(8)?;
            let removed_by_hex: Option<String> = row.get(9)?;
            let kind_text: String = row.get(10)?;
            Ok(RosterUserRow {
                pubkey,
                username: row.get(1)?,
                is_active: row.get::<_, i64>(2)? != 0,
                created_at: row.get::<_, i64>(3)? as u64,
                updated_at: row.get::<_, i64>(4)? as u64,
                is_fledgling,
                fledgling_sponsor_member_pubkey,
                role,
                membership_kind: MembershipKind::from_db(&kind_text).unwrap_or_default(),
                removed_at: removed_at.map(|v| v as u64),
                removed_by: removed_by_hex.as_deref().and_then(hex_text_to_pubkey),
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Every device row for a roster snapshot export. A neighborhood has
    /// none of its own to pass on.
    pub fn roster_devices_list(&self) -> Result<Vec<DeviceEntry>> {
        if self.dataset_kind() == crate::store::DatasetKind::Neighborhood {
            return Ok(Vec::new());
        }
        let mut stmt = self.conn.prepare(
            "SELECT member_pubkey, device_pubkey, label, cert, cert_hash, status, issued_at, expires_at, revoked_at, created_at, updated_at, backup_pubkey FROM devices ORDER BY member_pubkey ASC, device_pubkey ASC",
        )?;
        let rows = stmt.query_map([], device_from_row)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Sender-trust rows for a roster snapshot: household device
    /// keys (and any other non-peer-box trust rows). Paired peer
    /// box node keys are omitted — trust in those comes from
    /// pairing, not roster merge.
    pub fn roster_sender_trust_list(&self) -> Result<Vec<NodeTrustEntry>> {
        let peer_node_keys: std::collections::BTreeSet<[u8; PUBKEY_SIZE]> = self
            .gossip_peers_fetch_all()?
            .into_iter()
            .filter(|p| p.node_pubkey.iter().any(|b| *b != 0))
            .map(|p| p.node_pubkey)
            .collect();
        let devices = self.roster_devices_list()?;
        // Only active devices confer sender trust: a revoked device's
        // stale trust row must not re-authorize it or be re-exported.
        let active_devices: Vec<&DeviceEntry> = devices
            .iter()
            .filter(|d| d.status == DeviceStatus::Active)
            .collect();
        let device_keys: std::collections::BTreeSet<[u8; PUBKEY_SIZE]> =
            active_devices.iter().map(|d| d.device_pubkey).collect();
        let mut out: std::collections::BTreeMap<[u8; PUBKEY_SIZE], NodeTrustEntry> =
            std::collections::BTreeMap::new();
        for entry in self.node_trust_list()? {
            if peer_node_keys.contains(&entry.node_pubkey) {
                continue;
            }
            if device_keys.contains(&entry.node_pubkey)
                || active_devices
                    .iter()
                    .any(|d| d.member_pubkey == entry.node_pubkey)
            {
                out.insert(entry.node_pubkey, entry);
            }
        }
        for device in &devices {
            if device.status != DeviceStatus::Active {
                continue;
            }
            out.entry(device.device_pubkey).or_insert(NodeTrustEntry {
                node_pubkey: device.device_pubkey,
                hostname: String::new(),
                trusted_at: device.updated_at,
                source: "enrollment".to_string(),
            });
        }
        Ok(out.into_values().collect())
    }

    fn roster_local_user_updated_at(&self, pubkey: &[u8; PUBKEY_SIZE]) -> Result<Option<u64>> {
        let hex = hex_encode_pubkey(pubkey);
        let mut stmt = self
            .conn
            .prepare("SELECT updated_at FROM users WHERE pubkey = ?")?;
        let mut rows = stmt.query(params![hex])?;
        match rows.next()? {
            Some(row) => Ok(Some(row.get::<_, i64>(0)? as u64)),
            None => Ok(None),
        }
    }

    /// Merge users from a peer roster snapshot (insert or update
    /// when the remote row is newer; never deletes locals).
    /// Removal tombstones win over older active state: a locally
    /// removed member is never resurrected by an active peer row,
    /// and an incoming removal applies to an active local member
    /// regardless of ordinary last-writer-wins ordering.
    pub fn roster_merge_user(&self, row: &RosterUserRow) -> Result<bool> {
        let hex = hex_encode_pubkey(&row.pubkey);
        let incoming_removed = row.removed_at.is_some();
        if let Some(local_updated) = self.roster_local_user_updated_at(&row.pubkey)? {
            let local_removed = self.member_is_removed(&row.pubkey)?;
            if local_removed && !incoming_removed {
                // Never resurrect: only a founder-signed re-add
                // (not built) could reverse a removal.
                return Ok(false);
            }
            if incoming_removed && !local_removed {
                self.roster_merge_user_fields(row)?;
                let at = row.removed_at.unwrap_or(row.updated_at);
                self.device_revoke_all(&row.pubkey, at)?;
                self.conn.execute(
                    "DELETE FROM conversation_members WHERE member_pubkey = ?",
                    params![&row.pubkey[..]],
                )?;
                self.groups_archive_for_creator(&row.pubkey, at)?;
                return Ok(true);
            }
            if row.updated_at <= local_updated {
                return Ok(false);
            }
            self.roster_merge_user_fields(row)?;
            if incoming_removed {
                let at = row.removed_at.unwrap_or(row.updated_at);
                self.device_revoke_all(&row.pubkey, at)?;
            }
            return Ok(true);
        }
        let local_founder = self.member_role_founders_pubkey()?;
        let mut role = row.role;
        if role == HouseholdMemberRole::Founder {
            if let Some(local) = local_founder {
                eprintln!(
                    "roster merge: refused peer founder {} on insert while local founder is {}",
                    hex_encode_pubkey(&row.pubkey),
                    hex_encode_pubkey(&local)
                );
                role = HouseholdMemberRole::User;
            }
        }
        let is_fledgling = role == HouseholdMemberRole::Fledgling || row.is_fledgling;
        let is_active = row.is_active && !incoming_removed;
        // A fledgling can never be a helper (helpers are admins, fledglings are kids).
        let kind = if is_fledgling {
            MembershipKind::Resident
        } else {
            row.membership_kind
        };
        self.conn.execute(
            "INSERT INTO users (pubkey, username, is_active, created_at, updated_at, is_fledgling, fledgling_sponsor_pubkey, role, removed_at, removed_by, membership_kind) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            params![
                hex,
                row.username,
                if is_active { 1i64 } else { 0i64 },
                row.created_at as i64,
                row.updated_at as i64,
                if is_fledgling { 1i64 } else { 0i64 },
                row.fledgling_sponsor_member_pubkey
                    .as_ref()
                    .map(hex_encode_pubkey),
                role.as_str(),
                row.removed_at.map(|v| v as i64),
                row.removed_by.as_ref().map(hex_encode_pubkey),
                kind.as_str(),
            ],
        )?;
        Ok(true)
    }

    fn roster_merge_user_fields(&self, row: &RosterUserRow) -> Result<()> {
        let hex = hex_encode_pubkey(&row.pubkey);
        let local_founder = self.member_role_founders_pubkey()?;
        let mut role = row.role;
        if role == HouseholdMemberRole::Founder {
            if let Some(local) = local_founder {
                if local != row.pubkey {
                    eprintln!(
                        "roster merge: refused peer founder {} while local founder is {}",
                        hex_encode_pubkey(&row.pubkey),
                        hex_encode_pubkey(&local)
                    );
                    role = self.member_role_get(&row.pubkey)?;
                }
            }
        }
        let local_role = self.member_role_get(&row.pubkey)?;
        if role == HouseholdMemberRole::SuperUser && !local_role.is_admin() {
            eprintln!(
                "roster merge: refused peer super_user escalation for {}",
                hex_encode_pubkey(&row.pubkey)
            );
            role = local_role;
        }
        // Helper is admin-equivalent: a peer may not escalate an
        // existing non-admin member to helper, mirroring super_user.
        let local_kind = self.member_kind_get(&row.pubkey)?;
        let mut kind = row.membership_kind;
        if kind.is_helper() && !local_kind.is_helper() && !local_role.is_admin() {
            eprintln!(
                "roster merge: refused peer helper escalation for {}",
                hex_encode_pubkey(&row.pubkey)
            );
            kind = local_kind;
        }
        let is_fledgling = role == HouseholdMemberRole::Fledgling || row.is_fledgling;
        if is_fledgling {
            kind = MembershipKind::Resident;
        }
        let incoming_removed = row.removed_at.is_some();
        let is_active = row.is_active && !incoming_removed;
        // A tombstone keeps the newest updated_at so later
        // snapshots order after the removal.
        let updated_at = if incoming_removed {
            row.updated_at.max(row.removed_at.unwrap_or(row.updated_at))
        } else {
            row.updated_at
        };
        self.conn.execute(
            "UPDATE users SET username = ?, is_active = ?, updated_at = ?, is_fledgling = ?, fledgling_sponsor_pubkey = ?, role = ?, removed_at = ?, removed_by = ?, membership_kind = ? WHERE pubkey = ?",
            params![
                row.username,
                if is_active { 1i64 } else { 0i64 },
                updated_at as i64,
                if is_fledgling { 1i64 } else { 0i64 },
                row.fledgling_sponsor_member_pubkey
                    .as_ref()
                    .map(hex_encode_pubkey),
                role.as_str(),
                row.removed_at.map(|v| v as i64),
                row.removed_by.as_ref().map(hex_encode_pubkey),
                kind.as_str(),
                hex,
            ],
        )?;
        Ok(())
    }

    /// Merge one device row from a peer roster snapshot.
    pub fn roster_merge_device(&self, entry: &DeviceEntry, now: u64) -> Result<bool> {
        device_vouched(entry, now)?;
        // A removed member's devices stay dropped: a stale
        // active device row never re-trusts them.
        let member_removed = self.member_is_removed(&entry.member_pubkey)?;
        let mut acted_until_now = false;
        if let Some(local) = self.device_get(&entry.member_pubkey, &entry.device_pubkey)? {
            if entry.updated_at <= local.updated_at && !member_removed {
                return Ok(false);
            }
            if member_removed && local.status == DeviceStatus::Revoked {
                return Ok(false);
            }
            acted_until_now = local.status == DeviceStatus::Active;
        }
        let (status, revoked_at) = if member_removed {
            (
                DeviceStatus::Revoked.as_str(),
                Some(entry.revoked_at.unwrap_or(now) as i64),
            )
        } else {
            (entry.status.as_str(), entry.revoked_at.map(|t| t as i64))
        };
        self.conn.execute(
            "INSERT INTO devices (member_pubkey, device_pubkey, label, cert, cert_hash, status, issued_at, expires_at, revoked_at, created_at, updated_at, backup_pubkey) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(member_pubkey, device_pubkey) DO UPDATE SET label=excluded.label, cert=excluded.cert, cert_hash=excluded.cert_hash, status=excluded.status, issued_at=excluded.issued_at, expires_at=excluded.expires_at, revoked_at=excluded.revoked_at, updated_at=excluded.updated_at, backup_pubkey=excluded.backup_pubkey",
            params![
                &entry.member_pubkey[..],
                &entry.device_pubkey[..],
                entry.label,
                &entry.cert[..],
                &entry.cert_hash[..],
                status,
                entry.issued_at as i64,
                entry.expires_at as i64,
                revoked_at,
                entry.created_at as i64,
                entry.updated_at as i64,
                entry.backup_pubkey.as_ref().map(|k| &k[..]),
            ],
        )?;
        if acted_until_now && status == DeviceStatus::Revoked.as_str() {
            self.phone_was_taken_off(&entry.member_pubkey, &entry.device_pubkey, now)?;
        }
        Ok(true)
    }

    pub fn roster_merge_with_monitoring(
        &self,
        users: &[RosterUserRow],
        devices: &[DeviceEntry],
        trust: &[NodeTrustEntry],
        parent_links: &[ParentLinkRow],
        visibility: &[VisibilitySettingRow],
        monitoring: Option<&MonitoringSetting>,
        issued_at: u64,
        now: u64,
    ) -> Result<RosterMergeReport> {
        self.roster_merge_full(
            users,
            devices,
            trust,
            parent_links,
            visibility,
            monitoring,
            &[],
            issued_at,
            now,
        )
    }

    /// Roster merge including backup-key rows (Brief BK1), merged
    /// before devices so backup-blessed device rows can be
    /// checked against the registration they name.
    #[allow(clippy::too_many_arguments)]
    pub fn roster_merge_full(
        &self,
        users: &[RosterUserRow],
        devices: &[DeviceEntry],
        trust: &[NodeTrustEntry],
        parent_links: &[ParentLinkRow],
        visibility: &[VisibilitySettingRow],
        monitoring: Option<&MonitoringSetting>,
        backup_keys: &[BackupKeyRow],
        issued_at: u64,
        now: u64,
    ) -> Result<RosterMergeReport> {
        let mut report = self.roster_merge_inner(
            users,
            devices,
            trust,
            parent_links,
            visibility,
            backup_keys,
            issued_at,
            now,
        )?;
        if let Some(m) = monitoring {
            report.monitoring_applied = self.roster_merge_monitoring(m)?;
        }
        Ok(report)
    }

    /// [`roster_merge_with_monitoring`] plus a founder-attributed
    /// box-capabilities value (Brief S2 sync).
    #[allow(clippy::too_many_arguments)]
    pub fn roster_merge_with_monitoring_and_box_capabilities(
        &self,
        users: &[RosterUserRow],
        devices: &[DeviceEntry],
        trust: &[NodeTrustEntry],
        parent_links: &[ParentLinkRow],
        visibility: &[VisibilitySettingRow],
        monitoring: Option<&MonitoringSetting>,
        box_capabilities: Option<&BoxCapabilitiesSetting>,
        issued_at: u64,
        now: u64,
    ) -> Result<RosterMergeReport> {
        let mut report = self.roster_merge_with_monitoring(
            users, devices, trust, parent_links, visibility, monitoring, issued_at, now,
        )?;
        if let Some(caps) = box_capabilities {
            report.box_capabilities_applied = self.roster_merge_box_capabilities(caps)?;
        }
        Ok(report)
    }

    /// Apply a parsed peer roster snapshot (merge-only).
    pub fn roster_merge(
        &self,
        users: &[RosterUserRow],
        devices: &[DeviceEntry],
        trust: &[NodeTrustEntry],
        parent_links: &[ParentLinkRow],
        visibility: &[VisibilitySettingRow],
        now: u64,
    ) -> Result<RosterMergeReport> {
        self.roster_merge_inner(users, devices, trust, parent_links, visibility, &[], now, now)
    }

    fn roster_merge_inner(
        &self,
        users: &[RosterUserRow],
        devices: &[DeviceEntry],
        trust: &[NodeTrustEntry],
        parent_links: &[ParentLinkRow],
        visibility: &[VisibilitySettingRow],
        backup_keys: &[BackupKeyRow],
        _issued_at: u64,
        now: u64,
    ) -> Result<RosterMergeReport> {
        self.conn.execute_batch("BEGIN IMMEDIATE")?;
        let mut report = RosterMergeReport::default();
        for user in users {
            match self.roster_user_exists_before_merge(user)? {
                RosterUserMerge::Inserted => {
                    self.roster_merge_user(user)?;
                    report.users_inserted += 1;
                }
                RosterUserMerge::Updated => {
                    self.roster_merge_user(user)?;
                    report.users_updated += 1;
                }
                RosterUserMerge::Unchanged => {}
            }
        }
        for row in backup_keys {
            match self.roster_merge_backup_key(row) {
                Ok(true) => report.backup_keys_applied += 1,
                Ok(false) => {}
                Err(e) => eprintln!(
                    "roster merge: refused backup key for member {}: {e:?}",
                    hex_encode_pubkey(&row.member_pubkey)
                ),
            }
        }
        for device in devices {
            let existed = self
                .device_get(&device.member_pubkey, &device.device_pubkey)?
                .is_some();
            match self.roster_merge_device(device, now) {
                Ok(applied) => {
                    if applied {
                        if existed {
                            report.devices_updated += 1;
                        } else {
                            report.devices_inserted += 1;
                        }
                    }
                }
                Err(e) => {
                    report.devices_skipped += 1;
                    eprintln!(
                        "roster merge: skipped device {} for member {}: {e:?}",
                        hex_encode_pubkey(&device.device_pubkey),
                        hex_encode_pubkey(&device.member_pubkey)
                    );
                }
            }
            // A snapshot reporting the device revoked must also
            // remove its trust locally (merge must be able to revoke).
            if device.status == DeviceStatus::Revoked
                && self.node_trust_remove(&device.device_pubkey)?
            {
                report.trust_removed += 1;
                eprintln!(
                    "roster merge: removed node_trust for revoked device {}",
                    hex_encode_pubkey(&device.device_pubkey)
                );
            }
        }
        // Import filter (mirror of the export filter): only trust
        // keys that are, after the user/device merge above, an active
        // device key, the member key of an active device, or a
        // registered member key may be imported. Anything else is
        // dropped, logged and counted — never silently granted.
        let allowed_trust: std::collections::BTreeSet<[u8; PUBKEY_SIZE]> = {
            let mut set = std::collections::BTreeSet::new();
            for d in self.roster_devices_list()? {
                if d.status == DeviceStatus::Active {
                    set.insert(d.device_pubkey);
                    set.insert(d.member_pubkey);
                }
            }
            for u in self.roster_users_list()? {
                set.insert(u.pubkey);
            }
            set
        };
        for entry in trust {
            if !allowed_trust.contains(&entry.node_pubkey) {
                report.trust_skipped += 1;
                eprintln!(
                    "roster merge: skipped sender_trust for unknown key {} (not an active device or registered member)",
                    hex_encode_pubkey(&entry.node_pubkey)
                );
                continue;
            }
            let existed = self.node_trust_is_trusted(&entry.node_pubkey)?;
            if self.node_trust_merge(entry)? {
                if existed {
                    report.trust_updated += 1;
                } else {
                    report.trust_inserted += 1;
                }
            }
        }
        for link in parent_links {
            if self.parent_link_merge(&link.parent_member_pubkey, &link.child_member_pubkey)? {
                report.parent_links_inserted += 1;
            }
        }
        for vis in visibility {
            let existed = self
                .visibility_local_updated_at(&vis.child_member_pubkey)?
                .is_some();
            if self.roster_merge_visibility(vis)? {
                if existed {
                    report.visibility_updated += 1;
                } else {
                    report.visibility_inserted += 1;
                }
            }
        }
        self.conn.execute_batch("COMMIT")?;
        Ok(report)
    }

    /// Every parent–child link held locally (roster export / API list).
    pub fn parent_links_list(&self) -> Result<Vec<ParentLinkRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT parent_member_pubkey, child_member_pubkey FROM parent_links ORDER BY parent_member_pubkey ASC, child_member_pubkey ASC",
        )?;
        let rows = stmt.query_map(params![], |row| {
            let parent: Vec<u8> = row.get(0)?;
            let child: Vec<u8> = row.get(1)?;
            Ok((parent, child))
        })?;
        let mut out = Vec::new();
        for r in rows {
            let (parent, child) = r?;
            if parent.len() == PUBKEY_SIZE && child.len() == PUBKEY_SIZE {
                let mut p = [0u8; PUBKEY_SIZE];
                let mut c = [0u8; PUBKEY_SIZE];
                p.copy_from_slice(&parent);
                c.copy_from_slice(&child);
                out.push(ParentLinkRow {
                    parent_member_pubkey: p,
                    child_member_pubkey: c,
                });
            }
        }
        Ok(out)
    }

    fn roster_user_exists_before_merge(&self, row: &RosterUserRow) -> Result<RosterUserMerge> {
        match self.roster_local_user_updated_at(&row.pubkey)? {
            None => Ok(RosterUserMerge::Inserted),
            Some(local) => {
                let local_removed = self.member_is_removed(&row.pubkey)?;
                let incoming_removed = row.removed_at.is_some();
                if local_removed && !incoming_removed {
                    Ok(RosterUserMerge::Unchanged)
                } else if incoming_removed && !local_removed {
                    Ok(RosterUserMerge::Updated)
                } else if row.updated_at > local {
                    Ok(RosterUserMerge::Updated)
                } else {
                    Ok(RosterUserMerge::Unchanged)
                }
            }
        }
    }
}
