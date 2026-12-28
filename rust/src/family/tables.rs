//! The people in a family: their roles, their parents, and who has left.

use rusqlite::{OptionalExtension, params};

use crate::neighborhood::tables::NeighborhoodIdentity;
use crate::store::{
    blob_to_array, hex_encode_pubkey, hex_text_to_pubkey, invalid, now_epoch, PUBKEY_SIZE, Result, Store,
};

/// One user row by pubkey (`schema.c`).
const SQL_SELECT_USER_BY_PUBKEY: &str =
    "SELECT id, pubkey, username, age, created_at, updated_at, is_active FROM users WHERE pubkey = ?;";

/// One active member row for directory listings
/// (`GET /users`, `GET /household/devices`): pubkey decoded
/// from its stored hex text, display name, and optional age.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveUserRow {
    pub pubkey: [u8; PUBKEY_SIZE],
    pub username: String,
    pub age: Option<i64>,
}

/// Removal record for one member (`users.removed_at/removed_by`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberRemoval {
    pub member_pubkey: [u8; PUBKEY_SIZE],
    pub removed_at: u64,
    pub removed_by: [u8; PUBKEY_SIZE],
}

/// One parent–child link row from `parent_links`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParentLinkRow {
    pub parent_member_pubkey: [u8; PUBKEY_SIZE],
    pub child_member_pubkey: [u8; PUBKEY_SIZE],
}

/// Flat household member role (assigned, not derived from links).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HouseholdMemberRole {
    Founder,
    SuperUser,
    User,
    Fledgling,
}

impl HouseholdMemberRole {
    pub fn as_str(self) -> &'static str {
        match self {
            HouseholdMemberRole::Founder => "founder",
            HouseholdMemberRole::SuperUser => "super_user",
            HouseholdMemberRole::User => "user",
            HouseholdMemberRole::Fledgling => "fledgling",
        }
    }

    pub fn from_db(text: &str) -> Option<HouseholdMemberRole> {
        match text {
            "founder" => Some(HouseholdMemberRole::Founder),
            "super_user" => Some(HouseholdMemberRole::SuperUser),
            "user" => Some(HouseholdMemberRole::User),
            "fledgling" => Some(HouseholdMemberRole::Fledgling),
            _ => None,
        }
    }

    pub fn is_admin(self) -> bool {
        matches!(
            self,
            HouseholdMemberRole::Founder | HouseholdMemberRole::SuperUser
        )
    }
}

/// Membership kind alongside the flat role: `resident` lives in
/// the house; `helper` administers it without living there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MembershipKind {
    #[default]
    Resident,
    Helper,
}

impl MembershipKind {
    pub fn as_str(self) -> &'static str {
        match self {
            MembershipKind::Resident => "resident",
            MembershipKind::Helper => "helper",
        }
    }

    pub fn from_db(text: &str) -> Option<MembershipKind> {
        match text {
            "resident" => Some(MembershipKind::Resident),
            "helper" => Some(MembershipKind::Helper),
            _ => None,
        }
    }

    pub fn is_helper(self) -> bool {
        matches!(self, MembershipKind::Helper)
    }
}

/// The family's references to its neighborhoods. Each names one; the
/// neighborhood's own record says how the family stands in it.
impl Store {
    pub fn family_neighborhood_add(&self, joined: &NeighborhoodIdentity, now: u64) -> Result<()> {
        self.conn.execute(
            "INSERT OR IGNORE INTO family_neighborhoods (neighborhood_founder_pubkey, neighborhood_id, neighborhood_name, joined_at) VALUES (?, ?, ?, ?)",
            params![&joined.founder_pubkey[..], &joined.id[..], joined.name, now as i64],
        )?;
        Ok(())
    }

    pub fn family_neighborhood_remove(&self, left: &NeighborhoodIdentity) -> Result<()> {
        self.conn.execute(
            "DELETE FROM family_neighborhoods WHERE neighborhood_founder_pubkey = ? AND neighborhood_id = ?",
            params![&left.founder_pubkey[..], &left.id[..]],
        )?;
        Ok(())
    }

    pub fn family_neighborhoods_list(&self) -> Result<Vec<NeighborhoodIdentity>> {
        let mut stmt = self.conn.prepare(
            "SELECT neighborhood_founder_pubkey, neighborhood_id, neighborhood_name FROM family_neighborhoods ORDER BY joined_at, neighborhood_name",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(NeighborhoodIdentity {
                founder_pubkey: blob_to_array(&row.get::<_, Vec<u8>>(0)?),
                id: blob_to_array(&row.get::<_, Vec<u8>>(1)?),
                name: row.get(2)?,
            })
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }
}

/// A family's own id: 32 random bytes its founder's phone picks once
/// and signs ([`crate::identity::family_id_digest`]). Every neighborhood
/// approval for the family names it; what the family is called does not
/// matter there. Kept by the family's box under `household_config` key
/// `family_id`, written once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FamilyId {
    pub id: [u8; crate::identity::FAMILY_ID_SIZE],
    pub household_founder_pubkey: [u8; PUBKEY_SIZE],
    pub created_at: u64,
    pub signature: Vec<u8>,
}

impl FamilyId {
    pub fn signature_valid(&self) -> bool {
        crate::identity::verify_family_id(&self.household_founder_pubkey, &self.id, self.created_at, &self.signature)
            .is_ok()
    }

    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "family_id": crate::hex_encode(&self.id),
            "household_founder_pubkey": hex_encode_pubkey(&self.household_founder_pubkey),
            "created_at": self.created_at,
            "signature": crate::hex_encode(&self.signature),
        })
    }

    /// Read what [`Self::to_json`] wrote, if its founder signed it.
    pub fn from_json(v: &serde_json::Value) -> Option<Self> {
        let record = FamilyId {
            id: hex_text_to_pubkey(v.get("family_id")?.as_str()?)?,
            household_founder_pubkey: hex_text_to_pubkey(v.get("household_founder_pubkey")?.as_str()?)?,
            created_at: v.get("created_at")?.as_u64()?,
            signature: crate::sync::hex_decode(v.get("signature")?.as_str()?)?,
        };
        record.signature_valid().then_some(record)
    }
}

impl Store {
    /// This family's id, once its founder has given it one.
    pub fn family_id(&self) -> Result<Option<FamilyId>> {
        let raw: Option<String> = self
            .conn
            .query_row("SELECT value FROM household_config WHERE key = 'family_id'", [], |row| row.get(0))
            .optional()?;
        let Some(raw) = raw else {
            return Ok(None);
        };
        let parsed = serde_json::from_str(&raw).ok().as_ref().and_then(FamilyId::from_json);
        match parsed {
            Some(record) => Ok(Some(record)),
            None => Err(invalid("the stored family id does not verify")),
        }
    }

    /// Give this family its id. Only ever once: an id already here stays,
    /// and this answers whether `record` is the one here now.
    pub fn family_id_set(&self, record: &FamilyId) -> Result<bool> {
        if !record.signature_valid() {
            return Err(invalid("family id signature does not verify"));
        }
        self.conn.execute(
            "INSERT INTO household_config (key, value, updated_by, updated_at) VALUES ('family_id', ?, ?, ?) ON CONFLICT(key) DO NOTHING",
            params![record.to_json().to_string(), &record.household_founder_pubkey[..], record.created_at as i64],
        )?;
        Ok(self.family_id()?.as_ref() == Some(record))
    }
}

/// Someone who lives in a family, as its box tells its neighborhoods.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FamilyPerson {
    pub member_pubkey: [u8; PUBKEY_SIZE],
    /// What the family calls them.
    pub name: String,
    pub role: HouseholdMemberRole,
    /// The devices that act for them now.
    pub devices: Vec<crate::devices::tables::DeviceEntry>,
    /// The phones that were taken off them, and when.
    pub taken_off: Vec<([u8; PUBKEY_SIZE], u64)>,
}

/// What a family tells its neighborhoods about itself when they ask.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FamilyAnswer {
    /// What the family calls itself; empty while it has no name.
    pub name: String,
    pub people: Vec<FamilyPerson>,
}

impl Store {
    /// This family as it is now, for a neighborhood that asks.
    pub fn family_answer(&self) -> Result<FamilyAnswer> {
        Ok(FamilyAnswer { name: self.household_name()?, people: self.family_people()? })
    }

    /// Everyone who lives in this family now. Helpers do not live here.
    pub fn family_people(&self) -> Result<Vec<FamilyPerson>> {
        let mut people = Vec::new();
        for resident in self.active_users_list(false)? {
            let mut devices = self.device_list(&resident.pubkey)?;
            let taken_off = devices.iter().filter_map(|d| Some((d.device_pubkey, d.taken_off_at()?))).collect();
            devices.retain(|d| d.status == crate::devices::tables::DeviceStatus::Active);
            people.push(FamilyPerson {
                member_pubkey: resident.pubkey,
                role: self.member_role_get(&resident.pubkey)?,
                name: resident.username,
                devices,
                taken_off,
            });
        }
        Ok(people)
    }

    /// Active users ordered by username, for directory
    /// listings. `include_helpers=false` gives the resident
    /// list (`GET /users`: helpers excluded);
    /// `include_helpers=true` gives the whole household
    /// directory (`GET /household/devices`). One listing, one
    /// SQL statement — the flag is the only difference between
    /// the two routes.
    pub fn active_users_list(&self, include_helpers: bool) -> Result<Vec<ActiveUserRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT pubkey, username, age FROM users WHERE is_active = 1 AND (?1 = 1 OR COALESCE(membership_kind, 'resident') != 'helper') ORDER BY username",
        )?;
        let rows = stmt.query_map(params![include_helpers as i64], |row| {
            let hex: String = row.get(0)?;
            let pubkey = hex_text_to_pubkey(&hex)
                .ok_or_else(|| rusqlite::Error::InvalidQuery)?;
            Ok(ActiveUserRow {
                pubkey,
                username: row.get(1)?,
                age: row.get(2)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Whether a `users` row exists at all (active or removed).
    pub fn member_is_registered(&self, member_pubkey: &[u8; PUBKEY_SIZE]) -> Result<bool> {
        let hex = hex_encode_pubkey(member_pubkey);
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM users WHERE pubkey = ?",
            params![hex],
            |row| row.get(0),
        )?;
        Ok(count > 0)
    }

    /// The removal record for a member, when they were removed.
    pub fn member_removal_get(
        &self,
        member_pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<Option<MemberRemoval>> {
        let hex = hex_encode_pubkey(member_pubkey);
        let mut stmt = self
            .conn
            .prepare("SELECT removed_at, removed_by FROM users WHERE pubkey = ?")?;
        let mut rows = stmt.query(params![hex])?;
        match rows.next()? {
            Some(row) => {
                let removed_at: Option<i64> = row.get(0)?;
                let removed_by_hex: Option<String> = row.get(1)?;
                match removed_at {
                    Some(at) => Ok(Some(MemberRemoval {
                        member_pubkey: *member_pubkey,
                        removed_at: at as u64,
                        removed_by: removed_by_hex
                            .as_deref()
                            .and_then(hex_text_to_pubkey)
                            .unwrap_or([0u8; PUBKEY_SIZE]),
                    })),
                    None => Ok(None),
                }
            }
            None => Ok(None),
        }
    }

    /// Whether the member carries a removal tombstone.
    pub fn member_is_removed(&self, member_pubkey: &[u8; PUBKEY_SIZE]) -> Result<bool> {
        Ok(self.member_removal_get(member_pubkey)?.is_some())
    }

    /// Mark a member removed: `is_active = 0` plus the
    /// `removed_at`/`removed_by` tombstone, all their devices
    /// revoked, their conversation memberships dropped, and
    /// groups they created archived (flagged, never deleted).
    /// Messages/envelopes they already sent are untouched.
    /// Returns the removal record, or the existing one when the
    /// member was already removed. Errors when unregistered.
    /// Removing a sponsor does NOT touch their fledglings.
    pub fn member_remove(
        &self,
        member_pubkey: &[u8; PUBKEY_SIZE],
        removed_by: &[u8; PUBKEY_SIZE],
        now: u64,
    ) -> Result<MemberRemoval> {
        if let Some(existing) = self.member_removal_get(member_pubkey)? {
            return Ok(existing);
        }
        let hex = hex_encode_pubkey(member_pubkey);
        let changed = self.conn.execute(
            "UPDATE users SET is_active=0, removed_at=?, removed_by=?, updated_at=? WHERE pubkey=?",
            params![now as i64, hex_encode_pubkey(removed_by), now as i64, hex],
        )?;
        if changed == 0 {
            return Err(invalid("member is not registered"));
        }
        self.device_revoke_all(member_pubkey, now)?;
        // The member key itself must not retain sender/node trust.
        if self.node_trust_remove(member_pubkey)? {
            eprintln!(
                "store: removed node_trust for removed member {}",
                hex_encode_pubkey(member_pubkey)
            );
        }
        self.conn.execute(
            "DELETE FROM conversation_members WHERE member_pubkey = ?",
            params![&member_pubkey[..]],
        )?;
        self.groups_archive_for_creator(member_pubkey, now)?;
        Ok(MemberRemoval {
            member_pubkey: *member_pubkey,
            removed_at: now,
            removed_by: *removed_by,
        })
    }

    /// One-time founder/fledgling role backfill at startup only.
    pub fn users_member_role_bootstrap(&self) -> Result<()> {
        let already: Option<String> = self
            .conn
            .query_row(
                "SELECT value FROM household_settings WHERE key = 'users_member_role_bootstrapped'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        if already.as_deref() == Some("1") {
            return Ok(());
        }
        self.users_member_role_migrate()?;
        let founder_count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM users WHERE role = 'founder'",
            [],
            |row| row.get(0),
        )?;
        if founder_count > 0 {
            self.conn.execute(
                "INSERT INTO household_settings (key, value, set_by, updated_at) VALUES ('users_member_role_bootstrapped', '1', NULL, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
                params![now_epoch() as i64],
            )?;
        }
        Ok(())
    }

    pub fn users_member_role_migrate(&self) -> Result<()> {
        let founder_count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM users WHERE role = 'founder'",
            [],
            |row| row.get(0),
        )?;
        if founder_count > 0 {
            return Ok(());
        }
        self.conn.execute(
            "UPDATE users SET role = 'fledgling' WHERE is_fledgling = 1 AND role = 'user'",
            [],
        )?;
        let mut founder_stmt = self.conn.prepare(
            "SELECT pubkey FROM users WHERE is_active = 1 AND is_fledgling = 0 ORDER BY created_at ASC, id ASC LIMIT 1",
        )?;
        let founder_hex: Option<String> = match founder_stmt.query([])?.next()? {
            Some(row) => row.get(0).ok(),
            None => None,
        };
        if let Some(hex) = founder_hex {
            self.conn.execute(
                "UPDATE users SET role = 'founder' WHERE pubkey = ? AND role = 'user'",
                params![hex],
            )?;
        }
        Ok(())
    }

    /// Assigned role for a registered member (`user` when unknown).
    pub fn member_role_get(&self, member_pubkey: &[u8; PUBKEY_SIZE]) -> Result<HouseholdMemberRole> {
        let hex = hex_encode_pubkey(member_pubkey);
        let mut stmt = self.conn.prepare("SELECT role FROM users WHERE pubkey = ?")?;
        let mut rows = stmt.query(params![hex])?;
        match rows.next()? {
            Some(row) => {
                let text: String = row.get(0)?;
                Ok(HouseholdMemberRole::from_db(&text).unwrap_or(HouseholdMemberRole::User))
            }
            None => Ok(HouseholdMemberRole::User),
        }
    }

    /// Membership kind for a registered member (`resident` when unknown).
    pub fn member_kind_get(&self, member_pubkey: &[u8; PUBKEY_SIZE]) -> Result<MembershipKind> {
        let hex = hex_encode_pubkey(member_pubkey);
        let mut stmt = self
            .conn
            .prepare("SELECT membership_kind FROM users WHERE pubkey = ?")?;
        let mut rows = stmt.query(params![hex])?;
        match rows.next()? {
            Some(row) => {
                let text: String = row.get(0)?;
                Ok(MembershipKind::from_db(&text).unwrap_or_default())
            }
            None => Ok(MembershipKind::Resident),
        }
    }

    pub fn member_is_helper(&self, member: &[u8; PUBKEY_SIZE]) -> Result<bool> {
        Ok(self.member_kind_get(member)?.is_helper())
    }

    /// Whether `member` is a household admin: founder/super_user
    /// role, or helper membership kind (admin without residency).
    pub fn member_is_admin(&self, member: &[u8; PUBKEY_SIZE]) -> Result<bool> {
        Ok(self.member_role_get(member)?.is_admin() || self.member_is_helper(member)?)
    }

    fn member_apply_role_row(
        &self,
        member_pubkey: &[u8; PUBKEY_SIZE],
        role: HouseholdMemberRole,
        fledgling_sponsor: Option<[u8; PUBKEY_SIZE]>,
        updated_at: u64,
    ) -> Result<()> {
        let hex = hex_encode_pubkey(member_pubkey);
        let (is_fledgling, sponsor_hex) = if role == HouseholdMemberRole::Fledgling {
            let sponsor = fledgling_sponsor.ok_or_else(|| {
                invalid("fledgling role requires fledgling_sponsor_member_pubkey")
            })?;
            (1i64, Some(hex_encode_pubkey(&sponsor)))
        } else {
            (0i64, None)
        };
        let changed = self.conn.execute(
            "UPDATE users SET role = ?, is_fledgling = ?, fledgling_sponsor_pubkey = ?, updated_at = ? WHERE pubkey = ?",
            params![
                role.as_str(),
                is_fledgling,
                sponsor_hex,
                updated_at as i64,
                hex,
            ],
        )?;
        if changed == 0 {
            return Err(invalid("member is not registered"));
        }
        Ok(())
    }

    /// Change a member's role (authorization rules enforced by caller).
    pub fn member_role_set(
        &self,
        member_pubkey: &[u8; PUBKEY_SIZE],
        role: HouseholdMemberRole,
        fledgling_sponsor: Option<[u8; PUBKEY_SIZE]>,
        now: u64,
    ) -> Result<()> {
        if role == HouseholdMemberRole::Fledgling && fledgling_sponsor.is_none() {
            return Err(invalid("fledgling role requires sponsor"));
        }
        if role != HouseholdMemberRole::Fledgling && fledgling_sponsor.is_some() {
            return Err(invalid("sponsor only allowed for fledgling role"));
        }
        self.member_apply_role_row(member_pubkey, role, fledgling_sponsor, now)
    }

    /// Change a member's membership kind (authorization enforced by caller).
    pub fn member_membership_kind_set(
        &self,
        member_pubkey: &[u8; PUBKEY_SIZE],
        kind: MembershipKind,
        now: u64,
    ) -> Result<()> {
        if kind.is_helper() && self.member_role_get(member_pubkey)? == HouseholdMemberRole::Fledgling {
            eprintln!(
                "store membership: refused helper kind for fledgling member={}",
                hex_encode_pubkey(member_pubkey)
            );
            return Err(invalid("helper members cannot be fledglings"));
        }
        let hex = hex_encode_pubkey(member_pubkey);
        let changed = self.conn.execute(
            "UPDATE users SET membership_kind = ?, updated_at = ? WHERE pubkey = ?",
            params![kind.as_str(), now as i64, hex],
        )?;
        if changed == 0 {
            return Err(invalid("member is not registered"));
        }
        Ok(())
    }

    /// Every member role row (active or not) for `GET /family/roles`.
    pub fn member_roles_list(
        &self,
    ) -> Result<
        Vec<(
            [u8; PUBKEY_SIZE],
            HouseholdMemberRole,
            Option<[u8; PUBKEY_SIZE]>,
            MembershipKind,
            bool,
            Option<u64>,
        )>,
    > {
        let mut stmt = self.conn.prepare(
            "SELECT pubkey, role, fledgling_sponsor_pubkey, membership_kind, remote_added, remote_cleared_at FROM users ORDER BY pubkey ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            let hex: String = row.get(0)?;
            let role_text: String = row.get(1)?;
            let sponsor_hex: Option<String> = row.get(2)?;
            let kind_text: String = row.get(3)?;
            let remote_added: i64 = row.get(4)?;
            let remote_cleared_at: Option<i64> = row.get(5)?;
            Ok((hex, role_text, sponsor_hex, kind_text, remote_added, remote_cleared_at))
        })?;
        let mut out = Vec::new();
        for r in rows {
            let (hex, role_text, sponsor_hex, kind_text, remote_added, remote_cleared_at) = r?;
            let Some(pubkey) = hex_text_to_pubkey(&hex) else {
                continue;
            };
            let role =
                HouseholdMemberRole::from_db(&role_text).unwrap_or(HouseholdMemberRole::User);
            let sponsor = sponsor_hex.and_then(|s| hex_text_to_pubkey(&s));
            let kind = MembershipKind::from_db(&kind_text).unwrap_or_default();
            out.push((pubkey, role, sponsor, kind, remote_added != 0, remote_cleared_at.map(|v| v as u64)));
        }
        Ok(out)
    }

    /// The household founder's member pubkey: the first
    /// founder-role row by pubkey. Founder means the derived
    /// role (see `roster_users_list`): stored role `'founder'`
    /// and not fledgling — a fledgling row's derived role is
    /// `Fledgling` whatever its stored role text. The
    /// roster-merge writers enforce a single founder, so
    /// "first" only decides corrupt multi-founder stores
    /// deterministically. This is the one home-founder
    /// derivation; handlers must not re-derive it by listing.
    pub fn member_role_founders_pubkey(&self) -> Result<Option<[u8; PUBKEY_SIZE]>> {
        let mut stmt = self.conn.prepare(
            "SELECT pubkey FROM users WHERE role = 'founder' AND is_fledgling = 0 ORDER BY pubkey ASC LIMIT 1",
        )?;
        let mut rows = stmt.query([])?;
        match rows.next()? {
            Some(row) => {
                let hex: String = row.get(0)?;
                Ok(hex_text_to_pubkey(&hex))
            }
            None => Ok(None),
        }
    }

    /// Whether `member_pubkey`'s derived role is founder
    /// (see [`Self::member_role_founders_pubkey`]).
    pub fn member_role_is_founder(
        &self,
        member_pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<bool> {
        let hex = hex_encode_pubkey(member_pubkey);
        let mut stmt = self.conn.prepare(
            "SELECT 1 FROM users WHERE pubkey = ? AND role = 'founder' AND is_fledgling = 0 LIMIT 1",
        )?;
        let mut rows = stmt.query(params![hex])?;
        Ok(rows.next()?.is_some())
    }

    /// Whether `member_pubkey` is a fledgling (limited) member.
    pub fn member_is_fledgling(&self, member_pubkey: &[u8; PUBKEY_SIZE]) -> Result<bool> {
        let hex = hex_encode_pubkey(member_pubkey);
        let mut stmt = self
            .conn
            .prepare("SELECT is_fledgling FROM users WHERE pubkey = ?")?;
        let mut rows = stmt.query(params![hex])?;
        match rows.next()? {
            Some(row) => Ok(row.get::<_, i64>(0)? != 0),
            None => Ok(false),
        }
    }

    /// Mark a registered member as a fledgling sponsored by `sponsor`
    /// (tests and enrollment completion).
    pub fn member_set_fledgling(
        &self,
        member_pubkey: &[u8; PUBKEY_SIZE],
        sponsor_member_pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<()> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.member_apply_role_row(
            member_pubkey,
            HouseholdMemberRole::Fledgling,
            Some(*sponsor_member_pubkey),
            now,
        )
    }

    /// Record that `parent` is a parent of `child` (the
    /// parent-of link the visibility rule consults).
    pub fn parent_link_add(
        &self,
        parent_member_pubkey: &[u8; PUBKEY_SIZE],
        child_member_pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO parent_links (parent_member_pubkey, child_member_pubkey) VALUES (?, ?) ON CONFLICT(parent_member_pubkey, child_member_pubkey) DO NOTHING",
            params![&parent_member_pubkey[..], &child_member_pubkey[..]],
        )?;
        Ok(())
    }

    /// Merge-only insert: returns true when a new link row was added.
    pub fn parent_link_merge(
        &self,
        parent_member_pubkey: &[u8; PUBKEY_SIZE],
        child_member_pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<bool> {
        let n = self.conn.execute(
            "INSERT INTO parent_links (parent_member_pubkey, child_member_pubkey) VALUES (?, ?) ON CONFLICT(parent_member_pubkey, child_member_pubkey) DO NOTHING",
            params![&parent_member_pubkey[..], &child_member_pubkey[..]],
        )?;
        Ok(n > 0)
    }

    /// All recorded parents of a child member.
    pub fn parents_of(
        &self,
        child_member_pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<Vec<[u8; PUBKEY_SIZE]>> {
        let mut stmt = self.conn.prepare(
            "SELECT parent_member_pubkey FROM parent_links WHERE child_member_pubkey = ? ORDER BY parent_member_pubkey ASC",
        )?;
        let rows = stmt.query_map(params![&child_member_pubkey[..]], |row| {
            row.get::<_, Vec<u8>>(0)
        })?;
        let mut out = Vec::new();
        for r in rows {
            let v = r?;
            if v.len() == PUBKEY_SIZE {
                let mut key = [0u8; PUBKEY_SIZE];
                key.copy_from_slice(&v);
                out.push(key);
            }
        }
        Ok(out)
    }

    /// Active household admins as a class (founder + super users + helpers).
    pub fn admin_member_pubkeys(&self) -> Result<Vec<[u8; PUBKEY_SIZE]>> {
        let mut stmt = self.conn.prepare(
            "SELECT pubkey FROM users WHERE (role IN ('founder', 'super_user') OR membership_kind = 'helper') AND is_active = 1 ORDER BY pubkey ASC",
        )?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            if let Some(pk) = hex_text_to_pubkey(&r?) {
                out.push(pk);
            }
        }
        Ok(out)
    }

    /// Whether `member` may run household-admin actions
    /// (`founder` or `super_user`). Parent links are ignored.
    pub fn is_household_parent(&self, member: &[u8; PUBKEY_SIZE]) -> Result<bool> {
        self.member_is_admin(member)
    }

    /// Register a user directly (founding bootstrap and tests):
    /// an active `users` row for `user_pubkey` under `username`.
    /// A no-op when the pubkey is already registered.
    pub fn user_register(&self, user_pubkey: &[u8; PUBKEY_SIZE], username: &str) -> Result<()> {
        self.user_register_with_role(user_pubkey, username, HouseholdMemberRole::User)
    }

    /// Register with an explicit role (e.g. founding bootstrap).
    pub fn user_register_with_role(
        &self,
        user_pubkey: &[u8; PUBKEY_SIZE],
        username: &str,
        role: HouseholdMemberRole,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO users (pubkey, username, is_active, role) VALUES (?, ?, 1, ?) ON CONFLICT(pubkey) DO NOTHING",
            params![hex_encode_pubkey(user_pubkey), username, role.as_str()],
        )?;
        Ok(())
    }

    /// How many users are registered (any active state). The
    /// founding bootstrap refuses to run unless this is 0.
    pub fn user_count(&self) -> Result<u64> {
        let count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM users", [], |row| row.get(0))?;
        Ok(count as u64)
    }

    /// `user_exists`: registered and `is_active = 1`. `Ok(false)`
    /// is genuine absence only; a storage failure is `Err`, never
    /// read as not-a-member (error taxonomy, CS-4).
    pub fn user_exists(&self, user_pubkey: &[u8; PUBKEY_SIZE]) -> Result<bool> {
        let hex = hex_encode_pubkey(user_pubkey);
        let mut stmt = self.conn.prepare(SQL_SELECT_USER_BY_PUBKEY)?;
        let mut rows = stmt.query(params![hex])?;
        match rows.next()? {
            // Column 6 is is_active in SQL_SELECT_USER_BY_PUBKEY.
            Some(row) => Ok(row.get::<_, i64>(6)? == 1),
            None => Ok(false),
        }
    }
}
