//! What each member lets others see of them.

use rusqlite::params;

use crate::store::{hex_encode_pubkey, invalid, PUBKEY_SIZE, Result, Store};

/// (William's decision, Nov 14, 2026): how much of the child's
/// group chats a parent who is NOT a conversation member may
/// see. Stored per child in `visibility_settings`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VisibilityLevel {
    /// The parent receives nothing: no key, no metadata.
    None,
    /// The parent receives content-free metadata records
    /// (conversation id, sender, recipients, timestamp) but
    /// no session key.
    RecipientsAndTimes,
    /// The parent's devices receive session shares like a
    /// member's and can read the content.
    Full,
}

impl VisibilityLevel {
    /// The stored text form.
    pub fn as_str(&self) -> &'static str {
        match self {
            VisibilityLevel::None => "none",
            VisibilityLevel::RecipientsAndTimes => "recipients_and_times",
            VisibilityLevel::Full => "full",
        }
    }

    /// Parse a stored level. Anything unrecognized reads as
    /// [`VisibilityLevel::None`] — visibility fails closed,
    /// never open.
    pub fn from_db(text: &str) -> VisibilityLevel {
        match text {
            "recipients_and_times" => VisibilityLevel::RecipientsAndTimes,
            "full" => VisibilityLevel::Full,
            _ => VisibilityLevel::None,
        }
    }

    /// Lower is stricter (`none` wins on roster merge ties).
    pub fn strictness_rank(self) -> u8 {
        match self {
            VisibilityLevel::None => 0,
            VisibilityLevel::RecipientsAndTimes => 1,
            VisibilityLevel::Full => 2,
        }
    }
}

/// One row of `visibility_settings` for roster export/merge.
/// `monitored` is the per-kid Monitored switch (Brief S1b,
/// default `false` — fails closed); the visibility `level`
/// only takes effect while the switch is on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VisibilitySettingRow {
    pub child_member_pubkey: [u8; PUBKEY_SIZE],
    pub level: VisibilityLevel,
    pub monitored: bool,
    pub set_by: [u8; PUBKEY_SIZE],
    pub updated_at: u64,
}

impl Store {
    /// Set a child's parental-visibility level and per-kid
    /// Monitored switch. `set_by` records which parent set it
    /// (the caller checks the parent-of link; this layer
    /// stores the audit fact).
    pub fn visibility_set(
        &self,
        child_member_pubkey: &[u8; PUBKEY_SIZE],
        level: VisibilityLevel,
        monitored: bool,
        set_by: &[u8; PUBKEY_SIZE],
        now: u64,
    ) -> Result<()> {
        if self.member_is_helper(child_member_pubkey)? {
            eprintln!(
                "store visibility: refused monitoring target helper member={}",
                hex_encode_pubkey(child_member_pubkey)
            );
            return Err(invalid("helper members cannot be monitoring targets"));
        }
        self.conn.execute(
            "INSERT INTO visibility_settings (child_member_pubkey, level, monitored, set_by, updated_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT(child_member_pubkey) DO UPDATE SET level = excluded.level, monitored = excluded.monitored, set_by = excluded.set_by, updated_at = excluded.updated_at",
            params![
                &child_member_pubkey[..],
                level.as_str(),
                if monitored { 1i64 } else { 0i64 },
                &set_by[..],
                now as i64
            ],
        )?;
        Ok(())
    }

    /// A child's parental-visibility level. Children with no
    /// recorded setting are [`VisibilityLevel::None`]: no
    /// visibility until a parent grants some.
    pub fn visibility_get(
        &self,
        child_member_pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<VisibilityLevel> {
        let mut stmt = self
            .conn
            .prepare("SELECT level FROM visibility_settings WHERE child_member_pubkey = ?")?;
        let mut rows = stmt.query(params![&child_member_pubkey[..]])?;
        match rows.next()? {
            Some(row) => Ok(VisibilityLevel::from_db(&row.get::<_, String>(0)?)),
            None => Ok(VisibilityLevel::None),
        }
    }

    /// A child's per-kid Monitored switch. Children with no
    /// recorded setting read `false`: monitoring fails closed
    /// until an admin turns the switch on.
    pub fn visibility_monitored_get(
        &self,
        child_member_pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<bool> {
        let mut stmt = self
            .conn
            .prepare("SELECT monitored FROM visibility_settings WHERE child_member_pubkey = ?")?;
        let mut rows = stmt.query(params![&child_member_pubkey[..]])?;
        match rows.next()? {
            Some(row) => Ok(row.get::<_, i64>(0)? != 0),
            None => Ok(false),
        }
    }

    /// One child's full visibility row, `Ok(None)` when no
    /// setting has been recorded for them.
    pub fn visibility_setting_get(
        &self,
        child_member_pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<Option<VisibilitySettingRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT child_member_pubkey, level, monitored, set_by, updated_at FROM visibility_settings WHERE child_member_pubkey = ?",
        )?;
        let mut rows = stmt.query(params![&child_member_pubkey[..]])?;
        match rows.next()? {
            Some(row) => {
                let child: Vec<u8> = row.get(0)?;
                let level_text: String = row.get(1)?;
                let monitored: i64 = row.get(2)?;
                let set_by: Vec<u8> = row.get(3)?;
                let updated_at: i64 = row.get(4)?;
                if child.len() != PUBKEY_SIZE || set_by.len() != PUBKEY_SIZE {
                    return Ok(None);
                }
                let mut child_pk = [0u8; PUBKEY_SIZE];
                let mut set_by_pk = [0u8; PUBKEY_SIZE];
                child_pk.copy_from_slice(&child);
                set_by_pk.copy_from_slice(&set_by);
                Ok(Some(VisibilitySettingRow {
                    child_member_pubkey: child_pk,
                    level: VisibilityLevel::from_db(&level_text),
                    monitored: monitored != 0,
                    set_by: set_by_pk,
                    updated_at: updated_at as u64,
                }))
            }
            None => Ok(None),
        }
    }

    /// Local updated_at for one child's visibility row (for roster merge).
    pub(crate) fn visibility_local_updated_at(
        &self,
        child: &[u8; PUBKEY_SIZE],
    ) -> Result<Option<u64>> {
        let mut stmt = self
            .conn
            .prepare("SELECT updated_at FROM visibility_settings WHERE child_member_pubkey = ?")?;
        let mut rows = stmt.query(params![&child[..]])?;
        match rows.next()? {
            Some(row) => Ok(Some(row.get::<_, i64>(0)? as u64)),
            None => Ok(None),
        }
    }

    /// Every visibility row for roster export.
    pub fn visibility_settings_list(&self) -> Result<Vec<VisibilitySettingRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT child_member_pubkey, level, monitored, set_by, updated_at FROM visibility_settings ORDER BY child_member_pubkey ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            let child: Vec<u8> = row.get(0)?;
            let monitored: i64 = row.get(2)?;
            let set_by: Vec<u8> = row.get(3)?;
            Ok((
                child,
                row.get::<_, String>(1)?,
                monitored,
                set_by,
                row.get::<_, i64>(4)?,
            ))
        })?;
        let mut out = Vec::new();
        for r in rows {
            let (child, level_text, monitored, set_by, updated_at) = r?;
            if child.len() == PUBKEY_SIZE && set_by.len() == PUBKEY_SIZE {
                let mut child_pk = [0u8; PUBKEY_SIZE];
                let mut set_by_pk = [0u8; PUBKEY_SIZE];
                child_pk.copy_from_slice(&child);
                set_by_pk.copy_from_slice(&set_by);
                out.push(VisibilitySettingRow {
                    child_member_pubkey: child_pk,
                    level: VisibilityLevel::from_db(&level_text),
                    monitored: monitored != 0,
                    set_by: set_by_pk,
                    updated_at: updated_at as u64,
                });
            }
        }
        Ok(out)
    }

    /// Merge one visibility row from a peer roster (latest timestamp
    /// wins; on ties keep the stricter level).
    pub fn roster_merge_visibility(&self, row: &VisibilitySettingRow) -> Result<bool> {
        let local = self.visibility_local_updated_at(&row.child_member_pubkey)?;
        if let Some(local_at) = local {
            if row.updated_at < local_at {
                return Ok(false);
            }
            if row.updated_at == local_at {
                let local_level = self.visibility_get(&row.child_member_pubkey)?;
                if row.level.strictness_rank() >= local_level.strictness_rank() {
                    return Ok(false);
                }
            }
        }
        self.visibility_set(
            &row.child_member_pubkey,
            row.level,
            row.monitored,
            &row.set_by,
            row.updated_at,
        )?;
        Ok(true)
    }

    /// Effective visibility (v2): a level above `none` requires
    /// ALL of the household master switch ON, the kid's per-member
    /// `monitored` flag ON, and a stored level. Fails closed.
    pub fn visibility_effective_get(&self, child: &[u8; PUBKEY_SIZE]) -> Result<VisibilityLevel> {
        if self.member_is_helper(child)? {
            return Ok(VisibilityLevel::None);
        }
        if !self.monitoring_enabled()? {
            return Ok(VisibilityLevel::None);
        }
        if !self.visibility_monitored_get(child)? {
            return Ok(VisibilityLevel::None);
        }
        self.visibility_get(child)
    }
}
