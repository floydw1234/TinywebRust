//! Which phones can be woken for a call.

use rusqlite::params;

use crate::store::{blob_to_array, PUBKEY_SIZE, Result, Store};

/// One row of the `push_tokens` table: one device's push
/// token for waking a closed phone app (APNs/FCM). Registered
/// by `POST /push/register`, keyed by (device, platform) so a
/// device holds at most one token per platform.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushTokenRecord {
    pub member_pubkey: [u8; PUBKEY_SIZE],
    pub device_pubkey: [u8; PUBKEY_SIZE],
    /// `apns` or `fcm`.
    pub platform: String,
    pub token: String,
    /// `sandbox` or `production`.
    pub environment: String,
    pub updated_at: u64,
}

impl Store {
    /// Upsert one device's push token on (device, platform):
    /// a re-registration replaces token/environment/member and
    /// stamps `updated_at` (the store half of
    /// `POST /push/register`).
    pub fn push_token_upsert(
        &self,
        member_pubkey: &[u8; PUBKEY_SIZE],
        device_pubkey: &[u8; PUBKEY_SIZE],
        platform: &str,
        token: &str,
        environment: &str,
        now: u64,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO push_tokens (member_pubkey, device_pubkey, platform, token, environment, updated_at) VALUES (?, ?, ?, ?, ?, ?) \
             ON CONFLICT(device_pubkey, platform) DO UPDATE SET member_pubkey = excluded.member_pubkey, token = excluded.token, environment = excluded.environment, updated_at = excluded.updated_at",
            params![&member_pubkey[..], &device_pubkey[..], platform, token, environment, now as i64],
        )?;
        Ok(())
    }

    /// The push token recorded for (device, platform),
    /// `Ok(None)` when none.
    pub fn push_token_get(
        &self,
        device_pubkey: &[u8; PUBKEY_SIZE],
        platform: &str,
    ) -> Result<Option<PushTokenRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT member_pubkey, device_pubkey, platform, token, environment, updated_at FROM push_tokens WHERE device_pubkey = ? AND platform = ?",
        )?;
        let mut rows = stmt.query(params![&device_pubkey[..], platform])?;
        match rows.next()? {
            Some(row) => Ok(Some(push_token_from_row(row)?)),
            None => Ok(None),
        }
    }

    /// Every push token belonging to `member_pubkey`, ordered
    /// by device then platform (the wake trigger's work list).
    pub fn push_tokens_for_member(
        &self,
        member_pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<Vec<PushTokenRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT member_pubkey, device_pubkey, platform, token, environment, updated_at FROM push_tokens WHERE member_pubkey = ? ORDER BY device_pubkey ASC, platform ASC",
        )?;
        let rows = stmt.query_map(params![&member_pubkey[..]], push_token_from_row)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Delete the (device, platform) row. Returns whether a
    /// row changed (unregister and dead-token pruning).
    pub fn push_token_delete(
        &self,
        device_pubkey: &[u8; PUBKEY_SIZE],
        platform: &str,
    ) -> Result<bool> {
        let changed = self.conn.execute(
            "DELETE FROM push_tokens WHERE device_pubkey = ? AND platform = ?",
            params![&device_pubkey[..], platform],
        )?;
        Ok(changed > 0)
    }
}

fn push_token_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<PushTokenRecord> {
    let member_blob: Vec<u8> = row.get(0)?;
    let device_blob: Vec<u8> = row.get(1)?;
    Ok(PushTokenRecord {
        member_pubkey: blob_to_array(&member_blob),
        device_pubkey: blob_to_array(&device_blob),
        platform: row.get(2)?,
        token: row.get(3)?,
        environment: row.get(4)?,
        updated_at: row.get::<_, i64>(5)? as u64,
    })
}
