//! Who knocked, who let them in, and until when.

use rusqlite::params;

use crate::store::{blob_to_array, PUBKEY_SIZE, Result, Store};

/// One neighborhood guest visit (Dec 15 guest-visits brief): a
/// person from one member family visiting another member family's
/// neighborhood home as a guest. Lives only on the hood dataset.
/// `status` is `pending`, `active`, `denied`, `ended`, `revoked`,
/// `expired`, or `closed_membership`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NeighborhoodGuestVisit {
    pub visit_id: String,
    pub visitor_member_pubkey: [u8; PUBKEY_SIZE],
    pub visitor_household_founder_pubkey: [u8; PUBKEY_SIZE],
    pub host_household_founder_pubkey: [u8; PUBKEY_SIZE],
    pub status: String,
    pub knocked_at: u64,
    pub admitted_at: Option<u64>,
    pub expires_at: Option<u64>,
    pub closed_at: Option<u64>,
    pub knock_signature: Vec<u8>,
    /// Empty when not yet admitted.
    pub admit_signature: Vec<u8>,
    pub closed_by: Option<[u8; PUBKEY_SIZE]>,
    pub close_reason: Option<String>,
}

impl NeighborhoodGuestVisit {
    /// Status as reported to readers at `now`: an active visit
    /// past its expiry reads `expired` with no sweep running.
    pub fn effective_status(&self, now: u64) -> String {
        if self.status == "active" {
            if let Some(exp) = self.expires_at {
                if exp <= now {
                    return "expired".to_string();
                }
            }
        }
        self.status.clone()
    }

    pub fn is_active_at(&self, now: u64) -> bool {
        self.effective_status(now) == "active"
    }
}

/// Day expiry for an admitted guest visit (FINAL knock model,
/// Dec 15, 2026): admission lasts for the day and auto-expires
/// at the next ~02:00 local time strictly after `admitted_at`
/// (box-local wall clock; the social day rolls over at 02:00, so
/// a 01:30 admission still ends at that morning's 02:00). The
/// result is always `> admitted_at` and at most ~25h later.
pub fn guest_visit_day_expiry(admitted_at: u64) -> u64 {
    use chrono::{Local, TimeZone};
    let Some(admitted) = chrono::DateTime::from_timestamp(admitted_at as i64, 0) else {
        return admitted_at.saturating_add(24 * 60 * 60);
    };
    let admitted_local = admitted.with_timezone(&Local);
    for day_offset in 0..3i64 {
        let Some(date) = admitted_local
            .date_naive()
            .checked_add_signed(chrono::Duration::days(day_offset))
        else {
            continue;
        };
        let Some(naive) = date.and_hms_opt(2, 0, 0) else {
            continue;
        };
        // A 02:00 inside a DST gap does not exist locally; skip
        // that date (the "~" in ~02:00 covers the rare shift).
        let Some(candidate) = Local.from_local_datetime(&naive).single() else {
            continue;
        };
        let ts = candidate.timestamp();
        if ts > admitted_at as i64 {
            return ts as u64;
        }
    }
    admitted_at.saturating_add(24 * 60 * 60)
}

impl Store {
    pub fn neighborhood_guest_visit_knock(
        &self,
        visit: &NeighborhoodGuestVisit,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO neighborhood_guest_visits (visit_id, visitor_member_pubkey, visitor_household_founder_pubkey, host_household_founder_pubkey, status, knocked_at, admitted_at, expires_at, closed_at, knock_signature, admit_signature, closed_by, close_reason) VALUES (?, ?, ?, ?, 'pending', ?, NULL, ?, NULL, ?, NULL, NULL, NULL)",
            params![
                visit.visit_id,
                &visit.visitor_member_pubkey[..],
                &visit.visitor_household_founder_pubkey[..],
                &visit.host_household_founder_pubkey[..],
                visit.knocked_at as i64,
                visit.expires_at.map(|v| v as i64),
                &visit.knock_signature[..],
            ],
        )?;
        Ok(())
    }

    pub fn neighborhood_guest_visit_get(
        &self,
        visit_id: &str,
    ) -> Result<Option<NeighborhoodGuestVisit>> {
        let mut stmt = self.conn.prepare(
            "SELECT visit_id, visitor_member_pubkey, visitor_household_founder_pubkey, host_household_founder_pubkey, status, knocked_at, admitted_at, expires_at, closed_at, knock_signature, admit_signature, closed_by, close_reason FROM neighborhood_guest_visits WHERE visit_id = ?",
        )?;
        let mut rows = stmt.query(params![visit_id])?;
        match rows.next()? {
            Some(row) => Ok(Some(neighborhood_guest_visit_from_row(row)?)),
            None => Ok(None),
        }
    }

    pub fn neighborhood_guest_visits_list(&self) -> Result<Vec<NeighborhoodGuestVisit>> {
        let mut stmt = self.conn.prepare(
            "SELECT visit_id, visitor_member_pubkey, visitor_household_founder_pubkey, host_household_founder_pubkey, status, knocked_at, admitted_at, expires_at, closed_at, knock_signature, admit_signature, closed_by, close_reason FROM neighborhood_guest_visits ORDER BY knocked_at ASC, visit_id ASC",
        )?;
        let rows = stmt.query_map([], neighborhood_guest_visit_from_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn neighborhood_guest_visits_by_host(
        &self,
        host_founder: &[u8; PUBKEY_SIZE],
    ) -> Result<Vec<NeighborhoodGuestVisit>> {
        Ok(self
            .neighborhood_guest_visits_list()?
            .into_iter()
            .filter(|v| v.host_household_founder_pubkey == *host_founder)
            .collect())
    }

    pub fn neighborhood_guest_visits_by_visitor(
        &self,
        visitor: &[u8; PUBKEY_SIZE],
    ) -> Result<Vec<NeighborhoodGuestVisit>> {
        Ok(self
            .neighborhood_guest_visits_list()?
            .into_iter()
            .filter(|v| v.visitor_member_pubkey == *visitor)
            .collect())
    }

    /// The live (pending or active-at-`now`) visit of one visitor
    /// at one host family, if any.
    pub fn neighborhood_guest_visit_live_for(
        &self,
        visitor: &[u8; PUBKEY_SIZE],
        host_founder: &[u8; PUBKEY_SIZE],
        now: u64,
    ) -> Result<Option<NeighborhoodGuestVisit>> {
        Ok(self
            .neighborhood_guest_visits_list()?
            .into_iter()
            .find(|v| {
                v.visitor_member_pubkey == *visitor
                    && v.host_household_founder_pubkey == *host_founder
                    && (v.status == "pending" || v.is_active_at(now))
            }))
    }

    pub fn neighborhood_guest_visit_admit(
        &self,
        visit_id: &str,
        admitted_at: u64,
        expires_at: Option<u64>,
        admit_signature: &[u8],
    ) -> Result<bool> {
        let changed = self.conn.execute(
            "UPDATE neighborhood_guest_visits SET status='active', admitted_at=?, expires_at=?, admit_signature=? WHERE visit_id=? AND status='pending'",
            params![
                admitted_at as i64,
                expires_at.map(|v| v as i64),
                admit_signature,
                visit_id
            ],
        )?;
        Ok(changed > 0)
    }

    /// Close one live visit. `status` is `denied`, `ended`,
    /// `revoked`, or `closed_membership`.
    pub fn neighborhood_guest_visit_close(
        &self,
        visit_id: &str,
        status: &str,
        closed_at: u64,
        closed_by: Option<&[u8; PUBKEY_SIZE]>,
        close_reason: Option<&str>,
    ) -> Result<bool> {
        let changed = self.conn.execute(
            "UPDATE neighborhood_guest_visits SET status=?, closed_at=?, closed_by=?, close_reason=? WHERE visit_id=? AND status IN ('pending','active')",
            params![
                status,
                closed_at as i64,
                closed_by.map(|k| &k[..]),
                close_reason,
                visit_id
            ],
        )?;
        Ok(changed > 0)
    }

    pub fn neighborhood_guest_visits_close_for_household(
        &self,
        household_founder: &[u8; PUBKEY_SIZE],
        closed_at: u64,
        closed_by: Option<&[u8; PUBKEY_SIZE]>,
    ) -> Result<usize> {
        let changed = self.conn.execute(
            "UPDATE neighborhood_guest_visits SET status='closed_membership', closed_at=?, closed_by=?, close_reason='membership_ended' WHERE (visitor_household_founder_pubkey=? OR host_household_founder_pubkey=?) AND status IN ('pending','active')",
            params![
                closed_at as i64,
                closed_by.map(|k| &k[..]),
                &household_founder[..],
                &household_founder[..]
            ],
        )?;
        Ok(changed)
    }

    /// Guest authorization (brief §3.1): `pubkey` is the visitor
    /// of an active, unexpired visit whose host family and whose
    /// own family are both still `active` in this neighborhood.
    /// This is deliberately separate from
    /// `hood_family_member_authorized`; callers apply it only to
    /// shared-space routes.
    pub fn hood_guest_authorized(
        &self,
        pubkey: &[u8; PUBKEY_SIZE],
        now: u64,
    ) -> Result<bool> {
        let run = (|| -> Result<bool> {
            let members = self.neighborhood_members_list()?;
            let active_family = |founder: &[u8; PUBKEY_SIZE]| {
                members
                    .iter()
                    .any(|m| m.status == "active" && m.household_founder_pubkey == *founder)
            };
            for visit in self.neighborhood_guest_visits_list()? {
                if visit.visitor_member_pubkey == *pubkey
                    && visit.is_active_at(now)
                    && active_family(&visit.host_household_founder_pubkey)
                    && active_family(&visit.visitor_household_founder_pubkey)
                {
                    return Ok(true);
                }
            }
            Ok(false)
        })();
        run
    }

    /// The active visit that authorizes `pubkey` as a guest, if any.
    pub fn hood_guest_visit_for(
        &self,
        pubkey: &[u8; PUBKEY_SIZE],
        now: u64,
    ) -> Result<Option<NeighborhoodGuestVisit>> {
        let members = self.neighborhood_members_list()?;
        let active_family = |founder: &[u8; PUBKEY_SIZE]| {
            members
                .iter()
                .any(|m| m.status == "active" && m.household_founder_pubkey == *founder)
        };
        Ok(self
            .neighborhood_guest_visits_list()?
            .into_iter()
            .find(|v| {
                v.visitor_member_pubkey == *pubkey
                    && v.is_active_at(now)
                    && active_family(&v.host_household_founder_pubkey)
                    && active_family(&v.visitor_household_founder_pubkey)
            }))
    }
}

fn neighborhood_guest_visit_from_row(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<NeighborhoodGuestVisit> {
    let visitor: Vec<u8> = row.get(1)?;
    let visitor_founder: Vec<u8> = row.get(2)?;
    let host_founder: Vec<u8> = row.get(3)?;
    let admitted: Option<i64> = row.get(6)?;
    let expires: Option<i64> = row.get(7)?;
    let closed: Option<i64> = row.get(8)?;
    let admit_sig: Option<Vec<u8>> = row.get(10)?;
    let closed_by: Option<Vec<u8>> = row.get(11)?;
    Ok(NeighborhoodGuestVisit {
        visit_id: row.get(0)?,
        visitor_member_pubkey: blob_to_array(&visitor),
        visitor_household_founder_pubkey: blob_to_array(&visitor_founder),
        host_household_founder_pubkey: blob_to_array(&host_founder),
        status: row.get(4)?,
        knocked_at: row.get::<_, i64>(5)? as u64,
        admitted_at: admitted.map(|v| v as u64),
        expires_at: expires.map(|v| v as u64),
        closed_at: closed.map(|v| v as u64),
        knock_signature: row.get(9)?,
        admit_signature: admit_sig.unwrap_or_default(),
        closed_by: closed_by
            .and_then(|b| <[u8; PUBKEY_SIZE]>::try_from(b.as_slice()).ok()),
        close_reason: row.get(12)?,
    })
}
