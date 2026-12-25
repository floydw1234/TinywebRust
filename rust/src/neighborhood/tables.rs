//! The families on a street, and the clan they founded.

use rusqlite::params;

use crate::store::{
    blob_to_array, Error, hex_encode_bytes, hex_encode_pubkey, hex_text_to_bytes,
    hex_text_to_pubkey, invalid, now_epoch, PUBKEY_SIZE, Result, Store,
};
use crate::family::tables::HouseholdMemberRole;
use crate::identity::{FAMILY_ID_SIZE, NEIGHBORHOOD_ID_SIZE};

/// One member household of a neighborhood dataset (P2): a
/// reference to the family by its founder's member pubkey (what it is
/// called and who is in it is the family's to say, [`super::people`]),
/// with the two signed
/// approvals that admitted it — the neighborhood founder's
/// admit signature and the household founder's accept
/// signature. `status` is `pending` until both approvals are
/// recorded and valid, then `active`; see
/// [`Store::neighborhood_member_try_complete`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NeighborhoodMember {
    pub household_founder_pubkey: [u8; PUBKEY_SIZE],
    /// The family's own id ([`crate::family::tables::FamilyId`]), which
    /// both approvals name.
    pub family_id: [u8; FAMILY_ID_SIZE],
    pub neighborhood_founder_pubkey: [u8; PUBKEY_SIZE],
    /// `pending`, `active`, `removed` (by the neighborhood
    /// founder), or `withdrawn` (by the household founder).
    pub status: String,
    pub admitted_at: u64,
    pub admit_signature: Vec<u8>,
    pub accepted_at: Option<u64>,
    pub accept_signature: Vec<u8>,
    /// The box the family lives on, as its founder signed it. `None`
    /// until they accept.
    pub box_node_pubkey: Option<[u8; PUBKEY_SIZE]>,
    /// Tombstone time for `removed`/`withdrawn` rows.
    pub removed_at: Option<u64>,
    /// Neighborhood-founder (removed) or household-founder
    /// (withdrawn) signature over the matching digest.
    pub removed_signature: Vec<u8>,
}

/// A household founder's signed acceptance, held apart from the member
/// rows until the join completes: until the neighborhood's founder has
/// admitted them, a family is not in it in any form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NeighborhoodAcceptance {
    pub household_founder_pubkey: [u8; PUBKEY_SIZE],
    /// The family's own id; the signature covers it.
    pub family_id: [u8; FAMILY_ID_SIZE],
    pub neighborhood_founder_pubkey: [u8; PUBKEY_SIZE],
    pub accepted_at: u64,
    pub accept_signature: Vec<u8>,
    /// The box the family lives on; the signature covers it.
    pub box_node_pubkey: [u8; PUBKEY_SIZE],
    /// What came with it and is acted on at completion: a JSON object
    /// with `invite_id` and `box`, each optional.
    pub details: String,
}

impl NeighborhoodAcceptance {
    /// An acceptance that brings nothing else with it.
    pub fn new(
        household_founder: &[u8; PUBKEY_SIZE],
        family_id: &[u8; FAMILY_ID_SIZE],
        neighborhood_founder: &[u8; PUBKEY_SIZE],
        box_node_pubkey: &[u8; PUBKEY_SIZE],
        accepted_at: u64,
        accept_signature: &[u8],
    ) -> Self {
        NeighborhoodAcceptance {
            household_founder_pubkey: *household_founder,
            family_id: *family_id,
            neighborhood_founder_pubkey: *neighborhood_founder,
            accepted_at,
            accept_signature: accept_signature.to_vec(),
            box_node_pubkey: *box_node_pubkey,
            details: "{}".to_string(),
        }
    }
}

/// Which signed approval a pending household still needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MissingApproval {
    /// The neighborhood founder's admission.
    Admission,
    /// The household founder's acceptance.
    Acceptance,
}

/// Where a household's join stands after
/// [`Store::neighborhood_member_try_complete`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JoinProgress {
    /// Both approvals are valid; this call made the row `active`.
    Completed,
    /// Not a member yet: this approval is absent, or does not verify
    /// for the household the other one names.
    Waiting(MissingApproval),
    /// Already a member.
    Active,
    /// Nobody has approved anything: unknown, or ended.
    NotJoining,
}

/// Store-side effects of safely ending one member household on
/// this hood dataset (`neighborhood_household_remove_safe`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NeighborhoodHouseholdRemovalReport {
    /// This call landed the tombstone: the row was live
    /// (`pending`/`active`) or absent before the call.
    pub member_tombstoned: bool,
    pub visits_closed: usize,
}

/// Signed clan-config of a founded neighborhood (founding flow):
/// written once by the neighborhood founder at
/// `POST /neighborhoods/create`, carried by roster sync. Persisted
/// as JSON under `household_config` key `clan_config`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClanConfig {
    pub neighborhood_name: String,
    pub neighborhood_founder_pubkey: [u8; PUBKEY_SIZE],
    /// What every approval names ([`NeighborhoodIdentity::id`]).
    pub neighborhood_id: [u8; NEIGHBORHOOD_ID_SIZE],
    pub founded_at: u64,
    /// Neighborhood founder member signature over
    /// `identity::clan_founding_digest` (hex at the JSON layer).
    pub signature: Vec<u8>,
}

/// What tells one neighborhood from another on every box, whatever
/// each box calls its own copy: who founded it, and the id they gave it.
/// The name is only what it is called.
#[derive(Debug, Clone, Eq)]
pub struct NeighborhoodIdentity {
    pub founder_pubkey: [u8; PUBKEY_SIZE],
    pub id: [u8; NEIGHBORHOOD_ID_SIZE],
    pub name: String,
}

/// The id a test's family has: any will do that differs.
#[cfg(test)]
pub(crate) fn test_family_id(household_founder: &[u8; PUBKEY_SIZE]) -> [u8; FAMILY_ID_SIZE] {
    use sha2::Digest as _;
    sha2::Sha256::digest([b"family".as_slice(), household_founder].concat()).into()
}

/// The id a test's neighborhood has: any will do that differs.
#[cfg(test)]
pub(crate) fn nid(name: &str) -> [u8; NEIGHBORHOOD_ID_SIZE] {
    use sha2::Digest as _;
    sha2::Sha256::digest(name.as_bytes()).into()
}

impl PartialEq for NeighborhoodIdentity {
    fn eq(&self, other: &Self) -> bool {
        self.founder_pubkey == other.founder_pubkey && self.id == other.id
    }
}

impl NeighborhoodIdentity {
    /// The dataset name every box answers to for this neighborhood.
    pub fn shared_dataset_name(&self) -> String {
        crate::derive_neighborhood_dataset_name(&self.founder_pubkey, &self.id)
    }

    fn to_json(&self) -> String {
        serde_json::json!({
            "neighborhood_founder_pubkey": crate::hex_encode(&self.founder_pubkey),
            "neighborhood_id": crate::hex_encode(&self.id),
            "neighborhood_name": self.name,
        })
        .to_string()
    }

    fn from_json_str(raw: &str) -> Option<Self> {
        let v: serde_json::Value = serde_json::from_str(raw).ok()?;
        Some(NeighborhoodIdentity {
            founder_pubkey: v
                .get("neighborhood_founder_pubkey")
                .and_then(|x| x.as_str())
                .and_then(hex_text_to_pubkey)?,
            id: hex_text_to_pubkey(v.get("neighborhood_id")?.as_str()?)?,
            name: v.get("neighborhood_name")?.as_str()?.to_string(),
        })
    }
}

impl ClanConfig {
    pub fn identity(&self) -> NeighborhoodIdentity {
        NeighborhoodIdentity {
            founder_pubkey: self.neighborhood_founder_pubkey,
            id: self.neighborhood_id,
            name: self.neighborhood_name.clone(),
        }
    }

    /// THE clan-config JSON parse — the only one, owned by Store.
    /// The stored blob ([`Store::clan_config_get`]), the sync wire
    /// value, and neighborhood-founder resolution all read through
    /// here, so a blob is a full valid `ClanConfig` everywhere or
    /// nowhere: there is no founder-only scrape that can diverge
    /// from the handlers' read. Required fields:
    /// `neighborhood_name`, `neighborhood_founder_pubkey`
    /// and `neighborhood_id` (32-byte hex), `founded_at`, and `signature`
    /// (hex).
    pub fn from_json_value(v: &serde_json::Value) -> Option<ClanConfig> {
        Some(ClanConfig {
            neighborhood_name: v.get("neighborhood_name")?.as_str()?.to_string(),
            neighborhood_founder_pubkey: v
                .get("neighborhood_founder_pubkey")
                .and_then(|x| x.as_str())
                .and_then(hex_text_to_pubkey)?,
            neighborhood_id: hex_text_to_pubkey(v.get("neighborhood_id")?.as_str()?)?,
            founded_at: v.get("founded_at")?.as_u64()?,
            signature: v
                .get("signature")
                .and_then(|x| x.as_str())
                .and_then(hex_text_to_bytes)?,
        })
    }

    /// [`Self::from_json_value`] over a raw JSON string.
    pub fn from_json_str(raw: &str) -> Option<ClanConfig> {
        let v: serde_json::Value = serde_json::from_str(raw).ok()?;
        Self::from_json_value(&v)
    }

    /// THE clan-config JSON serialization — the only one, owned by
    /// Store alongside [`Self::from_json_value`]. The stored blob
    /// ([`Store::clan_config_set`]), the sync wire value, and the
    /// founding/clan API responses all read through here, so the
    /// record has exactly one JSON shape in both directions.
    pub fn to_json_value(&self) -> serde_json::Value {
        serde_json::json!({
            "neighborhood_name": self.neighborhood_name,
            "neighborhood_founder_pubkey": hex_encode_pubkey(&self.neighborhood_founder_pubkey),
            "neighborhood_id": crate::hex_encode(&self.neighborhood_id),
            "founded_at": self.founded_at,
            "signature": hex_encode_bytes(&self.signature),
        })
    }

    /// Whether `signature` verifies as the neighborhood founder's
    /// founding signature over this record's own fields — the one
    /// mapping from typed fields to
    /// `identity::verify_clan_founding`. Ingest gates (founding
    /// handlers, sync apply) call this before persisting; like the
    /// sibling typed setters, `clan_config_set` itself stores
    /// without re-verifying.
    pub fn signature_valid(&self) -> bool {
        crate::identity::verify_clan_founding(
            &self.neighborhood_founder_pubkey,
            &self.neighborhood_id,
            self.founded_at,
            &self.signature,
        )
        .is_ok()
    }
}

impl Store {
    /// Record (or refresh a still-pending) admission. An already
    /// `active` row is never changed. Records only:
    /// [`Self::neighborhood_member_try_complete`] decides whether the
    /// household is now a member.
    pub fn neighborhood_member_admit(
        &self,
        household_founder: &[u8; PUBKEY_SIZE],
        family_id: &[u8; FAMILY_ID_SIZE],
        neighborhood_founder: &[u8; PUBKEY_SIZE],
        admitted_at: u64,
        admit_signature: &[u8],
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO neighborhood_members (household_founder_pubkey, family_id, neighborhood_founder_pubkey, status, admitted_at, admit_signature) VALUES (?, ?, ?, 'pending', ?, ?) ON CONFLICT(household_founder_pubkey) DO UPDATE SET family_id=excluded.family_id, neighborhood_founder_pubkey=excluded.neighborhood_founder_pubkey, status='pending', admitted_at=excluded.admitted_at, admit_signature=excluded.admit_signature, accepted_at=NULL, accept_signature=X'', box_node_pubkey=NULL, removed_at=NULL, removed_signature=X'' WHERE neighborhood_members.status != 'active'",
            params![&household_founder[..], &family_id[..], &neighborhood_founder[..], admitted_at as i64, admit_signature],
        )?;
        Ok(())
    }

    /// The family other than `household_founder`'s that already holds
    /// `family_id` here, live or ended. One id is one family.
    pub fn neighborhood_family_id_taken(
        &self,
        family_id: &[u8; FAMILY_ID_SIZE],
        household_founder: &[u8; PUBKEY_SIZE],
    ) -> Result<bool> {
        Ok(self
            .neighborhood_members_list()?
            .iter()
            .any(|m| m.family_id == *family_id && m.household_founder_pubkey != *household_founder))
    }

    /// Record a household founder's acceptance, before or after the
    /// admission. The newest one stands. Records only, as
    /// [`Self::neighborhood_member_admit`] does.
    pub fn neighborhood_member_accept(&self, acceptance: &NeighborhoodAcceptance) -> Result<()> {
        let a = acceptance;
        self.conn.execute(
            "INSERT INTO neighborhood_acceptances (household_founder_pubkey, family_id, neighborhood_founder_pubkey, accepted_at, accept_signature, details, box_node_pubkey) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(household_founder_pubkey) DO UPDATE SET family_id=excluded.family_id, neighborhood_founder_pubkey=excluded.neighborhood_founder_pubkey, accepted_at=excluded.accepted_at, accept_signature=excluded.accept_signature, details=excluded.details, box_node_pubkey=excluded.box_node_pubkey WHERE excluded.accepted_at >= neighborhood_acceptances.accepted_at",
            params![&a.household_founder_pubkey[..], &a.family_id[..], &a.neighborhood_founder_pubkey[..], a.accepted_at as i64, &a.accept_signature[..], a.details, &a.box_node_pubkey[..]],
        )?;
        Ok(())
    }

    /// The acceptance still held for this household, if any.
    pub fn neighborhood_acceptance_get(
        &self,
        household_founder: &[u8; PUBKEY_SIZE],
    ) -> Result<Option<NeighborhoodAcceptance>> {
        Ok(self
            .neighborhood_acceptances_list()?
            .into_iter()
            .find(|a| a.household_founder_pubkey == *household_founder))
    }

    /// Every acceptance held: those waiting, and any whose completion
    /// was cut short.
    pub fn neighborhood_acceptances_list(&self) -> Result<Vec<NeighborhoodAcceptance>> {
        let mut stmt = self.conn.prepare(
            "SELECT household_founder_pubkey, neighborhood_founder_pubkey, accepted_at, accept_signature, details, box_node_pubkey, family_id FROM neighborhood_acceptances ORDER BY accepted_at",
        )?;
        let rows = stmt.query_map([], |row| {
            let household: Vec<u8> = row.get(0)?;
            let neighborhood: Vec<u8> = row.get(1)?;
            let node: Option<Vec<u8>> = row.get(5)?;
            Ok(NeighborhoodAcceptance {
                household_founder_pubkey: blob_to_array(&household),
                family_id: blob_to_array(&row.get::<_, Vec<u8>>(6)?),
                neighborhood_founder_pubkey: blob_to_array(&neighborhood),
                accepted_at: row.get::<_, i64>(2)? as u64,
                accept_signature: row.get(3)?,
                box_node_pubkey: blob_to_array(&node.unwrap_or_default()),
                details: row.get(4)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Let go of a household's acceptance if it was given at or before
    /// `up_to`: acted on, declined, or outlived by a removal. Returns
    /// whether there was one.
    pub fn neighborhood_acceptance_delete(
        &self,
        household_founder: &[u8; PUBKEY_SIZE],
        up_to: u64,
    ) -> Result<bool> {
        let changed = self.conn.execute(
            "DELETE FROM neighborhood_acceptances WHERE household_founder_pubkey=? AND accepted_at<=?",
            params![&household_founder[..], i64::try_from(up_to).unwrap_or(i64::MAX)],
        )?;
        Ok(changed > 0)
    }

    /// The one rule for when a join is complete, and the only place
    /// this box makes a household `active` (roster sync merges rows
    /// completed elsewhere). A household joins when this box holds a
    /// valid admission and a valid acceptance for the same household and
    /// neighborhood, whichever came first. Safe to call at any time. The
    /// acceptance is kept: what came with it is still to be acted on.
    pub fn neighborhood_member_try_complete(
        &self,
        household_founder: &[u8; PUBKEY_SIZE],
    ) -> Result<JoinProgress> {
        let row = self.neighborhood_member_get(household_founder)?;
        let acceptance = self.neighborhood_acceptance_get(household_founder)?;
        let accepted = match &acceptance {
            Some(a) => self.neighborhood_accept_valid(a)?,
            None => false,
        };
        if let Some(row) = row.as_ref().filter(|row| row.status == "active") {
            // A member signing again says which box they live on now.
            if let Some(a) = acceptance.filter(|a| {
                accepted
                    && a.neighborhood_founder_pubkey == row.neighborhood_founder_pubkey
                    && a.family_id == row.family_id
                    && row.accepted_at.is_none_or(|before| a.accepted_at > before)
            }) {
                self.conn.execute(
                    "UPDATE neighborhood_members SET accepted_at=?, accept_signature=?, box_node_pubkey=? WHERE household_founder_pubkey=? AND status='active'",
                    params![a.accepted_at as i64, &a.accept_signature[..], &a.box_node_pubkey[..], &household_founder[..]],
                )?;
            }
            return Ok(JoinProgress::Active);
        }
        let row = row.filter(|row| row.status == "pending");
        let (row, acceptance) = match (row, acceptance) {
            (Some(row), Some(acceptance)) => (row, acceptance),
            (Some(_), None) => return Ok(JoinProgress::Waiting(MissingApproval::Acceptance)),
            (None, Some(_)) => return Ok(JoinProgress::Waiting(MissingApproval::Admission)),
            (None, None) => return Ok(JoinProgress::NotJoining),
        };
        let neighborhood = &acceptance.neighborhood_founder_pubkey;
        let Some(held) = self.neighborhood_identity()?.filter(|_| accepted) else {
            return Ok(JoinProgress::Waiting(MissingApproval::Acceptance));
        };
        // Both approvals name the same family.
        if row.family_id != acceptance.family_id {
            return Ok(JoinProgress::Waiting(MissingApproval::Acceptance));
        }
        if row.neighborhood_founder_pubkey != *neighborhood
            || crate::identity::verify_neighborhood_admit(neighborhood, &held.id, household_founder, &row.family_id, row.admitted_at, &row.admit_signature).is_err()
        {
            return Ok(JoinProgress::Waiting(MissingApproval::Admission));
        }
        self.conn.execute(
            "UPDATE neighborhood_members SET status='active', accepted_at=?, accept_signature=?, box_node_pubkey=?, removed_at=NULL, removed_signature=X'' WHERE household_founder_pubkey=? AND status='pending'",
            params![acceptance.accepted_at as i64, &acceptance.accept_signature[..], &acceptance.box_node_pubkey[..], &household_founder[..]],
        )?;
        Ok(JoinProgress::Completed)
    }

    /// Test fixture: this dataset is `founder`'s neighborhood `name`,
    /// whose founding record is on its way.
    #[cfg(test)]
    pub(crate) fn seed_neighborhood(&self, founder: &[u8; PUBKEY_SIZE], name: &str) {
        let joined = NeighborhoodIdentity { founder_pubkey: *founder, id: nid(name), name: name.to_string() };
        self.neighborhood_join_set(&joined, 1).unwrap();
    }

    /// Test fixture: an active household, as roster sync would merge
    /// it, for tests that are not about its approvals.
    #[cfg(test)]
    pub(crate) fn seed_active_member(
        &self,
        household_founder: &[u8; PUBKEY_SIZE],
        neighborhood_founder: &[u8; PUBKEY_SIZE],
        at: u64,
    ) {
        self.neighborhood_member_merge(&NeighborhoodMember {
            household_founder_pubkey: *household_founder,
            family_id: test_family_id(household_founder),
            neighborhood_founder_pubkey: *neighborhood_founder,
            status: "active".to_string(),
            admitted_at: at,
            admit_signature: Vec::new(),
            accepted_at: Some(at),
            accept_signature: Vec::new(),
            box_node_pubkey: None,
            removed_at: None,
            removed_signature: Vec::new(),
        })
        .unwrap();
    }

    /// Merge one replicated member row. Live rows: active
    /// beats pending and the newest admission wins, and a stale
    /// live row never resurrects a tombstone. Tombstone rows
    /// (`removed`/`withdrawn`) are never written here: they
    /// delegate to [`Self::neighborhood_household_remove_safe`],
    /// the single owner of the tombstone write, its timestamp
    /// precedence, and the cleanup around it. Used by roster
    /// sync. A precedence refusal is a normal merge outcome
    /// (`Ok`), matching this function's historical contract.
    pub fn neighborhood_member_merge(&self, m: &NeighborhoodMember) -> Result<()> {
        if m.status == "removed" || m.status == "withdrawn" {
            return match self.neighborhood_household_remove_safe(m) {
                Ok(_) => Ok(()),
                Err(Error::NeighborhoodStaleTombstone) => Ok(()),
                Err(e) => Err(e),
            };
        }
        if let Some(local) = self.neighborhood_member_get(&m.household_founder_pubkey)? {
            let local_tombstone = local.status == "removed" || local.status == "withdrawn";
            if local_tombstone {
                // Only a newer admission brings a household back. Its
                // own acceptance does not: a removed family can sign
                // a new one at any time.
                if m.admitted_at <= local.removed_at.unwrap_or(0) {
                    return Ok(());
                }
            } else {
                if local.status == "active" && m.status != "active" {
                    return Ok(());
                }
                if m.status != "active" && m.admitted_at <= local.admitted_at {
                    return Ok(());
                }
                if local.status == "active" {
                    // Which box a family lives on is in its newest
                    // acceptance; an older copy must not undo it.
                    if m.accepted_at < local.accepted_at {
                        return Ok(());
                    }
                }
            }
        }
        self.conn.execute(
            "INSERT OR REPLACE INTO neighborhood_members (household_founder_pubkey, neighborhood_founder_pubkey, status, admitted_at, admit_signature, accepted_at, accept_signature, removed_at, removed_signature, box_node_pubkey, family_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            params![&m.household_founder_pubkey[..], &m.neighborhood_founder_pubkey[..], m.status, m.admitted_at as i64, &m.admit_signature[..], m.accepted_at.map(|v| v as i64), &m.accept_signature[..], m.removed_at.map(|v| v as i64), &m.removed_signature[..], m.box_node_pubkey.map(|k| k.to_vec()), &m.family_id[..]],
        )?;
        Ok(())
    }

    /// Single gate for ending one member household on this hood
    /// copy, and the only writer of tombstone
    /// (`removed`/`withdrawn`) member rows. `member` is the
    /// tombstone row to land: the hood household id is
    /// `member.household_founder_pubkey`, and the admission
    /// fields travel with it so a tombstone can land on a copy
    /// that never saw the household live. Callers must verify
    /// the tombstone signature before invoking (the API handler
    /// verifies the signed call; roster sync's parser verifies
    /// replicated rows).
    ///
    /// Timestamp precedence (the one tombstone rule, formerly
    /// duplicated in `neighborhood_member_merge`): against a
    /// live local row the tombstone wins only at or after the
    /// local `admitted_at` — an older tombstone is refused with
    /// [`Error::NeighborhoodStaleTombstone`] and nothing is
    /// written or cleaned up, so a stale snapshot cannot kill a
    /// re-admitted household. Against an already-tombstoned
    /// local row the newer tombstone wins (older keeps the
    /// local fields); either way cleanup still runs. With no
    /// local row the tombstone row is inserted as-is.
    ///
    /// On the success paths: lands the winning tombstone, then
    /// forgets the family's box and closes guest visits.
    /// Idempotent when the row is already
    /// tombstoned. Surfaces store errors; callers match the
    /// typed [`Error`] variants, never message text.
    pub fn neighborhood_household_remove_safe(
        &self,
        member: &NeighborhoodMember,
    ) -> Result<NeighborhoodHouseholdRemovalReport> {
        if member.status != "removed" && member.status != "withdrawn" {
            return Err(Error::NeighborhoodInvalidEndStatus);
        }
        let Some(removed_at) = member.removed_at else {
            return Err(invalid("neighborhood tombstone missing removed_at"));
        };
        let household_id = &member.household_founder_pubkey;
        let mut report = NeighborhoodHouseholdRemovalReport::default();
        let write_tombstone = |store: &Self| -> Result<()> {
            store.conn.execute(
                "INSERT OR REPLACE INTO neighborhood_members (household_founder_pubkey, neighborhood_founder_pubkey, status, admitted_at, admit_signature, accepted_at, accept_signature, removed_at, removed_signature, box_node_pubkey, family_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                params![&member.household_founder_pubkey[..], &member.neighborhood_founder_pubkey[..], member.status, member.admitted_at as i64, &member.admit_signature[..], member.accepted_at.map(|v| v as i64), &member.accept_signature[..], member.removed_at.map(|v| v as i64), &member.removed_signature[..], member.box_node_pubkey.map(|k| k.to_vec()), &member.family_id[..]],
            )?;
            Ok(())
        };
        match self.neighborhood_member_get(household_id)? {
            None => {
                write_tombstone(self)?;
                report.member_tombstoned = true;
            }
            Some(row) if row.status == "pending" || row.status == "active" => {
                if removed_at < row.admitted_at {
                    return Err(Error::NeighborhoodStaleTombstone);
                }
                write_tombstone(self)?;
                report.member_tombstoned = true;
            }
            Some(row) if row.status == "removed" || row.status == "withdrawn" => {
                let local_at = row
                    .removed_at
                    .unwrap_or(row.accepted_at.unwrap_or(row.admitted_at));
                if removed_at >= local_at {
                    write_tombstone(self)?;
                }
            }
            Some(_) => return Err(Error::NeighborhoodHouseholdNotLive),
        }
        self.neighborhood_acceptance_delete(household_id, removed_at)?;
        self.neighborhood_boxes_prune()?;
        self.family_forget(household_id);
        report.visits_closed =
            self.neighborhood_guest_visits_close_for_household(household_id, removed_at, None)?;
        Ok(report)
    }

    /// Delete a still-`pending` admission (decline cleanup:
    /// a declined family leaves nothing in the clan).
    /// Returns whether a row was deleted.
    pub fn neighborhood_member_delete_pending(
        &self,
        household_founder: &[u8; PUBKEY_SIZE],
    ) -> Result<bool> {
        let changed = self.conn.execute(
            "DELETE FROM neighborhood_members WHERE household_founder_pubkey=? AND status='pending'",
            params![&household_founder[..]],
        )?;
        Ok(changed > 0)
    }

    /// Drop one hood mesh peer by node pubkey: its pairing
    /// trust row plus every gossip row recorded for that key.
    /// The single per-peer drop owner (whole-mesh drop below
    /// loops over it; founder-initiated remove unpairs one
    /// peer through it). Returns rows dropped. Surfaces store
    /// errors to the caller.
    pub fn neighborhood_drop_mesh_peer(
        &self,
        node_pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<usize> {
        // Capture the gossip rows for this key BEFORE removing
        // its trust row: fetch_all resolves a row's node_pubkey
        // through the trust map, so after the trust removal the
        // same rows read as keyless and would survive the drop.
        let hostnames: Vec<String> = self
            .gossip_peers_fetch_all()?
            .iter()
            .filter(|p| p.node_pubkey == *node_pubkey)
            .map(|p| p.hostname.clone())
            .collect();
        let mut dropped = 0usize;
        for hostname in &hostnames {
            if self.gossip_peers_remove(hostname)? {
                dropped += 1;
            }
        }
        if self.node_trust_remove(node_pubkey)? {
            dropped += 1;
        }
        Ok(dropped)
    }

    /// Drop every hood mesh peer (pairing trust + gossip row).
    /// Used when this hood copy is purge-due (see
    /// [`Self::hood_purge_due`]: a local household `removed` by
    /// the neighborhood, or the founding household tombstoned
    /// on a non-founder box) so replication stops. A local
    /// self-withdrawal keeps its mesh peers: rejoin approval
    /// still lands by replication.
    pub fn neighborhood_drop_mesh_peers(&self) -> Result<usize> {
        let peers = self.gossip_peers_fetch_all()?;
        let mut dropped = 0usize;
        for peer in &peers {
            if peer.node_pubkey.iter().any(|b| *b != 0) {
                dropped += self.neighborhood_drop_mesh_peer(&peer.node_pubkey)?;
            }
        }
        // Legacy gossip rows with no trusted key are keyed by
        // hostname only; drop those by hostname here.
        for peer in &peers {
            if peer.node_pubkey.iter().all(|b| *b == 0)
                && self.gossip_peers_remove(&peer.hostname)?
            {
                dropped += 1;
            }
        }
        Ok(dropped)
    }

    pub fn neighborhood_member_get(
        &self,
        household_founder: &[u8; PUBKEY_SIZE],
    ) -> Result<Option<NeighborhoodMember>> {
        let mut stmt = self.conn.prepare(
            "SELECT household_founder_pubkey, neighborhood_founder_pubkey, status, admitted_at, admit_signature, accepted_at, accept_signature, removed_at, removed_signature, box_node_pubkey, family_id FROM neighborhood_members WHERE household_founder_pubkey = ?",
        )?;
        let mut rows = stmt.query(params![&household_founder[..]])?;
        match rows.next()? {
            Some(row) => Ok(Some(neighborhood_member_from_row(row)?)),
            None => Ok(None),
        }
    }

    pub fn neighborhood_members_list(&self) -> Result<Vec<NeighborhoodMember>> {
        let mut stmt = self.conn.prepare(
            "SELECT household_founder_pubkey, neighborhood_founder_pubkey, status, admitted_at, admit_signature, accepted_at, accept_signature, removed_at, removed_signature, box_node_pubkey, family_id FROM neighborhood_members ORDER BY household_founder_pubkey ASC",
        )?;
        let rows = stmt.query_map([], neighborhood_member_from_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Whether this hood copy must purge (hood-removal purge):
    /// the one store-owned predicate every retirement caller
    /// reads (router dispatch, remove/withdraw handler tail,
    /// sync replication stop). Purge is due, at the tombstone
    /// time, when every household this box hosts here was `removed`
    /// by the neighborhood, or when the founding household is
    /// tombstoned (`removed`/`withdrawn` — the founder-side
    /// dissolve) and the founder household is not local here.
    /// A household this box hosts that withdrew ITSELF
    /// (`withdrawn`) is never purge-due: the local copy keeps
    /// the neighborhood record flagged withdrawn (the member
    /// row's `withdrawn` status is the flag, written by
    /// [`Self::neighborhood_household_remove_safe`], the same
    /// single tombstone writer) until rejoin approval clears
    /// it through the ordinary admit/accept path.
    pub fn hood_purge_due(
        &self,
        local_household_founders: &[[u8; PUBKEY_SIZE]],
    ) -> Result<Option<u64>> {
        let members = self.neighborhood_members_list()?;
        // Another family on this box may still be in it.
        let local: Vec<_> = members
            .iter()
            .filter(|m| local_household_founders.contains(&m.household_founder_pubkey))
            .collect();
        if !local.is_empty() && local.iter().all(|row| row.status == "removed") {
            return Ok(local.iter().map(|row| row.removed_at.unwrap_or(0)).max());
        }
        if let Some(founder) = self.hood_neighborhood_founder_pubkey_checked()? {
            if !local_household_founders.contains(&founder) {
                if let Some(row) =
                    members.iter().find(|m| m.household_founder_pubkey == founder)
                {
                    if row.status == "removed" || row.status == "withdrawn" {
                        return Ok(Some(row.removed_at.unwrap_or(0)));
                    }
                }
            }
        }
        Ok(None)
    }

    /// Whether `pubkey` founds a household whose member row on
    /// this hood copy is `withdrawn` (self-withdrawal flag).
    /// The withdrawn-founder read exemption in request auth
    /// reads through here; every other gate treats the
    /// household as not-a-member.
    pub fn hood_withdrawn_household_founder(
        &self,
        pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<bool> {
        Ok(matches!(
            self.neighborhood_member_get(pubkey)?,
            Some(row) if row.status == "withdrawn"
        ))
    }

    /// The neighborhood (clan) founder member key for this hood
    /// dataset: the founder of [`Self::clan_config_get`] when the
    /// stored blob parses as a full `ClanConfig` (the single
    /// Store-owned parse — a partial blob is unfounded here
    /// exactly as it is for the handlers), else the shared
    /// `neighborhood_founder_pubkey` on `active` member rows
    /// (replication stage before clan lands). Hood authority
    /// never comes from a hood `users` row: hood datasets hold
    /// no home-style users (CB-1), so
    /// this resolver reads only the clan config and member rows.
    pub fn hood_neighborhood_founder_pubkey(&self) -> Option<[u8; PUBKEY_SIZE]> {
        self.hood_neighborhood_founder_pubkey_checked().ok().flatten()
    }

    /// Checked form of [`Self::hood_neighborhood_founder_pubkey`]:
    /// the one founder-resolver body. A storage failure on the
    /// clan-config or member-rows read propagates as `Err` here
    /// (CS-4 taxonomy for touched membership reads such as
    /// `hood_member_role`); the `Option` facade above keeps the
    /// founding/discovery callers' unfounded-is-`None` contract.
    /// The clan source still reads through the single parse
    /// ([`ClanConfig::from_json_str`]): absent or malformed blob
    /// attests nothing from the config source and the member-rows
    /// fallback applies, exactly as in the facade.
    pub(crate) fn hood_neighborhood_founder_pubkey_checked(
        &self,
    ) -> Result<Option<[u8; PUBKEY_SIZE]>> {
        if let Some(raw) = self.clan_config_raw_get()? {
            if let Some(config) = ClanConfig::from_json_str(&raw) {
                return Ok(Some(config.neighborhood_founder_pubkey));
            }
        }
        let members = self.neighborhood_members_list()?;
        let mut neighborhood_founder: Option<[u8; PUBKEY_SIZE]> = None;
        for row in &members {
            if row.status != "active" {
                continue;
            }
            neighborhood_founder = Some(row.neighborhood_founder_pubkey);
        }
        Ok(neighborhood_founder)
    }

    /// Whether `pubkey` may use this neighborhood: see
    /// [`Self::hood_member_role`].
    pub fn hood_family_member_authorized(
        &self,
        pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<bool> {
        Ok(self.hood_member_role(pubkey)?.is_some())
    }

    /// The role `pubkey` holds here through their family, or `None` when
    /// they live in no member family. A member family's founder and the
    /// neighborhood's founder are known by the reference itself; anyone
    /// else has the role their own family gives them, as it said when last
    /// asked (`crate::neighborhood::people`). There are no hood users: the
    /// `users` table is never read.
    pub fn hood_member_role(
        &self,
        pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<Option<HouseholdMemberRole>> {
        match self.neighborhood_member_get(pubkey)?.map(|row| row.status).as_deref() {
            Some("active") => return Ok(Some(HouseholdMemberRole::Founder)),
            // Ended for the whole family, the neighborhood's founder too.
            Some("removed" | "withdrawn") => return Ok(None),
            _ => {}
        }
        if self.hood_neighborhood_founder_pubkey_checked()? == Some(*pubkey) {
            return Ok(Some(HouseholdMemberRole::Founder));
        }
        let roles: Vec<_> = self
            .families_of(pubkey)?
            .iter()
            .filter_map(|family| self.role_in_family(family, pubkey))
            .collect();
        Ok(roles.iter().find(|role| role.is_admin()).or(roles.first()).copied())
    }

    /// Household founder for `member` on this hood dataset. Returns `None`
    /// when they live in no `active` household here.
    pub fn hood_household_founder_for_member(
        &self,
        member: &[u8; PUBKEY_SIZE],
    ) -> Result<Option<[u8; PUBKEY_SIZE]>> {
        Ok(self.families_of(member)?.first().copied())
    }

    /// Whether this dataset holds at least one `active` hood
    /// member family (a family with a home here).
    pub fn has_active_hood_families(&self) -> Result<bool> {
        Ok(self
            .neighborhood_members_list()?
            .iter()
            .any(|r| r.status == "active"))
    }

    /// Certificate-based device trust for `member` on this dataset. In a
    /// neighborhood the devices are the ones their family names.
    pub fn device_trusted_for_member(
        &self,
        member_pubkey: &[u8; PUBKEY_SIZE],
        device_pubkey: &[u8; PUBKEY_SIZE],
        now: u64,
    ) -> Result<bool> {
        self.device_is_trusted(member_pubkey, device_pubkey, now)
    }

    /// Single feature-ingest actor gate for this dataset:
    /// membership per [`Self::dataset_kind`] plus enrolled,
    /// trusted device on this store's `devices` table.
    pub fn check_actor(
        &self,
        member_pubkey: &[u8; PUBKEY_SIZE],
        device_pubkey: &[u8; PUBKEY_SIZE],
        now: u64,
    ) -> Result<()> {
        if !self.membership().is_member_or_guest(member_pubkey, now)? {
            return Err(Error::InvalidArgument(format!(
                "member={} is not registered",
                hex_encode_pubkey(member_pubkey)
            )));
        }
        if !self.device_is_trusted(member_pubkey, device_pubkey, now)? {
            return Err(Error::InvalidArgument(format!(
                "member={} device={}",
                hex_encode_pubkey(member_pubkey),
                hex_encode_pubkey(device_pubkey),
            )));
        }
        Ok(())
    }

    /// Resolve the member a device-signed record belongs to, for a
    /// record that arrives with no caller to bind (one another box
    /// passes on). `Ok(Some(member))` when a device binding this box
    /// knows of maps the device to a member and [`Self::check_actor`]
    /// passes for that pair.
    /// `Ok(None)` when this box holds no binding for the device at
    /// all; the caller decides what that means for its dataset.
    /// `Err` when a binding is held but the actor gate refuses it
    /// (member not on this dataset, or device not trusted): a held
    /// binding that fails the gate is a refusal, never a fallback.
    pub fn actor_member_for_device(
        &self,
        device_pubkey: &[u8; PUBKEY_SIZE],
        now: u64,
    ) -> Result<Option<[u8; PUBKEY_SIZE]>> {
        let Some(member) = self.member_for_device_pubkey(device_pubkey)? else {
            return Ok(None);
        };
        self.check_actor(&member, device_pubkey, now)?;
        Ok(Some(member))
    }

    /// Member-only half of [`Self::check_actor`] (e.g. call peer
    /// that is named without a device on the record).
    pub fn check_actor_member(&self, member_pubkey: &[u8; PUBKEY_SIZE]) -> Result<()> {
        let now = now_epoch();
        if !self.membership().is_member_or_guest(member_pubkey, now)? {
            return Err(Error::InvalidArgument(format!(
                "member={} is not registered",
                hex_encode_pubkey(member_pubkey)
            )));
        }
        Ok(())
    }

    /// Raw stored clan-config blob (`household_config` key
    /// `clan_config` on the neighborhood dataset), if present.
    /// Private: the only reader is [`Self::clan_config_get`], so no
    /// caller outside Store parses or forwards the raw blob.
    fn clan_config_raw_get(&self) -> Result<Option<String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT value FROM household_config WHERE key = 'clan_config'")?;
        let mut rows = stmt.query(params![])?;
        match rows.next()? {
            Some(row) => Ok(Some(row.get(0)?)),
            None => Ok(None),
        }
    }

    /// Parsed clan config via the single Store-owned parse
    /// ([`ClanConfig::from_json_value`]), or `None` when this
    /// dataset is unfounded or the stored blob is not a full
    /// valid `ClanConfig`. Handlers and founder resolution read
    /// only through here — no second clan parse exists.
    pub fn clan_config_get(&self) -> Option<ClanConfig> {
        let raw = self.clan_config_raw_get().ok().flatten()?;
        ClanConfig::from_json_str(&raw)
    }

    /// Persist `config` — the sole writer of the `clan_config`
    /// row. The stored blob is `config.to_json_value()` serialized
    /// here, so what is stored is exactly the typed record (no
    /// caller-supplied raw string, no second format). Signature
    /// verification is the ingest gates' job (see
    /// [`ClanConfig::signature_valid`]), as for the sibling typed
    /// setters.
    pub fn clan_config_set(&self, config: &ClanConfig) -> Result<()> {
        let raw = config.to_json_value().to_string();
        self.conn.execute(
            "INSERT INTO household_config (key, value, updated_by, updated_at) VALUES ('clan_config', ?, ?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_by = excluded.updated_by, updated_at = excluded.updated_at",
            params![
                raw,
                &config.neighborhood_founder_pubkey[..],
                config.founded_at as i64
            ],
        )?;
        Ok(())
    }

    /// Remove the `clan_config` row (founding rollback of a failed
    /// founding in an already-served dataset). The sole deleter of
    /// the record; callers must not SQL-delete the key themselves.
    pub fn clan_config_clear(&self) -> Result<()> {
        self.conn.execute(
            "DELETE FROM household_config WHERE key = 'clan_config'",
            [],
        )?;
        Ok(())
    }

    /// Which neighborhood this family joined here, until the
    /// neighborhood's own record arrives by sync. Never replicated.
    pub fn neighborhood_join_get(&self) -> Result<Option<NeighborhoodIdentity>> {
        let mut stmt = self
            .conn
            .prepare("SELECT value FROM household_config WHERE key = 'neighborhood_join'")?;
        let mut rows = stmt.query([])?;
        let Some(row) = rows.next()? else {
            return Ok(None);
        };
        let raw: String = row.get(0)?;
        NeighborhoodIdentity::from_json_str(&raw)
            .map(Some)
            .ok_or_else(|| invalid("stored neighborhood_join is not readable"))
    }

    pub fn neighborhood_join_set(&self, joined: &NeighborhoodIdentity, now: u64) -> Result<()> {
        self.conn.execute(
            "INSERT INTO household_config (key, value, updated_by, updated_at) VALUES ('neighborhood_join', ?, ?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_by = excluded.updated_by, updated_at = excluded.updated_at",
            params![joined.to_json(), &joined.founder_pubkey[..], now as i64],
        )?;
        Ok(())
    }

    pub fn neighborhood_join_clear(&self) -> Result<()> {
        self.conn
            .execute("DELETE FROM household_config WHERE key = 'neighborhood_join'", [])?;
        Ok(())
    }

    /// The neighborhood this dataset holds: by its founding record, or
    /// by what this family joined while that record is on its way.
    /// `None` when nothing has claimed the dataset.
    pub fn neighborhood_identity(&self) -> Result<Option<NeighborhoodIdentity>> {
        if let Some(clan) = self.clan_config_get() {
            return Ok(Some(clan.identity()));
        }
        self.neighborhood_join_get()
    }

    /// Whether this dataset may become some neighborhood's. One made
    /// before neighborhoods had ids is nobody's now, but its families are
    /// still in it.
    pub fn neighborhood_unclaimed(&self) -> Result<bool> {
        Ok(self.neighborhood_identity()?.is_none() && self.neighborhood_members_list()?.is_empty())
    }

    /// Undo a partial founding in this neighborhood dataset:
    /// delete the clan config and `founder`'s member row,
    /// leaving the dataset unfounded
    /// again. The single writer for unfound rollback — a
    /// failed founding must not leave a half-founded dataset
    /// behind. Each delete is an independent compensation:
    /// every one is attempted even when an earlier one fails
    /// (the failure that aborted founding may itself be a
    /// broken table, and abandoning the remaining undo would
    /// keep the half-founded artifact that did write), and
    /// the first error is surfaced to the caller — never
    /// discarded.
    pub fn neighborhood_rollback_unfounded(
        &self,
        founder: &[u8; PUBKEY_SIZE],
    ) -> Result<()> {
        let mut failure: Option<Error> = None;
        macro_rules! attempt {
            ($result:expr) => {
                if let Err(e) = $result {
                    if failure.is_none() {
                        failure = Some(e.into());
                    }
                }
            };
        }
        attempt!(self.clan_config_clear());
        attempt!(self.conn.execute(
            "DELETE FROM neighborhood_members WHERE household_founder_pubkey = ?1",
            params![&founder[..]],
        ));
        self.family_forget(founder);
        attempt!(self.conn.execute("DELETE FROM neighborhood_boxes", []));
        match failure {
            None => Ok(()),
            Some(e) => Err(e),
        }
    }
}

fn neighborhood_member_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<NeighborhoodMember> {
    let household_blob: Vec<u8> = row.get(0)?;
    let neighborhood_blob: Vec<u8> = row.get(1)?;
    let accepted: Option<i64> = row.get(5)?;
    let removed: Option<i64> = row.get(7)?;
    let node: Option<Vec<u8>> = row.get(9)?;
    Ok(NeighborhoodMember {
        household_founder_pubkey: blob_to_array(&household_blob),
        family_id: blob_to_array(&row.get::<_, Vec<u8>>(10)?),
        neighborhood_founder_pubkey: blob_to_array(&neighborhood_blob),
        status: row.get(2)?,
        admitted_at: row.get::<_, i64>(3)? as u64,
        admit_signature: row.get(4)?,
        accepted_at: accepted.map(|v| v as u64),
        accept_signature: row.get(6)?,
        removed_at: removed.map(|v| v as u64),
        removed_signature: row.get(8)?,
        box_node_pubkey: node.map(|k| blob_to_array(&k)),
    })
}
