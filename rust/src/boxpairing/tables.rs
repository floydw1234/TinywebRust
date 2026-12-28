//! Boxes that asked to pair, and the answer each got.

use rusqlite::params;

use crate::store::{blob_to_array, invalid, PUBKEY_SIZE, Result, Store};

/// One row of the `box_pair_requests` table: a box waiting for
/// parent approval to join the household mesh (`POST
/// /sync/pair/request` through approval or denial).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoxPairRequest {
    pub id: i64,
    pub node_pubkey: [u8; PUBKEY_SIZE],
    pub address: String,
    pub gossip_port: u16,
    pub api_port: u16,
    /// Requesting box's TLS certificate pin from `POST /sync/pair/request`.
    pub tls_cert_sha256: Option<String>,
    /// `pending`, `approved`, or `denied`.
    pub status: String,
    pub requested_at: u64,
    pub resolved_at: Option<u64>,
}

/// A family's box, as the other one will reach it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FamilyBox {
    pub node_pubkey: [u8; PUBKEY_SIZE],
    pub address: String,
    pub api_port: u16,
    pub tls_cert_sha256: Option<String>,
}

/// What a box paired for a family has in the old `gossip_port` column:
/// boxes stopped listening for gossip when UDP gossip was removed, so
/// a family's box says no such port.
const NO_GOSSIP_PORT: u16 = 0;

/// How long a new box's request waits for an answer.
const PAIR_REQUEST_WAITS: u64 = 7 * 24 * 60 * 60;
/// Boxes waiting to be paired at once.
const MAX_WAITING_PAIR_REQUESTS: i64 = 50;

impl Store {
    /// Open or refresh a pending box-pair request for `node_pubkey`.
    /// A duplicate from the same key while `pending` updates
    /// address/ports and `requested_at`. After `denied`, a new
    /// request reopens as `pending`. An already `approved` row is
    /// left unchanged (the same `id` is returned).
    pub fn box_pair_upsert_request(
        &self,
        node_pubkey: &[u8; PUBKEY_SIZE],
        address: &str,
        gossip_port: u16,
        api_port: u16,
        tls_cert_sha256: Option<&str>,
        now: u64,
    ) -> Result<i64> {
        if address.is_empty() {
            return Err(invalid("box pair address is empty"));
        }
        if let Some(pin) = tls_cert_sha256 {
            if !crate::tls::is_tls_pin_hex(pin) {
                return Err(invalid("tls_cert_sha256 is not valid hex"));
            }
        }
        if let Some(existing) = self.box_pair_get_by_pubkey(node_pubkey)? {
            if existing.status == "approved" {
                return Ok(existing.id);
            }
            let status = "pending";
            let resolved_at: Option<i64> = None;
            self.conn.execute(
                "UPDATE box_pair_requests SET address = ?, gossip_port = ?, api_port = ?, tls_cert_sha256 = COALESCE(?, tls_cert_sha256), status = ?, requested_at = ?, resolved_at = ? WHERE node_pubkey = ?",
                params![
                    address,
                    gossip_port as i64,
                    api_port as i64,
                    tls_cert_sha256,
                    status,
                    now as i64,
                    resolved_at,
                    &node_pubkey[..],
                ],
            )?;
            return Ok(existing.id);
        }
        // Anyone may ask, so what nobody answered does not pile up.
        self.conn.execute(
            "DELETE FROM box_pair_requests WHERE status = 'pending' AND requested_at <= ?",
            params![now.saturating_sub(PAIR_REQUEST_WAITS) as i64],
        )?;
        let waiting: i64 = self.conn.query_row(
            "SELECT count(*) FROM box_pair_requests WHERE status = 'pending'",
            [],
            |row| row.get(0),
        )?;
        if waiting >= MAX_WAITING_PAIR_REQUESTS {
            return Err(invalid("too many boxes are waiting to be paired"));
        }
        self.conn.execute(
            "INSERT INTO box_pair_requests (node_pubkey, address, gossip_port, api_port, tls_cert_sha256, status, requested_at, resolved_at) VALUES (?, ?, ?, ?, ?, 'pending', ?, NULL)",
            params![
                &node_pubkey[..],
                address,
                gossip_port as i64,
                api_port as i64,
                tls_cert_sha256,
                now as i64,
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn box_pair_get_by_id(&self, id: i64) -> Result<Option<BoxPairRequest>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, node_pubkey, address, gossip_port, api_port, tls_cert_sha256, status, requested_at, resolved_at FROM box_pair_requests WHERE id = ?",
        )?;
        let mut rows = stmt.query(params![id])?;
        match rows.next()? {
            Some(row) => Ok(Some(box_pair_from_row(row)?)),
            None => Ok(None),
        }
    }

    pub fn box_pair_get_by_pubkey(
        &self,
        node_pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<Option<BoxPairRequest>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, node_pubkey, address, gossip_port, api_port, tls_cert_sha256, status, requested_at, resolved_at FROM box_pair_requests WHERE node_pubkey = ?",
        )?;
        let mut rows = stmt.query(params![&node_pubkey[..]])?;
        match rows.next()? {
            Some(row) => Ok(Some(box_pair_from_row(row)?)),
            None => Ok(None),
        }
    }

    /// Mark a pending request approved and enroll the peer in
    /// `node_trust` and `gossip_peers`. Returns `false` when no
    /// matching pending row exists.
    pub fn box_pair_approve(&self, id: i64, now: u64) -> Result<bool> {
        let Some(req) = self.box_pair_get_by_id(id)? else {
            return Ok(false);
        };
        if req.status != "pending" {
            return Ok(false);
        }
        self.conn.execute_batch("BEGIN IMMEDIATE")?;
        let changed = self.conn.execute(
            "UPDATE box_pair_requests SET status = 'approved', resolved_at = ? WHERE id = ? AND status = 'pending'",
            params![now as i64, id],
        )?;
        if changed == 0 {
            let _ = self.conn.execute_batch("ROLLBACK");
            return Ok(false);
        }
        self.conn.execute(
            "INSERT INTO node_trust (node_pubkey, hostname, trusted_at, source) VALUES (?, ?, ?, ?) ON CONFLICT(node_pubkey) DO UPDATE SET hostname=COALESCE(excluded.hostname, node_trust.hostname), source=excluded.source",
            params![
                &req.node_pubkey[..],
                req.address.as_str(),
                now as i64,
                "pairing",
            ],
        )?;
        self.conn.execute(
            "INSERT INTO gossip_peers (hostname, gossip_port, api_port, node_pubkey, first_seen, last_seen, tags) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(hostname) DO UPDATE SET gossip_port=excluded.gossip_port, api_port=CASE WHEN excluded.api_port != 0 THEN excluded.api_port ELSE gossip_peers.api_port END, node_pubkey=excluded.node_pubkey, last_seen=excluded.last_seen, tags=excluded.tags",
            params![
                req.address.as_str(),
                req.gossip_port as i64,
                req.api_port as i64,
                &req.node_pubkey[..],
                now as i64,
                now as i64,
                None::<&str>,
            ],
        )?;
        if let Some(pin) = &req.tls_cert_sha256 {
            self.conn.execute(
                "UPDATE gossip_peers SET tls_cert_sha256 = ? WHERE hostname = ?",
                params![pin, req.address.as_str()],
            )?;
        }
        self.conn.execute_batch("COMMIT")?;
        Ok(true)
    }

    /// Pair the box a family joined with, on the strength of both
    /// founders' signatures (William, Dec 20, 2026): accepting the
    /// invite is the approval, in this neighborhood's dataset only.
    /// The box is remembered as `household_founder`'s, so removing the
    /// family drops it; it replaces any earlier box of theirs.
    pub fn box_pair_for_family(
        &self,
        household_founder: &[u8; PUBKEY_SIZE],
        joining: &FamilyBox,
        now: u64,
    ) -> Result<()> {
        self.box_pair_drop_family(household_founder, now)?;
        self.neighborhood_drop_mesh_peer(&joining.node_pubkey)?;
        self.conn.execute(
            "UPDATE box_pair_requests SET status = 'pending', tls_cert_sha256 = NULL WHERE node_pubkey = ?",
            params![&joining.node_pubkey[..]],
        )?;
        let id = self.box_pair_upsert_request(
            &joining.node_pubkey,
            &joining.address,
            NO_GOSSIP_PORT,
            joining.api_port,
            joining.tls_cert_sha256.as_deref(),
            now,
        )?;
        if !self.box_pair_approve(id, now)? {
            return Err(invalid("the joining box could not be paired"));
        }
        self.conn.execute(
            "UPDATE box_pair_requests SET household_founder_pubkey = ? WHERE id = ?",
            params![&household_founder[..], id],
        )?;
        Ok(())
    }

    /// Keep the pairing with a family's box when it moved. Returns whether
    /// it changed. Peers are kept by hostname, so an address another box
    /// already answers at is left alone: moving there would push it out.
    pub fn box_pair_follow(&self, moved: &FamilyBox, now: u64) -> Result<bool> {
        let household: Option<Vec<u8>> = match self.conn.query_row(
            "SELECT household_founder_pubkey FROM box_pair_requests WHERE node_pubkey = ? AND status = 'approved'",
            params![&moved.node_pubkey[..]],
            |row| row.get(0),
        ) {
            Ok(household) => household,
            Err(rusqlite::Error::QueryReturnedNoRows) => None,
            Err(e) => return Err(e.into()),
        };
        let (Some(household), Some(paired)) = (household, self.box_pair_get_by_pubkey(&moved.node_pubkey)?) else {
            return Ok(false);
        };
        let same_place = paired.address == moved.address && paired.api_port == moved.api_port;
        // A box that gives no certificate for the place it is paired at is
        // behind a proxy there; the one it was paired with still holds.
        let same_pin = moved.tls_cert_sha256.is_none() || moved.tls_cert_sha256 == paired.tls_cert_sha256;
        if same_place && same_pin {
            return Ok(false);
        }
        let taken = self
            .gossip_peers_fetch_all()?
            .iter()
            .any(|p| p.hostname == moved.address && p.node_pubkey != moved.node_pubkey);
        if taken {
            eprintln!("box pair: {} is another box's address here; not following", moved.address);
            return Ok(false);
        }
        let mut moved = moved.clone();
        if same_place && moved.tls_cert_sha256.is_none() {
            moved.tls_cert_sha256 = paired.tls_cert_sha256;
        }
        self.box_pair_for_family(&blob_to_array(&household), &moved, now)?;
        Ok(true)
    }

    /// The box `household_founder`'s family joined with, while paired.
    pub fn box_pair_of_family(
        &self,
        household_founder: &[u8; PUBKEY_SIZE],
    ) -> Result<Option<BoxPairRequest>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, node_pubkey, address, gossip_port, api_port, tls_cert_sha256, status, requested_at, resolved_at FROM box_pair_requests WHERE household_founder_pubkey = ? AND status = 'approved'",
        )?;
        let mut rows = stmt.query(params![&household_founder[..]])?;
        match rows.next()? {
            Some(row) => Ok(Some(box_pair_from_row(row)?)),
            None => Ok(None),
        }
    }

    /// Stop trusting the box a family joined with. Returns it.
    pub fn box_pair_drop_family(
        &self,
        household_founder: &[u8; PUBKEY_SIZE],
        now: u64,
    ) -> Result<Option<BoxPairRequest>> {
        let Some(paired) = self.box_pair_of_family(household_founder)? else {
            return Ok(None);
        };
        self.neighborhood_drop_mesh_peer(&paired.node_pubkey)?;
        self.conn.execute(
            "UPDATE box_pair_requests SET status = 'denied', resolved_at = ?, household_founder_pubkey = NULL WHERE id = ?",
            params![now as i64, paired.id],
        )?;
        Ok(Some(paired))
    }

    /// Mark a pending request denied. Returns `false` when no
    /// matching pending row exists.
    pub fn box_pair_deny(&self, id: i64, now: u64) -> Result<bool> {
        let changed = self.conn.execute(
            "UPDATE box_pair_requests SET status = 'denied', resolved_at = ? WHERE id = ? AND status = 'pending'",
            params![now as i64, id],
        )?;
        Ok(changed > 0)
    }
}

fn box_pair_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<BoxPairRequest> {
    let node_blob: Vec<u8> = row.get(1)?;
    let resolved: Option<i64> = row.get(8)?;
    let pin: Option<String> = row.get(5)?;
    Ok(BoxPairRequest {
        id: row.get(0)?,
        node_pubkey: blob_to_array(&node_blob),
        address: row.get(2)?,
        gossip_port: row.get::<_, i64>(3)? as u16,
        api_port: row.get::<_, i64>(4)? as u16,
        tls_cert_sha256: pin.filter(|p| !p.is_empty()),
        status: row.get(6)?,
        requested_at: row.get::<_, i64>(7)? as u64,
        resolved_at: resolved.map(|v| v as u64),
    })
}
