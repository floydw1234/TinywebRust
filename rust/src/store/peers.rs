//! Other boxes: where they are, and which are trusted.

use rusqlite::params;

use crate::store::{invalid, now_epoch, PUBKEY_SIZE, Result, Store};

/// C `GossipPeerInfo` (`gossip_peers.h`). The address-book row;
/// `node_pubkey` is display-only and is filled from the
/// `node_trust` table (see [`NodeTrustEntry`]), never stored in
/// `gossip_peers` anymore (DESIGN.md §10).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GossipPeerInfo {
    pub hostname: String,
    pub gossip_port: u16,
    pub api_port: u16,
    pub node_pubkey: [u8; PUBKEY_SIZE],
    pub first_seen: u64,
    pub last_seen: u64,
    pub tags: String,
    /// SHA-256 fingerprint (hex) of this peer box's HTTPS certificate,
    /// learned at pairing or bootstrap. Empty when not yet known.
    pub tls_cert_sha256: String,
}

/// One row of the `node_trust` table: a node/member public key
/// whose gossip this node accepts (the ingest whitelist).
/// Trust lives apart from the `gossip_peers` address book
/// (DESIGN.md §10): discovery/bootstrap write addresses only and
/// can never modify trust; trust rows are written only by
/// explicit trust operations (enrollment, seeding).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeTrustEntry {
    pub node_pubkey: [u8; PUBKEY_SIZE],
    /// Address hint recorded when trust was granted (may be
    /// empty when the grant was not tied to an address).
    pub hostname: String,
    /// Epoch seconds when trust was first granted.
    pub trusted_at: u64,
    /// How trust was granted (`enrollment`, `seed`, `migrated`,
    /// ...), free-form.
    pub source: String,
}

/// One row of the C `nodes` table (`nodes_get_by_id` out-params).
/// Nullable text columns surface as empty strings, as in C.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeRecord {
    pub node_id: String,
    pub node_name: String,
    pub hostname: String,
    pub gossip_port: u16,
    pub api_port: u16,
    pub discovery_mode: String,
    pub hostname_prefix: String,
    pub dns_domain: String,
}

/// `SQL_INSERT_OR_UPDATE_NODE` (`schema.c`).
pub const SQL_INSERT_OR_UPDATE_NODE: &str = "INSERT INTO nodes (node_id, node_name, hostname, gossip_port, api_port, discovery_mode, hostname_prefix, dns_domain, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, strftime('%s','now')) ON CONFLICT(node_id) DO UPDATE SET node_name=excluded.node_name, hostname=excluded.hostname, gossip_port=excluded.gossip_port, api_port=excluded.api_port, discovery_mode=excluded.discovery_mode, hostname_prefix=excluded.hostname_prefix, dns_domain=excluded.dns_domain, updated_at=strftime('%s','now');";

/// `SQL_SELECT_NODE_BY_ID` (`schema.c`).
pub const SQL_SELECT_NODE_BY_ID: &str = "SELECT node_id, node_name, hostname, gossip_port, api_port, discovery_mode, hostname_prefix, dns_domain FROM nodes WHERE node_id = ?;";

impl Store {
    /// `nodes_insert_or_update`. `None` prefix/domain bind as the
    /// empty string, exactly as the C code does.
    pub fn nodes_insert_or_update(&self, node: &NodeRecord) -> Result<()> {
        self.conn.execute(
            SQL_INSERT_OR_UPDATE_NODE,
            params![
                node.node_id,
                node.node_name,
                node.hostname,
                node.gossip_port as i64,
                node.api_port as i64,
                node.discovery_mode,
                node.hostname_prefix.as_str(),
                node.dns_domain.as_str(),
            ],
        )?;
        Ok(())
    }

    /// `nodes_get_by_id`: `Ok(None)` is C's "not found" (return 1).
    pub fn nodes_get_by_id(&self, node_id: &str) -> Result<Option<NodeRecord>> {
        let mut stmt = self.conn.prepare(SQL_SELECT_NODE_BY_ID)?;
        let mut rows = stmt.query(params![node_id])?;
        match rows.next()? {
            Some(row) => Ok(Some(NodeRecord {
                node_id: row.get(0)?,
                node_name: row.get(1)?,
                hostname: row.get(2)?,
                gossip_port: row.get::<_, i64>(3)? as u16,
                api_port: row.get::<_, i64>(4)? as u16,
                discovery_mode: row.get(5)?,
                hostname_prefix: row.get::<_, Option<String>>(6)?.unwrap_or_default(),
                dns_domain: row.get::<_, Option<String>>(7)?.unwrap_or_default(),
            })),
            None => Ok(None),
        }
    }

    /// Stored TLS certificate pin for a gossip peer, if any.
    pub fn gossip_peers_tls_pin_get(&self, hostname: &str) -> Result<Option<String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT tls_cert_sha256 FROM gossip_peers WHERE hostname = ?")?;
        let mut rows = stmt.query(params![hostname])?;
        match rows.next()? {
            Some(row) => {
                let pin: Option<String> = row.get(0)?;
                Ok(pin.filter(|p| !p.is_empty() && crate::tls::is_tls_pin_hex(p)))
            }
            None => Ok(None),
        }
    }

    /// Persist the peer box TLS pin for `hostname` (pairing or bootstrap).
    pub fn gossip_peers_tls_pin_set(&self, hostname: &str, tls_cert_sha256: &str) -> Result<()> {
        if hostname.is_empty() {
            return Err(invalid("hostname is empty"));
        }
        if !crate::tls::is_tls_pin_hex(tls_cert_sha256) {
            return Err(invalid("tls_cert_sha256 is not valid hex"));
        }
        let changed = self.conn.execute(
            "UPDATE gossip_peers SET tls_cert_sha256 = ? WHERE hostname = ?",
            params![tls_cert_sha256, hostname],
        )?;
        if changed == 0 {
            return Err(invalid("unknown gossip peer hostname"));
        }
        Ok(())
    }

    /// `gossip_peers_add_or_update`: address-book write ONLY.
    /// On hostname conflict the ports, `last_seen` and tags are
    /// replaced; `first_seen` is preserved. This never touches
    /// trust (`node_trust`) or the legacy `node_pubkey` column,
    /// so discovery/bootstrap persistence can never erase a
    /// trusted key (DESIGN.md §10). Empty tags bind as NULL.
    pub fn gossip_peers_add_or_update(
        &self,
        hostname: &str,
        gossip_port: u16,
        api_port: u16,
        tags: Option<&str>,
    ) -> Result<()> {
        if hostname.is_empty() {
            return Err(invalid("hostname is empty"));
        }
        let now = now_epoch() as i64;
        let tags: Option<&str> = tags.filter(|t| !t.is_empty());
        self.conn.execute(
            "INSERT INTO gossip_peers (hostname, gossip_port, api_port, first_seen, last_seen, tags) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(hostname) DO UPDATE SET gossip_port=excluded.gossip_port, api_port=CASE WHEN excluded.api_port != 0 THEN excluded.api_port ELSE gossip_peers.api_port END, last_seen=excluded.last_seen, tags=excluded.tags",
            params![
                hostname,
                gossip_port as i64,
                api_port as i64,
                now,
                now,
                tags,
            ],
        )?;
        Ok(())
    }

    /// `gossip_peers_touch`: bump `last_seen`; insert a placeholder
    /// row with zero ports when the hostname is unknown.
    pub fn gossip_peers_touch(&self, hostname: &str) -> Result<()> {
        if hostname.is_empty() {
            return Err(invalid("hostname is empty"));
        }
        let changed = self.conn.execute(
            "UPDATE gossip_peers SET last_seen = ? WHERE hostname = ?",
            params![now_epoch() as i64, hostname],
        )?;
        if changed == 0 {
            self.gossip_peers_add_or_update(hostname, 0, 0, None)?;
        }
        Ok(())
    }

    /// `gossip_peers_fetch_all`, ordered by hostname. The
    /// `node_pubkey` of each row is display-only: it is the
    /// trusted key recorded for that hostname in `node_trust`
    /// (falling back to the legacy column for rows migrated
    /// data has not covered), or all-zero when the peer is not
    /// trusted.
    pub fn gossip_peers_fetch_all(&self) -> Result<Vec<GossipPeerInfo>> {
        let mut stmt = self.conn.prepare(
            "SELECT hostname, gossip_port, api_port, COALESCE((SELECT node_pubkey FROM node_trust WHERE node_trust.hostname = gossip_peers.hostname ORDER BY trusted_at ASC LIMIT 1), node_pubkey), first_seen, last_seen, COALESCE(tags, ''), COALESCE(tls_cert_sha256, '') FROM gossip_peers ORDER BY hostname",
        )?;
        let rows = stmt.query_map(params![], peer_from_row)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Grant trust to a node/member public key (the ingest
    /// whitelist). This is the ONLY write path for trust:
    /// enrollment and explicit seeding call it; discovery and
    /// other address-book writes never do (DESIGN.md §10).
    /// Re-granting an already-trusted key refreshes its
    /// hostname hint and source but keeps the original
    /// `trusted_at`.
    pub fn node_trust_add(
        &self,
        node_pubkey: &[u8; PUBKEY_SIZE],
        hostname: Option<&str>,
        source: &str,
    ) -> Result<()> {
        let hostname: Option<&str> = hostname.filter(|h| !h.is_empty());
        self.conn.execute(
            "INSERT INTO node_trust (node_pubkey, hostname, trusted_at, source) VALUES (?, ?, ?, ?) ON CONFLICT(node_pubkey) DO UPDATE SET hostname=COALESCE(excluded.hostname, node_trust.hostname), source=excluded.source",
            params![&node_pubkey[..], hostname, now_epoch() as i64, source],
        )?;
        Ok(())
    }

    /// Fixed source tagged on trust rows imported via roster merge.
    /// The wire `source` is never honoured, so a peer cannot spoof
    /// `"pairing"`. Roster-imported trust must never satisfy node auth.
    pub const ROSTER_TRUST_SOURCE: &'static str = "roster";

    /// Pairing-grade trust: granted locally by pairing approval,
    /// explicit seeding, or legacy migration — never by roster import
    /// or enrollment. Node-auth (box-to-box) requires this grade.
    pub fn node_trust_is_pairing_trusted(
        &self,
        node_pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<bool> {
        let Some(entry) = self.node_trust_get(node_pubkey)? else {
            return Ok(false);
        };
        Ok(matches!(entry.source.as_str(), "pairing" | "seed" | "migrated"))
    }

    /// Whether `node_pubkey` is currently trusted.
    pub fn node_trust_is_trusted(&self, node_pubkey: &[u8; PUBKEY_SIZE]) -> Result<bool> {
        let mut stmt = self
            .conn
            .prepare("SELECT 1 FROM node_trust WHERE node_pubkey = ?")?;
        let mut rows = stmt.query(params![&node_pubkey[..]])?;
        Ok(rows.next()?.is_some())
    }

    /// Whether gossip ingest may store or forward a record signed
    /// by `sender_pubkey`. Mirrors the roster / sender-trust view
    /// sync uses before device-keyed records are accepted: a
    /// member of this dataset, an active enrolled device, a
    /// roster-merged sender-trust key, or a paired peer *box* node
    /// with explicit (non-migrated) trust. Rows that exist only
    /// because legacy `gossip_peers.node_pubkey` was migrated into
    /// `node_trust` do not authorize ingest.
    pub fn gossip_ingest_sender_is_authorized(
        &self,
        sender_pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<bool> {
        if self.membership().is_member(sender_pubkey)? {
            return Ok(true);
        }
        if self.member_for_device_pubkey(sender_pubkey)?.is_some() {
            return Ok(true);
        }
        let peers = self.gossip_peers_fetch_all()?;
        let is_peer_box = peers.iter().any(|p| {
            p.node_pubkey == *sender_pubkey && p.node_pubkey.iter().any(|b| *b != 0)
        });
        if is_peer_box {
            if let Some(entry) = self.node_trust_get(sender_pubkey)? {
                return Ok(entry.source != "migrated");
            }
            return Ok(false);
        }
        for entry in self.roster_sender_trust_list()? {
            if entry.node_pubkey == *sender_pubkey {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The trust entry for `node_pubkey`, `Ok(None)` when the
    /// key is not trusted.
    pub fn node_trust_get(
        &self,
        node_pubkey: &[u8; PUBKEY_SIZE],
    ) -> Result<Option<NodeTrustEntry>> {
        let mut stmt = self.conn.prepare(
            "SELECT node_pubkey, COALESCE(hostname, ''), trusted_at, source FROM node_trust WHERE node_pubkey = ?",
        )?;
        let mut rows = stmt.query(params![&node_pubkey[..]])?;
        match rows.next()? {
            Some(row) => Ok(Some(trust_from_row(row)?)),
            None => Ok(None),
        }
    }

    /// The pairing-grade trusted record recorded for a peer
    /// hostname, if any: the earliest `node_trust` entry whose
    /// hostname hint names this peer and whose source is pairing
    /// grade (`pairing` | `seed` | `migrated`, mirroring
    /// [`Self::node_trust_is_pairing_trusted`]). Roster-imported
    /// and other non-pairing rows never satisfy this lookup, and
    /// there is no fallback to the legacy `gossip_peers.node_pubkey`
    /// column. `Ok(None)` when this box holds no pairing-grade
    /// trusted record for the hostname.
    pub fn node_trust_for_hostname(
        &self,
        hostname: &str,
    ) -> Result<Option<NodeTrustEntry>> {
        let mut stmt = self.conn.prepare(
            "SELECT node_pubkey, COALESCE(hostname, ''), trusted_at, source FROM node_trust WHERE COALESCE(hostname, '') = ? AND source IN ('pairing', 'seed', 'migrated') ORDER BY trusted_at ASC LIMIT 1",
        )?;
        let mut rows = stmt.query(params![hostname])?;
        match rows.next()? {
            Some(row) => Ok(Some(trust_from_row(row)?)),
            None => Ok(None),
        }
    }

    /// Revoke trust for `node_pubkey`; returns whether an entry
    /// was removed.
    pub fn node_trust_remove(&self, node_pubkey: &[u8; PUBKEY_SIZE]) -> Result<bool> {
        let changed = self.conn.execute(
            "DELETE FROM node_trust WHERE node_pubkey = ?",
            params![&node_pubkey[..]],
        )?;
        Ok(changed > 0)
    }

    /// Drop pairing trust whose box has no peer row left.
    ///
    /// Pairing grants (`box_pair_approve`, the legacy pinned-peer
    /// migration in `schema.rs`) write a `node_trust` row and a
    /// `gossip_peers` row together, with `source = 'pairing'`
    /// exactly. Databases written before the dropped-box fix can
    /// hold the trust half after the peer half is gone, and that
    /// lingering row still authorizes the dropped box. This
    /// reconciliation removes only those rows: a trust row
    /// matches a peer row when the peer row carries its key
    /// under the same link [`Self::gossip_peers_fetch_all`]
    /// resolves it by — the trust row's hostname, or the legacy
    /// `gossip_peers.node_pubkey` column. Every other source
    /// (`seed`, `migrated`, `roster`, `enrollment`, ...) is out
    /// of scope and kept regardless. Returns rows dropped; a
    /// second run drops nothing.
    pub fn node_trust_drop_pairing_without_peer(&self) -> Result<usize> {
        let changed = self.conn.execute(
            "DELETE FROM node_trust WHERE source = 'pairing' AND NOT EXISTS (SELECT 1 FROM gossip_peers WHERE gossip_peers.hostname = node_trust.hostname OR gossip_peers.node_pubkey = node_trust.node_pubkey)",
            [],
        )?;
        Ok(changed)
    }

    /// All trust entries, oldest grant first.
    pub fn node_trust_list(&self) -> Result<Vec<NodeTrustEntry>> {
        let mut stmt = self.conn.prepare(
            "SELECT node_pubkey, COALESCE(hostname, ''), trusted_at, source FROM node_trust ORDER BY trusted_at ASC, node_pubkey ASC",
        )?;
        let rows = stmt.query_map(params![], trust_from_row)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Merge one trust row from a peer roster snapshot. Inserts
    /// when absent; when present, updates only if the remote
    /// `trusted_at` is strictly newer (merge-only, never revokes).
    /// The wire `source` is ignored: imported rows are always tagged
    /// [`Self::ROSTER_TRUST_SOURCE`] so they cannot satisfy node auth.
    /// A locally pairing-grade row is never downgraded by an import.
    pub fn node_trust_merge(&self, entry: &NodeTrustEntry) -> Result<bool> {
        if let Some(local) = self.node_trust_get(&entry.node_pubkey)? {
            if matches!(local.source.as_str(), "pairing" | "seed" | "migrated") {
                return Ok(false);
            }
            if entry.trusted_at <= local.trusted_at {
                return Ok(false);
            }
            let hostname = if entry.hostname.is_empty() {
                local.hostname.clone()
            } else {
                entry.hostname.clone()
            };
            self.conn.execute(
                "UPDATE node_trust SET trusted_at = ?, source = ?, hostname = ? WHERE node_pubkey = ?",
                params![
                    entry.trusted_at as i64,
                    Self::ROSTER_TRUST_SOURCE,
                    hostname,
                    &entry.node_pubkey[..],
                ],
            )?;
            return Ok(true);
        }
        let host = if entry.hostname.is_empty() {
            None
        } else {
            Some(entry.hostname.as_str())
        };
        self.node_trust_add(&entry.node_pubkey, host, Self::ROSTER_TRUST_SOURCE)?;
        Ok(true)
    }

    /// Delete a peer by hostname; returns whether a row was removed.
    /// The C package has no remove operation (its header lists only
    /// add/touch/list/get); this is provided because the porting
    /// task asks for add/list/remove coverage. It is a plain
    /// `DELETE FROM gossip_peers WHERE hostname = ?`.
    pub fn gossip_peers_remove(&self, hostname: &str) -> Result<bool> {
        let changed = self.conn.execute(
            "DELETE FROM gossip_peers WHERE hostname = ?",
            params![hostname],
        )?;
        Ok(changed > 0)
    }
}

fn trust_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<NodeTrustEntry> {
    let pubkey_blob: Vec<u8> = row.get(0)?;
    let mut node_pubkey = [0u8; PUBKEY_SIZE];
    if pubkey_blob.len() == PUBKEY_SIZE {
        node_pubkey.copy_from_slice(&pubkey_blob);
    }
    Ok(NodeTrustEntry {
        node_pubkey,
        hostname: row.get(1)?,
        trusted_at: row.get::<_, i64>(2)? as u64,
        source: row.get(3)?,
    })
}

fn peer_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<GossipPeerInfo> {
    let pubkey_blob: Option<Vec<u8>> = row.get(3)?;
    let mut node_pubkey = [0u8; PUBKEY_SIZE];
    if let Some(blob) = pubkey_blob {
        if blob.len() == PUBKEY_SIZE {
            node_pubkey.copy_from_slice(&blob);
        }
    }
    Ok(GossipPeerInfo {
        hostname: row.get(0)?,
        gossip_port: row.get::<_, i64>(1)? as u16,
        api_port: row.get::<_, i64>(2)? as u16,
        node_pubkey,
        first_seen: row.get::<_, i64>(4)? as u64,
        last_seen: row.get::<_, i64>(5)? as u64,
        tags: row.get(6)?,
        tls_cert_sha256: row.get::<_, String>(7)?,
    })
}
