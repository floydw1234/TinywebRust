//! Where each family's box is, and how the boxes of a neighborhood prove
//! themselves to each other (William, Dec 22, 2026).
//!
//! Two signatures lead from a neighborhood to an address. A family's
//! founder signs which box the family lives on when they accept
//! (`identity::neighborhood_accept_digest`), and that box signs where it
//! is ([`BoxRecord`]). Every box of the neighborhood holds both and checks
//! them for itself, so no box is believed about another one.

use ed25519_dalek::{Signature, Signer as _, SigningKey, Verifier as _, VerifyingKey};
use rusqlite::params;
use serde_json::json;
use sha2::{Digest as _, Sha256};

use crate::api::http::{Request, Response};
use crate::api::{json_body, ApiState};
use crate::boxpairing::routes::family_box_from_json;
use crate::boxpairing::tables::FamilyBox;
use crate::family::tables::{FamilyAnswer, FamilyPerson, HouseholdMemberRole};
use crate::frontdoor::routes::founding_post_signed;
use crate::hex_encode;
use crate::neighborhood::tables::{NeighborhoodAcceptance, NeighborhoodIdentity, NeighborhoodMember};
use crate::store::{blob_to_array, now_epoch, Result, Store, PUBKEY_SIZE};
use crate::sync::{hex_decode, hex_decode_32, SyncTransport as _};

/// Where a box is, signed by that box. The newest one stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoxRecord {
    pub at: FamilyBox,
    pub updated_at: u64,
    pub signature: Vec<u8>,
}

fn box_message(at: &FamilyBox, updated_at: u64) -> Vec<u8> {
    let address: [u8; 32] = Sha256::digest(at.address.as_bytes()).into();
    format!(
        "TWBOXADDR2\n{}\n{}\n{}\n{}\n{updated_at}",
        hex_encode(&at.node_pubkey),
        hex_encode(&address),
        at.api_port,
        at.tls_cert_sha256.as_deref().unwrap_or(""),
    )
    .into_bytes()
}

fn signed_by(key: &[u8; PUBKEY_SIZE], message: &[u8], signature: &[u8]) -> bool {
    let (Ok(key), Ok(signature)) = (VerifyingKey::from_bytes(key), Signature::from_slice(signature)) else {
        return false;
    };
    key.verify(message, &signature).is_ok()
}

impl BoxRecord {
    pub fn sign(at: FamilyBox, updated_at: u64, key: &SigningKey) -> Self {
        let signature = key.sign(&box_message(&at, updated_at)).to_bytes().to_vec();
        BoxRecord { at, updated_at, signature }
    }

    pub fn signature_valid(&self) -> bool {
        signed_by(&self.at.node_pubkey, &box_message(&self.at, self.updated_at), &self.signature)
    }

    pub fn to_json(&self) -> serde_json::Value {
        json!({
            "node_pubkey": hex_encode(&self.at.node_pubkey),
            "address": self.at.address,
            "api_port": self.at.api_port,
            "tls_cert_sha256": self.at.tls_cert_sha256,
            "updated_at": self.updated_at,
            "signature": hex_encode(&self.signature),
        })
    }

    /// Read what [`Self::to_json`] wrote, if the box it names signed it.
    pub fn from_json(v: &serde_json::Value) -> Option<Self> {
        let record = BoxRecord {
            at: family_box_from_json(v)?,
            updated_at: v.get("updated_at")?.as_u64()?,
            signature: hex_decode(v.get("signature")?.as_str()?)?,
        };
        record.signature_valid().then_some(record)
    }
}

impl Store {
    /// Whether a household's founder signed this acceptance for the
    /// neighborhood held here.
    pub(crate) fn neighborhood_accept_valid(&self, a: &NeighborhoodAcceptance) -> Result<bool> {
        let Some(held) = self.neighborhood_identity()? else {
            return Ok(false);
        };
        Ok(crate::identity::verify_neighborhood_accept(
            &a.neighborhood_founder_pubkey,
            &held.id,
            &a.household_founder_pubkey,
            &a.family_id,
            &a.box_node_pubkey,
            a.accepted_at,
            &a.accept_signature,
        )
        .is_ok())
    }

    /// Whether `node` is the box of a family that is in this neighborhood
    /// now. Checked against both founders' signatures each time, not
    /// against a list of trusted boxes.
    pub fn neighborhood_box_is_member(&self, node: &[u8; PUBKEY_SIZE]) -> Result<bool> {
        let Some(held) = self.neighborhood_identity()? else {
            return Ok(false);
        };
        Ok(self
            .neighborhood_members_list()?
            .iter()
            .any(|m| m.status == "active" && m.box_node_pubkey == Some(*node) && membership_proven(m, &held)))
    }

    pub fn neighborhood_box_get(&self, node: &[u8; PUBKEY_SIZE]) -> Result<Option<BoxRecord>> {
        Ok(self.neighborhood_boxes_list()?.into_iter().find(|b| b.at.node_pubkey == *node))
    }

    pub fn neighborhood_boxes_list(&self) -> Result<Vec<BoxRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT node_pubkey, address, api_port, tls_cert_sha256, updated_at, signature FROM neighborhood_boxes ORDER BY node_pubkey",
        )?;
        let rows = stmt.query_map([], |row| {
            let node: Vec<u8> = row.get(0)?;
            Ok(BoxRecord {
                at: FamilyBox {
                    node_pubkey: blob_to_array(&node),
                    address: row.get(1)?,
                    api_port: row.get::<_, i64>(2)? as u16,
                    tls_cert_sha256: row.get(3)?,
                },
                updated_at: row.get::<_, i64>(4)? as u64,
                signature: row.get(5)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    fn neighborhood_box_put(&self, record: &BoxRecord) -> Result<bool> {
        let changed = self.conn.execute(
            "INSERT INTO neighborhood_boxes (node_pubkey, address, api_port, tls_cert_sha256, updated_at, signature) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(node_pubkey) DO UPDATE SET address=excluded.address, api_port=excluded.api_port, tls_cert_sha256=excluded.tls_cert_sha256, updated_at=excluded.updated_at, signature=excluded.signature WHERE excluded.updated_at > neighborhood_boxes.updated_at",
            params![
                &record.at.node_pubkey[..],
                record.at.address,
                record.at.api_port as i64,
                record.at.tls_cert_sha256,
                i64::try_from(record.updated_at).unwrap_or(i64::MAX),
                &record.signature[..],
            ],
        )?;
        Ok(changed > 0)
    }

    /// Take a box's word for where it is: signed by it, newer than what is
    /// here, and only while a family of this neighborhood lives on it. The
    /// pairing with that box, if there is one, follows it. Returns whether
    /// anything changed.
    pub fn neighborhood_box_learn(&self, record: &BoxRecord, now: u64) -> Result<bool> {
        if !record.signature_valid()
            || !self.neighborhood_box_is_member(&record.at.node_pubkey)?
            || !self.neighborhood_box_put(record)?
        {
            return Ok(false);
        }
        self.box_pair_follow(&record.at, now)?;
        Ok(true)
    }

    /// Forget where a box is once no family here lives on it.
    pub(crate) fn neighborhood_boxes_prune(&self) -> Result<()> {
        self.conn.execute(
            "DELETE FROM neighborhood_boxes WHERE node_pubkey NOT IN (SELECT box_node_pubkey FROM neighborhood_members WHERE status = 'active' AND box_node_pubkey IS NOT NULL)",
            [],
        )?;
        Ok(())
    }

    /// This box's own notes in this dataset. Never replicated.
    fn own_box_note(&self, key: &str) -> Result<serde_json::Value> {
        let mut stmt = self.conn.prepare("SELECT value FROM household_config WHERE key = ?")?;
        let mut rows = stmt.query(params![key])?;
        Ok(match rows.next()? {
            Some(row) => serde_json::from_str(&row.get::<_, String>(0)?).unwrap_or_default(),
            None => serde_json::Value::Null,
        })
    }

    fn own_box_note_set(&self, key: &str, value: &serde_json::Value) -> Result<()> {
        self.conn.execute(
            "INSERT INTO household_config (key, value, updated_by, updated_at) VALUES (?, ?, X'', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
            params![key, value.to_string(), now_epoch() as i64],
        )?;
        Ok(())
    }
}

/// Both founders' signatures on a member row, for this neighborhood.
pub(crate) fn membership_proven(m: &NeighborhoodMember, held: &NeighborhoodIdentity) -> bool {
    let (Some(node), Some(accepted_at)) = (m.box_node_pubkey, m.accepted_at) else {
        return false;
    };
    m.neighborhood_founder_pubkey == held.founder_pubkey
        && crate::identity::verify_neighborhood_admit(
            &held.founder_pubkey,
            &held.id,
            &m.household_founder_pubkey,
            &m.family_id,
            m.admitted_at,
            &m.admit_signature,
        )
        .is_ok()
        && crate::identity::verify_neighborhood_accept(
            &held.founder_pubkey,
            &held.id,
            &m.household_founder_pubkey,
            &m.family_id,
            &node,
            accepted_at,
            &m.accept_signature,
        )
        .is_ok()
}

// ---------------------------------------------------------------------------
// This box's own address
// ---------------------------------------------------------------------------

const CONFIGURED: &str = "own_box_configured";
const TOLD: &str = "own_box_told";

fn own_box(state: &ApiState, node: [u8; PUBKEY_SIZE], address: &str, api_port: u16) -> FamilyBox {
    FamilyBox {
        node_pubkey: node,
        address: address.to_string(),
        api_port,
        // The certificate belongs to this box's own port; a proxy in
        // front of it has another.
        tls_cert_sha256: (api_port == state.node_api_port).then(|| state.tls_cert_sha256.clone()).flatten(),
    }
}

/// Whether other boxes could dial this. A box nobody gave a name calls
/// itself `node_01`, which is a label and not a place.
fn is_a_place(address: &str) -> bool {
    let label = address
        .strip_prefix("node_")
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
    !address.is_empty() && address != "unknown" && !label
}

/// Keep this box's signed address in a neighborhood true, and return it.
/// `None` while the box has no address to give.
///
/// `reached_at` is an address another box has just reached this one at. It
/// beats the configured one, which may only mean something at home. Without
/// it the address stands until the box is configured differently.
pub(crate) fn keep_own_box(
    state: &ApiState,
    store: &Store,
    reached_at: Option<(String, u16)>,
) -> Result<Option<BoxRecord>> {
    let Some((node, key)) = state.node_key() else {
        return Ok(None);
    };
    let now_configured = json!({ "address": state.node_address, "api_port": state.node_api_port });
    let configured_before = store.own_box_note(CONFIGURED)?;
    let current = store.neighborhood_box_get(&node)?;
    let usable = is_a_place(&state.node_address) && state.node_api_port != 0;
    let (address, port) = match (reached_at, &current) {
        (Some(reached), _) => reached,
        (None, Some(current)) if !usable || configured_before.is_null() || configured_before == now_configured => {
            // Reached at its own port, not a proxy's: that port moves with it.
            let own_port = configured_before["api_port"].as_u64() == Some(current.at.api_port.into());
            let port = if own_port && state.node_api_port != 0 { state.node_api_port } else { current.at.api_port };
            (current.at.address.clone(), port)
        }
        _ if usable => (state.node_address.clone(), state.node_api_port),
        _ => return Ok(None),
    };
    let at = own_box(state, node, &address, port);
    let record = match current {
        Some(current) if current.at == at => current,
        current => {
            // Later than the last one even if this box's clock went back.
            let after = current.map_or(0, |c| c.updated_at.saturating_add(1));
            let record = BoxRecord::sign(at, now_epoch().max(after), &key);
            store.neighborhood_box_put(&record)?;
            record
        }
    };
    if configured_before != now_configured {
        store.own_box_note_set(CONFIGURED, &now_configured)?;
    }
    Ok(Some(record))
}

/// Tell each other family's box where this one is, once per change. Sync
/// only pulls, so a box that moved would not be found again otherwise. A
/// box that is off, or does not know this one yet, is told next time.
pub(crate) fn tell_neighbors(state: &ApiState) {
    if !state.is_neighborhood || state.is_retired() {
        return;
    }
    let Some(node) = state.node_key() else { return };
    let (own, others, prefix, mut told) = {
        let store = crate::store::lock_store(&state.store);
        let read = (|| -> Result<_> {
            // Only while a family that lives here is a member.
            if !store.neighborhood_box_is_member(&node.0)? {
                return Ok(None);
            }
            let Some(own) = keep_own_box(state, &store, None)? else {
                return Ok(None);
            };
            let others = other_member_boxes(&store, &node.0)?;
            let prefix = crate::sync::dataset_sync_prefix(&store, crate::STRUCTURAL_HOOD_DATASET)?;
            Ok(Some((own, others, prefix, store.own_box_note(TOLD)?)))
        })();
        match read {
            Ok(Some(read)) => read,
            Ok(None) => return,
            Err(e) => {
                eprintln!("neighborhood box: telling the neighbors: {e}");
                return;
            }
        }
    };
    if !told.is_object() {
        told = json!({});
    }
    let body = json!({ "box": own.to_json() });
    let mut changed = false;
    for (other, pin) in others {
        let name = hex_encode(&other.node_pubkey);
        if told[&name].as_u64() == Some(own.updated_at) {
            continue;
        }
        let url = format!("{}{prefix}/neighborhood/box", crate::tls_ureq::box_base_url(&other.address, other.api_port));
        match founding_post_signed(&url, "/neighborhood/box", &body, pin.as_deref(), &node) {
            Ok((200, _)) => {
                told[&name] = json!(own.updated_at);
                changed = true;
            }
            Ok((code, reply)) => eprintln!("neighborhood box: {} answered {code}: {reply}", other.address),
            Err(e) => eprintln!("neighborhood box: {} was not told: {e}", other.address),
        }
    }
    if changed {
        if let Err(e) = crate::store::lock_store(&state.store).own_box_note_set(TOLD, &told) {
            eprintln!("neighborhood box: noting who was told: {e}");
        }
    }
}

/// The boxes of the other member families, each with the certificate to
/// expect there.
pub(crate) fn other_member_boxes(store: &Store, own: &[u8; PUBKEY_SIZE]) -> Result<Vec<(FamilyBox, Option<String>)>> {
    let mut others = Vec::new();
    for record in store.neighborhood_boxes_list()? {
        if record.at.node_pubkey != *own && store.neighborhood_box_is_member(&record.at.node_pubkey)? {
            let pin = dial_pin(store, &record.at)?;
            others.push((record.at, pin));
        }
    }
    Ok(others)
}

/// The certificate to expect at `at`: the one it signed for, else the one
/// it was paired with there.
fn dial_pin(store: &Store, at: &FamilyBox) -> Result<Option<String>> {
    match &at.tls_cert_sha256 {
        Some(pin) => Ok(Some(pin.clone())),
        None => store.gossip_peers_tls_pin_get(&at.address),
    }
}

/// `POST /neighborhood/box` — the box of a member family says where it is
/// now. Body: `box` ([`BoxRecord`]). A box speaks only for itself, and only
/// while a family of this neighborhood lives on it.
pub(crate) fn handle_neighborhood_box(state: &ApiState, request: &Request) -> Response {
    if !state.is_neighborhood {
        return Response::json_error(404, "Not Found");
    }
    let sender = match crate::sync::routes::authenticate_member_box(state, request) {
        Ok(sender) => sender,
        Err(r) => return r,
    };
    let record = json_body(request).and_then(|body| BoxRecord::from_json(body.get("box")?));
    let Some(record) = record.filter(|r| r.at.node_pubkey == sender) else {
        return Response::json_error(400, "Missing or invalid box");
    };
    match crate::store::lock_store(&state.store).neighborhood_box_learn(&record, now_epoch()) {
        Ok(changed) => Response::json(200, json!({ "changed": changed }).to_string()),
        Err(e) => {
            eprintln!("neighborhood box: store error: {e}");
            Response::json_error(500, "Store error")
        }
    }
}

// ---------------------------------------------------------------------------
// Asking a family's box about the family
// ---------------------------------------------------------------------------

fn answer_message(body: &serde_json::Value) -> Vec<u8> {
    let hash: [u8; 32] = Sha256::digest(body.to_string().as_bytes()).into();
    format!("TWFAMILYANSWER1\n{}", hex_encode(&hash)).into_bytes()
}

fn answer_body(
    neighborhood: &NeighborhoodIdentity,
    household_founder: &[u8; PUBKEY_SIZE],
    nonce: &str,
    name: serde_json::Value,
    people: serde_json::Value,
) -> serde_json::Value {
    json!({
        "neighborhood_founder_pubkey": hex_encode(&neighborhood.founder_pubkey),
        "neighborhood_id": hex_encode(&neighborhood.id),
        "household_founder_pubkey": hex_encode(household_founder),
        "nonce": nonce,
        "name": name,
        "people": people,
    })
}

/// A family's answer, signed by the box it lives on. It repeats the
/// question, so it answers no other one. TLS alone does not prove the box:
/// behind a public name anyone may hold the certificate.
pub(crate) fn signed_answer(
    key: &SigningKey,
    neighborhood: &NeighborhoodIdentity,
    household_founder: &[u8; PUBKEY_SIZE],
    nonce: &str,
    said: &FamilyAnswer,
) -> serde_json::Value {
    let people: Vec<serde_json::Value> = said
        .people
        .iter()
        .map(|p| {
            json!({
                "member_pubkey": hex_encode(&p.member_pubkey),
                "name": p.name,
                "role": p.role.as_str(),
                "devices": p.devices.iter().map(crate::sync::roster_device_json).collect::<Vec<_>>(),
                "taken_off": p.taken_off.iter().map(|(phone, at)| {
                    json!({ "device_pubkey": hex_encode(phone), "revoked_at": at })
                }).collect::<Vec<_>>(),
            })
        })
        .collect();
    let mut body = answer_body(neighborhood, household_founder, nonce, json!(said.name), json!(people));
    body["signature"] = json!(hex_encode(&key.sign(&answer_message(&body)).to_bytes()));
    body
}

/// A name another box gave, no longer than it could be on this one.
fn read_name(v: &serde_json::Value, longest: usize) -> Option<String> {
    Some(v.as_str()?.chars().filter(|c| !c.is_control()).take(longest).collect())
}

/// Read a family's answer, if `node` signed it for exactly this question.
fn read_answer(
    reply: &serde_json::Value,
    node: &[u8; PUBKEY_SIZE],
    neighborhood: &NeighborhoodIdentity,
    household_founder: &[u8; PUBKEY_SIZE],
    nonce: &str,
) -> Option<FamilyAnswer> {
    let (name, people) = (reply.get("name")?, reply.get("people")?);
    let asked = answer_body(neighborhood, household_founder, nonce, name.clone(), people.clone());
    let signature = hex_decode(reply.get("signature")?.as_str()?)?;
    if !signed_by(node, &answer_message(&asked), &signature) {
        return None;
    }
    let people = people
        .as_array()?
        .iter()
        .map(|p| {
            Some(FamilyPerson {
                member_pubkey: hex_decode_32(p.get("member_pubkey")?.as_str()?)?,
                name: read_name(p.get("name")?, crate::enroll::routes::ENROLL_BEGIN_DISPLAY_NAME_MAX_LEN)?,
                role: HouseholdMemberRole::from_db(p.get("role")?.as_str()?)?,
                devices: crate::sync::parse_roster_devices(p.get("devices")?)?,
                // A box from before phones proved themselves does not say.
                taken_off: match p.get("taken_off") {
                    None => Vec::new(),
                    Some(list) => list
                        .as_array()?
                        .iter()
                        .map(|t| {
                            Some((
                                hex_decode_32(t.get("device_pubkey")?.as_str()?)?,
                                t.get("revoked_at")?.as_u64()?,
                            ))
                        })
                        .collect::<Option<_>>()?,
                },
            })
        })
        .collect::<Option<_>>()?;
    Some(FamilyAnswer { name: read_name(name, 80)?, people })
}

/// Where a member family lives, as the boxes of this neighborhood proved it.
pub(crate) struct BoxOfFamily {
    neighborhood: NeighborhoodIdentity,
    pub(crate) at: FamilyBox,
    /// The certificate to expect there.
    pub(crate) pin: Option<String>,
    /// Where that box keeps this neighborhood.
    pub(crate) prefix: String,
}

pub(crate) fn box_of_family(
    store: &std::sync::Mutex<Store>,
    household_founder: &[u8; PUBKEY_SIZE],
) -> std::result::Result<BoxOfFamily, String> {
    let store = crate::store::lock_store(store);
    let read = || -> Result<_> {
        let Some(neighborhood) = store.neighborhood_identity()? else { return Ok(None) };
        let node = store
            .neighborhood_member_get(household_founder)?
            .filter(|m| m.status == "active" && membership_proven(m, &neighborhood))
            .and_then(|m| m.box_node_pubkey);
        let Some(node) = node else { return Ok(None) };
        let Some(record) = store.neighborhood_box_get(&node)? else { return Ok(None) };
        let pin = dial_pin(&store, &record.at)?;
        let prefix = crate::sync::dataset_sync_prefix(&store, crate::STRUCTURAL_HOOD_DATASET)?;
        Ok(Some(BoxOfFamily { neighborhood, at: record.at, pin, prefix }))
    };
    Ok(read().map_err(|e| format!("store error: {e}"))?.ok_or("no box is known for that family")?)
}

/// A box refuses a request it has seen before, so each one is made unlike
/// any other.
pub(crate) fn fresh_nonce() -> std::result::Result<String, String> {
    let mut nonce = [0u8; 16];
    getrandom::getrandom(&mut nonce).map_err(|e| format!("no randomness: {e}"))?;
    Ok(hex_encode(&nonce))
}

/// How long a family's box may take to say who lives there. Someone is
/// waiting for the answer.
const ANSWER_WITHIN: std::time::Duration = std::time::Duration::from_secs(5);

/// Ask a member family's own box about the family as it is now, as this box
/// (`node`). The answer is for this moment and is not to be stored. Never
/// call it with the store locked: it waits for the other box.
pub(crate) fn ask_family(
    store: &std::sync::Mutex<Store>,
    (own, key): &([u8; PUBKEY_SIZE], SigningKey),
    household_founder: &[u8; PUBKEY_SIZE],
) -> std::result::Result<FamilyAnswer, String> {
    let BoxOfFamily { neighborhood, at, pin, prefix } = box_of_family(store, household_founder)?;
    let nonce = fresh_nonce()?;
    let transport = crate::sync::HttpSyncTransport::new_https_within(
        ANSWER_WITHIN,
        crate::tls_ureq::box_base_url(&at.address, at.api_port),
        pin.as_deref(),
        *own,
        key.clone(),
    )?
    .with_path_prefix(prefix);
    let reply = transport.get_json(&format!(
        "/neighborhood/family?household_founder_pubkey={}&nonce={nonce}",
        hex_encode(household_founder)
    ))?;
    let mut said = read_answer(&reply, &at.node_pubkey, &neighborhood, household_founder, &nonce)
        .ok_or("the answer is not signed by that family's box")?;
    for person in &mut said.people {
        person.devices.retain(|d| {
            d.member_pubkey == person.member_pubkey && crate::sync::tables::device_vouched(d, now_epoch()).is_ok()
        });
    }
    Ok(said)
}
