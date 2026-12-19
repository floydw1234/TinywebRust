//! The family's name, apps and box permissions.

use rusqlite::params;
use std::collections::BTreeMap;

use crate::store::{Error, hex_encode_pubkey, hex_text_to_pubkey, PUBKEY_SIZE, Result, Store};

/// Per-box capability flags (Brief S1, reader pubkey S2). Stored as the
/// `household_config` key `box_capabilities`, a JSON object mapping
/// node pubkey hex -> `{"key_holder": bool, "reader_pubkey": hex?}`.
/// `key_holder` is founder-controlled; `reader_pubkey` is self-asserted
/// by the box itself at startup and is never accepted from a founder
/// PUT caller (a founder write preserves the stored value).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BoxCapability {
    pub key_holder: bool,
    pub reader_pubkey: Option<[u8; PUBKEY_SIZE]>,
}

/// Founder-attributed `box_capabilities` value for roster sync:
/// the capability map plus who set the founder-controlled part
/// and when (mirrors [`MonitoringSetting`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BoxCapabilitiesSetting {
    pub caps: std::collections::BTreeMap<String, BoxCapability>,
    pub updated_by: Option<[u8; PUBKEY_SIZE]>,
    pub updated_at: u64,
}

/// The base Apps enabled by default (Phase D1
/// `GET /household/config`): every base App on. A parent
/// replaces the list with `Store::household_set_enabled_apps`.
pub const DEFAULT_ENABLED_APPS: &[&str] = &[
    "messages",
    "calendar",
    "photos",
    "location",
    "files",
];

impl Store {
    /// The household's enabled Apps: the parent-set list
    /// when one is stored, otherwise every base App
    /// ([`DEFAULT_ENABLED_APPS`], the pre-publish state only).
    /// A stored value that does not parse is `Err` (fail closed),
    /// never the defaults.
    pub fn household_enabled_apps(&self) -> Result<Vec<String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT value FROM household_config WHERE key = 'enabled_apps'")?;
        let mut rows = stmt.query(params![])?;
        match rows.next()? {
            Some(row) => {
                let raw: String = row.get(0)?;
                // Fail closed (CS-4): a stored value that does not
                // parse is a config error, never the unrestricted
                // defaults. Only an absent row (no config ever
                // published) reads as the defaults, below.
                let apps: Vec<String> = serde_json::from_str(&raw).map_err(|e| {
                    Error::InvalidArgument(format!(
                        "stored enabled_apps does not parse: {e}"
                    ))
                })?;
                Ok(apps)
            }
            None => Ok(DEFAULT_ENABLED_APPS.iter().map(|s| s.to_string()).collect()),
        }
    }

    /// The household's per-box capability flags: the founder-set
    /// map when one is stored, otherwise empty. Stored under
    /// `household_config` key `box_capabilities` as a JSON object
    /// mapping node pubkey hex -> `{"key_holder": bool}`.
    /// Malformed stored values are logged and read as empty
    /// (fail closed: no box is a key holder).
    pub fn household_box_capabilities(&self) -> Result<BTreeMap<String, BoxCapability>> {
        let mut stmt = self
            .conn
            .prepare("SELECT value FROM household_config WHERE key = 'box_capabilities'")?;
        let mut rows = stmt.query(params![])?;
        match rows.next()? {
            Some(row) => {
                let raw: String = row.get(0)?;
                let parsed: std::result::Result<serde_json::Value, _> =
                    serde_json::from_str(&raw);
                let value = match parsed {
                    Ok(v) => v,
                    Err(e) => {
                        eprintln!(
                            "household config: stored box_capabilities does not parse ({e}); using empty"
                        );
                        return Ok(BTreeMap::new());
                    }
                };
                let Some(object) = value.as_object() else {
                    eprintln!(
                        "household config: stored box_capabilities is not a JSON object; using empty"
                    );
                    return Ok(BTreeMap::new());
                };
                let mut out = BTreeMap::new();
                for (key, entry) in object {
                    let Some(pubkey) = hex_text_to_pubkey(key) else {
                        eprintln!(
                            "household config: stored box_capabilities key {key:?} is not a hex pubkey; skipping"
                        );
                        continue;
                    };
                    let Some(key_holder) =
                        entry.get("key_holder").and_then(|v| v.as_bool())
                    else {
                        eprintln!(
                            "household config: stored box_capabilities entry for {key} has no bool key_holder; skipping"
                        );
                        continue;
                    };
                    let reader_pubkey = match entry.get("reader_pubkey") {
                        None | Some(serde_json::Value::Null) => None,
                        Some(v) => match v.as_str().and_then(hex_text_to_pubkey) {
                            Some(pk) => Some(pk),
                            None => {
                                eprintln!(
                                    "household config: stored box_capabilities entry for {key} has malformed reader_pubkey; skipping reader"
                                );
                                None
                            }
                        },
                    };
                    out.insert(
                        hex_encode_pubkey(&pubkey),
                        BoxCapability { key_holder, reader_pubkey },
                    );
                }
                Ok(out)
            }
            None => Ok(BTreeMap::new()),
        }
    }

    /// The capability map with its founder-attribution metadata.
    pub fn household_box_capabilities_setting(&self) -> Result<BoxCapabilitiesSetting> {
        let caps = self.household_box_capabilities()?;
        let mut stmt = self.conn.prepare(
            "SELECT updated_by, updated_at FROM household_config WHERE key = 'box_capabilities'",
        )?;
        let mut rows = stmt.query(params![])?;
        match rows.next()? {
            Some(row) => {
                let updated_by: Option<Vec<u8>> = row.get(0)?;
                let updated_at: i64 = row.get(1)?;
                Ok(BoxCapabilitiesSetting {
                    caps,
                    updated_by: updated_by
                        .and_then(|b| <[u8; PUBKEY_SIZE]>::try_from(b.as_slice()).ok()),
                    updated_at: updated_at as u64,
                })
            }
            None => Ok(BoxCapabilitiesSetting { caps, updated_by: None, updated_at: 0 }),
        }
    }

    fn household_write_box_capabilities(
        &self,
        caps: &BTreeMap<String, BoxCapability>,
        updated_by: Option<&[u8; PUBKEY_SIZE]>,
        now: u64,
    ) -> Result<()> {
        let mut object = serde_json::Map::new();
        for (key, cap) in caps {
            let Some(pubkey) = hex_text_to_pubkey(key) else {
                return Err(Error::InvalidArgument(format!(
                    "box_capabilities key {key:?} is not a hex pubkey"
                )));
            };
            let mut entry = serde_json::json!({ "key_holder": cap.key_holder });
            if let Some(reader) = cap.reader_pubkey {
                entry["reader_pubkey"] = serde_json::json!(hex_encode_pubkey(&reader));
            }
            object.insert(hex_encode_pubkey(&pubkey), entry);
        }
        let raw = serde_json::Value::Object(object).to_string();
        self.conn.execute(
            "INSERT INTO household_config (key, value, updated_by, updated_at) VALUES ('box_capabilities', ?, ?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_by = excluded.updated_by, updated_at = excluded.updated_at",
            params![raw, updated_by.map(|k| &k[..]), now as i64],
        )?;
        Ok(())
    }

    /// Replace the founder-controlled capability map. A stored
    /// `reader_pubkey` is always preserved: callers never supply it.
    pub fn household_set_box_capabilities(
        &self,
        caps: &BTreeMap<String, BoxCapability>,
        updated_by: &[u8; PUBKEY_SIZE],
        now: u64,
    ) -> Result<()> {
        let existing = self.household_box_capabilities()?;
        let mut merged = caps.clone();
        for (key, cap) in merged.iter_mut() {
            if cap.reader_pubkey.is_none() {
                if let Some(old) = existing.get(key) {
                    cap.reader_pubkey = old.reader_pubkey;
                }
            }
        }
        self.household_write_box_capabilities(&merged, Some(updated_by), now)
    }

    /// Record this node's OWN reader pubkey (self-asserted at
    /// startup). Preserves `key_holder` and the founder attribution.
    pub fn household_record_own_reader_pubkey(
        &self,
        node_pubkey: &[u8; PUBKEY_SIZE],
        reader_pubkey: &[u8; PUBKEY_SIZE],
        now: u64,
    ) -> Result<()> {
        let setting = self.household_box_capabilities_setting()?;
        let key = hex_encode_pubkey(node_pubkey);
        let mut caps = setting.caps;
        let entry = caps.entry(key).or_default();
        if entry.reader_pubkey == Some(*reader_pubkey) && setting.updated_by.is_some() {
            return Ok(());
        }
        entry.reader_pubkey = Some(*reader_pubkey);
        let updated_at = if setting.updated_by.is_some() { setting.updated_at } else { now };
        self.household_write_box_capabilities(&caps, setting.updated_by.as_ref(), updated_at)
    }

    /// Reader pubkeys of boxes flagged `key_holder` (sorted by node key).
    pub fn household_box_reader_pubkeys(&self) -> Result<Vec<[u8; PUBKEY_SIZE]>> {
        let mut out = Vec::new();
        for cap in self.household_box_capabilities()?.values() {
            if cap.key_holder {
                if let Some(reader) = cap.reader_pubkey {
                    if !out.contains(&reader) {
                        out.push(reader);
                    }
                }
            }
        }
        Ok(out)
    }

    /// Merge a peer box-capabilities value: only founder-attributed,
    /// strictly newer wins (mirrors `roster_merge_monitoring`).
    /// A local reader pubkey survives when the incoming entry has none.
    pub fn roster_merge_box_capabilities(
        &self,
        incoming: &BoxCapabilitiesSetting,
    ) -> Result<bool> {
        let Some(updated_by) = incoming.updated_by else { return Ok(false) };
        let Some(founder) = self.member_role_founders_pubkey()? else { return Ok(false) };
        if updated_by != founder {
            return Ok(false);
        }
        let local = self.household_box_capabilities_setting()?;
        if incoming.updated_at <= local.updated_at {
            return Ok(false);
        }
        let mut caps = incoming.caps.clone();
        for (key, cap) in caps.iter_mut() {
            if cap.reader_pubkey.is_none() {
                if let Some(old) = local.caps.get(key) {
                    cap.reader_pubkey = old.reader_pubkey;
                }
            }
        }
        self.household_write_box_capabilities(&caps, Some(&updated_by), incoming.updated_at)?;
        Ok(true)
    }

    /// Replace the enabled-Apps list (parent-only at the API
    /// layer; `updated_by`/`now` are the audit fact).
    pub fn household_set_enabled_apps(
        &self,
        apps: &[String],
        updated_by: &[u8; PUBKEY_SIZE],
        now: u64,
    ) -> Result<()> {
        let raw = serde_json::to_string(apps)
            .map_err(|e| Error::InvalidArgument(format!("enabled_apps does not serialize: {e}")))?;
        self.conn.execute(
            "INSERT INTO household_config (key, value, updated_by, updated_at) VALUES ('enabled_apps', ?, ?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_by = excluded.updated_by, updated_at = excluded.updated_at",
            params![raw, &updated_by[..], now as i64],
        )?;
        Ok(())
    }

    /// The household display name (P4): the admin-set name
    /// stored under `household_config` key `household_name`,
    /// or empty when no admin has set one. Clients show the
    /// empty value as "unnamed" and must surface it as unset,
    /// never invent a name.
    pub fn household_name(&self) -> Result<String> {
        let mut stmt = self
            .conn
            .prepare("SELECT value FROM household_config WHERE key = 'household_name'")?;
        let mut rows = stmt.query(params![])?;
        match rows.next()? {
            Some(row) => Ok(row.get(0)?),
            None => Ok(String::new()),
        }
    }

    /// Replace the household display name (admin-only at the
    /// API layer; `updated_by`/`now` are the audit fact).
    pub fn household_set_name(
        &self,
        name: &str,
        updated_by: &[u8; PUBKEY_SIZE],
        now: u64,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO household_config (key, value, updated_by, updated_at) VALUES ('household_name', ?, ?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_by = excluded.updated_by, updated_at = excluded.updated_at",
            params![name, &updated_by[..], now as i64],
        )?;
        Ok(())
    }
}
