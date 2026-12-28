//! Where a family's box can be found, said by the box itself.
//!
//! A family is its box's key, not its address (Will, Dec 28, 2026: a family
//! that ends its subscription keeps using the box on its own Wi-Fi, and can
//! move to an address of its own later, without anyone joining again). The
//! box signs one record of where it is: the address its founder set, if any,
//! and the name it answers to on the home network. Phones keep the newest
//! one and use a place only once this box has proved itself there.

pub mod localname;
pub(crate) mod routes;

use std::sync::{Arc, Mutex, RwLock};

use ed25519_dalek::{Signer as _, SigningKey};
use serde_json::json;
use sha2::{Digest as _, Sha256};

use crate::store::{Result, Store, PUBKEY_SIZE};

/// What a box signs to say where it is ([`Places::digest`]).
pub const BOX_PLACE_DOMAIN: &[u8] = b"TWBOXPLACE\0";

/// On every answer of this box: its key, so a phone can tell its box's
/// answer from that of a tunnel or a parking page in between. A hint, never
/// proof.
pub const BOX_HEADER: &str = "X-Tinyweb-Box";

/// This box's own notes, never replicated.
const FAMILY_ADDRESS: &str = "family_address";
const LAST_SAID: &str = "box_places_said";

/// Where the box is, before it is signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Places {
    pub box_key: [u8; PUBKEY_SIZE],
    /// The base address the founder set; `None` until one does.
    pub address: Option<String>,
    /// The base address on the home network; `None` on a box without one.
    pub local: Option<String>,
    pub tls_cert_sha256: [u8; 32],
    pub updated_at: u64,
}

impl Places {
    pub fn digest(&self) -> [u8; 32] {
        let text = |t: &Option<String>| Sha256::digest(t.as_deref().unwrap_or("").as_bytes());
        let mut hasher = Sha256::new();
        hasher.update(BOX_PLACE_DOMAIN);
        hasher.update(self.box_key);
        hasher.update(self.updated_at.to_le_bytes());
        hasher.update(text(&self.address));
        hasher.update(text(&self.local));
        hasher.update(self.tls_cert_sha256);
        hasher.finalize().into()
    }

    pub fn signed_json(&self, key: &SigningKey) -> serde_json::Value {
        json!({
            "box_key": crate::hex_encode(&self.box_key),
            "address": self.address,
            "local": self.local,
            "tls_cert_sha256": crate::hex_encode(&self.tls_cert_sha256),
            "updated_at": self.updated_at,
            "signature": crate::hex_encode(&key.sign(&self.digest()).to_bytes()),
        })
    }
}

/// The one owner of this box's address, shared by every dataset it serves.
#[derive(Clone, Default)]
pub struct BoxAddress(Option<Arc<Inner>>);

struct Inner {
    /// The box's own family, which the address belongs to.
    home: Arc<Mutex<Store>>,
    local: Option<String>,
    /// The founder's address, read without the store's lock: other
    /// datasets ask while they hold their own.
    address: RwLock<Option<String>>,
}

impl BoxAddress {
    pub fn load(home: Arc<Mutex<Store>>, local: Option<String>) -> Result<Self> {
        let address = crate::store::lock_store(&home)
            .own_box_note(FAMILY_ADDRESS)?
            .as_str()
            .map(str::to_string);
        Ok(BoxAddress(Some(Arc::new(Inner { home, local, address: RwLock::new(address) }))))
    }

    /// The address the founder set.
    pub fn family_address(&self) -> Option<String> {
        self.0.as_ref()?.address.read().unwrap().clone()
    }

    /// Whether `store` is that of the family whose address this is.
    pub(crate) fn belongs_to(&self, store: &Arc<Mutex<Store>>) -> bool {
        self.0.as_ref().is_some_and(|inner| Arc::ptr_eq(&inner.home, store))
    }

    /// Keep the founder's address (already checked by [`family_address`]),
    /// or none.
    pub(crate) fn set(&self, address: Option<String>) -> Result<()> {
        let Some(inner) = &self.0 else {
            return Err(crate::store::Error::InvalidArgument("this box keeps no address".into()));
        };
        crate::store::lock_store(&inner.home).own_box_note_set(FAMILY_ADDRESS, &json!(address))?;
        *inner.address.write().unwrap() = address;
        Ok(())
    }

    /// Where the box is now. `updated_at` moves only when something changed,
    /// and only forward, even if this box's clock went back.
    pub(crate) fn places(
        &self,
        box_key: [u8; PUBKEY_SIZE],
        tls_cert_sha256: [u8; 32],
        now: u64,
    ) -> Result<Option<Places>> {
        let Some(inner) = &self.0 else { return Ok(None) };
        let store = crate::store::lock_store(&inner.home);
        let mut places = Places {
            box_key,
            address: self.family_address(),
            local: inner.local.clone(),
            tls_cert_sha256,
            updated_at: 0,
        };
        let what = crate::hex_encode(&places.digest());
        let said = store.own_box_note(LAST_SAID)?;
        let last = said["updated_at"].as_u64().unwrap_or(0);
        if said["what"].as_str() == Some(what.as_str()) {
            places.updated_at = last;
        } else {
            places.updated_at = now.max(last.saturating_add(1));
            store.own_box_note_set(LAST_SAID, &json!({ "what": what, "updated_at": places.updated_at }))?;
        }
        Ok(Some(places))
    }
}

/// `text` as a family's base address, or `None` when no phone could use it:
/// https, a host with an optional port and the path the box is served under.
/// Any host will do, a name on the home router or an IP address included.
pub(crate) fn family_address(text: &str) -> Option<String> {
    let text = text.trim().trim_end_matches('/');
    let scheme = text.get(..8).filter(|s| s.eq_ignore_ascii_case("https://"))?;
    let rest = &text[scheme.len()..];
    if text.len() > 255 || !rest.is_ascii() || rest.contains("/d/") || rest.chars().any(|c| c.is_ascii_control()) {
        return None;
    }
    let (host, path) = rest.find('/').map_or((rest, ""), |at| rest.split_at(at));
    // The box takes `/api` off itself; the address is the box, not its API.
    let path = path.strip_suffix("/api").unwrap_or(path);
    let address = format!("https://{}{path}", host.to_ascii_lowercase());
    let (dialed, _) = crate::frontdoor::routes::box_url_endpoint(&address)?;
    let name = dialed.split('/').next().unwrap_or("");
    let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '[' | ']' | ':' | '_');
    (!name.is_empty() && host.chars().all(plain)).then_some(address)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn home() -> Arc<Mutex<Store>> {
        let store = Store::open_in_memory().unwrap();
        store.init_schema().unwrap();
        Arc::new(Mutex::new(store))
    }

    fn sample() -> Places {
        Places {
            box_key: SigningKey::from_bytes(&[7; 32]).verifying_key().to_bytes(),
            address: Some("https://johnsons.example".into()),
            local: Some("https://tinyweb-1a2b3c4d5e6f.local:8000".into()),
            tls_cert_sha256: [9; 32],
            updated_at: 1_798_490_000,
        }
    }

    /// The same numbers are checked by both apps.
    #[test]
    fn the_signed_bytes_are_fixed() {
        assert_eq!(crate::hex_encode(&sample().digest()), KNOWN_DIGEST);
        let bare = Places { address: None, local: None, ..sample() };
        assert_eq!(crate::hex_encode(&bare.digest()), KNOWN_DIGEST_BARE);
        let said = sample().signed_json(&SigningKey::from_bytes(&[7; 32]));
        assert_eq!(said["signature"], KNOWN_SIGNATURE);
    }

    const KNOWN_DIGEST: &str = "7119fba784eca536ec0437632f321bfcf6264f065ae57e7c0c2d7344056c79ab";
    const KNOWN_DIGEST_BARE: &str = "87930e48128c42a107d550c2ae7ba10880319ff7fdce9eb2bc5bff04c0208499";
    const KNOWN_SIGNATURE: &str = "e427ace7158a4a4d33a740bd5af0529d7684ace5f670df2f0a47be9e4ed766646976da168ff7d99427725b9f8b8a0841033ade55ecec16f13d3264a200436201";

    #[test]
    fn the_date_moves_only_with_a_change_and_only_forward() {
        let address = BoxAddress::load(home(), Some("https://tinyweb-1.local:8000".into())).unwrap();
        let at = |now| address.places([1; 32], [2; 32], now).unwrap().unwrap().updated_at;
        assert_eq!(at(100), 100);
        assert_eq!(at(200), 100);
        address.set(Some("https://johnsons.example".into())).unwrap();
        assert_eq!(at(300), 300);
        // A clock that went back must not make phones ignore the change.
        address.set(None).unwrap();
        assert_eq!(at(50), 301);
        assert_eq!(at(400), 301);
    }

    #[test]
    fn a_restart_keeps_the_address_and_its_date() {
        let home = home();
        let before = BoxAddress::load(home.clone(), None).unwrap();
        before.set(Some("https://johnsons.example".into())).unwrap();
        let said = before.places([1; 32], [2; 32], 100).unwrap();
        let after = BoxAddress::load(home, None).unwrap();
        assert_eq!(after.family_address().as_deref(), Some("https://johnsons.example"));
        assert_eq!(after.places([1; 32], [2; 32], 900).unwrap(), said);
    }

    #[test]
    fn any_https_host_can_be_a_familys_address() {
        for (typed, kept) in [
            ("https://johnsons.tinyweb.win", "https://johnsons.tinyweb.win"),
            (" https://Family.Example.org:8443/ ", "https://family.example.org:8443"),
            ("https://example.com/tinyweb/api", "https://example.com/tinyweb"),
            ("https://tinyweb.lan:8000", "https://tinyweb.lan:8000"),
            ("HTTPS://tinyweb:8000", "https://tinyweb:8000"),
            ("https://192.168.1.20:8000", "https://192.168.1.20:8000"),
            ("https://[fd00::1]:8000", "https://[fd00::1]:8000"),
        ] {
            assert_eq!(family_address(typed).as_deref(), Some(kept), "{typed}");
        }
        for refused in [
            "", "johnsons.example", "http://johnsons.example", "https://", "https:///x", "https://a@b.example",
            "https://b.example?x=1", "https://b.example#x", "https://b.example/d/hood", "https://b.example:0",
            "https://b.example:99999", "https://b example", "https://jöhnsons.example", "https://b.example/../x",
            "https://b.example\r\nX: y", "ht", "https://b\"c.example",
        ] {
            assert_eq!(family_address(refused), None, "{refused:?}");
        }
    }
}
