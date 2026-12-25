//! Telling the families that something happened in the neighborhood
//! (William, Dec 23, 2026).
//!
//! A neighborhood knows no phones and nobody's notification settings. It
//! tells each family's box what kind of thing happened and which of that
//! family's people it is for. The family's box then notifies its own people
//! as it does for anything at home: its phones, their settings, their roles
//! ([`crate::push::notify_members`]). A notice never carries what was
//! written.
//!
//! The box where it happened tells the others. A box that is off is not told
//! later: what was posted reaches it by sync, the notification does not.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use serde_json::json;

use crate::api::http::{Request, Response};
use crate::api::{json_body, json_hex_32, ApiState, DatasetRouter};
use crate::frontdoor::routes::founding_post_signed;
use crate::hex_encode;
use crate::neighborhood::boxes::{box_of_family, fresh_nonce};
use crate::push::{Category, WakeService};
use crate::store::{Store, PUBKEY_SIZE};
use crate::sync::hex_decode_32;

type Key = [u8; PUBKEY_SIZE];

/// Something that happened in a neighborhood.
#[derive(Debug, Clone, Copy)]
struct Notice {
    category: Category,
    /// Who did it. They are not notified of it.
    actor: Key,
    /// Aimed at these people by name, not at everyone.
    personal: bool,
}

/// Notify `people` of something in this neighborhood, through their
/// families. A family on this box is told at once, the others off the
/// request path.
pub(crate) fn tell_families(state: &ApiState, category: Category, actor: &Key, people: &[Key], personal: bool) {
    let notice = Notice { category, actor: *actor, personal };
    let mut by_family: BTreeMap<Key, Vec<Key>> = BTreeMap::new();
    let neighborhood = {
        let hood = crate::store::lock_store(&state.store);
        for person in people.iter().filter(|p| *p != actor) {
            match hood.families_of(person) {
                Ok(families) => {
                    for family in families {
                        by_family.entry(family).or_default().push(*person);
                    }
                }
                Err(e) => eprintln!("neighborhood notice: finding a family failed: {e}"),
            }
        }
        name_of(&hood)
    };
    for (family, people) in by_family {
        if let Some((home, _)) = state.hood_homes.get(&family) {
            notify_family(&home, state.wake_service.as_ref(), &neighborhood, &notice, &people);
            continue;
        }
        let Some(node) = state.node_key() else { continue };
        let store = state.store.clone();
        std::thread::spawn(move || {
            if let Err(e) = tell_box(&store, &node, &family, &notice, &people) {
                eprintln!("neighborhood notice: family {} was not told: {e}", hex_encode(&family));
            }
        });
    }
}

/// What the phones call this neighborhood.
fn name_of(hood: &Store) -> String {
    let name = hood.neighborhood_identity().ok().flatten().map(|n| n.name);
    name.filter(|name| !name.is_empty()).unwrap_or_else(|| "Neighborhood".to_string())
}

/// Notify the ones of `people` who live in the family of `home`, by that
/// family's own phones and settings.
fn notify_family(
    home: &Arc<Mutex<Store>>,
    wake_service: Option<&Arc<WakeService>>,
    neighborhood: &str,
    notice: &Notice,
    people: &[Key],
) {
    let living_here = match crate::store::lock_store(home).family_people() {
        Ok(living_here) => living_here,
        Err(e) => {
            eprintln!("neighborhood notice: reading the family failed: {e}");
            return;
        }
    };
    let targets: Vec<Key> =
        living_here.iter().map(|p| p.member_pubkey).filter(|key| people.contains(key)).collect();
    crate::push::notify_members(
        wake_service,
        home,
        Some(neighborhood),
        notice.category,
        &notice.actor,
        &targets,
        notice.personal,
        crate::push::local_minute_of_day(),
    );
}

fn tell_box(
    store: &Mutex<Store>,
    node: &(Key, ed25519_dalek::SigningKey),
    family: &Key,
    notice: &Notice,
    people: &[Key],
) -> Result<(), String> {
    let to = box_of_family(store, family)?;
    let body = json!({
        "nonce": fresh_nonce()?,
        "household_founder_pubkey": hex_encode(family),
        "category": notice.category.as_str(),
        "actor_pubkey": hex_encode(&notice.actor),
        "personal": notice.personal,
        "people": people.iter().map(|p| hex_encode(p)).collect::<Vec<_>>(),
    });
    let url = format!("{}{}/neighborhood/notice", crate::tls_ureq::box_base_url(&to.at.address, to.at.api_port), to.prefix);
    match founding_post_signed(&url, "/neighborhood/notice", &body, to.pin.as_deref(), node)? {
        (200, _) => Ok(()),
        (code, reply) => Err(format!("its box answered {code}: {reply}")),
    }
}

/// `POST /neighborhood/notice` — another box of this neighborhood says that
/// something happened there for people of a family that lives here. Body:
/// `household_founder_pubkey`, `category`, `actor_pubkey`, `personal`,
/// `people`, and a `nonce` that sets two notices of the same thing apart.
///
/// Only the box of a family in this neighborhood may say so, only about a
/// family that lives here and is in it, and only what can happen in a
/// neighborhood. The answer does not say who was notified.
pub(crate) fn handle_neighborhood_notice(
    state: &ApiState,
    request: &Request,
    on_box: Option<&DatasetRouter>,
) -> Response {
    if !state.is_neighborhood {
        return Response::json_error(404, "Not Found");
    }
    if let Err(r) = crate::sync::routes::authenticate_member_box(state, request) {
        return r;
    }
    let Some(body) = json_body(request) else {
        return Response::json_error(400, "Invalid JSON body");
    };
    let read = || {
        let category = Category::from_str(body.get("category")?.as_str()?)?;
        let notice = Notice {
            category: category.happens_in_a_neighborhood().then_some(category)?,
            actor: json_hex_32(&body, "actor_pubkey")?,
            personal: body.get("personal")?.as_bool()?,
        };
        let people = body.get("people")?.as_array()?;
        let people: Vec<Key> = people.iter().map(|p| hex_decode_32(p.as_str()?)).collect::<Option<_>>()?;
        Some((json_hex_32(&body, "household_founder_pubkey")?, notice, people))
    };
    let Some((founder, notice, people)) = read() else {
        return Response::json_error(400, "Missing or invalid notice");
    };
    match crate::neighborhood::routes::family_here(state, on_box, &founder) {
        Ok(Some((_, home))) => {
            let neighborhood = name_of(&crate::store::lock_store(&state.store));
            notify_family(&home.store, state.wake_service.as_ref(), &neighborhood, &notice, &people);
            Response::json(200, json!({ "status": "ok" }).to_string())
        }
        Ok(None) => Response::json_error(404, "That family is not in this neighborhood on this box"),
        Err(e) => {
            eprintln!("neighborhood notice: store error: {e}");
            Response::json_error(500, "Store error")
        }
    }
}
