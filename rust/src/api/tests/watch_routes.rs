//! What a phone gets when it takes a film off the shelf, pinned before
//! the route stopped keeping its own copy of the checks.

use super::*;
use crate::proto::{Envelope, WatchLibraryItem};
use crate::validation;

struct Shelf {
    state: ApiState,
    parent: GroupTestMember,
    child: GroupTestMember,
    tombstone: WatchLibraryItem,
}

impl Drop for Shelf {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.state.blob_dir);
    }
}

/// A shelf with one film on it, and the record that takes it off.
fn shelf(tag: &str) -> Shelf {
    let (state, parent, child) = blob_state(tag);
    let now = now_epoch();
    let blob = seed_watch_item(&state, &parent, tag.as_bytes().to_vec(), now);
    let mut tombstone = sample_watch_item(hex_decode(&blob).unwrap(), now + 10);
    tombstone.deleted = true;
    tombstone.created_at = now;
    tombstone.added_by_member_pubkey = parent.member_pk.to_vec();
    tombstone.added_by_device_pubkey = parent.device_pk.to_vec();
    Shelf { state, parent, child, tombstone }
}

impl Shelf {
    fn signed(&self, item: &WatchLibraryItem) -> Envelope {
        crate::watch::build_watch_item_envelope(&self.parent.ks, "phone", item).unwrap()
    }

    fn delete(&self, who: &GroupTestMember, envelope: &Envelope) -> (u16, String) {
        let path = format!("/watch/items/{}", hex_encode(&[7u8; 16]));
        let resp = send_event(&self.state, who, "DELETE", &path, envelope);
        (resp.status, String::from_utf8(resp.body).unwrap())
    }

    fn refuses(&self, envelope: &Envelope, status: u16, words: &str) {
        assert_eq!(self.delete(&self.parent, envelope), (status, json!({ "error": words }).to_string()));
        let store = crate::store::lock_store(&self.state.store);
        assert_eq!(store.watch_items_list(false).unwrap().len(), 1, "{words}");
    }
}

#[test]
fn a_film_comes_off_the_shelf_and_its_removal_is_kept_to_pass_on() {
    let shelf = shelf("watch-off-shelf");
    let envelope = shelf.signed(&shelf.tombstone);
    let (status, body) = shelf.delete(&shelf.parent, &envelope);
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!((status, v), (200, json!({ "deleted": true, "item_id": hex_encode(&[7u8; 16]) })));

    let digest = crate::store::location_store_compute_digest_envelope(&envelope);
    let usual = validation::gossip_validation_expiration(&envelope, &shelf.state.validation_config);
    let store = crate::store::lock_store(&shelf.state.store);
    assert!(store.gossip_store_has_seen(&digest).unwrap());
    let kept: i64 = store
        .conn
        .query_row("SELECT expires_at FROM gossip_envelopes ORDER BY id DESC LIMIT 1", [], |r| r.get(0))
        .unwrap();
    assert_eq!(kept as u64, usual);
}

#[test]
fn a_removal_must_be_this_films_own_and_signed_by_whoever_sends_it() {
    let shelf = shelf("watch-refusals");
    let parent = &shelf.parent;
    let good = shelf.signed(&shelf.tombstone);

    let mut unsigned = good.clone();
    unsigned.signature = vec![0u8; 64];
    shelf.refuses(&unsigned, 400, "invalid signature");

    let mut headless = good.clone();
    headless.header = None;
    shelf.refuses(&headless, 400, "null envelope or config");

    let event = build_event_for(parent, &sample_event(0xD1, "Lunch", 4_000_000_000, now_epoch()));
    shelf.refuses(&event, 400, "Invalid content type");

    let mut live = shelf.tombstone.clone();
    live.deleted = false;
    shelf.refuses(&shelf.signed(&live), 400, "Not a tombstone version");

    let mut other = shelf.tombstone.clone();
    other.item_id = vec![9u8; 16];
    shelf.refuses(&shelf.signed(&other), 400, "Watch item id mismatch");

    // Signed by somebody who did not put it there.
    let child = &shelf.child;
    let theirs = crate::watch::build_watch_item_envelope(&child.ks, "phone", &shelf.tombstone).unwrap();
    let (status, body) = shelf.delete(parent, &theirs);
    assert_eq!(status, 403, "{body}");
    assert!(body.contains("Watch item rejected: "), "{body}");
}
