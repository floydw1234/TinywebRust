//! Telling the other boxes of a neighborhood that something new is here
//! (William, Dec 25, 2026: "build the system that updates immediately when
//! something happens").
//!
//! Every family's box keeps its own copy of the neighborhood and pulls what
//! the others hold ([`crate::sync`]). Pulling only on a timer left a post on
//! one box unseen on the others for up to five minutes. Now, when a person
//! puts something into the neighborhood on this box, this box tells each
//! other member family's box, and that box pulls from this one at once. The
//! timer stays, for a box that was off or was not reached.
//!
//! The news carries nothing that was written: only which box has something
//! new, proven by that box's own signature. Only the box of a member family
//! may say so ([`crate::sync::routes::authenticate_member_box`]), and the
//! box that hears it pulls through the same checked path as ever. What a box
//! pulled is not news again, since only a person's own request makes news,
//! so two boxes never keep telling each other.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;
use std::time::Duration;

use serde_json::json;

use crate::api::http::{Request, Response};
use crate::api::ApiState;
use crate::frontdoor::routes::box_post_signed;
use crate::hex_encode;
use crate::neighborhood::boxes::{fresh_nonce, other_member_boxes};
use crate::store::PUBKEY_SIZE;

type Key = [u8; PUBKEY_SIZE];

/// How long telling one box may take. A box that is off or slow is told
/// nothing more until the next news; it catches up on its own round.
pub(crate) const TELL_TIMEOUT: Duration = Duration::from_secs(5);

/// One dataset's news, both ways.
#[derive(Default)]
pub struct News {
    /// Boxes that said they have something new, not yet pulled from.
    heard: Mutex<BTreeSet<Key>>,
    /// Per box this one tells: whether a telling is under way, and whether
    /// more happened meanwhile. Each box is told on its own, so a slow one
    /// holds up no other, and news during a telling makes one more telling,
    /// not one per post.
    telling: Mutex<BTreeMap<Key, Telling>>,
}

#[derive(Default)]
struct Telling {
    busy: bool,
    again: bool,
}

impl News {
    /// The boxes heard from since last asked; they are forgotten here.
    pub(crate) fn take_heard(&self) -> BTreeSet<Key> {
        std::mem::take(&mut *self.heard.lock().unwrap_or_else(|e| e.into_inner()))
    }

    fn heard_from(&self, from: Key) {
        self.heard.lock().unwrap_or_else(|e| e.into_inner()).insert(from);
    }

    /// Whether `to` should be told now. While a telling is under way it
    /// only notes that there is more.
    fn start(&self, to: Key) -> bool {
        let mut telling = self.telling.lock().unwrap_or_else(|e| e.into_inner());
        let state = telling.entry(to).or_default();
        if state.busy {
            state.again = true;
            return false;
        }
        state.busy = true;
        true
    }

    /// A telling to `to` finished: whether to tell it once more.
    fn finish(&self, to: Key) -> bool {
        let mut telling = self.telling.lock().unwrap_or_else(|e| e.into_inner());
        let state = telling.entry(to).or_default();
        if state.again {
            state.again = false;
            return true;
        }
        state.busy = false;
        false
    }
}

/// Whether a request that has been answered put something new here: a write
/// a person made (their member key, or a pass a phone gave a computer) that
/// the box took. A box's own requests (sync, box records, notices) are signed
/// with its node key and never are.
pub(crate) fn is_news(request: &Request, response: &Response) -> bool {
    matches!(request.method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE")
        && (200..300).contains(&response.status)
        && request.header("X-Node-Pubkey").is_none()
        && (request.header("X-User-Pubkey").is_some()
            || request.header(crate::api::auth::WEB_PASS_HEADER).is_some())
}

/// After a neighborhood dataset answered `request`: tell the other boxes if
/// it was news. Never waits for them.
pub(crate) fn after_request(state: &ApiState, request: &Request, response: &Response) {
    if state.is_neighborhood && !state.is_retired() && is_news(request, response) {
        tell_boxes(state);
    }
}

/// Tell each other member family's box that this one has something new.
fn tell_boxes(state: &ApiState) {
    let Some(node) = state.node_key() else { return };
    let read = {
        let store = crate::store::lock_store(&state.store);
        (|| -> crate::store::Result<Option<_>> {
            // Only while a family that lives here is a member.
            if !store.neighborhood_box_is_member(&node.0)? {
                return Ok(None);
            }
            let others = other_member_boxes(&store, &node.0)?;
            let prefix = crate::sync::dataset_sync_prefix(&store, crate::STRUCTURAL_HOOD_DATASET)?;
            Ok(Some((others, prefix)))
        })()
    };
    let (others, prefix) = match read {
        Ok(Some(read)) => read,
        Ok(None) => return,
        Err(e) => {
            eprintln!("neighborhood news: finding the other boxes: {e}");
            return;
        }
    };
    for (at, pin) in others {
        let to = at.node_pubkey;
        if !state.news.start(to) {
            continue;
        }
        let url = format!(
            "{}{prefix}/neighborhood/news",
            crate::tls_ureq::box_base_url(&at.address, at.api_port)
        );
        let news = state.news.clone();
        let node = node.clone();
        std::thread::spawn(move || loop {
            if let Err(e) = tell_box(&url, pin.as_deref(), &node) {
                eprintln!(
                    "neighborhood news: {} was not told: {e}; it pulls on its next round",
                    at.address
                );
            }
            if !news.finish(to) {
                break;
            }
        });
    }
}

fn tell_box(url: &str, pin: Option<&str>, node: &(Key, ed25519_dalek::SigningKey)) -> Result<(), String> {
    // The nonce keeps two tellings in one second from reading as a replay.
    let body = json!({ "nonce": fresh_nonce()? });
    match box_post_signed(url, "/neighborhood/news", &body, pin, node, TELL_TIMEOUT)? {
        (200, _) => Ok(()),
        (code, reply) => Err(format!("it answered {code}: {reply}")),
    }
}

/// `POST /neighborhood/news` — the box of a member family says it has
/// something new. This box pulls from it on the next tick of its sync loop.
/// Body: a `nonce`, nothing else.
pub(crate) fn handle_neighborhood_news(state: &ApiState, request: &Request) -> Response {
    if !state.is_neighborhood {
        return Response::json_error(404, "Not Found");
    }
    let from = match crate::sync::routes::authenticate_member_box(state, request) {
        Ok(from) => from,
        Err(r) => return r,
    };
    state.news.heard_from(from);
    Response::json(200, json!({ "status": "pulling", "from": hex_encode(&from) }).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn news_during_a_telling_makes_one_more_telling_not_one_per_post() {
        let news = News::default();
        let to = [7u8; PUBKEY_SIZE];
        assert!(news.start(to));
        assert!(!news.start(to));
        assert!(!news.start(to));
        assert!(news.finish(to), "one more for what happened meanwhile");
        assert!(!news.finish(to));
        assert!(news.start(to), "free again once done");
    }

    #[test]
    fn each_box_is_told_on_its_own() {
        let news = News::default();
        assert!(news.start([1u8; PUBKEY_SIZE]));
        assert!(news.start([2u8; PUBKEY_SIZE]), "a busy box holds up no other");
    }

    #[test]
    fn heard_boxes_are_taken_once() {
        let news = News::default();
        news.heard_from([1u8; PUBKEY_SIZE]);
        news.heard_from([1u8; PUBKEY_SIZE]);
        news.heard_from([2u8; PUBKEY_SIZE]);
        assert_eq!(news.take_heard().len(), 2);
        assert!(news.take_heard().is_empty());
    }

    fn request(method: &str, headers: &[(&str, &str)]) -> Request {
        Request {
            method: method.to_string(),
            path: "/events".to_string(),
            query: String::new(),
            headers: headers.iter().map(|(k, v)| (k.to_ascii_lowercase(), v.to_string())).collect(),
            body: Vec::new(),
        }
    }

    #[test]
    fn only_a_persons_write_the_box_took_is_news() {
        let ok = Response::json(200, "{}".to_string());
        let person = [("X-User-Pubkey", "ab")];
        assert!(is_news(&request("POST", &person), &ok));
        assert!(is_news(&request("DELETE", &person), &ok));
        assert!(is_news(&request("PUT", &[("X-Web-Pass", "ab")]), &ok));
        assert!(!is_news(&request("GET", &person), &ok), "reading is not news");
        assert!(!is_news(&request("POST", &person), &Response::json_error(403, "no")), "a refusal is not news");
        assert!(!is_news(&request("POST", &[("X-Node-Pubkey", "ab")]), &ok), "a box's sync is not news");
        assert!(
            !is_news(&request("POST", &[("X-Node-Pubkey", "ab"), ("X-User-Pubkey", "ab")]), &ok),
            "nor when it also names a person"
        );
        assert!(!is_news(&request("POST", &[]), &ok), "nor an unsigned request");
    }
}
