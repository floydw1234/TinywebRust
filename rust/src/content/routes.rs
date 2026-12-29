//! `/content/submit` and `/content/recent`.

use serde_json::json;
use prost::Message as _;

use crate::api::http::{MAX_BODY_BYTES, Request, Response};
use crate::api::{ApiState, query_limit, query_pubkey, relay_allows_content_type};
use crate::api::auth::{authenticate, authenticate_enrolled};
use crate::proto::Envelope;
use crate::store::{now_epoch, PUBKEY_SIZE};
use crate::{hex_encode, validation};
use crate::content::{Here, Then};

/// Shared-space content types a guest-only caller may submit
/// (see `handle_content_submit`). House announcements are
/// read-only for guests and so appear only in the read set.
pub(crate) fn guest_shared_submit_content_type(content_type: u32) -> bool {
    crate::content::kind(content_type).is_some_and(|k| k.rules().guests_may_submit)
}

/// Content types that exist only in a family's own dataset: a
/// neighborhood answers 404 for them.
pub(crate) fn house_only_content_type(content_type: u32) -> bool {
    crate::content::kind(content_type).is_some_and(|k| k.rules().house_only)
}

/// Shared-space content types a guest-only caller may read via
/// `handle_content_recent`: the submit allowlist plus the house
/// announcement (read-only for guests). Every other type —
/// watch, TV/couch, game, call notes, locations, chores, lobby —
/// is above the fledgling ceiling and refused for guests.
pub(crate) fn guest_shared_read_content_type(content_type: u32) -> bool {
    crate::content::kind(content_type).is_some_and(|k| k.rules().guests_may_read)
}

fn content_reject(context: &str, reason: &str) {
    eprintln!("api content: rejected {context}: {reason}");
}

fn content_project_or_fail(
    label: &str,
    result: crate::store::Result<usize>,
) -> Result<(), Response> {
    result.map_err(|e| {
        content_reject("submit", &format!("{label} projection failed: {e}"));
        Response::json_error(500, "Projection failed")
    })?;
    Ok(())
}

/// `POST /content/submit` — the generalized content path
/// (DESIGN.md §5): one signed `Envelope` submitted by an
/// enrolled member over TWREQUEST auth, stored in the same
/// envelope store the gossip pipeline maintains.
///
/// Each content type's rules are in [`crate::content`]. A type
/// that is not there, or that members do not make, is refused and
/// logged.
pub(crate) fn handle_content_submit(state: &ApiState, request: &Request) -> Response {
    // A browser let in from a phone submits only what its pass covers;
    // the record's own actor gate holds it to the same scope.
    let (requester, web_pass) = if crate::api::auth::has_web_pass_header(request) {
        match crate::api::auth::authenticate_web_pass(
            state,
            request,
            crate::webpass::Scope::LivingRoomUploads,
            "content submit",
        ) {
            Ok(pass) => (pass.member_pubkey, Some(pass)),
            Err(r) => return r,
        }
    } else {
        match authenticate(state, request) {
            Ok(k) => (k, None),
            Err(r) => return r,
        }
    };
    if request.body.is_empty() {
        content_reject("submit", "empty body");
        return Response::json_error(400, "Empty body");
    }
    if request.body.len() > MAX_BODY_BYTES {
        content_reject("submit", "body too large");
        return Response::json_error(413, "Payload too large");
    }
    let envelope = match Envelope::decode(request.body.as_slice()) {
        Ok(e) => e,
        Err(_) => {
            content_reject("submit", "body is not a valid Envelope protobuf");
            return Response::json_error(400, "Invalid protobuf");
        }
    };
    if let Some(pass) = &web_pass {
        let scope = pass.scope;
        let header = envelope.header.as_ref();
        // A browser hands in only what it signed itself, so a record
        // always rides on a pass in force when it reaches the box.
        if header.is_none_or(|h| h.sender_pubkey != pass.browser_pubkey) {
            content_reject("submit", "a browser submitted a record it did not sign");
            return Response::json_error(403, "This browser may only send what it signed");
        }
        let content_type = header.map(|h| h.content_type).unwrap_or_default();
        if !scope.allows_content_type(content_type) {
            content_reject(
                "submit",
                &format!("content type {content_type} is outside the browser's {} pass", scope.as_str()),
            );
            return Response::json_error(403, "This browser's sign-in does not cover that");
        }
    }
    match submit_envelope(state, &requester, &envelope) {
        Ok(Submitted::Accepted) => Response::json(202, "{\"status\":\"accepted\"}"),
        Ok(Submitted::Duplicate) => Response::json(202, "{\"status\":\"duplicate\"}"),
        Err(refused) => refused,
    }
}

/// What became of an envelope a member submitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Submitted {
    Accepted,
    /// Already held: nothing changed, and it is not an error.
    Duplicate,
}

/// Judge an envelope a member submits by its type's rules, keep it, and
/// pass it on. The one way a member's record gets in, whichever route it
/// was sent to.
pub(crate) fn submit_envelope(
    state: &ApiState,
    requester: &[u8; PUBKEY_SIZE],
    envelope: &Envelope,
) -> Result<Submitted, Response> {
    if let Err(e) = validation::gossip_validate_envelope(
        envelope,
        &state.validation_config,
        now_epoch(),
    ) {
        let result = Err(e);
        let reason = validation::gossip_validation_error_string(&result);
        content_reject("submit", &format!("envelope validation failed: {reason}"));
        return Err(Response::json_error(400, reason));
    }
    let header = envelope.header.as_ref().expect("validated envelope has header");
    let content_type = header.content_type;
    let kind = crate::content::kind(content_type);
    if state.is_neighborhood && house_only_content_type(content_type) {
        content_reject(
            "submit",
            &format!("content type {content_type} is house-only and absent in the neighborhood"),
        );
        return Err(Response::json_error(404, "Not Found in the neighborhood"));
    }
    // Dedup digest and usual expiry are pure functions of the
    // envelope; compute them before taking the lock.
    let digest = crate::store::location_store_compute_digest_envelope(envelope);
    let usual = validation::gossip_validation_expiration(envelope, &state.validation_config);
    // One lock for guest standing, the chain check, and the save:
    // `state.store` (`Arc<Mutex<Store>>`, taken only via
    // `crate::store::lock_store`) is the existing single owner of the
    // envelope store and of every projection the chain check reads
    // (e.g. `game_records`, via `Store::game_setout` /
    // `game_chain_len`). Holding that one guard from
    // `kind.check_submitted` (which runs `check_chain` against the
    // projection) through save + mark-seen + projection makes
    // check-and-save atomic: a second submit with the same seq can
    // only run its chain check after the first has saved and
    // projected, so it sees the new chain length and is refused. No
    // second lock or writer is added.
    let record = {
        let store = crate::store::lock_store(&state.store);
        // Guest-only callers (active visit, not a member-family key)
        // may submit only shared-space content. Announcements stay
        // read-only for guests, and games, calls, watch, lobby, and
        // every house-only type stay refused.
        {
            let standing = store.membership().is_guest_only(requester, now_epoch());
            let guest_only = match standing {
                Ok(v) => v,
                Err(e) => {
                    content_reject(
                        "submit",
                        &format!("store error reading guest standing: {e}"),
                    );
                    return Err(Response::json_error(500, "Store error"));
                }
            };
            if guest_only && !guest_shared_submit_content_type(content_type) {
                content_reject(
                    "submit",
                    &format!("content type {content_type} is not a guest shared-space type"),
                );
                return Err(Response::json_error(403, "Guests may only use shared spaces"));
            }
        }
        if state.relay_mode && !relay_allows_content_type(content_type) {
            eprintln!(
                "relay: refused content type {} ({}) — unencrypted records are not carried by the relay; nothing stored",
                content_type,
                crate::gossip::envelope_content_type_name(content_type)
            );
            return Err(Response::json_error(403, "relay serves encrypted traffic only"));
        }
        let Some(kind) = kind.filter(|k| k.rules().members_may_submit) else {
            content_reject(
                "submit",
                &format!("content type {content_type} is not one members submit"),
            );
            return Err(Response::json_error(
                400,
                &format!("Content type {content_type} is not accepted here"),
            ));
        };
        let here = Here {
            store: &store,
            blob_dir: &state.blob_dir,
            scanner: state.scanner.as_deref(),
            light: state.dataset_light,
        };
        let record = match kind.check_submitted(&here, envelope, requester, now_epoch()) {
            Ok(record) => record,
            Err(refusal) => {
                content_reject(&format!("submit {}", kind.rules().name), &refusal.message);
                return Err(Response::content_refused(&refusal));
            }
        };
        // Dedup + store, mirroring gossip ingest steps 3-4, still
        // under the same guard as the chain check above.
        let expires_at = record.keep.expires_at(usual);
        match store.gossip_store_has_seen(&digest) {
            Ok(true) => return Ok(Submitted::Duplicate),
            Ok(false) => {}
            Err(_) => return Err(Response::json_error(500, "Internal error")),
        }
        if store.gossip_store_save_envelope(envelope, expires_at).is_err() {
            return Err(Response::json_error(500, "Storage failed"));
        }
        if let Err(e) = store.gossip_store_mark_seen(&digest, expires_at) {
            content_reject("submit", &format!("mark_seen failed: {e}"));
            return Err(Response::json_error(500, "Store error"));
        }
        if let Some(Then::LogShare(share)) = &record.then {
            if let Err(e) = crate::sessions::log_share(&store, share, envelope) {
                content_reject("submit", &format!("logging the share failed: {e}"));
                return Err(Response::json_error(500, "Store error"));
            }
        }
        if let Some(table) = kind.rules().table {
            content_project_or_fail(table.name, (table.project)(&store))?;
        }
        record
    };
    match record.then {
        // Fire-and-forget on a spawned thread, never on this request
        // path: a wake failure never changes this response. Phones ring
        // for their family only; a neighborhood holds none.
        Some(Then::Wake(member)) => {
            if let Some(service) = state.wake_service.as_ref().filter(|_| !state.is_neighborhood) {
                crate::push::WakeService::spawn_ring_member(
                    service.clone(),
                    state.store.clone(),
                    member,
                );
            }
        }
        // The sweep is idempotent and also runs on blob reads and
        // writes, so a failure here is only logged.
        Some(Then::FreeFiles) => {
            let store = crate::store::lock_store(&state.store);
            if let Err(e) = crate::blobs::sweep_tombstoned_blobs(&store, &state.blob_dir) {
                eprintln!("api blobs: tombstone sweep failed: {e}");
            }
        }
        // Logged above, with the envelope.
        Some(Then::LogShare(_)) | None => {}
    }
    notify_content_event(state, envelope, &record.owner);
    Ok(Submitted::Accepted)
}

/// Notify one just-accepted content record through the push
/// module's one decision point. Only member-visible happenings
/// notify: an announcement reaches the dataset, a photo on the wall
/// reaches it too (photo_wall, Off by default), a game setout
/// invites its other players, a move tells the game's other
/// players it may be their turn, resign/finish ends the game
/// for them, and a TV starting to play invites the household
/// to the couch. Every other type stays silent here, exactly
/// as before. Best-effort: failures only log, never fail the
/// submit that stored the record.
fn notify_content_event(state: &ApiState, envelope: &Envelope, owner: &[u8]) {
    let Some(header) = &envelope.header else { return };
    let Ok(actor) = <[u8; PUBKEY_SIZE]>::try_from(owner) else {
        return;
    };
    let notify = |category: crate::push::Category,
                  targets: Vec<[u8; PUBKEY_SIZE]>,
                  personal: bool| {
        if !targets.is_empty() {
            crate::push::notify(state, category, &actor, &targets, personal);
        }
    };
    match header.content_type {
        crate::intercom::CONTENT_HOUSE_ANNOUNCEMENT => {
            let targets = {
                let store = crate::store::lock_store(&state.store);
                crate::push::dataset_member_pubkeys(&store, state.is_neighborhood)
                    .unwrap_or_default()
            };
            notify(crate::push::Category::Announcement, targets, false);
        }
        // A new photo on the wall: the photo_wall category, which stays
        // Off unless a person turns it on (notifications design), so by
        // default nothing is queued or sent; with it on, the phone hears of
        // the photo like any other notice. The notice text is the fixed
        // category line, never the caption.
        crate::photoposts::CONTENT_PHOTO_POST => {
            let targets = {
                let store = crate::store::lock_store(&state.store);
                crate::push::dataset_member_pubkeys(&store, state.is_neighborhood)
                    .unwrap_or_default()
            };
            notify(crate::push::Category::PhotoWall, targets, false);
        }
        crate::games::CONTENT_GAME_RECORD => {
            let Ok(record) =
                crate::proto::GameRecord::decode(envelope.payload_ciphertext.as_slice())
            else {
                return;
            };
            let player_keys = |players: &[Vec<u8>]| -> Vec<[u8; PUBKEY_SIZE]> {
                players
                    .iter()
                    .filter_map(|p| <[u8; PUBKEY_SIZE]>::try_from(p.as_slice()).ok())
                    .collect()
            };
            match record.kind.as_str() {
                "setout" => notify(
                    crate::push::Category::GameInvite,
                    player_keys(&record.players),
                    true,
                ),
                "move" => {
                    let players = {
                        let store = crate::store::lock_store(&state.store);
                        store
                            .game_setout(&record.game_id)
                            .ok()
                            .flatten()
                            .map(|setout| player_keys(&setout.players))
                            .unwrap_or_default()
                    };
                    notify(crate::push::Category::YourTurn, players, true);
                }
                "resign" | "finish" => {
                    let players = {
                        let store = crate::store::lock_store(&state.store);
                        store
                            .game_setout(&record.game_id)
                            .ok()
                            .flatten()
                            .map(|setout| player_keys(&setout.players))
                            .unwrap_or_default()
                    };
                    notify(crate::push::Category::GameEnded, players, false);
                }
                _ => {}
            }
        }
        crate::tv::CONTENT_TV_STATE => {
            let Ok(record) =
                crate::proto::TvState::decode(envelope.payload_ciphertext.as_slice())
            else {
                return;
            };
            if record.status == "playing" {
                let targets = {
                    let store = crate::store::lock_store(&state.store);
                    crate::push::dataset_member_pubkeys(&store, state.is_neighborhood)
                        .unwrap_or_default()
                };
                notify(crate::push::Category::WatchInvite, targets, false);
            }
        }
        _ => {}
    }
}

/// `GET /content/recent?for=<pubkey>&content_type=<n>&limit=<n>`
/// — the client half of the sync path (DESIGN.md §5): envelopes
/// from the gossip envelope store that were sent by, or
/// addressed to, the `for` key. `for` must be the requester's
/// own member key or one of the requester's devices — this is
/// how a device picks up the group key shares addressed to it
/// (content type 25, the default). Returns the serialized
/// envelopes as hex in a JSON body, newest first.
/// Whether a content type is a signed household record
/// with no per-recipient keywraps, readable by every
/// enrolled member (see handle_content_recent).
pub(crate) fn is_broadcast_content_type(content_type: u32) -> bool {
    crate::content::kind(content_type).is_some_and(|k| k.rules().members_read_all)
}

pub(crate) fn handle_content_recent(state: &ApiState, request: &Request) -> Response {
    let requester = match authenticate_enrolled(state, request, "content recent") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let Some(for_key) = query_pubkey(request, "for") else {
        content_reject("recent", "missing or invalid for query variable");
        return Response::json_error(400, "Missing or invalid for");
    };
    let content_type: u32 = match request.query_var("content_type") {
        Some(v) => match v.parse::<u32>() {
            Ok(n) => n,
            Err(_) => {
                content_reject("recent", "invalid content_type query variable");
                return Response::json_error(400, "Invalid content_type");
            }
        },
        None => crate::sessions::CONTENT_GROUP_KEY_SHARE,
    };
    let limit = query_limit(request, 100);
    {
        let store = crate::store::lock_store(&state.store);
        let allowed = if for_key == requester {
            true
        } else {
            match store.device_list(&requester) {
                Ok(devices) => devices.iter().any(|d| d.device_pubkey == for_key),
                Err(e) => {
                    content_reject("recent", &format!("store error listing devices: {e}"));
                    return Response::json_error(500, "Store error");
                }
            }
        };
        if !allowed {
            content_reject(
                "recent",
                &format!(
                    "{} may not fetch content for {} (not the member or their device)",
                    hex_encode(&requester),
                    hex_encode(&for_key)
                ),
            );
            return Response::json_error(403, "Forbidden");
        }
        // Guest-only callers (active visit, not a member-family
        // key) may read only shared-space types here. Without
        // this fence the broadcast branch below would hand a
        // guest every watch/TV/game/call record on the hood
        // store, above the fledgling ceiling.
        if !guest_shared_read_content_type(content_type) {
            match store.membership().is_guest_only(&requester, now_epoch()) {
                Ok(true) => {
                    content_reject(
                        "recent",
                        &format!("content type {content_type} is not a guest shared-space type"),
                    );
                    return Response::json_error(403, "Guests may only use shared spaces");
                }
                Ok(false) => {}
                Err(e) => {
                    content_reject(
                        "recent",
                        &format!("store error reading guest standing: {e}"),
                    );
                    return Response::json_error(500, "Store error");
                }
            }
        }
    }
    let stored = {
        let store = crate::store::lock_store(&state.store);
        // Signed household records (events, reactions,
        // locations, watch/TV/game/call-note records) carry
        // no per-recipient keywraps: every enrolled member
        // may read them, so their listing is household-wide.
        // Addressed content (key shares and the like) keeps
        // the sender/recipient filter.
        let fetched = if content_type == crate::sessions::CONTENT_GROUP_KEY_SHARE {
            let sessions = match crate::sessions::saved::asked_sessions(request) {
                Ok(sessions) => sessions,
                Err(refused) => return refused,
            };
            store.shares_for_phone(&for_key, sessions.as_deref(), limit).map(|shares| {
                shares
                    .iter()
                    .map(|envelope| crate::proto::StoredEnvelope {
                        content_type,
                        timestamp: envelope.header.as_ref().map(|h| h.timestamp).unwrap_or(0),
                        envelope: envelope.encode_to_vec(),
                        ..Default::default()
                    })
                    .collect()
            })
        } else if is_broadcast_content_type(content_type) {
            store.gossip_store_fetch_recent_envelopes_by_type(content_type, 1000)
        } else {
            store.gossip_store_fetch_recent_envelopes_for_user(&for_key, 1000)
        };
        match fetched {
            Ok(s) => s,
            Err(_) => return Response::json_error(500, "Store error"),
        }
    };
    let now = now_epoch();
    let envelopes: Vec<serde_json::Value> = stored
        .iter()
        // Call signals are transient relay traffic, never
        // content: they never appear in a content listing.
        .filter(|s| s.content_type == content_type && s.content_type != crate::calls::CONTENT_CALL_SIGNAL)
        // An announcement whose time is up is hidden here as on
        // GET /announcements (it stays stored and still syncs).
        .filter(|s| {
            s.content_type != crate::intercom::CONTENT_HOUSE_ANNOUNCEMENT
                || Envelope::decode(&s.envelope[..])
                    .is_ok_and(|e| crate::intercom::envelope_still_shows(&e, now))
        })
        .take(limit as usize)
        .map(|s| {
            json!({
                "content_type": s.content_type,
                "timestamp": s.timestamp,
                "envelope": hex_encode(&s.envelope),
            })
        })
        .collect();
    let count = envelopes.len();
    Response::json(
        200,
        json!({
            "for": hex_encode(&for_key),
            "content_type": content_type,
            "envelopes": envelopes,
            "count": count,
        })
        .to_string(),
    )
}
