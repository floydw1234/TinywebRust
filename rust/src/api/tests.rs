mod box_address;
mod content_kinds;
mod event_routes;
mod game_routes;
mod kept_chats;
mod for_whom;
mod parent_chats;
mod phone_proof;
mod uploads_from_strangers;
mod vouchers;
mod watch_routes;

use super::*;
use crate::neighborhood::tables::nid;
use crate::proto::{
    BlobAnnouncement, CalendarEvent, DeviceCertificate, Envelope, MemberLocation,
    Message, MessageList, MessageReaction,
};
use ed25519_dalek::{Signer, SigningKey};
use std::net::{TcpListener, TcpStream};
use std::collections::HashMap;
use std::io::Write;
use prost::Message as _;
use sha2::{Digest, Sha256};

// --- accept loop: a failed accept never stops the server ---

/// Feeds `run_accept_loop` a scripted sequence of accept results.
/// After the script runs out, clears `running` (a real `stop()`).
fn run_scripted_accept_loop(
    script: Vec<std::io::Result<u32>>,
) -> (Vec<u32>, usize) {
    let running = AtomicBool::new(true);
    let mut script = std::collections::VecDeque::from(script);
    let mut calls = 0usize;
    let mut handled = Vec::new();
    run_accept_loop(
        &running,
        "test",
        || {
            calls += 1;
            match script.pop_front() {
                Some(r) => r,
                None => {
                    running.store(false, Ordering::SeqCst);
                    Err(std::io::ErrorKind::WouldBlock.into())
                }
            }
        },
        |conn| handled.push(conn),
    );
    (handled, calls)
}

#[test]
fn accept_loop_keeps_serving_after_failed_accepts() {
    // EMFILE (out of file descriptors), an aborted handshake, and
    // an unclassified error, each followed by a good connection.
    let (handled, calls) = run_scripted_accept_loop(vec![
        Ok(1),
        Err(std::io::Error::from_raw_os_error(24)),
        Ok(2),
        Err(std::io::ErrorKind::ConnectionAborted.into()),
        Err(std::io::ErrorKind::ConnectionReset.into()),
        Ok(3),
        Err(std::io::Error::other("something unexpected")),
        Err(std::io::ErrorKind::WouldBlock.into()),
        Ok(4),
    ]);
    assert_eq!(handled, vec![1, 2, 3, 4], "every connection after an error is still served");
    assert_eq!(calls, 10, "loop ran through the whole script and stopped only on stop()");
}

#[test]
fn accept_loop_stops_on_shutdown() {
    let running = AtomicBool::new(false);
    let mut calls = 0;
    run_accept_loop(
        &running,
        "test",
        || -> std::io::Result<()> {
            calls += 1;
            Ok(())
        },
        |_| {},
    );
    assert_eq!(calls, 0, "a stopped server does not accept");
}

#[test]
fn accept_loop_stops_mid_run_when_stopped() {
    let running = AtomicBool::new(true);
    let mut handled = 0;
    run_accept_loop(
        &running,
        "test",
        || -> std::io::Result<u32> { Ok(7) },
        |_| {
            handled += 1;
            if handled == 3 {
                running.store(false, Ordering::SeqCst);
            }
        },
    );
    assert_eq!(handled, 3, "stop() takes effect before the next accept");
}

fn test_state() -> (ApiState, [u8; 32], SigningKey) {
    reset_test_sign_timestamp_counter();
    let store = Store::open_in_memory().unwrap();
    store.init_schema().unwrap();
    let signing = SigningKey::from_bytes(&[7u8; 32]);
    let pubkey = signing.verifying_key().to_bytes();
    // Register the test user (users.pubkey is hex text in the DB).
    store
        .connection()
        .execute(
            "INSERT INTO users (pubkey, username, is_active) VALUES (?1, 'alice', 1)",
            rusqlite::params![hex_encode(&pubkey)],
        )
        .unwrap();
    let state = ApiState::new(
        Arc::new(Mutex::new(store)),
        GossipValidationConfig {
            max_clock_skew_seconds: 300,
            message_ttl_seconds: 30 * 24 * 60 * 60,
            max_payload_bytes: 1024 * 1024,
        },
    );
    (state, pubkey, signing)
}

thread_local! {
    static TEST_AUTH_TS_BUMP: std::cell::Cell<u64> = std::cell::Cell::new(0);
}

fn reset_test_sign_timestamp_counter() {
    TEST_AUTH_TS_BUMP.with(|n| n.set(0));
}

fn test_sign_timestamp(timestamp: u64) -> u64 {
    let wall = now_epoch();
    if timestamp < wall.saturating_sub(REQUEST_TIMESTAMP_WINDOW)
        || timestamp > wall.saturating_add(REQUEST_FUTURE_SKEW)
    {
        return timestamp;
    }
    TEST_AUTH_TS_BUMP.with(|n| {
        let bump = n.get();
        n.set(bump + 1);
        timestamp.saturating_add(bump)
    })
}

fn signed_request(
    signing: &SigningKey,
    pubkey: &[u8; 32],
    method: &str,
    path: &str,
    query: &str,
    timestamp: u64,
) -> Request {
    signed_request_with_body(signing, pubkey, method, path, query, timestamp, &[])
}

fn signed_request_with_body(
    signing: &SigningKey,
    pubkey: &[u8; 32],
    method: &str,
    path: &str,
    query: &str,
    timestamp: u64,
    body: &[u8],
) -> Request {
    let timestamp = test_sign_timestamp(timestamp);
    let digest = compute_request_digest(
        method,
        path,
        query,
        &timestamp.to_string(),
        pubkey,
        body,
    );
    let signature = signing.sign(&digest).to_bytes();
    let mut headers = HashMap::new();
    headers.insert("x-user-pubkey".to_string(), hex_encode(pubkey));
    headers.insert("x-signature".to_string(), hex_encode(&signature));
    headers.insert("x-timestamp".to_string(), timestamp.to_string());
    Request {
        method: method.to_string(),
        path: path.to_string(),
        query: query.to_string(),
        headers,
        body: body.to_vec(),
    }
}

fn signed_request_with_nonce(
    signing: &SigningKey,
    pubkey: &[u8; 32],
    method: &str,
    path: &str,
    query: &str,
    timestamp: u64,
    body: &[u8],
    nonce: Option<&[u8; 16]>,
) -> Request {
    let timestamp = test_sign_timestamp(timestamp);
    let digest = compute_request_digest_with_nonce(
        method,
        path,
        query,
        &timestamp.to_string(),
        pubkey,
        nonce,
        body,
    );
    let signature = signing.sign(&digest).to_bytes();
    let mut headers = HashMap::new();
    headers.insert("x-user-pubkey".to_string(), hex_encode(pubkey));
    headers.insert("x-signature".to_string(), hex_encode(&signature));
    headers.insert("x-timestamp".to_string(), timestamp.to_string());
    if let Some(nonce) = nonce {
        headers.insert("x-nonce".to_string(), hex_encode(nonce));
    }
    Request {
        method: method.to_string(),
        path: path.to_string(),
        query: query.to_string(),
        headers,
        body: body.to_vec(),
    }
}

fn insert_test_device(
    store: &Store,
    member: &[u8; 32],
    device: &[u8; 32],
    member_signing: &SigningKey,
) {
    let now = now_epoch();
    let mut ks = crate::keystore::Keystore::new();
    let mut secret = [0u8; 64];
    secret[..32].copy_from_slice(&member_signing.to_bytes());
    secret[32..].copy_from_slice(member);
    ks.load_raw_ed25519_keypair(&secret).unwrap();
    let cert = crate::identity::create_device_certificate(&ks, device, "phone", now, 0)
        .unwrap();
    store.device_add(&cert, now).unwrap();
}

fn bare_request(method: &str, path: &str) -> Request {
    Request {
        method: method.to_string(),
        path: path.to_string(),
        query: String::new(),
        headers: HashMap::new(),
        body: Vec::new(),
    }
}

#[test]
fn request_digest_matches_manual_sha256() {
    let pubkey = [3u8; 32];
    let body = b"payload";
    let body_hash: [u8; 32] = Sha256::digest(body).into();
    let mut hasher = Sha256::new();
    hasher.update(b"TWREQUEST\0");
    hasher.update(b"GET");
    hasher.update(b"/messages/recent");
    hasher.update(b"user=ab");
    hasher.update(b"1700000000");
    hasher.update(pubkey);
    hasher.update(body_hash);
    let expected: [u8; 32] = hasher.finalize().into();
    assert_eq!(
        compute_request_digest(
            "GET",
            "/messages/recent",
            "user=ab",
            "1700000000",
            &pubkey,
            body,
        ),
        expected
    );
}

#[test]
fn setup_api_doc_twrequest_digest_known_answer() {
    // Doc-derived: SETUP_API.md must describe the body-bound
    // digest the server actually verifies, not the legacy form.
    let doc = include_str!("../../SETUP_API.md");
    let documented = "SHA256(\"TWREQUEST\\0\" || method || path || query-if-non-empty || timestamp-literal || pubkey32 || nonce16-if-X-Nonce-present || SHA256(body))";
    assert!(
        doc.matches(documented).count() >= 2,
        "both SETUP_API.md TWREQUEST passages must document the body-bound digest"
    );
    assert!(
        !doc.contains("|| query || timestamp || pubkey)`"),
        "the pre-body-binding digest must not be documented as current"
    );
    // Known answer following the documented layout for an
    // empty-body GET (body hash is still appended).
    let pubkey = [3u8; 32];
    let empty_hash: [u8; 32] = Sha256::digest(b"").into();
    let mut hasher = Sha256::new();
    hasher.update(b"TWREQUEST\0");
    hasher.update(b"GET");
    hasher.update(b"/enroll/pending");
    // No query bytes (empty query), literal timestamp string.
    hasher.update(b"1700000000");
    hasher.update(pubkey);
    hasher.update(empty_hash);
    let expected: [u8; 32] = hasher.finalize().into();
    assert_eq!(
        compute_request_digest("GET", "/enroll/pending", "", "1700000000", &pubkey, b""),
        expected
    );
    // The legacy (documented-before) digest differs and is rejected
    // by construction: it lacks the body-hash term.
    assert_ne!(
        compute_request_digest_legacy("GET", "/enroll/pending", "", "1700000000", &pubkey),
        expected
    );
}

#[test]
fn valid_signed_request_accepted() {
    let (state, pubkey, signing) = test_state();
    let now = now_epoch();
    let req = signed_request(
        &signing,
        &pubkey,
        "GET",
        "/messages/recent",
        &format!("user={}", hex_encode(&pubkey)),
        now,
    );
    let store = state.store.lock().unwrap();
    assert_eq!(
        validate_request_auth_at(&req, &store, &state.request_replay_cache, now),
        Ok(pubkey)
    );
}

#[test]
fn stale_and_future_timestamps_rejected() {
    let (state, pubkey, signing) = test_state();
    let now = 1_700_000_000u64;
    let store = state.store.lock().unwrap();
    let stale = signed_request(&signing, &pubkey, "GET", "/health", "", now - 301);
    assert_eq!(
        validate_request_auth_at(&stale, &store, &state.request_replay_cache, now),
        Err(RequestAuthResult::ExpiredTimestamp)
    );
    // Boundary: exactly 300s old is still inside the window.
    let edge = signed_request(&signing, &pubkey, "GET", "/health", "", now - 300);
    assert_eq!(
        validate_request_auth_at(&edge, &store, &state.request_replay_cache, now),
        Ok(pubkey)
    );
    let future = signed_request(&signing, &pubkey, "GET", "/health", "", now + 61);
    assert_eq!(
        validate_request_auth_at(&future, &store, &state.request_replay_cache, now),
        Err(RequestAuthResult::FutureTimestamp)
    );
}

#[test]
fn tampered_signature_and_wrong_path_rejected() {
    let (state, pubkey, signing) = test_state();
    let now = now_epoch();
    let store = state.store.lock().unwrap();
    // Signed for one path, presented for another.
    let mut req = signed_request(&signing, &pubkey, "GET", "/messages/recent", "", now);
    req.path = "/messages/conversations".to_string();
    assert_eq!(
        validate_request_auth_at(&req, &store, &state.request_replay_cache, now),
        Err(RequestAuthResult::InvalidSignature)
    );
    // Query is part of the digest too.
    let mut req = signed_request(&signing, &pubkey, "GET", "/messages/recent", "user=aa", now);
    req.query = "user=bb".to_string();
    assert_eq!(
        validate_request_auth_at(&req, &store, &state.request_replay_cache, now),
        Err(RequestAuthResult::InvalidSignature)
    );
}

#[test]
fn tampered_request_body_rejected() {
    let (state, pubkey, signing) = test_state();
    let now = 1_700_000_000;
    let store = state.store.lock().unwrap();
    let body = b"original";
    let req = signed_request_with_body(
        &signing,
        &pubkey,
        "POST",
        "/messages/submit",
        "",
        now,
        body,
    );
    let mut tampered = req.clone();
    tampered.body = b"tampered".to_vec();
    assert_eq!(
        validate_request_auth_at(
            &tampered,
            &store,
            &state.request_replay_cache,
            now,
        ),
        Err(RequestAuthResult::InvalidSignature)
    );
    assert_eq!(
        validate_request_auth_at(&req, &store, &state.request_replay_cache, now),
        Ok(pubkey)
    );
}

#[test]
fn replayed_signed_request_rejected() {
    let (state, pubkey, signing) = test_state();
    let now = 1_700_000_000;
    let store = state.store.lock().unwrap();
    let req = signed_request(&signing, &pubkey, "GET", "/health", "", now);
    assert_eq!(
        validate_request_auth_at(&req, &store, &state.request_replay_cache, now),
        Ok(pubkey)
    );
    assert_eq!(
        validate_request_auth_at(&req, &store, &state.request_replay_cache, now),
        Err(RequestAuthResult::ReplayDetected)
    );
}

#[test]
fn nonce_digest_inserts_raw_nonce_after_pubkey() {
    let pubkey = [3u8; 32];
    let nonce = [0xabu8; 16];
    let body = b"payload";
    let body_hash: [u8; 32] = Sha256::digest(body).into();
    let mut hasher = Sha256::new();
    hasher.update(b"TWREQUEST\0");
    hasher.update(b"GET");
    hasher.update(b"/messages/recent");
    hasher.update(b"user=ab");
    hasher.update(b"1700000000");
    hasher.update(pubkey);
    hasher.update(nonce);
    hasher.update(body_hash);
    let expected: [u8; 32] = hasher.finalize().into();
    assert_eq!(
        compute_request_digest_with_nonce(
            "GET",
            "/messages/recent",
            "user=ab",
            "1700000000",
            &pubkey,
            Some(&nonce),
            body,
        ),
        expected
    );
    // Absent nonce is exactly the legacy digest.
    assert_eq!(
        compute_request_digest_with_nonce(
            "GET",
            "/messages/recent",
            "user=ab",
            "1700000000",
            &pubkey,
            None,
            body,
        ),
        compute_request_digest(
            "GET",
            "/messages/recent",
            "user=ab",
            "1700000000",
            &pubkey,
            body,
        )
    );
}

#[test]
fn nonce_different_nonces_identical_requests_both_pass() {
    let (state, pubkey, signing) = test_state();
    let now = 1_700_000_000;
    let store = state.store.lock().unwrap();
    let nonce_a = [0x11u8; 16];
    let nonce_b = [0x22u8; 16];
    let req_a = signed_request_with_nonce(
        &signing, &pubkey, "GET", "/health", "", now, &[], Some(&nonce_a),
    );
    let req_b = signed_request_with_nonce(
        &signing, &pubkey, "GET", "/health", "", now, &[], Some(&nonce_b),
    );
    assert_eq!(
        validate_request_auth_at(&req_a, &store, &state.request_replay_cache, now),
        Ok(pubkey)
    );
    assert_eq!(
        validate_request_auth_at(&req_b, &store, &state.request_replay_cache, now),
        Ok(pubkey)
    );
}

#[test]
fn nonce_same_nonce_twice_rejected_as_replay() {
    let (state, pubkey, signing) = test_state();
    let now = 1_700_000_000;
    let store = state.store.lock().unwrap();
    let nonce = [0x33u8; 16];
    let req = signed_request_with_nonce(
        &signing, &pubkey, "GET", "/health", "", now, &[], Some(&nonce),
    );
    assert_eq!(
        validate_request_auth_at(&req, &store, &state.request_replay_cache, now),
        Ok(pubkey)
    );
    // Identical replay.
    assert_eq!(
        validate_request_auth_at(&req, &store, &state.request_replay_cache, now),
        Err(RequestAuthResult::ReplayDetected)
    );
    // Re-signed with a different timestamp (different signature)
    // but the same nonce: still a replay, keyed on (pubkey, nonce).
    let req2 = signed_request_with_nonce(
        &signing, &pubkey, "GET", "/health", "", now + 1, &[], Some(&nonce),
    );
    assert_eq!(
        validate_request_auth_at(&req2, &store, &state.request_replay_cache, now + 1),
        Err(RequestAuthResult::ReplayDetected)
    );
}

#[test]
fn nonce_signature_without_nonce_fails_when_header_present() {
    let (state, pubkey, signing) = test_state();
    let now = 1_700_000_000;
    let store = state.store.lock().unwrap();
    // Signed without the nonce (legacy digest), then X-Nonce added.
    let mut req = signed_request(&signing, &pubkey, "GET", "/health", "", now);
    req.headers
        .insert("x-nonce".to_string(), hex_encode(&[0x44u8; 16]));
    assert_eq!(
        validate_request_auth_at(&req, &store, &state.request_replay_cache, now),
        Err(RequestAuthResult::InvalidSignature)
    );
}

#[test]
fn nonce_malformed_is_auth_failure() {
    let (state, pubkey, signing) = test_state();
    let now = 1_700_000_000;
    let store = state.store.lock().unwrap();
    for bad in [
        "",
        "abcd",
        "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "aabbccddeeff001122334455667788990",
    ] {
        let mut req = signed_request_with_nonce(
            &signing,
            &pubkey,
            "GET",
            "/health",
            "",
            now,
            &[],
            Some(&[0x55u8; 16]),
        );
        req.headers.insert("x-nonce".to_string(), bad.to_string());
        assert_eq!(
            validate_request_auth_at(&req, &store, &state.request_replay_cache, now),
            Err(RequestAuthResult::InvalidNonce),
            "nonce {bad:?} must be an auth failure"
        );
    }
}

#[test]
fn nonce_legacy_requests_behave_as_before() {
    let (state, pubkey, signing) = test_state();
    let now = 1_700_000_000;
    let store = state.store.lock().unwrap();
    // No X-Nonce header at all: valid request passes.
    let req = signed_request(&signing, &pubkey, "GET", "/health", "", now);
    assert!(!req.headers.contains_key("x-nonce"));
    assert_eq!(
        validate_request_auth_at(&req, &store, &state.request_replay_cache, now),
        Ok(pubkey)
    );
    // Signature-keyed replay still applies without a nonce.
    assert_eq!(
        validate_request_auth_at(&req, &store, &state.request_replay_cache, now),
        Err(RequestAuthResult::ReplayDetected)
    );
    // A distinct legacy request (different timestamp/signature) passes.
    let req2 = signed_request(&signing, &pubkey, "GET", "/health", "", now + 1);
    assert_eq!(
        validate_request_auth_at(&req2, &store, &state.request_replay_cache, now + 1),
        Ok(pubkey)
    );
}

#[test]
fn legacy_twrequest_signature_rejected() {
    let (state, pubkey, signing) = test_state();
    let now = 1_700_000_000;
    let device = SigningKey::from_bytes(&[5u8; 32])
        .verifying_key()
        .to_bytes();
    {
        let store = state.store.lock().unwrap();
        insert_test_device(&store, &pubkey, &device, &signing);
    }
    let digest = compute_request_digest_legacy("GET", "/health", "", &now.to_string(), &pubkey);
    let signature = signing.sign(&digest).to_bytes();
    let mut headers = HashMap::new();
    headers.insert("x-user-pubkey".to_string(), hex_encode(&pubkey));
    headers.insert("x-signature".to_string(), hex_encode(&signature));
    headers.insert("x-timestamp".to_string(), now.to_string());
    let req = Request {
        method: "GET".into(),
        path: "/health".into(),
        query: String::new(),
        headers,
        body: b"not-covered-by-legacy".to_vec(),
    };
    let store = state.store.lock().unwrap();
    assert_eq!(
        validate_request_auth_at(&req, &store, &state.request_replay_cache, now),
        Err(RequestAuthResult::InvalidSignature)
    );
}

#[test]
fn is_enrolled_requires_currently_trusted_device() {
    let (state, pubkey, signing) = test_state();
    let device = SigningKey::from_bytes(&[6u8; 32]).verifying_key().to_bytes();
    let device2 = SigningKey::from_bytes(&[8u8; 32]).verifying_key().to_bytes();
    let store = state.store.lock().unwrap();
    assert!(!store.membership().is_enrolled(&pubkey, now_epoch()).unwrap());
    insert_test_device(&store, &pubkey, &device, &signing);
    assert!(store.membership().is_enrolled(&pubkey, now_epoch()).unwrap());
    store.device_revoke(&pubkey, &device, now_epoch()).unwrap();
    assert!(!store.membership().is_enrolled(&pubkey, now_epoch()).unwrap(), "revoked device must not count");
    insert_test_device(&store, &pubkey, &device2, &signing);
    assert!(store.membership().is_enrolled(&pubkey, now_epoch()).unwrap(), "second trusted device counts");
}

#[test]
fn missing_headers_and_unregistered_user_rejected() {
    let (state, pubkey, signing) = test_state();
    let now = now_epoch();
    let store = state.store.lock().unwrap();
    let bare = bare_request("GET", "/messages/recent");
    assert_eq!(
        validate_request_auth_at(&bare, &store, &state.request_replay_cache, now),
        Err(RequestAuthResult::MissingPubkey)
    );
    let mut no_sig = signed_request(&signing, &pubkey, "GET", "/x", "", now);
    no_sig.headers.remove("x-signature");
    assert_eq!(
        validate_request_auth_at(&no_sig, &store, &state.request_replay_cache, now),
        Err(RequestAuthResult::MissingSignature)
    );
    let mut bad_pk = signed_request(&signing, &pubkey, "GET", "/x", "", now);
    bad_pk
        .headers
        .insert("x-user-pubkey".to_string(), "zzzz".to_string());
    assert_eq!(
        validate_request_auth_at(&bad_pk, &store, &state.request_replay_cache, now),
        Err(RequestAuthResult::InvalidPubkey)
    );
    // A correctly self-signed request from an unknown key.
    let stranger = SigningKey::from_bytes(&[9u8; 32]);
    let stranger_pk = stranger.verifying_key().to_bytes();
    let req = signed_request(&stranger, &stranger_pk, "GET", "/x", "", now);
    assert_eq!(
        validate_request_auth_at(&req, &store, &state.request_replay_cache, now),
        Err(RequestAuthResult::UserNotRegistered)
    );
}

#[test]
fn route_matching_matches_c_dispatch() {
    assert_eq!(route("/messages/submit"), Route::SubmitMessage);
    assert_eq!(route("/messages/recent"), Route::RecentMessages);
    assert_eq!(route("/messages/conversations"), Route::Conversations);
    assert_eq!(route("/messages/conversation"), Route::Conversation);
    assert_eq!(route("/health"), Route::Health);
    assert_eq!(route("/node/info"), Route::NodeInfo);
    assert_eq!(route("/auth/login"), Route::Login);
    assert_eq!(route("/users"), Route::Users);
    assert_eq!(route("/nope"), Route::NotFound);
    assert_eq!(route("/messages/submit/"), Route::NotFound);
}

#[test]
fn health_404_and_options_without_live_node() {
    let (state, _pubkey, _signing) = test_state();
    let health = handle_request(&state, &bare_request("GET", "/health"));
    assert_eq!(health.status, 200);
    let health_json: serde_json::Value =
        serde_json::from_slice(&health.body).expect("health json");
    assert_eq!(health_json["status"], "healthy");
    assert_eq!(health_json["service"], "tinyweb");
    assert!(health_json.get("tls_cert_sha256").is_some());

    let missing = handle_request(&state, &bare_request("GET", "/nope"));
    assert_eq!(missing.status, 404);

    let wrong_method = handle_request(&state, &bare_request("POST", "/health"));
    assert_eq!(wrong_method.status, 405);

    let submit_get = handle_request(&state, &bare_request("GET", "/messages/submit"));
    assert_eq!(submit_get.status, 405);
    assert_eq!(String::from_utf8(submit_get.body).unwrap(), "Method Not Allowed");

    // Global preflight: POST-only and GET-only method sets.
    let pre = handle_request(&state, &bare_request("OPTIONS", "/messages/submit"));
    assert_eq!(pre.status, 200);
    assert!(pre.body.is_empty());
    let methods = &pre
        .extra_headers
        .iter()
        .find(|(n, _)| n == "Access-Control-Allow-Methods")
        .unwrap()
        .1;
    assert_eq!(methods, "POST, OPTIONS");
    let pre = handle_request(&state, &bare_request("OPTIONS", "/users"));
    let methods = &pre
        .extra_headers
        .iter()
        .find(|(n, _)| n == "Access-Control-Allow-Methods")
        .unwrap()
        .1;
    assert_eq!(methods, "GET, OPTIONS");
}

#[test]
fn unauthenticated_protected_route_is_401() {
    let (state, _pubkey, _signing) = test_state();
    let resp = handle_request(&state, &bare_request("GET", "/messages/recent"));
    assert_eq!(resp.status, 401);
    assert_eq!(
        String::from_utf8(resp.body).unwrap(),
        "{\"error\":\"Missing X-User-Pubkey header\"}"
    );
}

#[test]
fn authenticated_recent_and_login_round_trip() {
    let (state, pubkey, signing) = test_state();
    let now = now_epoch();
    let query = format!("user={}", hex_encode(&pubkey));
    let req = signed_request(&signing, &pubkey, "GET", "/messages/recent", &query, now);
    let resp = handle_request(&state, &req);
    assert_eq!(resp.status, 200);
    assert_eq!(
        resp.content_type.as_deref(),
        Some("application/x-protobuf")
    );
    let list = MessageList::decode(resp.body.as_slice()).unwrap();
    assert_eq!(list.total_count, 0);

    let req = signed_request(&signing, &pubkey, "POST", "/auth/login", "", now);
    let resp = handle_request(&state, &req);
    assert_eq!(resp.status, 200);
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["status"], "success");
    assert_eq!(v["pubkey"], hex_encode(&pubkey));
}

#[test]
fn signed_requests_still_served_after_a_panic_poisoned_the_store() {
    // A handler that panics while holding the store lock poisons
    // it. Before lock_store, every later request on the dataset
    // panicked at its `.lock().unwrap()` until restart.
    let (state, pubkey, signing) = test_state();
    let held = state.store.clone();
    let crashed = std::thread::spawn(move || {
        let _guard = held.lock().unwrap();
        panic!("simulated handler panic while holding the store lock");
    })
    .join();
    assert!(crashed.is_err());
    assert!(state.store.is_poisoned());

    let now = now_epoch();
    let query = format!("user={}", hex_encode(&pubkey));
    let req = signed_request(&signing, &pubkey, "GET", "/messages/recent", &query, now);
    let resp = handle_request(&state, &req);
    assert_eq!(resp.status, 200, "auth + handler served after recovery");
    let req = signed_request(&signing, &pubkey, "POST", "/auth/login", "", now);
    assert_eq!(handle_request(&state, &req).status, 200);
    assert!(!state.store.is_poisoned(), "recovery cleared the poison");
}

// -- enrollment (Phase B3) -----------------------------------

/// A member + device identity with its member-signed device
/// certificate, built the way a joining phone builds it:
/// keys generated locally, certificate signed by the member
/// key, private keys never leaving the "device".
struct TestIdentity {
    member: SigningKey,
    device: SigningKey,
    member_pk: [u8; 32],
    device_pk: [u8; 32],
    cert: DeviceCertificate,
}

fn make_identity(member_seed: u8, device_seed: u8, label: &str, issued_at: u64) -> TestIdentity {
    let member = SigningKey::from_bytes(&[member_seed; 32]);
    let device = SigningKey::from_bytes(&[device_seed; 32]);
    let member_pk = member.verifying_key().to_bytes();
    let device_pk = device.verifying_key().to_bytes();
    let mut ks = crate::keystore::Keystore::new();
    let mut secret = [0u8; 64];
    secret[..32].copy_from_slice(&member.to_bytes());
    secret[32..].copy_from_slice(&member_pk);
    ks.load_raw_ed25519_keypair(&secret).unwrap();
    let cert =
        crate::identity::create_device_certificate(&ks, &device_pk, label, issued_at, 0)
            .unwrap();
    TestIdentity {
        member,
        device,
        member_pk,
        device_pk,
        cert,
    }
}

/// The same request, also signed by the phone it is sent from, to
/// `dataset`: empty for the family's own, `/d/<name>` for another.
fn from_phone(mut request: Request, member: &[u8; 32], phone: &SigningKey, dataset: &str) -> Request {
    let digest = compute_request_digest(
        &request.method,
        &request.path,
        &request.query,
        request.header("X-Timestamp").unwrap(),
        member,
        &request.body,
    );
    let key = phone.verifying_key().to_bytes();
    let proof = crate::devices::proof::phone_proof_digest(&digest, &key, dataset);
    let headers = &mut request.headers;
    headers.insert("x-device-pubkey".to_string(), hex_encode(&key));
    headers.insert("x-device-signature".to_string(), hex_encode(&phone.sign(&proof).to_bytes()));
    request
}

fn empty_state() -> ApiState {
    reset_test_sign_timestamp_counter();
    let store = Store::open_in_memory().unwrap();
    store.init_schema().unwrap();
    ApiState::new(
        Arc::new(Mutex::new(store)),
        GossipValidationConfig {
            max_clock_skew_seconds: 300,
            message_ttl_seconds: 30 * 24 * 60 * 60,
            max_payload_bytes: 1024 * 1024,
        },
    )
    .with_node_signing_key(Some(test_box_key()))
}

/// The node key of a test box that was given no other.
fn test_box_key() -> SigningKey {
    SigningKey::from_bytes(&[0x5Bu8; 32])
}

fn test_box() -> [u8; 32] {
    test_box_key().verifying_key().to_bytes()
}

// -- dev bench layer (dev-vite-bypass) -----------------------

fn bench_dir_fixture() -> std::path::PathBuf {
    use std::sync::atomic::{AtomicU32, Ordering as AtomicOrdering};
    static COUNTER: AtomicU32 = AtomicU32::new(0);
    let n = COUNTER.fetch_add(1, AtomicOrdering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "tinyweb-bench-test-{}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("assets")).unwrap();
    std::fs::write(dir.join("index.html"), b"<html>home</html>").unwrap();
    std::fs::write(dir.join("dev.html"), b"<html>bench</html>").unwrap();
    std::fs::write(dir.join("assets/app-a1b2c3d4.js"), b"console.log(1)").unwrap();
    std::fs::write(dir.join("style.css"), b"body{}").unwrap();
    std::fs::write(dir.join(".secret"), b"nope").unwrap();
    dir
}

fn bench_router(key: Option<&str>) -> (DatasetRouter, std::path::PathBuf) {
    let dir = bench_dir_fixture();
    let router = DatasetRouter::new(empty_state()).with_dev_bench(
        Some(dir.clone()),
        key.map(|k| k.to_string()),
    );
    (router, dir)
}

fn req_with(
    method: &str,
    path: &str,
    query: &str,
    headers: &[(&str, &str)],
) -> Request {
    Request {
        method: method.to_string(),
        path: path.to_string(),
        query: query.to_string(),
        headers: headers
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        body: Vec::new(),
    }
}

#[test]
fn bench_strip_api_prefix_table() {
    assert_eq!(strip_api_prefix("/api").as_deref(), Some("/"));
    assert_eq!(strip_api_prefix("/api/health").as_deref(), Some("/health"));
    assert_eq!(
        strip_api_prefix("/api/d/hood/health").as_deref(),
        Some("/d/hood/health")
    );
    assert_eq!(
        strip_api_prefix("/api/api/health").as_deref(),
        Some("/api/health")
    );
    assert_eq!(strip_api_prefix("/health"), None);
    assert_eq!(strip_api_prefix("/apix"), None);
}

#[test]
fn bench_gate_matrix() {
    let (router, _dir) = bench_router(Some("test-dev-key"));
    // No key: the developer page asks for it, and unsigned /api and its
    // other files 401 with Vite wording (the home page is the family's
    // web app, open to all).
    let resp = router.handle(&bare_request("GET", "/dev.html"));
    assert_eq!(resp.status, 401);
    assert!(String::from_utf8_lossy(&resp.body).contains("type=\"password\""));
    let resp = router.handle(&bare_request("GET", "/style.css"));
    assert_eq!(resp.status, 401);
    assert_eq!(
        String::from_utf8_lossy(&resp.body),
        "Unauthorized: a valid API key is required."
    );
    assert_eq!(router.handle(&bare_request("GET", "/api/health")).status, 401);
    // Wrong key everywhere: 401, no cookie set. The right one in the
    // address is no key at all: addresses are written down on the way.
    let typed = |key: &str| {
        let mut request = bare_request("POST", "/dev.html");
        request.body = format!("key={key}").into_bytes();
        router.handle(&request)
    };
    for resp in [
        typed("wrong"),
        typed(""),
        router.handle(&req_with("GET", "/dev.html", "key=test-dev-key", &[])),
    ] {
        assert_eq!(resp.status, 401);
        assert!(resp.extra_headers.iter().all(|(k, _)| k != "Set-Cookie"));
    }
    assert_eq!(
        router.handle(&req_with("GET", "/dev.html", "", &[("x-api-key", "wrong")])).status,
        401
    );
    assert_eq!(
        router
            .handle(&req_with("GET", "/dev.html", "", &[("cookie", "tw_dev_key=wrong")]))
            .status,
        401
    );
    // Header and cookie each pass; the developer page served no-cache.
    let resp = router.handle(&req_with("GET", "/dev.html", "", &[("x-api-key", "test-dev-key")]));
    assert_eq!(resp.status, 200);
    assert_eq!(resp.wire_body(), b"<html>bench</html>");
    assert!(resp
        .extra_headers
        .iter()
        .any(|(k, v)| k == "Cache-Control" && v == "no-cache"));
    let resp = router.handle(&req_with(
        "GET",
        "/dev.html",
        "",
        &[("cookie", "other=1; tw_dev_key=test-dev-key")],
    ));
    assert_eq!(resp.status, 200);
    // The right key typed -> 302 to the developer page + exact cookie
    // attributes.
    let resp = typed("test%2Ddev-key");
    assert_eq!(resp.status, 302);
    assert!(resp.extra_headers.iter().any(|(k, v)| k == "Location" && v == "/dev.html"));
    assert!(resp.extra_headers.iter().any(|(k, v)| k == "Set-Cookie"
        && v == "tw_dev_key=test-dev-key; Path=/; HttpOnly; Secure; SameSite=Lax"));
    // No other site may show the box's pages inside its own.
    for (path, key) in [("/", ""), ("/dev.html", ""), ("/dev.html", "test-dev-key"), ("/join", "")] {
        let resp = router.handle(&req_with("GET", path, "", &[("x-api-key", key)]));
        assert!(resp.extra_headers.iter().any(|(k, v)| k == "Content-Security-Policy"
            && v.contains("frame-ancestors 'none'")), "{path}");
    }
    // Root node traffic is not gated.
    assert_eq!(router.handle(&bare_request("GET", "/health")).status, 200);
    // OPTIONS preflight is answered before the gate.
    let resp = router.handle(&bare_request("OPTIONS", "/api/health"));
    assert_eq!(resp.status, 200);
    // stream_token on a non-blob path is no exemption.
    assert_eq!(
        router
            .handle(&req_with("GET", "/api/messages/recent", "stream_token=x", &[]))
            .status,
        401
    );
    // Blob path with a token present passes the gate (node then
    // 401s the unknown token itself); without a token, gate 401.
    let resp = router.handle(&req_with(
        "GET",
        "/api/blobs/nope",
        "stream_token=abc",
        &[],
    ));
    assert_ne!(
        String::from_utf8_lossy(&resp.body),
        "Unauthorized: a valid API key is required."
    );
    assert_eq!(
        router.handle(&bare_request("GET", "/api/blobs/nope")).status,
        401
    );
}

/// Will, Dec 25: the family's web app is the home page (index.html), open
/// without the dev key; only it and its files; the developer pages stay
/// locked. Its first address, upload.html, leads home.
#[test]
fn the_home_page_opens_without_the_dev_key_and_nothing_else_does() {
    for key in [Some("test-dev-key"), None] {
        let (router, dir) = bench_router(key);
        std::fs::write(dir.join("index.html"), br#"<script type="module" src="/assets/main-x1.js"></script><link rel="modulepreload" href="/assets/shared-y2.js"><link rel="stylesheet" href="/assets/shared-z3.css"><a href="https://elsewhere/assets/x.js">"#).unwrap();
        for (name, body) in [("main-x1.js", "u"), ("shared-y2.js", "s"), ("shared-z3.css", "c"), ("dev-q9.js", "o")] {
            std::fs::write(dir.join("assets").join(name), body).unwrap();
        }
        let status = |method: &str, path: &str| router.handle(&bare_request(method, path)).status;
        for page in ["/", "/index.html"] {
            assert_eq!(status("GET", page), 200, "{page} {key:?}");
            assert!(router.handle(&bare_request("GET", page)).body.starts_with(b"<script"), "{page}");
        }
        for file in ["/assets/main-x1.js", "/assets/shared-y2.js", "/assets/shared-z3.css"] {
            assert_eq!(status("GET", file), 200, "{file}");
        }
        // The old address leads home, key or no key.
        let old = router.handle(&bare_request("GET", "/upload.html"));
        assert_eq!(old.status, 302);
        assert!(old.extra_headers.iter().any(|(k, v)| k == "Location" && v == "/"));
        // Everything else stays behind the key: the developer page, its
        // files, its client routes, any other file.
        for path in ["/dev.html", "/assets/app-a1b2c3d4.js", "/assets/dev-q9.js", "/style.css", "/setup", "/some/spa/route"] {
            assert_eq!(status("GET", path), 401, "{path}");
        }
        assert_ne!(status("POST", "/index.html"), 200, "only reading it");
        // The two unsigned sign-in steps pass the gate (the box answers them
        // itself); no other unsigned API call does.
        assert_ne!(status("POST", "/api/web/signin/begin"), 401);
        assert_ne!(status("GET", "/api/web/signin/status"), 401);
        for (method, path) in [("POST", "/api/web/signin/approve"), ("GET", "/api/web/passes"), ("GET", "/api/health"), ("GET", "/api/web/signin/begin")] {
            assert_eq!(status(method, path), 401, "{method} {path}");
        }
    }
}

/// Will, Dec 26: an invite link opens the app on the join screen. Every
/// box serves both apps' association files and the /join page, with no
/// sign-in, developer key or redirect, and nothing about the family.
#[test]
fn invite_links_open_the_apps_from_every_box() {
    for key in [Some("test-dev-key"), None] {
        let (router, _dir) = bench_router(key);
        let get = |path: &str| router.handle(&bare_request("GET", path));

        let apple = get("/.well-known/apple-app-site-association");
        assert_eq!(apple.status, 200, "{key:?}");
        assert_eq!(apple.content_type.as_deref(), Some("application/json"));
        assert!(!apple.extra_headers.iter().any(|(k, _)| k == "Location"));
        let a: serde_json::Value = serde_json::from_slice(&apple.wire_body()).unwrap();
        let details = &a["applinks"]["details"][0];
        assert_eq!(details["appIDs"], json!(["RC44X9237L.win.tinyweb.tinyweb"]));
        assert_eq!(details["appID"], json!("RC44X9237L.win.tinyweb.tinyweb"));
        assert_eq!(details["components"], json!([{ "/": "/join", "comment": "Invite links" }]));
        assert_eq!(details["paths"], json!(["/join"]));

        let android = get("/.well-known/assetlinks.json");
        assert_eq!(android.status, 200);
        assert_eq!(android.content_type.as_deref(), Some("application/json"));
        let l: serde_json::Value = serde_json::from_slice(&android.wire_body()).unwrap();
        assert_eq!(l[0]["relation"], json!(["delegate_permission/common.handle_all_urls"]));
        assert_eq!(l[0]["target"]["namespace"], json!("android_app"));
        assert_eq!(l[0]["target"]["package_name"], json!("win.tinyweb.tinyweb"));
        let prints = l[0]["target"]["sha256_cert_fingerprints"].as_array().unwrap();
        assert!(!prints.is_empty());
        for p in prints {
            let p = p.as_str().unwrap();
            assert_eq!(p.len(), 32 * 3 - 1, "{p}");
            assert!(p.split(':').all(|b| b.len() == 2 && b.chars().all(|c| c.is_ascii_digit() || ('A'..='F').contains(&c))), "{p}");
        }

        let page = get("/join");
        assert_eq!(page.status, 200);
        assert_eq!(page.content_type.as_deref(), Some("text/html; charset=utf-8"));
        let html = String::from_utf8(page.wire_body()).unwrap();
        assert!(html.contains("You’re invited to join a family on Tinyweb"));
        assert!(html.contains("Open in Tinyweb"));
        assert!(html.contains("'tinyweb://join?box='"));
        assert!(html.contains("Ask the person who invited you"));
        // It never asks for the words, and loads nothing from anywhere.
        assert!(!html.contains("<input"));
        assert!(!html.contains("src=\"http") && !html.contains("href=\"http"));
        let head = router.handle(&bare_request("HEAD", "/join"));
        assert_eq!(head.status, 200);
        assert!(head.suppress_body, "HEAD sends no body");
        // Only reading them; and nearby paths are not opened by this.
        assert_ne!(router.handle(&bare_request("POST", "/join")).status, 200);
        if key.is_some() {
            assert_eq!(get("/join.html").status, 401);
            assert_eq!(get("/.well-known/other").status, 401);
        }
    }
}

#[test]
fn bench_gate_fail_closed_without_key() {
    let (router, _dir) = bench_router(None);
    assert_eq!(router.handle(&bare_request("GET", "/dev.html")).status, 401);
    assert_eq!(router.handle(&bare_request("GET", "/api/health")).status, 401);
    assert_eq!(
        router
            .handle(&req_with("GET", "/dev.html", "key=anything", &[]))
            .status,
        401
    );
    // With no key set, /?key= is just the home page, never the developer one.
    let resp = router.handle(&req_with("GET", "/", "key=anything", &[]));
    assert_eq!((resp.status, resp.body.as_slice()), (200, &b"<html>home</html>"[..]));
    // Root traffic still works fail-closed.
    assert_eq!(router.handle(&bare_request("GET", "/health")).status, 200);
}

#[test]
fn bench_twrequest_header_pass() {
    let (router, _dir) = bench_router(Some("test-dev-key"));
    let req = req_with(
        "GET",
        "/api/health",
        "",
        &[
            ("x-user-pubkey", "aa"),
            ("x-signature", "bb"),
            ("x-timestamp", "1"),
        ],
    );
    // Presence passes the gate; dispatch answers /health.
    assert_eq!(router.handle(&req).status, 200);
    // Missing one header: gate 401.
    let req = req_with(
        "GET",
        "/api/health",
        "",
        &[("x-user-pubkey", "aa"), ("x-signature", "bb")],
    );
    assert_eq!(router.handle(&req).status, 401);
    // A browser signing with its web pass key passes the bench gate the same
    // way; the box then refuses it, because no browser route covers /health
    // (403 from the box, not the gate's 401).
    let req = req_with("GET", "/api/health", "", &[("x-web-pass", "aa"), ("x-signature", "bb"), ("x-timestamp", "1")]);
    assert_eq!(router.handle(&req).status, 403);
    let req = req_with("GET", "/api/health", "", &[("x-web-pass", "aa"), ("x-signature", "bb")]);
    assert_eq!(router.handle(&req).status, 401);
}

#[test]
fn bench_static_serving_and_guards() {
    let (router, _dir) = bench_router(Some("test-dev-key"));
    let auth = [("x-api-key", "test-dev-key")];
    // Hashed asset: immutable caching + JS content type.
    let resp = router.handle(&req_with("GET", "/assets/app-a1b2c3d4.js", "", &auth));
    assert_eq!(resp.status, 200);
    assert_eq!(resp.wire_body(), b"console.log(1)");
    assert_eq!(
        resp.content_type.as_deref(),
        Some("text/javascript; charset=utf-8")
    );
    assert!(resp.extra_headers.iter().any(|(k, v)| k == "Cache-Control"
        && v == "public, max-age=31536000, immutable"));
    // Client-route fallback serves the developer page (behind the key).
    let resp = router.handle(&req_with("GET", "/some/spa/route", "", &auth));
    assert_eq!(resp.status, 200);
    assert_eq!(resp.wire_body(), b"<html>bench</html>");
    // Traversal, encoded traversal and dotfiles: JSON 404, no bytes.
    for path in ["/../.secret", "/%2e%2e/.secret", "/.secret", "/assets/../.secret"] {
        let resp = router.handle(&req_with("GET", path, "", &auth));
        assert_eq!(resp.status, 404, "{path}");
        assert_ne!(resp.body, b"nope");
        assert_eq!(resp.content_type.as_deref(), Some("application/json"));
    }
    // HEAD: headers with suppressed body.
    let resp = router.handle(&req_with("HEAD", "/", "", &auth));
    assert_eq!(resp.status, 200);
    assert!(resp.suppress_body);
    // POST / is never a file write/serve.
    let resp = router.handle(&req_with("POST", "/", "", &auth));
    assert!(resp.status == 404 || resp.status == 405);
    // ETag conditional request -> 304.
    let first = router.handle(&req_with("GET", "/style.css", "", &auth));
    let etag = first
        .extra_headers
        .iter()
        .find(|(k, _)| k == "ETag")
        .map(|(_, v)| v.clone())
        .unwrap();
    let resp = router.handle(&req_with(
        "GET",
        "/style.css",
        "",
        &[("x-api-key", "test-dev-key"), ("if-none-match", &etag)],
    ));
    assert_eq!(resp.status, 304);
    // Content-type / cache mapping units.
    assert_eq!(
        bench_content_type(std::path::Path::new("a.css")),
        "text/css; charset=utf-8"
    );
    assert_eq!(bench_cache_control("/index.html", true), "no-cache");
    assert_eq!(
        bench_cache_control("/assets/app-a1b2c3d4.js", false),
        "public, max-age=31536000, immutable"
    );
    assert!(constant_time_eq(b"key", b"key"));
    assert!(!constant_time_eq(b"key", b"kez"));
    assert!(!constant_time_eq(b"key", b"keylonger"));
}

#[test]
fn bench_api_compat_and_disabled_default() {
    let (router, _dir) = bench_router(Some("test-dev-key"));
    let auth = [("x-api-key", "test-dev-key")];
    // /api/health and /health agree.
    let via_api = router.handle(&req_with("GET", "/api/health", "", &auth));
    let direct = router.handle(&bare_request("GET", "/health"));
    assert_eq!(via_api.status, 200);
    assert_eq!(via_api.wire_body(), direct.body);
    // Unknown /api path: JSON 404, never HTML.
    let resp = router.handle(&req_with("GET", "/api/definitely-not-a-route", "", &auth));
    assert_eq!(resp.status, 404);
    assert_eq!(resp.content_type.as_deref(), Some("application/json"));
    assert_ne!(resp.body, b"<html>bench</html>");
    // Disabled by default: /api stays 404 and / stays 404.
    let plain = DatasetRouter::new(empty_state());
    assert!(!plain.bench_enabled());
    assert_eq!(plain.handle(&bare_request("GET", "/api/health")).status, 404);
    assert_eq!(plain.handle(&bare_request("GET", "/")).status, 404);
    assert_eq!(plain.handle(&bare_request("GET", "/health")).status, 200);
}

#[test]
fn bench_blob_exemption_through_router() {
    let (state, parent, _child) = blob_state("bench-blob-exempt");
    let now = now_epoch();
    let file: Vec<u8> = (0u8..100).collect();
    let blob_hex = seed_watch_item(&state, &parent, file.clone(), now);
    let other_hex = hex_encode(&[9u8; 32]);
    let resp = issue_stream_token(&state, &parent, &blob_hex);
    assert_eq!(resp.status, 200);
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    let token = v["stream_token"].as_str().unwrap().to_string();
    let dir = bench_dir_fixture();
    let router =
        DatasetRouter::new(state).with_dev_bench(Some(dir), Some("test-dev-key".to_string()));
    // No dev key: /api blob with token serves exact bytes.
    let got = router.handle(&req_with(
        "GET",
        &format!("/api/blobs/{blob_hex}"),
        &format!("stream_token={token}"),
        &[],
    ));
    assert_eq!(got.status, 200, "{}", String::from_utf8_lossy(&got.body));
    assert_eq!(got.wire_body(), file);
    // Range through the exemption.
    let mut range_req = req_with(
        "GET",
        &format!("/api/blobs/{blob_hex}"),
        &format!("stream_token={token}"),
        &[],
    );
    range_req.headers.insert("range".to_string(), "bytes=0-9".to_string());
    let ranged = router.handle(&range_req);
    assert_eq!(ranged.status, 206);
    assert_eq!(ranged.wire_body(), file[0..10].to_vec());
    assert!(ranged
        .extra_headers
        .iter()
        .any(|(k, v)| k == "Content-Range" && v == "bytes 0-9/100"));
    // HEAD through the exemption.
    let head = router.handle(&req_with(
        "HEAD",
        &format!("/api/blobs/{blob_hex}"),
        &format!("stream_token={token}"),
        &[],
    ));
    assert_eq!(head.status, 200);
    assert!(head.suppress_body);
    // Root form works too.
    let root = router.handle(&req_with(
        "GET",
        &format!("/blobs/{blob_hex}"),
        &format!("stream_token={token}"),
        &[],
    ));
    assert_eq!(root.status, 200);
    assert_eq!(root.wire_body(), file);
    // Token minted for one blob does not authorize another.
    let wrong = router.handle(&req_with(
        "GET",
        &format!("/api/blobs/{other_hex}"),
        &format!("stream_token={token}"),
        &[],
    ));
    assert_eq!(wrong.status, 401);
    assert_ne!(
        String::from_utf8_lossy(&wrong.body),
        "Unauthorized: a valid API key is required."
    );
}

#[test]
fn bench_api_dataset_prefix() {
    let (_router, founder_a, founder_b) = two_dataset_router();
    let dir = bench_dir_fixture();
    let router = _router.with_dev_bench(Some(dir), Some("test-dev-key".to_string()));
    // Signed call signed over the stripped dataset path, sent
    // via /api/d/b/... with no dev key (TWREQUEST pass).
    let req = prefixed(signed_users(&founder_b), "/api/d/b");
    assert_eq!(router.handle(&req).status, 200);
    let _ = founder_a;
}

/// The founding household at the store level (what the
/// `bootstrap-founder` CLI writes): founder member + device
/// enrolled, recovery key recorded at setup.
fn seed_founder(state: &ApiState, founder: &TestIdentity, recovery_pk: &[u8; 32], now: u64) {
    let store = state.store.lock().unwrap();
    store
        .user_register_with_role(
            &founder.member_pk,
            "Founder",
            crate::family::tables::HouseholdMemberRole::Founder,
        )
        .unwrap();
    store.device_add(&founder.cert, now).unwrap();
    store
        .recovery_approver_add(recovery_pk, "backup card", now)
        .unwrap();
    give_family_id(&store, founder);
}

/// The family id `founder`'s phone gives their family
/// (`crate::neighborhood::tables::test_family_id`), signed.
fn family_id_record(founder: &TestIdentity, at: u64) -> crate::family::tables::FamilyId {
    use ed25519_dalek::Signer as _;
    let id = crate::neighborhood::tables::test_family_id(&founder.member_pk);
    crate::family::tables::FamilyId {
        id,
        household_founder_pubkey: founder.member_pk,
        created_at: at,
        signature: founder.member.sign(&crate::identity::family_id_digest(&founder.member_pk, &id, at)).to_bytes().to_vec(),
    }
}

/// The neighborhood founder's signature on an invite, hex.
fn hood_invite_signature(founder: &TestIdentity, neighborhood_id: &[u8; 32], invite_id: &[u8; 16], expires_at: u64) -> String {
    use ed25519_dalek::Signer as _;
    hex_encode(
        &founder
            .member
            .sign(&crate::identity::neighborhood_invite_digest(&founder.member_pk, neighborhood_id, invite_id, expires_at))
            .to_bytes(),
    )
}

fn give_family_id(store: &Store, founder: &TestIdentity) {
    assert!(store.family_id_set(&family_id_record(founder, 1)).unwrap());
}

/// What founding through `/neighborhoods/create` leaves in the
/// neighborhood's own dataset, for tests about what comes after it.
fn found_on(state: &ApiState, founder: &TestIdentity, name: &str, at: u64) {
    let body: serde_json::Value = serde_json::from_slice(&multi_hood_found_body(founder, name, at)).unwrap();
    let sig = |field: &str| hex_decode(body[field].as_str().unwrap()).unwrap();
    let family = crate::neighborhood::tables::test_family_id(&founder.member_pk);
    let store = state.store.lock().unwrap();
    store
        .clan_config_set(&crate::neighborhood::tables::ClanConfig {
            neighborhood_name: name.to_string(),
            neighborhood_founder_pubkey: founder.member_pk,
            neighborhood_id: nid(name),
            founded_at: at,
            signature: sig("signature"),
        })
        .unwrap();
    store.neighborhood_member_admit(&founder.member_pk, &family, &founder.member_pk, at, &sig("admit_signature")).unwrap();
    store
        .neighborhood_member_accept(&crate::neighborhood::tables::NeighborhoodAcceptance::new(
            &founder.member_pk, &family, &founder.member_pk, &test_box(), at, &sig("accept_signature"),
        ))
        .unwrap();
    assert_eq!(
        store.neighborhood_member_try_complete(&founder.member_pk).unwrap(),
        crate::neighborhood::tables::JoinProgress::Completed
    );
    store.neighborhood_acceptance_delete(&founder.member_pk, at).unwrap();
    state.hood_homes.record_founded(&founder.member_pk, &store).unwrap();
}

fn enroll_begin(state: &ApiState, id: &TestIdentity, name: &str) -> (u16, serde_json::Value) {
    let mut req = bare_request("POST", "/enroll/begin");
    req.body = json!({
        "member_pubkey": hex_encode(&id.member_pk),
        "device_pubkey": hex_encode(&id.device_pk),
        "display_name": name,
        "device_cert": hex_encode(&id.cert.encode_to_vec()),
    })
    .to_string()
    .into_bytes();
    let resp = handle_request(state, &req);
    let value: serde_json::Value =
        serde_json::from_slice(&resp.body).unwrap_or(serde_json::Value::Null);
    (resp.status, value)
}

fn setup_founder(
    state: &ApiState,
    id: &TestIdentity,
    name: &str,
    label: &str,
    recovery_pk: Option<&[u8; 32]>,
) -> (u16, serde_json::Value) {
    let mut body = json!({
        "display_name": name,
        "device_label": label,
        "member_pubkey": hex_encode(&id.member_pk),
        "device_pubkey": hex_encode(&id.device_pk),
        "device_cert": hex_encode(&id.cert.encode_to_vec()),
    });
    if let Some(recovery_pk) = recovery_pk {
        body["recovery_pubkey"] = json!(hex_encode(recovery_pk));
    }
    let mut req = bare_request("POST", "/setup/founder");
    req.body = body.to_string().into_bytes();
    let resp = handle_request(state, &req);
    let value: serde_json::Value =
        serde_json::from_slice(&resp.body).unwrap_or(serde_json::Value::Null);
    (resp.status, value)
}

fn test_router_with_hood_home_carry() -> DatasetRouter {
    let primary = empty_state();
    let hood = empty_state()
        .with_neighborhood(true)
        .with_home_carry(Some(primary.store.clone()), None);
    DatasetRouter::new(primary).with_dataset("hood", hood)
}

/// Primary `POST /setup/founder`, the founder's phone giving the family
/// its id, then signed `POST /neighborhoods/create`, which founds into
/// the structural `hood`.
fn test_found_hood_via_primary(
    router: &DatasetRouter,
    founder: &TestIdentity,
    recovery_pk: &[u8; 32],
    founded_at: u64,
    clan_name: &str,
) {
    use ed25519_dalek::Signer as _;
    let mut req = bare_request("POST", "/setup/founder");
    req.body = json!({
        "display_name": "Founder",
        "device_label": "phone",
        "member_pubkey": hex_encode(&founder.member_pk),
        "device_pubkey": hex_encode(&founder.device_pk),
        "device_cert": hex_encode(&founder.cert.encode_to_vec()),
        "recovery_pubkey": hex_encode(recovery_pk),
    })
    .to_string()
    .into_bytes();
    assert_eq!(router.handle(&req).status, 200, "primary founder setup");
    let record = family_id_record(founder, founded_at);
    let resp = router.handle(&signed_request_with_body(
        &founder.member, &founder.member_pk, "POST", "/family/id", "", now_epoch(),
        json!({
            "family_id": hex_encode(&record.id),
            "created_at": record.created_at,
            "signature": hex_encode(&record.signature),
        }).to_string().as_bytes(),
    ));
    assert_eq!(resp.status, 200, "family id: {}", String::from_utf8_lossy(&resp.body));
    let sig = founder
        .member
        .sign(&crate::identity::clan_founding_digest(
            &founder.member_pk,
            &nid(clan_name),
            founded_at,))
        .to_bytes();
    let admit = founder
        .member
        .sign(&crate::identity::neighborhood_admit_digest(
            &founder.member_pk, &nid(clan_name),
            &founder.member_pk,
            &crate::neighborhood::tables::test_family_id(&founder.member_pk),
            founded_at))
        .to_bytes();
    let accept = founder
        .member
        .sign(&crate::identity::neighborhood_accept_digest(
            &founder.member_pk, &nid(clan_name), &founder.member_pk, &crate::neighborhood::tables::test_family_id(&founder.member_pk), &router.primary().node_key().unwrap().0, founded_at))
        .to_bytes();
    let body = json!({
        "neighborhood_name": clan_name,
        "neighborhood_id": hex_encode(&nid(clan_name)),
        "founded_at": founded_at,
        "signature": hex_encode(&sig),
        "admit_signature": hex_encode(&admit),
        "accept_signature": hex_encode(&accept),
    })
    .to_string()
    .into_bytes();
    let resp = router.handle(&signed_request_with_body(
        &founder.member,
        &founder.member_pk,
        "POST",
        "/neighborhoods/create",
        "",
        now_epoch(),
        &body,
    ));
    assert_eq!(
        resp.status,
        200,
        "found hood: {}",
        String::from_utf8_lossy(&resp.body)
    );
}

fn setup_status(state: &ApiState) -> (u16, serde_json::Value) {
    let resp = handle_request(state, &bare_request("GET", "/setup/status"));
    let value: serde_json::Value =
        serde_json::from_slice(&resp.body).unwrap_or(serde_json::Value::Null);
    (resp.status, value)
}

fn enroll_status(state: &ApiState, code: &str) -> String {
    let mut req = bare_request("GET", "/enroll/status");
    req.query = format!("code={code}");
    let resp = handle_request(state, &req);
    assert_eq!(resp.status, 200);
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    v["status"].as_str().unwrap().to_string()
}

fn approve_with_body(state: &ApiState, body: serde_json::Value) -> Response {
    let mut req = bare_request("POST", "/enroll/approve");
    req.body = body.to_string().into_bytes();
    handle_request(state, &req)
}

/// A parent approval with a valid presence proof: mints a
/// presence challenge as `approver`, has `target`'s device
/// sign it, and approves with both proofs. When the challenge
/// cannot be minted (expired/used pairing, unenrolled
/// approver), falls back to a proof-less approval so the
/// pairing/approver rejection under test still surfaces.
fn approve_as_parent(
    state: &ApiState,
    code: &str,
    approver: &TestIdentity,
    target: &TestIdentity,
    timestamp: u64,
) -> Response {
    let (mint_status, mint) = mint_presence_challenge(state, approver, code);
    if mint_status == 200 {
        let nonce = mint["nonce"].as_str().unwrap().to_string();
        let sig = presence_signature(target, &nonce, code, approver);
        return approve_as_parent_with_presence(
            state, code, approver, target, timestamp, &nonce, &sig,
        );
    }
    approve_as_parent_without_presence(state, code, approver, target, timestamp)
}

/// A parent approval carrying no presence proof: the
/// approver's device key signs the enrollment approval
/// digest for `target`'s certificate.
fn approve_as_parent_without_presence(
    state: &ApiState,
    code: &str,
    approver: &TestIdentity,
    target: &TestIdentity,
    timestamp: u64,
) -> Response {
    let cert_hash: [u8; 32] = Sha256::digest(target.cert.encode_to_vec()).into();
    let digest = crate::identity::enrollment_approval_digest(
        &target.member_pk,
        &target.device_pk,
        &cert_hash,
        timestamp,
    );
    let signature = approver.device.sign(&digest).to_bytes();
    approve_with_body(
        state,
        json!({
            "code": code,
            "timestamp": timestamp,
            "signature": hex_encode(&signature),
            "approver_member_pubkey": hex_encode(&approver.member_pk),
            "approver_device_pubkey": hex_encode(&approver.device_pk),
        }),
    )
}

/// A would-be recovery approval: the backup-card key signs
/// the same digest. There is no recovery approver form any
/// more, so this body must never enroll anyone.
fn attempt_recovery_approval(
    state: &ApiState,
    code: &str,
    recovery: &SigningKey,
    target: &TestIdentity,
    timestamp: u64,
) -> Response {
    let cert_hash: [u8; 32] = Sha256::digest(target.cert.encode_to_vec()).into();
    let digest = crate::identity::enrollment_approval_digest(
        &target.member_pk,
        &target.device_pk,
        &cert_hash,
        timestamp,
    );
    let signature = recovery.sign(&digest).to_bytes();
    approve_with_body(
        state,
        json!({
            "code": code,
            "timestamp": timestamp,
            "signature": hex_encode(&signature),
            "recovery_pubkey": hex_encode(&recovery.verifying_key().to_bytes()),
        }),
    )
}

fn founder_and_state() -> (ApiState, TestIdentity, SigningKey) {
    let now = now_epoch();
    let state = empty_state();
    let founder = make_identity(11, 12, "phone", now);
    let recovery = SigningKey::from_bytes(&[99u8; 32]);
    seed_founder(
        &state,
        &founder,
        &recovery.verifying_key().to_bytes(),
        now,
    );
    (state, founder, recovery)
}

// -- multi-dataset routing (Brief P1) ---------------------------

/// Two founded datasets: primary (founder A) and extra `b`
/// (founder B), served by one router.
fn two_dataset_router() -> (DatasetRouter, TestIdentity, TestIdentity) {
    let now = now_epoch();
    let recovery_pk = SigningKey::from_bytes(&[99u8; 32])
        .verifying_key()
        .to_bytes();
    let primary = empty_state();
    let founder_a = make_identity(31, 32, "phone", now);
    seed_founder(&primary, &founder_a, &recovery_pk, now);
    let extra = empty_state();
    let founder_b = make_identity(41, 42, "phone", now);
    seed_founder(&extra, &founder_b, &recovery_pk, now);
    let router = DatasetRouter::new(primary).with_dataset("b", extra);
    (router, founder_a, founder_b)
}

/// Re-target a request signed over its stripped path at the
/// dataset prefix (the router strips before dispatch, so the
/// TWREQUEST digest covers the stripped path).
fn prefixed(mut req: Request, prefix: &str) -> Request {
    req.path = format!("{prefix}{}", req.path);
    req
}

fn signed_users(id: &TestIdentity) -> Request {
    signed_request(&id.member, &id.member_pk, "GET", "/users", "", now_epoch())
}

#[test]
fn router_dispatches_prefixed_to_extra_and_root_to_primary() {
    let (router, founder_a, founder_b) = two_dataset_router();
    // Extra dataset serves its own founder under its prefix.
    let resp = router.handle(&prefixed(signed_users(&founder_b), "/d/b"));
    assert_eq!(resp.status, 200, "extra: {}", String::from_utf8_lossy(&resp.body));
    // The same signer at the root is not a primary member.
    let resp = router.handle(&signed_users(&founder_b));
    assert_eq!(resp.status, 401);
    // Primary serves its founder at the root, not under /d/b/.
    let resp = router.handle(&signed_users(&founder_a));
    assert_eq!(resp.status, 200);
    let resp = router.handle(&prefixed(signed_users(&founder_a), "/d/b"));
    assert_eq!(resp.status, 401);
    // Query string survives the prefix strip (auth digest
    // covers it, so a dropped query would fail with 401).
    let query = format!("user={}", hex_encode(&founder_b.member_pk));
    let req = signed_request(
        &founder_b.member,
        &founder_b.member_pk,
        "GET",
        "/messages/recent",
        &query,
        now_epoch(),
    );
    let resp = router.handle(&prefixed(req, "/d/b"));
    assert_eq!(resp.status, 200, "query: {}", String::from_utf8_lossy(&resp.body));
    // Unknown dataset and the bare dataset prefix are 404.
    let resp = router.handle(&bare_request("GET", "/d/nope/users"));
    assert_eq!(resp.status, 404);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&resp.body).unwrap()["error"],
        "Not Found"
    );
    let resp = router.handle(&bare_request("GET", "/d/b"));
    assert_eq!(resp.status, 404);
    let resp = router.handle(&bare_request("GET", "/d/nope"));
    assert_eq!(resp.status, 404);
}

#[test]
fn router_datasets_listing_reports_each_dataset() {
    let (router, founder_a, founder_b) = two_dataset_router();
    let resp = router.handle(&bare_request("GET", "/datasets"));
    assert_eq!(resp.status, 200);
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    let arr = v.as_array().unwrap();
    assert_eq!(arr.len(), 2);
    assert_eq!(arr[0]["id"], "primary");
    assert_eq!(arr[0]["founder_pubkey"], hex_encode(&founder_a.member_pk));
    assert_eq!(arr[0]["posture"], "full");
    assert_eq!(arr[1]["id"], "b");
    assert_eq!(arr[1]["founder_pubkey"], hex_encode(&founder_b.member_pk));
    assert_eq!(arr[1]["posture"], "full");
    // Exactly the contracted fields, nothing else (P5 adds `kind`).
    for entry in arr {
        let mut keys: Vec<&str> =
            entry.as_object().unwrap().keys().map(|k| k.as_str()).collect();
        keys.sort_unstable();
        assert_eq!(keys, vec!["founder_pubkey", "id", "kind", "posture"]);
        assert_eq!(entry["kind"], "home");
    }
    // Non-GET /datasets falls through to primary routing
    // (no such route there, so the primary's own 404).
    let resp = router.handle(&bare_request("POST", "/datasets"));
    assert_eq!(resp.status, 404);
}

fn router_create_group(
    router: &DatasetRouter,
    id: &TestIdentity,
    prefix: Option<&str>,
    name: &str,
) -> (u16, serde_json::Value) {
    let bytes = json!({ "name": name, "members": [] }).to_string().into_bytes();
    let req = signed_request_with_body(
        &id.member,
        &id.member_pk,
        "POST",
        "/groups",
        "",
        now_epoch(),
        &bytes,
    );
    let req = match prefix {
        Some(p) => prefixed(req, p),
        None => req,
    };
    let resp = router.handle(&req);
    let value: serde_json::Value =
        serde_json::from_slice(&resp.body).unwrap_or(serde_json::Value::Null);
    (resp.status, value)
}

fn router_group_names(
    router: &DatasetRouter,
    id: &TestIdentity,
    prefix: Option<&str>,
) -> Vec<String> {
    let req = signed_request(&id.member, &id.member_pk, "GET", "/groups", "", now_epoch());
    let req = match prefix {
        Some(p) => prefixed(req, p),
        None => req,
    };
    let resp = router.handle(&req);
    assert_eq!(resp.status, 200, "list: {}", String::from_utf8_lossy(&resp.body));
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    v["groups"]
        .as_array()
        .unwrap()
        .iter()
        .map(|g| g["name"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn datasets_are_isolated_in_both_directions() {
    let (router, founder_a, founder_b) = two_dataset_router();
    // Cross-dataset TWREQUEST auth fails both ways: A's
    // founder against B (via /d/b/) and B's founder against
    // A (at the root).
    let resp = router.handle(&prefixed(signed_users(&founder_a), "/d/b"));
    assert_eq!(resp.status, 401);
    let resp = router.handle(&signed_users(&founder_b));
    assert_eq!(resp.status, 401);

    // A record created in A is visible in A only.
    let (status, created) = router_create_group(&router, &founder_a, None, "a-only-group");
    assert_eq!(status, 200, "create in A: {created}");
    assert!(router_group_names(&router, &founder_a, None)
        .contains(&"a-only-group".to_string()));
    assert!(!router_group_names(&router, &founder_b, Some("/d/b"))
        .contains(&"a-only-group".to_string()));

    // Mirror: a record created in B is visible in B only.
    let (status, created) =
        router_create_group(&router, &founder_b, Some("/d/b"), "b-only-group");
    assert_eq!(status, 200, "create in B: {created}");
    assert!(router_group_names(&router, &founder_b, Some("/d/b"))
        .contains(&"b-only-group".to_string()));
    assert!(!router_group_names(&router, &founder_a, None)
        .contains(&"b-only-group".to_string()));
}


// -- P5 slice 1: neighborhood spaces ---------------------------

fn p5_member(state: &ApiState, name: &str, role: crate::family::tables::HouseholdMemberRole) -> GroupTestMember {
    let m = group_test_member(state, name);
    let store = state.store.lock().unwrap();
    store.member_role_set(&m.member_pk, role, None, now_epoch()).unwrap();
    m
}

/// Seed one active member family of a neighborhood, which has just said
/// that `members` live there: with the role and devices `group_test_member`
/// gave them.
fn seed_hood_family(
    state: &ApiState,
    neighborhood_founder: &[u8; 32],
    household_founder: &[u8; 32],
    members: &[[u8; 32]],
) {
    let mut store = state.store.lock().unwrap();
    store.seed_active_member(household_founder, neighborhood_founder, now_epoch());
    let kind = store.dataset_kind();
    store.set_dataset_kind(crate::store::DatasetKind::Home);
    let people = members
        .iter()
        .map(|key| crate::family::tables::FamilyPerson {
            member_pubkey: *key,
            name: "Member".to_string(),
            role: store.member_role_get(key).unwrap(),
            devices: store.device_list(key).unwrap(),
            taken_off: Vec::new(),
        })
        .collect();
    store.set_dataset_kind(kind);
    let name = "Family".to_string();
    store.family_answered(household_founder, crate::family::tables::FamilyAnswer { name, people });
}

#[test]
fn neighborhood_login_goes_by_the_families_not_users() {
    let hood = empty_state().with_neighborhood(true);
    let neighbor = group_test_member(&hood, "Neighbor");
    let stranger = group_test_member(&hood, "Stranger");
    seed_hood_family(&hood, &neighbor.member_pk, &neighbor.member_pk, &[neighbor.member_pk]);
    // Only the stranger has a users row; it must not help.
    hood.store
        .lock()
        .unwrap()
        .connection()
        .execute("DELETE FROM users WHERE username = 'Neighbor'", [])
        .unwrap();
    let login = |m: &GroupTestMember| {
        let now = now_epoch();
        let req = signed_request(&m.signing, &m.member_pk, "POST", "/auth/login", "", now);
        handle_request(&hood, &req).status
    };
    assert_eq!(login(&neighbor), 200);
    assert_ne!(login(&stranger), 200);
}

#[test]
fn p5_neighborhood_cross_household_chat_photo_event_rsvp_game_and_exclusions() {
    let hood = empty_state().with_neighborhood(true);
    let cousin_a = p5_member(&hood, "CousinA", crate::family::tables::HouseholdMemberRole::User);
    let cousin_b = p5_member(&hood, "CousinB", crate::family::tables::HouseholdMemberRole::User);
    let adult = p5_member(&hood, "Adult", crate::family::tables::HouseholdMemberRole::SuperUser);
    // Family membership in the hood (no hood users): A and
    // the adult are one family, B is another.
    seed_hood_family(&hood, &cousin_a.member_pk, &cousin_a.member_pk, &[cousin_a.member_pk, adult.member_pk]);
    seed_hood_family(&hood, &cousin_a.member_pk, &cousin_b.member_pk, &[cousin_b.member_pk]);
    let stranger = group_test_member(&hood, "Stranger");
    // Stranger is enrolled in hood store by helper but not in group; use a truly unknown key for non-member read below.

    // Bulletin group chat crosses households.
    let (_, created) = create_group(&hood, &cousin_a, "Bulletin", &[&cousin_b, &adult]);
    assert_eq!(created["name"], "Bulletin");
    let (group_id, _hex) = group_id_of(&created);
    let all = [&cousin_a, &cousin_b, &adult];
    let session_a = start_and_accept(&hood, &cousin_a, &group_id, &[&cousin_b, &adult]);
    let msg = encrypt_group_msg(&hood, &cousin_a, &session_a, &group_id, &all, "hood hello");
    assert_eq!(submit(&hood, &cousin_a, &msg).status, 202);
    let recent_b = fetch_recent(&hood, &cousin_b);
    assert!(recent_b.iter().any(|m| !m.session_id.is_empty()), "cousin B sees hood message");
    assert_eq!(decrypt_text(&hood, &cousin_b, recent_b.iter().find(|m| !m.session_id.is_empty()).unwrap()).unwrap(), "hood hello");

    // Announcements on the bulletin board (household founder on hood).
    let ann = crate::intercom::build_house_announcement_envelope(&cousin_a.ks, "phone", "BBQ Sunday", now_epoch()).unwrap();
    assert_eq!(submit_content(&hood, &cousin_a, &ann).status, 202);
    let resp = handle_request(&hood, &signed_get(&cousin_b, "/announcements", ""));
    assert_eq!(resp.status, 200);
    assert!(String::from_utf8_lossy(&resp.body).contains("BBQ Sunday"));

    // Photo wall: blob + post by A appears for B.
    let ciphertext = b"p5-photo-bytes";
    let blob_id: [u8; 32] = {
        use sha2::Digest as _;
        sha2::Sha256::digest(ciphertext).into()
    };
    let blob_env = {
        let rec = crate::proto::BlobAnnouncement {
            blob_id: blob_id.to_vec(), size: ciphertext.len() as u64, kind: "photo".to_string(),
            filename: "hood.jpg".to_string(), sender_member_pubkey: cousin_a.member_pk.to_vec(),
            sender_device_pubkey: cousin_a.device_pk.to_vec(), created_at: now_epoch(), updated_at: now_epoch(),
            deleted: false, group_id: Vec::new(), session_id: Vec::new(),
            key_wraps: vec![crate::proto::BlobKeyWrap { recipient_member_pubkey: cousin_a.member_pk.to_vec(), recipient_device_pubkey: cousin_a.device_pk.to_vec(), ephemeral_pubkey: cousin_a.device_pk.to_vec(), key_nonce: vec![7u8; 24], wrapped_key: vec![6u8; 48] }],
            signature: Vec::new(), actor_member_pubkey: Vec::new(), actor_device_pubkey: Vec::new(), library: false,
        };
        crate::blobs::build_blob_envelope(&cousin_a.ks, "phone", &rec).unwrap()
    };
    assert_eq!(submit_content(&hood, &cousin_a, &blob_env).status, 202);
    let post = crate::photoposts::build_photo_post_envelope(&cousin_a.ks, "phone", blob_id, "hood photo", now_epoch()).unwrap();
    assert_eq!(submit_content(&hood, &cousin_a, &post).status, 202);
    let resp = handle_request(&hood, &signed_get(&cousin_b, "/photo-posts", ""));
    assert_eq!(resp.status, 200, "photo-posts: {}", String::from_utf8_lossy(&resp.body));
    assert!(String::from_utf8_lossy(&resp.body).contains("hood photo"));

    // Event by A + RSVP yes by B (cross-household).
    let event = crate::proto::CalendarEvent {
        event_id: vec![0xA5; 16],
        title: "Hood BBQ".to_string(), notes: String::new(), location: String::new(),
        start_unix: 1893456000, end_unix: 1893463200, timezone: "UTC".to_string(), all_day: false, rrule: String::new(),
        created_by: Vec::new(), actor_member_pubkey: Vec::new(), actor_device_pubkey: Vec::new(),
        created_at: now_epoch(), updated_at: now_epoch(), deleted: false, signature: Vec::new(),
    };
    let ev_env = crate::events::build_event_envelope(&cousin_a.ks, "phone", &event).unwrap();
    assert_eq!(submit_content(&hood, &cousin_a, &ev_env).status, 202);
    let rsvp_env = crate::rsvp::build_event_rsvp_envelope(&cousin_b.ks, "phone", [0xA5; 16], "yes", now_epoch()).unwrap();
    assert_eq!(submit_content(&hood, &cousin_b, &rsvp_env).status, 202);
    let q = format!("event={}", hex_encode(&[0xA5; 16]));
    let resp = handle_request(&hood, &signed_get(&cousin_a, "/events/rsvps", &q));
    assert_eq!(resp.status, 200, "rsvps: {}", String::from_utf8_lossy(&resp.body));
    assert!(String::from_utf8_lossy(&resp.body).contains("\"yes\""));

    // Cross-household game completes (setout/move/finish).
    let gid = [0x67; 16];
    let mk = |actor: &GroupTestMember, seq: u64, kind: &str, payload: Vec<u8>| {
        crate::games::build_game_record_envelope(&actor.ks, "phone", &crate::proto::GameRecord {
            game_id: gid.to_vec(), seq, kind: kind.to_string(),
            game_kind: if seq == 0 { "checkers".to_string() } else { String::new() },
            actor_member_pubkey: Vec::new(), actor_device_pubkey: Vec::new(),
            players: if seq == 0 { vec![cousin_a.member_pk.to_vec(), cousin_b.member_pk.to_vec()] } else { Vec::new() },
            payload, created_at: now_epoch(), signature: Vec::new(),
        }).unwrap()
    };
    assert_eq!(submit_content(&hood, &cousin_a, &mk(&cousin_a, 0, "setout", Vec::new())).status, 202);
    assert_eq!(submit_content(&hood, &cousin_b, &mk(&cousin_b, 1, "move", b"e2e4".to_vec())).status, 202);
    assert_eq!(submit_content(&hood, &cousin_a, &mk(&cousin_a, 2, "finish", cousin_a.member_pk.to_vec())).status, 202);
    let resp = handle_request(&hood, &signed_get(&cousin_b, "/games", ""));
    assert_eq!(resp.status, 200);
    assert!(String::from_utf8_lossy(&resp.body).contains("checkers"));

    // Excluded by construction in the neighborhood.
    for path in ["/chores", "/locations", "/household/devices", "/monitoring/conversations?member=00", "/family/monitoring"] {
        let resp = handle_request(&hood, &signed_get(&cousin_a, path, ""));
        assert_eq!(resp.status, 404, "hood {path} must be absent");
    }
    // Non-member key gets nothing: unknown signer on hood groups.
    let ghost = make_identity(91, 92, "phone", now_epoch());
    let req = signed_request(&ghost.member, &ghost.member_pk, "GET", "/groups", "", now_epoch());
    assert_eq!(handle_request(&hood, &req).status, 401);
    let _ = stranger;
}

#[test]
fn p5_neighborhood_carry_over_on_and_off() {
    use crate::visibility::tables::VisibilityLevel;
    use crate::family::tables::HouseholdMemberRole;
    use crate::household::tables::BoxCapability;
    // Kid + cousin in the neighborhood; kid also enrolled at home.
    let hood0 = empty_state();
    let kid = group_test_member(&hood0, "Kid");
    let cousin = group_test_member(&hood0, "Cousin");
    // Home box state with scanner + key-holder, kid at Full.
    let mut reader = crate::keystore::Keystore::new();
    reader.generate_keypair().unwrap();
    let reader_pk = reader.get_public_key().unwrap();
    let node_signing = SigningKey::from_bytes(&[0x5Au8; 32]);
    let node_pk = node_signing.verifying_key().to_bytes();
    let scanner = Arc::new(crate::scanner::BoxScanner::with_classifier(node_signing, reader, Box::new(crate::scanner::WordlistClassifier)).unwrap());
    let home = empty_state().with_scanner(Some(scanner.clone()));
    let founder = group_test_member(&home, "Founder");
    let now = now_epoch();
    {
        let store = home.store.lock().unwrap();
        store.member_role_set(&founder.member_pk, HouseholdMemberRole::Founder, None, now).unwrap();
        store.user_register_with_role(&kid.member_pk, "Kid", HouseholdMemberRole::User).unwrap();
        let cert = crate::identity::issue_device_certificate(&kid.ks, "phone", now, 0).unwrap();
        store.device_add(&cert, now).unwrap();
        store.monitoring_set(true, &founder.member_pk, now).unwrap();
        store.visibility_set(&kid.member_pk, VisibilityLevel::Full, true, &founder.member_pk, now).unwrap();
        let mut caps = std::collections::BTreeMap::new();
        caps.insert(hex_encode(&node_pk), BoxCapability { key_holder: true, reader_pubkey: Some(reader_pk) });
        store.household_set_box_capabilities(&caps, &founder.member_pk, now).unwrap();
        store.household_record_own_reader_pubkey(&node_pk, &reader_pk, now).unwrap();
    }
    let hood = hood0.with_neighborhood(true).with_home_carry(Some(home.store.clone()), Some(scanner.clone()));
    // Family membership in the hood for both households.
    seed_hood_family(&hood, &founder.member_pk, &founder.member_pk, &[founder.member_pk, kid.member_pk]);
    seed_hood_family(&hood, &founder.member_pk, &cousin.member_pk, &[cousin.member_pk]);
    let (_, created) = create_group(&hood, &kid, "Bulletin", &[&cousin]);
    let (group_id, _hex) = group_id_of(&created);
    let session = [0x51u8; 16];
    let root = [0x42u8; 32];
    // Kid's own session state in the hood, cousin accepts a member share.
    let _hood_share = box_share_for(&hood, &kid, &reader_pk, &group_id, &session, &root);
    {
        let cousin_share = crate::sessions::build_share_envelope(&kid.ks, "phone", &cousin.member_pk, &cousin.device_pk, &group_id, &session, &root, now_epoch()).unwrap();
        let store = hood.store.lock().unwrap();
        crate::sessions::accept_share(&store, &cousin_share, &cousin.ks, "phone", now_epoch()).unwrap();
    }
    // Kid box-shares the neighborhood session to their HOME box (home route).
    let share = box_share_for(&home, &kid, &reader_pk, &group_id, &session, &root);
    assert_eq!(submit_content(&home, &kid, &share).status, 202);
    // ON: neighborhood message is carried home and readable via monitoring.
    let msg = encrypt_group_msg(&hood, &kid, &session, &group_id, &[&kid, &cousin], "carry on text");
    assert_eq!(submit(&hood, &kid, &msg).status, 202);
    let q = format!("member={}&group={}", hex_encode(&kid.member_pk), hex_encode(&group_id));
    let resp = handle_request(&home, &signed_get(&founder, "/monitoring/thread", &q));
    assert_eq!(resp.status, 200, "monitoring ON: {}", String::from_utf8_lossy(&resp.body));
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert!(v["messages"].as_array().map(|a| !a.is_empty()).unwrap_or(false), "monitoring must hold carried message: {v}");
    {
        // The home box holds a readable copy: reader session state exists for this session.
        let store = home.store.lock().unwrap();
        assert!(store.session_get(&session, &reader_pk).unwrap().is_some());
        let _ = &msg;
    }
    // OFF: master monitoring off -> no copy, monitoring refuses, home holds nothing new.
    {
        let store = home.store.lock().unwrap();
        store.monitoring_set(false, &founder.member_pk, now_epoch()).unwrap();
    }
    let msg2 = encrypt_group_msg(&hood, &kid, &session, &group_id, &[&kid, &cousin], "carry off text");
    assert_eq!(submit(&hood, &kid, &msg2).status, 202);
    let resp = handle_request(&home, &signed_get(&founder, "/monitoring/thread", &q));
    assert_eq!(resp.status, 403, "monitoring OFF must refuse");
    {
        let store = home.store.lock().unwrap();
        let rows = store.monitoring_recent_messages(&kid.member_pk, 50).unwrap();
        // Only the ON message is held at home.
        assert_eq!(rows.len(), 1, "home must hold no readable copy of OFF message");
    }
}

// -- guest visits (Dec 15 brief, server slice) ----------------

struct GuestScenario {
    hood: ApiState,
    host_founder: GroupTestMember,
    host_parent: GroupTestMember,
    host_member: GroupTestMember,
    visitor_founder: GroupTestMember,
    guest: GroupTestMember,
}

/// Host and visitor families are active hood members. The
/// guest is a kid of the visitor family who is deliberately
/// NOT in the visitor family's stored hood roster, so the
/// guest passes hood auth only through an active visit.
/// `host_parent` is a host super user (FINAL approver set);
/// `host_member` is a plain host user who must never approve.
fn guest_scenario() -> GuestScenario {
    let hood = empty_state().with_neighborhood(true);
    let host_founder = group_test_member(&hood, "HostFounder");
    let host_parent = p5_member(&hood, "HostParent", crate::family::tables::HouseholdMemberRole::SuperUser);
    let host_member = p5_member(&hood, "HostMember", crate::family::tables::HouseholdMemberRole::User);
    let visitor_founder = group_test_member(&hood, "VisitorFounder");
    let guest = group_test_member(&hood, "GuestKid");
    hood.store.lock().unwrap().seed_neighborhood(&host_founder.member_pk, "Maple Clan");
    seed_hood_family(&hood, &host_founder.member_pk, &host_founder.member_pk, &[host_founder.member_pk, host_parent.member_pk, host_member.member_pk]);
    seed_hood_family(&hood, &host_founder.member_pk, &visitor_founder.member_pk, &[visitor_founder.member_pk]);
    {
        let store = hood.store.lock().unwrap();
        assert!(!store.hood_family_member_authorized(&guest.member_pk).unwrap(), "guest must not be a hood member key");
        assert!(store.hood_family_member_authorized(&host_founder.member_pk).unwrap());
    }
    GuestScenario { hood, host_founder, host_parent, host_member, visitor_founder, guest }
}

fn guest_knock(
    state: &ApiState,
    visitor: &GroupTestMember,
    signer: &GroupTestMember,
    visitor_founder: &[u8; 32],
    host_founder: &[u8; 32],
) -> (u16, serde_json::Value) {
    let knocked_at = now_epoch();
    let digest = crate::identity::neighborhood_visit_knock_digest(
        &visitor.member_pk, visitor_founder, host_founder, knocked_at,
    );
    let sig = signer.signing.sign(&digest).to_bytes();
    let mut req = bare_request("POST", "/neighborhood/visit/knock");
    req.body = json!({
        "visitor_member_pubkey": hex_encode(&visitor.member_pk),
        "visitor_household_founder_pubkey": hex_encode(visitor_founder),
        "host_household_founder_pubkey": hex_encode(host_founder),
        "knocked_at": knocked_at,
        "knock_signature": hex_encode(&sig),
        "knock_signer_pubkey": hex_encode(&signer.member_pk),
    }).to_string().into_bytes();
    let resp = handle_request(state, &req);
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap_or(serde_json::Value::Null);
    (resp.status, v)
}

fn guest_admit(
    state: &ApiState,
    host_founder: &GroupTestMember,
    visitor: &GroupTestMember,
    visit_id: &str,
    expires_at: Option<u64>,
) -> (u16, serde_json::Value) {
    guest_admit_as(state, host_founder, &host_founder.member_pk, visitor, visit_id, expires_at)
}

/// Admit signed by `approver` for the host family named by
/// `host_founder_pk` (founder or super-user approval).
fn guest_admit_as(
    state: &ApiState,
    approver: &GroupTestMember,
    host_founder_pk: &[u8; 32],
    visitor: &GroupTestMember,
    visit_id: &str,
    expires_at: Option<u64>,
) -> (u16, serde_json::Value) {
    let admitted_at = now_epoch();
    let digest = crate::identity::neighborhood_visit_admit_digest(
        visit_id, &visitor.member_pk, host_founder_pk, admitted_at, expires_at,
    );
    let sig = approver.signing.sign(&digest).to_bytes();
    let mut body = json!({
        "visit_id": visit_id, "admitted_at": admitted_at,
        "admit_signature": hex_encode(&sig),
    });
    if let Some(exp) = expires_at { body["expires_at"] = json!(exp); }
    let resp = handle_request(state, &signed_json(approver, "POST", "/neighborhood/visit/admit", body));
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap_or(serde_json::Value::Null);
    (resp.status, v)
}

fn guest_host_close(
    state: &ApiState,
    actor: &GroupTestMember,
    path: &str,
    visit_id: &str,
) -> (u16, serde_json::Value) {
    let resp = handle_request(state, &signed_json(actor, "POST", path, json!({
        "visit_id": visit_id, "closed_at": now_epoch(),
    })));
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap_or(serde_json::Value::Null);
    (resp.status, v)
}

#[test]
fn guest_visit_lifecycle_shared_only() {
    let sc = guest_scenario();
    let hood = &sc.hood;
    // A host home store that must stay untouched by the visit.
    let home = empty_state();

    // Knock naming a non-member host family fails.
    let ghost_founder = [0xEEu8; 32];
    let (s, v) = guest_knock(hood, &sc.guest, &sc.visitor_founder, &sc.visitor_founder.member_pk, &ghost_founder);
    assert_eq!(s, 403, "non-member host knock: {v}");

    // Sponsoring parent knocks for the guest kid: pending, grants nothing.
    let (s, knock) = guest_knock(hood, &sc.guest, &sc.visitor_founder, &sc.visitor_founder.member_pk, &sc.host_founder.member_pk);
    assert_eq!(s, 200, "knock: {knock}");
    assert_eq!(knock["status"], "pending");
    for field in ["visit_id", "visitor_member_pubkey", "visitor_household_founder_pubkey", "host_household_founder_pubkey", "status", "knocked_at", "admitted_at", "expires_at", "closed_at", "knock_signature", "admit_signature", "closed_by", "close_reason"] {
        assert!(knock.get(field).is_some(), "visit row missing {field}: {knock}");
    }
    assert_eq!(knock["visitor_member_pubkey"], hex_encode(&sc.guest.member_pk));
    let visit_id = knock["visit_id"].as_str().unwrap().to_string();
    assert_eq!(handle_request(hood, &signed_get(&sc.guest, "/groups", "")).status, 401, "pending knock grants nothing");

    // A second knock while pending returns the same visit.
    let (s, again) = guest_knock(hood, &sc.guest, &sc.visitor_founder, &sc.visitor_founder.member_pk, &sc.host_founder.member_pk);
    assert_eq!(s, 200);
    assert_eq!(again["visit_id"], visit_id);

    // Admit by a non-host signer and by a plain host user both fail.
    let (s, v) = guest_admit(hood, &sc.visitor_founder, &sc.guest, &visit_id, None);
    assert_eq!(s, 403, "admit by visitor founder must fail: {v}");
    let (s, v) = guest_admit_as(hood, &sc.host_member, &sc.host_founder.member_pk, &sc.guest, &visit_id, None);
    assert_eq!(s, 403, "admit by plain host user must fail: {v}");
    let (s, v) = guest_host_close(hood, &sc.host_member, "/neighborhood/visit/deny", &visit_id);
    assert_eq!(s, 403, "deny by plain host user must fail: {v}");

    // A host super user admits remotely (signed request, no
    // presence): active for the day, expiring at the next
    // ~02:00 local.
    let (s, admitted) = guest_admit_as(hood, &sc.host_parent, &sc.host_founder.member_pk, &sc.guest, &visit_id, None);
    assert_eq!(s, 200, "super-user admit: {admitted}");
    assert_eq!(admitted["status"], "active");
    let admitted_at = admitted["admitted_at"].as_u64().unwrap();
    let expires_at = admitted["expires_at"].as_u64().expect("admission always carries the day expiry");
    assert_eq!(expires_at, crate::visits::tables::guest_visit_day_expiry(admitted_at), "expiry is the day boundary");
    assert!(expires_at > admitted_at && expires_at <= admitted_at + 25 * 60 * 60);

    // A knock during the active visit returns it.
    let (s, again) = guest_knock(hood, &sc.guest, &sc.visitor_founder, &sc.visitor_founder.member_pk, &sc.host_founder.member_pk);
    assert_eq!(s, 200);
    assert_eq!(again["visit_id"], visit_id);
    assert_eq!(again["status"], "active");
    {
        let store = hood.store.lock().unwrap();
        assert!(store.hood_guest_authorized(&sc.guest.member_pk, now_epoch()).unwrap());
    }

    // Shared rooms only: reads and a group post work for the guest.
    for path in ["/groups", "/photo-posts", "/events", "/announcements"] {
        let resp = handle_request(hood, &signed_get(&sc.guest, path, ""));
        assert_eq!(resp.status, 200, "guest GET {path}: {}", String::from_utf8_lossy(&resp.body));
    }
    let (s, created) = create_group(hood, &sc.guest, "GuestPorch", &[]);
    assert_eq!(s, 200, "guest creates a shared-room group: {created}");
    // A host announcement is readable by the guest, never postable by one.
    let ann = crate::intercom::build_house_announcement_envelope(&sc.host_founder.ks, "phone", "Porch BBQ", now_epoch()).unwrap();
    assert_eq!(submit_content(hood, &sc.host_founder, &ann).status, 202);
    let resp = handle_request(hood, &signed_get(&sc.guest, "/announcements", ""));
    assert!(String::from_utf8_lossy(&resp.body).contains("Porch BBQ"));
    let guest_ann = crate::intercom::build_house_announcement_envelope(&sc.guest.ks, "phone", "Guest announcement", now_epoch()).unwrap();
    assert_eq!(submit_content(hood, &sc.guest, &guest_ann).status, 403, "guests never post announcements");

    // What a phone signs counts when a member family names the phone, and
    // no family names this guest's.
    let event = crate::proto::CalendarEvent {
        event_id: vec![0xB7; 16],
        title: "Guest Block Party".to_string(), notes: String::new(), location: String::new(),
        start_unix: 1893456000, end_unix: 1893463200, timezone: "UTC".to_string(), all_day: false, rrule: String::new(),
        created_by: Vec::new(), actor_member_pubkey: Vec::new(), actor_device_pubkey: Vec::new(),
        created_at: now_epoch(), updated_at: now_epoch(), deleted: false, signature: Vec::new(),
    };
    let ev_env = crate::events::build_event_envelope(&sc.guest.ks, "phone", &event).unwrap();
    assert_ne!(submit_content(hood, &sc.guest, &ev_env).status, 202, "guest event");
    let resp = handle_request(hood, &signed_get(&sc.host_founder, "/events", ""));
    assert!(!String::from_utf8_lossy(&resp.body).contains("Guest Block Party"));

    // Member-only and house-only surfaces refuse the guest.
    for path in ["/chores", "/locations", "/household/devices", "/monitoring/conversations?member=00", "/family/monitoring", "/family/visibility"] {
        let resp = handle_request(hood, &signed_get(&sc.guest, path, ""));
        assert_eq!(resp.status, 404, "guest hood {path} must be absent");
    }
    assert_eq!(handle_request(hood, &signed_get(&sc.guest, "/neighborhood/members", "")).status, 401);
    assert_eq!(handle_request(hood, &signed_get(&sc.guest, "/family/roles", "")).status, 401);
    let (s, v) = guest_host_close(hood, &sc.guest, "/neighborhood/visit/admit", &visit_id);
    assert!(s == 401 || s == 400, "guest cannot admit: {s} {v}");

    // The guest reads their own visits, not the host queue.
    let q = format!("visitor_member_pubkey={}", hex_encode(&sc.guest.member_pk));
    let resp = handle_request(hood, &signed_get(&sc.guest, "/neighborhood/visits", &q));
    assert_eq!(resp.status, 200, "guest visits: {}", String::from_utf8_lossy(&resp.body));
    let q = format!("host_household_founder_pubkey={}", hex_encode(&sc.host_founder.member_pk));
    assert_eq!(handle_request(hood, &signed_get(&sc.guest, "/neighborhood/visits", &q)).status, 403);

    // Nothing was written to the separate home store.
    {
        let store = home.store.lock().unwrap();
        assert!(store.neighborhood_guest_visits_list().unwrap().is_empty());
        assert!(store.neighborhood_members_list().unwrap().is_empty());
    }
}

#[test]
fn guest_visit_deny_expiry_and_membership_close() {
    let sc = guest_scenario();
    let hood = &sc.hood;
    // Self-knock by the visitor founder (a roster member) at the host home.
    let knock_as_self = |state: &ApiState| guest_knock(state, &sc.visitor_founder, &sc.visitor_founder, &sc.visitor_founder.member_pk, &sc.host_founder.member_pk);

    // Deny closes the knock and grants nothing at any point.
    let (s, knock) = knock_as_self(hood);
    assert_eq!(s, 200, "knock: {knock}");
    let visit_id = knock["visit_id"].as_str().unwrap().to_string();
    let (s, denied) = guest_host_close(hood, &sc.host_founder, "/neighborhood/visit/deny", &visit_id);
    assert_eq!(s, 200, "deny: {denied}");
    assert_eq!(denied["status"], "denied");
    let (s, v) = guest_admit(hood, &sc.host_founder, &sc.visitor_founder, &visit_id, None);
    assert_eq!(s, 409, "admitting a denied visit fails: {v}");

    // A host super user may also deny a knock.
    let (s, knock) = knock_as_self(hood);
    assert_eq!(s, 200, "knock: {knock}");
    let visit_id = knock["visit_id"].as_str().unwrap().to_string();
    let (s, denied) = guest_host_close(hood, &sc.host_parent, "/neighborhood/visit/deny", &visit_id);
    assert_eq!(s, 200, "super-user deny: {denied}");
    assert_eq!(denied["status"], "denied");

    // Expired visit fails authorization with no sweep, and lists as expired.
    let (s, knock) = knock_as_self(hood);
    assert_eq!(s, 200);
    let visit_id = knock["visit_id"].as_str().unwrap().to_string();
    let (s, admitted) = guest_admit(hood, &sc.host_founder, &sc.visitor_founder, &visit_id, Some(now_epoch().saturating_sub(10)));
    assert_eq!(s, 200, "admit expired: {admitted}");
    {
        let store = hood.store.lock().unwrap();
        assert!(!store.hood_guest_authorized(&sc.visitor_founder.member_pk, now_epoch()).unwrap());
        // The visitor founder is a hood member via their own
        // family, so expiry is checked at the visit layer here.
        let visit = store.neighborhood_guest_visit_get(&visit_id).unwrap().unwrap();
        assert_eq!(visit.effective_status(now_epoch()), "expired");
    }
    let q = format!("host_household_founder_pubkey={}", hex_encode(&sc.host_founder.member_pk));
    let resp = handle_request(hood, &signed_get(&sc.host_founder, "/neighborhood/visits", &q));
    assert_eq!(resp.status, 200);
    assert!(String::from_utf8_lossy(&resp.body).contains("\"expired\""), "list reports expired: {}", String::from_utf8_lossy(&resp.body));

    // After expiry a knock is fresh; a far-future client expiry
    // is capped at the day boundary.
    let (s, knock) = knock_as_self(hood);
    assert_eq!(s, 200);
    let visit_id = knock["visit_id"].as_str().unwrap().to_string();
    let (s, admitted) = guest_admit(hood, &sc.host_founder, &sc.visitor_founder, &visit_id, Some(now_epoch() + 7 * 24 * 60 * 60));
    assert_eq!(s, 200, "admit far-future: {admitted}");
    let admitted_at = admitted["admitted_at"].as_u64().unwrap();
    assert_eq!(admitted["expires_at"].as_u64().unwrap(), crate::visits::tables::guest_visit_day_expiry(admitted_at), "expiry capped at ~02:00 local");

    // Guest-only expiry: a guest kid admitted with a past expiry gets 401 on shared rooms.
    let (s, knock) = guest_knock(hood, &sc.guest, &sc.visitor_founder, &sc.visitor_founder.member_pk, &sc.host_founder.member_pk);
    assert_eq!(s, 200);
    let kid_visit = knock["visit_id"].as_str().unwrap().to_string();
    let (s, _) = guest_admit(hood, &sc.host_founder, &sc.guest, &kid_visit, Some(now_epoch().saturating_sub(10)));
    assert_eq!(s, 200);
    assert_eq!(handle_request(hood, &signed_get(&sc.guest, "/groups", "")).status, 401, "expired guest fails without a sweep");

    // Either family leaving the neighborhood closes the visit at once.
    let (s, knock) = guest_knock(hood, &sc.guest, &sc.visitor_founder, &sc.visitor_founder.member_pk, &sc.host_founder.member_pk);
    assert_eq!(s, 200);
    let kid_visit = knock["visit_id"].as_str().unwrap().to_string();
    let (s, _) = guest_admit(hood, &sc.host_founder, &sc.guest, &kid_visit, None);
    assert_eq!(s, 200);
    assert_eq!(handle_request(hood, &signed_get(&sc.guest, "/groups", "")).status, 200);
    {
        let store = hood.store.lock().unwrap();
        let mut tomb = store.neighborhood_member_get(&sc.host_founder.member_pk).unwrap().unwrap();
        tomb.status = "removed".to_string();
        tomb.removed_at = Some(now_epoch());
        store.neighborhood_household_remove_safe(&tomb).unwrap();
        let visit = store.neighborhood_guest_visit_get(&kid_visit).unwrap().unwrap();
        assert_eq!(visit.status, "closed_membership");
        assert!(!store.hood_guest_authorized(&sc.guest.member_pk, now_epoch()).unwrap());
    }
    assert_eq!(handle_request(hood, &signed_get(&sc.guest, "/groups", "")).status, 401);
}

#[test]
fn guest_visit_routes_conformance() {
    assert_eq!(route("/neighborhood/visit/knock"), Route::NeighborhoodVisitKnock);
    assert_eq!(route("/neighborhood/visit/admit"), Route::NeighborhoodVisitAdmit);
    assert_eq!(route("/neighborhood/visit/deny"), Route::NeighborhoodVisitDeny);
    assert_eq!(route("/neighborhood/visits"), Route::NeighborhoodVisits);
    for path in ["/neighborhood/visit/knock", "/neighborhood/visit/admit", "/neighborhood/visit/deny"] {
        assert_eq!(allowed_methods_for(path), "POST, OPTIONS", "{path}");
    }
    assert_eq!(allowed_methods_for("/neighborhood/visits"), "GET, OPTIONS");
    let hood = empty_state().with_neighborhood(true);
    assert_eq!(handle_request(&hood, &bare_request("GET", "/neighborhood/visit/knock")).status, 405);
    assert_eq!(handle_request(&hood, &bare_request("POST", "/neighborhood/visits")).status, 405);
    assert_eq!(handle_request(&hood, &bare_request("GET", "/neighborhood/visit/admit")).status, 405);
    // Visit routes do not exist on a home dataset.
    let home = empty_state();
    assert_eq!(handle_request(&home, &bare_request("POST", "/neighborhood/visit/knock")).status, 404);
}

/// What the member list tells each person about each family is what
/// the box then does, by the real endpoints.
#[test]
fn neighborhood_family_flags_match_what_the_box_allows() {
    use crate::identity::{neighborhood_admit_digest, neighborhood_remove_digest, neighborhood_withdraw_digest};
    let people = ["host_founder", "host_parent", "host_member", "visitor_founder"];
    let pick = |sc: &GuestScenario, name: &str| match name {
        "host_founder" => (sc.host_founder.member_pk, sc.host_founder.signing.clone()),
        "host_parent" => (sc.host_parent.member_pk, sc.host_parent.signing.clone()),
        "host_member" => (sc.host_member.member_pk, sc.host_member.signing.clone()),
        _ => (sc.visitor_founder.member_pk, sc.visitor_founder.signing.clone()),
    };
    let mut granted = Vec::new();
    for name in people {
        for family in ["host", "visitor"] {
            for action in ["remove", "withdraw", "admit"] {
                let sc = guest_scenario();
                let (key, signing) = pick(&sc, name);
                let household = if family == "host" { sc.host_founder.member_pk } else { sc.visitor_founder.member_pk };
                let founder = sc.host_founder.member_pk;
                let read = |path: &str| -> serde_json::Value {
                    let resp = handle_request(&sc.hood, &signed_request(&signing, &key, "GET", path, "", now_epoch()));
                    assert_eq!(resp.status, 200, "{name} {path}");
                    serde_json::from_slice(&resp.body).unwrap()
                };
                let listed = read("/neighborhood/members");
                let clan = read("/neighborhood/clan");
                assert_eq!(listed["capabilities"], clan["capabilities"]);
                assert_eq!(listed["members"], clan["members"]);
                let row = listed["members"].as_array().unwrap().iter()
                    .find(|m| m["household_founder_pubkey"] == hex_encode(&household)).unwrap();
                let at = now_epoch() + 5;
                let (told, body) = match action {
                    "admit" => {
                        let newcomer = [0x77u8; 32];
                        let sig = signing.sign(&neighborhood_admit_digest(&key, &nid("Maple Clan"), &newcomer, &crate::neighborhood::tables::test_family_id(&newcomer), at)).to_bytes();
                        (&listed["capabilities"]["can_approve_families"], json!({
                            "neighborhood_founder_pubkey": hex_encode(&key), "household_founder_pubkey": hex_encode(&newcomer), "family_id": hex_encode(&crate::neighborhood::tables::test_family_id(&newcomer)),
                            "admitted_at": at, "admit_signature": hex_encode(&sig),
                        }))
                    }
                    "remove" => {
                        let sig = signing.sign(&neighborhood_remove_digest(&key, &nid("Maple Clan"), &household, at)).to_bytes();
                        (&row["capabilities"]["can_remove"], json!({
                            "neighborhood_founder_pubkey": hex_encode(&key), "household_founder_pubkey": hex_encode(&household),
                            "removed_at": at, "signature": hex_encode(&sig),
                        }))
                    }
                    _ => {
                        let sig = signing.sign(&neighborhood_withdraw_digest(&founder, &nid("Maple Clan"), &household, at)).to_bytes();
                        (&row["capabilities"]["can_withdraw"], json!({
                            "neighborhood_founder_pubkey": hex_encode(&founder), "household_founder_pubkey": hex_encode(&household),
                            "removed_at": at, "signature": hex_encode(&sig),
                        }))
                    }
                };
                let told = told.as_bool().unwrap();
                let mut req = bare_request("POST", &format!("/neighborhood/{action}"));
                req.body = body.to_string().into_bytes();
                let resp = handle_request(&sc.hood, &req);
                let text = String::from_utf8_lossy(&resp.body).to_string();
                assert_eq!(told, resp.status == 200, "{name} {action} {family}: {} {text}", resp.status);
                if told {
                    granted.push(format!("{name} {action} {family}"));
                    assert!(text.contains("\"capabilities\""), "replies carry flags too: {text}");
                } else if action != "withdraw" {
                    assert!(text.contains("neighborhood_founder_only"), "{text}");
                }
            }
        }
    }
    // Spelled out, so a rule that says no to everyone cannot pass.
    assert_eq!(granted, [
        "host_founder remove host", "host_founder withdraw host", "host_founder admit host",
        "host_founder remove visitor", "host_founder admit visitor",
        "visitor_founder withdraw visitor",
    ]);
}

/// The same for visits: each person, each thing that can be done.
#[test]
fn visit_flags_match_what_the_box_allows() {
    let mut granted = Vec::new();
    for who in ["host_founder", "host_parent", "host_member", "visitor_founder"] {
        for action in ["admit", "deny"] {
            let sc = guest_scenario();
            let hood = &sc.hood;
            let (s, knock) = guest_knock(hood, &sc.guest, &sc.visitor_founder, &sc.visitor_founder.member_pk, &sc.host_founder.member_pk);
            assert_eq!(s, 200, "{knock}");
            assert_eq!(knock["capabilities"], json!({"can_decide": false}), "the sponsor who knocked");
            let visit_id = knock["visit_id"].as_str().unwrap().to_string();
            let person = match who {
                "host_founder" => &sc.host_founder,
                "host_parent" => &sc.host_parent,
                "host_member" => &sc.host_member,
                _ => &sc.visitor_founder,
            };
            let query = format!("visitor_member_pubkey={}", hex_encode(&sc.guest.member_pk));
            let resp = handle_request(hood, &signed_get(person, "/neighborhood/visits", &query));
            assert_eq!(resp.status, 200, "{who}");
            let listed: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
            let caps = &listed["visits"][0]["capabilities"];
            let told = caps["can_decide"].as_bool().unwrap();
            let (status, reply) = if action == "admit" {
                guest_admit_as(hood, person, &sc.host_founder.member_pk, &sc.guest, &visit_id, None)
            } else {
                guest_host_close(hood, person, &format!("/neighborhood/visit/{action}"), &visit_id)
            };
            assert_eq!(told, status == 200, "{who} {action}: {status} {reply}");
            if told {
                assert_eq!(reply["capabilities"], *caps, "{who} {action}");
                granted.push(format!("{who} {action}"));
            } else {
                assert_eq!((status, reply["code"].as_str()), (403, Some("host_parent_only")), "{who} {action}");
            }
        }
    }
    assert_eq!(granted, [
        "host_founder admit", "host_founder deny",
        "host_parent admit", "host_parent deny",
    ]);
}

#[test]
fn guest_visit_day_expiry_is_next_2am_local() {
    use chrono::{Local, TimeZone, Timelike};
    for admitted_at in [now_epoch(), 1_700_000_000, 1_800_000_000] {
        let expiry = crate::visits::tables::guest_visit_day_expiry(admitted_at);
        assert!(expiry > admitted_at, "expiry must follow admission");
        assert!(expiry <= admitted_at + 25 * 60 * 60, "expiry is within the day");
        let local = Local
            .timestamp_opt(expiry as i64, 0)
            .single()
            .expect("expiry is a valid local time");
        assert_eq!((local.hour(), local.minute(), local.second()), (2, 0, 0), "expiry lands at 02:00 local");
    }
}

#[test]
fn guest_recent_content_refuses_watch_and_game_for_guest_only() {
    let sc = guest_scenario();
    let hood = &sc.hood;
    let (s, knock) = guest_knock(hood, &sc.guest, &sc.visitor_founder, &sc.visitor_founder.member_pk, &sc.host_founder.member_pk);
    assert_eq!(s, 200, "knock: {knock}");
    let visit_id = knock["visit_id"].as_str().unwrap().to_string();
    let (s, admitted) = guest_admit(hood, &sc.host_founder, &sc.guest, &visit_id, None);
    assert_eq!(s, 200, "admit: {admitted}");

    // A member puts a game record and a watch item on the hood store.
    let game_env = crate::games::build_game_record_envelope(&sc.host_founder.ks, "phone", &crate::proto::GameRecord {
        game_id: vec![0x71; 16], seq: 0, kind: "setout".to_string(), game_kind: "checkers".to_string(),
        actor_member_pubkey: Vec::new(), actor_device_pubkey: Vec::new(),
        players: vec![sc.host_founder.member_pk.to_vec(), sc.host_parent.member_pk.to_vec()],
        payload: Vec::new(), created_at: now_epoch(), signature: Vec::new(),
    }).unwrap();
    assert_eq!(submit_content(hood, &sc.host_founder, &game_env).status, 202, "member game submit");
    let watch_env = crate::watch::build_watch_item_envelope(&sc.host_parent.ks, "phone", &sample_watch_item(vec![9u8; 32], now_epoch())).unwrap();
    {
        let store = hood.store.lock().unwrap();
        store.gossip_store_save_envelope(&watch_env, 9_999_999_999).unwrap();
    }

    // Guest is refused for watch and game types; a member still succeeds and sees the records.
    for ct in [crate::watch::CONTENT_WATCH_LIBRARY_ITEM, crate::games::CONTENT_GAME_RECORD] {
        let (s, v) = fetch_content(hood, &sc.guest, &sc.guest.member_pk, ct);
        assert_eq!(s, 403, "guest recent content_type {ct} must be refused: {v}");
        let (s, v) = fetch_content(hood, &sc.host_founder, &sc.host_founder.member_pk, ct);
        assert_eq!(s, 200, "member recent content_type {ct}: {v}");
        assert_eq!(v["count"], 1, "member sees the hood record for {ct}: {v}");
    }
    // Shared-space reads still work for the guest.
    for ct in [crate::sessions::CONTENT_GROUP_KEY_SHARE, crate::intercom::CONTENT_HOUSE_ANNOUNCEMENT, crate::events::CONTENT_CALENDAR_EVENT] {
        let (s, v) = fetch_content(hood, &sc.guest, &sc.guest.member_pk, ct);
        assert_eq!(s, 200, "guest shared read content_type {ct}: {v}");
    }
}

#[test]
fn guest_visit_future_admission_expires_at_next_2am_by_server_time() {
    let sc = guest_scenario();
    let hood = &sc.hood;
    let (s, knock) = guest_knock(hood, &sc.guest, &sc.visitor_founder, &sc.visitor_founder.member_pk, &sc.host_founder.member_pk);
    assert_eq!(s, 200, "knock: {knock}");
    let visit_id = knock["visit_id"].as_str().unwrap().to_string();
    // Approver's client future-dates admitted_at by 7 days and signs over it.
    let future_admitted_at = now_epoch() + 7 * 24 * 60 * 60;
    let digest = crate::identity::neighborhood_visit_admit_digest(
        &visit_id, &sc.guest.member_pk, &sc.host_founder.member_pk, future_admitted_at, None,
    );
    let sig = sc.host_founder.signing.sign(&digest).to_bytes();
    let before = now_epoch();
    let resp = handle_request(hood, &signed_json(&sc.host_founder, "POST", "/neighborhood/visit/admit", json!({
        "visit_id": visit_id, "admitted_at": future_admitted_at, "admit_signature": hex_encode(&sig),
    })));
    let after = now_epoch();
    assert_eq!(resp.status, 200, "future-dated admit: {}", String::from_utf8_lossy(&resp.body));
    let admitted: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    let stored_admitted_at = admitted["admitted_at"].as_u64().unwrap();
    let stored_expires_at = admitted["expires_at"].as_u64().unwrap();
    assert!(stored_admitted_at >= before && stored_admitted_at <= after, "stored admitted_at is server time {stored_admitted_at}, not client future {future_admitted_at} (window {before}..={after})");
    assert_eq!(stored_expires_at, crate::visits::tables::guest_visit_day_expiry(stored_admitted_at), "expiry is the next 02:00 from server admission");
    assert!(stored_expires_at < crate::visits::tables::guest_visit_day_expiry(future_admitted_at), "future client time must not stretch expiry");
    assert!(stored_expires_at <= after + 25 * 60 * 60, "expiry stays within the server day");
    {
        let store = hood.store.lock().unwrap();
        assert!(store.hood_guest_authorized(&sc.guest.member_pk, now_epoch()).unwrap(), "guest is active at server now");
        assert!(!store.hood_guest_authorized(&sc.guest.member_pk, stored_expires_at).unwrap(), "guest is expired at the server day boundary");
    }
}

#[test]
fn hosted_dataset_founds_via_prefixed_setup_and_primary_is_untouched() {
    let router =
        DatasetRouter::new(empty_state()).with_dataset("hosted", empty_state());
    let now = now_epoch();
    let founder = make_identity(51, 52, "phone", now);
    let recovery_pk = SigningKey::from_bytes(&[99u8; 32])
        .verifying_key()
        .to_bytes();

    // The existing setup flow, under the dataset's prefix,
    // founds the hosted household (no router special-casing).
    let mut req = bare_request("POST", "/setup/founder");
    req.body = json!({
        "display_name": "Hosted Founder",
        "device_label": "phone",
        "member_pubkey": hex_encode(&founder.member_pk),
        "device_pubkey": hex_encode(&founder.device_pk),
        "device_cert": hex_encode(&founder.cert.encode_to_vec()),
        "recovery_pubkey": hex_encode(&recovery_pk),
    })
    .to_string()
    .into_bytes();
    let resp = router.handle(&prefixed(req, "/d/hosted"));
    assert_eq!(resp.status, 200, "setup: {}", String::from_utf8_lossy(&resp.body));

    // It then serves its roster/status at its prefix.
    let resp = router.handle(&bare_request("GET", "/d/hosted/setup/status"));
    assert_eq!(resp.status, 200);
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["fresh"], false);
    assert_eq!(v["member_count"], 1);
    let resp = router.handle(&prefixed(signed_users(&founder), "/d/hosted"));
    assert_eq!(resp.status, 200);
    assert!(String::from_utf8_lossy(&resp.body)
        .contains(&hex_encode(&founder.member_pk)));
    let resp = router.handle(&bare_request("GET", "/datasets"));
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v[1]["id"], "hosted");
    assert_eq!(v[1]["founder_pubkey"], hex_encode(&founder.member_pk));

    // The primary dataset remains unfounded and does not
    // accept the hosted founder.
    let resp = router.handle(&bare_request("GET", "/setup/status"));
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["fresh"], true);
    assert_eq!(v["member_count"], 0);
    let resp = router.handle(&signed_users(&founder));
    assert_eq!(resp.status, 401);
}


// -- remote intro ------------------------------------------------

fn remote_switch(state: &ApiState, founder: &TestIdentity, on: bool) -> Response {
    let body = json!({ "enabled": on }).to_string().into_bytes();
    handle_request(state, &signed_request_with_body(&founder.member, &founder.member_pk, "PUT", "/family/remote-add", "", now_epoch(), &body))
}

const TEST_WORDS: &str = "apple banana cherry";

fn test_word_key(seed: u8, words: &str) -> [u8; 32] {
    crate::identity::remote_invite_word_key(&[seed; 16], words)
}

fn issue_invite(state: &ApiState, founder: &TestIdentity, seed: u8, expires_at: u64) -> (u16, serde_json::Value) {
    issue_invite_as(state, founder, seed, expires_at, "user", None)
}

fn issue_invite_as(state: &ApiState, founder: &TestIdentity, seed: u8, expires_at: u64, role: &str, sponsor: Option<&TestIdentity>) -> (u16, serde_json::Value) {
    let invite_id = hex_encode(&[seed; 16]);
    let household_id = hex_encode(&founder.member_pk);
    let word_key = test_word_key(seed, TEST_WORDS);
    let verifier = crate::identity::remote_invite_verifier_hash(&word_key);
    let sponsor_key = sponsor.map(|s| s.member_pk).unwrap_or(founder.member_pk);
    let (role_byte, sponsor_arg) = match role {
        "super_user" => (crate::identity::ENROLL_ROLE_BYTE_SUPER_USER, founder.member_pk),
        "fledgling" => (crate::identity::ENROLL_ROLE_BYTE_FLEDGLING, sponsor_key),
        _ => (crate::identity::ENROLL_ROLE_BYTE_USER, founder.member_pk),
    };
    let digest = crate::identity::remote_invite_digest(&[seed; 16], role_byte, &sponsor_arg, crate::identity::ENROLL_KIND_BYTE_RESIDENT, &household_id, expires_at, &verifier);
    let signature = founder.member.sign(&digest).to_bytes();
    let mut body = json!({
        "invite_id": invite_id,
        "role": role, "membership_kind": "resident", "expires_at": expires_at,
        "signature": hex_encode(&signature), "household_id": household_id,
        "verifier_hash": hex_encode(&verifier), "sealed_payload": "c2VhbGVkLXRlc3QtcGF5bG9hZA",
    });
    if role == "fledgling" { body["fledgling_sponsor_member_pubkey"] = json!(hex_encode(&sponsor_arg)); }
    let resp = handle_request(state, &signed_request_with_body(&founder.member, &founder.member_pk, "POST", "/enroll/remote-invite", "", now_epoch(), &body.to_string().into_bytes()));
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap_or(serde_json::Value::Null);
    (resp.status, v)
}

fn redeem_remote(state: &ApiState, id: &TestIdentity, name: &str, invite_id: &str, word_key: &[u8; 32]) -> (u16, serde_json::Value) {
    let mut req = bare_request("POST", "/enroll/remote-redeem");
    req.body = json!({
        "invite_id": invite_id, "word_key": hex_encode(word_key),
        "member_pubkey": hex_encode(&id.member_pk), "device_pubkey": hex_encode(&id.device_pk),
        "display_name": name, "device_cert": hex_encode(&id.cert.encode_to_vec()),
    }).to_string().into_bytes();
    let resp = handle_request(state, &req);
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap_or(serde_json::Value::Null);
    (resp.status, v)
}

fn cancel_invite(state: &ApiState, founder: &TestIdentity, invite_id: &str) -> Response {
    let body = json!({ "invite_id": invite_id }).to_string().into_bytes();
    handle_request(state, &signed_request_with_body(&founder.member, &founder.member_pk, "POST", "/enroll/remote-invite/cancel", "", now_epoch(), &body))
}

#[test]
fn remote_add_switch_is_founder_only_and_defaults_off() {
    let (state, founder, _recovery) = founder_and_state();
    let resp = handle_request(&state, &signed_request(&founder.member, &founder.member_pk, "GET", "/family/remote-add", "", now_epoch()));
    assert_eq!(resp.status, 200);
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["enabled"], false);
    assert_eq!(remote_switch(&state, &founder, true).status, 200);
    // A normal member cannot flip it.
    let now = now_epoch();
    let member = make_identity(31, 32, "phone", now);
    let (s, begin) = enroll_begin(&state, &member, "Member");
    assert_eq!(s, 200);
    let code = begin["code"].as_str().unwrap().to_string();
    assert_eq!(approve_as_parent(&state, &code, &founder, &member, now_epoch()).status, 200);
    assert_eq!(remote_switch(&state, &member, false).status, 403);
    let resp = handle_request(&state, &signed_request(&founder.member, &founder.member_pk, "GET", "/family/remote-add", "", now_epoch()));
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["enabled"], true, "non-founder attempt must not flip the switch");
}

#[test]
fn remote_redeem_happy_path_no_approval_and_reuse_refused() {
    let (state, founder, _recovery) = founder_and_state();
    let now = now_epoch();
    // Switch OFF: issue refused.
    let (s, v) = issue_invite(&state, &founder, 0xA1, now + REMOTE_INVITE_TTL_SECONDS);
    assert_eq!(s, 403, "issue while OFF: {v}");
    assert_eq!(remote_switch(&state, &founder, true).status, 200);
    // 24h expiry is accepted (the old 15 minute window is gone).
    let (s, invite) = issue_invite(&state, &founder, 0xA1, now + REMOTE_INVITE_TTL_SECONDS);
    assert_eq!(s, 200, "issue: {invite}");
    assert_eq!(invite["sponsor"], hex_encode(&founder.member_pk));
    assert_eq!(invite["household_id"], hex_encode(&founder.member_pk));
    assert!(invite.get("joiner_member_pubkey").is_none(), "no joiner pre-bind: {invite}");
    assert!(invite.get("verifier_hash").is_none(), "verifier never leaves the box: {invite}");
    let invite_id = invite["invite_id"].as_str().unwrap().to_string();
    // The box stores only the verifier hash, never the word key.
    {
        let store = state.store.lock().unwrap();
        let stored = store.remote_invite_get(&invite_id).unwrap().unwrap();
        assert_eq!(stored.verifier_hash, crate::identity::remote_invite_verifier_hash(&test_word_key(0xA1, TEST_WORDS)));
        assert_ne!(stored.verifier_hash, test_word_key(0xA1, TEST_WORDS));
        assert_eq!(stored.sealed_payload, "c2VhbGVkLXRlc3QtcGF5bG9hZA");
    }
    // Outstanding cap: a second invite is refused.
    let (s, v) = issue_invite(&state, &founder, 0xA2, now + REMOTE_INVITE_TTL_SECONDS);
    assert_eq!(s, 409, "second outstanding: {v}");
    // Happy path: a joiner whose key was unknown at issue redeems
    // with the correct words and is enrolled automatically — no
    // approval call anywhere.
    let joiner = make_identity(41, 42, "phone", now);
    let (s, v) = redeem_remote(&state, &joiner, "Remote Joiner", &invite_id, &test_word_key(0xA1, TEST_WORDS));
    assert_eq!(s, 200, "redeem: {v}");
    assert_eq!(v["status"], "enrolled");
    assert_eq!(v["remote_added"], true);
    assert_eq!(v["role"], "user");
    // Roster marks the member remote-added.
    let resp = handle_request(&state, &signed_request(&founder.member, &founder.member_pk, "GET", "/family/roles", "", now_epoch()));
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    let row = v["members"].as_array().unwrap().iter().find(|m| m["member_pubkey"] == hex_encode(&joiner.member_pk)).unwrap();
    assert_eq!(row["remote_added"], true);
    // Reused invite refused for a different joiner.
    let other = make_identity(43, 44, "phone", now_epoch());
    let (s, v) = redeem_remote(&state, &other, "Other", &invite_id, &test_word_key(0xA1, TEST_WORDS));
    assert_eq!(s, 400, "reused invite: {v}");
    assert!(v["error"].as_str().unwrap().contains("already used"));
    // No approval path remains: a normal begin approved without a
    // presence proof is refused.
    let plain = make_identity(45, 46, "phone", now_epoch());
    let (s, begin) = enroll_begin(&state, &plain, "Plain");
    assert_eq!(s, 200);
    let code = begin["code"].as_str().unwrap().to_string();
    let ts = now_epoch();
    let cert_hash: [u8; 32] = Sha256::digest(plain.cert.encode_to_vec()).into();
    let digest = crate::identity::enrollment_approval_digest(&plain.member_pk, &plain.device_pk, &cert_hash, ts);
    let sig = founder.device.sign(&digest).to_bytes();
    let resp = approve_with_body(&state, json!({
        "code": code, "timestamp": ts, "signature": hex_encode(&sig),
        "approver_member_pubkey": hex_encode(&founder.member_pk),
        "approver_device_pubkey": hex_encode(&founder.device_pk),
    }));
    assert_eq!(resp.status, 400, "approve without presence: {}", String::from_utf8_lossy(&resp.body));
    assert!(String::from_utf8_lossy(&resp.body).contains("presence"));
}

#[test]
fn remote_redeem_wrong_words_burn_cancel_expire_and_switch_off() {
    let (state, founder, _recovery) = founder_and_state();
    let now = now_epoch();
    assert_eq!(remote_switch(&state, &founder, true).status, 200);
    // Wrong words: counted per invite, burned after 5.
    let (s, invite) = issue_invite(&state, &founder, 0xB1, now + REMOTE_INVITE_TTL_SECONDS);
    assert_eq!(s, 200, "issue: {invite}");
    let invite_id = invite["invite_id"].as_str().unwrap().to_string();
    let joiner = make_identity(51, 52, "phone", now);
    let wrong = test_word_key(0xB1, "wrong wrong wrong");
    for attempt in 1..REMOTE_INVITE_MAX_FAILED_ATTEMPTS {
        let (s, v) = redeem_remote(&state, &joiner, "Wrong Words", &invite_id, &wrong);
        assert_eq!(s, 401, "attempt {attempt}: {v}");
        assert!(v["error"].as_str().unwrap().contains(&format!("failed attempt {attempt} of 5")), "{v}");
    }
    let (s, v) = redeem_remote(&state, &joiner, "Wrong Words", &invite_id, &wrong);
    assert_eq!(s, 401, "burn attempt: {v}");
    assert!(v["error"].as_str().unwrap().contains("burned"), "{v}");
    // Even the correct words cannot redeem a burned invite.
    let (s, v) = redeem_remote(&state, &joiner, "Wrong Words", &invite_id, &test_word_key(0xB1, TEST_WORDS));
    assert_eq!(s, 400, "burned redeem: {v}");
    assert!(v["error"].as_str().unwrap().contains("burned"), "{v}");
    // Founder reissues after the burn and the new invite works.
    let (s, invite) = issue_invite(&state, &founder, 0xB2, now + REMOTE_INVITE_TTL_SECONDS);
    assert_eq!(s, 200, "reissue: {invite}");
    let invite2 = invite["invite_id"].as_str().unwrap().to_string();
    // Cancelled invite refused.
    assert_eq!(cancel_invite(&state, &founder, &invite2).status, 200);
    let (s, v) = redeem_remote(&state, &joiner, "Cancelled", &invite2, &test_word_key(0xB2, TEST_WORDS));
    assert_eq!(s, 400, "cancelled redeem: {v}");
    assert!(v["error"].as_str().unwrap().contains("cancelled"), "{v}");
    // Expired invite refused.
    let (s, invite) = issue_invite(&state, &founder, 0xB3, now + REMOTE_INVITE_TTL_SECONDS);
    assert_eq!(s, 200, "issue expired: {invite}");
    let invite3 = invite["invite_id"].as_str().unwrap().to_string();
    { let store = state.store.lock().unwrap(); store.remote_invite_mark_expired(&invite3).unwrap(); }
    let (s, v) = redeem_remote(&state, &joiner, "Expired", &invite3, &test_word_key(0xB3, TEST_WORDS));
    assert_eq!(s, 400, "expired redeem: {v}");
    assert!(v["error"].as_str().unwrap().contains("expired"), "{v}");
    // Switch OFF at redemption refused; back ON and a fledgling
    // invite enrolls with the founder-picked sponsor.
    let (s, invite) = issue_invite_as(&state, &founder, 0xB4, now + REMOTE_INVITE_TTL_SECONDS, "fledgling", Some(&founder));
    assert_eq!(s, 200, "issue fledgling: {invite}");
    let invite4 = invite["invite_id"].as_str().unwrap().to_string();
    assert_eq!(remote_switch(&state, &founder, false).status, 200);
    let (s, v) = redeem_remote(&state, &joiner, "Switch Off", &invite4, &test_word_key(0xB4, TEST_WORDS));
    assert_eq!(s, 403, "switch off redeem: {v}");
    assert_eq!(remote_switch(&state, &founder, true).status, 200);
    let (s, v) = redeem_remote(&state, &joiner, "Fledgling Joiner", &invite4, &test_word_key(0xB4, TEST_WORDS));
    assert_eq!(s, 200, "fledgling redeem: {v}");
    assert_eq!(v["role"], "fledgling");
    assert_eq!(v["sponsor"], hex_encode(&founder.member_pk));
}

#[test]
fn only_the_neighborhood_founder_approves_a_new_family() {
    use ed25519_dalek::Signer as _;
    let router = test_router_with_hood_home_carry();
    let now = now_epoch();
    let nf = make_identity(61, 62, "phone", now);
    let hf = make_identity(71, 72, "phone", now);
    let third = make_identity(81, 82, "phone", now);
    let recovery_pk = SigningKey::from_bytes(&[99u8; 32]).verifying_key().to_bytes();
    test_found_hood_via_primary(&router, &nf, &recovery_pk, now, "Pair Clan");
    let admit = |approver: &TestIdentity| {
        let at = now_epoch();
        let sig = approver.member.sign(&crate::identity::neighborhood_admit_digest(&approver.member_pk, &nid("Pair Clan"), &hf.member_pk, &crate::neighborhood::tables::test_family_id(&hf.member_pk), at)).to_bytes();
        let mut r = bare_request("POST", "/neighborhood/admit");
        r.body = json!({
            "neighborhood_founder_pubkey": hex_encode(&approver.member_pk),
            "household_founder_pubkey": hex_encode(&hf.member_pk), "family_id": hex_encode(&crate::neighborhood::tables::test_family_id(&hf.member_pk)),
            "admitted_at": at,
            "admit_signature": hex_encode(&sig), "remote": true,
        }).to_string().into_bytes();
        router.handle(&prefixed(r, "/d/hood")).status
    };
    let accept = |approver: &TestIdentity| {
        let at = now_epoch();
        let sig = hf.member.sign(&crate::identity::neighborhood_accept_digest(
            &approver.member_pk, &nid("Pair Clan"), &hf.member_pk, &crate::neighborhood::tables::test_family_id(&hf.member_pk), &test_box(), at)).to_bytes();
        let mut r = bare_request("POST", "/neighborhood/accept");
        r.body = json!({
            "neighborhood_founder_pubkey": hex_encode(&approver.member_pk),
            "household_founder_pubkey": hex_encode(&hf.member_pk), "family_id": hex_encode(&crate::neighborhood::tables::test_family_id(&hf.member_pk)),
            "accepted_at": at,
            "accept_signature": hex_encode(&sig), "remote": true,
        }).to_string().into_bytes();
        router.handle(&prefixed(r, "/d/hood")).status
    };
    assert_eq!(admit(&third), 403);
    assert_eq!(admit(&hf), 403, "a family cannot approve itself");
    assert_eq!(admit(&nf), 200);
    assert_eq!(accept(&third), 403);
    assert_eq!(accept(&nf), 200);
    // The hand-off-able organizer is gone.
    let body = json!({ "organizer_pubkey": hex_encode(&third.member_pk) }).to_string().into_bytes();
    let put = prefixed(signed_request_with_body(&nf.member, &nf.member_pk, "PUT", "/neighborhood/organizer", "", now_epoch(), &body), "/d/hood");
    assert_eq!(router.handle(&put).status, 404);
}

/// A family's founder gives it its id once; everyone in the family can
/// read it, nobody else can give it one, and it never changes.
#[test]
fn a_familys_founder_gives_it_its_id_once() {
    let now = now_epoch();
    let state = empty_state();
    let founder = make_identity(31, 32, "phone", now);
    let member = make_identity(33, 34, "phone", now);
    {
        let store = state.store.lock().unwrap();
        store.user_register_with_role(&founder.member_pk, "Founder", crate::family::tables::HouseholdMemberRole::Founder).unwrap();
        store.device_add(&founder.cert, now).unwrap();
        store.user_register_with_role(&member.member_pk, "Member", crate::family::tables::HouseholdMemberRole::SuperUser).unwrap();
        store.device_add(&member.cert, now).unwrap();
    }
    let get = |who: &TestIdentity| {
        let resp = handle_request(&state, &signed_request(&who.member, &who.member_pk, "GET", "/family/id", "", now_epoch()));
        assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
        serde_json::from_slice::<serde_json::Value>(&resp.body).unwrap()
    };
    let post = |who: &TestIdentity, record: &crate::family::tables::FamilyId| {
        let body = json!({
            "family_id": hex_encode(&record.id),
            "created_at": record.created_at,
            "signature": hex_encode(&record.signature),
        });
        handle_request(&state, &signed_request_with_body(&who.member, &who.member_pk, "POST", "/family/id", "", now_epoch(), body.to_string().as_bytes())).status
    };
    assert_eq!(get(&member)["family_id"], serde_json::Value::Null);
    // Only the founder gives it, and only with their own signature.
    assert_eq!(post(&member, &family_id_record(&member, now)), 403);
    let mut forged = family_id_record(&founder, now);
    forged.signature = family_id_record(&member, now).signature;
    assert_eq!(post(&founder, &forged), 400);
    let record = family_id_record(&founder, now);
    assert_eq!(post(&founder, &record), 200);
    assert_eq!(post(&founder, &record), 200, "the same id again is fine");
    let read = get(&member);
    assert_eq!(read["family_id"], hex_encode(&record.id));
    assert_eq!(read["household_founder_pubkey"], hex_encode(&founder.member_pk));
    // Another one never replaces it.
    let mut other = family_id_record(&founder, now + 1);
    other.id = [0x77; 32];
    use ed25519_dalek::Signer as _;
    other.signature = founder.member.sign(&crate::identity::family_id_digest(&founder.member_pk, &other.id, other.created_at)).to_bytes().to_vec();
    assert_eq!(post(&founder, &other), 409);
    assert_eq!(get(&founder)["family_id"], hex_encode(&record.id));
    // A family has no id in a neighborhood: it is the family's own.
    let hood = empty_state().with_neighborhood(true);
    let resp = handle_request(&hood, &signed_request(&founder.member, &founder.member_pk, "GET", "/family/id", "", now_epoch()));
    assert_eq!(resp.status, 404, "{}", String::from_utf8_lossy(&resp.body));
}

/// Both approvals name the family by its id: one id is one family, and an
/// acceptance naming another id than the admission completes nothing.
#[test]
fn approvals_name_the_family_by_its_id() {
    use ed25519_dalek::Signer as _;
    let router = test_router_with_hood_home_carry();
    let now = now_epoch();
    let nf = make_identity(61, 62, "phone", now);
    let hf = make_identity(71, 72, "phone", now);
    let other = make_identity(81, 82, "phone", now);
    let recovery_pk = SigningKey::from_bytes(&[99u8; 32]).verifying_key().to_bytes();
    test_found_hood_via_primary(&router, &nf, &recovery_pk, now, "Pair Clan");
    let family = crate::neighborhood::tables::test_family_id(&hf.member_pk);
    let admit = |who: &TestIdentity, id: &[u8; 32]| {
        let at = now_epoch();
        let sig = nf.member.sign(&crate::identity::neighborhood_admit_digest(&nf.member_pk, &nid("Pair Clan"), &who.member_pk, id, at)).to_bytes();
        let mut r = bare_request("POST", "/neighborhood/admit");
        r.body = json!({
            "neighborhood_founder_pubkey": hex_encode(&nf.member_pk),
            "household_founder_pubkey": hex_encode(&who.member_pk), "family_id": hex_encode(id),
            "admitted_at": at, "admit_signature": hex_encode(&sig),
        }).to_string().into_bytes();
        router.handle(&prefixed(r, "/d/hood")).status
    };
    let accept = |id: &[u8; 32]| {
        let at = now_epoch();
        let sig = hf.member.sign(&crate::identity::neighborhood_accept_digest(
            &nf.member_pk, &nid("Pair Clan"), &hf.member_pk, id, &test_box(), at)).to_bytes();
        let mut r = bare_request("POST", "/neighborhood/accept");
        r.body = json!({
            "neighborhood_founder_pubkey": hex_encode(&nf.member_pk),
            "household_founder_pubkey": hex_encode(&hf.member_pk), "family_id": hex_encode(id),
            "accepted_at": at, "accept_signature": hex_encode(&sig),
        }).to_string().into_bytes();
        router.handle(&prefixed(r, "/d/hood")).status
    };
    // An admission signed for another id does not verify for this one.
    let mut r = bare_request("POST", "/neighborhood/admit");
    let at = now_epoch();
    let sig = nf.member.sign(&crate::identity::neighborhood_admit_digest(&nf.member_pk, &nid("Pair Clan"), &hf.member_pk, &[0x66; 32], at)).to_bytes();
    r.body = json!({
        "neighborhood_founder_pubkey": hex_encode(&nf.member_pk),
        "household_founder_pubkey": hex_encode(&hf.member_pk), "family_id": hex_encode(&family),
        "admitted_at": at, "admit_signature": hex_encode(&sig),
    }).to_string().into_bytes();
    assert_eq!(router.handle(&prefixed(r, "/d/hood")).status, 401);
    assert_eq!(admit(&hf, &family), 200);
    // Another family may not come in under the same id.
    assert_eq!(admit(&other, &family), 409);
    // The family accepts under another id: nothing completes.
    assert_eq!(accept(&[0x66; 32]), 409);
    let hood = router.dataset_state("hood").unwrap();
    assert_eq!(hood.store.lock().unwrap().neighborhood_member_get(&hf.member_pk).unwrap().unwrap().status, "pending");
    assert_eq!(accept(&family), 200);
    let row = hood.store.lock().unwrap().neighborhood_member_get(&hf.member_pk).unwrap().unwrap();
    assert_eq!((row.status.as_str(), row.family_id), ("active", family));
}

/// Only who founded the neighborhood an invite names may send it
/// (William, Dec 19, 2026), and phones are told the same.
#[test]
fn only_the_neighborhoods_founder_sends_its_invites() {
    use crate::family::tables::HouseholdMemberRole as Role;
    use ed25519_dalek::Signer as _;
    // This box's family belongs to two neighborhoods: one its
    // founder started, and one it joined.
    let home = empty_state();
    let family = [
        ("founder", group_test_member(&home, "Founder")),
        ("super user", p5_member(&home, "Parent", Role::SuperUser)),
        ("user", p5_member(&home, "Kid", Role::User)),
    ];
    let ours = family[0].1.member_pk;
    let keys: Vec<[u8; 32]> = family.iter().map(|(_, m)| m.member_pk).collect();
    let others = group_test_member(&empty_state(), "Neighbor").member_pk;
    let started = empty_state().with_neighborhood(true);
    started.store.lock().unwrap().seed_neighborhood(&ours, "started");
    seed_hood_family(&started, &ours, &ours, &keys);
    let joined = empty_state().with_neighborhood(true);
    joined.store.lock().unwrap().seed_neighborhood(&others, "joined");
    seed_hood_family(&joined, &others, &others, &[others]);
    seed_hood_family(&joined, &others, &ours, &keys);
    let router = DatasetRouter::new(home)
        .with_dataset("started", started)
        .with_dataset("joined", joined)
        .with_dataset("cousins", empty_state());

    let mut seed = 0u8;
    let mut invite = |who: &GroupTestMember, dataset: &str, neighborhood: &[u8; 32]| {
        seed += 1;
        let id = [seed; 16];
        let expires = now_epoch() + REMOTE_INVITE_TTL_SECONDS;
        let sig = who.signing.sign(&crate::identity::neighborhood_invite_digest(
            &who.member_pk, neighborhood, &id, expires,
        ));
        let body = json!({
            "invite_id": hex_encode(&id), "neighborhood_name": "Maple",
            "neighborhood_dataset": dataset,
            "neighborhood_founder_pubkey": hex_encode(&who.member_pk),
            "neighborhood_id": hex_encode(neighborhood),
            "invited_household_name": "New family", "expires_at": expires,
            "signature": hex_encode(&sig.to_bytes()),
        });
        let resp = router.handle(&signed_json(who, "POST", "/neighborhood/invite", body));
        let text = String::from_utf8_lossy(&resp.body).to_string();
        // There is no box to send it to here; only who may send it is
        // told the invite needs one.
        let kept = router.primary().store.lock().unwrap()
            .founding_invite_get(&hex_encode(&id)).unwrap();
        assert!(kept.is_none(), "{dataset}: {text}");
        (resp.status, text)
    };

    for (name, who) in &family {
        for dataset in ["started", "joined"] {
            let read = prefixed(signed_get(who, "/neighborhood/members", ""), &format!("/d/{dataset}"));
            let listed: serde_json::Value =
                serde_json::from_slice(&router.handle(&read).body).unwrap();
            let told = listed["capabilities"]["can_approve_families"].as_bool().unwrap();
            let (status, text) = invite(who, dataset, &nid(dataset));
            assert_eq!(told, status == 400 && text.contains("target_box_url"), "{name} {dataset}: {text}");
            assert_eq!(told, *name == "founder" && dataset == "started", "{name} {dataset}");
            if *name == "founder" && !told {
                assert_eq!(status, 403);
                assert!(text.contains("neighborhood_founder_only"), "{text}");
            }
        }
    }
    // No such neighborhood here, or a family's dataset: nobody's to invite to.
    for dataset in ["nowhere", "cousins", "primary"] {
        let (status, text) = invite(&family[0].1, dataset, &nid("started"));
        assert_eq!(status, 403, "{dataset}");
        assert!(text.contains("neighborhood_founder_only"), "{text}");
    }
    // Theirs to invite to, but labelled as another neighborhood.
    let (status, text) = invite(&family[0].1, "started", &nid("joined"));
    assert_eq!(status, 400);
    assert!(text.contains("neighborhood_id"), "{text}");
}

#[test]
fn neighborhood_join_needs_both_signed_approvals() {
    use ed25519_dalek::Signer as _;
    let router = test_router_with_hood_home_carry();
    let now = now_epoch();
    let nf = make_identity(61, 62, "phone", now);
    let hf = make_identity(71, 72, "phone", now);
    let recovery_pk = SigningKey::from_bytes(&[99u8; 32]).verifying_key().to_bytes();
    test_found_hood_via_primary(&router, &nf, &recovery_pk, now, "Join Clan");

    let admit_at = now;
    let admit_sig = nf.member.sign(&crate::identity::neighborhood_admit_digest(&nf.member_pk, &nid("Join Clan"), &hf.member_pk, &crate::neighborhood::tables::test_family_id(&hf.member_pk), admit_at)).to_bytes();
    let mut req = bare_request("POST", "/neighborhood/admit");
    req.body = json!({
        "neighborhood_founder_pubkey": hex_encode(&nf.member_pk),
        "household_founder_pubkey": hex_encode(&hf.member_pk), "family_id": hex_encode(&crate::neighborhood::tables::test_family_id(&hf.member_pk)),
        "admitted_at": admit_at,
        "admit_signature": hex_encode(&admit_sig),
    }).to_string().into_bytes();
    // Accept before admit is refused.
    let accept_at = now + 1;
    let accept_sig = hf.member.sign(&crate::identity::neighborhood_accept_digest(
            &nf.member_pk, &nid("Join Clan"), &hf.member_pk, &crate::neighborhood::tables::test_family_id(&hf.member_pk), &test_box(), accept_at)).to_bytes();
    let mut areq = bare_request("POST", "/neighborhood/accept");
    areq.body = json!({
        "neighborhood_founder_pubkey": hex_encode(&nf.member_pk),
        "household_founder_pubkey": hex_encode(&hf.member_pk), "family_id": hex_encode(&crate::neighborhood::tables::test_family_id(&hf.member_pk)),
        "accepted_at": accept_at,
        "accept_signature": hex_encode(&accept_sig),
    }).to_string().into_bytes();
    let resp = router.handle(&prefixed(areq.clone(), "/d/hood"));
    assert_eq!(resp.status, 404, "accept before admit: {}", String::from_utf8_lossy(&resp.body));
    // Bad admit signature is refused.
    let mut bad = req.clone();
    bad.body = json!({
        "neighborhood_founder_pubkey": hex_encode(&nf.member_pk),
        "household_founder_pubkey": hex_encode(&hf.member_pk), "family_id": hex_encode(&crate::neighborhood::tables::test_family_id(&hf.member_pk)),
        "admitted_at": admit_at,
        "admit_signature": hex_encode(&[0u8; 64]),
    }).to_string().into_bytes();
    let resp = router.handle(&prefixed(bad, "/d/hood"));
    assert_eq!(resp.status, 401);
    // Admit records a pending household.
    let resp = router.handle(&prefixed(req, "/d/hood"));
    assert_eq!(resp.status, 200, "admit: {}", String::from_utf8_lossy(&resp.body));
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["status"], "pending");
    assert_eq!(v["admit_signature"], hex_encode(&admit_sig));
    // Accept activates it with both approvals recorded.
    let resp = router.handle(&prefixed(areq, "/d/hood"));
    assert_eq!(resp.status, 200, "accept: {}", String::from_utf8_lossy(&resp.body));
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["status"], "active");
    assert_eq!(v["accept_signature"], hex_encode(&accept_sig));
    assert_eq!(v["accepted_at"], accept_at);
    // The roster lists the active household for enrolled readers.
    let resp = router.handle(&prefixed(signed_request(&nf.member, &nf.member_pk, "GET", "/neighborhood/members", "", now_epoch()), "/d/hood"));
    assert_eq!(resp.status, 200, "members: {}", String::from_utf8_lossy(&resp.body));
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["count"], 2, "founding household + joined household");
    let founders: Vec<String> = v["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["household_founder_pubkey"].as_str().unwrap().to_string())
        .collect();
    assert!(founders.contains(&hex_encode(&hf.member_pk)));
    assert!(founders.contains(&hex_encode(&nf.member_pk)));
    // The primary dataset has no such household (isolation).
    let resp = router.handle(&bare_request("GET", "/neighborhood/members"));
    assert_eq!(resp.status, 401);
}

#[test]
fn founding_flow_found_invite_inbox_decline_burn_remove_withdraw() {
    use ed25519_dalek::Signer as _;
    let now = now_epoch();
    let fa = make_identity(31, 32, "phone", now);
    let hb = make_identity(41, 42, "phone", now);
    let recovery_pk = SigningKey::from_bytes(&[99u8; 32]).verifying_key().to_bytes();
    let router = test_router_with_hood_home_carry();
    let state_b = empty_state();
    seed_founder(&state_b, &hb, &recovery_pk, now);
    // A non-founder enrolled member on box B.
    let ub = make_identity(51, 52, "phone", now);
    {
        let store = state_b.store.lock().unwrap();
        store
            .user_register_with_role(&ub.member_pk, "User B", crate::family::tables::HouseholdMemberRole::User)
            .unwrap();
        store.device_add(&ub.cert, now).unwrap();
    }
    let setup = |router: &DatasetRouter, prefix: &str, id: &TestIdentity, name: &str| {
        let mut req = bare_request("POST", "/setup/founder");
        req.body = json!({
            "display_name": name, "device_label": "phone",
            "member_pubkey": hex_encode(&id.member_pk), "device_pubkey": hex_encode(&id.device_pk),
            "device_cert": hex_encode(&id.cert.encode_to_vec()), "recovery_pubkey": hex_encode(&recovery_pk),
        }).to_string().into_bytes();
        router.handle(&prefixed(req, prefix)).status
    };
    assert_eq!(setup(&router, "", &fa, "Founder A"), 200);
    assert_eq!(setup(&router, "/d/hood", &fa, "Founder A"), 409);
    give_family_id(&router.primary().store.lock().unwrap(), &fa);

    // -- Create: found the clan on the hood. ----------------
    let household_id = hex_encode(&fa.member_pk);
    let found_at = now;
    let found_body = |name: &str| {
        let sig = fa.member.sign(&crate::identity::clan_founding_digest(&fa.member_pk, &nid(name), found_at)).to_bytes();
        let admit = fa.member.sign(&crate::identity::neighborhood_admit_digest(&fa.member_pk, &nid(name), &fa.member_pk, &crate::neighborhood::tables::test_family_id(&fa.member_pk), found_at)).to_bytes();
        let accept = fa.member.sign(&crate::identity::neighborhood_accept_digest(
            &fa.member_pk, &nid(name), &fa.member_pk, &crate::neighborhood::tables::test_family_id(&fa.member_pk), &test_box(), found_at)).to_bytes();
        json!({
            "neighborhood_name": name, "neighborhood_id": hex_encode(&nid(name)),
            "founded_at": found_at,
            "signature": hex_encode(&sig), "admit_signature": hex_encode(&admit),
            "accept_signature": hex_encode(&accept),
        }).to_string().into_bytes()
    };
    // Tampered id (the signatures cover another one) -> 401.
    let body = found_body("Other Clan");
    let mut tampered: serde_json::Value = serde_json::from_slice(&body).unwrap();
    tampered["neighborhood_id"] = json!(hex_encode(&nid("Maple Clan")));
    let resp = router.handle(&signed_request_with_body(
        &fa.member, &fa.member_pk, "POST", "/neighborhoods/create", "", now_epoch(), &tampered.to_string().into_bytes(),
    ));
    assert_eq!(resp.status, 401, "tampered found: {}", String::from_utf8_lossy(&resp.body));
    let resp = router.handle(&signed_request_with_body(
        &fa.member, &fa.member_pk, "POST", "/neighborhoods/create", "", now_epoch(), &found_body("Maple Clan"),
    ));
    assert_eq!(resp.status, 200, "found: {}", String::from_utf8_lossy(&resp.body));
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["clan_config"]["neighborhood_name"], "Maple Clan");
    assert_eq!(v["clan_config"]["neighborhood_id"], hex_encode(&nid("Maple Clan")));
    assert_eq!(v["member"]["status"], "active");
    assert_eq!(v["member"]["household_founder_pubkey"], household_id);
    // Clan view shows exactly the founding household.
    let resp = router.handle(&prefixed(
        signed_request(&fa.member, &fa.member_pk, "GET", "/neighborhood/clan", "", now_epoch()),
        "/d/hood",
    ));
    assert_eq!(resp.status, 200);
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["count"], 1);
    // There is no other way to found one.
    let resp = router.handle(&prefixed(
        signed_request_with_body(&fa.member, &fa.member_pk, "POST", "/neighborhood/found", "", now_epoch(), &found_body("Maple Clan")),
        "/d/hood",
    ));
    assert_eq!(resp.status, 404);

    // -- Invite issue + hood admit. ---------------------------
    let make_invite = |seed: u8, expires: u64| {
        let id_bytes = [seed; 16];
        let invite_id = hex_encode(&id_bytes);
        let payload = json!({
            "invite_id": invite_id,
            "neighborhood_name": "Maple Clan",
            "neighborhood_dataset": "hood",
            "neighborhood_founder_pubkey": household_id,
            "neighborhood_id": hex_encode(&nid("Maple Clan")),
            "founding_box_url": "",
            "invited_household_founder_pubkey": hex_encode(&hb.member_pk),
            "invited_household_name": "Household B",
            "member_families": [{ "household_founder_pubkey": household_id, "household_name": "Founding Household" }],
            "expires_at": expires,
            "signature": hood_invite_signature(&fa, &nid("Maple Clan"), &id_bytes, expires),
        });
        (invite_id, payload)
    };
    let admit_hb = |router: &DatasetRouter, at: u64| {
        let sig = fa.member.sign(&crate::identity::neighborhood_admit_digest(&fa.member_pk, &nid("Maple Clan"), &hb.member_pk, &crate::neighborhood::tables::test_family_id(&hb.member_pk), at)).to_bytes();
        let mut req = bare_request("POST", "/neighborhood/admit");
        req.body = json!({
            "neighborhood_founder_pubkey": household_id,
            "household_founder_pubkey": hex_encode(&hb.member_pk), "family_id": hex_encode(&crate::neighborhood::tables::test_family_id(&hb.member_pk)),
            "admitted_at": at,
            "admit_signature": hex_encode(&sig),
        }).to_string().into_bytes();
        router.handle(&prefixed(req, "/d/hood"))
    };
    let expires = now + REMOTE_INVITE_TTL_SECONDS;
    let (invite1, payload1) = make_invite(0xF1, expires);
    let resp = admit_hb(&router, now);
    assert_eq!(resp.status, 200, "admit B: {}", String::from_utf8_lossy(&resp.body));
    let resp = router.handle(&signed_request_with_body(
        &fa.member, &fa.member_pk, "POST", "/neighborhood/invite", "", now_epoch(),
        &payload1.to_string().into_bytes(),
    ));
    // An invite goes to the other family's box, or not at all.
    assert_eq!(resp.status, 400, "invite with no box: {}", String::from_utf8_lossy(&resp.body));
    assert!(router.primary().store.lock().unwrap().founding_invite_get(&invite1).unwrap().is_none());
    // What the founding box keeps once it has delivered one (there is
    // no second box here to deliver to).
    {
        let store = router.primary().store.lock().unwrap();
        let mut sent = crate::frontdoor::tables::FoundingInvite {
            invite_id: invite1.clone(),
            direction: "outgoing".to_string(),
            neighborhood_name: "Maple Clan".to_string(),
            neighborhood_dataset: "hood".to_string(),
            neighborhood_founder_pubkey: fa.member_pk,
            neighborhood_id: nid("Maple Clan"),
            founding_box_url: String::new(),
            founding_tls_cert_sha256: None,
            invited_household_founder_pubkey: Some(hb.member_pk),
            invited_family_id: Some(crate::neighborhood::tables::test_family_id(&hb.member_pk)),
            invited_household_name: "Household B".to_string(),
            member_families_json: "[]".to_string(),
            target_box_url: "https://box-b".to_string(),
            status: "delivered".to_string(),
            signature: hex_decode(payload1["signature"].as_str().unwrap()).unwrap(),
            created_at: now,
            expires_at: expires,
            resolved_at: None,
        };
        store.founding_invite_create(&mut sent).unwrap();
    }
    // Non-founder may not issue.
    let resp = handle_request(&state_b, &signed_request_with_body(
        &ub.member, &ub.member_pk, "POST", "/neighborhood/invite", "", now_epoch(),
        &payload1.to_string().into_bytes(),
    ));
    assert_eq!(resp.status, 403);

    // -- Deliver into B's Front Door inbox. -----------------
    let mut deliver_req = bare_request("POST", "/frontdoor/inbox/deliver");
    deliver_req.body = payload1.to_string().into_bytes();
    let resp = handle_request(&state_b, &deliver_req);
    assert_eq!(resp.status, 200, "deliver: {}", String::from_utf8_lossy(&resp.body));
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["direction"], "incoming");
    assert_eq!(v["status"], "delivered");
    // Inbox: founder sees the pending join; non-founder and
    // unauthenticated readers get nothing.
    let resp = handle_request(&state_b, &signed_request(
        &hb.member, &hb.member_pk, "GET", "/frontdoor/inbox", "", now_epoch(),
    ));
    assert_eq!(resp.status, 200, "inbox: {}", String::from_utf8_lossy(&resp.body));
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["incoming"][0]["invite_id"], invite1);
    assert_eq!(v["incoming"][0]["neighborhood_name"], "Maple Clan");
    assert_eq!(v["incoming"][0]["member_families"][0]["household_name"], "Founding Household");
    let resp = handle_request(&state_b, &signed_request(
        &ub.member, &ub.member_pk, "GET", "/frontdoor/inbox", "", now_epoch(),
    ));
    assert_eq!(resp.status, 403);
    let resp = handle_request(&state_b, &bare_request("GET", "/frontdoor/inbox"));
    assert_eq!(resp.status, 401);
    // Front Door routes are absent on the neighborhood dataset.
    let resp = router.handle(&prefixed(
        signed_request(&fa.member, &fa.member_pk, "GET", "/frontdoor/inbox", "", now_epoch()),
        "/d/hood",
    ));
    assert_eq!(resp.status, 404);

    // -- Decline: burned locally, clan pending deleted. -----
    let declined_at = now + 5;
    let decline_sig = hb.member.sign(&crate::identity::neighborhood_decline_digest(&fa.member_pk, &hb.member_pk, &invite1, declined_at)).to_bytes();
    let decline_body = json!({
        "invite_id": invite1, "declined_at": declined_at,
        "signature": hex_encode(&decline_sig),
    }).to_string().into_bytes();
    let resp = handle_request(&state_b, &signed_request_with_body(
        &hb.member, &hb.member_pk, "POST", "/frontdoor/inbox/decline", "", now_epoch(), &decline_body,
    ));
    assert_eq!(resp.status, 200, "decline: {}", String::from_utf8_lossy(&resp.body));
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["status"], "declined");
    // Founding box marks its outgoing invite declined.
    let mut declined_req = bare_request("POST", "/frontdoor/inbox/declined");
    declined_req.body = json!({
        "invite_id": invite1,
        "neighborhood_founder_pubkey": household_id,
        "household_founder_pubkey": hex_encode(&hb.member_pk),
        "declined_at": declined_at, "signature": hex_encode(&decline_sig),
    }).to_string().into_bytes();
    let resp = router.handle(&declined_req);
    assert_eq!(resp.status, 200, "declined: {}", String::from_utf8_lossy(&resp.body));
    let resp = router.handle(&signed_request(
        &fa.member, &fa.member_pk, "GET", "/frontdoor/inbox", "", now_epoch(),
    ));
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["outgoing"][0]["status"], "declined");
    // Hood cleanup deletes the pending admission: nothing
    // about Household B persists in the clan.
    let mut cleanup_req = bare_request("POST", "/neighborhood/decline");
    cleanup_req.body = json!({
        "invite_id": invite1,
        "neighborhood_founder_pubkey": household_id,
        "household_founder_pubkey": hex_encode(&hb.member_pk),
        "declined_at": declined_at, "signature": hex_encode(&decline_sig),
    }).to_string().into_bytes();
    let resp = router.handle(&prefixed(cleanup_req, "/d/hood"));
    assert_eq!(resp.status, 200, "cleanup: {}", String::from_utf8_lossy(&resp.body));
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["cleaned"], true);
    let resp = router.handle(&prefixed(
        signed_request(&fa.member, &fa.member_pk, "GET", "/neighborhood/members", "", now_epoch()),
        "/d/hood",
    ));
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    let names: Vec<&str> = v["members"].as_array().unwrap().iter()
        .filter_map(|m| m["household_founder_pubkey"].as_str()).collect();
    assert_eq!(names, vec![household_id.as_str()]);

    // -- There are no words to open an invite with. ---------
    let resp = handle_request(&state_b, &bare_request("POST", "/frontdoor/inbox/redeem"));
    assert_eq!(resp.status, 404);

    // -- Re-invite lands in the inbox; buy-in needs the
    //    founding box, so a URL-less accept is 502. ----------
    let (invite3, payload3) = make_invite(0xF3, expires);
    let resp = admit_hb(&router, now + 20);
    assert_eq!(resp.status, 200);
    let mut req = bare_request("POST", "/frontdoor/inbox/deliver");
    req.body = payload3.to_string().into_bytes();
    let resp = handle_request(&state_b, &req);
    assert_eq!(resp.status, 200, "deliver: {}", String::from_utf8_lossy(&resp.body));
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["status"], "delivered");
    let accepted_at = now + 30;
    let accept_sig = hb.member.sign(&crate::identity::neighborhood_accept_digest(
            &fa.member_pk, &nid("Maple Clan"), &hb.member_pk, &crate::neighborhood::tables::test_family_id(&hb.member_pk), &test_box(), accepted_at)).to_bytes();
    let accept_body = json!({
        "invite_id": invite3, "accepted_at": accepted_at,
        "accept_signature": hex_encode(&accept_sig),
    }).to_string().into_bytes();
    let resp = handle_request(&state_b, &signed_request_with_body(
        &hb.member, &hb.member_pk, "POST", "/frontdoor/inbox/accept", "", now_epoch(), &accept_body,
    ));
    assert_eq!(resp.status, 502, "accept without founding URL: {}", String::from_utf8_lossy(&resp.body));
    // Direct P2 accept on the hood activates the household.
    let mut req = bare_request("POST", "/neighborhood/accept");
    req.body = json!({
        "neighborhood_founder_pubkey": household_id,
        "household_founder_pubkey": hex_encode(&hb.member_pk), "family_id": hex_encode(&crate::neighborhood::tables::test_family_id(&hb.member_pk)),
        "accepted_at": accepted_at,
        "accept_signature": hex_encode(&accept_sig),
    }).to_string().into_bytes();
    let resp = router.handle(&prefixed(req, "/d/hood"));
    assert_eq!(resp.status, 200, "hood accept: {}", String::from_utf8_lossy(&resp.body));
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["status"], "active");

    // -- Withdraw (own founder), rejoin, remove (clan founder).
    let withdraw_at = now + 40;
    let withdraw_sig = hb.member.sign(&crate::identity::neighborhood_withdraw_digest(&fa.member_pk, &nid("Maple Clan"), &hb.member_pk, withdraw_at)).to_bytes();
    let mut req = bare_request("POST", "/neighborhood/withdraw");
    req.body = json!({
        "neighborhood_founder_pubkey": household_id,
        "household_founder_pubkey": hex_encode(&hb.member_pk),
        "removed_at": withdraw_at, "signature": hex_encode(&withdraw_sig),
    }).to_string().into_bytes();
    let resp = router.handle(&prefixed(req, "/d/hood"));
    assert_eq!(resp.status, 200, "withdraw: {}", String::from_utf8_lossy(&resp.body));
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["status"], "withdrawn");
    assert_eq!(v["removed_at"], withdraw_at);
    // Rejoin, then the neighborhood founder removes B.
    let resp = admit_hb(&router, now + 50);
    assert_eq!(resp.status, 200);
    let accept2_at = now + 51;
    let accept2_sig = hb.member.sign(&crate::identity::neighborhood_accept_digest(
            &fa.member_pk, &nid("Maple Clan"), &hb.member_pk, &crate::neighborhood::tables::test_family_id(&hb.member_pk), &test_box(), accept2_at)).to_bytes();
    let mut req = bare_request("POST", "/neighborhood/accept");
    req.body = json!({
        "neighborhood_founder_pubkey": household_id,
        "household_founder_pubkey": hex_encode(&hb.member_pk), "family_id": hex_encode(&crate::neighborhood::tables::test_family_id(&hb.member_pk)),
        "accepted_at": accept2_at,
        "accept_signature": hex_encode(&accept2_sig),
    }).to_string().into_bytes();
    let resp = router.handle(&prefixed(req, "/d/hood"));
    assert_eq!(resp.status, 200, "re-accept: {}", String::from_utf8_lossy(&resp.body));
    // A removal signed by the wrong founder is refused.
    let remove_at = now + 60;
    let bad_sig = hb.member.sign(&crate::identity::neighborhood_remove_digest(&fa.member_pk, &nid("Maple Clan"), &hb.member_pk, remove_at)).to_bytes();
    let mut req = bare_request("POST", "/neighborhood/remove");
    req.body = json!({
        "neighborhood_founder_pubkey": household_id,
        "household_founder_pubkey": hex_encode(&hb.member_pk),
        "removed_at": remove_at, "signature": hex_encode(&bad_sig),
    }).to_string().into_bytes();
    let resp = router.handle(&prefixed(req.clone(), "/d/hood"));
    assert_eq!(resp.status, 401);
    let remove_sig = fa.member.sign(&crate::identity::neighborhood_remove_digest(&fa.member_pk, &nid("Maple Clan"), &hb.member_pk, remove_at)).to_bytes();
    let mut body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
    body["signature"] = json!(hex_encode(&remove_sig));
    req.body = body.to_string().into_bytes();
    let resp = router.handle(&prefixed(req, "/d/hood"));
    assert_eq!(resp.status, 200, "remove: {}", String::from_utf8_lossy(&resp.body));
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["status"], "removed");
    assert_eq!(v["removed_signature"], hex_encode(&remove_sig));
}

/// An incoming invite carries this family's own name, read from its own
/// records whenever the invite is: whatever the sender wrote, and through
/// a rename or a first name given after delivery. A founder key that is
/// not this family's is refused, and so is a family with no name at all.
#[test]
fn nameless_phone_invite_resolves_to_own_household_and_accepts() {
    use ed25519_dalek::Signer as _;
    let now = now_epoch();
    let fa = make_identity(31, 32, "phone", now);
    let hb = make_identity(41, 42, "phone", now);
    let other = make_identity(81, 82, "phone", now);
    let unnamed = make_identity(91, 92, "phone", now);
    let recovery_pk = SigningKey::from_bytes(&[99u8; 32]).verifying_key().to_bytes();
    let router = test_router_with_hood_home_carry();
    test_found_hood_via_primary(&router, &fa, &recovery_pk, now, "Maple Clan");
    let household_id = hex_encode(&fa.member_pk);

    // Box B: founder hb, own household record named "Household B".
    let state_b = empty_state();
    seed_founder(&state_b, &hb, &recovery_pk, now);
    {
        let store = state_b.store.lock().unwrap();
        store.household_set_name("Household B", &hb.member_pk, now).unwrap();
    }
    // Box U: a founder with no household name on record.
    let state_u = empty_state();
    seed_founder(&state_u, &unnamed, &recovery_pk, now);

    let expires = now + REMOTE_INVITE_TTL_SECONDS;
    let make_invite = |seed: u8, invited_name: Option<&str>, invited_pk: &[u8; 32]| {
        let id_bytes = [seed; 16];
        let invite_id = hex_encode(&id_bytes);
        let sig = hood_invite_signature(&fa, &nid("Maple Clan"), &id_bytes, expires);
        let mut payload = json!({
            "invite_id": invite_id,
            "neighborhood_name": "Maple Clan",
            "neighborhood_dataset": "hood",
            "neighborhood_founder_pubkey": household_id,
            "neighborhood_id": hex_encode(&nid("Maple Clan")),
            "founding_box_url": "",
            "member_families": [{ "household_founder_pubkey": household_id, "household_name": "Founding Household" }],
            "expires_at": expires,
            "signature": sig,
        });
        // A phone invite omits the name entirely; `None` keeps it absent.
        if let Some(name) = invited_name {
            payload["invited_household_name"] = json!(name);
        }
        payload["invited_household_founder_pubkey"] = json!(hex_encode(invited_pk));
        (invite_id, payload)
    };
    let deliver = |state: &ApiState, payload: &serde_json::Value| {
        let mut req = bare_request("POST", "/frontdoor/inbox/deliver");
        req.body = payload.to_string().into_bytes();
        handle_request(state, &req)
    };
    let accept = |state: &ApiState, who: &TestIdentity, invite_id: &str, at: u64| {
        let sig = who.member.sign(&crate::identity::neighborhood_accept_digest(
            &fa.member_pk, &nid("Maple Clan"), &who.member_pk, &crate::neighborhood::tables::test_family_id(&who.member_pk), &test_box(), at)).to_bytes();
        let body = json!({
            "invite_id": invite_id, "accepted_at": at,
            "accept_signature": hex_encode(&sig),
        }).to_string().into_bytes();
        handle_request(state, &signed_request_with_body(
            &who.member, &who.member_pk, "POST", "/frontdoor/inbox/accept", "", now_epoch(), &body,
        ))
    };
    let inbox_names = |state: &ApiState, who: &TestIdentity| -> Vec<(String, String)> {
        let resp = handle_request(state, &signed_request(
            &who.member, &who.member_pk, "GET", "/frontdoor/inbox", "", now_epoch(),
        ));
        assert_eq!(resp.status, 200, "inbox: {}", String::from_utf8_lossy(&resp.body));
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        v["incoming"].as_array().unwrap().iter().map(|row| (
            row["invite_id"].as_str().unwrap().to_string(),
            row["invited_household_name"].as_str().unwrap().to_string(),
        )).collect()
    };

    // (a) Nameless invite: stored and served with this box's name.
    let (invite_a, payload_a) = make_invite(0xA1, None, &hb.member_pk);
    let resp = deliver(&state_b, &payload_a);
    assert_eq!(resp.status, 200, "deliver nameless: {}", String::from_utf8_lossy(&resp.body));
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["invited_household_name"], "Household B");
    {
        let store = state_b.store.lock().unwrap();
        let kept = store.founding_invite_get(&invite_a).unwrap().unwrap();
        assert_eq!(kept.invited_household_name, "Household B");
    }
    assert!(inbox_names(&state_b, &hb).contains(&(invite_a.clone(), "Household B".to_string())));
    // The 502 is the URL-less founding box, reached only past the
    // signature gate.
    let resp = accept(&state_b, &hb, &invite_a, now + 30);
    assert_eq!(resp.status, 502, "resolved-name sig: {}", String::from_utf8_lossy(&resp.body));
    assert!(String::from_utf8_lossy(&resp.body).contains("Founding box unreachable"));
    // The join then proceeds on the founding hood with that same
    // signature and resolved name.
    let admit_sig = fa.member.sign(&crate::identity::neighborhood_admit_digest(
        &fa.member_pk, &nid("Maple Clan"), &hb.member_pk, &crate::neighborhood::tables::test_family_id(&hb.member_pk), now)).to_bytes();
    let mut req = bare_request("POST", "/neighborhood/admit");
    req.body = json!({
        "neighborhood_founder_pubkey": household_id,
        "household_founder_pubkey": hex_encode(&hb.member_pk), "family_id": hex_encode(&crate::neighborhood::tables::test_family_id(&hb.member_pk)),
        "admitted_at": now,
        "admit_signature": hex_encode(&admit_sig),
    }).to_string().into_bytes();
    assert_eq!(router.handle(&prefixed(req, "/d/hood")).status, 200);
    let accept_sig = hb.member.sign(&crate::identity::neighborhood_accept_digest(
            &fa.member_pk, &nid("Maple Clan"), &hb.member_pk, &crate::neighborhood::tables::test_family_id(&hb.member_pk), &test_box(), now + 30)).to_bytes();
    let mut req = bare_request("POST", "/neighborhood/accept");
    req.body = json!({
        "neighborhood_founder_pubkey": household_id,
        "household_founder_pubkey": hex_encode(&hb.member_pk), "family_id": hex_encode(&crate::neighborhood::tables::test_family_id(&hb.member_pk)),
        "accepted_at": now + 30,
        "accept_signature": hex_encode(&accept_sig),
    }).to_string().into_bytes();
    let resp = router.handle(&prefixed(req, "/d/hood"));
    assert_eq!(resp.status, 200, "hood accept: {}", String::from_utf8_lossy(&resp.body));
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["status"], "active");

    // (b) An explicit name behaves exactly as before: kept as-is.
    let (invite_b, payload_b) = make_invite(0xA2, Some("Household B"), &hb.member_pk);
    let resp = deliver(&state_b, &payload_b);
    assert_eq!(resp.status, 200, "deliver explicit: {}", String::from_utf8_lossy(&resp.body));
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["invited_household_name"], "Household B");
    let resp = accept(&state_b, &hb, &invite_b, now + 31);
    assert_eq!(resp.status, 502, "explicit-name accept: {}", String::from_utf8_lossy(&resp.body));

    // (c) What the sender calls this family does not matter: the
    // family says its own name, and its founder key says who it is.
    let (invite_c, payload_c) = make_invite(0xA3, Some("Household C"), &hb.member_pk);
    let resp = deliver(&state_b, &payload_c);
    assert_eq!(resp.status, 200, "deliver different: {}", String::from_utf8_lossy(&resp.body));
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["invited_household_name"], "Household B");
    // Renamed since: accepted under the name it has now.
    state_b.store.lock().unwrap().household_set_name("Household Bee", &hb.member_pk, now + 1).unwrap();
    assert!(inbox_names(&state_b, &hb).contains(&(invite_c.clone(), "Household Bee".to_string())));
    let resp = accept(&state_b, &hb, &invite_c, now + 32);
    assert_eq!(resp.status, 502, "renamed accept: {}", String::from_utf8_lossy(&resp.body));
    state_b.store.lock().unwrap().household_set_name("Household B", &hb.member_pk, now + 2).unwrap();

    // (d) Founder-key mismatch is still refused, even though the
    // nameless invite resolved to this box's household name.
    let (invite_d, payload_d) = make_invite(0xA4, None, &other.member_pk);
    let resp = deliver(&state_b, &payload_d);
    assert_eq!(resp.status, 200, "deliver mismatched: {}", String::from_utf8_lossy(&resp.body));
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["invited_household_name"], "Household B");
    let resp = accept(&state_b, &hb, &invite_d, now + 33);
    assert_eq!(resp.status, 403, "founder-mismatch accept: {}", String::from_utf8_lossy(&resp.body));
    assert!(String::from_utf8_lossy(&resp.body).contains("names a different household"));

    // Unnamed: no household name on this box's record, so the invite
    // stays nameless, and a name is not required to accept it. The
    // accept goes on to the founding box exactly as a named one does
    // (502 here only because this test has no founding box to reach).
    let (invite_u, payload_u) = make_invite(0xA5, None, &unnamed.member_pk);
    let resp = deliver(&state_u, &payload_u);
    assert_eq!(resp.status, 200, "deliver unnamed: {}", String::from_utf8_lossy(&resp.body));
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["invited_household_name"], "");
    let resp = accept(&state_u, &unnamed, &invite_u, now + 34);
    assert_eq!(resp.status, 502, "unnamed accept: {}", String::from_utf8_lossy(&resp.body));
    assert!(!String::from_utf8_lossy(&resp.body).contains("name first"));
}

/// Hood founder admission, phone-shaped end to end (briefs
/// hood-founder-admission + hood-invite-pubkey): the founding box
/// founds a hood; the founder creates an invite with only a target
/// box URL against a real second box over localhost HTTPS whose
/// primary dataset is not the invited home; the founding side
/// learns the invited household name and founder pubkey only
/// through the delivery exchange; the invite response and the
/// outgoing row carry both; the founder's app-shaped admission
/// (pubkey taken from that row, the way the phone does) lands
/// pending; the invited founder's inbox accept then succeeds
/// (200, not 502), the founding hood's member row is active, and
/// the boxes are paired for that hood.
#[test]
fn phone_invite_names_household_admits_and_accepts_end_to_end() {
    // One after the other: both use the process's node key.
    phone_invite_end_to_end(false, "");
    phone_invite_end_to_end(true, "");
    // Any address of a family's box will do, including one naming the
    // family's dataset on it. The boxes still pair at the box's own
    // address.
    phone_invite_end_to_end(false, "/d/parents");
    phone_invite_end_to_end(true, "/d/parents/");
}

/// `accept_first`: the invited founder answers before the neighborhood's
/// founder has admitted them. `target_path` follows the invited box's
/// address on the invite.
fn phone_invite_end_to_end(accept_first: bool, target_path: &str) {
    use ed25519_dalek::Signer as _;
    let now = now_epoch();
    let fa = make_identity(31, 32, "phone", now);
    let hb = make_identity(41, 42, "phone", now);
    let recovery_pk = SigningKey::from_bytes(&[99u8; 32]).verifying_key().to_bytes();
    let node_a = SigningKey::from_bytes(&[0xA1u8; 32]);
    let node_a_pk = node_a.verifying_key().to_bytes();
    let node_b = SigningKey::from_bytes(&[0xB1u8; 32]);
    let node_b_pk = node_b.verifying_key().to_bytes();

    // Two localhost ports, one per box, held from the start so no other
    // socket can take one before its server starts.
    let listener_a = TcpListener::bind("0.0.0.0:0").unwrap();
    let listener_b = TcpListener::bind("0.0.0.0:0").unwrap();
    let port_a = listener_a.local_addr().unwrap().port();
    let port_b = listener_b.local_addr().unwrap().port();
    let tls_dir = |tag: &str| {
        let dir = std::env::temp_dir().join(format!(
            "tinyweb-hoodadmission-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    };
    let dir_a = tls_dir("founding");
    let dir_b = tls_dir("invited");
    let tls_a = crate::tls::ensure_node_tls_identity(&dir_a).unwrap();
    let tls_b = crate::tls::ensure_node_tls_identity(&dir_b).unwrap();
    let pin_a = tls_a.cert_sha256.clone();
    let pin_b = tls_b.cert_sha256.clone();
    let base_a = format!("https://127.0.0.1:{port_a}");
    let base_b = format!("https://127.0.0.1:{port_b}");

    // Founding box: primary + hood, both carrying this box's
    // node identity and TLS pin.
    let founding_primary = empty_state()
        .with_tls_cert_sha256(Some(pin_a.clone()))
        .with_node_identity("127.0.0.1".to_string(), port_a, 9001, Some(node_a_pk))
        .with_node_signing_key(Some(node_a.clone()));
    let founding_primary_store = founding_primary.store.clone();
    let founding_hood = empty_state()
        .with_neighborhood(true)
        .with_home_carry(Some(founding_primary.store.clone()), None)
        .with_tls_cert_sha256(Some(pin_a.clone()))
        .with_node_identity("127.0.0.1".to_string(), port_a, 9001, Some(node_a_pk))
        .with_node_signing_key(Some(node_a.clone()));
    let founding_hood_store = founding_hood.store.clone();
    let router_a = DatasetRouter::new(founding_primary)
        .with_dataset("hood", founding_hood);
    test_found_hood_via_primary(&router_a, &fa, &recovery_pk, now, "Maple Clan");
    let household_id = hex_encode(&fa.member_pk);

    // Invited box: the PRIMARY dataset is not the invited home
    // (unfounded, mirroring the live lab box, so target validation's
    // first-row `GET /datasets` read yields no founder pubkey for the
    // invited household), and the invited home is a founded home
    // dataset ("parents") on the same box, reached through the real
    // `frontdoor_home_state` delivery resolution.
    let invited_primary = empty_state()
        .with_tls_cert_sha256(Some(pin_b.clone()))
        .with_node_identity("127.0.0.1".to_string(), port_b, 9002, Some(node_b_pk))
        .with_node_signing_key(Some(node_b.clone()));
    let invited_primary_store = invited_primary.store.clone();
    let invited_home = empty_state()
        .with_tls_cert_sha256(Some(pin_b.clone()))
        .with_node_identity("127.0.0.1".to_string(), port_b, 9002, Some(node_b_pk))
        .with_node_signing_key(Some(node_b.clone()));
    seed_founder(&invited_home, &hb, &recovery_pk, now);
    {
        let store = invited_home.store.lock().unwrap();
        store.household_set_name("Household B", &hb.member_pk, now).unwrap();
    }
    let invited_home_store = invited_home.store.clone();
    let router_b = DatasetRouter::new(invited_primary).with_dataset("parents", invited_home).with_box_identity(
        crate::api::datasets::BoxIdentity {
            tls_cert_sha256: Some(pin_b.clone()),
            node_address: "127.0.0.1".to_string(),
            node_api_port: port_b,
            node_gossip_port: 9002,
            node_pubkey: Some(node_b_pk),
            wake_service: None,
            turn_service: None,
            box_address: Default::default(),
        },
    );

    // Both boxes really served over localhost HTTPS.
    let mut server_a = ApiServer::start_on_listener(listener_a, router_a.clone(), tls_a.server_config())
        .expect("founding https server");
    let mut server_b = ApiServer::start_on_listener(listener_b, router_b.clone(), tls_b.server_config())
        .expect("invited https server");

    // App-shaped invite: box URL only — no invited founder pubkey,
    // no household name (the settled Dec 15 phone flow).
    let expires = now_epoch() + REMOTE_INVITE_TTL_SECONDS;
    let id_bytes = [0xC1u8; 16];
    let invite_id = hex_encode(&id_bytes);
    let sig = hood_invite_signature(&fa, &nid("Maple Clan"), &id_bytes, expires);
    let invite_body = json!({
        "invite_id": invite_id,
        "neighborhood_name": "Maple Clan",
        "neighborhood_dataset": "hood",
        "neighborhood_founder_pubkey": household_id,
        "neighborhood_id": hex_encode(&nid("Maple Clan")),
        "founding_box_url": base_a,
        "target_box_url": format!("{base_b}{target_path}"),
        "member_families": [{ "household_founder_pubkey": household_id, "household_name": "Founding Household" }],
        "expires_at": expires,
        "signature": sig,
    }).to_string().into_bytes();
    let resp = router_a.handle(&signed_request_with_body(
        &fa.member, &fa.member_pk, "POST", "/neighborhood/invite", "", now_epoch(), &invite_body,
    ));
    assert_eq!(resp.status, 200, "invite: {}", String::from_utf8_lossy(&resp.body));
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["delivered"], true, "invite reply: {v}");
    assert_eq!(v["status"], "delivered");
    // The reply now names the household and its founder, both
    // learned by the founding box only from the delivery response.
    // The admit step below takes the pubkey from this reply / the
    // stored outgoing row, the way the phone does — never from the
    // test's own knowledge of the invited founder key.
    let learned_pubkey_hex = v["invited_household_founder_pubkey"]
        .as_str()
        .expect("invite reply carries the invited founder pubkey")
        .to_string();
    let learned_pubkey: [u8; 32] = hex_decode(&learned_pubkey_hex)
        .expect("learned pubkey is hex")
        .try_into()
        .expect("learned pubkey is 32 bytes");
    assert_eq!(learned_pubkey, hb.member_pk, "invite reply: {v}");
    let learned_name = v["invited_household_name"]
        .as_str()
        .expect("invite reply carries the invited household name")
        .to_string();
    assert_eq!(learned_name, "Household B", "invite reply: {v}");
    {
        let store = founding_primary_store.lock().unwrap();
        let kept = store.founding_invite_get(&invite_id).unwrap().unwrap();
        assert_eq!(kept.direction, "outgoing");
        assert_eq!(kept.status, "delivered");
        assert_eq!(kept.invited_household_founder_pubkey, Some(learned_pubkey));
        assert_eq!(kept.invited_household_name, learned_name);
    }
    // Delivery landed in the invited home dataset, not the
    // unfounded primary, and the stored incoming row there carries
    // both fields the invited box resolved from its own record.
    assert!(invited_primary_store.lock().unwrap().founding_invite_get(&invite_id).unwrap().is_none());
    {
        let store = invited_home_store.lock().unwrap();
        let kept = store.founding_invite_get(&invite_id).unwrap().unwrap();
        assert_eq!(kept.direction, "incoming");
        assert_eq!(kept.invited_household_founder_pubkey, Some(learned_pubkey));
        assert_eq!(kept.invited_household_name, learned_name);
    }

    // No admission yet: the hood accept still refuses (404) —
    // the admission check itself is untouched by this fix.
    {
        let probe_at = now_epoch();
        let probe_sig = hb.member.sign(&crate::identity::neighborhood_accept_digest(
            &fa.member_pk, &nid("Maple Clan"), &learned_pubkey, &crate::neighborhood::tables::test_family_id(&learned_pubkey), &node_a_pk, probe_at)).to_bytes();
        let mut req = bare_request("POST", "/neighborhood/accept");
        req.body = json!({
            "neighborhood_founder_pubkey": household_id,
            "household_founder_pubkey": learned_pubkey_hex,
            "family_id": hex_encode(&crate::neighborhood::tables::test_family_id(&learned_pubkey)),
            "accepted_at": probe_at,
            "accept_signature": hex_encode(&probe_sig),
        }).to_string().into_bytes();
        let resp = router_a.handle(&prefixed(req, "/d/hood"));
        assert_eq!(resp.status, 404, "accept without admission: {}", String::from_utf8_lossy(&resp.body));
        assert!(String::from_utf8_lossy(&resp.body).contains("No pending admission"));
    }

    let admit = || {
        // The founder's app completes the approval in the same action:
        // sign the admit digest over the pubkey learned from the
        // outgoing row / invite reply, POST to the hood dataset's admit.
        let admitted_at = now_epoch();
        let admit_sig = fa.member.sign(&crate::identity::neighborhood_admit_digest(
            &fa.member_pk, &nid("Maple Clan"), &learned_pubkey, &crate::neighborhood::tables::test_family_id(&learned_pubkey), admitted_at)).to_bytes();
        let mut req = bare_request("POST", "/neighborhood/admit");
        req.body = json!({
            "neighborhood_founder_pubkey": household_id,
            "household_founder_pubkey": learned_pubkey_hex,
            "family_id": hex_encode(&crate::neighborhood::tables::test_family_id(&learned_pubkey)),
            "admitted_at": admitted_at,
            "admit_signature": hex_encode(&admit_sig),
        }).to_string().into_bytes();
        let resp = router_a.handle(&prefixed(req, "/d/hood"));
        assert_eq!(resp.status, 200, "admit: {}", String::from_utf8_lossy(&resp.body));
        {
            let store = founding_hood_store.lock().unwrap();
            let row = store.neighborhood_member_get(&learned_pubkey).unwrap().unwrap();
            assert_eq!(row.status, if accept_first { "active" } else { "pending" });
        }
        if !accept_first {
            let list = router_a.handle(&prefixed(
                signed_request(&fa.member, &fa.member_pk, "GET", "/neighborhood/members", "", now_epoch()), "/d/hood"));
            let list: serde_json::Value = serde_json::from_slice(&list.body).unwrap();
            let row = list["members"].as_array().unwrap().iter()
                .find(|m| m["household_founder_pubkey"] == json!(learned_pubkey_hex)).unwrap();
            assert_eq!(row["household_name"], json!(""), "until they join, nobody here can say what they are called");
        }
    };
    if !accept_first {
        admit();
    }

    // The invited founder buys in from their inbox. This box's
    // node key is the process keystore key the accept path signs
    // its forwarding with.
    let mut node_b_secret = [0u8; 64];
    node_b_secret[..32].copy_from_slice(&node_b.to_bytes());
    node_b_secret[32..].copy_from_slice(&node_b_pk);
    crate::keystore::keystore_load_raw_ed25519_keypair(&node_b_secret).unwrap();
    let accepted_at = now_epoch();
    let accept_sig = hb.member.sign(&crate::identity::neighborhood_accept_digest(
            &fa.member_pk, &nid("Maple Clan"), &learned_pubkey, &crate::neighborhood::tables::test_family_id(&learned_pubkey), &node_b_pk, accepted_at)).to_bytes();
    let accept_body = json!({
        "invite_id": invite_id, "accepted_at": accepted_at,
        "accept_signature": hex_encode(&accept_sig),
    }).to_string().into_bytes();
    // The invited founder answers through their own home dataset,
    // where delivery landed the invite.
    let resp = router_b.handle(&prefixed(signed_request_with_body(
        &hb.member, &hb.member_pk, "POST", "/frontdoor/inbox/accept", "", now_epoch(), &accept_body,
    ), "/d/parents"));
    crate::keystore::keystore_cleanup();
    assert_eq!(resp.status, 200, "frontdoor accept: {}", String::from_utf8_lossy(&resp.body));
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["status"], if accept_first { "awaiting_founder" } else { "accepted" });
    let invite_status = |router: &DatasetRouter, path: &str, who: &TestIdentity, side: &str| {
        let resp = router.handle(&prefixed(
            signed_request(&who.member, &who.member_pk, "GET", "/frontdoor/inbox", "", now_epoch()), path,
        ));
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        v[side][0]["status"].as_str().unwrap().to_string()
    };
    if accept_first {
        // Both sides say what the join waits for, and the family is on
        // no list and has no access.
        assert_eq!(v["synced"], false);
        assert_eq!(invite_status(&router_b, "/d/parents", &hb, "incoming"), "awaiting_founder");
        assert_eq!(family_neighborhoods(&router_b, "/d/parents", &hb), [("Maple Clan".to_string(), "waiting".to_string())]);
        assert!(invited_primary_store.lock().unwrap().family_neighborhoods_list().unwrap().is_empty());
        assert_eq!(invite_status(&router_a, "", &fa, "outgoing"), "awaiting_founder");
        {
            let store = founding_hood_store.lock().unwrap();
            assert!(store.neighborhood_member_get(&learned_pubkey).unwrap().is_none());
            assert!(store.box_pair_of_family(&learned_pubkey).unwrap().is_none());
        }
        admit();
    }

    // The founder's sent invite says how it ended.
    assert_eq!(invite_status(&router_a, "", &fa, "outgoing"), "accepted");

    // Founding hood: the member row is active, and the invited
    // box is paired for this neighborhood.
    {
        let store = founding_hood_store.lock().unwrap();
        let row = store.neighborhood_member_get(&learned_pubkey).unwrap().unwrap();
        assert_eq!(row.status, "active");
        let paired = store.box_pair_of_family(&learned_pubkey).unwrap().unwrap();
        assert_eq!(paired.node_pubkey, node_b_pk);
        assert_eq!(paired.status, "approved");
        // At the box itself, whichever dataset the address named.
        assert_eq!((paired.address.as_str(), paired.api_port), ("127.0.0.1", port_b));
    }
    // Invited box: it now holds the hood, paired with the
    // founding box.
    let joined = router_b.dataset_state("hood").expect("joined hood dataset");
    {
        let store = joined.store.lock().unwrap();
        let paired = store.box_pair_of_family(&fa.member_pk).unwrap().unwrap();
        assert_eq!(paired.node_pubkey, node_a_pk);
        assert_eq!(paired.status, "approved");
        assert_eq!((paired.address.as_str(), paired.api_port), ("127.0.0.1", port_a));
    }

    if accept_first {
        // The approval reaches the invited box with the roster.
        let row = founding_hood_store.lock().unwrap().neighborhood_member_get(&learned_pubkey).unwrap().unwrap();
        joined.store.lock().unwrap().neighborhood_member_merge(&row).unwrap();
        assert_eq!(invite_status(&router_b, "/d/parents", &hb, "incoming"), "accepted");
    }

    server_a.stop();
    server_b.stop();
    let _ = std::fs::remove_dir_all(&dir_a);
    let _ = std::fs::remove_dir_all(&dir_b);
}

/// Multi-dataset delivery (hood-invite-delivery-primary-inbox-
/// multidataset): a box whose invited family lives in a
/// non-primary home dataset receives root box-to-box delivery
/// into that family's inbox, not the primary's. The founder reads
/// and answers it through their own dataset's Front Door; the
/// primary founder's inbox is untouched. Primary-addressed
/// delivery behaves exactly as before.
#[test]
fn frontdoor_delivery_routes_to_sub_dataset_family_inbox() {
    use ed25519_dalek::Signer as _;
    let now = now_epoch();
    let recovery_pk = SigningKey::from_bytes(&[99u8; 32]).verifying_key().to_bytes();
    let issuer = make_identity(61, 62, "phone", now);
    let primary_founder = make_identity(31, 32, "phone", now);
    let sub_founder = make_identity(41, 42, "phone", now);

    let primary_state = empty_state();
    seed_founder(&primary_state, &primary_founder, &recovery_pk, now);
    {
        let store = primary_state.store.lock().unwrap();
        store.household_set_name("Primary Household", &primary_founder.member_pk, now).unwrap();
    }
    let sub_state = empty_state();
    seed_founder(&sub_state, &sub_founder, &recovery_pk, now);
    {
        let store = sub_state.store.lock().unwrap();
        store.household_set_name("Sub Household", &sub_founder.member_pk, now).unwrap();
    }
    let primary_store = primary_state.store.clone();
    let sub_store = sub_state.store.clone();
    let router = DatasetRouter::new(primary_state).with_dataset("parents", sub_state);

    let household_id = hex_encode(&issuer.member_pk);
    let expires = now + REMOTE_INVITE_TTL_SECONDS;
    let make_invite = |seed: u8, invited: &TestIdentity, invited_name: &str| {
        let id_bytes = [seed; 16];
        let invite_id = hex_encode(&id_bytes);
        let sig = hood_invite_signature(&issuer, &nid("Maple Clan"), &id_bytes, expires);
        let payload = json!({
            "invite_id": invite_id,
            "neighborhood_name": "Maple Clan",
            "neighborhood_dataset": "hood",
            "neighborhood_founder_pubkey": household_id,
            "neighborhood_id": hex_encode(&nid("Maple Clan")),
            "founding_box_url": "",
            "invited_household_founder_pubkey": hex_encode(&invited.member_pk),
            "invited_household_name": invited_name,
            "member_families": [{ "household_founder_pubkey": household_id, "household_name": "Founding Household" }],
            "expires_at": expires,
            "signature": sig,
        });
        (invite_id, payload)
    };
    let deliver_root = |payload: &serde_json::Value| {
        let mut req = bare_request("POST", "/frontdoor/inbox/deliver");
        req.body = payload.to_string().into_bytes();
        router.handle(&req)
    };
    let inbox_ids = |prefix: &str, who: &TestIdentity| -> (u16, Vec<String>) {
        let resp = router.handle(&prefixed(
            signed_request(&who.member, &who.member_pk, "GET", "/frontdoor/inbox", "", now_epoch()),
            prefix,
        ));
        let ids = serde_json::from_slice::<serde_json::Value>(&resp.body)
            .ok()
            .and_then(|v| v["incoming"].as_array().map(|rows| {
                rows.iter().filter_map(|r| r["invite_id"].as_str().map(|s| s.to_string())).collect()
            }))
            .unwrap_or_default();
        (resp.status, ids)
    };

    // Delivery naming the sub-dataset founder lands in that
    // family's store, not the primary's.
    let (invite_sub, payload_sub) = make_invite(0xB1, &sub_founder, "Sub Household");
    let resp = deliver_root(&payload_sub);
    assert_eq!(resp.status, 200, "deliver sub: {}", String::from_utf8_lossy(&resp.body));
    assert!(primary_store.lock().unwrap().founding_invite_get(&invite_sub).unwrap().is_none(),
        "sub-dataset invite must not land in the primary store");
    assert!(sub_store.lock().unwrap().founding_invite_get(&invite_sub).unwrap().is_some(),
        "sub-dataset invite must land in its family's store");
    // The sub founder cannot read the primary inbox (a different
    // store) and can read their own dataset's inbox.
    assert_eq!(inbox_ids("", &sub_founder).0, 401);
    let (status, ids) = inbox_ids("/d/parents", &sub_founder);
    assert_eq!(status, 200);
    assert!(ids.contains(&invite_sub), "sub inbox: {ids:?}");
    assert_eq!(inbox_ids("/d/parents", &primary_founder).0, 401);
    assert!(!inbox_ids("", &primary_founder).1.contains(&invite_sub));

    // Acceptable by that founder through their dataset: a valid
    // accept signature passes every gate and reaches only the
    // URL-less founding-box refusal (502), as on a primary box.
    let accepted_at = now + 30;
    let accept_sig = sub_founder.member.sign(&crate::identity::neighborhood_accept_digest(
            &issuer.member_pk, &nid("Maple Clan"), &sub_founder.member_pk, &crate::neighborhood::tables::test_family_id(&sub_founder.member_pk), &test_box(), accepted_at)).to_bytes();
    let accept_body = json!({
        "invite_id": invite_sub, "accepted_at": accepted_at,
        "accept_signature": hex_encode(&accept_sig),
    }).to_string().into_bytes();
    let resp = router.handle(&prefixed(
        signed_request_with_body(&sub_founder.member, &sub_founder.member_pk, "POST", "/frontdoor/inbox/accept", "", now_epoch(), &accept_body),
        "/d/parents",
    ));
    assert_eq!(resp.status, 502, "sub accept: {}", String::from_utf8_lossy(&resp.body));
    assert!(String::from_utf8_lossy(&resp.body).contains("Founding box unreachable"));
    // The same accept at root finds no invite in the primary.
    let resp = router.handle(&signed_request_with_body(
        &sub_founder.member, &sub_founder.member_pk, "POST", "/frontdoor/inbox/accept", "", now_epoch(), &accept_body,
    ));
    assert_eq!(resp.status, 401, "root accept by sub founder: {}", String::from_utf8_lossy(&resp.body));

    // Decline completes locally through the sub dataset.
    let declined_at = now + 40;
    let decline_sig = sub_founder.member.sign(&crate::identity::neighborhood_decline_digest(
        &issuer.member_pk, &sub_founder.member_pk, &invite_sub, declined_at,
    )).to_bytes();
    let decline_body = json!({
        "invite_id": invite_sub, "declined_at": declined_at,
        "signature": hex_encode(&decline_sig),
    }).to_string().into_bytes();
    let resp = router.handle(&prefixed(
        signed_request_with_body(&sub_founder.member, &sub_founder.member_pk, "POST", "/frontdoor/inbox/decline", "", now_epoch(), &decline_body),
        "/d/parents",
    ));
    assert_eq!(resp.status, 200, "sub decline: {}", String::from_utf8_lossy(&resp.body));
    assert_eq!(
        sub_store.lock().unwrap().founding_invite_get(&invite_sub).unwrap().unwrap().status,
        "declined",
    );

    // Delivered to the family's own address on the box, it lands in
    // the same inbox without being worked out.
    let (invite_addressed, payload_addressed) = make_invite(0xB2, &sub_founder, "Sub Household");
    let mut req = bare_request("POST", "/frontdoor/inbox/deliver");
    req.body = payload_addressed.to_string().into_bytes();
    let resp = router.handle(&prefixed(req, "/d/parents"));
    assert_eq!(resp.status, 200, "deliver to /d/parents: {}", String::from_utf8_lossy(&resp.body));
    assert!(primary_store.lock().unwrap().founding_invite_get(&invite_addressed).unwrap().is_none());
    assert!(sub_store.lock().unwrap().founding_invite_get(&invite_addressed).unwrap().is_some());
    assert!(inbox_ids("/d/parents", &sub_founder).1.contains(&invite_addressed));

    // Primary-dataset delivery is unchanged: it lands in the
    // primary store, is absent from the sub store, and reads at
    // root exactly as today.
    let (invite_primary, payload_primary) = make_invite(0xB3, &primary_founder, "Primary Household");
    let resp = deliver_root(&payload_primary);
    assert_eq!(resp.status, 200, "deliver primary: {}", String::from_utf8_lossy(&resp.body));
    assert!(primary_store.lock().unwrap().founding_invite_get(&invite_primary).unwrap().is_some());
    assert!(sub_store.lock().unwrap().founding_invite_get(&invite_primary).unwrap().is_none());
    let (status, ids) = inbox_ids("", &primary_founder);
    assert_eq!(status, 200);
    assert!(ids.contains(&invite_primary), "primary inbox: {ids:?}");
    assert!(!inbox_ids("/d/parents", &sub_founder).1.contains(&invite_primary));
}

// -- hood-removal purge (server slice) ----------------------

fn purge_two_boxes(
    now: u64,
) -> (
    DatasetRouter,
    DatasetRouter,
    TestIdentity,
    TestIdentity,
    TestIdentity,
    TestIdentity,
    Arc<Mutex<Store>>,
    Arc<Mutex<Store>>,
) {
    let recovery_pk = SigningKey::from_bytes(&[99u8; 32]).verifying_key().to_bytes();
    let fa = make_identity(31, 32, "phone", now);
    let ma = make_identity(33, 34, "phone", now);
    let hb = make_identity(41, 42, "phone", now);
    let mb = make_identity(43, 44, "phone", now);
    let primary_a = empty_state();
    seed_founder(&primary_a, &fa, &recovery_pk, now);
    {
        let s = primary_a.store.lock().unwrap();
        s.user_register_with_role(&ma.member_pk, "Member", crate::family::tables::HouseholdMemberRole::User).unwrap();
    }
    let hood_a = empty_state().with_neighborhood(true).with_home_carry(Some(primary_a.store.clone()), None);
    let hood_a_store = hood_a.store.clone();
    let router_a = DatasetRouter::new(primary_a).with_dataset("hood", hood_a);
    let primary_b = empty_state();
    seed_founder(&primary_b, &hb, &recovery_pk, now);
    {
        let s = primary_b.store.lock().unwrap();
        s.user_register_with_role(&mb.member_pk, "Member", crate::family::tables::HouseholdMemberRole::User).unwrap();
    }
    let hood_b = empty_state().with_neighborhood(true).with_home_carry(Some(primary_b.store.clone()), None);
    let hood_b_store = hood_b.store.clone();
    let router_b = DatasetRouter::new(primary_b).with_dataset("hood", hood_b);
    (router_a, router_b, fa, ma, hb, mb, hood_a_store, hood_b_store)
}

fn purge_replicate(src: &Arc<Mutex<Store>>, dst: &Arc<Mutex<Store>>, _fa: &TestIdentity, _now: u64) {
    let src = src.lock().unwrap();
    let dst = dst.lock().unwrap();
    if let Some(config) = src.clan_config_get() {
        dst.clan_config_set(&config).unwrap();
    }
    for m in src.neighborhood_members_list().unwrap() {
        dst.neighborhood_member_merge(&m).unwrap();
    }
}

fn purge_found_and_join(now: u64) -> (DatasetRouter, DatasetRouter, TestIdentity, TestIdentity, TestIdentity, TestIdentity, Arc<Mutex<Store>>, Arc<Mutex<Store>>) {
    use ed25519_dalek::Signer as _;
    let (router_a, router_b, fa, ma, hb, mb, hood_a, hood_b) = purge_two_boxes(now);
    let resp = multi_hood_found_hood(&router_a, &fa, "Maple Clan", now);
    assert_eq!(resp.status, 200, "found: {}", String::from_utf8_lossy(&resp.body));
    let admit_at = now + 10;
    let admit_sig = fa.member.sign(&crate::identity::neighborhood_admit_digest(&fa.member_pk, &nid("Maple Clan"), &hb.member_pk, &crate::neighborhood::tables::test_family_id(&hb.member_pk), admit_at)).to_bytes();
    let mut req = bare_request("POST", "/neighborhood/admit");
    req.body = json!({"neighborhood_founder_pubkey": hex_encode(&fa.member_pk), "household_founder_pubkey": hex_encode(&hb.member_pk), "family_id": hex_encode(&crate::neighborhood::tables::test_family_id(&hb.member_pk)), "admitted_at": admit_at, "admit_signature": hex_encode(&admit_sig)}).to_string().into_bytes();
    assert_eq!(router_a.handle(&prefixed(req, "/d/hood")).status, 200);
    let accept_at = now + 11;
    let accept_sig = hb.member.sign(&crate::identity::neighborhood_accept_digest(
            &fa.member_pk, &nid("Maple Clan"), &hb.member_pk, &crate::neighborhood::tables::test_family_id(&hb.member_pk), &test_box(), accept_at)).to_bytes();
    let mut req = bare_request("POST", "/neighborhood/accept");
    req.body = json!({"neighborhood_founder_pubkey": hex_encode(&fa.member_pk), "household_founder_pubkey": hex_encode(&hb.member_pk), "family_id": hex_encode(&crate::neighborhood::tables::test_family_id(&hb.member_pk)), "accepted_at": accept_at, "accept_signature": hex_encode(&accept_sig)}).to_string().into_bytes();
    let resp = router_a.handle(&prefixed(req, "/d/hood"));
    assert_eq!(resp.status, 200, "accept: {}", String::from_utf8_lossy(&resp.body));
    purge_replicate(&hood_a, &hood_b, &fa, now);
    hood_a.lock().unwrap().family_says(&hb.member_pk, &[mb.member_pk], &[]);
    hood_b.lock().unwrap().family_says(&fa.member_pk, &[ma.member_pk], &[]);
    (router_a, router_b, fa, ma, hb, mb, hood_a, hood_b)
}

fn purge_datasets(router: &DatasetRouter) -> Vec<String> {
    let resp = router.handle(&bare_request("GET", "/datasets"));
    assert_eq!(resp.status, 200);
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    v.as_array().unwrap().iter().map(|e| e["id"].as_str().unwrap().to_string()).collect()
}

#[test]
fn hood_purge_removed_family_box_stops_serving_other_unaffected() {
    use ed25519_dalek::Signer as _;
    let now = now_epoch();
    let (router_a, router_b, fa, _ma, hb, mb, hood_a, hood_b) = purge_found_and_join(now);
    // Both boxes serve the hood before removal.
    assert_eq!(multi_hood_clan(&router_a, "hood", &fa).status, 200);
    assert_eq!(multi_hood_clan(&router_b, "hood", &mb).status, 200);
    assert!(purge_datasets(&router_b).contains(&"hood".to_string()));
    // Founder (box A) removes family B.
    let remove_at = now + 60;
    let sig = fa.member.sign(&crate::identity::neighborhood_remove_digest(&fa.member_pk, &nid("Maple Clan"), &hb.member_pk, remove_at)).to_bytes();
    let mut req = bare_request("POST", "/neighborhood/remove");
    req.body = json!({"neighborhood_founder_pubkey": hex_encode(&fa.member_pk), "household_founder_pubkey": hex_encode(&hb.member_pk), "removed_at": remove_at, "signature": hex_encode(&sig)}).to_string().into_bytes();
    let resp = router_a.handle(&prefixed(req, "/d/hood"));
    assert_eq!(resp.status, 200, "remove: {}", String::from_utf8_lossy(&resp.body));
    // Removing box is unaffected: it still serves the hood.
    assert_eq!(multi_hood_clan(&router_a, "hood", &fa).status, 200);
    assert!(purge_datasets(&router_a).contains(&"hood".to_string()));
    // Tombstone replicates to B's box (roster/member replication).
    purge_replicate(&hood_a, &hood_b, &fa, now);
    // B's box no longer serves the hood at all.
    assert_eq!(multi_hood_clan(&router_b, "hood", &mb).status, 404, "removed box clan must 404");
    assert_eq!(multi_hood_clan(&router_b, "hood", &hb).status, 404);
    assert!(!purge_datasets(&router_b).contains(&"hood".to_string()), "datasets: {:?}", purge_datasets(&router_b));
    assert!(!router_b.has_dataset("hood"));
    // A is still unaffected after B retired.
    assert_eq!(multi_hood_clan(&router_a, "hood", &fa).status, 200);
}

#[test]
fn hood_remove_duplicate_is_verified_and_gated() {
    use ed25519_dalek::Signer as _;
    let now = now_epoch();
    let (router_a, _router_b, fa, _ma, hb, _mb, _hood_a, _hood_b) = purge_found_and_join(now);
    let remove_at = now + 60;
    let sig = fa.member.sign(&crate::identity::neighborhood_remove_digest(&fa.member_pk, &nid("Maple Clan"), &hb.member_pk, remove_at)).to_bytes();
    let remove_body = |signature: &[u8]| {
        json!({"neighborhood_founder_pubkey": hex_encode(&fa.member_pk), "household_founder_pubkey": hex_encode(&hb.member_pk), "removed_at": remove_at, "signature": hex_encode(signature)}).to_string()
    };
    let mut req = bare_request("POST", "/neighborhood/remove");
    req.body = remove_body(&sig).into_bytes();
    let resp = router_a.handle(&prefixed(req, "/d/hood"));
    assert_eq!(resp.status, 200, "remove: {}", String::from_utf8_lossy(&resp.body));
    // A forged duplicate is refused at signature verification.
    let mut req = bare_request("POST", "/neighborhood/remove");
    req.body = remove_body(&[0u8; 64]).into_bytes();
    let resp = router_a.handle(&prefixed(req, "/d/hood"));
    assert_eq!(resp.status, 401, "forged duplicate remove: {}", String::from_utf8_lossy(&resp.body));
    // A verified duplicate is answered as the first was.
    let mut req = bare_request("POST", "/neighborhood/remove");
    req.body = remove_body(&sig).into_bytes();
    let resp = router_a.handle(&prefixed(req, "/d/hood"));
    assert_eq!(resp.status, 200, "duplicate remove: {}", String::from_utf8_lossy(&resp.body));
    assert_eq!(serde_json::from_slice::<serde_json::Value>(&resp.body).unwrap()["status"], "removed");
}

#[test]
fn hood_withdraw_on_own_box_keeps_flagged_copy_then_rejoin_clears_it() {
    use ed25519_dalek::Signer as _;
    let now = now_epoch();
    let (router_a, router_b, fa, _ma, hb, mb, _hood_a, hood_b) =
        purge_found_and_join(now);
    assert_eq!(multi_hood_clan(&router_b, "hood", &mb).status, 200);
    // Self-withdraw on its own box: the local copy is KEPT,
    // flagged withdrawn on B's member row — never purged.
    let at = now + 60;
    let sig = hb.member.sign(&crate::identity::neighborhood_withdraw_digest(&fa.member_pk, &nid("Maple Clan"), &hb.member_pk, at)).to_bytes();
    let mut req = bare_request("POST", "/neighborhood/withdraw");
    req.body = json!({"neighborhood_founder_pubkey": hex_encode(&fa.member_pk), "household_founder_pubkey": hex_encode(&hb.member_pk), "removed_at": at, "signature": hex_encode(&sig)}).to_string().into_bytes();
    let resp = router_b.handle(&prefixed(req, "/d/hood"));
    assert_eq!(resp.status, 200, "withdraw: {}", String::from_utf8_lossy(&resp.body));
    assert_eq!(serde_json::from_slice::<serde_json::Value>(&resp.body).unwrap()["status"], "withdrawn");
    // Record still present and flagged: dataset still listed
    // and clan_config retained; the withdrawn founder reads
    // the record locally (200) and sees its own withdrawn row.
    assert!(router_b.has_dataset("hood"));
    assert!(purge_datasets(&router_b).contains(&"hood".to_string()));
    let resp = multi_hood_clan(&router_b, "hood", &hb);
    assert_eq!(resp.status, 200, "withdrawn clan read: {}", String::from_utf8_lossy(&resp.body));
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["clan_config"]["neighborhood_name"], "Maple Clan");
    let row = v["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["household_founder_pubkey"] == hex_encode(&hb.member_pk))
        .expect("withdrawn member row in clan read");
    assert_eq!(row["status"], "withdrawn");
    assert_eq!(row["removed_at"], at);
    {
        let store = hood_b.lock().unwrap();
        assert_eq!(
            store
                .neighborhood_member_get(&hb.member_pk)
                .unwrap()
                .unwrap()
                .status,
            "withdrawn"
        );
        assert!(store.hood_withdrawn_household_founder(&hb.member_pk).unwrap());
        assert_eq!(store.hood_purge_due(&[hb.member_pk]).unwrap(), None);
    }
    // Access refused exactly as a non-member: roster member
    // and founder alike get 401 off the record reads, and
    // the (deleted) family roster no longer authorizes MB.
    assert_eq!(multi_hood_clan(&router_b, "hood", &mb).status, 401);
    for id in [&hb, &mb] {
        let resp = router_b.handle(&prefixed(
            signed_request(&id.member, &id.member_pk, "GET", "/users", "", now_epoch()),
            "/d/hood",
        ));
        assert_eq!(resp.status, 401, "withdrawn users read must refuse");
    }
    // Founder's box has not seen the withdraw and keeps serving.
    assert_eq!(multi_hood_clan(&router_a, "hood", &fa).status, 200);
    // Rejoin through the existing admit/accept path on this
    // hood: admission pending, then acceptance active — the
    // approval clears the flag and access is restored.
    let admit_at = now + 70;
    let admit_sig = fa.member.sign(&crate::identity::neighborhood_admit_digest(&fa.member_pk, &nid("Maple Clan"), &hb.member_pk, &crate::neighborhood::tables::test_family_id(&hb.member_pk), admit_at)).to_bytes();
    let mut req = bare_request("POST", "/neighborhood/admit");
    req.body = json!({"neighborhood_founder_pubkey": hex_encode(&fa.member_pk), "household_founder_pubkey": hex_encode(&hb.member_pk), "family_id": hex_encode(&crate::neighborhood::tables::test_family_id(&hb.member_pk)), "admitted_at": admit_at, "admit_signature": hex_encode(&admit_sig)}).to_string().into_bytes();
    let resp = router_b.handle(&prefixed(req, "/d/hood"));
    assert_eq!(resp.status, 200, "rejoin admit: {}", String::from_utf8_lossy(&resp.body));
    assert_eq!(serde_json::from_slice::<serde_json::Value>(&resp.body).unwrap()["status"], "pending");
    let accept_at = now + 71;
    let accept_sig = hb.member.sign(&crate::identity::neighborhood_accept_digest(
            &fa.member_pk, &nid("Maple Clan"), &hb.member_pk, &crate::neighborhood::tables::test_family_id(&hb.member_pk), &test_box(), accept_at)).to_bytes();
    let mut req = bare_request("POST", "/neighborhood/accept");
    req.body = json!({"neighborhood_founder_pubkey": hex_encode(&fa.member_pk), "household_founder_pubkey": hex_encode(&hb.member_pk), "family_id": hex_encode(&crate::neighborhood::tables::test_family_id(&hb.member_pk)), "accepted_at": accept_at, "accept_signature": hex_encode(&accept_sig)}).to_string().into_bytes();
    let resp = router_b.handle(&prefixed(req, "/d/hood"));
    assert_eq!(resp.status, 200, "rejoin accept: {}", String::from_utf8_lossy(&resp.body));
    assert_eq!(serde_json::from_slice::<serde_json::Value>(&resp.body).unwrap()["status"], "active");
    assert_eq!(multi_hood_clan(&router_b, "hood", &mb).status, 200);
    {
        let store = hood_b.lock().unwrap();
        assert!(!store.hood_withdrawn_household_founder(&hb.member_pk).unwrap());
        assert_eq!(
            store
                .neighborhood_member_get(&hb.member_pk)
                .unwrap()
                .unwrap()
                .status,
            "active"
        );
    }
}

#[test]
fn hood_founder_withdraw_dissolve_keeps_founder_box_retires_member_box() {
    use ed25519_dalek::Signer as _;
    let now = now_epoch();
    let (router_a, router_b, fa, _ma, _hb, mb, hood_a, hood_b) = purge_found_and_join(now);
    // Founder withdraws its own founding household on its box:
    // the dissolve signal. The founding household withdrew
    // ITSELF, so the founder's own box keeps its flagged copy
    // (uniform self-withdraw rule, read through the same
    // store predicate); member boxes, whose local household
    // did not withdraw, retire when the tombstone lands.
    let at = now + 60;
    let sig = fa.member.sign(&crate::identity::neighborhood_withdraw_digest(&fa.member_pk, &nid("Maple Clan"), &fa.member_pk, at)).to_bytes();
    let mut req = bare_request("POST", "/neighborhood/withdraw");
    req.body = json!({"neighborhood_founder_pubkey": hex_encode(&fa.member_pk), "household_founder_pubkey": hex_encode(&fa.member_pk), "removed_at": at, "signature": hex_encode(&sig)}).to_string().into_bytes();
    let resp = router_a.handle(&prefixed(req, "/d/hood"));
    assert_eq!(resp.status, 200, "dissolve withdraw: {}", String::from_utf8_lossy(&resp.body));
    assert!(router_a.has_dataset("hood"), "founder box keeps its flagged copy");
    assert_eq!(multi_hood_clan(&router_a, "hood", &fa).status, 200);
    {
        let store = hood_a.lock().unwrap();
        assert_eq!(
            store
                .neighborhood_member_get(&fa.member_pk)
                .unwrap()
                .unwrap()
                .status,
            "withdrawn"
        );
        assert_eq!(store.hood_purge_due(&[fa.member_pk]).unwrap(), None);
    }
    // Dissolve tombstone replicates to B; B retires despite
    // its own household still being active there (removal of
    // the neighborhood itself — purge path untouched).
    purge_replicate(&hood_a, &hood_b, &fa, now);
    assert_eq!(multi_hood_clan(&router_b, "hood", &mb).status, 404, "dissolve must retire member box");
    assert!(!router_b.has_dataset("hood"));
}

#[test]
fn a_box_that_does_not_know_its_neighborhood_takes_no_removal() {
    use ed25519_dalek::Signer as _;
    let now = now_epoch();
    let (router_a, _router_b, fa, _ma, hb, _mb, hood_a, _hood_b) = purge_found_and_join(now);
    // This copy has the families but not yet the founding record:
    // it knows who the founder is, not which of the founder's
    // neighborhoods this is.
    {
        let s = hood_a.lock().unwrap();
        s.connection()
            .execute("DELETE FROM household_config WHERE key = 'clan_config'", [])
            .unwrap();
        assert_eq!(s.hood_neighborhood_founder_pubkey(), Some(fa.member_pk));
    }
    let at = now + 60;
    // A non-founder claiming founder authority is refused.
    let bad_sig = hb
        .member
        .sign(&crate::identity::neighborhood_remove_digest(&hb.member_pk, &nid("Maple Clan"), &hb.member_pk, at))
        .to_bytes();
    let mut req = bare_request("POST", "/neighborhood/remove");
    req.body = json!({"neighborhood_founder_pubkey": hex_encode(&hb.member_pk), "household_founder_pubkey": hex_encode(&hb.member_pk), "removed_at": at, "signature": hex_encode(&bad_sig)}).to_string().into_bytes();
    assert_eq!(router_a.handle(&prefixed(req, "/d/hood")).status, 403);
    // Nor can the founder's own removal be checked yet.
    let sig = fa
        .member
        .sign(&crate::identity::neighborhood_remove_digest(&fa.member_pk, &nid("Maple Clan"), &hb.member_pk, at))
        .to_bytes();
    let mut req = bare_request("POST", "/neighborhood/remove");
    req.body = json!({"neighborhood_founder_pubkey": hex_encode(&fa.member_pk), "household_founder_pubkey": hex_encode(&hb.member_pk), "removed_at": at, "signature": hex_encode(&sig)}).to_string().into_bytes();
    let resp = router_a.handle(&prefixed(req, "/d/hood"));
    assert_eq!(resp.status, 409, "remove without clan: {}", String::from_utf8_lossy(&resp.body));
    let s = hood_a.lock().unwrap();
    let row = s.neighborhood_member_get(&hb.member_pk).unwrap().expect("member row");
    assert_eq!(row.status, "active");
}

#[test]
fn hood_partial_clan_blob_is_unfounded_in_parse_and_resolver() {
    use ed25519_dalek::Signer as _;
    let now = now_epoch();
    let (router_a, _router_b, fa, _ma, hb, _mb, hood_a, _hood_b) = purge_found_and_join(now);
    // A partial blob naming the WRONG founder: founder field
    // present, every other required field missing. The one
    // Store parse rejects it (handlers see unfounded) and the
    // founder resolver falls through to active member rows —
    // it must NOT scrape the partial founder (CB-8/B2).
    let partial =
        json!({"neighborhood_founder_pubkey": hex_encode(&hb.member_pk)}).to_string();
    {
        let s = hood_a.lock().unwrap();
        // Plant the corrupt blob directly: this simulates a
        // malformed on-disk row, bypassing the typed writer on
        // purpose (no production raw writer exists anymore).
        s.connection().execute(
            "INSERT INTO household_config (key, value, updated_by, updated_at) VALUES ('clan_config', ?1, ?2, ?3) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_by = excluded.updated_by, updated_at = excluded.updated_at",
            rusqlite::params![partial, &fa.member_pk[..], now as i64],
        ).unwrap();
        assert!(s.clan_config_get().is_none(), "partial blob must not parse as a ClanConfig");
        assert_eq!(s.hood_neighborhood_founder_pubkey(), Some(fa.member_pk));
    }
    // Handlers agree: the clan read is unfounded.
    let resp = multi_hood_clan(&router_a, "hood", &fa);
    assert_eq!(resp.status, 200, "clan: {}", String::from_utf8_lossy(&resp.body));
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert!(v["clan_config"].is_null(), "clan_config must be null for partial blob: {v}");
    // The founder gate follows the resolver, not the scrape: the
    // partial blob's named founder hb is refused as not the founder;
    // fa is, but which neighborhood this is stays unknown.
    let at = now + 60;
    let bad_sig = hb
        .member
        .sign(&crate::identity::neighborhood_remove_digest(&hb.member_pk, &nid("Maple Clan"), &hb.member_pk, at))
        .to_bytes();
    let mut req = bare_request("POST", "/neighborhood/remove");
    req.body = json!({"neighborhood_founder_pubkey": hex_encode(&hb.member_pk), "household_founder_pubkey": hex_encode(&hb.member_pk), "removed_at": at, "signature": hex_encode(&bad_sig)}).to_string().into_bytes();
    assert_eq!(router_a.handle(&prefixed(req, "/d/hood")).status, 403);
    let sig = fa
        .member
        .sign(&crate::identity::neighborhood_remove_digest(&fa.member_pk, &nid("Maple Clan"), &hb.member_pk, at))
        .to_bytes();
    let mut req = bare_request("POST", "/neighborhood/remove");
    req.body = json!({"neighborhood_founder_pubkey": hex_encode(&fa.member_pk), "household_founder_pubkey": hex_encode(&hb.member_pk), "removed_at": at, "signature": hex_encode(&sig)}).to_string().into_bytes();
    let resp = router_a.handle(&prefixed(req, "/d/hood"));
    assert_eq!(resp.status, 409, "remove over partial blob: {}", String::from_utf8_lossy(&resp.body));
}

#[test]
fn hood_purge_retire_moves_files_aside_recoverably() {
    let now = now_epoch();
    let base = std::env::temp_dir().join(format!("tinyweb-hoodpurge-{}-{}", std::process::id(), now));
    let _ = std::fs::remove_dir_all(&base);
    let datasets_root = base.join("state/datasets");
    let manifest = base.join("state/neighborhood_datasets.json");
    let name = "hood-abc123abc123";
    let dir = datasets_root.join(name);
    std::fs::create_dir_all(dir.join("storage")).unwrap();
    std::fs::create_dir_all(dir.join("blobs")).unwrap();
    std::fs::write(dir.join("storage/tinyweb.db"), b"hood-db-bytes").unwrap();
    crate::persist_created_neighborhood_dataset(&manifest, name).unwrap();
    assert!(crate::load_created_neighborhood_datasets(&manifest).contains(&name.to_string()));
    let primary = empty_state();
    let hood = empty_state().with_neighborhood(true).with_home_carry(Some(primary.store.clone()), None);
    let router = DatasetRouter::new(primary).with_dataset(name, hood).with_neighborhood_storage(datasets_root.clone(), manifest.clone());
    assert!(router.retire_neighborhood_dataset(name, now + 5));
    assert!(!router.has_dataset(name));
    assert!(!dir.exists(), "original dir must be moved, not left serving");
    let retired = datasets_root.join(format!("{name}.retired-{}", now + 5));
    assert_eq!(std::fs::read(retired.join("storage/tinyweb.db")).unwrap(), b"hood-db-bytes", "files must stay recoverable");
    assert!(retired.join("blobs").is_dir());
    assert!(!crate::is_neighborhood_dataset_name(&format!("{name}.retired-{}", now + 5)));
    assert!(crate::discover_neighborhood_dataset_dirs(&datasets_root).is_empty(), "restart scan must not revive retired dir");
    assert!(crate::load_created_neighborhood_datasets(&manifest).is_empty(), "manifest must drop retired dataset");
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn the_founding_family_is_known_with_its_devices_and_no_hood_users() {
    use ed25519_dalek::Signer as _;
    let now = now_epoch();
    let fa = make_identity(31, 32, "phone", now);
    let ma = make_identity(33, 34, "phone", now);
    let recovery_pk = SigningKey::from_bytes(&[99u8; 32])
        .verifying_key()
        .to_bytes();
    let primary = empty_state();
    seed_founder(&primary, &fa, &recovery_pk, now);
    {
        let store = primary.store.lock().unwrap();
        store
            .user_register_with_role(
                &ma.member_pk,
                "Member",
                crate::family::tables::HouseholdMemberRole::User,
            )
            .unwrap();
        store.device_add(&ma.cert, now).unwrap();
    }
    let hood = empty_state()
        .with_neighborhood(true)
        .with_home_carry(Some(primary.store.clone()), None);
    let hood_store_handle = hood.store.clone();
    let router = DatasetRouter::new(primary).with_dataset("hood", hood);
    let sig = fa
        .member
        .sign(&crate::identity::clan_founding_digest(&fa.member_pk, &nid("Maple Clan"), now))
        .to_bytes();
    let admit = fa
        .member
        .sign(&crate::identity::neighborhood_admit_digest(
            &fa.member_pk, &nid("Maple Clan"),
            &fa.member_pk,
            &crate::neighborhood::tables::test_family_id(&fa.member_pk),
            now))
        .to_bytes();
    let accept = fa
        .member
        .sign(&crate::identity::neighborhood_accept_digest(
            &fa.member_pk, &nid("Maple Clan"), &fa.member_pk, &crate::neighborhood::tables::test_family_id(&fa.member_pk), &test_box(), now))
        .to_bytes();
    let body = json!({
        "neighborhood_name": "Maple Clan", "neighborhood_id": hex_encode(&nid("Maple Clan")),
        "founded_at": now,
        "signature": hex_encode(&sig), "admit_signature": hex_encode(&admit),
        "accept_signature": hex_encode(&accept),
    })
    .to_string()
    .into_bytes();
    let resp = router.handle(&signed_request_with_body(
        &fa.member, &fa.member_pk, "POST", "/neighborhoods/create", "", now_epoch(), &body,
    ));
    assert_eq!(resp.status, 200, "found: {}", String::from_utf8_lossy(&resp.body));

    router.dataset_state("hood").unwrap().ask_families();
    let hood_store = hood_store_handle.lock().unwrap();
    assert_eq!(hood_store.user_count().unwrap(), 0, "hood store has no users table enrollment");
    assert!(!hood_store.user_exists(&fa.member_pk).unwrap());
    assert!(!hood_store.user_exists(&ma.member_pk).unwrap());
    assert!(hood_store.hood_family_member_authorized(&fa.member_pk).unwrap());
    assert!(hood_store.hood_family_member_authorized(&ma.member_pk).unwrap());
    assert!(
        hood_store
            .device_is_trusted(&fa.member_pk, &fa.device_pk, now)
            .unwrap()
    );
    assert!(
        hood_store
            .device_is_trusted(&ma.member_pk, &ma.device_pk, now)
            .unwrap()
    );

    // What the family says satisfies check_actor.
    let event = crate::proto::CalendarEvent {
        event_id: vec![0xE1; 16],
        title: "Founding BBQ".to_string(), notes: String::new(), location: String::new(),
        start_unix: 1893456000, end_unix: 1893463200, timezone: "UTC".to_string(), all_day: false, rrule: String::new(),
        created_by: Vec::new(), actor_member_pubkey: Vec::new(), actor_device_pubkey: Vec::new(),
        created_at: now, updated_at: now, deleted: false, signature: Vec::new(),
    };
    let envelope = crate::events::build_event_envelope_with_keys(&fa.member_pk, &fa.device, &event).unwrap();
    let verified = crate::events::verify_event_envelope(&hood_store, &envelope, now);
    assert!(verified.is_ok(), "hood event actor check: {verified:?}");
}

#[test]
fn founding_bootstrap_family_membership_on_empty_hood() {
    use ed25519_dalek::Signer as _;
    let now = now_epoch();
    // Founding family A: founder fa + ordinary member ma.
    let fa = make_identity(31, 32, "phone", now);
    let ma = make_identity(33, 34, "phone", now);
    // Second family B: founder hb + ordinary member mb.
    let hb = make_identity(41, 42, "phone", now);
    let mb = make_identity(43, 44, "phone", now);
    let mb2 = make_identity(71, 72, "phone", now);
    // Non-member family C: founder fc + ordinary member mc.
    let fc = make_identity(51, 52, "phone", now);
    let mc = make_identity(53, 54, "phone", now);
    let stranger = make_identity(61, 62, "phone", now);
    let recovery_pk = SigningKey::from_bytes(&[99u8; 32])
        .verifying_key()
        .to_bytes();
    let register_member = |state: &ApiState, id: &TestIdentity| {
        let store = state.store.lock().unwrap();
        store
            .user_register_with_role(
                &id.member_pk,
                "Member",
                crate::family::tables::HouseholdMemberRole::User,
            )
            .unwrap();
    };
    // Fresh stores the way run() builds the router: family A
    // lives in the primary dataset, B and C in their own home
    // datasets; the hood store starts empty. Nobody is registered in the hood.
    let primary = empty_state();
    seed_founder(&primary, &fa, &recovery_pk, now);
    register_member(&primary, &ma);
    let homeb = empty_state();
    seed_founder(&homeb, &hb, &recovery_pk, now);
    register_member(&homeb, &mb);
    let homec = empty_state();
    seed_founder(&homec, &fc, &recovery_pk, now);
    register_member(&homec, &mc);
    let homeb_store_handle = homeb.store.clone();
    let hood = empty_state().with_neighborhood(true);
    let hood_store_handle = hood.store.clone();
    {
        let hood_store = hood.store.lock().unwrap();
        assert_eq!(hood_store.user_count().unwrap(), 0);
        assert!(!hood_store.user_exists(&fa.member_pk).unwrap());
    }
    let router = DatasetRouter::new(primary)
        .with_dataset("hood", hood)
        .with_dataset("homeb", homeb)
        .with_dataset("homec", homec);
    let hood_clan = |router: &DatasetRouter, id: &TestIdentity| {
        router.handle(&prefixed(
            signed_request(&id.member, &id.member_pk, "GET", "/neighborhood/clan", "", now_epoch()),
            "/d/hood",
        ))
    };
    let found_body = |signer: &TestIdentity, name: &str, at: u64| {
        let sig = signer
            .member
            .sign(&crate::identity::clan_founding_digest(
                &signer.member_pk,
                &nid(name),
                at,))
            .to_bytes();
        let admit = signer
            .member
            .sign(&crate::identity::neighborhood_admit_digest(
                &signer.member_pk, &nid(name),
                &signer.member_pk,
                &crate::neighborhood::tables::test_family_id(&signer.member_pk),
                at))
            .to_bytes();
        let accept = signer
            .member
            .sign(&crate::identity::neighborhood_accept_digest(
            &signer.member_pk, &nid(name), &signer.member_pk, &crate::neighborhood::tables::test_family_id(&signer.member_pk), &test_box(), at))
            .to_bytes();
        json!({
            "neighborhood_name": name, "neighborhood_id": hex_encode(&nid(name)),
            "founded_at": at,
            "signature": hex_encode(&sig), "admit_signature": hex_encode(&admit),
            "accept_signature": hex_encode(&accept),
        })
        .to_string()
        .into_bytes()
    };
    // Bad founder proof: valid TWREQUEST, garbage founding
    // signature -> 401 (bootstrap keeps handler proofs).
    let mut bad: serde_json::Value =
        serde_json::from_slice(&found_body(&fa, "Maple Clan", now))
            .unwrap();
    bad["signature"] = json!(hex_encode(&[0u8; 64]));
    let resp = router.handle(&signed_request_with_body(
        &fa.member, &fa.member_pk, "POST", "/neighborhoods/create", "", now_epoch(), &bad.to_string().into_bytes(),
    ));
    assert_eq!(resp.status, 401, "bad founder proof: {}", String::from_utf8_lossy(&resp.body));
    // An unregistered non-founder with a self-consistent proof
    // is not in the family -> 401.
    let resp = router.handle(&signed_request_with_body(&stranger.member, &stranger.member_pk, "POST", "/neighborhoods/create", "", now_epoch(), &found_body(&stranger, "Maple Clan", now)));
    assert_eq!(resp.status, 401, "stranger found: {}", String::from_utf8_lossy(&resp.body));
    // Found succeeds on the empty hood dataset.
    let found_req = signed_request_with_body(&fa.member, &fa.member_pk, "POST", "/neighborhoods/create", "", now_epoch(), &found_body(&fa, "Maple Clan", now));
    let resp = router.handle(&found_req);
    assert_eq!(resp.status, 200, "found: {}", String::from_utf8_lossy(&resp.body));
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["clan_config"]["neighborhood_name"], "Maple Clan");
    assert_eq!(v["member"]["status"], "active");
    // Replay of the identical TWREQUEST is still refused.
    let resp = router.handle(&found_req);
    assert_eq!(resp.status, 401, "replayed found: {}", String::from_utf8_lossy(&resp.body));
    assert!(String::from_utf8_lossy(&resp.body).contains("Replayed request"));
    {
        let hood_store = hood_store_handle.lock().unwrap();
        assert_eq!(hood_store.user_count().unwrap(), 0);
        assert!(hood_store.hood_family_member_authorized(&fa.member_pk).unwrap());
        assert!(hood_store.hood_family_member_authorized(&ma.member_pk).unwrap());
    }
    // The founding founder AND an ordinary member of the
    // founding family can call hood routes after founding.
    for id in [&fa, &ma] {
        let resp = hood_clan(&router, id);
        assert_eq!(resp.status, 200, "founding family clan: {}", String::from_utf8_lossy(&resp.body));
        let resp = router.handle(&prefixed(
            signed_request(&id.member, &id.member_pk, "GET", "/neighborhood/members", "", now_epoch()),
            "/d/hood",
        ));
        assert_eq!(resp.status, 200, "founding family members: {}", String::from_utf8_lossy(&resp.body));
    }
    // A member of a non-member family, the second family's
    // people (not yet admitted), and an unrelated key are all
    // rejected on hood routes.
    for id in [&hb, &mb, &fc, &mc, &stranger] {
        let resp = hood_clan(&router, id);
        assert_eq!(resp.status, 401, "non-member clan: {}", String::from_utf8_lossy(&resp.body));
        assert!(String::from_utf8_lossy(&resp.body).contains("User not registered"));
    }
    // Non-hood dataset auth is unchanged: family A's member
    // passes on the primary, family B's member and the
    // unrelated key do not.
    let resp = router.handle(&signed_users(&ma));
    assert_eq!(resp.status, 200, "primary users: {}", String::from_utf8_lossy(&resp.body));
    for id in [&mb, &stranger] {
        let resp = router.handle(&signed_users(id));
        assert_eq!(resp.status, 401, "primary rejects outsider: {}", String::from_utf8_lossy(&resp.body));
    }
    // The neighborhood founder admits Household B.
    let admit_at = now + 1;
    let admit_sig = fa
        .member
        .sign(&crate::identity::neighborhood_admit_digest(
            &fa.member_pk, &nid("Maple Clan"),
            &hb.member_pk,
            &crate::neighborhood::tables::test_family_id(&hb.member_pk),
            admit_at))
        .to_bytes();
    let mut req = bare_request("POST", "/neighborhood/admit");
    req.body = json!({
        "neighborhood_founder_pubkey": hex_encode(&fa.member_pk),
        "household_founder_pubkey": hex_encode(&hb.member_pk), "family_id": hex_encode(&crate::neighborhood::tables::test_family_id(&hb.member_pk)),
        "admitted_at": admit_at,
        "admit_signature": hex_encode(&admit_sig),
    })
    .to_string()
    .into_bytes();
    let resp = router.handle(&prefixed(req, "/d/hood"));
    assert_eq!(resp.status, 200, "admit B: {}", String::from_utf8_lossy(&resp.body));
    // Accept presented by the wrong TWREQUEST caller -> 403.
    let accept_at = now + 2;
    let accept_sig = hb
        .member
        .sign(&crate::identity::neighborhood_accept_digest(
            &fa.member_pk, &nid("Maple Clan"), &hb.member_pk, &crate::neighborhood::tables::test_family_id(&hb.member_pk), &test_box(), accept_at))
        .to_bytes();
    let accept_body = json!({
        "neighborhood_founder_pubkey": hex_encode(&fa.member_pk),
        "household_founder_pubkey": hex_encode(&hb.member_pk), "family_id": hex_encode(&crate::neighborhood::tables::test_family_id(&hb.member_pk)),
        "accepted_at": accept_at,
        "accept_signature": hex_encode(&accept_sig),
    })
    .to_string()
    .into_bytes();
    // Before acceptance, family B's member still cannot call
    // hood routes (the household is only pending).
    let resp = hood_clan(&router, &mb);
    assert_eq!(resp.status, 401, "pending family member: {}", String::from_utf8_lossy(&resp.body));
    let resp = router.handle(&prefixed(
        signed_request_with_body(
            &fa.member,
            &fa.member_pk,
            "POST",
            "/neighborhood/accept",
            "",
            now_epoch(),
            &accept_body,
        ),
        "/d/hood",
    ));
    assert_eq!(resp.status, 403, "wrong-caller accept: {}", String::from_utf8_lossy(&resp.body));
    // Household B's founder accepts (bootstrap TWREQUEST:
    // family B is not a hood member yet) -> active.
    let resp = router.handle(&prefixed(
        signed_request_with_body(
            &hb.member,
            &hb.member_pk,
            "POST",
            "/neighborhood/accept",
            "",
            now_epoch(),
            &accept_body,
        ),
        "/d/hood",
    ));
    assert_eq!(resp.status, 200, "accept B: {}", String::from_utf8_lossy(&resp.body));
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["status"], "active");
    // Both founders and family B's ordinary member can now
    // read clan and members on the hood; family C's member
    // and the unrelated key still cannot.
    for id in [&fa, &ma, &hb, &mb] {
        let resp = hood_clan(&router, id);
        assert_eq!(resp.status, 200, "clan: {}", String::from_utf8_lossy(&resp.body));
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["count"], 2);
        let resp = router.handle(&prefixed(
            signed_request(&id.member, &id.member_pk, "GET", "/neighborhood/members", "", now_epoch()),
            "/d/hood",
        ));
        assert_eq!(resp.status, 200, "members: {}", String::from_utf8_lossy(&resp.body));
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["count"], 2);
    }
    for id in [&mc, &stranger] {
        let resp = hood_clan(&router, id);
        assert_eq!(resp.status, 401, "outsider clan: {}", String::from_utf8_lossy(&resp.body));
    }
    {
        let hood_store = hood_store_handle.lock().unwrap();
        assert_eq!(hood_store.user_count().unwrap(), 0);
        assert!(hood_store.hood_family_member_authorized(&hb.member_pk).unwrap());
        assert!(hood_store.hood_family_member_authorized(&mb.member_pk).unwrap());
        assert!(!hood_store.device_is_trusted(&mb.member_pk, &mb.device_pk, now).unwrap());
    }

    // Family B changes at home. Nobody tells the neighborhood, and it
    // is right the next time it is asked.
    let home = |f: &dyn Fn(&Store)| f(&homeb_store_handle.lock().unwrap());
    let status = |id: &TestIdentity| hood_clan(&router, id).status;
    assert_eq!(status(&mb2), 401);
    home(&|store| {
        store.user_register_with_role(&mb2.member_pk, "New", crate::family::tables::HouseholdMemberRole::User).unwrap();
        store.device_add(&mb2.cert, now).unwrap();
    });
    assert_eq!(status(&mb2), 200, "moved in");
    let hood = hood_store_handle.lock().unwrap();
    assert!(hood.device_is_trusted(&mb2.member_pk, &mb2.device_pk, now).unwrap());
    assert!(!hood.membership().is_parent_class(&mb2.member_pk).unwrap());
    drop(hood);
    home(&|store| {
        store.member_role_set(&mb2.member_pk, crate::family::tables::HouseholdMemberRole::SuperUser, None, now).unwrap();
        store.device_revoke(&mb2.member_pk, &mb2.device_pk, now).unwrap();
    });
    assert_eq!(status(&mb2), 401, "their one phone was taken off");
    let hood = hood_store_handle.lock().unwrap();
    assert!(!hood.device_is_trusted(&mb2.member_pk, &mb2.device_pk, now).unwrap(), "a lost phone");
    assert!(hood.membership().is_parent_class(&mb2.member_pk).unwrap(), "made a parent");
    drop(hood);
    home(&|store| {
        store.member_remove(&mb.member_pk, &hb.member_pk, now).unwrap();
    });
    assert_eq!(status(&mb), 401, "moved out");
    // The same person with a new phone.
    let mb2_again = make_identity(71, 73, "new phone", now);
    home(&|store| store.device_add(&mb2_again.cert, now).unwrap());
    let from_new_phone = from_phone(
        signed_request(&mb2.member, &mb2.member_pk, "GET", "/neighborhood/clan", "", now_epoch()),
        &mb2.member_pk,
        &mb2_again.device,
        "/d/hood",
    );
    assert_eq!(router.handle(&prefixed(from_new_phone, "/d/hood")).status, 200);
    // The neighborhood wrote none of it down.
    let hood = hood_store_handle.lock().unwrap();
    for table in ["users", "devices"] {
        let kept: i64 = hood.connection().query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0)).unwrap();
        assert_eq!(kept, 0, "{table}");
    }
}

#[test]
fn neighbors_known_only_to_their_families_use_every_surface() {
    // Identities that are never registered in the hood store:
    // no hood users, no hood devices, only their families.
    let roster_only = || {
        let mut ks = MemberKeystore::new();
        ks.generate_member_key().unwrap();
        let device_pk = ks.add_device_key("phone").unwrap();
        let member_pk = ks.member_public_key().unwrap();
        let secret = ks.member_keystore().get_private_key().unwrap();
        let signing = SigningKey::from_keypair_bytes(&secret).unwrap();
        GroupTestMember { ks, member_pk, device_pk, signing }
    };
    let fa = roster_only();
    let ma = roster_only();
    let hb = roster_only();
    let mb = roster_only();
    let stranger = roster_only();
    let hood = empty_state().with_neighborhood(true);
    let now = now_epoch();
    let cert = |m: &GroupTestMember| crate::identity::issue_device_certificate(&m.ks, "phone", now, 0).unwrap();
    {
        let store = hood.store.lock().unwrap();
        let cfg = crate::neighborhood::tables::ClanConfig {
            neighborhood_name: "Maple".to_string(),
            neighborhood_founder_pubkey: fa.member_pk,
            neighborhood_id: nid("Maple Clan"),
            founded_at: now,
            signature: vec![7u8; 64],
        };
        store.clan_config_set(&cfg).unwrap();
        store.seed_active_member(&fa.member_pk, &fa.member_pk, now);
        store.family_says(&fa.member_pk, &[ma.member_pk], &[&cert(&fa), &cert(&ma)]);
        store.seed_active_member(&hb.member_pk, &fa.member_pk, now);
        store.family_says(&hb.member_pk, &[mb.member_pk], &[&cert(&hb), &cert(&mb)]);
        assert_eq!(store.user_count().unwrap(), 0);
        assert!(!store.user_exists(&mb.member_pk).unwrap());
    }

    // Members list: roster member reads it, non-member refused.
    let resp = handle_request(&hood, &signed_get(&mb, "/neighborhood/members", ""));
    assert_eq!(resp.status, 200, "members: {}", String::from_utf8_lossy(&resp.body));
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["count"], 2);
    let resp = handle_request(&hood, &signed_get(&stranger, "/neighborhood/members", ""));
    assert_eq!(resp.status, 401, "non-member members: {}", String::from_utf8_lossy(&resp.body));

    // Photo wall (184): blob + post by a roster-only member,
    // read back by the other family's founder.
    let ciphertext = b"roster-photo-bytes";
    let blob_id: [u8; 32] = {
        use sha2::Digest as _;
        sha2::Sha256::digest(ciphertext).into()
    };
    let blob_env = {
        let rec = crate::proto::BlobAnnouncement {
            blob_id: blob_id.to_vec(), size: ciphertext.len() as u64, kind: "photo".to_string(),
            filename: "roster.jpg".to_string(), sender_member_pubkey: mb.member_pk.to_vec(),
            sender_device_pubkey: mb.device_pk.to_vec(), created_at: now_epoch(), updated_at: now_epoch(),
            deleted: false, group_id: Vec::new(), session_id: Vec::new(),
            key_wraps: vec![crate::proto::BlobKeyWrap { recipient_member_pubkey: mb.member_pk.to_vec(), recipient_device_pubkey: mb.device_pk.to_vec(), ephemeral_pubkey: mb.device_pk.to_vec(), key_nonce: vec![7u8; 24], wrapped_key: vec![6u8; 48] }],
            signature: Vec::new(), actor_member_pubkey: Vec::new(), actor_device_pubkey: Vec::new(), library: false,
        };
        crate::blobs::build_blob_envelope(&mb.ks, "phone", &rec).unwrap()
    };
    let resp = submit_content(&hood, &mb, &blob_env);
    assert_eq!(resp.status, 202, "hood blob: {}", String::from_utf8_lossy(&resp.body));
    let post = crate::photoposts::build_photo_post_envelope(&mb.ks, "phone", blob_id, "roster photo", now_epoch()).unwrap();
    let resp = submit_content(&hood, &mb, &post);
    assert_eq!(resp.status, 202, "hood photo post: {}", String::from_utf8_lossy(&resp.body));
    let resp = handle_request(&hood, &signed_get(&hb, "/photo-posts", ""));
    assert_eq!(resp.status, 200, "photo-posts: {}", String::from_utf8_lossy(&resp.body));
    assert!(String::from_utf8_lossy(&resp.body).contains("roster photo"));
    let bad_post = crate::photoposts::build_photo_post_envelope(&stranger.ks, "phone", blob_id, "stranger photo", now_epoch()).unwrap();
    assert_eq!(submit_content(&hood, &stranger, &bad_post).status, 401);
    let resp = handle_request(&hood, &signed_get(&stranger, "/photo-posts", ""));
    assert_eq!(resp.status, 401);

    // Event (162): created by a roster-only member, read back
    // as list and as a single event.
    let event = crate::proto::CalendarEvent {
        event_id: vec![0xB6; 16],
        title: "Roster BBQ".to_string(), notes: String::new(), location: String::new(),
        start_unix: 1893456000, end_unix: 1893463200, timezone: "UTC".to_string(), all_day: false, rrule: String::new(),
        created_by: Vec::new(), actor_member_pubkey: Vec::new(), actor_device_pubkey: Vec::new(),
        created_at: now_epoch(), updated_at: now_epoch(), deleted: false, signature: Vec::new(),
    };
    let ev_env = crate::events::build_event_envelope(&mb.ks, "phone", &event).unwrap();
    let resp = submit_content(&hood, &mb, &ev_env);
    assert_eq!(resp.status, 202, "hood event: {}", String::from_utf8_lossy(&resp.body));
    let resp = handle_request(&hood, &signed_get(&mb, "/events", ""));
    assert_eq!(resp.status, 200, "events: {}", String::from_utf8_lossy(&resp.body));
    assert!(String::from_utf8_lossy(&resp.body).contains("Roster BBQ"));
    let ev_path = format!("/events/{}", hex_encode(&[0xB6; 16]));
    let resp = handle_request(&hood, &signed_get(&hb, &ev_path, ""));
    assert_eq!(resp.status, 200, "event get: {}", String::from_utf8_lossy(&resp.body));
    assert_eq!(submit_content(&hood, &stranger, &ev_env).status, 401);
    let resp = handle_request(&hood, &signed_get(&stranger, "/events", ""));
    assert_eq!(resp.status, 401);

    // Announcement (179): the member family's founder posts
    // (parent rights travel from the roster), an ordinary
    // roster member is refused as a non-parent, everyone in
    // the hood reads it back.
    let ann = crate::intercom::build_house_announcement_envelope(&hb.ks, "phone", "Roster BBQ Sunday", now_epoch()).unwrap();
    let resp = submit_content(&hood, &hb, &ann);
    assert_eq!(resp.status, 202, "hood announcement: {}", String::from_utf8_lossy(&resp.body));
    let kid_ann = crate::intercom::build_house_announcement_envelope(&mb.ks, "phone", "kid bulletin", now_epoch()).unwrap();
    let resp = submit_content(&hood, &mb, &kid_ann);
    assert_eq!(resp.status, 403, "non-parent announcement: {}", String::from_utf8_lossy(&resp.body));
    let resp = handle_request(&hood, &signed_get(&mb, "/announcements", ""));
    assert_eq!(resp.status, 200, "announcements: {}", String::from_utf8_lossy(&resp.body));
    assert!(String::from_utf8_lossy(&resp.body).contains("Roster BBQ Sunday"));
    // The composer flag agrees: the founder may post, the kid may not.
    assert_eq!(get_json(&hood, &hb, "/announcements")["capabilities"]["can_post"], true);
    assert_eq!(get_json(&hood, &mb, "/announcements")["capabilities"]["can_post"], false);
    let resp = handle_request(&hood, &signed_get(&stranger, "/announcements", ""));
    assert_eq!(resp.status, 401);

    // Bulletin messages: a hood group across the two families,
    // posted by one roster member and read by the other, plus
    // the conversation view that used to say "User not
    // registered".
    let (status, created) = create_group(&hood, &mb, "Bulletin", &[&hb]);
    assert_eq!(status, 200, "bulletin group: {created}");
    let (group_id, _hex) = group_id_of(&created);
    let msg = relay_plain_message(&mb, &hb.member_pk, &group_id, &[], "roster bulletin hello");
    let resp = submit(&hood, &mb, &msg);
    assert_eq!(resp.status, 202, "bulletin post: {}", String::from_utf8_lossy(&resp.body));
    let recent = fetch_recent(&hood, &hb);
    assert!(recent.iter().any(|m| m.payload_ciphertext == b"roster bulletin hello".to_vec()), "roster member reads bulletin");
    let q = format!("user={}&with={}", hex_encode(&hb.member_pk), hex_encode(&mb.member_pk));
    let resp = handle_request(&hood, &signed_get(&hb, "/messages/conversation", &q));
    assert_eq!(resp.status, 200, "conversation: {}", String::from_utf8_lossy(&resp.body));
    let bad_msg = relay_plain_message(&stranger, &hb.member_pk, &group_id, &[], "stranger bulletin");
    assert_eq!(submit(&hood, &stranger, &bad_msg).status, 401);
    let (status, _) = create_group(&hood, &stranger, "Nope", &[&hb]);
    assert_eq!(status, 401);

    // The neighborhood's own Bulletin Board: made by the box,
    // named after the neighborhood founder, its members read
    // straight from both families, the
    // stranger nowhere in it.
    let board = bulletin_of(&hood, &mb).expect("neighborhood bulletin exists");
    assert_eq!(board["name"], NEIGHBORHOOD_BULLETIN_NAME);
    assert_eq!(board["group_id"], hex_encode(&bulletin_group_id(&fa.member_pk)));
    let want: std::collections::BTreeSet<String> = [&fa, &ma, &hb, &mb]
        .iter()
        .map(|m| hex_encode(&m.member_pk))
        .collect();
    assert_eq!(member_set(&board), want);
    let (board_id, _hex) = group_id_of(&board);
    let msg = relay_plain_message(&hb, &mb.member_pk, &board_id, &[], "board hello");
    let resp = submit(&hood, &hb, &msg);
    assert_eq!(resp.status, 202, "board post: {}", String::from_utf8_lossy(&resp.body));
    // Hand edits are refused: the families are the only writers.
    let path = format!("/groups/{}/members", board["group_id"].as_str().unwrap());
    let resp = handle_request(
        &hood,
        &signed_json(&hb, "POST", &path, json!({ "member_pubkey": hex_encode(&stranger.member_pk) })),
    );
    assert_eq!(resp.status, 403);
    // Someone moves out of a family: they leave the board at the
    // next reconcile.
    {
        let store = hood.store.lock().unwrap();
        store.family_says(&hb.member_pk, &[], &[&cert(&hb)]);
    }
    let board = bulletin_of(&hood, &hb).unwrap();
    assert!(!member_set(&board).contains(&hex_encode(&mb.member_pk)));
    assert!(member_set(&board).contains(&hex_encode(&ma.member_pk)));

    // Still no hood users were written by any of this.
    let store = hood.store.lock().unwrap();
    assert_eq!(store.user_count().unwrap(), 0);
    assert!(!store.user_exists(&mb.member_pk).unwrap());
    assert!(!store.user_exists(&hb.member_pk).unwrap());
}

#[test]
fn hood_replicated_founder_lobby_presence() {
    use prost::Message as _;
    let now = now_epoch();
    // Founder device 1 on box A; a second founder device (same
    // member key, new device key) acts on box B.
    let fa = make_identity(31, 32, "phone", now);
    let fa2 = make_identity(31, 99, "tablet", now);
    let ma = make_identity(33, 34, "phone", now);
    let stranger = make_identity(71, 72, "phone", now);
    assert_eq!(fa.member_pk, fa2.member_pk);
    assert_ne!(fa.device_pk, fa2.device_pk);
    let hood_a = empty_state().with_neighborhood(true);
    found_on(&hood_a, &fa, "Maple Clan", now);
    let certs = [&fa.cert, &fa2.cert, &ma.cert];
    hood_a.store.lock().unwrap().family_says(&fa.member_pk, &[ma.member_pk], &certs);
    let poll_a = handle_request(&hood_a, &signed_request(&fa.member, &fa.member_pk, "GET", "/lobby/presence", "room=game-room", now));
    assert_eq!(poll_a.status, 200, "A poll: {}", String::from_utf8_lossy(&poll_a.body));

    // Box B has the neighborhood's records and the family's word.
    let hood_b = empty_state().with_neighborhood(true);
    purge_replicate(&hood_a.store, &hood_b.store, &fa, now);
    hood_b.store.lock().unwrap().family_says(&fa.member_pk, &[ma.member_pk], &certs);
    // Second founder device polls presence on B.
    let poll = handle_request(&hood_b, &signed_request(&fa2.member, &fa2.member_pk, "GET", "/lobby/presence", "room=game-room", now));
    assert_eq!(poll.status, 200, "B poll: {}", String::from_utf8_lossy(&poll.body));
    // Lobby presence (177) and signal (178) from device 2.
    let env177 = crate::lobby::build_lobby_presence_envelope_with_keys(&fa.member_pk, &fa2.device, "game-room", "join", now).unwrap();
    let submit177 = handle_request(&hood_b, &signed_request_with_body(&fa2.member, &fa2.member_pk, "POST", "/content/submit", "", now, &env177.encode_to_vec()));
    assert_eq!(submit177.status, 202, "B 177: {}", String::from_utf8_lossy(&submit177.body));
    let env178 = crate::lobby::build_lobby_signal_envelope_with_keys(&fa.member_pk, &fa2.device, "game-room", fa2.device_pk, fa.member_pk, "offer", "sdp", now).unwrap();
    let submit178 = handle_request(&hood_b, &signed_request_with_body(&fa2.member, &fa2.member_pk, "POST", "/content/submit", "", now, &env178.encode_to_vec()));
    assert_eq!(submit178.status, 202, "B 178: {}", String::from_utf8_lossy(&submit178.body));
    let poll2 = handle_request(&hood_b, &signed_request(&fa2.member, &fa2.member_pk, "GET", "/lobby/presence", "room=game-room", now));
    assert_eq!(poll2.status, 200, "B poll-after: {}", String::from_utf8_lossy(&poll2.body));
    let v: serde_json::Value = serde_json::from_slice(&poll2.body).unwrap();
    assert_eq!(v["count"], 1, "presence visible: {v}");
    assert_eq!(v["members"][0]["member_pubkey"], hex_encode(&fa.member_pk));
    assert_eq!(v["members"][0]["device_pubkey"], hex_encode(&fa2.device_pk));
    let poll_stranger = handle_request(&hood_b, &signed_request(&stranger.member, &stranger.member_pk, "GET", "/lobby/presence", "room=game-room", now));
    assert_eq!(poll_stranger.status, 401, "stranger poll");

    // Without the family's reference in the neighborhood, its word is nothing.
    let hood_c = empty_state().with_neighborhood(true);
    hood_c.store.lock().unwrap().family_says(&fa.member_pk, &[ma.member_pk], &certs);
    for person in [&fa2, &ma] {
        let poll = handle_request(&hood_c, &signed_request(&person.member, &person.member_pk, "GET", "/lobby/presence", "room=game-room", now));
        assert_eq!(poll.status, 401);
    }
}

#[test]
fn hood_founder_refused_once_the_removal_arrives() {
    let now = now_epoch();
    let fa = make_identity(31, 32, "phone", now);
    let fa2 = make_identity(31, 99, "tablet", now);
    let hood_a = empty_state().with_neighborhood(true);
    found_on(&hood_a, &fa, "Maple Clan", now);
    let hood_b = empty_state().with_neighborhood(true);
    purge_replicate(&hood_a.store, &hood_b.store, &fa, now);
    hood_b.store.lock().unwrap().family_says(&fa.member_pk, &[], &[&fa.cert, &fa2.cert]);
    let poll = handle_request(&hood_b, &signed_request(&fa2.member, &fa2.member_pk, "GET", "/lobby/presence", "room=game-room", now));
    assert_eq!(poll.status, 200, "B poll before tombstone: {}", String::from_utf8_lossy(&poll.body));
    // The removal arrives by sync, through the one removal gate.
    {
        let dst = hood_b.store.lock().unwrap();
        dst.neighborhood_member_merge(&crate::neighborhood::tables::NeighborhoodMember {
            household_founder_pubkey: fa.member_pk,
            family_id: crate::neighborhood::tables::test_family_id(&fa.member_pk),
            neighborhood_founder_pubkey: fa.member_pk,
            status: "removed".to_string(),
            admitted_at: now,
            admit_signature: Vec::new(),
            accepted_at: Some(now),
            accept_signature: Vec::new(),
            box_node_pubkey: None,
            removed_at: Some(now + 10),
            removed_signature: Vec::new(),
        }).unwrap();
        let tombstoned = dst.neighborhood_member_get(&fa.member_pk).unwrap()
            .map(|row| row.status == "removed" || row.status == "withdrawn").unwrap_or(false);
        assert!(tombstoned);
        assert_eq!(dst.hood_member_role(&fa.member_pk).unwrap(), None);
    }
    let poll_after = handle_request(&hood_b, &signed_request(&fa2.member, &fa2.member_pk, "GET", "/lobby/presence", "room=game-room", now));
    assert_eq!(poll_after.status, 401, "B poll after tombstone");
}

#[test]
fn hood_lobby_signals_delivered_to_a_neighbor() {
    use prost::Message as _;
    // No hood users, no hood devices, only an active family.
    let roster_only = || {
        let mut ks = MemberKeystore::new();
        ks.generate_member_key().unwrap();
        let device_pk = ks.add_device_key("phone").unwrap();
        let member_pk = ks.member_public_key().unwrap();
        let secret = ks.member_keystore().get_private_key().unwrap();
        let signing = SigningKey::from_keypair_bytes(&secret).unwrap();
        GroupTestMember { ks, member_pk, device_pk, signing }
    };
    let fa = roster_only();
    let ma = roster_only();
    let stranger = roster_only();
    let hood = empty_state().with_neighborhood(true);
    let now = now_epoch();
    {
        let store = hood.store.lock().unwrap();
        let cfg = crate::neighborhood::tables::ClanConfig {
            neighborhood_name: "Maple".to_string(),
            neighborhood_founder_pubkey: fa.member_pk,
            neighborhood_id: nid("Maple Clan"),
            founded_at: now,
            signature: vec![7u8; 64],
        };
        store.clan_config_set(&cfg).unwrap();
        store.seed_active_member(&fa.member_pk, &fa.member_pk, now);
        let cert = |m: &GroupTestMember| crate::identity::issue_device_certificate(&m.ks, "phone", now, 0).unwrap();
        store.family_says(&fa.member_pk, &[ma.member_pk], &[&cert(&fa), &cert(&ma)]);
    }
    // Founder submits a 178 addressed to the roster member.
    let env = crate::lobby::build_lobby_signal_envelope(
        &fa.ks, "phone", "game-room", ma.device_pk, ma.member_pk, "offer", "sdp-hood", now,
    ).unwrap();
    let submit = handle_request(&hood, &signed_request_with_body(
        &fa.signing, &fa.member_pk, "POST", "/content/submit", "", now, &env.encode_to_vec(),
    ));
    assert_eq!(submit.status, 202, "hood 178 submit: {}", String::from_utf8_lossy(&submit.body));
    // Addressee polls and receives it (member-addressed fetch).
    let poll = handle_request(&hood, &signed_get(&ma, "/lobby/signals", ""));
    assert_eq!(poll.status, 200, "hood signals poll: {}", String::from_utf8_lossy(&poll.body));
    let v: serde_json::Value = serde_json::from_slice(&poll.body).unwrap();
    assert_eq!(v["count"], 1, "hood signals delivered: {v}");
    assert_eq!(v["signals"][0]["room"], "game-room");
    assert_eq!(v["signals"][0]["kind"], "offer");
    assert_eq!(v["signals"][0]["data"], "sdp-hood");
    assert_eq!(v["signals"][0]["to"], hex_encode(&ma.device_pk));
    assert_eq!(v["signals"][0]["from_member_pubkey"], hex_encode(&fa.member_pk));
    assert_eq!(v["signals"][0]["from_device_pubkey"], hex_encode(&fa.device_pk));
    // A member who is not the addressee gets nothing.
    let poll_fa = handle_request(&hood, &signed_get(&fa, "/lobby/signals", ""));
    assert_eq!(poll_fa.status, 200, "hood non-addressee poll: {}", String::from_utf8_lossy(&poll_fa.body));
    let v: serde_json::Value = serde_json::from_slice(&poll_fa.body).unwrap();
    assert_eq!(v["count"], 0, "non-addressee must get nothing: {v}");
    // A non-member is refused.
    let poll_stranger = handle_request(&hood, &signed_get(&stranger, "/lobby/signals", ""));
    assert!(matches!(poll_stranger.status, 401 | 403), "stranger poll refused: {}", poll_stranger.status);

    // Primary dataset: unchanged per-device delivery.
    let primary = empty_state();
    let pa = group_test_member(&primary, "Primary A");
    let pb = group_test_member(&primary, "Primary B");
    let env = crate::lobby::build_lobby_signal_envelope(
        &pa.ks, "phone", "game-room", pb.device_pk, pb.member_pk, "offer", "sdp-home", now,
    ).unwrap();
    let submit = handle_request(&primary, &signed_request_with_body(
        &pa.signing, &pa.member_pk, "POST", "/content/submit", "", now, &env.encode_to_vec(),
    ));
    assert_eq!(submit.status, 202, "primary 178 submit: {}", String::from_utf8_lossy(&submit.body));
    let poll = handle_request(&primary, &signed_get(&pb, "/lobby/signals", ""));
    assert_eq!(poll.status, 200, "primary signals poll: {}", String::from_utf8_lossy(&poll.body));
    let v: serde_json::Value = serde_json::from_slice(&poll.body).unwrap();
    assert_eq!(v["count"], 1, "primary signals delivered: {v}");
    assert_eq!(v["signals"][0]["data"], "sdp-home");
    let poll_pa = handle_request(&primary, &signed_get(&pa, "/lobby/signals", ""));
    let v: serde_json::Value = serde_json::from_slice(&poll_pa.body).unwrap();
    assert_eq!(v["count"], 0, "primary non-addressee must get nothing: {v}");
}

// -- multiple neighborhoods per family (server slice) --------

fn multi_hood_found_body(signer: &TestIdentity, name: &str, at: u64) -> Vec<u8> {
    found_body_with_id(signer, name, &nid(name), at)
}

fn found_body_with_id(signer: &TestIdentity, name: &str, id: &[u8; 32], at: u64) -> Vec<u8> {
    use ed25519_dalek::Signer as _;
    let sig = signer
        .member
        .sign(&crate::identity::clan_founding_digest(
            &signer.member_pk, id, at,))
        .to_bytes();
    let admit = signer
        .member
        .sign(&crate::identity::neighborhood_admit_digest(
            &signer.member_pk, id, &signer.member_pk, &crate::neighborhood::tables::test_family_id(&signer.member_pk), at))
        .to_bytes();
    let accept = signer
        .member
        .sign(&crate::identity::neighborhood_accept_digest(
            &signer.member_pk, id, &signer.member_pk, &crate::neighborhood::tables::test_family_id(&signer.member_pk), &test_box(), at))
        .to_bytes();
    json!({
        "neighborhood_name": name, "neighborhood_id": hex_encode(id),
        "founded_at": at,
        "signature": hex_encode(&sig), "admit_signature": hex_encode(&admit),
        "accept_signature": hex_encode(&accept),
    })
    .to_string()
    .into_bytes()
}

/// One primary (family A) plus the structural hood, the way
/// `run()` builds it, returning the router and identities.
fn multi_hood_router() -> (DatasetRouter, TestIdentity, TestIdentity, TestIdentity, TestIdentity) {
    let now = now_epoch();
    let recovery_pk = SigningKey::from_bytes(&[99u8; 32])
        .verifying_key()
        .to_bytes();
    let fa = make_identity(31, 32, "phone", now);
    let ma = make_identity(33, 34, "phone", now);
    let hb = make_identity(41, 42, "phone", now);
    let mb = make_identity(43, 44, "phone", now);
    let primary = empty_state();
    seed_founder(&primary, &fa, &recovery_pk, now);
    {
        let store = primary.store.lock().unwrap();
        store
            .user_register_with_role(&ma.member_pk, "Member", crate::family::tables::HouseholdMemberRole::User)
            .unwrap();
    }
    let primary_store = primary.store.clone();
    let hood = empty_state()
        .with_neighborhood(true)
        .with_home_carry(Some(primary_store), None);
    let router = DatasetRouter::new(primary).with_dataset("hood", hood);
    (router, fa, ma, hb, mb)
}

fn multi_hood_clan(router: &DatasetRouter, dataset: &str, id: &TestIdentity) -> Response {
    router.handle(&prefixed(
        signed_request(&id.member, &id.member_pk, "GET", "/neighborhood/clan", "", now_epoch()),
        &format!("/d/{dataset}"),
    ))
}

fn multi_hood_found_hood(router: &DatasetRouter, fa: &TestIdentity, name: &str, at: u64) -> Response {
    router.handle(&signed_request_with_body(&fa.member, &fa.member_pk, "POST", "/neighborhoods/create", "", now_epoch(), &multi_hood_found_body(fa, name, at)))
}

fn multi_hood_create(router: &DatasetRouter, fa: &TestIdentity, name: &str, at: u64) -> Response {
    router.handle(&signed_request_with_body(
        &fa.member, &fa.member_pk, "POST", "/neighborhoods/create", "", now_epoch(),
        &multi_hood_found_body(fa, name, at),
    ))
}

#[test]
fn multiple_neighborhoods_two_founded_side_by_side_independent_rosters() {
    use ed25519_dalek::Signer as _;
    let now = now_epoch();
    let (router, fa, ma, hb, mb) = multi_hood_router();
    // First neighborhood via the shipped single-hood flow.
    let resp = multi_hood_found_hood(&router, &fa, "Maple Clan", now);
    assert_eq!(resp.status, 200, "found hood: {}", String::from_utf8_lossy(&resp.body));
    // Second neighborhood created on demand by the same family.
    let resp = multi_hood_create(&router, &fa, "Birch Clan", now + 100);
    assert_eq!(resp.status, 200, "create second: {}", String::from_utf8_lossy(&resp.body));
    let created: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    let second = created["neighborhood_dataset"].as_str().unwrap().to_string();
    assert!(second.starts_with("hood-"), "derived dataset name: {second}");
    assert_ne!(second, "hood");
    assert_eq!(created["clan_config"]["neighborhood_name"], "Birch Clan");
    assert_eq!(created["member"]["status"], "active");
    // Bad founder proof creates nothing.
    let names_before = router.dataset_names();
    let mut bad: serde_json::Value =
        serde_json::from_slice(&multi_hood_found_body(&fa, "Bad Clan", now + 200)).unwrap();
    bad["signature"] = json!(hex_encode(&[0u8; 64]));
    let resp = router.handle(&signed_request_with_body(
        &fa.member, &fa.member_pk, "POST", "/neighborhoods/create", "", now_epoch(),
        &bad.to_string().into_bytes(),
    ));
    assert_eq!(resp.status, 401, "bad proof: {}", String::from_utf8_lossy(&resp.body));
    assert_eq!(router.dataset_names(), names_before, "bad proof must create nothing");
    // Both answer side by side with their own clan names.
    let resp = multi_hood_clan(&router, "hood", &fa);
    assert_eq!(resp.status, 200, "hood clan: {}", String::from_utf8_lossy(&resp.body));
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["clan_config"]["neighborhood_name"], "Maple Clan");
    assert_eq!(v["count"], 1);
    let resp = multi_hood_clan(&router, &second, &fa);
    assert_eq!(resp.status, 200, "second clan: {}", String::from_utf8_lossy(&resp.body));
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["clan_config"]["neighborhood_name"], "Birch Clan");
    // The founding family's ordinary member passes in both
    // (same family founded both); an outsider passes in neither.
    for dataset in ["hood", second.as_str()] {
        let resp = multi_hood_clan(&router, dataset, &ma);
        assert_eq!(resp.status, 200, "member clan {dataset}: {}", String::from_utf8_lossy(&resp.body));
        let resp = multi_hood_clan(&router, dataset, &hb);
        assert_eq!(resp.status, 401, "outsider clan {dataset}: {}", String::from_utf8_lossy(&resp.body));
    }
    // Admit + accept family B into the SECOND neighborhood only.
    let admit_at = now + 120;
    let admit_sig = fa
        .member
        .sign(&crate::identity::neighborhood_admit_digest(&fa.member_pk, &nid("Birch Clan"), &hb.member_pk, &crate::neighborhood::tables::test_family_id(&hb.member_pk), admit_at))
        .to_bytes();
    let mut req = bare_request("POST", "/neighborhood/admit");
    req.body = json!({
        "neighborhood_founder_pubkey": hex_encode(&fa.member_pk),
        "household_founder_pubkey": hex_encode(&hb.member_pk), "family_id": hex_encode(&crate::neighborhood::tables::test_family_id(&hb.member_pk)),
        "admitted_at": admit_at,
        "admit_signature": hex_encode(&admit_sig),
    })
    .to_string()
    .into_bytes();
    let resp = router.handle(&prefixed(req, &format!("/d/{second}")));
    assert_eq!(resp.status, 200, "admit B second: {}", String::from_utf8_lossy(&resp.body));
    // Inside the 300-second window the box allows for an acceptance.
    let accept_at = now + 121;
    let accept_sig = hb
        .member
        .sign(&crate::identity::neighborhood_accept_digest(
            &fa.member_pk, &nid("Birch Clan"), &hb.member_pk, &crate::neighborhood::tables::test_family_id(&hb.member_pk), &test_box(), accept_at))
        .to_bytes();
    let accept_body = json!({
        "neighborhood_founder_pubkey": hex_encode(&fa.member_pk),
        "household_founder_pubkey": hex_encode(&hb.member_pk), "family_id": hex_encode(&crate::neighborhood::tables::test_family_id(&hb.member_pk)),
        "accepted_at": accept_at,
        "accept_signature": hex_encode(&accept_sig),
    })
    .to_string()
    .into_bytes();
    let resp = router.handle(&prefixed(
        signed_request_with_body(&hb.member, &hb.member_pk, "POST", "/neighborhood/accept", "", now_epoch(), &accept_body),
        &format!("/d/{second}"),
    ));
    assert_eq!(resp.status, 200, "accept B second: {}", String::from_utf8_lossy(&resp.body));
    router.dataset_state(&second).unwrap().store.lock().unwrap().family_says(&hb.member_pk, &[mb.member_pk], &[]);
    // Independence: B passes in the second, fails in the first;
    // member counts differ.
    let resp = multi_hood_clan(&router, &second, &mb);
    assert_eq!(resp.status, 200, "B member second: {}", String::from_utf8_lossy(&resp.body));
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["count"], 2);
    let resp = multi_hood_clan(&router, "hood", &mb);
    assert_eq!(resp.status, 401, "B member first: {}", String::from_utf8_lossy(&resp.body));
    let resp = multi_hood_clan(&router, "hood", &fa);
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["count"], 1, "first roster must not leak: {}", String::from_utf8_lossy(&resp.body));
    // Listing names both neighborhoods.
    let resp = router.handle(&bare_request("GET", "/datasets"));
    assert_eq!(resp.status, 200);
    let listing: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    let hoods: Vec<&str> = listing
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["kind"] == "neighborhood")
        .map(|e| e["id"].as_str().unwrap())
        .collect();
    assert_eq!(hoods.len(), 2, "listing: {listing}");
    assert!(hoods.contains(&"hood") && hoods.contains(&second.as_str()));
}

#[test]
fn multiple_neighborhoods_second_family_joins_and_gets_local_dataset() {
    use ed25519_dalek::Signer as _;
    let now = now_epoch();
    let (router_a, fa, _ma, hb, mb) = multi_hood_router();
    let resp = multi_hood_found_hood(&router_a, &fa, "Maple Clan", now);
    assert_eq!(resp.status, 200);
    let resp = multi_hood_create(&router_a, &fa, "Birch Clan", now + 100);
    assert_eq!(resp.status, 200, "create: {}", String::from_utf8_lossy(&resp.body));
    let created: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    let second = created["neighborhood_dataset"].as_str().unwrap().to_string();
    assert_eq!(created["clan_config"]["neighborhood_id"], hex_encode(&nid("Birch Clan")));
    // Family B joins the second neighborhood on the founding box.
    let admit_at = now + 120;
    let admit_sig = fa
        .member
        .sign(&crate::identity::neighborhood_admit_digest(&fa.member_pk, &nid("Birch Clan"), &hb.member_pk, &crate::neighborhood::tables::test_family_id(&hb.member_pk), admit_at))
        .to_bytes();
    let mut req = bare_request("POST", "/neighborhood/admit");
    req.body = json!({
        "neighborhood_founder_pubkey": hex_encode(&fa.member_pk),
        "household_founder_pubkey": hex_encode(&hb.member_pk), "family_id": hex_encode(&crate::neighborhood::tables::test_family_id(&hb.member_pk)),
        "admitted_at": admit_at,
        "admit_signature": hex_encode(&admit_sig),
    })
    .to_string()
    .into_bytes();
    let resp = router_a.handle(&prefixed(req, &format!("/d/{second}")));
    assert_eq!(resp.status, 200, "admit B: {}", String::from_utf8_lossy(&resp.body));
    // Inside the 300-second window the box allows for an acceptance.
    let accept_at = now + 121;
    let accept_sig = hb
        .member
        .sign(&crate::identity::neighborhood_accept_digest(
            &fa.member_pk, &nid("Birch Clan"), &hb.member_pk, &crate::neighborhood::tables::test_family_id(&hb.member_pk), &test_box(), accept_at))
        .to_bytes();
    let accept_body = json!({
        "neighborhood_founder_pubkey": hex_encode(&fa.member_pk),
        "household_founder_pubkey": hex_encode(&hb.member_pk), "family_id": hex_encode(&crate::neighborhood::tables::test_family_id(&hb.member_pk)),
        "accepted_at": accept_at,
        "accept_signature": hex_encode(&accept_sig),
    })
    .to_string()
    .into_bytes();
    let resp = router_a.handle(&prefixed(
        signed_request_with_body(&hb.member, &hb.member_pk, "POST", "/neighborhood/accept", "", now_epoch(), &accept_body),
        &format!("/d/{second}"),
    ));
    assert_eq!(resp.status, 200, "accept B: {}", String::from_utf8_lossy(&resp.body));
    // Joining box: family B's own box with its structural hood.
    let recovery_pk = SigningKey::from_bytes(&[99u8; 32]).verifying_key().to_bytes();
    let primary_b = empty_state();
    seed_founder(&primary_b, &hb, &recovery_pk, now);
    {
        let store = primary_b.store.lock().unwrap();
        store
            .user_register_with_role(&mb.member_pk, "Member", crate::family::tables::HouseholdMemberRole::User)
            .unwrap();
    }
    let primary_b_store = primary_b.store.clone();
    let hood_b = empty_state()
        .with_neighborhood(true)
        .with_home_carry(Some(primary_b_store), None);
    let router_b = DatasetRouter::new(primary_b).with_dataset("hood", hood_b);
    // Join mode: the invite already carries neighborhood_dataset.
    let join_body = json!({
        "neighborhood_name": "Birch Clan",
        "neighborhood_dataset": second,
        "neighborhood_founder_pubkey": hex_encode(&fa.member_pk),
        "neighborhood_id": hex_encode(&nid("Birch Clan")),
    })
    .to_string()
    .into_bytes();
    let resp = router_b.handle(&signed_request_with_body(
        &hb.member, &hb.member_pk, "POST", "/neighborhoods/create", "", now_epoch(), &join_body,
    ));
    assert_eq!(resp.status, 200, "join create: {}", String::from_utf8_lossy(&resp.body));
    let joined: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    let local = joined["neighborhood_dataset"].as_str().unwrap().to_string();
    assert_eq!(local, second, "free remote name is kept locally");
    assert!(router_b.has_dataset(&local));
    // Simulate replication of the founding box's dataset into
    // the local copy (clan + member families).
    {
        let source = router_a.dataset_state(&second).unwrap();
        let target = router_b.dataset_state(&local).unwrap();
        let src = source.store.lock().unwrap();
        let dst = target.store.lock().unwrap();
        let config = src.clan_config_get().expect("clan config");
        dst.clan_config_set(&config).unwrap();
        for member in src.neighborhood_members_list().unwrap() {
            dst.neighborhood_member_merge(&member).unwrap();
        }
        dst.family_says(&fa.member_pk, &[], &[]);
    }
    // The local dataset answers after replication: the joined
    // family (founder + ordinary member)
    // and the founding family pass there, and the dataset is
    // listed as a neighborhood. Family B is in no other local
    // neighborhood: its structural hood stays unfounded, so a
    // clan call there is auth-gated, never a router 404 leak.
    let resp = router_b.handle(&bare_request("GET", "/datasets"));
    let listing: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert!(listing.as_array().unwrap().iter().any(|e| e["id"] == local && e["kind"] == "neighborhood"));
    for id in [&hb, &mb, &fa] {
        let resp = multi_hood_clan(&router_b, &local, id);
        assert_eq!(resp.status, 200, "joined local clan: {}", String::from_utf8_lossy(&resp.body));
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["clan_config"]["neighborhood_name"], "Birch Clan");
        assert_eq!(v["count"], 2);
    }
}

// -- Accepting an invite pairs the two boxes -----------------

/// The founding box with "Maple Clan" in `hood` and family B admitted.
fn founding_box_with_b_admitted(now: u64) -> (DatasetRouter, TestIdentity, TestIdentity) {
    let (router, fa, _ma, hb, _mb) = multi_hood_router();
    let hood = router.dataset_state("hood").unwrap().with_node_identity(
        "founding-box".to_string(), 8000, 9000, Some(test_box()),
    );
    router.unregister_dataset("hood");
    assert!(router.register_dataset("hood", hood));
    assert_eq!(multi_hood_found_hood(&router, &fa, "Maple Clan", now).status, 200);
    admit_family_b(&router, &fa, &hb, now);
    (router, fa, hb)
}

fn admit_family_b(router: &DatasetRouter, fa: &TestIdentity, hb: &TestIdentity, at: u64) {
    use ed25519_dalek::Signer as _;
    let sig = fa
        .member
        .sign(&crate::identity::neighborhood_admit_digest(&fa.member_pk, &nid("Maple Clan"), &hb.member_pk, &crate::neighborhood::tables::test_family_id(&hb.member_pk), at))
        .to_bytes();
    let mut req = bare_request("POST", "/neighborhood/admit");
    req.body = json!({
        "neighborhood_founder_pubkey": hex_encode(&fa.member_pk),
        "household_founder_pubkey": hex_encode(&hb.member_pk), "family_id": hex_encode(&crate::neighborhood::tables::test_family_id(&hb.member_pk)),
        "admitted_at": at,
        "admit_signature": hex_encode(&sig),
    })
    .to_string()
    .into_bytes();
    let resp = router.handle(&prefixed(req, "/d/hood"));
    assert_eq!(resp.status, 200, "admit B: {}", String::from_utf8_lossy(&resp.body));
}

fn box_record(node: &SigningKey, address: &str, at: u64) -> crate::neighborhood::boxes::BoxRecord {
    crate::neighborhood::boxes::BoxRecord::sign(
        crate::boxpairing::tables::FamilyBox {
            node_pubkey: node.verifying_key().to_bytes(),
            address: address.to_string(),
            api_port: 8000,
            tls_cert_sha256: Some("ab".repeat(32)),
        },
        at,
        node,
    )
}

/// Family B's acceptance as `signer`'s box forwards it, saying it is
/// `claimed`'s.
fn accept_through_box(
    router: &DatasetRouter,
    fa: &TestIdentity,
    hb: &TestIdentity,
    accepted_at: u64,
    signer: &SigningKey,
    claimed: &SigningKey,
) -> Response {
    use ed25519_dalek::Signer as _;
    let sig = hb
        .member
        .sign(&crate::identity::neighborhood_accept_digest(
            &fa.member_pk, &nid("Maple Clan"), &hb.member_pk, &crate::neighborhood::tables::test_family_id(&hb.member_pk), &claimed.verifying_key().to_bytes(), accepted_at))
        .to_bytes();
    let mut req = bare_request("POST", "/neighborhood/accept");
    req.body = json!({
        "neighborhood_founder_pubkey": hex_encode(&fa.member_pk),
        "household_founder_pubkey": hex_encode(&hb.member_pk), "family_id": hex_encode(&crate::neighborhood::tables::test_family_id(&hb.member_pk)),
        "accepted_at": accepted_at,
        "accept_signature": hex_encode(&sig),
        "box": box_record(claimed, "family-b-box", accepted_at).to_json(),
    })
    .to_string()
    .into_bytes();
    let now = now_epoch();
    let node_sig = crate::sync::node_auth_sign(signer, "POST", "/neighborhood/accept", "", now, &req.body);
    for (name, value) in [
        ("X-Node-Pubkey", hex_encode(&signer.verifying_key().to_bytes())),
        ("X-Node-Signature", hex_encode(&node_sig)),
        ("X-Node-Timestamp", now.to_string()),
    ] {
        req.headers.insert(name.to_ascii_lowercase(), value);
    }
    router.handle(&prefixed(req, "/d/hood"))
}

fn may_sync(router: &DatasetRouter, dataset: &str, node: &SigningKey) -> bool {
    let state = match dataset {
        "primary" => router.primary().clone(),
        name => router.dataset_state(name).unwrap(),
    };
    let store = state.store.lock().unwrap();
    store.node_trust_is_pairing_trusted(&node.verifying_key().to_bytes()).unwrap()
}

#[test]
fn accepting_pairs_the_familys_box_for_that_neighborhood_only() {
    let now = now_epoch();
    let (router, fa, hb) = founding_box_with_b_admitted(now);
    let resp = multi_hood_create(&router, &fa, "Birch Clan", now + 1);
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    let other = v["neighborhood_dataset"].as_str().unwrap().to_string();
    let node = SigningKey::from_bytes(&[51u8; 32]);

    let resp = accept_through_box(&router, &fa, &hb, now, &node, &node);
    assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["status"], "active");
    assert_eq!(v["box"]["node_pubkey"], hex_encode(&test_box()));
    assert_eq!(v["box"]["address"], "founding-box");

    assert!(may_sync(&router, "hood", &node));
    assert!(!may_sync(&router, "primary", &node), "never the family's own data");
    assert!(!may_sync(&router, &other, &node), "never another neighborhood");
    let hood = router.dataset_state("hood").unwrap();
    let store = hood.store.lock().unwrap();
    let peer = &store.gossip_peers_fetch_all().unwrap()[0];
    assert_eq!((peer.hostname.as_str(), peer.api_port), ("family-b-box", 8000));
}

#[test]
fn an_acceptance_brings_in_only_the_box_that_signed_it_and_only_while_fresh() {
    let now = now_epoch();
    let (router, fa, hb) = founding_box_with_b_admitted(now - 1_000);
    let node = SigningKey::from_bytes(&[51u8; 32]);
    let other = SigningKey::from_bytes(&[52u8; 32]);
    let b = hex_encode(&hb.member_pk);

    assert_eq!(accept_through_box(&router, &fa, &hb, now, &other, &node).status, 400);
    assert_eq!(accept_through_box(&router, &fa, &hb, now - 900, &node, &node).status, 400);
    let resp = multi_hood_clan(&router, "hood", &fa);
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    let row = v["members"].as_array().unwrap().iter().find(|m| m["household_founder_pubkey"] == b);
    assert_eq!(row.unwrap()["status"], "pending", "a refusal changes nothing");

    assert_eq!(accept_through_box(&router, &fa, &hb, now, &node, &node).status, 200);
    // Anyone in the neighborhood can read that acceptance; it must not
    // bring in a box of theirs.
    assert_eq!(accept_through_box(&router, &fa, &hb, now, &other, &other).status, 409);
    assert!(!may_sync(&router, "hood", &other));
    assert!(may_sync(&router, "hood", &node));
    // The founder signing again does: the first answer may have been lost.
    assert_eq!(accept_through_box(&router, &fa, &hb, now + 1, &other, &other).status, 200);
    assert!(may_sync(&router, "hood", &other));
    assert!(!may_sync(&router, "hood", &node), "one box per family");
}

#[test]
fn removing_a_family_drops_its_box_without_being_told_which() {
    use ed25519_dalek::Signer as _;
    let now = now_epoch();
    let (router, fa, hb) = founding_box_with_b_admitted(now);
    let node = SigningKey::from_bytes(&[51u8; 32]);
    assert_eq!(accept_through_box(&router, &fa, &hb, now, &node, &node).status, 200);
    let sig = fa
        .member
        .sign(&crate::identity::neighborhood_remove_digest(&fa.member_pk, &nid("Maple Clan"), &hb.member_pk, now + 1))
        .to_bytes();
    let mut req = bare_request("POST", "/neighborhood/remove");
    req.body = json!({
        "neighborhood_founder_pubkey": hex_encode(&fa.member_pk),
        "household_founder_pubkey": hex_encode(&hb.member_pk),
        "removed_at": now + 1, "signature": hex_encode(&sig),
    })
    .to_string()
    .into_bytes();
    let resp = router.handle(&prefixed(req, "/d/hood"));
    assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
    assert!(!may_sync(&router, "hood", &node));
    // Invited back, the same box pairs again.
    admit_family_b(&router, &fa, &hb, now + 2);
    assert_eq!(accept_through_box(&router, &fa, &hb, now + 3, &node, &node).status, 200);
    assert!(may_sync(&router, "hood", &node));
}

/// An invite the neighborhood's founder sent, as their box keeps it.
fn sent_invite(router: &DatasetRouter, fa: &TestIdentity, seed: u8, invited: Option<&TestIdentity>, expires_at: u64) -> String {
    let id = hex_encode(&[seed; 16]);
    let mut invite = crate::frontdoor::tables::FoundingInvite {
        invite_id: id.clone(),
        direction: "outgoing".to_string(),
        neighborhood_name: "Maple Clan".to_string(),
        neighborhood_dataset: "hood".to_string(),
        neighborhood_founder_pubkey: fa.member_pk,
        neighborhood_id: nid("Maple Clan"),
        founding_box_url: "https://founding-box".to_string(),
        founding_tls_cert_sha256: None,
        invited_household_founder_pubkey: invited.map(|i| i.member_pk),
        invited_family_id: invited.map(|i| crate::neighborhood::tables::test_family_id(&i.member_pk)),
        invited_household_name: String::new(),
        member_families_json: "[]".to_string(),
        target_box_url: String::new(),
        status: "delivered".to_string(),
        signature: Vec::new(),
        created_at: 1,
        expires_at,
        resolved_at: None,
    };
    let store = router.primary().store.lock().unwrap();
    store.founding_invite_create(&mut invite).unwrap();
    id
}

/// Family B's signed acceptance, answering `invite`, with whatever else
/// comes along.
fn accept_invite(
    router: &DatasetRouter,
    fa: &TestIdentity,
    hb: &TestIdentity,
    at: u64,
    invite: Option<&str>,
) -> (u16, serde_json::Value) {
    use ed25519_dalek::Signer as _;
    let sig = hb
        .member
        .sign(&crate::identity::neighborhood_accept_digest(
            &fa.member_pk, &nid("Maple Clan"), &hb.member_pk, &crate::neighborhood::tables::test_family_id(&hb.member_pk), &test_box(), at))
        .to_bytes();
    let mut req = bare_request("POST", "/neighborhood/accept");
    req.body = json!({
        "neighborhood_founder_pubkey": hex_encode(&fa.member_pk),
        "household_founder_pubkey": hex_encode(&hb.member_pk), "family_id": hex_encode(&crate::neighborhood::tables::test_family_id(&hb.member_pk)),
        "accepted_at": at,
        "accept_signature": hex_encode(&sig),
        "invite_id": invite,
        "household_name": "Household B",
    })
    .to_string()
    .into_bytes();
    let resp = router.handle(&prefixed(req, "/d/hood"));
    (resp.status, serde_json::from_slice(&resp.body).unwrap())
}

fn founded_router(now: u64) -> (DatasetRouter, TestIdentity, TestIdentity, TestIdentity) {
    let (router, fa, _ma, hb, mb) = multi_hood_router();
    assert_eq!(multi_hood_found_hood(&router, &fa, "Maple Clan", now).status, 200);
    (router, fa, hb, mb)
}

fn hood_store_of(router: &DatasetRouter) -> Arc<Mutex<Store>> {
    router.dataset_state("hood").unwrap().store.clone()
}

/// An invite only ever goes from box to box: one the other family's box
/// does not take is not sent, and nothing is kept of it.
#[test]
fn an_invite_that_cannot_be_delivered_is_not_sent() {
    let now = now_epoch();
    let (router, fa, _hb, _mb) = founded_router(now);
    let closed = {
        let probe = TcpListener::bind("127.0.0.1:0").unwrap();
        probe.local_addr().unwrap().port()
    };
    let id = [0x5Au8; 16];
    let expires = now + REMOTE_INVITE_TTL_SECONDS;
    let body = json!({
        "invite_id": hex_encode(&id),
        "neighborhood_name": "Maple Clan",
        "neighborhood_dataset": "hood",
        "neighborhood_founder_pubkey": hex_encode(&fa.member_pk),
        "neighborhood_id": hex_encode(&nid("Maple Clan")),
        "founding_box_url": "https://127.0.0.1:1",
        "target_box_url": format!("https://127.0.0.1:{closed}/d/parents"),
        "expires_at": expires,
        "signature": hood_invite_signature(&fa, &nid("Maple Clan"), &id, expires),
    })
    .to_string()
    .into_bytes();
    let resp = router.handle(&signed_request_with_body(
        &fa.member, &fa.member_pk, "POST", "/neighborhood/invite", "", now_epoch(), &body,
    ));
    assert_eq!(resp.status, 502, "{}", String::from_utf8_lossy(&resp.body));
    assert!(router.primary().store.lock().unwrap().founding_invite_get(&hex_encode(&id)).unwrap().is_none());
}

#[test]
fn an_early_acceptance_waits_only_for_an_invite_that_stands() {
    let now = now_epoch();
    let (router, fa, hb, mb) = founded_router(now);
    let held = || hood_store_of(&router).lock().unwrap().neighborhood_acceptances_list().unwrap().len();
    let someone_elses = sent_invite(&router, &fa, 1, Some(&mb), now + 100);
    let expired = sent_invite(&router, &fa, 2, Some(&hb), now - 1);
    let cancelled = sent_invite(&router, &fa, 3, Some(&hb), now + 100);
    router.primary().store.lock().unwrap().founding_invite_set_status(&cancelled, "cancelled", Some(now)).unwrap();
    let unknown = "ab".repeat(16);
    for invite in [None, Some(&unknown), Some(&someone_elses), Some(&expired), Some(&cancelled)] {
        let (status, body) = accept_invite(&router, &fa, &hb, now, invite.map(|i| i.as_str()));
        assert_eq!(status, 404, "{invite:?}: {body}");
    }
    assert_eq!(held(), 0, "a refusal keeps nothing");

    let good = sent_invite(&router, &fa, 4, Some(&hb), now + 100);
    let (status, body) = accept_invite(&router, &fa, &hb, now - 1_000, Some(&good));
    assert_eq!(status, 400, "not current: {body}");
    let (status, body) = accept_invite(&router, &fa, &hb, now, Some(&good));
    assert_eq!((status, body["status"].as_str()), (200, Some("awaiting_founder")), "{body}");
    assert_eq!(held(), 1);
    // Not a member in any list or right until the founder says so.
    let store = hood_store_of(&router);
    assert!(store.lock().unwrap().neighborhood_member_get(&hb.member_pk).unwrap().is_none());
    assert_eq!(multi_hood_clan(&router, "hood", &hb).status, 401);
}

#[test]
fn what_came_with_an_early_acceptance_counts_once_the_founder_admits_them() {
    let now = now_epoch();
    let (router, fa, hb, _mb) = founded_router(now);
    let invite = sent_invite(&router, &fa, 1, None, now + 100);
    assert_eq!(accept_invite(&router, &fa, &hb, now, Some(&invite)).0, 200);
    {
        // The invited box named nobody; now the founder can see who answered.
        let store = router.primary().store.lock().unwrap();
        let sent = store.founding_invite_get(&invite).unwrap().unwrap();
        assert_eq!(sent.status, "awaiting_founder");
        assert_eq!(sent.invited_household_name, "Household B");
        assert_eq!(sent.invited_household_founder_pubkey, Some(hb.member_pk));
        assert!(!sent.is_expired(now + 10_000), "it stands while it waits");
    }
    admit_family_b(&router, &fa, &hb, now);
    let hood = hood_store_of(&router);
    let store = hood.lock().unwrap();
    assert_eq!(store.neighborhood_member_get(&hb.member_pk).unwrap().unwrap().status, "active");
    let sent = router.primary().store.lock().unwrap().founding_invite_get(&invite).unwrap().unwrap();
    assert_eq!((sent.status.as_str(), sent.resolved_at), ("accepted", Some(now)));
    assert!(store.neighborhood_acceptances_list().unwrap().is_empty());
}

#[test]
fn joining_settles_only_the_invites_sent_to_that_family() {
    let now = now_epoch();
    let (router, fa, hb, mb) = founded_router(now);
    let theirs = sent_invite(&router, &fa, 1, Some(&hb), now + 100);
    let unnamed = sent_invite(&router, &fa, 2, None, now + 100);
    let another = sent_invite(&router, &fa, 3, Some(&mb), now + 100);
    admit_family_b(&router, &fa, &hb, now);
    // An older box forwards no invite id; only one was sent to the family.
    assert_eq!(accept_invite(&router, &fa, &hb, now, None).1["status"], "active");
    let store = router.primary().store.lock().unwrap();
    let status = |id: &str| store.founding_invite_get(id).unwrap().unwrap().status;
    assert_eq!(status(&theirs), "accepted");
    assert_eq!(status(&unnamed), "delivered");
    assert_eq!(status(&another), "delivered");
}

/// Two invites to the same family: only what it answered is settled, in
/// either order, and it stays so when joins are looked over again.
#[test]
fn joining_leaves_an_invite_the_family_never_answered() {
    let now = now_epoch();
    let start = |router: &DatasetRouter| router.start_dataset_sync(Arc::new(|_, _| {}));
    let status = |router: &DatasetRouter, id: &str| {
        router.primary().store.lock().unwrap().founding_invite_get(id).unwrap().unwrap().status
    };
    for accept_first in [false, true] {
        let (router, fa, hb, _mb) = founded_router(now);
        let unanswered = sent_invite(&router, &fa, 1, Some(&hb), now + 100);
        let answered = sent_invite(&router, &fa, 2, Some(&hb), now + 100);
        if !accept_first {
            admit_family_b(&router, &fa, &hb, now);
        }
        assert_eq!(accept_invite(&router, &fa, &hb, now, Some(&answered)).0, 200);
        if accept_first {
            admit_family_b(&router, &fa, &hb, now);
        }
        for _ in 0..2 {
            assert_eq!(status(&router, &answered), "accepted", "accept first: {accept_first}");
            assert_eq!(status(&router, &unanswered), "delivered", "accept first: {accept_first}");
            start(&router);
        }
    }

    // Both accepted while the founder had yet to approve: both answered.
    let (router, fa, hb, _mb) = founded_router(now);
    let one = sent_invite(&router, &fa, 1, Some(&hb), now + 100);
    let two = sent_invite(&router, &fa, 2, Some(&hb), now + 100);
    assert_eq!(accept_invite(&router, &fa, &hb, now, Some(&one)).0, 200);
    assert_eq!(accept_invite(&router, &fa, &hb, now + 1, Some(&two)).0, 200);
    admit_family_b(&router, &fa, &hb, now + 2);
    assert_eq!([status(&router, &one), status(&router, &two)], ["accepted", "accepted"]);

    // An older box does not say which of two it answered, so neither is
    // claimed, not even once one of them is over.
    let (router, fa, hb, _mb) = founded_router(now);
    let one = sent_invite(&router, &fa, 1, Some(&hb), now + 100);
    let two = sent_invite(&router, &fa, 2, Some(&hb), now + 100);
    admit_family_b(&router, &fa, &hb, now);
    assert_eq!(accept_invite(&router, &fa, &hb, now, None).1["status"], "active");
    router.primary().store.lock().unwrap().founding_invite_set_status(&one, "expired", Some(now + 100)).unwrap();
    start(&router);
    assert_eq!([status(&router, &one), status(&router, &two)], ["expired", "delivered"]);
}

/// What boxes hold when this build first starts on them, or after being
/// stopped halfway.
#[test]
fn unfinished_joins_are_carried_on_at_start() {
    use ed25519_dalek::Signer as _;
    let now = now_epoch();
    let start = |router: &DatasetRouter| router.start_dataset_sync(Arc::new(|_, _| {}));
    let member_status = |router: &DatasetRouter, hb: &TestIdentity| {
        let hood = hood_store_of(router);
        let row = hood.lock().unwrap().neighborhood_member_get(&hb.member_pk).unwrap();
        row.map(|r| r.status)
    };

    // The build before this one completed the join and left the invite
    // `delivered`. Its statement, verbatim.
    let (router, fa, hb, _mb) = founded_router(now);
    let invite = sent_invite(&router, &fa, 1, Some(&hb), now + 100);
    admit_family_b(&router, &fa, &hb, now);
    let sig = hb
        .member
        .sign(&crate::identity::neighborhood_accept_digest(
            &fa.member_pk, &nid("Maple Clan"), &hb.member_pk, &crate::neighborhood::tables::test_family_id(&hb.member_pk), &test_box(), now))
        .to_bytes();
    hood_store_of(&router).lock().unwrap().conn.execute(
        "UPDATE neighborhood_members SET status='active', accepted_at=?, accept_signature=?, removed_at=NULL, removed_signature=X'' WHERE household_founder_pubkey=? AND status='pending'",
        rusqlite::params![now as i64, &sig[..], &hb.member_pk[..]],
    ).unwrap();
    start(&router);
    let sent = router.primary().store.lock().unwrap().founding_invite_get(&invite).unwrap().unwrap();
    assert_eq!((sent.status.as_str(), sent.resolved_at), ("accepted", Some(now)));

    // The founder's admission arrived by sync, so no request completed it.
    let (router, fa, hb, _mb) = founded_router(now);
    let invite = sent_invite(&router, &fa, 1, Some(&hb), now + 100);
    assert_eq!(accept_invite(&router, &fa, &hb, now, Some(&invite)).0, 200);
    let admit = fa
        .member
        .sign(&crate::identity::neighborhood_admit_digest(&fa.member_pk, &nid("Maple Clan"), &hb.member_pk, &crate::neighborhood::tables::test_family_id(&hb.member_pk), now))
        .to_bytes();
    hood_store_of(&router).lock().unwrap()
        .neighborhood_member_admit(&hb.member_pk, &crate::neighborhood::tables::test_family_id(&hb.member_pk), &fa.member_pk, now, &admit).unwrap();
    assert_eq!(member_status(&router, &hb).as_deref(), Some("pending"));
    start(&router);
    assert_eq!(member_status(&router, &hb).as_deref(), Some("active"));

    // Stopped after the family became a member, before its box was paired.
    let (router, fa, hb) = founding_box_with_b_admitted(now);
    let node = SigningKey::from_bytes(&[51u8; 32]);
    let sig = hb
        .member
        .sign(&crate::identity::neighborhood_accept_digest(
            &fa.member_pk, &nid("Maple Clan"), &hb.member_pk, &crate::neighborhood::tables::test_family_id(&hb.member_pk), &node.verifying_key().to_bytes(), now))
        .to_bytes();
    {
        let hood = hood_store_of(&router);
        let store = hood.lock().unwrap();
        let mut acceptance = crate::neighborhood::tables::NeighborhoodAcceptance::new(
            &hb.member_pk, &crate::neighborhood::tables::test_family_id(&hb.member_pk), &fa.member_pk, &node.verifying_key().to_bytes(), now, &sig,);
        acceptance.details = json!({ "box": box_record(&node, "family-b-box", now).to_json() }).to_string();
        store.neighborhood_member_accept(&acceptance).unwrap();
        store.neighborhood_member_try_complete(&hb.member_pk).unwrap();
    }
    assert!(!may_sync(&router, "hood", &node));
    start(&router);
    assert!(may_sync(&router, "hood", &node));
    assert!(hood_store_of(&router).lock().unwrap().neighborhood_acceptances_list().unwrap().is_empty());
}

#[test]
fn an_acceptance_from_before_a_removal_brings_nobody_back() {
    use ed25519_dalek::Signer as _;
    let now = now_epoch();
    let (router, fa, hb, _mb) = founded_router(now);
    let invite = sent_invite(&router, &fa, 1, Some(&hb), now + 100);
    admit_family_b(&router, &fa, &hb, now);
    assert_eq!(accept_invite(&router, &fa, &hb, now, None).1["status"], "active");
    let sig = fa
        .member
        .sign(&crate::identity::neighborhood_remove_digest(&fa.member_pk, &nid("Maple Clan"), &hb.member_pk, now + 1))
        .to_bytes();
    let mut req = bare_request("POST", "/neighborhood/remove");
    req.body = json!({
        "neighborhood_founder_pubkey": hex_encode(&fa.member_pk),
        "household_founder_pubkey": hex_encode(&hb.member_pk),
        "removed_at": now + 1, "signature": hex_encode(&sig),
    })
    .to_string()
    .into_bytes();
    assert_eq!(router.handle(&prefixed(req, "/d/hood")).status, 200);
    let removed = || {
        let hood = hood_store_of(&router);
        let row = hood.lock().unwrap().neighborhood_member_get(&hb.member_pk).unwrap().unwrap();
        row.status == "removed"
    };
    assert_eq!(accept_invite(&router, &fa, &hb, now, Some(&invite)).0, 409);
    assert!(removed());
    // The invite they joined with is used up.
    assert_eq!(accept_invite(&router, &fa, &hb, now + 2, Some(&invite)).0, 404);
    // Invited again, it is theirs to give again, and the removal stands
    // until they are admitted.
    let invite = sent_invite(&router, &fa, 2, Some(&hb), now + 100);
    let (status, body) = accept_invite(&router, &fa, &hb, now + 2, Some(&invite));
    assert_eq!((status, body["status"].as_str()), (200, Some("awaiting_founder")), "{body}");
    assert!(removed());
    admit_family_b(&router, &fa, &hb, now + 3);
    assert!(!removed());
}

#[test]
fn declining_takes_back_an_acceptance_that_waits() {
    use ed25519_dalek::Signer as _;
    let now = now_epoch();
    let (router, fa, hb, _mb) = founded_router(now);
    let invite = sent_invite(&router, &fa, 1, Some(&hb), now + 100);
    assert_eq!(accept_invite(&router, &fa, &hb, now, Some(&invite)).0, 200);
    let sig = hb
        .member
        .sign(&crate::identity::neighborhood_decline_digest(&fa.member_pk, &hb.member_pk, &invite, now + 1))
        .to_bytes();
    let mut req = bare_request("POST", "/neighborhood/decline");
    req.body = json!({
        "invite_id": invite,
        "neighborhood_founder_pubkey": hex_encode(&fa.member_pk),
        "household_founder_pubkey": hex_encode(&hb.member_pk),
        "declined_at": now + 1, "signature": hex_encode(&sig),
    })
    .to_string()
    .into_bytes();
    let resp = router.handle(&prefixed(req, "/d/hood"));
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["cleaned"], true, "{v}");
    admit_family_b(&router, &fa, &hb, now + 2);
    let hood = hood_store_of(&router);
    let row = hood.lock().unwrap().neighborhood_member_get(&hb.member_pk).unwrap().unwrap();
    assert_eq!(row.status, "pending", "admitting them now does not make them a member");
}

fn neighborhood_of(founder: u8, name: &str) -> crate::neighborhood::tables::NeighborhoodIdentity {
    crate::neighborhood::tables::NeighborhoodIdentity {
        founder_pubkey: [founder; 32],
        name: name.to_string(),
        id: nid(name),
    }
}

#[test]
fn joined_neighborhoods_with_the_same_remote_name_stay_apart() {
    let now = now_epoch();
    let (router, fa, _ma, _hb, _mb) = multi_hood_router();
    let maple = neighborhood_of(1, "Maple");
    let birch = neighborhood_of(2, "Birch");
    // Both call their dataset `hood`, and neither has synced yet.
    let first = router.join_neighborhood(&maple, "hood").ok().unwrap().name;
    let second = router.join_neighborhood(&birch, "hood").ok().unwrap().name;
    assert_eq!(first, "hood");
    assert_eq!(second, birch.shared_dataset_name());
    assert_eq!(router.join_neighborhood(&maple, "hood").ok().unwrap().name, first);
    // This box reads neither: they are other families' neighborhoods.
    for name in [&first, &second] {
        assert!(router.dataset_state(name).unwrap().dataset_light, "{name}");
    }
    // Founding one's own does not land in a joined one.
    let resp = multi_hood_create(&router, &fa, "Own", now);
    assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    let own = v["neighborhood_dataset"].as_str().unwrap().to_string();
    assert!(own != first && own != second);
}

#[test]
fn founding_the_same_neighborhood_again_makes_no_twin() {
    let now = now_epoch();
    let (router, fa, _ma, _hb, _mb) = multi_hood_router();
    let mut answers = Vec::new();
    for (name, at) in [("Maple Clan", now), ("Birch Clan", now), ("Maple Clan", now + 5), ("Birch Clan", now + 5)] {
        let resp = multi_hood_create(&router, &fa, name, at);
        assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["clan_config"]["founded_at"], now, "the first founding stands");
        answers.push(v["neighborhood_dataset"].as_str().unwrap().to_string());
    }
    assert_ne!(answers[0], answers[1]);
    assert_eq!(answers[..2], answers[2..]);
    assert_eq!(router.dataset_names().len(), 2);
    // A name already used here, with another id, is another neighborhood.
    let resp = router.handle(&signed_request_with_body(
        &fa.member, &fa.member_pk, "POST", "/neighborhoods/create", "", now_epoch(),
        &found_body_with_id(&fa, "Birch Clan", &nid("second try"), now + 6),
    ));
    assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert!(!answers.iter().any(|a| v["neighborhood_dataset"] == *a), "{v}");
    assert_eq!(v["clan_config"]["neighborhood_id"], hex_encode(&nid("second try")));
    assert_eq!(router.dataset_names().len(), 3);
}

/// What a founder and a family sign for one neighborhood does nothing in
/// the founder's other one.
#[test]
fn approvals_count_only_in_the_neighborhood_they_were_signed_for() {
    use ed25519_dalek::Signer as _;
    let now = now_epoch();
    let (router, fa, _ma, hb, _mb) = multi_hood_router();
    assert_eq!(multi_hood_found_hood(&router, &fa, "Maple Clan", now).status, 200);
    let resp = multi_hood_create(&router, &fa, "Birch Clan", now);
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    let birch = v["neighborhood_dataset"].as_str().unwrap().to_string();
    let maple = nid("Maple Clan");
    let post = |dataset: &str, path: &str, body: serde_json::Value| {
        let mut req = bare_request("POST", path);
        req.body = body.to_string().into_bytes();
        router.handle(&prefixed(req, &format!("/d/{dataset}"))).status
    };
    let status = |dataset: &str| {
        let state = router.dataset_state(dataset).unwrap();
        let store = state.store.lock().unwrap();
        store.neighborhood_member_get(&hb.member_pk).unwrap().map(|row| row.status)
    };
    let (founder, family) = (hex_encode(&fa.member_pk), hex_encode(&hb.member_pk));
    let family_id = hex_encode(&crate::neighborhood::tables::test_family_id(&hb.member_pk));

    let sig = fa.member.sign(&crate::identity::neighborhood_admit_digest(
        &fa.member_pk, &maple, &hb.member_pk, &crate::neighborhood::tables::test_family_id(&hb.member_pk), now)).to_bytes();
    let admit = json!({
        "neighborhood_founder_pubkey": founder, "household_founder_pubkey": family, "family_id": family_id,
        "admitted_at": now, "admit_signature": hex_encode(&sig),
    });
    assert_eq!(post(&birch, "/neighborhood/admit", admit.clone()), 401);
    assert_eq!(status(&birch), None);
    assert_eq!(post("hood", "/neighborhood/admit", admit), 200);

    // Now admitted to both, by approvals signed for each.
    let sig = fa.member.sign(&crate::identity::neighborhood_admit_digest(
        &fa.member_pk, &nid("Birch Clan"), &hb.member_pk, &crate::neighborhood::tables::test_family_id(&hb.member_pk), now)).to_bytes();
    assert_eq!(post(&birch, "/neighborhood/admit", json!({
        "neighborhood_founder_pubkey": founder, "household_founder_pubkey": family, "family_id": family_id,
        "admitted_at": now, "admit_signature": hex_encode(&sig),
    })), 200);
    let sig = hb.member.sign(&crate::identity::neighborhood_accept_digest(
        &fa.member_pk, &maple, &hb.member_pk, &crate::neighborhood::tables::test_family_id(&hb.member_pk), &test_box(), now + 1)).to_bytes();
    let accept = json!({
        "neighborhood_founder_pubkey": founder, "household_founder_pubkey": family, "family_id": family_id,
        "accepted_at": now + 1, "accept_signature": hex_encode(&sig),
    });
    assert_eq!(post(&birch, "/neighborhood/accept", accept.clone()), 401);
    assert_eq!(status(&birch).as_deref(), Some("pending"));
    assert_eq!(post("hood", "/neighborhood/accept", accept), 200);
    let sig = hb.member.sign(&crate::identity::neighborhood_accept_digest(
        &fa.member_pk, &nid("Birch Clan"), &hb.member_pk, &crate::neighborhood::tables::test_family_id(&hb.member_pk), &test_box(), now + 1)).to_bytes();
    assert_eq!(post(&birch, "/neighborhood/accept", json!({
        "neighborhood_founder_pubkey": founder, "household_founder_pubkey": family, "family_id": family_id,
        "accepted_at": now + 1, "accept_signature": hex_encode(&sig),
    })), 200);
    assert_eq!((status("hood").as_deref(), status(&birch).as_deref()), (Some("active"), Some("active")));

    let end = |signature: [u8; 64]| json!({
        "neighborhood_founder_pubkey": founder, "household_founder_pubkey": family,
        "removed_at": now + 2, "signature": hex_encode(&signature),
    });
    let withdraw = end(hb.member.sign(&crate::identity::neighborhood_withdraw_digest(
        &fa.member_pk, &maple, &hb.member_pk, now + 2)).to_bytes());
    let remove = end(fa.member.sign(&crate::identity::neighborhood_remove_digest(
        &fa.member_pk, &maple, &hb.member_pk, now + 2)).to_bytes());
    assert_eq!(post(&birch, "/neighborhood/withdraw", withdraw), 401);
    assert_eq!(post(&birch, "/neighborhood/remove", remove.clone()), 401);
    assert_eq!(status(&birch).as_deref(), Some("active"));
    assert_eq!(post("hood", "/neighborhood/remove", remove), 200);
    assert_eq!((status("hood").as_deref(), status(&birch).as_deref()), (Some("removed"), Some("active")));
}

#[test]
fn a_neighborhood_answers_to_the_name_its_boxes_share() {
    let now = now_epoch();
    let (router, fa, _ma, _hb, _mb) = multi_hood_router();
    assert_eq!(multi_hood_found_hood(&router, &fa, "Maple Clan", now).status, 200);
    let shared = {
        let hood = router.dataset_state("hood").unwrap();
        let store = hood.store.lock().unwrap();
        let prefix = crate::sync::dataset_sync_prefix(&store, "hood").unwrap();
        prefix.strip_prefix("/d/").unwrap().to_string()
    };
    assert_ne!(shared, "hood");
    assert_eq!(multi_hood_clan(&router, &shared, &fa).status, 200);
    assert_eq!(multi_hood_clan(&router, "hood-000000000000", &fa).status, 404);
}

#[test]
fn a_refused_join_leaves_the_box_as_it_was() {
    let now = now_epoch();
    let (router, fa, _ma, _hb, _mb) = multi_hood_router();
    let claimed = router.join_neighborhood(&neighborhood_of(1, "Maple"), "hood").ok().unwrap();
    let created = router.join_neighborhood(&neighborhood_of(2, "Birch"), "hood").ok().unwrap();
    router.undo_join(&created);
    router.undo_join(&claimed);
    assert_eq!(router.dataset_names(), vec!["hood".to_string()]);
    assert_eq!(multi_hood_found_hood(&router, &fa, "Own", now).status, 200);
}

#[test]
fn every_neighborhood_syncs_from_the_moment_it_exists() {
    let now = now_epoch();
    let (router, fa, _ma, _hb, _mb) = multi_hood_router();
    let started = Arc::new(Mutex::new(Vec::<(String, ApiState)>::new()));
    let seen = started.clone();
    router.start_dataset_sync(Arc::new(move |name, state| seen.lock().unwrap().push((name, state))));
    let names = || started.lock().unwrap().iter().map(|(n, _)| n.clone()).collect::<Vec<_>>();
    assert_eq!(names(), ["hood"]);
    assert_eq!(multi_hood_found_hood(&router, &fa, "Maple Clan", now).status, 200);
    assert_eq!(multi_hood_create(&router, &fa, "Birch Clan", now + 1).status, 200);
    assert_eq!(names().len(), 2, "started with no restart");
    let joined = router.join_neighborhood(&neighborhood_of(3, "Cedar"), "hood").ok().unwrap();
    assert_eq!(names()[2], joined.name);
    router.undo_join(&joined);
    assert!(started.lock().unwrap()[2].1.is_retired(), "its loop ends");
    let state = &started.lock().unwrap()[0].1;
    // Starting asked for a round a few seconds on; a slow run may be past it.
    state.request_sync(3600);
    assert!(!state.take_due_sync(), "not before it is due");
    state.request_sync(0);
    assert!(state.take_due_sync());
    assert!(!state.take_due_sync(), "once per request");
}

#[test]
fn multiple_neighborhoods_file_backed_restart_restores_both() {
    let now = now_epoch();
    let base = std::env::temp_dir().join(format!(
        "tinyweb-multineighborhood-{}-{}", std::process::id(), now
    ));
    let _ = std::fs::remove_dir_all(&base);
    let datasets_root = base.join("state/datasets");
    let manifest = base.join("state/neighborhood_datasets.json");
    std::fs::create_dir_all(&datasets_root).unwrap();
    let file_store = |name: &str| {
        let root = datasets_root.join(name);
        std::fs::create_dir_all(root.join("storage")).unwrap();
        std::fs::create_dir_all(root.join("blobs")).unwrap();
        let store = Store::open(&root.join("storage/tinyweb.db")).unwrap();
        store.init_schema().unwrap();
        Arc::new(Mutex::new(store))
    };
    let recovery_pk = SigningKey::from_bytes(&[99u8; 32]).verifying_key().to_bytes();
    let fa = make_identity(31, 32, "phone", now);
    let ma = make_identity(33, 34, "phone", now);
    let build_router = |fa: &TestIdentity, ma: &TestIdentity| {
        let primary = empty_state();
        seed_founder(&primary, fa, &recovery_pk, now);
        {
            let store = primary.store.lock().unwrap();
            store
                .user_register_with_role(&ma.member_pk, "Member", crate::family::tables::HouseholdMemberRole::User)
                .unwrap();
        }
        let primary_store = primary.store.clone();
        // Structural hood reopened from its file store.
        let hood = ApiState::new(file_store("hood"), GossipValidationConfig {
            max_clock_skew_seconds: 300,
            message_ttl_seconds: 30 * 24 * 60 * 60,
            max_payload_bytes: 1024 * 1024,
        })
        .with_neighborhood(true)
        .with_node_signing_key(Some(test_box_key()))
        .with_home_carry(Some(primary_store.clone()), None);
        let mut router = DatasetRouter::new(primary)
            .with_dataset("hood", hood)
            .with_neighborhood_storage(datasets_root.clone(), manifest.clone());
        // Restart path: manifest + directory scan restore the
        // created datasets, exactly as run() merges them.
        let mut created = crate::load_created_neighborhood_datasets(&manifest);
        for name in crate::discover_neighborhood_dataset_dirs(&datasets_root) {
            if !created.contains(&name) {
                created.push(name);
            }
        }
        let mut cfg = crate::NodeConfig::default();
        crate::merge_created_neighborhood_datasets(&mut cfg, &created);
        for name in cfg.datasets.iter().filter(|n| n.as_str() != "hood") {
            let state = ApiState::new(file_store(name), GossipValidationConfig {
                max_clock_skew_seconds: 300,
                message_ttl_seconds: 30 * 24 * 60 * 60,
                max_payload_bytes: 1024 * 1024,
            })
            .with_neighborhood(true)
        .with_node_signing_key(Some(test_box_key()))
            .with_home_carry(Some(primary_store.clone()), None);
            router = router.with_dataset(name.clone(), state);
        }
        router
    };
    let router = build_router(&fa, &ma);
    let resp = multi_hood_found_hood(&router, &fa, "Maple Clan", now);
    assert_eq!(resp.status, 200, "found: {}", String::from_utf8_lossy(&resp.body));
    let resp = multi_hood_create(&router, &fa, "Birch Clan", now + 100);
    assert_eq!(resp.status, 200, "create: {}", String::from_utf8_lossy(&resp.body));
    let created: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    let second = created["neighborhood_dataset"].as_str().unwrap().to_string();
    assert!(crate::load_created_neighborhood_datasets(&manifest).contains(&second),
        "manifest must record the created dataset");
    drop(router);
    // Restart: a fresh router over the same state dir serves both.
    let router2 = build_router(&fa, &ma);
    assert!(router2.has_dataset("hood") && router2.has_dataset(&second));
    for (dataset, name) in [("hood", "Maple Clan"), (second.as_str(), "Birch Clan")] {
        let resp = multi_hood_clan(&router2, dataset, &fa);
        assert_eq!(resp.status, 200, "restarted clan {dataset}: {}", String::from_utf8_lossy(&resp.body));
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["clan_config"]["neighborhood_name"], name);
    }
    let _ = std::fs::remove_dir_all(&base);
}

/// What `/family/neighborhoods` answers `who`: name and status of each.
fn family_neighborhoods(router: &DatasetRouter, family: &str, who: &TestIdentity) -> Vec<(String, String)> {
    let request = signed_request(&who.member, &who.member_pk, "GET", "/family/neighborhoods", "", now_epoch());
    let resp = router.handle(&prefixed(request, family));
    assert_eq!(resp.status, 200, "family neighborhoods: {}", String::from_utf8_lossy(&resp.body));
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    let text = |row: &serde_json::Value, key: &str| row[key].as_str().unwrap().to_string();
    v["neighborhoods"].as_array().unwrap().iter().map(|n| {
        assert!(router.has_dataset(&text(n, "dataset")), "a phone opens it by this name: {n}");
        (text(n, "name"), text(n, "status"))
    }).collect()
}

/// William, Dec 22, 2026: the founder made a neighborhood and the other
/// person in the family could not see it.
#[test]
fn everyone_in_the_family_sees_the_neighborhoods_its_founder_joins_and_leaves() {
    use ed25519_dalek::Signer as _;
    let now = now_epoch();
    let (router, founder, member, stranger, helper) = multi_hood_router();
    {
        let store = router.primary().store.lock().unwrap();
        store.device_add(&member.cert, now).unwrap();
        store.user_register_with_role(&helper.member_pk, "Helper", crate::family::tables::HouseholdMemberRole::User).unwrap();
        store.member_membership_kind_set(&helper.member_pk, crate::family::tables::MembershipKind::Helper, now).unwrap();
        store.device_add(&helper.cert, now).unwrap();
    }
    assert!(family_neighborhoods(&router, "", &member).is_empty(), "the empty built-in one is nobody's");

    for (at, name) in [(now, "Maple Clan"), (now + 1, "Birch Clan")] {
        let resp = multi_hood_create(&router, &founder, name, at);
        assert_eq!(resp.status, 200, "create: {}", String::from_utf8_lossy(&resp.body));
    }
    let both: Vec<_> = ["Maple Clan", "Birch Clan"].map(|n| (n.to_string(), "active".to_string())).into();
    assert_eq!(family_neighborhoods(&router, "", &founder), both);
    assert_eq!(family_neighborhoods(&router, "", &member), both);
    // Listed is the same as let in.
    assert_eq!(multi_hood_clan(&router, "hood", &member).status, 200);
    assert!(family_neighborhoods(&router, "", &helper).is_empty(), "helpers do not live here");
    let ask = signed_request(&stranger.member, &stranger.member_pk, "GET", "/family/neighborhoods", "", now_epoch());
    assert_eq!(router.handle(&ask).status, 401);
    let ask = signed_request(&member.member, &member.member_pk, "GET", "/family/neighborhoods", "", now_epoch());
    assert_eq!(router.handle(&prefixed(ask, "/d/hood")).status, 404, "a family's question, not a neighborhood's");

    let left_at = now_epoch();
    let sig = founder.member.sign(&crate::identity::neighborhood_withdraw_digest(
        &founder.member_pk, &nid("Maple Clan"), &founder.member_pk, left_at)).to_bytes();
    let mut req = bare_request("POST", "/neighborhood/withdraw");
    req.body = json!({
        "neighborhood_founder_pubkey": hex_encode(&founder.member_pk),
        "household_founder_pubkey": hex_encode(&founder.member_pk),
        "removed_at": left_at, "signature": hex_encode(&sig),
    }).to_string().into_bytes();
    let resp = router.handle(&prefixed(req, "/d/hood"));
    assert_eq!(resp.status, 200, "withdraw: {}", String::from_utf8_lossy(&resp.body));
    for who in [&founder, &member] {
        assert_eq!(family_neighborhoods(&router, "", who), both[1..]);
    }
    let kept = router.primary().store.lock().unwrap().family_neighborhoods_list().unwrap();
    assert_eq!(kept.iter().map(|n| n.name.as_str()).collect::<Vec<_>>(), ["Birch Clan"]);
}

/// William, Dec 22, 2026: a neighborhood keeps a reference to each family
/// and asks the family's box about its people; it is never told of changes.
#[test]
fn a_familys_box_says_who_lives_there_now_to_its_neighborhoods_boxes_only() {
    use crate::family::tables::{HouseholdMemberRole, MembershipKind};
    let now = now_epoch();
    let (router, founder, member, hosted_founder, helper) = multi_hood_router();
    let neighbor = make_identity(71, 72, "phone", now);
    let hosted = empty_state();
    seed_founder(&hosted, &hosted_founder, &[99u8; 32], now);
    let router = router.with_dataset("parents", hosted.clone());
    let home = router.primary().store.clone();
    {
        let store = home.lock().unwrap();
        store.device_add(&member.cert, now).unwrap();
        store.user_register_with_role(&helper.member_pk, "Helper", HouseholdMemberRole::User).unwrap();
        store.member_membership_kind_set(&helper.member_pk, MembershipKind::Helper, now).unwrap();
        store.device_add(&helper.cert, now).unwrap();
    }
    assert_eq!(multi_hood_create(&router, &founder, "Maple Clan", now).status, 200);
    let hood = router.dataset_state("hood").unwrap();
    let asker = SigningKey::from_bytes(&[0xA7; 32]);
    let asked = std::cell::Cell::new(0);
    let ask = |node: &SigningKey, prefix: &str, family: &TestIdentity| {
        asked.set(asked.get() + 1);
        let path = format!("/neighborhood/family?household_founder_pubkey={}&nonce={}", hex_encode(&family.member_pk), asked.get());
        router.handle(&prefixed(signed_node_request(node, "GET", &path, Vec::new()), prefix))
    };
    let people = |family: &TestIdentity| -> Vec<(String, String, usize)> {
        let resp = ask(&asker, "/d/hood", family);
        assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
        let body: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        let mut rows: Vec<_> = body["people"].as_array().unwrap().iter().map(|p| (
            p["member_pubkey"].as_str().unwrap().to_string(),
            p["role"].as_str().unwrap().to_string(),
            p["devices"].as_array().unwrap().len(),
        )).collect();
        rows.sort_by(|a, b| a.1.cmp(&b.1));
        rows
    };
    let who = |id: &TestIdentity, role: &str, devices: usize| (hex_encode(&id.member_pk), role.to_string(), devices);

    assert_eq!(ask(&asker, "/d/hood", &founder).status, 401, "a box nobody knows");
    hood.store.lock().unwrap().node_trust_add(&asker.verifying_key().to_bytes(), Some("asker"), "pairing").unwrap();
    assert_eq!(ask(&asker, "/d/hood", &founder).status, 401, "paired, but no family of the neighborhood lives on it");
    admit_family_b(&router, &founder, &neighbor, now);
    assert_eq!(ask(&asker, "/d/hood", &founder).status, 401, "admitted, but not joined");
    assert_eq!(accept_through_box(&router, &founder, &neighbor, now, &asker, &asker).status, 200);

    assert_eq!(people(&founder), [who(&founder, "founder", 1), who(&member, "user", 1)], "no helper");
    // A change at home needs no telling.
    home.lock().unwrap().member_role_set(&member.member_pk, HouseholdMemberRole::SuperUser, None, now + 1).unwrap();
    assert_eq!(people(&founder), [who(&founder, "founder", 1), who(&member, "super_user", 1)]);
    home.lock().unwrap().device_revoke(&member.member_pk, &member.device_pk, now + 2).unwrap();
    assert_eq!(people(&founder), [who(&founder, "founder", 1), who(&member, "super_user", 0)]);
    home.lock().unwrap().member_remove(&member.member_pk, &founder.member_pk, now + 3).unwrap();
    assert_eq!(people(&founder), [who(&founder, "founder", 1)]);

    // A family beside the box's main one is asked the same way, once it is in.
    assert_eq!(ask(&asker, "/d/hood", &hosted_founder).status, 404);
    let maple = hood.store.lock().unwrap().neighborhood_identity().unwrap().unwrap();
    hosted.store.lock().unwrap().family_neighborhood_add(&maple, now).unwrap();
    assert_eq!(people(&hosted_founder), [who(&hosted_founder, "founder", 1)]);
    // Another neighborhood of the same name is another neighborhood.
    let other = crate::neighborhood::tables::NeighborhoodIdentity { id: nid("other"), ..maple.clone() };
    hosted.store.lock().unwrap().family_neighborhood_add(&other, now).unwrap();
    hosted.store.lock().unwrap().family_neighborhood_remove(&maple).unwrap();
    assert_eq!(ask(&asker, "/d/hood", &hosted_founder).status, 404, "it left");

    // Not a person's question, not a family's route, and never empty by mistake.
    let person = signed_request(&founder.member, &founder.member_pk, "GET", "/neighborhood/family",
        &format!("household_founder_pubkey={}", hex_encode(&founder.member_pk)), now_epoch());
    assert_eq!(router.handle(&prefixed(person, "/d/hood")).status, 401);
    assert_eq!(ask(&asker, "", &founder).status, 404);
    home.lock().unwrap().connection().execute_batch("ALTER TABLE devices RENAME TO devices_gone;").unwrap();
    assert_eq!(ask(&asker, "/d/hood", &founder).status, 500);
}

/// One family's box, served over HTTPS at an address of its own.
struct StreetBox {
    address: String,
    port: u16,
    key: SigningKey,
    founder: TestIdentity,
    router: DatasetRouter,
    pin: String,
    dir: std::path::PathBuf,
    _server: ApiServer,
}

impl StreetBox {
    /// `n` tells the boxes of one test apart. Not yet in a neighborhood.
    fn open(tag: &str, n: u8, now: u64, wake_url: Option<&str>) -> Self {
        // Held from the start: no other socket can take the port first.
        let listener = TcpListener::bind("0.0.0.0:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let dir = std::env::temp_dir().join(format!("tinyweb-street-{tag}-{n}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let tls = crate::tls::ensure_node_tls_identity(&dir).unwrap();
        // A box key of this test's own. Boxes talk to each other in the
        // background (asking families, passing on news), and a box of a test
        // that has finished can still be sending to a port that a later
        // test's box now holds. With the same key in every test that box
        // would take it as one of its own neighbors.
        let key = SigningKey::from_bytes(&Sha256::digest(format!("street-box {tag} {n}")).into());
        let founder = make_identity(100 + n, 150 + n, "phone", now);
        let address = format!("127.0.0.{}", 10 + n);
        let state = || {
            empty_state()
                .with_tls_cert_sha256(Some(tls.cert_sha256.clone()))
                .with_node_identity(address.clone(), port, 9000, Some(key.verifying_key().to_bytes()))
                .with_node_signing_key(Some(key.clone()))
                .with_wake_service(wake_url.map(|url| Arc::new(crate::push::WakeService::new(url, "test-wake-secret"))))
        };
        let home = state();
        seed_founder(&home, &founder, &[99u8; 32], now);
        let hood = state().with_neighborhood(true).with_home_carry(Some(home.store.clone()), None);
        let router = DatasetRouter::new(home).with_dataset("hood", hood);
        let server = ApiServer::start_on_listener(listener, router.clone(), tls.server_config()).unwrap();
        StreetBox { address, port, key, founder, router, pin: tls.cert_sha256.clone(), dir, _server: server }
    }

    fn node(&self) -> [u8; 32] {
        self.key.verifying_key().to_bytes()
    }

    fn hood(&self) -> ApiState {
        self.router.dataset_state("hood").unwrap()
    }

    fn at(&self) -> crate::boxpairing::tables::FamilyBox {
        crate::boxpairing::tables::FamilyBox {
            node_pubkey: self.node(),
            address: self.address.clone(),
            api_port: self.port,
            tls_cert_sha256: Some(self.pin.clone()),
        }
    }

    /// Join `founding`'s neighborhood, "Maple Clan", as accepting does.
    fn join(&self, founding: &StreetBox, now: u64) {
        use ed25519_dalek::Signer as _;
        let maple = founding.hood().store.lock().unwrap().neighborhood_identity().unwrap().unwrap();
        admit_family_b(&founding.router, &founding.founder, &self.founder, now);
        let signature = self.founder.member.sign(&crate::identity::neighborhood_accept_digest(
            &founding.founder.member_pk, &nid("Maple Clan"), &self.founder.member_pk, &crate::neighborhood::tables::test_family_id(&self.founder.member_pk), &self.node(), now)).to_bytes();
        let hood = self.hood();
        let record = {
            let store = hood.store.lock().unwrap();
            store.neighborhood_join_set(&maple, now).unwrap();
            store.box_pair_for_family(&founding.founder.member_pk, &founding.at(), now).unwrap();
            crate::neighborhood::boxes::keep_own_box(&hood, &store, None).unwrap().unwrap()
        };
        let body = json!({
            "neighborhood_founder_pubkey": hex_encode(&founding.founder.member_pk),
            "household_founder_pubkey": hex_encode(&self.founder.member_pk), "family_id": hex_encode(&crate::neighborhood::tables::test_family_id(&self.founder.member_pk)),
            "accepted_at": now,
            "accept_signature": hex_encode(&signature),
            "box": record.to_json(),
        }).to_string().into_bytes();
        let resp = founding.router.handle(&prefixed(signed_node_request(&self.key, "POST", "/neighborhood/accept", body), "/d/hood"));
        assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
        self.router.primary().store.lock().unwrap().family_neighborhood_add(&maple, now).unwrap();
        self.sync_from(founding);
    }

    /// The part of a sync round that carries the neighborhood's records.
    fn sync_from(&self, other: &StreetBox) {
        let snapshot = {
            let hood = other.hood();
            let store = hood.store.lock().unwrap();
            crate::sync::roster_snapshot_response_json(&store, &other.node(), &other.key, now_epoch()).unwrap()
        };
        let hood = self.hood();
        let store = hood.store.lock().unwrap();
        crate::sync::apply_peer_roster_snapshot(&store, &snapshot).unwrap();
    }

    fn knows(&self, other: &StreetBox) -> Option<String> {
        let record = self.hood().store.lock().unwrap().neighborhood_box_get(&other.node()).unwrap();
        record.map(|r| r.at.address)
    }

    fn ask(&self, other: &StreetBox) -> Result<Vec<([u8; 32], &'static str)>, String> {
        let hood = self.hood();
        let said = crate::neighborhood::boxes::ask_family(&hood.store, &(self.node(), self.key.clone()), &other.founder.member_pk)?;
        Ok(said.people.iter().map(|p| (p.member_pubkey, p.role.as_str())).collect())
    }

    /// This box now answers at another address, as after a new setting
    /// and a restart.
    fn moved_to(&mut self, address: &str) {
        let hood = self.hood();
        let hood = hood.clone().with_node_identity(address.to_string(), self.port, 9000, hood.node_pubkey);
        self.router.unregister_dataset("hood");
        assert!(self.router.register_dataset("hood", hood));
        self.address = address.to_string();
    }
}

impl Drop for StreetBox {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// `a` founded "Maple Clan"; `b` and `c` joined it and have heard of each
/// other only through `a`.
fn street(tag: &str, now: u64) -> (StreetBox, StreetBox, StreetBox) {
    street_waking(tag, now, None)
}

fn street_waking(tag: &str, now: u64, wake_url: Option<&str>) -> (StreetBox, StreetBox, StreetBox) {
    let open = |n| StreetBox::open(tag, n, now, wake_url);
    let (a, b, c) = (open(1), open(2), open(3));
    let found = signed_request_with_body(
        &a.founder.member, &a.founder.member_pk, "POST", "/neighborhoods/create", "", now_epoch(),
        &street_found_body(&a, now),
    );
    let resp = a.router.handle(&found);
    assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
    b.join(&a, now);
    c.join(&a, now);
    b.sync_from(&a);
    (a, b, c)
}

fn street_found_body(a: &StreetBox, now: u64) -> Vec<u8> {
    use ed25519_dalek::Signer as _;
    let mut body: serde_json::Value =
        serde_json::from_slice(&multi_hood_found_body(&a.founder, "Maple Clan", now)).unwrap();
    let accept = a.founder.member.sign(&crate::identity::neighborhood_accept_digest(
        &a.founder.member_pk, &nid("Maple Clan"), &a.founder.member_pk, &crate::neighborhood::tables::test_family_id(&a.founder.member_pk), &a.node(), now)).to_bytes();
    body["accept_signature"] = json!(hex_encode(&accept));
    body.to_string().into_bytes()
}

fn remove_family(a: &StreetBox, gone: &StreetBox, at: u64) {
    use ed25519_dalek::Signer as _;
    let sig = a.founder.member.sign(&crate::identity::neighborhood_remove_digest(
        &a.founder.member_pk, &nid("Maple Clan"), &gone.founder.member_pk, at)).to_bytes();
    let mut req = bare_request("POST", "/neighborhood/remove");
    req.body = json!({
        "neighborhood_founder_pubkey": hex_encode(&a.founder.member_pk),
        "household_founder_pubkey": hex_encode(&gone.founder.member_pk),
        "removed_at": at, "signature": hex_encode(&sig),
    }).to_string().into_bytes();
    let resp = a.router.handle(&prefixed(req, "/d/hood"));
    assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
}

/// William, Dec 22, 2026: the neighborhood knows each family's box, and
/// the boxes ask each other directly, once each has proven it is in the
/// same neighborhood.
#[test]
fn boxes_of_a_neighborhood_ask_each_other_directly_until_a_family_is_removed() {
    let now = now_epoch();
    let (a, b, c) = street("ask", now);
    // Neither was ever paired with the other.
    assert!(!b.hood().store.lock().unwrap().node_trust_is_pairing_trusted(&c.node()).unwrap());
    let founder_of = |x: &StreetBox| vec![(x.founder.member_pk, "founder")];
    for (asker, asked) in [(&b, &c), (&c, &b), (&b, &a), (&a, &c)] {
        assert_eq!(asker.ask(asked).unwrap(), founder_of(asked));
    }
    // Someone moves in at C; nobody is told, and B's next question knows.
    let child = make_identity(201, 202, "phone", now);
    c.router.primary().store.lock().unwrap()
        .user_register_with_role(&child.member_pk, "Child", crate::family::tables::HouseholdMemberRole::User).unwrap();
    assert_eq!(b.ask(&c).unwrap().len(), 2);
    let snapshot = {
        let hood = b.hood();
        let store = hood.store.lock().unwrap();
        crate::sync::roster_body_json(&store, &b.node(), now).unwrap().to_string()
    };
    assert!(!snapshot.contains(&hex_encode(&child.member_pk)), "the answer is not kept");

    // C's box is told and lets go of the neighborhood; one that did not
    // would still hold this.
    let kept = c.hood();
    remove_family(&a, &c, now + 1);
    b.sync_from(&a);
    assert_eq!(b.knows(&c), None);
    assert!(b.ask(&c).is_err());
    let refused = crate::neighborhood::boxes::ask_family(&kept.store, &(c.node(), c.key.clone()), &b.founder.member_pk).unwrap_err();
    assert!(refused.contains("401"), "{refused}");
    assert_eq!(b.ask(&a).unwrap(), founder_of(&a), "the others go on");
}

/// William, Dec 22, 2026: the neighborhood holds a reference to the family
/// and looks its people up there. A family changes at home, on its own
/// box, and is never asked to tell anyone.
#[test]
fn a_family_changes_at_home_and_every_box_of_the_neighborhood_knows() {
    use crate::family::tables::HouseholdMemberRole::{SuperUser, User};
    let now = now_epoch();
    let (a, b, c) = street("people", now);
    let get = |at: &StreetBox, who: &TestIdentity, path: &str| {
        let request = signed_request(&who.member, &who.member_pk, "GET", path, "", now_epoch());
        at.router.handle(&prefixed(from_phone(request, &who.member_pk, &who.device, "/d/hood"), "/d/hood"))
    };
    let status = |at: &StreetBox, who: &TestIdentity| get(at, who, "/neighborhood/clan").status;
    // Answers count for a few seconds; this is after that.
    let later = |seconds: u64| {
        for at in [&a, &b] {
            at.hood().store.lock().unwrap().answers_age(std::time::Duration::from_secs(seconds));
        }
    };
    let on_the_board = |who: &TestIdentity| {
        let resp = get(&a, &a.founder, "/groups");
        assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
        let groups: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        let board = groups["groups"].as_array().unwrap().iter().find(|g| g["bulletin"] == json!(true)).unwrap().clone();
        member_set(&board).contains(&hex_encode(&who.member_pk))
    };
    let home = c.router.primary().store.clone();
    let child = make_identity(201, 202, "phone", now);
    assert_eq!([status(&a, &child), status(&b, &child)], [401, 401]);
    assert!(!on_the_board(&child));

    {
        let home = home.lock().unwrap();
        home.user_register_with_role(&child.member_pk, "Child", User).unwrap();
        home.device_add(&child.cert, now).unwrap();
    }
    later(11);
    assert_eq!([status(&a, &child), status(&b, &child)], [200, 200], "moved in");
    assert!(on_the_board(&child));
    let role = |at: &StreetBox| at.hood().store.lock().unwrap().membership().role(&child.member_pk).unwrap();
    assert_eq!(role(&b), Some(User));
    assert!(b.hood().store.lock().unwrap().device_is_trusted(&child.member_pk, &child.device_pk, now).unwrap());

    {
        let home = home.lock().unwrap();
        home.member_role_set(&child.member_pk, SuperUser, None, now).unwrap();
        home.device_revoke(&child.member_pk, &child.device_pk, now).unwrap();
    }
    later(11);
    assert_eq!(status(&b, &child), 401, "that phone is out of the neighborhood too");
    assert_eq!(role(&b), Some(SuperUser), "made a parent");
    assert!(!b.hood().store.lock().unwrap().device_is_trusted(&child.member_pk, &child.device_pk, now).unwrap(), "a lost phone");
    let child = make_identity(201, 207, "new phone", now);
    home.lock().unwrap().device_add(&child.cert, now).unwrap();
    later(11);
    assert_eq!([status(&a, &child), status(&b, &child)], [200, 200], "the same person on a new phone");

    // The family's box is off. For a minute its last word stands; after
    // that nobody can say, which is not the same as no.
    let (gone_home, stranger) = (make_identity(203, 204, "phone", now), make_identity(205, 206, "phone", now));
    home.lock().unwrap().user_register_with_role(&gone_home.member_pk, "Later", User).unwrap();
    let c_founder = make_identity(103, 153, "phone", now);
    drop(c);
    later(11);
    assert_eq!([status(&a, &child), status(&b, &child)], [200, 200]);
    later(61);
    for at in [&a, &b] {
        assert_eq!([status(at, &child), status(at, &gone_home), status(at, &stranger)], [503; 3]);
        assert_eq!([status(at, &a.founder), status(at, &b.founder)], [200, 200], "the others go on");
        assert_eq!(status(at, &c_founder), 200, "the reference names them");
    }
    assert!(on_the_board(&child), "their box is off; they have not left");

    // Nothing about anyone was written down.
    for at in [&a, &b] {
        let hood = at.hood();
        let store = hood.store.lock().unwrap();
        for table in ["users", "devices"] {
            let kept: i64 = store.connection().query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0)).unwrap();
            assert_eq!(kept, 0, "{table}");
        }
    }
}

/// What a family and its people are called is the family's to say, and
/// written down nowhere else.
#[test]
fn a_new_name_at_home_is_the_name_in_the_neighborhood() {
    use crate::family::tables::HouseholdMemberRole::User;
    let now = now_epoch();
    let (a, b, c) = street("names", now);
    let get = |at: &StreetBox, who: &TestIdentity, path: &str| -> serde_json::Value {
        let request = signed_request(&who.member, &who.member_pk, "GET", path, "", now_epoch());
        let resp = at.router.handle(&prefixed(request, "/d/hood"));
        assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
        serde_json::from_slice(&resp.body).unwrap()
    };
    let c_founder = make_identity(103, 153, "phone", now);
    let family = |at: &StreetBox| -> String {
        let clan = get(at, &at.founder, "/neighborhood/clan");
        let row = clan["members"].as_array().unwrap().iter()
            .find(|m| m["household_founder_pubkey"] == json!(hex_encode(&c_founder.member_pk))).unwrap().clone();
        row["household_name"].as_str().unwrap().to_string()
    };
    let child = make_identity(201, 202, "phone", now);
    let person = |at: &StreetBox| -> Option<String> {
        let users = get(at, &at.founder, "/users");
        users["users"].as_array().unwrap().iter()
            .find(|u| u["pubkey"] == json!(hex_encode(&child.member_pk)))
            .map(|u| u["username"].as_str().unwrap().to_string())
    };
    let later = |seconds: u64| {
        for at in [&a, &b] {
            at.hood().store.lock().unwrap().answers_age(std::time::Duration::from_secs(seconds));
        }
    };
    let home = c.router.primary().store.clone();
    {
        let home = home.lock().unwrap();
        home.household_set_name("The Quillfeathers", &c_founder.member_pk, now).unwrap();
        home.user_register_with_role(&child.member_pk, "Zebedee", User).unwrap();
    }
    later(11);
    for at in [&a, &b, &c] {
        assert_eq!((family(at).as_str(), person(at).as_deref()), ("The Quillfeathers", Some("Zebedee")));
    }
    {
        let home = home.lock().unwrap();
        home.household_set_name("The Ottermoles", &c_founder.member_pk, now + 1).unwrap();
        home.connection().execute("UPDATE users SET username = 'Zeb' WHERE username = 'Zebedee'", []).unwrap();
    }
    later(11);
    for at in [&a, &b, &c] {
        assert_eq!((family(at).as_str(), person(at).as_deref()), ("The Ottermoles", Some("Zeb")));
    }

    drop(c);
    later(100);
    for at in [&a, &b] {
        assert_eq!((family(at).as_str(), person(at).as_deref()), ("The Ottermoles", Some("Zeb")), "their box is off");
        let hood = at.hood();
        let store = hood.store.lock().unwrap();
        let db = store.connection();
        let tables: Vec<String> = db
            .prepare("SELECT name FROM sqlite_master WHERE type = 'table'").unwrap()
            .query_map([], |r| r.get(0)).unwrap()
            .map(|t| t.unwrap()).collect();
        for table in tables {
            let mut rows = db.prepare(&format!("SELECT * FROM {table}")).unwrap();
            let columns = rows.column_count();
            let mut rows = rows.query([]).unwrap();
            while let Some(row) = rows.next().unwrap() {
                for i in 0..columns {
                    let value = format!("{:?}", row.get_ref(i).unwrap().as_str().unwrap_or_default());
                    for name in ["Quillfeathers", "Ottermoles", "Zeb"] {
                        assert!(!value.contains(name), "{table} keeps {value}");
                    }
                }
            }
        }
    }
}

/// A neighborhood has no phones and no settings. It tells each family's box,
/// which notifies its own people the way they chose at home.
#[test]
fn each_family_notifies_its_own_people_of_what_happens_in_the_neighborhood() {
    use crate::family::tables::HouseholdMemberRole::SuperUser;
    let now = now_epoch();
    let (url, woken) = wake_listener("{\"dead\":false}");
    let boxes = street_waking("notices", now, Some(&url));
    let (a, b, c) = (&boxes.0, &boxes.1, &boxes.2);
    for at in [a, b, c] {
        at.hood().ask_families();
    }
    let member = |id: &TestIdentity| (id.member.clone(), id.member_pk);
    let register = |at: &StreetBox, who: &TestIdentity, token: &str| {
        let (key, pk) = member(who);
        let body = json!({"platform": "fcm", "token": token, "device_pubkey": hex_encode(&who.device_pk)});
        let request = signed_request_with_body(&key, &pk, "POST", "/push/register", "", now_epoch(), body.to_string().as_bytes());
        let resp = at.router.handle(&request);
        assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
        let resp = at.router.handle(&prefixed(request, "/d/hood"));
        assert_eq!(resp.status, 404, "a neighborhood takes no phones");
    };
    register(b, &b.founder, "phone-of-b");
    register(c, &c.founder, "phone-of-c");
    // Someone else at C's, and a helper there, who has no part in the neighborhood.
    let (partner, helper) = (make_identity(211, 212, "phone", now), make_identity(213, 214, "phone", now));
    {
        let home = c.router.primary().store.clone();
        let home = home.lock().unwrap();
        for (who, name) in [(&partner, "Partner"), (&helper, "Helper")] {
            home.user_register_with_role(&who.member_pk, name, SuperUser).unwrap();
            home.push_token_upsert(&who.member_pk, &who.device_pk, "fcm", name, "sandbox", now).unwrap();
        }
        home.member_membership_kind_set(&helper.member_pk, crate::family::tables::MembershipKind::Helper, now).unwrap();
    }
    let next = || -> Option<String> {
        let wake = woken.recv_timeout(std::time::Duration::from_secs(3)).ok()?;
        Some(wake.body["token"].as_str().unwrap().to_string())
    };
    let quiet = || assert!(woken.recv_timeout(std::time::Duration::from_millis(400)).is_err());

    // A writes to C and to C's partner, on A's box. Only C's box knows their phones.
    use crate::push::Category;
    for at in [a, b, c] {
        at.hood().store.lock().unwrap().answers_age(std::time::Duration::from_secs(11));
        at.hood().ask_families();
    }
    let everyone = [a.founder.member_pk, b.founder.member_pk, c.founder.member_pk, partner.member_pk, helper.member_pk];
    // Two in the same moment are two.
    for _ in 0..2 {
        crate::push::notify(&a.hood(), Category::DirectMessage, &a.founder.member_pk, &[c.founder.member_pk], true);
    }
    assert_eq!([next(), next()].map(|t| t.unwrap()), ["phone-of-c", "phone-of-c"]);
    quiet();
    crate::push::notify(&a.hood(), Category::DirectMessage, &a.founder.member_pk, &everyone, true);
    let mut heard = [next().unwrap(), next().unwrap(), next().unwrap()];
    heard.sort();
    assert_eq!(heard, ["Partner", "phone-of-b", "phone-of-c"], "each once, never a helper or the writer");
    quiet();
    // The neighborhood's own box tells the family that lives on it too.
    crate::push::notify(&c.hood(), Category::DirectMessage, &b.founder.member_pk, &[c.founder.member_pk], true);
    assert_eq!(next().as_deref(), Some("phone-of-c"));

    // What they chose at home counts: C turned these off, the partner muted A.
    {
        let home = c.router.primary().store.clone();
        let home = home.lock().unwrap();
        let mut record = crate::push::tables::NotificationControlRecord {
            member_pubkey: c.founder.member_pk,
            categories: [("direct_message".to_string(), "off".to_string())].into(),
            muted_senders: Vec::new(),
            quiet_start: None,
            quiet_end: None,
            content_preview: false,
            updated_at: now,
            updated_by: None,
        };
        home.notification_control_put(&record).unwrap();
        record.member_pubkey = partner.member_pk;
        record.categories.clear();
        record.muted_senders = vec![a.founder.member_pk];
        home.notification_control_put(&record).unwrap();
    }
    crate::push::notify(&a.hood(), Category::DirectMessage, &a.founder.member_pk, &everyone, true);
    assert_eq!(next().as_deref(), Some("phone-of-b"));
    quiet();

    // An announcement is not urgent in a neighborhood: it waits at home, with the family.
    crate::push::notify(&a.hood(), Category::Announcement, &a.founder.member_pk, &everyone, false);
    let waiting = |at: &StreetBox, who: &TestIdentity| {
        at.router.primary().store.lock().unwrap().notification_digest_pending(&who.member_pk).unwrap().len()
    };
    for _ in 0..60 {
        if waiting(b, &b.founder) == 1 && waiting(c, &partner) == 1 {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert_eq!((waiting(b, &b.founder), waiting(c, &partner), waiting(c, &helper)), (1, 1, 0));
    quiet();
    // B's phone asks B's own box what happened, and where.
    let (notices, _) = {
        let home = b.router.primary().store.clone();
        let home = home.lock().unwrap();
        crate::push::notices_for(&home, &b.founder.member_pk, None, now_epoch()).unwrap()
    };
    let street = b.hood().store.lock().unwrap().neighborhood_identity().unwrap().unwrap().name;
    assert!(!street.is_empty() && notices.iter().all(|n| n.title == street), "{notices:?}");
    let said: Vec<&str> = notices.iter().map(|n| n.text.as_str()).collect();
    assert_eq!(said.last(), Some(&"New announcement from a neighbor"));
    assert!(said[..said.len() - 1].iter().all(|t| *t == "New message from a neighbor"), "{said:?}");

    // Only a box of the neighborhood is listened to, only about a family that
    // lives there, and never about calls.
    let notice = |family: &TestIdentity, category: &str| json!({
        "nonce": crate::neighborhood::boxes::fresh_nonce().unwrap(),
        "household_founder_pubkey": hex_encode(&family.member_pk), "category": category,
        "actor_pubkey": hex_encode(&a.founder.member_pk), "personal": true,
        "people": [hex_encode(&b.founder.member_pk)],
    }).to_string().into_bytes();
    let send = |key: &SigningKey, body: Vec<u8>| {
        b.router.handle(&prefixed(signed_node_request(key, "POST", "/neighborhood/notice", body), "/d/hood")).status
    };
    assert_eq!(send(&SigningKey::from_bytes(&[77; 32]), notice(&b.founder, "direct_message")), 401);
    assert_eq!(send(&a.key, notice(&c.founder, "direct_message")), 404);
    assert_eq!(send(&a.key, notice(&b.founder, "call")), 400);
    assert_eq!(send(&a.key, notice(&b.founder, "frontdoor_join_request")), 400);
    quiet();
    assert_eq!(send(&a.key, notice(&b.founder, "direct_message")), 200);
    assert_eq!(next().as_deref(), Some("phone-of-b"));
    remove_family(a, b, now + 1);
    b.sync_from(a);
    assert_ne!(send(&a.key, notice(&b.founder, "direct_message")), 200, "B left");
    quiet();

    // And no neighborhood holds a phone, a setting or a waiting notice.
    for at in [a, c] {
        let hood = at.hood();
        let store = hood.store.lock().unwrap();
        let kept: i64 = store.connection().query_row(
            "SELECT count(*) FROM sqlite_master WHERE name IN ('push_tokens','notification_controls','notification_digest_queue')",
            [], |r| r.get(0)).unwrap();
        assert_eq!(kept, 0);
    }
}

/// A neighborhood holds families. People and phones are let in, and taken
/// off, by their family.
#[test]
fn a_neighborhood_signs_nobody_up() {
    let hood = empty_state().with_neighborhood(true);
    let founder = group_test_member(&hood, "Founder");
    seed_hood_family(&hood, &founder.member_pk, &founder.member_pk, &[founder.member_pk]);
    for (method, path) in [
        ("POST", "/enroll/begin"),
        ("POST", "/enroll/approve"),
        ("GET", "/enroll/status"),
        ("GET", "/enroll/pending"),
        ("POST", "/enroll/presence-challenge"),
        ("POST", "/family/remove"),
        ("POST", "/devices/revoke"),
    ] {
        assert_ne!(route(path), Route::NotFound, "{path}");
        let request = signed_request_with_body(&founder.signing, &founder.member_pk, method, path, "", now_epoch(), b"{}");
        assert_eq!(handle_request(&hood, &request).status, 404, "{path}");
    }
}

#[test]
fn a_box_that_moves_tells_every_box_of_its_neighborhood() {
    let now = now_epoch();
    let (a, b, mut c) = street("move", now);
    assert_eq!(b.knows(&c).as_deref(), Some("127.0.0.13"));
    c.moved_to("127.0.0.23");
    crate::neighborhood::boxes::tell_neighbors(&c.hood());
    for other in [&a, &b] {
        assert_eq!(other.knows(&c).as_deref(), Some("127.0.0.23"));
        assert_eq!(other.ask(&c).unwrap().len(), 1, "and it is reached there");
    }
    // The founding box syncs with it, so that follows too.
    let peers = a.hood().store.lock().unwrap().gossip_peers_fetch_all().unwrap();
    let mut hosts: Vec<_> = peers.iter().map(|p| p.hostname.as_str()).collect();
    hosts.sort_unstable();
    assert_eq!(hosts, ["127.0.0.12", "127.0.0.23"]);

    // A box that was off when it happened learns it from the founder's.
    let late = StreetBox::open("move", 4, now, None);
    late.join(&a, now + 1);
    assert_eq!(late.knows(&c).as_deref(), Some("127.0.0.23"));
}

/// Will, Dec 25: "build the system that updates immediately when something
/// happens". A person's write on one box tells the other member boxes at once,
/// and they pull from it; nobody else is listened to.
#[test]
fn news_of_a_write_reaches_every_other_member_box_at_once() {
    let now = now_epoch();
    let (a, b, c) = street("news", now);
    let tell = |to: &StreetBox, key: &SigningKey| {
        let body = json!({ "nonce": crate::neighborhood::boxes::fresh_nonce().unwrap() }).to_string().into_bytes();
        to.router.handle(&prefixed(signed_node_request(key, "POST", "/neighborhood/news", body), "/d/hood")).status
    };
    // A stranger, even a paired one, is not listened to.
    let stranger = SigningKey::from_bytes(&[0x98; 32]);
    assert_eq!(tell(&b, &stranger), 401);
    b.hood().store.lock().unwrap().node_trust_add(&stranger.verifying_key().to_bytes(), Some("x"), "pairing").unwrap();
    assert_eq!(tell(&b, &stranger), 401);
    assert!(b.hood().news.take_heard().is_empty());
    // A member's box is, and only in the neighborhood.
    assert_eq!(tell(&b, &a.key), 200);
    assert_eq!(b.hood().news.take_heard().into_iter().collect::<Vec<_>>(), vec![a.node()]);
    let at_home = signed_node_request(&a.key, "POST", "/neighborhood/news", b"{}".to_vec());
    assert_eq!(b.router.handle(&at_home).status, 404, "a family's own dataset is no neighborhood");

    // A person's write on A: B and C hear of it over the wire, without A
    // waiting for them.
    let person = signed_request_with_body(&a.founder.member, &a.founder.member_pk, "POST", "/events", "", now, b"{}");
    let took = Response::json(202, "{}".to_string());
    let started = std::time::Instant::now();
    crate::neighborhood::news::after_request(&a.hood(), &person, &took);
    assert!(started.elapsed() < std::time::Duration::from_millis(500), "the phone's request is not held up");
    let heard = |at: &StreetBox| {
        for _ in 0..100 {
            let got = at.hood().news.take_heard();
            if !got.is_empty() {
                return got.into_iter().collect::<Vec<_>>();
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        Vec::new()
    };
    assert_eq!(heard(&b), vec![a.node()]);
    assert_eq!(heard(&c), vec![a.node()]);
    // A refused write, or a box's own request, is no news.
    crate::neighborhood::news::after_request(&a.hood(), &person, &Response::json_error(403, "no"));
    let synced = signed_node_request(&b.key, "POST", "/sync/pull", b"{}".to_vec());
    crate::neighborhood::news::after_request(&a.hood(), &synced, &took);
    std::thread::sleep(std::time::Duration::from_millis(500));
    assert!(b.hood().news.take_heard().is_empty() && c.hood().news.take_heard().is_empty());
}

/// The ways a box could claim what it was not given.
#[test]
fn a_box_is_believed_only_about_itself_and_only_while_proven() {
    use ed25519_dalek::Signer as _;
    let now = now_epoch();
    let (a, b, c) = street("proof", now);
    let post = |to: &StreetBox, signer: &SigningKey, record: serde_json::Value| {
        let body = json!({ "box": record }).to_string().into_bytes();
        to.router.handle(&prefixed(signed_node_request(signer, "POST", "/neighborhood/box", body), "/d/hood")).status
    };
    let stranger = SigningKey::from_bytes(&[0x99; 32]);
    let move_record = |key: &SigningKey, address: &str, at: u64| box_record(key, address, at).to_json();

    // A stranger; a stranger someone paired; a member speaking for another.
    assert_eq!(post(&b, &stranger, move_record(&stranger, "elsewhere", now + 5)), 401);
    b.hood().store.lock().unwrap().node_trust_add(&stranger.verifying_key().to_bytes(), Some("x"), "pairing").unwrap();
    assert_eq!(post(&b, &stranger, move_record(&stranger, "elsewhere", now + 5)), 401);
    assert_eq!(post(&b, &c.key, move_record(&a.key, "elsewhere", now + 5)), 400);
    let mut altered = move_record(&c.key, "elsewhere", now + 5);
    altered["address"] = json!("somewhere-worse");
    assert_eq!(post(&b, &c.key, altered), 400);
    // An old address does not come back.
    assert_eq!(post(&b, &c.key, move_record(&c.key, "older", now - 50)), 200);
    assert_eq!(b.knows(&c).as_deref(), Some("127.0.0.13"));
    // C cannot take B's place in the founding box's peers.
    assert_eq!(post(&a, &c.key, move_record(&c.key, "127.0.0.12", now + 6)), 200);
    let peers = a.hood().store.lock().unwrap().gossip_peers_fetch_all().unwrap();
    assert!(peers.iter().any(|p| p.hostname == "127.0.0.12" && p.node_pubkey == b.node()));

    // What a member's box could slip into the records it passes on. Each
    // changes C's snapshot, which C signs, on its way to B.
    b.hood().store.lock().unwrap().box_pair_for_family(&c.founder.member_pk, &c.at(), now).unwrap();
    let pass_on = |row: serde_json::Value| {
        let hood = c.hood();
        let mut body = crate::sync::roster_body_json(&hood.store.lock().unwrap(), &c.node(), now).unwrap();
        body["neighborhood_members"] = json!([row]);
        let bytes = serde_json::to_vec(&body).unwrap();
        body["signature"] = json!(hex_encode(&crate::sync::roster_sign(&c.key, &c.node(), now, &bytes)));
        crate::sync::apply_peer_roster_snapshot(&b.hood().store.lock().unwrap(), &body).unwrap();
    };
    let intruder = make_identity(211, 212, "phone", now);
    let node = stranger.verifying_key().to_bytes();
    let row = |approver: &TestIdentity, name: &str, family: &TestIdentity, node: &[u8; 32], admitted: u64, accepted: u64| json!({
        "household_founder_pubkey": hex_encode(&family.member_pk), "family_id": hex_encode(&crate::neighborhood::tables::test_family_id(&family.member_pk)),
        "household_name": "Intruder",
        "neighborhood_founder_pubkey": hex_encode(&approver.member_pk),
        "status": "active",
        "admitted_at": admitted,
        "admit_signature": hex_encode(&approver.member.sign(&crate::identity::neighborhood_admit_digest(
            &approver.member_pk, &nid(name), &family.member_pk, &crate::neighborhood::tables::test_family_id(&family.member_pk), admitted)).to_bytes()),
        "accepted_at": accepted,
        "accept_signature": hex_encode(&family.member.sign(&crate::identity::neighborhood_accept_digest(
            &approver.member_pk, &nid(name), &family.member_pk, &crate::neighborhood::tables::test_family_id(&family.member_pk), node, accepted)).to_bytes()),
        "box_node_pubkey": hex_encode(node),
    });
    let is_member = |node: &[u8; 32]| b.hood().store.lock().unwrap().neighborhood_box_is_member(node).unwrap();
    pass_on(row(&intruder, "Maple Clan", &intruder, &node, now, now));
    assert!(!is_member(&node), "admitted by itself");
    pass_on(row(&a.founder, "Birch Clan", &intruder, &node, now, now));
    assert!(!is_member(&node), "in the same founder's other neighborhood");
    let mut swapped = row(&a.founder, "Maple Clan", &intruder, &c.node(), now, now);
    swapped["box_node_pubkey"] = json!(hex_encode(&node));
    pass_on(swapped);
    assert!(!is_member(&node), "a box its family never named");
    pass_on(row(&a.founder, "Maple Clan", &intruder, &node, now, now));
    assert!(is_member(&node), "the same row with nothing wrong is taken");

    // The family names a new box: the old one is out, and an older copy of
    // the row does not bring it back.
    let new_box = SigningKey::from_bytes(&[0x9A; 32]).verifying_key().to_bytes();
    pass_on(row(&a.founder, "Maple Clan", &intruder, &new_box, now, now + 1));
    pass_on(row(&a.founder, "Maple Clan", &intruder, &node, now, now));
    assert!(is_member(&new_box) && !is_member(&node));

    // Removed, it cannot sign its own way back in.
    let hood = b.hood();
    {
        let store = hood.store.lock().unwrap();
        let mut gone = store.neighborhood_member_get(&intruder.member_pk).unwrap().unwrap();
        gone.status = "removed".to_string();
        gone.removed_at = Some(now + 2);
        store.neighborhood_household_remove_safe(&gone).unwrap();
    }
    pass_on(row(&a.founder, "Maple Clan", &intruder, &new_box, now, now + 3));
    assert!(!is_member(&new_box));
    pass_on(row(&a.founder, "Maple Clan", &intruder, &new_box, now + 4, now + 5));
    assert!(is_member(&new_box), "the founder admitted it again");
}

/// The address another box reached this one at stands until this box is
/// configured with a different one.
#[test]
fn a_box_keeps_the_address_it_was_reached_at_until_it_is_set_differently() {
    use crate::neighborhood::boxes::keep_own_box;
    let at = |state: &ApiState, reached: Option<(&str, u16)>| {
        let store = state.store.lock().unwrap();
        let record = keep_own_box(state, &store, reached.map(|(h, p)| (h.to_string(), p))).unwrap();
        record.map(|r| {
            assert!(r.signature_valid());
            (r.at.address, r.at.api_port, r.at.tls_cert_sha256.is_some(), r.updated_at)
        })
    };
    let pinned = |state: ApiState, address: &str| {
        state.with_node_identity(address.to_string(), 8000, 9000, None).with_tls_cert_sha256(Some("cd".repeat(32)))
    };
    let state = empty_state().with_neighborhood(true);
    assert_eq!(at(&state, None), None, "nothing to say yet");
    let state = pinned(state, "home-box");
    let first = at(&state, None).unwrap();
    assert_eq!((first.0.as_str(), first.1, first.2), ("home-box", 8000, true));
    let public = at(&state, Some(("box.example.com", 443))).unwrap();
    assert_eq!((public.0.as_str(), public.1, public.2), ("box.example.com", 443, false), "a proxy has its own certificate");
    assert!(public.3 > first.3, "newer than the last, even in the same second");
    assert_eq!(at(&state, None).unwrap(), public);
    let state = pinned(state, "new-home");
    assert_eq!(at(&state, None).unwrap().0, "new-home");

    // A box nobody named calls itself node_01. No box can dial that.
    let on_port = |state: ApiState, port| state.with_node_identity("node_01".to_string(), port, 9000, None);
    let unnamed = on_port(empty_state().with_neighborhood(true), 8000);
    assert_eq!(at(&unnamed, None), None);
    assert_eq!(at(&unnamed, Some(("192.0.2.7", 8000))).unwrap().0, "192.0.2.7");
    let unnamed = on_port(unnamed, 8001);
    let moved = at(&unnamed, None).unwrap();
    assert_eq!((moved.0.as_str(), moved.1), ("192.0.2.7", 8001), "its own port moves with it");
    at(&unnamed, Some(("box.example.com", 443)));
    let proxied = at(&on_port(unnamed, 8002), None).unwrap();
    assert_eq!((proxied.0.as_str(), proxied.1), ("box.example.com", 443), "a proxy's port does not");
}

/// A phone replaces its list with this answer, so not knowing must never
/// look like none.
#[test]
fn family_neighborhoods_refuses_when_a_neighborhood_cannot_be_read() {
    let (router, founder, ..) = multi_hood_router();
    assert_eq!(multi_hood_create(&router, &founder, "Maple Clan", now_epoch()).status, 200);
    router.dataset_state("hood").unwrap().store.lock().unwrap()
        .connection().execute_batch("DROP TABLE neighborhood_members;").unwrap();
    let ask = signed_request(&founder.member, &founder.member_pk, "GET", "/family/neighborhoods", "", now_epoch());
    assert_eq!(router.handle(&ask).status, 500);
}

fn multi_hood_join_body(
    name: &str,
    dataset: &str,
    founder: &TestIdentity,
) -> Vec<u8> {
    json!({
        "neighborhood_name": name,
        "neighborhood_dataset": dataset,
        "neighborhood_founder_pubkey": hex_encode(&founder.member_pk),
        "neighborhood_id": hex_encode(&nid(name)),
    })
    .to_string()
    .into_bytes()
}

fn multi_hood_join(router: &DatasetRouter, caller: &TestIdentity, body: &[u8]) -> Response {
    router.handle(&signed_request_with_body(
        &caller.member, &caller.member_pk, "POST", "/neighborhoods/create", "", now_epoch(), body,
    ))
}

fn multi_hood_seed_clan(state: &ApiState, founder: &[u8; 32], name: &str, at: u64) {
    let store = state.store.lock().unwrap();
    let config = crate::neighborhood::tables::ClanConfig {
        neighborhood_name: name.to_string(),
        neighborhood_founder_pubkey: *founder,
        neighborhood_id: nid(name),
        founded_at: at,
        signature: vec![0u8; 64],
    };
    store.clan_config_set(&config).unwrap();
}

#[test]
fn join_create_rejects_unvalidated_remote_dataset_name_and_records_valid_join() {
    let now = now_epoch();
    let base = std::env::temp_dir().join(format!(
        "tinyweb-join-validate-{}-{}", std::process::id(), now
    ));
    let _ = std::fs::remove_dir_all(&base);
    let datasets_root = base.join("state/datasets");
    let manifest = base.join("state/neighborhood_datasets.json");
    std::fs::create_dir_all(&datasets_root).unwrap();
    let (router, fa, _ma, hb, _mb) = multi_hood_router();
    let router = router.with_neighborhood_storage(datasets_root.clone(), manifest.clone());
    for bad in ["../escape", "a/b", "bad name", "primary", "..", "a\\b", "hood/../../escape", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"] {
        let names_before = router.dataset_names();
        let body = multi_hood_join_body("Birch Clan", bad, &hb);
        let resp = multi_hood_join(&router, &fa, &body);
        assert_eq!(resp.status, 400, "bad name {bad:?}: {}", String::from_utf8_lossy(&resp.body));
        assert_eq!(router.dataset_names(), names_before, "bad name {bad:?} must create nothing");
    }
    assert!(!base.join("state/escape").exists(), "no path escape outside datasets root");
    assert!(crate::load_created_neighborhood_datasets(&manifest).is_empty());
    // A valid join is recorded in the manifest like found mode,
    // so it survives restart.
    let body = multi_hood_join_body("Birch Clan", "hood-abc123abc123", &hb);
    let resp = multi_hood_join(&router, &fa, &body);
    assert_eq!(resp.status, 200, "valid join: {}", String::from_utf8_lossy(&resp.body));
    let joined: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(joined["neighborhood_dataset"], "hood-abc123abc123");
    assert_eq!(joined["dataset"], "hood-abc123abc123");
    assert!(crate::load_created_neighborhood_datasets(&manifest)
        .contains(&"hood-abc123abc123".to_string()));
    assert!(datasets_root.join("hood-abc123abc123/storage").is_dir());
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn join_create_derived_collision_with_different_neighborhood_conflicts_and_same_join_is_idempotent() {
    let now = now_epoch();
    let (router, fa, _ma, hb, mb) = multi_hood_router();
    let resp = multi_hood_found_hood(&router, &fa, "Maple Clan", now);
    assert_eq!(resp.status, 200);
    // Occupy the derived join name with a DIFFERENT neighborhood.
    let derived = crate::derive_neighborhood_dataset_name(&hb.member_pk, &nid("Birch Clan"));
    let conflict = empty_state().with_neighborhood(true);
    multi_hood_seed_clan(&conflict, &mb.member_pk, "Other Clan", now);
    assert!(router.register_dataset(derived.clone(), conflict));
    let names_before = router.dataset_names();
    let body = multi_hood_join_body("Birch Clan", "hood", &hb);
    let resp = multi_hood_join(&router, &fa, &body);
    assert_eq!(resp.status, 409, "different-neighborhood collision must fail loudly: {}", String::from_utf8_lossy(&resp.body));
    assert_eq!(router.dataset_names(), names_before);
    let held = router.dataset_state(&derived).unwrap();
    let store = held.store.lock().unwrap();
    assert_eq!(store.clan_config_get().unwrap().neighborhood_name, "Other Clan");
    drop(store);
    // Joining the SAME neighborhood twice stays idempotent.
    let body = multi_hood_join_body("Birch Clan", "hood-111aaa222bbb", &hb);
    let resp = multi_hood_join(&router, &fa, &body);
    assert_eq!(resp.status, 200, "first join: {}", String::from_utf8_lossy(&resp.body));
    let first: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    let names_after_first = router.dataset_names();
    let resp = multi_hood_join(&router, &fa, &body);
    assert_eq!(resp.status, 200, "repeat join: {}", String::from_utf8_lossy(&resp.body));
    let second: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(second["neighborhood_dataset"], first["neighborhood_dataset"]);
    assert_eq!(router.dataset_names(), names_after_first);
}

#[test]
fn found_create_failed_founding_leaves_no_half_created_dataset() {
    let now = now_epoch();
    let (router, fa, _ma, _hb, mb) = multi_hood_router();
    // Poison the hood member table so founding fails AFTER the
    // clan config write: the partial founding must roll back.
    {
        let hood = router.dataset_state("hood").unwrap();
        let store = hood.store.lock().unwrap();
        store.connection().execute_batch(
            "DROP TABLE neighborhood_members; CREATE TABLE neighborhood_members (bogus TEXT);",
        ).unwrap();
    }
    let resp = multi_hood_create(&router, &fa, "Maple Clan", now);
    assert_eq!(resp.status, 500, "poisoned founding: {}", String::from_utf8_lossy(&resp.body));
    assert_eq!(router.dataset_names(), vec!["hood".to_string()]);
    {
        let hood = router.dataset_state("hood").unwrap();
        let store = hood.store.lock().unwrap();
        assert!(store.clan_config_get().is_none(), "failed founding must leave no clan behind");
    }
    // Repair and retry the same founding: it now succeeds whole.
    {
        let hood = router.dataset_state("hood").unwrap();
        let store = hood.store.lock().unwrap();
        store.connection().execute_batch("DROP TABLE neighborhood_members;").unwrap();
        store.upgrade_from_start();
    }
    let resp = multi_hood_create(&router, &fa, "Maple Clan", now);
    assert_eq!(resp.status, 200, "retry: {}", String::from_utf8_lossy(&resp.body));
    // A founding whose derived name collides with a different
    // neighborhood fails and creates nothing new.
    let derived = crate::derive_neighborhood_dataset_name(&fa.member_pk, &nid("Cedar Clan"));
    let conflict = empty_state().with_neighborhood(true);
    multi_hood_seed_clan(&conflict, &mb.member_pk, "Other Clan", now);
    assert!(router.register_dataset(derived.clone(), conflict));
    let names_before = router.dataset_names();
    let resp = multi_hood_create(&router, &fa, "Cedar Clan", now + 500);
    assert_eq!(resp.status, 409, "colliding founding: {}", String::from_utf8_lossy(&resp.body));
    assert_eq!(router.dataset_names(), names_before);
    let held = router.dataset_state(&derived).unwrap();
    let store = held.store.lock().unwrap();
    assert_eq!(store.clan_config_get().unwrap().neighborhood_name, "Other Clan");
}

#[test]
fn build_dataset_state_one_builder_for_startup_and_runtime_hoods() {
    let now = now_epoch();
    let recovery_pk = SigningKey::from_bytes(&[99u8; 32]).verifying_key().to_bytes();
    let fa = make_identity(31, 32, "phone", now);
    let hb = make_identity(41, 42, "phone", now);
    let mut reader = crate::keystore::Keystore::new();
    reader.generate_keypair().unwrap();
    let primary_reader_pk = reader.get_public_key().unwrap();
    let node_signing = SigningKey::from_bytes(&[0x5Au8; 32]);
    let node_pk = node_signing.verifying_key().to_bytes();
    // The primary carries DISTINCT box/reader values from the
    // router's box identity + policy below: if the builder
    // borrowed anything from the primary sibling (the old
    // shim), the assertions on box2.local/ddeeff/own-reader
    // would fail.
    let primary = empty_state()
        .with_node_identity("box.local".to_string(), 8000, 9000, Some(node_pk))
        .with_tls_cert_sha256(Some("aabbcc".to_string()))
        .with_reader_pubkey(Some(primary_reader_pk));
    seed_founder(&primary, &fa, &recovery_pk, now);
    let router = DatasetRouter::new(primary)
        .with_box_identity(BoxIdentity {
            tls_cert_sha256: Some("ddeeff".to_string()),
            node_address: "box2.local".to_string(),
            node_api_port: 8100,
            node_gossip_port: 9100,
            node_pubkey: Some(node_pk),
            wake_service: None,
            turn_service: None,
            box_address: Default::default(),
        })
        .with_dataset_policy(DatasetBuildPolicy {
            classifier_enabled: true,
            light_datasets: Vec::new(),
            full_datasets: Vec::new(),
            validator_off_datasets: vec!["hood-off".to_string()],
            box_signing_key: Some(node_signing.clone()),
            shared_classifier: Some(Arc::from(
                Box::new(crate::scanner::WordlistClassifier)
                    as Box<dyn crate::scanner::TextClassifier>,
            )),
            dataset_keys_root: None,
        });
    let fresh_store = || {
        let s = Store::open_in_memory().unwrap();
        s.init_schema().unwrap();
        Arc::new(Mutex::new(s))
    };
    let blobs = std::path::PathBuf::from("/tmp/tw-build-dataset-state-test");
    // Runtime-created shape (founding founder hint, as
    // POST /neighborhoods/create passes it): primary-founded
    // hood is Full with its OWN scanner on its OWN reader key;
    // the listed name is validator-off; box fields come from
    // the router box identity, not the primary above.
    let runtime_store = fresh_store();
    let runtime = router
        .build_dataset_state(
            "hood-off",
            runtime_store.clone(),
            blobs.clone(),
            true,
            Some(&hex_encode(&fa.member_pk)),
        )
        .expect("ephemeral dataset identity builds");
    assert!(runtime.is_neighborhood);
    assert!(runtime.validator_off, "listed hood name must be validator-off");
    assert!(!runtime.dataset_light, "primary-founded hood stays Full");
    let runtime_reader = runtime.reader_pubkey.expect("own reader pubkey");
    assert_ne!(
        runtime_reader, primary_reader_pk,
        "extra dataset must not advertise the primary's reader pubkey"
    );
    let runtime_scanner = runtime
        .scanner
        .as_ref()
        .expect("Full hood carries its own scanner");
    assert_eq!(
        *runtime_scanner.reader_pubkey(),
        runtime_reader,
        "scanner is built on this dataset's own reader keypair"
    );
    assert_eq!(runtime.node_address, "box2.local");
    assert_eq!(runtime.node_api_port, 8100);
    assert_eq!(runtime.node_gossip_port, 9100);
    assert_eq!(runtime.node_pubkey, Some(node_pk));
    assert_eq!(runtime.tls_cert_sha256.as_deref(), Some("ddeeff"));
    assert!(runtime.hood_homes.hosts_household(&fa.member_pk));
    // The builder self-asserts the dataset's own reader pubkey
    // into its own store (runtime hoods get no startup loop).
    {
        let guard = runtime_store.lock().unwrap();
        let caps = guard.household_box_capabilities().unwrap();
        assert_eq!(
            caps.get(&hex_encode(&node_pk))
                .and_then(|c| c.reader_pubkey),
            Some(runtime_reader),
            "own store records own reader pubkey"
        );
    }
    // A second Full dataset gets a distinct reader identity and
    // a distinct scanner — no shared scanner Arc.
    let second = router
        .build_dataset_state(
            "hood-full2",
            fresh_store(),
            blobs.clone(),
            true,
            Some(&hex_encode(&fa.member_pk)),
        )
        .expect("ephemeral dataset identity builds");
    assert_ne!(second.reader_pubkey, Some(runtime_reader));
    assert!(
        !Arc::ptr_eq(
            second.scanner.as_ref().unwrap(),
            runtime.scanner.as_ref().unwrap()
        ),
        "each Full dataset carries its own scanner instance"
    );
    // Foreign-founded hood (join hint): LIGHT, no scanner, but
    // still its own reader identity and the box pin.
    let foreign = router
        .build_dataset_state(
            "hood-foreign",
            fresh_store(),
            blobs.clone(),
            true,
            Some(&hex_encode(&hb.member_pk)),
        )
        .expect("ephemeral dataset identity builds");
    assert!(foreign.dataset_light, "foreign-founded hood runs LIGHT");
    assert!(foreign.scanner.is_none(), "LIGHT hood carries no scanner");
    assert!(!foreign.validator_off, "unlisted hood name stays validator-ON");
    let foreign_reader = foreign.reader_pubkey.expect("own reader pubkey");
    assert_ne!(foreign_reader, primary_reader_pk);
    assert_ne!(foreign_reader, runtime_reader);
    assert_eq!(foreign.node_address, "box2.local");
    assert_eq!(foreign.tls_cert_sha256.as_deref(), Some("ddeeff"));
    // Non-neighborhood datasets are never opted out, even when
    // the name is listed.
    let home = router
        .build_dataset_state(
            "hood-off",
            fresh_store(),
            blobs.clone(),
            false,
            Some(&hex_encode(&fa.member_pk)),
        )
        .expect("ephemeral dataset identity builds");
    assert!(!home.validator_off);
    // Startup-restored shape (no hint; founder derived from the
    // persisted clan_config) derives the identical posture for
    // the identical founding founder.
    let restored_store = fresh_store();
    let restored_seed = ApiState::new(
        restored_store.clone(),
        GossipValidationConfig {
            max_clock_skew_seconds: 300,
            message_ttl_seconds: 30 * 24 * 60 * 60,
            max_payload_bytes: 1024 * 1024,
        },
    );
    multi_hood_seed_clan(&restored_seed, &hb.member_pk, "Birch Clan", now);
    let restored = router
        .build_dataset_state("hood-foreign", restored_store, blobs, true, None)
        .expect("ephemeral dataset identity builds");
    assert_eq!(restored.dataset_light, foreign.dataset_light);
    assert_eq!(restored.scanner.is_none(), foreign.scanner.is_none());
    assert_eq!(restored.validator_off, foreign.validator_off);
}

#[test]
fn build_dataset_state_derives_hood_founder_through_store_resolver() {
    // Merge resolution (wt-shimhoodstate into main dd8fd12):
    // the builder's no-hint derivation goes through the one
    // Store founder resolver, so a pre-clan hood (active
    // member rows only, or a partial clan blob the single
    // Store parse rejects) postures by the resolved founder,
    // exactly like the actor/founder gates — never by a
    // hood users row or a founder-field scrape.
    let now = now_epoch();
    let recovery_pk = SigningKey::from_bytes(&[99u8; 32]).verifying_key().to_bytes();
    let fa = make_identity(31, 32, "phone", now);
    let hb = make_identity(41, 42, "phone", now);
    let primary = empty_state();
    seed_founder(&primary, &fa, &recovery_pk, now);
    let router = DatasetRouter::new(primary).with_dataset_policy(DatasetBuildPolicy {
        classifier_enabled: true,
        light_datasets: Vec::new(),
        full_datasets: Vec::new(),
        validator_off_datasets: Vec::new(),
        box_signing_key: None,
        shared_classifier: None,
        dataset_keys_root: None,
    });
    let fresh_store = || {
        let s = Store::open_in_memory().unwrap();
        s.init_schema().unwrap();
        Arc::new(Mutex::new(s))
    };
    let blobs = std::path::PathBuf::from("/tmp/tw-build-dataset-state-test");
    let seed_active_member =
        |store: &Arc<Mutex<Store>>, household: &[u8; 32], founder: &[u8; 32]| {
            let s = store.lock().unwrap();
            s.seed_active_member(household, founder, now);
        };
    // Pre-clan stage: active member rows name the foreign
    // founder; no clan_config has landed. Resolver -> hb, so
    // the restored hood is LIGHT (neighborhood default).
    let pre_clan = fresh_store();
    seed_active_member(&pre_clan, &hb.member_pk, &hb.member_pk);
    assert_eq!(
        pre_clan.lock().unwrap().hood_neighborhood_founder_pubkey(),
        Some(hb.member_pk)
    );
    let built = router
        .build_dataset_state("hood-pre-clan", pre_clan, blobs.clone(), true, None)
        .expect("ephemeral dataset identity builds");
    assert!(
        built.dataset_light,
        "member-row foreign founder must posture LIGHT"
    );
    // Partial clan blob naming the PRIMARY founder: the single
    // Store parse rejects it, resolution falls through to the
    // member rows (hb) — the scrape must not win (Full).
    let partial = fresh_store();
    seed_active_member(&partial, &hb.member_pk, &hb.member_pk);
    {
        let s = partial.lock().unwrap();
        let raw =
            json!({"neighborhood_founder_pubkey": hex_encode(&fa.member_pk)}).to_string();
        // Plant the corrupt blob directly (simulated malformed
        // on-disk row; no production raw writer exists anymore).
        s.connection().execute(
            "INSERT INTO household_config (key, value, updated_by, updated_at) VALUES ('clan_config', ?1, ?2, ?3)",
            rusqlite::params![raw, &hb.member_pk[..], now as i64],
        ).unwrap();
        assert!(s.clan_config_get().is_none());
    }
    let built = router
        .build_dataset_state("hood-partial", partial, blobs.clone(), true, None)
        .expect("ephemeral dataset identity builds");
    assert!(
        built.dataset_light,
        "partial clan blob must not scrape the primary founder"
    );
    // Home (non-neighborhood) extra keeps the founder-row rung:
    // a primary-founded row postures Full, as before the merge.
    let home_store = {
        let state = empty_state();
        seed_founder(&state, &fa, &recovery_pk, now);
        state.store.clone()
    };
    let built = router
        .build_dataset_state("home-extra", home_store, blobs, false, None)
        .expect("ephemeral dataset identity builds");
    assert!(!built.dataset_light, "primary-founded home extra stays Full");
}

#[test]
fn build_dataset_state_persistent_reader_keypair_owned_by_dataset() {
    // Shim-pin-lifecycle persistent mode: with a dataset keys
    // root configured, the builder loads/creates the dataset's
    // OWN reader keypair file under <root>/<name>/ — stable for
    // that dataset across builds (restarts), distinct from
    // every sibling dataset, 0600, inside the temp dir the
    // key-write guard allows for tests.
    let now = now_epoch();
    let recovery_pk = SigningKey::from_bytes(&[99u8; 32]).verifying_key().to_bytes();
    let fa = make_identity(31, 32, "phone", now);
    let node_signing = SigningKey::from_bytes(&[0x5Au8; 32]);
    let node_pk = node_signing.verifying_key().to_bytes();
    let primary = empty_state();
    seed_founder(&primary, &fa, &recovery_pk, now);
    let root = std::env::temp_dir().join(format!(
        "tinyweb-pinlife-test-{}-keysroot",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    let router = DatasetRouter::new(primary)
        .with_box_identity(BoxIdentity {
            tls_cert_sha256: Some("aabbcc".to_string()),
            node_address: String::new(),
            node_api_port: 8000,
            node_gossip_port: 9000,
            node_pubkey: Some(node_pk),
            wake_service: None,
            turn_service: None,
            box_address: Default::default(),
        })
        .with_dataset_policy(DatasetBuildPolicy {
            classifier_enabled: true,
            light_datasets: Vec::new(),
            full_datasets: Vec::new(),
            validator_off_datasets: Vec::new(),
            box_signing_key: Some(node_signing.clone()),
            shared_classifier: Some(Arc::from(
                Box::new(crate::scanner::WordlistClassifier)
                    as Box<dyn crate::scanner::TextClassifier>,
            )),
            dataset_keys_root: Some(root.clone()),
        });
    let fresh_store = || {
        let s = Store::open_in_memory().unwrap();
        s.init_schema().unwrap();
        Arc::new(Mutex::new(s))
    };
    let blobs = std::path::PathBuf::from("/tmp/tw-build-dataset-state-test");
    let founder = hex_encode(&fa.member_pk);
    let store_a = fresh_store();
    let first = router
        .build_dataset_state("hood-a", store_a.clone(), blobs.clone(), true, Some(&founder))
        .expect("persistent dataset identity builds");
    let first_reader = first.reader_pubkey.expect("own reader pubkey");
    assert_eq!(
        first.scanner.as_ref().unwrap().reader_pubkey(),
        &first_reader,
        "scanner opens shares sealed to this dataset's reader"
    );
    let key_file = root.join("hood-a").join(crate::keystore::READER_KEY_FILENAME);
    assert!(key_file.is_file(), "dataset reader keypair persisted: {}", key_file.display());
    assert_eq!(std::fs::read(&key_file).unwrap().len(), 64);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&key_file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "dataset reader key file must be 0600");
    }
    // Rebuild (restart) for the same dataset: same identity.
    let second = router
        .build_dataset_state("hood-a", fresh_store(), blobs.clone(), true, Some(&founder))
        .expect("persistent dataset identity rebuilds");
    assert_eq!(second.reader_pubkey, Some(first_reader));
    // A sibling dataset owns a different keypair file + pubkey.
    let sibling = router
        .build_dataset_state("hood-b", fresh_store(), blobs, true, Some(&founder))
        .expect("sibling dataset identity builds");
    assert_ne!(sibling.reader_pubkey, Some(first_reader));
    assert!(root.join("hood-b").join(crate::keystore::READER_KEY_FILENAME).is_file());
    // Own store recorded own reader at build time.
    let guard = store_a.lock().unwrap();
    let caps = guard.household_box_capabilities().unwrap();
    assert_eq!(
        caps.get(&hex_encode(&node_pk)).and_then(|c| c.reader_pubkey),
        Some(first_reader)
    );
    drop(guard);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn build_dataset_state_refuses_unpaired_signing_key_without_shared_classifier() {
    // Shim-pin-lifecycle review blocker: a Full dataset whose
    // policy carries a box signing key but no shared classifier
    // must fail the build loudly. The builder owns per-dataset
    // identity and must never invent a second classifier
    // instance — lib.rs builds the one shared classifier beside
    // the signing key. Callers surface this like every other
    // identity failure (startup-fatal / runtime-500).
    let now = now_epoch();
    let recovery_pk = SigningKey::from_bytes(&[99u8; 32]).verifying_key().to_bytes();
    let fa = make_identity(31, 32, "phone", now);
    let node_signing = SigningKey::from_bytes(&[0x5Au8; 32]);
    let primary = empty_state();
    seed_founder(&primary, &fa, &recovery_pk, now);
    let router = DatasetRouter::new(primary).with_dataset_policy(DatasetBuildPolicy {
        classifier_enabled: true,
        light_datasets: Vec::new(),
        full_datasets: Vec::new(),
        validator_off_datasets: Vec::new(),
        box_signing_key: Some(node_signing),
        shared_classifier: None,
        dataset_keys_root: None,
    });
    let store = {
        let s = Store::open_in_memory().unwrap();
        s.init_schema().unwrap();
        Arc::new(Mutex::new(s))
    };
    let blobs = std::path::PathBuf::from("/tmp/tw-build-dataset-state-test");
    // Primary-founded hood hint => Full posture, the only path
    // that builds a scanner from the signing key.
    let result = router.build_dataset_state(
        "hood-unpaired",
        store,
        blobs,
        true,
        Some(&hex_encode(&fa.member_pk)),
    );
    let err = match result {
        Ok(_) => panic!("signing key without the shared classifier must refuse"),
        Err(e) => e,
    };
    assert!(
        err.contains("hood-unpaired") && err.contains("shared classifier"),
        "refusal names the dataset and the missing shared classifier: {err}"
    );
}

#[test]
fn runtime_created_hood_honors_validator_off_and_light_posture() {
    let now = now_epoch();
    let (router, fa, _ma, hb, _mb) = multi_hood_router();
    let derived = crate::derive_neighborhood_dataset_name(&fa.member_pk, &nid("Birch Clan"));
    let router = router.with_dataset_policy(DatasetBuildPolicy {
        classifier_enabled: true,
        light_datasets: Vec::new(),
        full_datasets: Vec::new(),
        validator_off_datasets: vec![derived.clone()],
        box_signing_key: None,
        shared_classifier: None,
        dataset_keys_root: None,
    });
    // Found-create at runtime: the created hood honors the
    // box validator opt-out for its (derived) name.
    let resp = multi_hood_found_hood(&router, &fa, "Maple Clan", now);
    assert_eq!(resp.status, 200, "found structural hood: {}", String::from_utf8_lossy(&resp.body));
    let resp = multi_hood_create(&router, &fa, "Birch Clan", now + 100);
    assert_eq!(resp.status, 200, "create: {}", String::from_utf8_lossy(&resp.body));
    let held = router.dataset_state(&derived).unwrap();
    assert!(held.is_neighborhood);
    assert!(held.validator_off, "runtime hood must honor validator opt-out");
    assert!(!held.dataset_light, "primary-founded hood stays Full");
    let resp = multi_hood_clan(&router, &derived, &fa);
    assert_eq!(resp.status, 403, "validator-off hood refuses: {}", String::from_utf8_lossy(&resp.body));
    // Join-create at runtime for a foreign neighborhood: LIGHT
    // by the same neighborhood-default rule startup applies.
    let body = multi_hood_join_body("Cedar Clan", "hood-joinlight", &hb);
    let resp = multi_hood_join(&router, &fa, &body);
    assert_eq!(resp.status, 200, "join: {}", String::from_utf8_lossy(&resp.body));
    let joined = router.dataset_state("hood-joinlight").unwrap();
    assert!(joined.dataset_light, "foreign joined hood runs LIGHT at runtime creation");
    assert!(!joined.validator_off);
}

#[test]
fn router_datasets_listing_null_founder_and_light_posture() {
    let extra = empty_state().with_dataset_light(true);
    let router = DatasetRouter::new(empty_state()).with_dataset("b", extra);
    let resp = router.handle(&bare_request("GET", "/datasets"));
    assert_eq!(resp.status, 200);
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v[0]["id"], "primary");
    assert_eq!(v[0]["founder_pubkey"], serde_json::Value::Null);
    assert_eq!(v[0]["posture"], "full");
    assert_eq!(v[1]["id"], "b");
    assert_eq!(v[1]["founder_pubkey"], serde_json::Value::Null);
    assert_eq!(v[1]["posture"], "light");
}

#[test]
fn validator_off_state_refuses_sync_and_data_routes() {
    let off = empty_state().with_validator_off(true).with_neighborhood(true);
    for (method, path) in [
        ("GET", "/sync/fingerprint"),
        ("POST", "/sync/pull"),
        ("GET", "/sync/roster"),
        ("GET", "/messages/recent"),
        ("POST", "/messages/submit"),
        ("GET", "/neighborhood/members"),
    ] {
        let resp = handle_request(&off, &bare_request(method, path));
        assert_eq!(resp.status, 403, "{method} {path}: {}", String::from_utf8_lossy(&resp.body));
        assert!(
            String::from_utf8_lossy(&resp.body).contains("validator opted out"),
            "{method} {path} body: {}",
            String::from_utf8_lossy(&resp.body)
        );
    }
    // The same routes on a validator-ON state are not posture
    // refusals (they fail later, on auth, with 401).
    let on = empty_state().with_neighborhood(true);
    assert_eq!(handle_request(&on, &bare_request("GET", "/messages/recent")).status, 401);
}

#[test]
fn enroll_happy_path_new_member_can_immediately_use_the_api() {
    let (state, founder, _recovery) = founder_and_state();
    let now = now_epoch();
    let newcomer = make_identity(21, 22, "phone", now);

    let (status, begin) = enroll_begin(&state, &newcomer, "New Member");
    assert_eq!(status, 200, "begin body: {begin}");
    assert_eq!(begin["status"], "pending");
    let code = begin["code"].as_str().unwrap().to_string();
    assert_eq!(code.len(), 32);
    assert_eq!(enroll_status(&state, &code), "pending");
    // Not enrolled yet: signed API calls still fail auth.
    let req = signed_request(
        &newcomer.member,
        &newcomer.member_pk,
        "GET",
        "/users",
        "",
        now_epoch(),
    );
    assert_eq!(handle_request(&state, &req).status, 401);

    let resp = approve_as_parent(&state, &code, &founder, &newcomer, now_epoch());
    assert_eq!(
        resp.status, 200,
        "approve body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["status"], "approved");
    assert_eq!(v["approver"], "parent");
    assert_eq!(enroll_status(&state, &code), "approved");

    // The audit record carries the approval binding.
    {
        let store = state.store.lock().unwrap();
        let enrollments = store
            .enrollments_for_member(&newcomer.member_pk)
            .unwrap();
        assert_eq!(enrollments.len(), 1);
        assert_eq!(enrollments[0].approver_kind, "parent");
        assert_eq!(
            enrollments[0].approver_member_pubkey,
            Some(founder.member_pk)
        );
        assert_eq!(
            enrollments[0].approver_device_pubkey,
            Some(founder.device_pk)
        );
        assert_eq!(enrollments[0].approval_signature.len(), 64);
        assert!(store
            .device_is_trusted(&newcomer.member_pk, &newcomer.device_pk, now_epoch())
            .unwrap());
    }

    // One join, everything works: user list...
    let req = signed_request(
        &newcomer.member,
        &newcomer.member_pk,
        "GET",
        "/users",
        "",
        now_epoch(),
    );
    let resp = handle_request(&state, &req);
    assert_eq!(resp.status, 200);
    assert!(String::from_utf8(resp.body)
        .unwrap()
        .contains("New Member"));

    // ...message submit...
    let mut msg = Message {
        header: Some(crate::proto::MessageHeader {
            version: 1,
            timestamp: now_epoch(),
            sender_pubkey: newcomer.member_pk.to_vec(),
            recipients_pubkey: vec![newcomer.member_pk.to_vec()],
            group_id: Vec::new(),
        }),
        payload_nonce: vec![9u8; 24],
        ephemeral_pubkey: vec![8u8; 32],
        payload_ciphertext: b"hello from the new member".to_vec(),
        keywraps: Vec::new(),
        signature: Vec::new(),
        session_id: Vec::new(),
        message_index: 0,
        oversight: None,
    };
    let digest = validation::compute_message_signing_digest(&msg).unwrap();
    msg.signature = newcomer.member.sign(&digest).to_bytes().to_vec();
    let body = msg.encode_to_vec();
    let req = signed_request_with_body(
        &newcomer.member,
        &newcomer.member_pk,
        "POST",
        "/messages/submit",
        "",
        now_epoch(),
        &body,
    );
    let resp = handle_request(&state, &req);
    assert_eq!(
        resp.status, 202,
        "submit body: {}",
        String::from_utf8_lossy(&resp.body)
    );
}

#[test]
fn enroll_new_device_for_existing_member() {
    let (state, founder, _recovery) = founder_and_state();
    let now = now_epoch();
    let member = make_identity(21, 22, "phone", now);
    let (status, begin) = enroll_begin(&state, &member, "Member");
    assert_eq!(status, 200);
    let code = begin["code"].as_str().unwrap().to_string();
    let resp = approve_as_parent(&state, &code, &founder, &member, now_epoch());
    assert_eq!(resp.status, 200);

    // Same member key, second device (new cert), same flow.
    let second = make_identity(21, 23, "tablet", now_epoch());
    assert_eq!(second.member_pk, member.member_pk);
    assert_ne!(second.device_pk, member.device_pk);
    let (status, begin) = enroll_begin(&state, &second, "Member");
    assert_eq!(status, 200, "begin body: {begin}");
    let code = begin["code"].as_str().unwrap().to_string();
    let resp = approve_as_parent(&state, &code, &founder, &second, now_epoch());
    assert_eq!(
        resp.status, 200,
        "approve body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let store = state.store.lock().unwrap();
    assert!(store
        .device_is_trusted(&member.member_pk, &member.device_pk, now_epoch())
        .unwrap());
    assert!(store
        .device_is_trusted(&second.member_pk, &second.device_pk, now_epoch())
        .unwrap());
    assert_eq!(store.device_list(&member.member_pk).unwrap().len(), 2);
    assert_eq!(store.enrollments_for_member(&member.member_pk).unwrap().len(), 2);
    // Still exactly one user row for the member.
    assert_eq!(store.user_count().unwrap(), 2); // founder + member
}

#[test]
fn enroll_expired_code_is_rejected() {
    let (state, founder, _recovery) = founder_and_state();
    let now = now_epoch();
    let newcomer = make_identity(21, 22, "phone", now);
    let (status, begin) = enroll_begin(&state, &newcomer, "Late");
    assert_eq!(status, 200);
    let code = begin["code"].as_str().unwrap().to_string();
    // Force the pairing past its expiry (the 10-minute TTL
    // is too long to wait out in a test).
    {
        let store = state.store.lock().unwrap();
        store
            .connection()
            .execute(
                "UPDATE pairing_codes SET expires_at = 1",
                [],
            )
            .unwrap();
    }
    assert_eq!(enroll_status(&state, &code), "expired");
    let resp = approve_as_parent(&state, &code, &founder, &newcomer, now_epoch());
    assert_eq!(resp.status, 400);
    assert!(String::from_utf8(resp.body)
        .unwrap()
        .contains("Pairing code expired"));
    let store = state.store.lock().unwrap();
    assert!(!store.user_exists(&newcomer.member_pk).unwrap());
}

#[test]
fn enroll_code_reuse_is_rejected() {
    let (state, founder, _recovery) = founder_and_state();
    let now = now_epoch();
    let newcomer = make_identity(21, 22, "phone", now);
    let (status, begin) = enroll_begin(&state, &newcomer, "Member");
    assert_eq!(status, 200);
    let code = begin["code"].as_str().unwrap().to_string();
    let resp = approve_as_parent(&state, &code, &founder, &newcomer, now_epoch());
    assert_eq!(resp.status, 200);
    // A second approval with a fresh signature changes
    // nothing: the code is spent.
    let resp = approve_as_parent(&state, &code, &founder, &newcomer, now_epoch());
    assert_eq!(resp.status, 400);
    assert!(String::from_utf8(resp.body)
        .unwrap()
        .contains("Pairing code already used"));
    // Unknown codes are a distinct, visible failure.
    let resp = approve_as_parent(
        &state,
        "00000000000000000000000000000000",
        &founder,
        &newcomer,
        now_epoch(),
    );
    assert_eq!(resp.status, 404);
}

#[test]
fn enroll_unenrolled_approver_is_rejected() {
    let (state, _founder, _recovery) = founder_and_state();
    let now = now_epoch();
    let newcomer = make_identity(21, 22, "phone", now);
    let (status, begin) = enroll_begin(&state, &newcomer, "Member");
    assert_eq!(status, 200);
    let code = begin["code"].as_str().unwrap().to_string();
    // The stranger's keys are well-formed and the signature
    // is valid — but the stranger is not an enrolled member.
    let stranger = make_identity(41, 42, "phone", now);
    let resp = approve_as_parent(&state, &code, &stranger, &newcomer, now_epoch());
    assert_eq!(resp.status, 403);
    assert!(String::from_utf8(resp.body)
        .unwrap()
        .contains("Approver is not an enrolled member"));
    let store = state.store.lock().unwrap();
    assert!(!store.user_exists(&newcomer.member_pk).unwrap());
}

#[test]
fn enroll_revoked_approver_device_is_rejected() {
    let (state, founder, _recovery) = founder_and_state();
    let now = now_epoch();
    let newcomer = make_identity(21, 22, "phone", now);
    let (status, begin) = enroll_begin(&state, &newcomer, "Member");
    assert_eq!(status, 200);
    let code = begin["code"].as_str().unwrap().to_string();
    // The founder's phone is lost and its device revoked
    // before it can approve anything.
    {
        let store = state.store.lock().unwrap();
        assert!(store
            .device_revoke(&founder.member_pk, &founder.device_pk, now_epoch())
            .unwrap());
    }
    let resp = approve_as_parent(&state, &code, &founder, &newcomer, now_epoch());
    assert_eq!(resp.status, 403);
    assert!(String::from_utf8(resp.body)
        .unwrap()
        .contains("Approver device not trusted"));
    let store = state.store.lock().unwrap();
    assert!(!store.user_exists(&newcomer.member_pk).unwrap());
}

#[test]
fn enroll_recovery_key_approval_is_rejected() {
    let (state, _founder, recovery) = founder_and_state();
    let now = now_epoch();
    // The registered backup-card key approves nothing: only a
    // parent approver form is accepted.
    let replacement = make_identity(51, 52, "phone", now);
    let (status, begin) = enroll_begin(&state, &replacement, "Replacement");
    assert_eq!(status, 200);
    let code = begin["code"].as_str().unwrap().to_string();
    let resp = attempt_recovery_approval(&state, &code, &recovery, &replacement, now_epoch());
    assert_eq!(
        resp.status, 400,
        "approve body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    assert!(String::from_utf8_lossy(&resp.body).contains("Provide approver keys"));
    assert_eq!(enroll_status(&state, &code), "pending");
    {
        let store = state.store.lock().unwrap();
        assert!(!store.user_exists(&replacement.member_pk).unwrap());
    }

    // Carrying presence fields does not resurrect the recovery
    // form either.
    let with_presence = make_identity(53, 54, "phone", now_epoch());
    let (status, begin) = enroll_begin(&state, &with_presence, "WithPresence");
    assert_eq!(status, 200);
    let code = begin["code"].as_str().unwrap().to_string();
    let cert_hash: [u8; 32] = Sha256::digest(with_presence.cert.encode_to_vec()).into();
    let timestamp = now_epoch();
    let digest = crate::identity::enrollment_approval_digest(
        &with_presence.member_pk,
        &with_presence.device_pk,
        &cert_hash,
        timestamp,
    );
    let signature = recovery.sign(&digest).to_bytes();
    let resp = approve_with_body(
        &state,
        json!({
            "code": code,
            "timestamp": timestamp,
            "signature": hex_encode(&signature),
            "recovery_pubkey": hex_encode(&recovery.verifying_key().to_bytes()),
            "presence_nonce": hex_encode(&[7u8; 32]),
            "presence_signature": hex_encode(&[8u8; 64]),
        }),
    );
    assert_eq!(resp.status, 400);
    assert!(String::from_utf8_lossy(&resp.body).contains("Provide approver keys"));
    {
        let store = state.store.lock().unwrap();
        assert!(!store.user_exists(&with_presence.member_pk).unwrap());
    }

    // An unregistered "recovery" key approves nothing either.
    let bogus = SigningKey::from_bytes(&[77u8; 32]);
    let another = make_identity(61, 62, "phone", now_epoch());
    let (status, begin) = enroll_begin(&state, &another, "Another");
    assert_eq!(status, 200);
    let code = begin["code"].as_str().unwrap().to_string();
    let resp = attempt_recovery_approval(&state, &code, &bogus, &another, now_epoch());
    assert_eq!(resp.status, 400);
    assert!(String::from_utf8(resp.body)
        .unwrap()
        .contains("Provide approver keys"));
}

#[test]
fn enroll_bad_approval_signature_is_rejected() {
    let (state, founder, _recovery) = founder_and_state();
    let now = now_epoch();
    let newcomer = make_identity(21, 22, "phone", now);
    let (status, begin) = enroll_begin(&state, &newcomer, "Member");
    assert_eq!(status, 200);
    let code = begin["code"].as_str().unwrap().to_string();
    // The approver fields name the founder, but the
    // signature comes from a different device key.
    let impostor_device = SigningKey::from_bytes(&[55u8; 32]);
    let cert_hash: [u8; 32] = Sha256::digest(newcomer.cert.encode_to_vec()).into();
    let timestamp = now_epoch();
    let digest = crate::identity::enrollment_approval_digest(
        &newcomer.member_pk,
        &newcomer.device_pk,
        &cert_hash,
        timestamp,
    );
    let signature = impostor_device.sign(&digest).to_bytes();
    let resp = approve_with_body(
        &state,
        json!({
            "code": code,
            "timestamp": timestamp,
            "signature": hex_encode(&signature),
            "approver_member_pubkey": hex_encode(&founder.member_pk),
            "approver_device_pubkey": hex_encode(&founder.device_pk),
        }),
    );
    assert_eq!(resp.status, 401);
    let store = state.store.lock().unwrap();
    assert!(!store.user_exists(&newcomer.member_pk).unwrap());
}

fn enroll_pending(
    state: &ApiState,
    signing: &SigningKey,
    pubkey: &[u8; 32],
    code: &str,
) -> Response {
    let mut req = signed_request(
        signing,
        pubkey,
        "GET",
        "/enroll/pending",
        &format!("code={code}"),
        now_epoch(),
    );
    req.path = "/enroll/pending".to_string();
    handle_request(state, &req)
}

#[test]
fn enroll_pending_lookup_returns_joiner_details_for_enrolled_member() {
    let (state, founder, _recovery) = founder_and_state();
    let now = now_epoch();
    let newcomer = make_identity(21, 22, "Kid iPhone", now);
    let (status, begin) = enroll_begin(&state, &newcomer, "Alex");
    assert_eq!(status, 200);
    let code = begin["code"].as_str().unwrap().to_string();
    let resp = enroll_pending(&state, &founder.member, &founder.member_pk, &code);
    assert_eq!(resp.status, 200, "body: {}", String::from_utf8_lossy(&resp.body));
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["status"], "pending");
    assert_eq!(v["display_name"], "Alex");
    assert_eq!(v["device_label"], "Kid iPhone");
    assert_eq!(v["member_pubkey"], hex_encode(&newcomer.member_pk));
    assert_eq!(v["device_pubkey"], hex_encode(&newcomer.device_pk));
    let cert_hash: [u8; 32] = Sha256::digest(newcomer.cert.encode_to_vec()).into();
    assert_eq!(v["cert_hash"], hex_encode(&cert_hash));
    assert!(v["expires_at"].as_u64().unwrap() > now);
}

fn enroll_begin_with_invite(
    state: &ApiState,
    id: &TestIdentity,
    name: &str,
    invite_id: serde_json::Value,
) -> (u16, serde_json::Value) {
    let mut req = bare_request("POST", "/enroll/begin");
    req.body = json!({
        "member_pubkey": hex_encode(&id.member_pk),
        "device_pubkey": hex_encode(&id.device_pk),
        "display_name": name,
        "device_cert": hex_encode(&id.cert.encode_to_vec()),
        "invite_id": invite_id,
    })
    .to_string()
    .into_bytes();
    let resp = handle_request(state, &req);
    let value: serde_json::Value =
        serde_json::from_slice(&resp.body).unwrap_or(serde_json::Value::Null);
    (resp.status, value)
}

#[test]
fn enroll_begin_with_valid_invite_id_round_trips_into_pending() {
    let (state, founder, _recovery) = founder_and_state();
    let now = now_epoch();
    let newcomer = make_identity(21, 22, "Kid iPhone", now);
    let invite = "0123456789abcdef0123456789abcdef";
    let (status, begin) =
        enroll_begin_with_invite(&state, &newcomer, "Alex", json!(invite));
    assert_eq!(status, 200, "begin body: {begin}");
    assert_eq!(begin["status"], "pending");
    let code = begin["code"].as_str().unwrap().to_string();
    let resp = enroll_pending(&state, &founder.member, &founder.member_pk, &code);
    assert_eq!(resp.status, 200, "body: {}", String::from_utf8_lossy(&resp.body));
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["status"], "pending");
    assert_eq!(v["display_name"], "Alex");
    assert_eq!(v["device_label"], "Kid iPhone");
    assert_eq!(v["invite_id"], invite);
}

#[test]
fn enroll_begin_with_malformed_invite_id_is_rejected() {
    let (state, _founder, _recovery) = founder_and_state();
    let now = now_epoch();
    let newcomer = make_identity(21, 22, "phone", now);
    for bad in [
        json!(""),
        json!("abc"),
        json!("0123456789abcdef0123456789abcde"),   // 31 chars
        json!("0123456789abcdef0123456789abcdef0"), // 33 chars
        json!("0123456789ABCDEF0123456789abcdef"), // uppercase
        json!("0123456789abcdef0123456789abcdeg"), // non-hex
        json!(123),
        json!(true),
    ] {
        let (status, body) =
            enroll_begin_with_invite(&state, &newcomer, "Alex", bad.clone());
        assert_eq!(status, 400, "invite_id {bad} should be rejected, body: {body}");
        assert!(body.get("error").is_some(), "body: {body}");
    }
    let store = state.store.lock().unwrap();
    let count: i64 = store
        .connection()
        .query_row("SELECT COUNT(*) FROM pairing_codes", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 0);
}

#[test]
fn enroll_begin_without_invite_id_pending_shape_is_unchanged() {
    let (state, founder, _recovery) = founder_and_state();
    let now = now_epoch();
    let newcomer = make_identity(21, 22, "Kid iPhone", now);
    let (status, begin) = enroll_begin(&state, &newcomer, "Alex");
    assert_eq!(status, 200);
    // Begin response shape is exactly as before.
    let mut begin_keys: Vec<&str> =
        begin.as_object().unwrap().keys().map(|k| k.as_str()).collect();
    begin_keys.sort_unstable();
    assert_eq!(
        begin_keys,
        [
            "code",
            "device_pubkey",
            "expires_at",
            "member_pubkey",
            "status",
            "tls_cert_sha256",
        ]
    );
    let code = begin["code"].as_str().unwrap().to_string();
    let resp = enroll_pending(&state, &founder.member, &founder.member_pk, &code);
    assert_eq!(resp.status, 200);
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert!(v.get("invite_id").is_none() || v["invite_id"].is_null());
    let mut keys: Vec<&str> =
        v.as_object().unwrap().keys().map(|k| k.as_str()).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "capabilities",
            "cert_hash",
            "code_hash",
            "device_label",
            "device_pubkey",
            "display_name",
            "expires_at",
            "member_pubkey",
            "status"
        ]
    );
}

#[test]
fn enroll_pending_lookup_requires_enrolled_member() {
    let (state, founder, _recovery) = founder_and_state();
    let now = now_epoch();
    let newcomer = make_identity(21, 22, "phone", now);
    let (status, begin) = enroll_begin(&state, &newcomer, "Alex");
    assert_eq!(status, 200);
    let code = begin["code"].as_str().unwrap().to_string();
    // Unauthenticated.
    let mut bare = bare_request("GET", "/enroll/pending");
    bare.query = format!("code={code}");
    assert_eq!(handle_request(&state, &bare).status, 401);
    // Correctly self-signed but not registered.
    let stranger = make_identity(41, 42, "phone", now);
    let resp = enroll_pending(&state, &stranger.member, &stranger.member_pk, &code);
    assert_eq!(resp.status, 401);
    // Registered but with no device (not enrolled).
    {
        let store = state.store.lock().unwrap();
        store.user_register(&stranger.member_pk, "Stranger").unwrap();
    }
    let resp = enroll_pending(&state, &stranger.member, &stranger.member_pk, &code);
    assert_eq!(resp.status, 403);
    assert!(String::from_utf8(resp.body).unwrap().contains("Not enrolled"));
    // Founder still succeeds after those refusals.
    let resp = enroll_pending(&state, &founder.member, &founder.member_pk, &code);
    assert_eq!(resp.status, 200);
}

fn enroll_pending_list(
    state: &ApiState,
    signing: &SigningKey,
    pubkey: &[u8; 32],
    query: &str,
) -> Response {
    let mut req = signed_request(
        signing,
        pubkey,
        "GET",
        "/enroll/pending",
        query,
        now_epoch(),
    );
    req.path = "/enroll/pending".to_string();
    handle_request(state, &req)
}

#[test]
fn enroll_pending_list_returns_pendings_including_invite_tags() {
    let (state, founder, _recovery) = founder_and_state();
    let now = now_epoch();
    let invite = "0123456789abcdef0123456789abcdef";
    let tagged = make_identity(21, 22, "Kid iPhone", now);
    let (status, _begin) =
        enroll_begin_with_invite(&state, &tagged, "Alex", json!(invite));
    assert_eq!(status, 200);
    let untagged = make_identity(31, 32, "Sam tablet", now);
    let (status, _begin) = enroll_begin(&state, &untagged, "Sam");
    assert_eq!(status, 200);
    // An expired pending must not be listed.
    let stale = make_identity(51, 52, "stale phone", now);
    let (status, stale_begin) = enroll_begin(&state, &stale, "Stale");
    assert_eq!(status, 200);
    let _ = stale_begin;
    {
        let store = state.store.lock().unwrap();
        store
            .connection()
            .execute(
                "UPDATE pairing_codes SET expires_at = 1 WHERE display_name = 'Stale'",
                [],
            )
            .unwrap();
    }
    let resp = enroll_pending_list(&state, &founder.member, &founder.member_pk, "");
    assert_eq!(resp.status, 200, "body: {}", String::from_utf8_lossy(&resp.body));
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    let pending = v["pending"].as_array().expect("pending is a list");
    assert_eq!(pending.len(), 2, "body: {v}");
    let mut by_name: Vec<(String, serde_json::Value)> = pending
        .iter()
        .map(|e| (e["display_name"].as_str().unwrap().to_string(), e.clone()))
        .collect();
    by_name.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(by_name[0].0, "Alex");
    assert_eq!(by_name[0].1["status"], "pending");
    assert_eq!(by_name[0].1["device_label"], "Kid iPhone");
    assert_eq!(by_name[0].1["member_pubkey"], hex_encode(&tagged.member_pk));
    assert_eq!(by_name[0].1["device_pubkey"], hex_encode(&tagged.device_pk));
    assert!(by_name[0].1["cert_hash"].as_str().is_some());
    assert!(by_name[0].1["expires_at"].as_u64().unwrap() > now);
    assert_eq!(by_name[0].1["invite_id"], invite);
    assert_eq!(by_name[1].0, "Sam");
    assert_eq!(by_name[1].1["member_pubkey"], hex_encode(&untagged.member_pk));
    assert!(by_name[1].1.get("invite_id").is_none() || by_name[1].1["invite_id"].is_null());
}

#[test]
fn enroll_pending_list_invite_filter_narrows_to_matches_only() {
    let (state, founder, _recovery) = founder_and_state();
    let now = now_epoch();
    let invite_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let invite_b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let a = make_identity(21, 22, "phone a", now);
    assert_eq!(enroll_begin_with_invite(&state, &a, "Alex", json!(invite_a)).0, 200);
    let b = make_identity(31, 32, "phone b", now);
    assert_eq!(enroll_begin_with_invite(&state, &b, "Sam", json!(invite_b)).0, 200);
    let c = make_identity(41, 42, "phone c", now);
    assert_eq!(enroll_begin(&state, &c, "Jo").0, 200);
    let resp = enroll_pending_list(
        &state,
        &founder.member,
        &founder.member_pk,
        &format!("invite_id={invite_a}"),
    );
    assert_eq!(resp.status, 200, "body: {}", String::from_utf8_lossy(&resp.body));
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    let pending = v["pending"].as_array().expect("pending is a list");
    assert_eq!(pending.len(), 1, "body: {v}");
    assert_eq!(pending[0]["display_name"], "Alex");
    assert_eq!(pending[0]["invite_id"], invite_a);
    // A valid invite nobody carries returns an empty list.
    let resp = enroll_pending_list(
        &state,
        &founder.member,
        &founder.member_pk,
        "invite_id=cccccccccccccccccccccccccccccccc",
    );
    assert_eq!(resp.status, 200);
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["pending"].as_array().unwrap().len(), 0);
    // Malformed filters are a 400.
    for bad in ["", "abc", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "0123456789abcdef0123456789abcdeg"] {
        let resp = enroll_pending_list(
            &state,
            &founder.member,
            &founder.member_pk,
            &format!("invite_id={bad}"),
        );
        assert_eq!(resp.status, 400, "invite_id {bad:?} should be 400");
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert!(v.get("error").is_some(), "body: {v}");
    }
}

#[test]
fn enroll_pending_list_requires_enrolled_member() {
    let (state, founder, _recovery) = founder_and_state();
    let now = now_epoch();
    let newcomer = make_identity(21, 22, "phone", now);
    assert_eq!(enroll_begin(&state, &newcomer, "Alex").0, 200);
    // Unauthenticated.
    let bare = bare_request("GET", "/enroll/pending");
    assert_eq!(handle_request(&state, &bare).status, 401);
    // Correctly self-signed but not registered.
    let stranger = make_identity(41, 42, "phone", now);
    let resp = enroll_pending_list(&state, &stranger.member, &stranger.member_pk, "");
    assert_eq!(resp.status, 401);
    // Registered but with no device (not enrolled).
    {
        let store = state.store.lock().unwrap();
        store.user_register(&stranger.member_pk, "Stranger").unwrap();
    }
    let resp = enroll_pending_list(&state, &stranger.member, &stranger.member_pk, "");
    assert_eq!(resp.status, 403);
    assert!(String::from_utf8(resp.body).unwrap().contains("Not enrolled"));
    // Filtered list is refused the same way.
    let resp = enroll_pending_list(
        &state,
        &stranger.member,
        &stranger.member_pk,
        "invite_id=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    );
    assert_eq!(resp.status, 403);
    // Founder still succeeds.
    let resp = enroll_pending_list(&state, &founder.member, &founder.member_pk, "");
    assert_eq!(resp.status, 200);
}

#[test]
fn enroll_pending_lookup_reports_unknown_expired_and_used_without_details() {
    let (state, founder, _recovery) = founder_and_state();
    let now = now_epoch();
    let resp = enroll_pending(
        &state,
        &founder.member,
        &founder.member_pk,
        "00000000000000000000000000000000",
    );
    assert_eq!(resp.status, 200);
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["status"], "unknown");
    assert!(v.get("display_name").is_none());
    assert!(v.get("cert_hash").is_none());

    let newcomer = make_identity(21, 22, "phone", now);
    let (status, begin) = enroll_begin(&state, &newcomer, "Alex");
    assert_eq!(status, 200);
    let code = begin["code"].as_str().unwrap().to_string();
    {
        let store = state.store.lock().unwrap();
        store.connection().execute("UPDATE pairing_codes SET expires_at = 1", []).unwrap();
    }
    let resp = enroll_pending(&state, &founder.member, &founder.member_pk, &code);
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["status"], "expired");
    assert!(v.get("display_name").is_none());

    let second = make_identity(31, 32, "tablet", now_epoch());
    let (status, begin) = enroll_begin(&state, &second, "Sam");
    assert_eq!(status, 200);
    let code2 = begin["code"].as_str().unwrap().to_string();
    assert_eq!(approve_as_parent(&state, &code2, &founder, &second, now_epoch()).status, 200);
    let resp = enroll_pending(&state, &founder.member, &founder.member_pk, &code2);
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["status"], "approved");
    assert!(v.get("cert_hash").is_none());
    // No code is the list form, not an error: the founder gets
    // the (now empty, since both pairings above are spent) list.
    let req = signed_request(&founder.member, &founder.member_pk, "GET", "/enroll/pending", "", now_epoch());
    let resp = handle_request(&state, &req);
    assert_eq!(resp.status, 200);
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["pending"].as_array().unwrap().len(), 0);
}

#[test]
fn enroll_begin_rejects_a_certificate_that_does_not_match() {
    let (state, _founder, _recovery) = founder_and_state();
    let now = now_epoch();
    let newcomer = make_identity(21, 22, "phone", now);
    let other = make_identity(31, 32, "phone", now);
    // Body names the newcomer but carries someone else's
    // certificate: rejected before any pairing exists.
    let mut req = bare_request("POST", "/enroll/begin");
    req.body = json!({
        "member_pubkey": hex_encode(&newcomer.member_pk),
        "device_pubkey": hex_encode(&newcomer.device_pk),
        "display_name": "Mismatch",
        "device_cert": hex_encode(&other.cert.encode_to_vec()),
    })
    .to_string()
    .into_bytes();
    let resp = handle_request(&state, &req);
    assert_eq!(resp.status, 400);
    let store = state.store.lock().unwrap();
    let count: i64 = store
        .connection()
        .query_row("SELECT COUNT(*) FROM pairing_codes", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 0);
}

// -- invites (removed) ---------------------------------------

#[test]
fn invite_endpoint_is_gone() {
    assert_eq!(route("/enroll/invite"), Route::NotFound);
    let (state, founder, _recovery) = founder_and_state();
    let req = signed_request(
        &founder.member,
        &founder.member_pk,
        "POST",
        "/enroll/invite",
        "",
        now_epoch(),
    );
    assert_eq!(handle_request(&state, &req).status, 404);
    let bare = bare_request("POST", "/enroll/invite");
    assert_eq!(handle_request(&state, &bare).status, 404);
}

#[test]
fn enroll_begin_with_invite_code_is_not_auto_approved() {
    let (state, _founder, _recovery) = founder_and_state();
    let now = now_epoch();
    let newcomer = make_identity(21, 22, "phone", now);
    let mut req = bare_request("POST", "/enroll/begin");
    req.body = json!({
        "member_pubkey": hex_encode(&newcomer.member_pk),
        "device_pubkey": hex_encode(&newcomer.device_pk),
        "display_name": "New Member",
        "device_cert": hex_encode(&newcomer.cert.encode_to_vec()),
        "invite_code": "00000000000000000000000000000000",
    })
    .to_string()
    .into_bytes();
    let resp = handle_request(&state, &req);
    assert_eq!(resp.status, 200);
    let begin: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(begin["status"], "pending");
    let code = begin["code"].as_str().unwrap().to_string();
    assert_eq!(enroll_status(&state, &code), "pending");
    let store = state.store.lock().unwrap();
    assert!(!store.user_exists(&newcomer.member_pk).unwrap());
}

#[test]
fn enroll_begin_is_pending_until_presence_approval() {
    let (state, founder, _recovery) = founder_and_state();
    let now = now_epoch();
    let newcomer = make_identity(21, 22, "phone", now);
    let (status, begin) = enroll_begin(&state, &newcomer, "New Member");
    assert_eq!(status, 200, "begin body: {begin}");
    assert_eq!(begin["status"], "pending");
    let code = begin["code"].as_str().unwrap().to_string();
    assert_eq!(enroll_status(&state, &code), "pending");
    {
        let store = state.store.lock().unwrap();
        assert!(!store.user_exists(&newcomer.member_pk).unwrap());
    }
    let resp = approve_as_parent(&state, &code, &founder, &newcomer, now_epoch());
    assert_eq!(resp.status, 200);
    assert_eq!(enroll_status(&state, &code), "approved");
}

// -- presence challenges -------------------------------------

fn mint_presence_challenge(
    state: &ApiState,
    id: &TestIdentity,
    code: &str,
) -> (u16, serde_json::Value) {
    let body = json!({ "code": code }).to_string().into_bytes();
    let req = signed_request_with_body(
        &id.member,
        &id.member_pk,
        "POST",
        "/enroll/presence-challenge",
        "",
        now_epoch(),
        &body,
    );
    let resp = handle_request(state, &req);
    let value: serde_json::Value =
        serde_json::from_slice(&resp.body).unwrap_or(serde_json::Value::Null);
    (resp.status, value)
}

/// Joiner device signature over the presence transcript for
/// `code`'s enrollment (canonical id = pairing code_hash).
fn presence_signature(
    joiner: &TestIdentity,
    nonce_hex: &str,
    code: &str,
    parent: &TestIdentity,
) -> String {
    let nonce_vec = hex_decode(nonce_hex).unwrap();
    let nonce: [u8; 32] = nonce_vec.as_slice().try_into().unwrap();
    let enrollment_id = pairing_code_hash(code);
    let digest =
        crate::identity::presence_digest(&nonce, &enrollment_id, &parent.device_pk);
    hex_encode(&joiner.device.sign(&digest).to_bytes())
}

fn approve_as_parent_with_presence(
    state: &ApiState,
    code: &str,
    approver: &TestIdentity,
    target: &TestIdentity,
    timestamp: u64,
    nonce_hex: &str,
    presence_sig_hex: &str,
) -> Response {
    let cert_hash: [u8; 32] = Sha256::digest(target.cert.encode_to_vec()).into();
    let digest = crate::identity::enrollment_approval_digest(
        &target.member_pk,
        &target.device_pk,
        &cert_hash,
        timestamp,
    );
    let signature = approver.device.sign(&digest).to_bytes();
    approve_with_body(
        state,
        json!({
            "code": code,
            "timestamp": timestamp,
            "signature": hex_encode(&signature),
            "approver_member_pubkey": hex_encode(&approver.member_pk),
            "approver_device_pubkey": hex_encode(&approver.device_pk),
            "presence_nonce": nonce_hex,
            "presence_signature": presence_sig_hex,
        }),
    )
}

fn approve_v2_as_parent(
    state: &ApiState,
    code: &str,
    approver: &TestIdentity,
    target: &TestIdentity,
    timestamp: u64,
    role_text: &str,
    sponsor: Option<&[u8; 32]>,
) -> Response {
    let (mint_status, mint) = mint_presence_challenge(state, approver, code);
    assert_eq!(mint_status, 200, "mint body: {mint}");
    let nonce = mint["nonce"].as_str().unwrap().to_string();
    let sig = presence_signature(target, &nonce, code, approver);
    let cert_hash: [u8; 32] = Sha256::digest(target.cert.encode_to_vec()).into();
    let role_byte = match role_text {
        "super_user" => crate::identity::ENROLL_ROLE_BYTE_SUPER_USER,
        "fledgling" => crate::identity::ENROLL_ROLE_BYTE_FLEDGLING,
        _ => crate::identity::ENROLL_ROLE_BYTE_USER,
    };
    let sponsor_or_zero = sponsor.copied().unwrap_or([0u8; 32]);
    let digest = crate::identity::enrollment_approval_digest_v2(
        &target.member_pk,
        &target.device_pk,
        &cert_hash,
        timestamp,
        role_byte,
        &sponsor_or_zero,
    );
    let signature = approver.device.sign(&digest).to_bytes();
    let mut body = json!({
        "code": code,
        "timestamp": timestamp,
        "signature": hex_encode(&signature),
        "approver_member_pubkey": hex_encode(&approver.member_pk),
        "approver_device_pubkey": hex_encode(&approver.device_pk),
        "presence_nonce": nonce,
        "presence_signature": sig,
        "approval_version": 2,
        "role": role_text,
    });
    if let Some(s) = sponsor {
        body["fledgling_sponsor_member_pubkey"] = json!(hex_encode(s));
    }
    approve_with_body(state, body)
}

fn approve_v3_as_parent(
    state: &ApiState,
    code: &str,
    approver: &TestIdentity,
    target: &TestIdentity,
    timestamp: u64,
    role_text: &str,
    kind_text: &str,
) -> Response {
    let (mint_status, mint) = mint_presence_challenge(state, approver, code);
    assert_eq!(mint_status, 200, "mint body: {mint}");
    let nonce = mint["nonce"].as_str().unwrap().to_string();
    let sig = presence_signature(target, &nonce, code, approver);
    let cert_hash: [u8; 32] = Sha256::digest(target.cert.encode_to_vec()).into();
    let role_byte = match role_text {
        "super_user" => crate::identity::ENROLL_ROLE_BYTE_SUPER_USER,
        "fledgling" => crate::identity::ENROLL_ROLE_BYTE_FLEDGLING,
        _ => crate::identity::ENROLL_ROLE_BYTE_USER,
    };
    let kind_byte = if kind_text == "helper" {
        crate::identity::ENROLL_KIND_BYTE_HELPER
    } else {
        crate::identity::ENROLL_KIND_BYTE_RESIDENT
    };
    let digest = crate::identity::enrollment_approval_digest_v3(
        &target.member_pk,
        &target.device_pk,
        &cert_hash,
        timestamp,
        role_byte,
        &[0u8; 32],
        kind_byte,
    );
    let signature = approver.device.sign(&digest).to_bytes();
    approve_with_body(
        state,
        json!({
            "code": code,
            "timestamp": timestamp,
            "signature": hex_encode(&signature),
            "approver_member_pubkey": hex_encode(&approver.member_pk),
            "approver_device_pubkey": hex_encode(&approver.device_pk),
            "presence_nonce": nonce,
            "presence_signature": sig,
            "approval_version": 3,
            "role": role_text,
            "membership_kind": kind_text,
        }),
    )
}

#[test]
fn legacy_v1_approval_ignores_unsigned_body_role() {
    let (state, founder, _recovery) = founder_and_state();
    let now = now_epoch();
    let newcomer = make_identity(21, 22, "phone", now);
    let (status, begin) = enroll_begin(&state, &newcomer, "New Member");
    assert_eq!(status, 200);
    let code = begin["code"].as_str().unwrap().to_string();
    let (mint_status, mint) = mint_presence_challenge(&state, &founder, &code);
    assert_eq!(mint_status, 200);
    let nonce = mint["nonce"].as_str().unwrap().to_string();
    let sig = presence_signature(&newcomer, &nonce, &code, &founder);
    let cert_hash: [u8; 32] = Sha256::digest(newcomer.cert.encode_to_vec()).into();
    let ts = now_epoch();
    let digest = crate::identity::enrollment_approval_digest(
        &newcomer.member_pk,
        &newcomer.device_pk,
        &cert_hash,
        ts,
    );
    let signature = founder.device.sign(&digest).to_bytes();
    // v1 signature, but the unsigned body tries to claim admin.
    let resp = approve_with_body(
        &state,
        json!({
            "code": code,
            "timestamp": ts,
            "signature": hex_encode(&signature),
            "approver_member_pubkey": hex_encode(&founder.member_pk),
            "approver_device_pubkey": hex_encode(&founder.device_pk),
            "presence_nonce": nonce,
            "presence_signature": sig,
            "role": "super_user",
        }),
    );
    assert_eq!(resp.status, 200, "body: {}", String::from_utf8_lossy(&resp.body));
    let store = state.store.lock().unwrap();
    assert_eq!(
        store.member_role_get(&newcomer.member_pk).unwrap(),
        crate::family::tables::HouseholdMemberRole::User
    );
}

#[test]
fn v2_approval_enrolls_signed_super_user_by_founder() {
    let (state, founder, _recovery) = founder_and_state();
    let now = now_epoch();
    let newcomer = make_identity(21, 22, "phone", now);
    let (status, begin) = enroll_begin(&state, &newcomer, "Admin");
    assert_eq!(status, 200);
    let code = begin["code"].as_str().unwrap().to_string();
    let resp = approve_v2_as_parent(
        &state, &code, &founder, &newcomer, now_epoch(), "super_user", None,
    );
    assert_eq!(resp.status, 200, "body: {}", String::from_utf8_lossy(&resp.body));
    let store = state.store.lock().unwrap();
    assert_eq!(
        store.member_role_get(&newcomer.member_pk).unwrap(),
        crate::family::tables::HouseholdMemberRole::SuperUser
    );
}

#[test]
fn v3_helper_enrollment_grants_admin_without_residency() {
    let (state, founder, _recovery) = founder_and_state();
    let now = now_epoch();
    let helper = make_identity(41, 42, "phone", now);
    let (status, begin) = enroll_begin(&state, &helper, "Helper");
    assert_eq!(status, 200);
    let code = begin["code"].as_str().unwrap().to_string();
    let resp = approve_v3_as_parent(
        &state, &code, &founder, &helper, now_epoch(), "user", "helper",
    );
    assert_eq!(resp.status, 200, "body: {}", String::from_utf8_lossy(&resp.body));
    let body: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(body["membership_kind"], "helper");
    {
        let store = state.store.lock().unwrap();
        assert_eq!(
            store.member_kind_get(&helper.member_pk).unwrap(),
            crate::family::tables::MembershipKind::Helper
        );
        assert_eq!(
            store.member_role_get(&helper.member_pk).unwrap(),
            crate::family::tables::HouseholdMemberRole::User
        );
        assert!(store.member_is_admin(&helper.member_pk).unwrap());
        assert!(store.admin_member_pubkeys().unwrap().contains(&helper.member_pk));
        // Roster export carries the kind (household replication).
        let rows = store.roster_users_list().unwrap();
        let row = rows.iter().find(|r| r.pubkey == helper.member_pk).unwrap();
        assert_eq!(row.membership_kind, crate::family::tables::MembershipKind::Helper);
    }
    // Helper is excluded from the resident list `/users`.
    let req = signed_request(
        &founder.member,
        &founder.member_pk,
        "GET",
        "/users",
        "",
        now_epoch(),
    );
    let resp = handle_request(&state, &req);
    assert_eq!(resp.status, 200, "users: {}", String::from_utf8_lossy(&resp.body));
    let users: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    let pks: Vec<&str> = users["users"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|u| u["pubkey"].as_str())
        .collect();
    assert!(pks.contains(&hex_encode(&founder.member_pk).as_str()));
    assert!(!pks.contains(&hex_encode(&helper.member_pk).as_str()));
    // The helper can approve a resident enrollment (admin power).
    let resident = make_identity(51, 52, "phone", now_epoch());
    let (status, begin) = enroll_begin(&state, &resident, "Resident");
    assert_eq!(status, 200);
    let code = begin["code"].as_str().unwrap().to_string();
    let resp = approve_as_parent(&state, &code, &helper, &resident, now_epoch());
    assert_eq!(resp.status, 200, "helper approve: {}", String::from_utf8_lossy(&resp.body));
    let store = state.store.lock().unwrap();
    assert!(store.user_exists(&resident.member_pk).unwrap());
    assert_eq!(
        store.member_kind_get(&resident.member_pk).unwrap(),
        crate::family::tables::MembershipKind::Resident
    );
}

#[test]
fn helper_enrollment_requires_v3_and_rejects_fledgling_kind() {
    let (state, founder, _recovery) = founder_and_state();
    let now = now_epoch();
    // v2 signature does not bind kind: helper request is refused, not downgraded.
    let newcomer = make_identity(61, 62, "phone", now);
    let (status, begin) = enroll_begin(&state, &newcomer, "WouldBeHelper");
    assert_eq!(status, 200);
    let code = begin["code"].as_str().unwrap().to_string();
    let (mint_status, mint) = mint_presence_challenge(&state, &founder, &code);
    assert_eq!(mint_status, 200);
    let nonce = mint["nonce"].as_str().unwrap().to_string();
    let sig = presence_signature(&newcomer, &nonce, &code, &founder);
    let cert_hash: [u8; 32] = Sha256::digest(newcomer.cert.encode_to_vec()).into();
    let ts = now_epoch();
    let digest = crate::identity::enrollment_approval_digest_v2(
        &newcomer.member_pk,
        &newcomer.device_pk,
        &cert_hash,
        ts,
        crate::identity::ENROLL_ROLE_BYTE_USER,
        &[0u8; 32],
    );
    let signature = founder.device.sign(&digest).to_bytes();
    let resp = approve_with_body(
        &state,
        json!({
            "code": code,
            "timestamp": ts,
            "signature": hex_encode(&signature),
            "approver_member_pubkey": hex_encode(&founder.member_pk),
            "approver_device_pubkey": hex_encode(&founder.device_pk),
            "presence_nonce": nonce,
            "presence_signature": sig,
            "approval_version": 2,
            "role": "user",
            "membership_kind": "helper",
        }),
    );
    assert_eq!(resp.status, 400, "body: {}", String::from_utf8_lossy(&resp.body));
    assert!(!state.store.lock().unwrap().user_exists(&newcomer.member_pk).unwrap());
    // Helper + fledgling is contradictory and refused at v3 too.
    let kid = make_identity(71, 72, "phone", now_epoch());
    let (status, begin) = enroll_begin(&state, &kid, "Kid");
    assert_eq!(status, 200);
    let code = begin["code"].as_str().unwrap().to_string();
    let resp = approve_v3_as_parent(
        &state, &code, &founder, &kid, now_epoch(), "fledgling", "helper",
    );
    assert_eq!(resp.status, 400, "body: {}", String::from_utf8_lossy(&resp.body));
    assert!(!state.store.lock().unwrap().user_exists(&kid.member_pk).unwrap());
    // Invalid kind values are refused, never silently resident.
    assert_eq!(
        parse_membership_kind(&json!({"membership_kind": "ghost"})),
        Err("invalid membership_kind")
    );
}

#[test]
fn helper_admin_role_change_and_monitoring_target_refused() {
    let state = empty_state();
    let founder = group_test_member(&state, "Founder");
    let helper = group_test_member(&state, "Helper");
    let kid = group_test_member(&state, "Kid");
    let now = now_epoch();
    {
        let store = state.store.lock().unwrap();
        store
            .member_membership_kind_set(&helper.member_pk, crate::family::tables::MembershipKind::Helper, now)
            .unwrap();
        store.monitoring_set(true, &founder.member_pk, now).unwrap();
    }
    // `/family/roles`: helper marked as helper, absent from residents.
    let resp = handle_request(&state, &signed_get(&founder, "/family/roles", ""));
    assert_eq!(resp.status, 200);
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    let helper_row = v["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["member_pubkey"] == hex_encode(&helper.member_pk))
        .expect("helper in members");
    assert_eq!(helper_row["membership_kind"], "helper");
    assert!(v["residents"]
        .as_array()
        .unwrap()
        .iter()
        .all(|m| m["member_pubkey"] != hex_encode(&helper.member_pk)));
    // Helper (role `user`, admin by kind) changes kid's role attempt:
    // set kid to fledgling needs sponsor; use role user->user via
    // founder first making kid fledgling is complex, so helper sets
    // a plain resident's role to user (idempotent admin action) and
    // a non-founder kind change is refused.
    let resp = handle_request(
        &state,
        &signed_json(
            &helper,
            "POST",
            "/family/roles",
            json!({"member_pubkey": hex_encode(&kid.member_pk), "role": "user"}),
        ),
    );
    assert_eq!(resp.status, 200, "helper role change: {}", String::from_utf8_lossy(&resp.body));
    // Helper cannot be set as a monitoring/visibility target.
    let resp = handle_request(
        &state,
        &signed_json(
            &founder,
            "PUT",
            "/family/visibility",
            json!({"member_pubkey": hex_encode(&helper.member_pk), "level": "full", "monitored": true}),
        ),
    );
    assert_eq!(resp.status, 403, "helper visibility: {}", String::from_utf8_lossy(&resp.body));
    assert!(String::from_utf8_lossy(&resp.body).contains("Helper"));
    // Monitoring reads on a helper target are refused too.
    let resp = handle_request(
        &state,
        &signed_get(
            &founder,
            "/monitoring/conversations",
            &format!("member={}", hex_encode(&helper.member_pk)),
        ),
    );
    assert_eq!(resp.status, 403, "helper monitoring: {}", String::from_utf8_lossy(&resp.body));
    // Store layer also fails closed.
    let store = state.store.lock().unwrap();
    assert!(store
        .visibility_set(
            &helper.member_pk,
            crate::visibility::tables::VisibilityLevel::Full,
            true,
            &founder.member_pk,
            now,
        )
        .is_err());
    assert_eq!(
        store.visibility_effective_get(&helper.member_pk).unwrap(),
        crate::visibility::tables::VisibilityLevel::None
    );
}

#[test]
fn v2_approval_role_tamper_is_rejected() {
    let (state, founder, _recovery) = founder_and_state();
    let now = now_epoch();
    let newcomer = make_identity(21, 22, "phone", now);
    let (status, begin) = enroll_begin(&state, &newcomer, "New Member");
    assert_eq!(status, 200);
    let code = begin["code"].as_str().unwrap().to_string();
    let (mint_status, mint) = mint_presence_challenge(&state, &founder, &code);
    assert_eq!(mint_status, 200);
    let nonce = mint["nonce"].as_str().unwrap().to_string();
    let sig = presence_signature(&newcomer, &nonce, &code, &founder);
    let cert_hash: [u8; 32] = Sha256::digest(newcomer.cert.encode_to_vec()).into();
    let ts = now_epoch();
    // Approver signs plain `user`; body then claims `super_user`.
    let digest = crate::identity::enrollment_approval_digest_v2(
        &newcomer.member_pk,
        &newcomer.device_pk,
        &cert_hash,
        ts,
        crate::identity::ENROLL_ROLE_BYTE_USER,
        &[0u8; 32],
    );
    let signature = founder.device.sign(&digest).to_bytes();
    let resp = approve_with_body(
        &state,
        json!({
            "code": code,
            "timestamp": ts,
            "signature": hex_encode(&signature),
            "approver_member_pubkey": hex_encode(&founder.member_pk),
            "approver_device_pubkey": hex_encode(&founder.device_pk),
            "presence_nonce": nonce,
            "presence_signature": sig,
            "approval_version": 2,
            "role": "super_user",
        }),
    );
    assert_eq!(resp.status, 401, "body: {}", String::from_utf8_lossy(&resp.body));
    let store = state.store.lock().unwrap();
    assert!(!store.user_exists(&newcomer.member_pk).unwrap());
}

#[test]
fn v2_super_user_requires_founder_not_merely_admin() {
    let (state, founder, _recovery) = founder_and_state();
    let now = now_epoch();
    // Founder enrolls an admin via v2.
    let admin = make_identity(21, 22, "phone", now);
    let (status, begin) = enroll_begin(&state, &admin, "Admin");
    assert_eq!(status, 200);
    let code = begin["code"].as_str().unwrap().to_string();
    let resp = approve_v2_as_parent(
        &state, &code, &founder, &admin, now_epoch(), "super_user", None,
    );
    assert_eq!(resp.status, 200, "body: {}", String::from_utf8_lossy(&resp.body));
    // That admin (super_user, not founder) cannot enroll another admin.
    let newcomer = make_identity(31, 32, "phone", now_epoch());
    let (status, begin) = enroll_begin(&state, &newcomer, "Second Admin");
    assert_eq!(status, 200);
    let code = begin["code"].as_str().unwrap().to_string();
    let resp = approve_v2_as_parent(
        &state, &code, &admin, &newcomer, now_epoch(), "super_user", None,
    );
    assert_eq!(resp.status, 403, "body: {}", String::from_utf8_lossy(&resp.body));
    assert!(String::from_utf8_lossy(&resp.body).contains("Only the founder"));
    let store = state.store.lock().unwrap();
    assert!(!store.user_exists(&newcomer.member_pk).unwrap());
}

#[test]
fn v2_fledgling_enrolls_with_signed_sponsor() {
    let (state, founder, _recovery) = founder_and_state();
    let now = now_epoch();
    let newcomer = make_identity(21, 22, "phone", now);
    let (status, begin) = enroll_begin(&state, &newcomer, "Kid");
    assert_eq!(status, 200);
    let code = begin["code"].as_str().unwrap().to_string();
    let resp = approve_v2_as_parent(
        &state,
        &code,
        &founder,
        &newcomer,
        now_epoch(),
        "fledgling",
        Some(&founder.member_pk),
    );
    assert_eq!(resp.status, 200, "body: {}", String::from_utf8_lossy(&resp.body));
    let store = state.store.lock().unwrap();
    assert_eq!(
        store.member_role_get(&newcomer.member_pk).unwrap(),
        crate::family::tables::HouseholdMemberRole::Fledgling
    );
}

#[test]
fn presence_challenge_mint_by_parent_succeeds_and_stores_only_the_hash() {
    let (state, founder, _recovery) = founder_and_state();
    let now = now_epoch();
    let newcomer = make_identity(21, 22, "phone", now);
    let (status, begin) = enroll_begin(&state, &newcomer, "New Member");
    assert_eq!(status, 200);
    let code = begin["code"].as_str().unwrap().to_string();
    let before = now_epoch();
    let (status, body) = mint_presence_challenge(&state, &founder, &code);
    let after = now_epoch();
    assert_eq!(status, 200, "mint body: {body}");
    let nonce = body["nonce"].as_str().unwrap().to_string();
    assert_eq!(nonce.len(), 64);
    assert!(nonce.chars().all(|c| c.is_ascii_hexdigit()));
    let expires_at = body["expires_at"].as_u64().unwrap();
    assert!(expires_at >= before + PRESENCE_CHALLENGE_TTL_SECONDS);
    assert!(expires_at <= after + PRESENCE_CHALLENGE_TTL_SECONDS);
    // Only the hash is stored, bound to this enrollment.
    let store = state.store.lock().unwrap();
    let record = store
        .presence_challenge_get(&pairing_code_hash(&code))
        .unwrap()
        .expect("challenge stored");
    let nonce_bytes = hex_decode(&nonce).unwrap();
    let expected_hash: [u8; 32] = Sha256::digest(&nonce_bytes).into();
    assert_eq!(record.nonce_hash, expected_hash);
    assert_ne!(record.nonce_hash.to_vec(), nonce_bytes);
    assert_eq!(record.status, "pending");
    assert_eq!(record.expires_at, expires_at);
    // A second mint replaces the first: one live challenge.
    drop(store);
    let (status, body2) = mint_presence_challenge(&state, &founder, &code);
    assert_eq!(status, 200);
    assert_ne!(body2["nonce"].as_str().unwrap(), nonce);
    let store = state.store.lock().unwrap();
    let record2 = store
        .presence_challenge_get(&pairing_code_hash(&code))
        .unwrap()
        .unwrap();
    let nonce2 = hex_decode(body2["nonce"].as_str().unwrap()).unwrap();
    let hash2: [u8; 32] = Sha256::digest(&nonce2).into();
    assert_eq!(record2.nonce_hash, hash2);
}

#[test]
fn presence_challenge_mint_by_non_parent_is_refused() {
    let (state, _founder, _recovery) = founder_and_state();
    let now = now_epoch();
    let newcomer = make_identity(21, 22, "phone", now);
    let (status, begin) = enroll_begin(&state, &newcomer, "New Member");
    assert_eq!(status, 200);
    let code = begin["code"].as_str().unwrap().to_string();
    // Unauthenticated.
    let mut bare = bare_request("POST", "/enroll/presence-challenge");
    bare.body = json!({ "code": code }).to_string().into_bytes();
    assert_eq!(handle_request(&state, &bare).status, 401);
    // Correctly self-signed but never registered.
    let stranger = make_identity(41, 42, "phone", now);
    let (status, _body) = mint_presence_challenge(&state, &stranger, &code);
    assert_eq!(status, 401);
    // Registered but no device: not an enrolled parent.
    {
        let store = state.store.lock().unwrap();
        store.user_register(&stranger.member_pk, "Stranger").unwrap();
    }
    let (status, body) = mint_presence_challenge(&state, &stranger, &code);
    assert_eq!(status, 403, "mint body: {body}");
    assert!(body["error"]
        .as_str()
        .unwrap()
        .contains("Only household admins"));
    // No challenge was created by any refused attempt.
    let store = state.store.lock().unwrap();
    let count: i64 = store
        .connection()
        .query_row("SELECT COUNT(*) FROM presence_challenges", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 0);
}

#[test]
fn approve_with_valid_presence_signature_succeeds_and_consumes_challenge() {
    let (state, founder, _recovery) = founder_and_state();
    let now = now_epoch();
    let newcomer = make_identity(21, 22, "phone", now);
    let (status, begin) = enroll_begin(&state, &newcomer, "New Member");
    assert_eq!(status, 200);
    let code = begin["code"].as_str().unwrap().to_string();
    let (status, mint) = mint_presence_challenge(&state, &founder, &code);
    assert_eq!(status, 200, "mint body: {mint}");
    let nonce = mint["nonce"].as_str().unwrap().to_string();
    let sig = presence_signature(&newcomer, &nonce, &code, &founder);
    let resp = approve_as_parent_with_presence(
        &state,
        &code,
        &founder,
        &newcomer,
        now_epoch(),
        &nonce,
        &sig,
    );
    assert_eq!(
        resp.status, 200,
        "approve body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    assert_eq!(enroll_status(&state, &code), "approved");
    let store = state.store.lock().unwrap();
    assert!(store.user_exists(&newcomer.member_pk).unwrap());
    let challenge = store
        .presence_challenge_get(&pairing_code_hash(&code))
        .unwrap()
        .unwrap();
    assert_eq!(challenge.status, "used");
    assert!(challenge.used_at.is_some());
}

fn mint_presence_challenge_by_code_hash(
    state: &ApiState,
    id: &TestIdentity,
    code_hash_hex: &str,
) -> (u16, serde_json::Value) {
    let body = json!({ "code_hash": code_hash_hex }).to_string().into_bytes();
    let req = signed_request_with_body(
        &id.member,
        &id.member_pk,
        "POST",
        "/enroll/presence-challenge",
        "",
        now_epoch(),
        &body,
    );
    let resp = handle_request(state, &req);
    let value: serde_json::Value =
        serde_json::from_slice(&resp.body).unwrap_or(serde_json::Value::Null);
    (resp.status, value)
}

fn mint_presence_challenge_with_body(
    state: &ApiState,
    id: &TestIdentity,
    body: serde_json::Value,
) -> (u16, serde_json::Value) {
    let bytes = body.to_string().into_bytes();
    let req = signed_request_with_body(
        &id.member,
        &id.member_pk,
        "POST",
        "/enroll/presence-challenge",
        "",
        now_epoch(),
        &bytes,
    );
    let resp = handle_request(state, &req);
    let value: serde_json::Value =
        serde_json::from_slice(&resp.body).unwrap_or(serde_json::Value::Null);
    (resp.status, value)
}

fn approve_as_parent_by_code_hash_with_presence(
    state: &ApiState,
    code_hash_hex: &str,
    approver: &TestIdentity,
    target: &TestIdentity,
    timestamp: u64,
    nonce_hex: &str,
    presence_sig_hex: &str,
) -> Response {
    let cert_hash: [u8; 32] = Sha256::digest(target.cert.encode_to_vec()).into();
    let digest = crate::identity::enrollment_approval_digest(
        &target.member_pk,
        &target.device_pk,
        &cert_hash,
        timestamp,
    );
    let signature = approver.device.sign(&digest).to_bytes();
    approve_with_body(
        state,
        json!({
            "code_hash": code_hash_hex,
            "timestamp": timestamp,
            "signature": hex_encode(&signature),
            "approver_member_pubkey": hex_encode(&approver.member_pk),
            "approver_device_pubkey": hex_encode(&approver.device_pk),
            "presence_nonce": nonce_hex,
            "presence_signature": presence_sig_hex,
        }),
    )
}

#[test]
fn pending_entry_carries_code_hash_matching_code_and_list_form() {
    let (state, founder, _recovery) = founder_and_state();
    let now = now_epoch();
    let newcomer = make_identity(21, 22, "Kid iPhone", now);
    let (status, begin) = enroll_begin(&state, &newcomer, "Alex");
    assert_eq!(status, 200);
    let code = begin["code"].as_str().unwrap().to_string();
    let expected = hex_encode(&pairing_code_hash(&code));
    // By-code form.
    let resp = enroll_pending(&state, &founder.member, &founder.member_pk, &code);
    assert_eq!(resp.status, 200);
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["code_hash"], expected);
    // List form carries the same hash.
    let resp = enroll_pending_list(&state, &founder.member, &founder.member_pk, "");
    assert_eq!(resp.status, 200);
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    let pending = v["pending"].as_array().unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0]["code_hash"], expected);
    // Bluetooth identity token is the first 8 bytes of the hash.
    let hash_bytes = pairing_code_hash(&code);
    assert_eq!(&expected[..16], hex_encode(&hash_bytes[..8]));
}

#[test]
fn presence_challenge_by_code_hash_nonce_is_consumed_by_approve_by_code_hash() {
    let (state, founder, _recovery) = founder_and_state();
    let now = now_epoch();
    let newcomer = make_identity(21, 22, "phone", now);
    let (status, begin) = enroll_begin(&state, &newcomer, "New Member");
    assert_eq!(status, 200);
    let code = begin["code"].as_str().unwrap().to_string();
    let code_hash_hex = hex_encode(&pairing_code_hash(&code));
    let (status, mint) = mint_presence_challenge_by_code_hash(&state, &founder, &code_hash_hex);
    assert_eq!(status, 200, "mint body: {mint}");
    let nonce = mint["nonce"].as_str().unwrap().to_string();
    // Challenge is stored under the same code_hash.
    {
        let store = state.store.lock().unwrap();
        let record = store
            .presence_challenge_get(&pairing_code_hash(&code))
            .unwrap()
            .expect("challenge stored by code_hash");
        let nonce_bytes = hex_decode(&nonce).unwrap();
        let expected_hash: [u8; 32] = Sha256::digest(&nonce_bytes).into();
        assert_eq!(record.nonce_hash, expected_hash);
    }
    let sig = presence_signature(&newcomer, &nonce, &code, &founder);
    let resp = approve_as_parent_by_code_hash_with_presence(
        &state,
        &code_hash_hex,
        &founder,
        &newcomer,
        now_epoch(),
        &nonce,
        &sig,
    );
    assert_eq!(
        resp.status, 200,
        "approve body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    assert_eq!(enroll_status(&state, &code), "approved");
    let store = state.store.lock().unwrap();
    assert!(store.user_exists(&newcomer.member_pk).unwrap());
    let challenge = store
        .presence_challenge_get(&pairing_code_hash(&code))
        .unwrap()
        .unwrap();
    assert_eq!(challenge.status, "used");
}

#[test]
fn approve_by_raw_code_still_works_after_code_hash_support() {
    // Mint by raw code, approve by raw code (pre-existing flow).
    let (state, founder, _recovery) = founder_and_state();
    let now = now_epoch();
    let newcomer = make_identity(21, 22, "phone", now);
    let (status, begin) = enroll_begin(&state, &newcomer, "New Member");
    assert_eq!(status, 200);
    let code = begin["code"].as_str().unwrap().to_string();
    let (status, mint) = mint_presence_challenge(&state, &founder, &code);
    assert_eq!(status, 200, "mint body: {mint}");
    let nonce = mint["nonce"].as_str().unwrap().to_string();
    let sig = presence_signature(&newcomer, &nonce, &code, &founder);
    let resp = approve_as_parent_with_presence(
        &state,
        &code,
        &founder,
        &newcomer,
        now_epoch(),
        &nonce,
        &sig,
    );
    assert_eq!(resp.status, 200, "body: {}", String::from_utf8_lossy(&resp.body));
    assert_eq!(enroll_status(&state, &code), "approved");
    let store = state.store.lock().unwrap();
    assert!(store.user_exists(&newcomer.member_pk).unwrap());
}

#[test]
fn presence_challenge_and_approve_reject_malformed_code_hash() {
    let (state, founder, _recovery) = founder_and_state();
    let now = now_epoch();
    let newcomer = make_identity(21, 22, "phone", now);
    let (status, begin) = enroll_begin(&state, &newcomer, "New Member");
    assert_eq!(status, 200);
    let code = begin["code"].as_str().unwrap().to_string();
    let valid_hash = hex_encode(&pairing_code_hash(&code));
    let malformed: Vec<serde_json::Value> = vec![
        json!("abc"),
        json!(""),
        json!(valid_hash[..63].to_string()),
        json!(format!("{valid_hash}0")),
        json!(valid_hash.to_ascii_uppercase()),
        json!(format!("{}g", &valid_hash[..63])),
        json!(123),
        json!(true),
    ];
    for bad in &malformed {
        let (status, body) = mint_presence_challenge_with_body(
            &state,
            &founder,
            json!({ "code_hash": bad }),
        );
        assert_eq!(status, 400, "code_hash {bad} should be 400, body: {body}");
        assert!(body.get("error").is_some(), "body: {body}");
    }
    // Approve with a malformed code_hash is also a 400 and enrolls nothing.
    for bad in &malformed {
        let cert_hash: [u8; 32] = Sha256::digest(newcomer.cert.encode_to_vec()).into();
        let timestamp = now_epoch();
        let digest = crate::identity::enrollment_approval_digest(
            &newcomer.member_pk,
            &newcomer.device_pk,
            &cert_hash,
            timestamp,
        );
        let signature = founder.device.sign(&digest).to_bytes();
        let resp = approve_with_body(
            &state,
            json!({
                "code_hash": bad,
                "timestamp": timestamp,
                "signature": hex_encode(&signature),
                "approver_member_pubkey": hex_encode(&founder.member_pk),
                "approver_device_pubkey": hex_encode(&founder.device_pk),
                "presence_nonce": hex_encode(&[7u8; 32]),
                "presence_signature": hex_encode(&[8u8; 64]),
            }),
        );
        assert_eq!(resp.status, 400, "approve code_hash {bad} should be 400");
    }
    let store = state.store.lock().unwrap();
    assert!(!store.user_exists(&newcomer.member_pk).unwrap());
    drop(store);
    assert_eq!(enroll_status(&state, &code), "pending");
    // No challenge was minted by the malformed attempts.
    let store = state.store.lock().unwrap();
    assert!(store
        .presence_challenge_get(&pairing_code_hash(&code))
        .unwrap()
        .is_none());
}

#[test]
fn presence_challenge_and_approve_require_exactly_one_identifier() {
    let (state, founder, _recovery) = founder_and_state();
    let now = now_epoch();
    let newcomer = make_identity(21, 22, "phone", now);
    let (status, begin) = enroll_begin(&state, &newcomer, "New Member");
    assert_eq!(status, 200);
    let code = begin["code"].as_str().unwrap().to_string();
    let valid_hash = hex_encode(&pairing_code_hash(&code));
    // Neither.
    let (status, body) = mint_presence_challenge_with_body(&state, &founder, json!({}));
    assert_eq!(status, 400, "body: {body}");
    // Both.
    let (status, body) = mint_presence_challenge_with_body(
        &state,
        &founder,
        json!({ "code": code, "code_hash": valid_hash }),
    );
    assert_eq!(status, 400, "body: {body}");
    // Approve: neither.
    let resp = approve_with_body(
        &state,
        json!({
            "timestamp": now_epoch(),
            "signature": hex_encode(&[1u8; 64]),
            "approver_member_pubkey": hex_encode(&founder.member_pk),
            "approver_device_pubkey": hex_encode(&founder.device_pk),
        }),
    );
    assert_eq!(resp.status, 400);
    // Approve: both.
    let resp = approve_with_body(
        &state,
        json!({
            "code": code,
            "code_hash": valid_hash,
            "timestamp": now_epoch(),
            "signature": hex_encode(&[1u8; 64]),
            "approver_member_pubkey": hex_encode(&founder.member_pk),
            "approver_device_pubkey": hex_encode(&founder.device_pk),
        }),
    );
    assert_eq!(resp.status, 400);
    let store = state.store.lock().unwrap();
    assert!(!store.user_exists(&newcomer.member_pk).unwrap());
}

#[test]
fn approve_with_wrong_presence_signature_is_refused() {
    let (state, founder, _recovery) = founder_and_state();
    let now = now_epoch();
    let newcomer = make_identity(21, 22, "phone", now);
    let (status, begin) = enroll_begin(&state, &newcomer, "New Member");
    assert_eq!(status, 200);
    let code = begin["code"].as_str().unwrap().to_string();
    let (status, mint) = mint_presence_challenge(&state, &founder, &code);
    assert_eq!(status, 200);
    let nonce = mint["nonce"].as_str().unwrap().to_string();
    // Signed by the wrong key (the parent member key, not the
    // joiner device key).
    let nonce_bytes: [u8; 32] = hex_decode(&nonce)
        .unwrap()
        .as_slice()
        .try_into()
        .unwrap();
    let digest = crate::identity::presence_digest(
        &nonce_bytes,
        &pairing_code_hash(&code),
        &founder.device_pk,
    );
    let bad_sig = hex_encode(&founder.member.sign(&digest).to_bytes());
    let resp = approve_as_parent_with_presence(
        &state,
        &code,
        &founder,
        &newcomer,
        now_epoch(),
        &nonce,
        &bad_sig,
    );
    assert!((400..500).contains(&resp.status), "status {}", resp.status);
    assert!(String::from_utf8_lossy(&resp.body).contains("presence"));
    let store = state.store.lock().unwrap();
    assert!(!store.user_exists(&newcomer.member_pk).unwrap());
    drop(store);
    assert_eq!(enroll_status(&state, &code), "pending");
}

#[test]
fn approve_with_expired_presence_challenge_is_refused() {
    let (state, founder, _recovery) = founder_and_state();
    let now = now_epoch();
    let newcomer = make_identity(21, 22, "phone", now);
    let (status, begin) = enroll_begin(&state, &newcomer, "New Member");
    assert_eq!(status, 200);
    let code = begin["code"].as_str().unwrap().to_string();
    let (status, mint) = mint_presence_challenge(&state, &founder, &code);
    assert_eq!(status, 200);
    let nonce = mint["nonce"].as_str().unwrap().to_string();
    // Force the challenge past its 2-minute expiry.
    {
        let store = state.store.lock().unwrap();
        store
            .connection()
            .execute("UPDATE presence_challenges SET expires_at = 1", [])
            .unwrap();
    }
    let sig = presence_signature(&newcomer, &nonce, &code, &founder);
    let resp = approve_as_parent_with_presence(
        &state,
        &code,
        &founder,
        &newcomer,
        now_epoch(),
        &nonce,
        &sig,
    );
    assert!((400..500).contains(&resp.status), "status {}", resp.status);
    assert!(String::from_utf8_lossy(&resp.body).contains("Presence challenge expired"));
    let store = state.store.lock().unwrap();
    assert!(!store.user_exists(&newcomer.member_pk).unwrap());
}

#[test]
fn approve_with_reused_presence_challenge_is_refused() {
    let (state, founder, _recovery) = founder_and_state();
    let now = now_epoch();
    let newcomer = make_identity(21, 22, "phone", now);
    let (status, begin) = enroll_begin(&state, &newcomer, "New Member");
    assert_eq!(status, 200);
    let code = begin["code"].as_str().unwrap().to_string();
    let (status, mint) = mint_presence_challenge(&state, &founder, &code);
    assert_eq!(status, 200);
    let nonce = mint["nonce"].as_str().unwrap().to_string();
    let sig = presence_signature(&newcomer, &nonce, &code, &founder);
    let resp = approve_as_parent_with_presence(
        &state,
        &code,
        &founder,
        &newcomer,
        now_epoch(),
        &nonce,
        &sig,
    );
    assert_eq!(resp.status, 200);
    // Replaying the identical presence proof approves nothing
    // more: the challenge was consumed (and the pairing used).
    let resp = approve_as_parent_with_presence(
        &state,
        &code,
        &founder,
        &newcomer,
        now_epoch(),
        &nonce,
        &sig,
    );
    assert!((400..500).contains(&resp.status), "status {}", resp.status);
    let store = state.store.lock().unwrap();
    assert_eq!(
        store
            .presence_challenge_get(&pairing_code_hash(&code))
            .unwrap()
            .unwrap()
            .status,
        "used"
    );
    assert_eq!(store.enrollments_for_member(&newcomer.member_pk).unwrap().len(), 1);
}

#[test]
fn approve_with_challenge_for_different_enrollment_is_refused() {
    let (state, founder, _recovery) = founder_and_state();
    let now = now_epoch();
    let first = make_identity(21, 22, "phone", now);
    let (status, begin) = enroll_begin(&state, &first, "First");
    assert_eq!(status, 200);
    let code_first = begin["code"].as_str().unwrap().to_string();
    let second = make_identity(31, 32, "tablet", now);
    let (status, begin) = enroll_begin(&state, &second, "Second");
    assert_eq!(status, 200);
    let code_second = begin["code"].as_str().unwrap().to_string();
    // Challenge minted for the first enrollment only.
    let (status, mint) = mint_presence_challenge(&state, &founder, &code_first);
    assert_eq!(status, 200);
    let nonce = mint["nonce"].as_str().unwrap().to_string();
    let sig = presence_signature(&first, &nonce, &code_first, &founder);
    // Presented to approve the second enrollment: refused.
    let resp = approve_as_parent_with_presence(
        &state,
        &code_second,
        &founder,
        &second,
        now_epoch(),
        &nonce,
        &sig,
    );
    assert!((400..500).contains(&resp.status), "status {}", resp.status);
    let store = state.store.lock().unwrap();
    assert!(!store.user_exists(&second.member_pk).unwrap());
    drop(store);
    assert_eq!(enroll_status(&state, &code_second), "pending");
    assert_eq!(enroll_status(&state, &code_first), "pending");
}

#[test]
fn approve_without_presence_fields_is_rejected() {
    let (state, founder, _recovery) = founder_and_state();
    let now = now_epoch();
    let newcomer = make_identity(21, 22, "phone", now);
    let (status, begin) = enroll_begin(&state, &newcomer, "New Member");
    assert_eq!(status, 200);
    let code = begin["code"].as_str().unwrap().to_string();
    // Even with a live challenge minted, an approval carrying
    // no presence fields is rejected and enrolls nothing.
    let (status, _mint) = mint_presence_challenge(&state, &founder, &code);
    assert_eq!(status, 200);
    let resp =
        approve_as_parent_without_presence(&state, &code, &founder, &newcomer, now_epoch());
    assert_eq!(
        resp.status, 400,
        "approve body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    assert!(String::from_utf8_lossy(&resp.body).contains("Missing presence proof"));
    {
        let store = state.store.lock().unwrap();
        assert!(!store.user_exists(&newcomer.member_pk).unwrap());
    }
    assert_eq!(enroll_status(&state, &code), "pending");

    // Only one presence field is likewise rejected.
    let (status, mint) = mint_presence_challenge(&state, &founder, &code);
    assert_eq!(status, 200);
    let nonce = mint["nonce"].as_str().unwrap().to_string();
    let cert_hash: [u8; 32] = Sha256::digest(newcomer.cert.encode_to_vec()).into();
    let timestamp = now_epoch();
    let digest = crate::identity::enrollment_approval_digest(
        &newcomer.member_pk,
        &newcomer.device_pk,
        &cert_hash,
        timestamp,
    );
    let signature = founder.device.sign(&digest).to_bytes();
    let resp = approve_with_body(
        &state,
        json!({
            "code": code,
            "timestamp": timestamp,
            "signature": hex_encode(&signature),
            "approver_member_pubkey": hex_encode(&founder.member_pk),
            "approver_device_pubkey": hex_encode(&founder.device_pk),
            "presence_nonce": nonce,
        }),
    );
    assert_eq!(resp.status, 400);
    assert!(String::from_utf8_lossy(&resp.body).contains("presence"));
    let store = state.store.lock().unwrap();
    assert!(!store.user_exists(&newcomer.member_pk).unwrap());
}

// -- first-run setup -------------------------------------------

#[test]
fn neighborhood_refuses_founder_setup() {
    let hood = empty_state().with_neighborhood(true);
    let founder = make_identity(11, 12, "phone", now_epoch());
    let recovery_pk = SigningKey::from_bytes(&[99u8; 32]).verifying_key().to_bytes();
    let (status, body) = setup_founder(&hood, &founder, "Founder", "phone", Some(&recovery_pk));
    assert_eq!(status, 409, "hood setup refused: {body}");
    assert!(body["error"]
        .as_str()
        .unwrap()
        .contains("neighborhood"));
    assert_eq!(hood.store.lock().unwrap().user_count().unwrap(), 0);
}

#[test]
fn setup_founder_on_empty_node_creates_bootstrap_equivalent_records() {
    let state = empty_state();
    let now = now_epoch();
    let founder = make_identity(11, 12, "phone", now);
    let recovery = SigningKey::from_bytes(&[99u8; 32]);
    let recovery_pk = recovery.verifying_key().to_bytes();

    let (status, body) = setup_founder(
        &state,
        &founder,
        "Founder",
        "phone",
        Some(&recovery_pk),
    );
    assert_eq!(status, 200, "setup body: {body}");
    assert_eq!(body["member_pubkey"], hex_encode(&founder.member_pk));
    assert_eq!(body["device_pubkey"], hex_encode(&founder.device_pk));

    let store = state.store.lock().unwrap();
    assert_eq!(store.user_count().unwrap(), 1);
    assert!(store.user_exists(&founder.member_pk).unwrap());
    let (username, is_active): (String, i64) = store
        .connection()
        .query_row(
            "SELECT username, is_active FROM users WHERE pubkey = ?1",
            rusqlite::params![hex_encode(&founder.member_pk)],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(username, "Founder");
    assert_eq!(is_active, 1);

    let cert_bytes = founder.cert.encode_to_vec();
    let cert_hash: [u8; 32] = Sha256::digest(&cert_bytes).into();
    let device = store
        .device_get(&founder.member_pk, &founder.device_pk)
        .unwrap()
        .expect("founder device stored");
    assert_eq!(device.label, "phone");
    assert_eq!(device.status, crate::devices::tables::DeviceStatus::Active);
    assert_eq!(device.cert, cert_bytes);
    assert_eq!(device.cert_hash, cert_hash);
    assert!(store
        .device_is_trusted(&founder.member_pk, &founder.device_pk, now_epoch())
        .unwrap());

    let recovery_label: String = store
        .connection()
        .query_row(
            "SELECT label FROM recovery_approvers WHERE recovery_pubkey = ?1",
            rusqlite::params![&recovery_pk[..]],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(recovery_label, "backup card");

    let enrollments = store.enrollments_for_member(&founder.member_pk).unwrap();
    assert_eq!(enrollments.len(), 1);
    assert_eq!(enrollments[0].approver_kind, "founder");
    assert_eq!(enrollments[0].approver_member_pubkey, None);
    assert_eq!(enrollments[0].approver_device_pubkey, None);
    assert!(enrollments[0].approval_signature.is_empty());
    assert_eq!(enrollments[0].cert_hash, cert_hash);
    assert_eq!(enrollments[0].approval_timestamp, enrollments[0].created_at);
    assert!(enrollments[0].created_at > 0);
}

#[test]
fn setup_founder_second_run_is_refused_409() {
    let state = empty_state();
    let now = now_epoch();
    let founder = make_identity(11, 12, "phone", now);
    let recovery_pk = SigningKey::from_bytes(&[99u8; 32])
        .verifying_key()
        .to_bytes();
    let (status, _) = setup_founder(
        &state,
        &founder,
        "Founder",
        "phone",
        Some(&recovery_pk),
    );
    assert_eq!(status, 200);

    let second = make_identity(21, 22, "phone", now_epoch());
    let (status, body) = setup_founder(
        &state,
        &second,
        "Second",
        "phone",
        Some(&recovery_pk),
    );
    assert_eq!(status, 409, "second setup body: {body}");
    assert!(body["error"]
        .as_str()
        .unwrap()
        .contains("already has a member"));
    let store = state.store.lock().unwrap();
    assert_eq!(store.user_count().unwrap(), 1);
    assert!(!store.user_exists(&second.member_pk).unwrap());
}

#[test]
fn setup_founder_bad_input_is_400_and_creates_nothing() {
    let now = now_epoch();
    let recovery_pk = SigningKey::from_bytes(&[99u8; 32])
        .verifying_key()
        .to_bytes();

    // A device label that breaks the keystore label rules.
    let state = empty_state();
    let founder = make_identity(11, 12, "phone", now);
    let (status, body) = setup_founder(
        &state,
        &founder,
        "Founder",
        "bad label!",
        Some(&recovery_pk),
    );
    assert_eq!(status, 400, "label body: {body}");
    assert_eq!(
        state.store.lock().unwrap().user_count().unwrap(),
        0
    );

    // A label that does not match the certificate's label.
    let state = empty_state();
    let (status, _) = setup_founder(
        &state,
        &founder,
        "Founder",
        "tablet",
        Some(&recovery_pk),
    );
    assert_eq!(status, 400);
    assert_eq!(state.store.lock().unwrap().user_count().unwrap(), 0);

    // A certificate signed for different keys than the body names.
    let state = empty_state();
    let other = make_identity(31, 32, "phone", now);
    let mut req = bare_request("POST", "/setup/founder");
    req.body = json!({
        "display_name": "Founder",
        "device_label": "phone",
        "member_pubkey": hex_encode(&founder.member_pk),
        "device_pubkey": hex_encode(&founder.device_pk),
        "device_cert": hex_encode(&other.cert.encode_to_vec()),
        "recovery_pubkey": hex_encode(&recovery_pk),
    })
    .to_string()
    .into_bytes();
    assert_eq!(handle_request(&state, &req).status, 400);
    assert_eq!(state.store.lock().unwrap().user_count().unwrap(), 0);

    // A certificate whose member signature does not verify.
    let state = empty_state();
    let mut tampered = founder.cert.clone();
    tampered.signature[0] ^= 0xFF;
    let mut req = bare_request("POST", "/setup/founder");
    req.body = json!({
        "display_name": "Founder",
        "device_label": "phone",
        "member_pubkey": hex_encode(&founder.member_pk),
        "device_pubkey": hex_encode(&founder.device_pk),
        "device_cert": hex_encode(&tampered.encode_to_vec()),
        "recovery_pubkey": hex_encode(&recovery_pk),
    })
    .to_string()
    .into_bytes();
    assert_eq!(handle_request(&state, &req).status, 400);
    assert_eq!(state.store.lock().unwrap().user_count().unwrap(), 0);
}

#[test]
fn setup_created_founder_device_can_approve_a_subsequent_enrollment() {
    let state = empty_state();
    let now = now_epoch();
    let founder = make_identity(11, 12, "phone", now);
    let recovery_pk = SigningKey::from_bytes(&[99u8; 32])
        .verifying_key()
        .to_bytes();
    let (status, _) = setup_founder(
        &state,
        &founder,
        "Founder",
        "phone",
        Some(&recovery_pk),
    );
    assert_eq!(status, 200);

    let newcomer = make_identity(21, 22, "phone", now_epoch());
    let (status, begin) = enroll_begin(&state, &newcomer, "New Member");
    assert_eq!(status, 200, "begin body: {begin}");
    let code = begin["code"].as_str().unwrap().to_string();
    let resp = approve_as_parent(&state, &code, &founder, &newcomer, now_epoch());
    assert_eq!(
        resp.status, 200,
        "approve body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    assert_eq!(enroll_status(&state, &code), "approved");
    let store = state.store.lock().unwrap();
    assert!(store.user_exists(&newcomer.member_pk).unwrap());
    assert!(store
        .device_is_trusted(&newcomer.member_pk, &newcomer.device_pk, now_epoch())
        .unwrap());
    let enrollments = store.enrollments_for_member(&newcomer.member_pk).unwrap();
    assert_eq!(enrollments.len(), 1);
    assert_eq!(enrollments[0].approver_kind, "parent");
    assert_eq!(
        enrollments[0].approver_device_pubkey,
        Some(founder.device_pk)
    );
}

/// A founding body as a phone sends it now: with the family's id.
fn setup_founder_body_with_family_id(founder: &TestIdentity, record: &crate::family::tables::FamilyId) -> Vec<u8> {
    json!({
        "display_name": "Founder",
        "device_label": "phone",
        "member_pubkey": hex_encode(&founder.member_pk),
        "device_pubkey": hex_encode(&founder.device_pk),
        "device_cert": hex_encode(&founder.cert.encode_to_vec()),
        "family_id": hex_encode(&record.id),
        "family_id_created_at": record.created_at,
        "family_id_signature": hex_encode(&record.signature),
    })
    .to_string()
    .into_bytes()
}

#[test]
fn setup_founder_with_family_id_founds_the_family_with_its_id() {
    let state = empty_state();
    let now = now_epoch();
    let founder = make_identity(11, 12, "phone", now);
    let record = family_id_record(&founder, now);
    let mut req = bare_request("POST", "/setup/founder");
    req.body = setup_founder_body_with_family_id(&founder, &record);
    let resp = handle_request(&state, &req);
    assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
    assert_eq!(state.store.lock().unwrap().family_id().unwrap(), Some(record.clone()));
    // GET /family/id reads it back to everyone in the family.
    let resp = handle_request(&state, &signed_request(&founder.member, &founder.member_pk, "GET", "/family/id", "", now_epoch()));
    assert_eq!(resp.status, 200);
    let body: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(body["family_id"], hex_encode(&record.id));
}

#[test]
fn setup_founder_refuses_a_family_id_someone_else_signed_and_founds_nothing() {
    let state = empty_state();
    let now = now_epoch();
    let founder = make_identity(11, 12, "phone", now);
    let stranger = make_identity(21, 22, "phone", now);
    let mut record = family_id_record(&stranger, now);
    let mut req = bare_request("POST", "/setup/founder");
    req.body = setup_founder_body_with_family_id(&founder, &record);
    assert_eq!(handle_request(&state, &req).status, 400);
    // Half a record is refused too.
    record.signature = Vec::new();
    let mut body: serde_json::Value = serde_json::from_slice(&setup_founder_body_with_family_id(&founder, &record)).unwrap();
    body.as_object_mut().unwrap().remove("family_id_signature");
    req.body = body.to_string().into_bytes();
    assert_eq!(handle_request(&state, &req).status, 400);
    let store = state.store.lock().unwrap();
    assert_eq!(store.user_count().unwrap(), 0);
    assert_eq!(store.family_id().unwrap(), None);
}

#[test]
fn setup_founder_without_recovery_pubkey_creates_no_recovery_approver() {
    let state = empty_state();
    let now = now_epoch();
    let founder = make_identity(11, 12, "phone", now);

    let (status, body) = setup_founder(&state, &founder, "Founder", "phone", None);
    assert_eq!(status, 200, "setup body: {body}");
    assert_eq!(body["member_pubkey"], hex_encode(&founder.member_pk));

    let store = state.store.lock().unwrap();
    let count: i64 = store
        .connection()
        .query_row("SELECT COUNT(*) FROM recovery_approvers", [], |row| row.get(0))
        .unwrap();
    assert_eq!(count, 0);
    assert_eq!(store.user_count().unwrap(), 1);
    assert!(store.user_exists(&founder.member_pk).unwrap());
}

#[test]
fn setup_founder_malformed_recovery_pubkey_is_400() {
    let state = empty_state();
    let now = now_epoch();
    let founder = make_identity(11, 12, "phone", now);
    let mut req = bare_request("POST", "/setup/founder");
    req.body = json!({
        "display_name": "Founder",
        "device_label": "phone",
        "member_pubkey": hex_encode(&founder.member_pk),
        "device_pubkey": hex_encode(&founder.device_pk),
        "device_cert": hex_encode(&founder.cert.encode_to_vec()),
        "recovery_pubkey": "not-valid-hex",
    })
    .to_string()
    .into_bytes();
    let resp = handle_request(&state, &req);
    assert_eq!(resp.status, 400);
    assert!(String::from_utf8_lossy(&resp.body).contains("recovery_pubkey"));
    assert_eq!(state.store.lock().unwrap().user_count().unwrap(), 0);
}

#[test]
fn setup_status_reports_fresh_before_and_not_fresh_after() {
    let state = empty_state();
    let (status, body) = setup_status(&state);
    assert_eq!(status, 200);
    assert_eq!(body["fresh"], true);
    assert_eq!(body["member_count"], 0);

    let founder = make_identity(11, 12, "phone", now_epoch());
    let recovery_pk = SigningKey::from_bytes(&[99u8; 32])
        .verifying_key()
        .to_bytes();
    let (status, _) = setup_founder(
        &state,
        &founder,
        "Founder",
        "phone",
        Some(&recovery_pk),
    );
    assert_eq!(status, 200);

    let (status, body) = setup_status(&state);
    assert_eq!(status, 200);
    assert_eq!(body["fresh"], false);
    assert_eq!(body["member_count"], 1);
}

// -- Phase C1: groups & devices --------------------------------

use crate::keystore::MemberKeystore;
use crate::proto::GroupMessage;
use crate::watch::routes::{STREAM_TOKEN_BYTES, STREAM_TOKEN_TTL_SECONDS};
use crate::api::server::{handle_io_connection, relay_dispatch, run_accept_loop};
use crate::api::bench::{
    bench_cache_control, bench_content_type, constant_time_eq, strip_api_prefix,
};
use crate::api::paths::allowed_methods_for;
use crate::api::http::{find_subslice, read_request, ReadRequestResult, write_response};
use crate::remoteinvites::routes::{REMOTE_INVITE_MAX_FAILED_ATTEMPTS, REMOTE_INVITE_TTL_SECONDS};
use crate::enroll::routes::{
    pairing_code_hash, parse_membership_kind,
    PRESENCE_CHALLENGE_TTL_SECONDS,
};
use crate::groups::routes::{
    bulletin_group_id, FAMILY_BULLETIN_NAME, NEIGHBORHOOD_BULLETIN_NAME, reconcile_dataset_bulletin,
};
use crate::messages::routes::carry_neighborhood_message_to_home;
use crate::devices::tables::DeviceStatus;
use crate::validation;

/// A group-capable test member: a `MemberKeystore` (member
/// key + one "phone" device key) enrolled in the state's
/// store at the store level (user row + device certificate),
/// mirroring `sessions::tests::make_member` but usable
/// through the HTTP handlers.
struct GroupTestMember {
    ks: MemberKeystore,
    member_pk: [u8; PUBKEY_SIZE],
    device_pk: [u8; PUBKEY_SIZE],
    signing: SigningKey,
}

fn group_test_member(state: &ApiState, name: &str) -> GroupTestMember {
    let mut ks = MemberKeystore::new();
    ks.generate_member_key().unwrap();
    let device_pk = ks.add_device_key("phone").unwrap();
    let member_pk = ks.member_public_key().unwrap();
    let now = now_epoch();
    let cert =
        crate::identity::issue_device_certificate(&ks, "phone", now, 0).unwrap();
    let secret = ks.member_keystore().get_private_key().unwrap();
    let signing = SigningKey::from_keypair_bytes(&secret).unwrap();
    {
        let store = state.store.lock().unwrap();
        store.user_register(&member_pk, name).unwrap();
        store.device_add(&cert, now).unwrap();
        if store.member_role_founders_pubkey().unwrap().is_none() {
            store.users_member_role_migrate().unwrap();
        }
    }
    GroupTestMember {
        ks,
        member_pk,
        device_pk,
        signing,
    }
}

fn device_signing(member: &GroupTestMember) -> SigningKey {
    let secret = member
        .ks
        .device_keystore("phone")
        .unwrap()
        .get_private_key()
        .unwrap();
    SigningKey::from_keypair_bytes(&secret).unwrap()
}

fn signed_json(
    member: &GroupTestMember,
    method: &str,
    path: &str,
    body: serde_json::Value,
) -> Request {
    let bytes = body.to_string().into_bytes();
    signed_request_with_body(
        &member.signing,
        &member.member_pk,
        method,
        path,
        "",
        now_epoch(),
        &bytes,
    )
}

fn signed_get(member: &GroupTestMember, path: &str, query: &str) -> Request {
    signed_request(
        &member.signing,
        &member.member_pk,
        "GET",
        path,
        query,
        now_epoch(),
    )
}

fn backup_register(
    state: &ApiState,
    member: &GroupTestMember,
    backup: &SigningKey,
) -> Response {
    let backup_pk = backup.verifying_key().to_bytes();
    let timestamp = now_epoch();
    let digest = crate::identity::backup_registration_digest(
        &member.member_pk,
        &backup_pk,
        timestamp,
    );
    let signature = member.signing.sign(&digest).to_bytes();
    handle_request(
        state,
        &signed_json(
            member,
            "POST",
            "/members/backup-key",
            json!({
                "backup_pubkey": hex_encode(&backup_pk),
                "timestamp": timestamp,
                "signature": hex_encode(&signature),
            }),
        ),
    )
}

fn backup_bless(
    state: &ApiState,
    member_pk: &[u8; 32],
    device_pk: &[u8; 32],
    label: &str,
    backup: &SigningKey,
    timestamp: u64,
) -> Response {
    let digest = crate::identity::backup_device_blessing_digest(
        member_pk, device_pk, label, timestamp,
    );
    let signature = backup.sign(&digest).to_bytes();
    let mut req = bare_request("POST", "/enroll/backup-approve");
    req.body = json!({
        "member_pubkey": hex_encode(member_pk),
        "device_pubkey": hex_encode(device_pk),
        "device_label": label,
        "timestamp": timestamp,
        "signature": hex_encode(&signature),
    })
    .to_string()
    .into_bytes();
    handle_request(state, &req)
}

fn create_group(
    state: &ApiState,
    creator: &GroupTestMember,
    name: &str,
    others: &[&GroupTestMember],
) -> (u16, serde_json::Value) {
    let members: Vec<String> =
        others.iter().map(|m| hex_encode(&m.member_pk)).collect();
    let resp = handle_request(
        state,
        &signed_json(
            creator,
            "POST",
            "/groups",
            json!({ "name": name, "members": members }),
        ),
    );
    let value: serde_json::Value =
        serde_json::from_slice(&resp.body).unwrap_or(serde_json::Value::Null);
    (resp.status, value)
}

/// `GET /groups` as the member sees it, raw (the family
/// bulletin included).
fn list_groups_raw(state: &ApiState, member: &GroupTestMember) -> serde_json::Value {
    let resp = handle_request(state, &signed_get(member, "/groups", ""));
    assert_eq!(resp.status, 200);
    serde_json::from_slice(&resp.body).unwrap()
}

/// The member's hand-made groups: `GET /groups` with the
/// box-owned dataset bulletin left out (its own tests below
/// cover it), count recomputed.
fn list_groups(state: &ApiState, member: &GroupTestMember) -> serde_json::Value {
    let raw = list_groups_raw(state, member);
    let groups: Vec<serde_json::Value> = raw["groups"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|g| g["bulletin"] != json!(true))
        .cloned()
        .collect();
    let count = groups.len();
    json!({ "groups": groups, "count": count })
}

fn bulletin_of(state: &ApiState, member: &GroupTestMember) -> Option<serde_json::Value> {
    list_groups_raw(state, member)["groups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["bulletin"] == json!(true))
        .cloned()
}

fn member_set(group: &serde_json::Value) -> std::collections::BTreeSet<String> {
    group["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m.as_str().unwrap().to_string())
        .collect()
}

#[test]
fn family_bulletin_is_box_owned_and_follows_the_family() {
    let state = empty_state();
    let a = group_test_member(&state, "A"); // founder
    let b = group_test_member(&state, "B");

    // The box makes the bulletin itself: no phone created it.
    let bulletin = bulletin_of(&state, &a).expect("family bulletin exists");
    assert_eq!(bulletin["name"], FAMILY_BULLETIN_NAME);
    assert_eq!(bulletin["creator"], hex_encode(&a.member_pk));
    let want: std::collections::BTreeSet<String> =
        [hex_encode(&a.member_pk), hex_encode(&b.member_pk)].into_iter().collect();
    assert_eq!(member_set(&bulletin), want);
    // Named after the dataset founder, the same on every box.
    assert_eq!(
        bulletin["group_id"],
        hex_encode(&bulletin_group_id(&a.member_pk))
    );
    // B sees the same one; listing again makes no second.
    assert_eq!(bulletin_of(&state, &b).unwrap()["group_id"], bulletin["group_id"]);
    let bulletins = list_groups_raw(&state, &a)["groups"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|g| g["bulletin"] == json!(true))
        .count();
    assert_eq!(bulletins, 1);

    // A helper is in the family chat too.
    let h = group_test_member(&state, "Helper");
    {
        let store = state.store.lock().unwrap();
        store
            .member_membership_kind_set(&h.member_pk, crate::family::tables::MembershipKind::Helper, now_epoch())
            .unwrap();
    }
    let with_helper = bulletin_of(&state, &h).expect("helper sees the family chat");
    assert!(member_set(&with_helper).contains(&hex_encode(&h.member_pk)));

    // A newcomer is in it the next time anyone looks.
    let c = group_test_member(&state, "C");
    let after = bulletin_of(&state, &c).expect("newcomer sees the bulletin");
    assert!(member_set(&after).contains(&hex_encode(&c.member_pk)));
    assert_eq!(after["group_id"], bulletin["group_id"]);

    // A removed member is out, and the next reconcile does
    // not put them back (residents are read from the family).
    {
        let store = state.store.lock().unwrap();
        store.member_remove(&c.member_pk, &a.member_pk, now_epoch()).unwrap();
    }
    let after = bulletin_of(&state, &a).unwrap();
    assert!(!member_set(&after).contains(&hex_encode(&c.member_pk)));
}

#[test]
fn family_bulletin_membership_cannot_be_written_by_phones() {
    let state = empty_state();
    let a = group_test_member(&state, "A");
    let b = group_test_member(&state, "B");
    let gid = bulletin_of(&state, &a).unwrap()["group_id"]
        .as_str()
        .unwrap()
        .to_string();

    let path = format!("/groups/{gid}/members");
    let resp = handle_request(
        &state,
        &signed_json(&a, "POST", &path, json!({ "member_pubkey": hex_encode(&[0x55; 32]) })),
    );
    assert_eq!(resp.status, 403, "{}", String::from_utf8_lossy(&resp.body));

    let path = format!("/groups/{gid}/members/{}", hex_encode(&b.member_pk));
    let req = signed_request(&a.signing, &a.member_pk, "DELETE", &path, "", now_epoch());
    assert_eq!(handle_request(&state, &req).status, 403);
    assert!(member_set(&bulletin_of(&state, &b).unwrap()).contains(&hex_encode(&b.member_pk)));

    // A founder's removal archives the groups they made, never
    // the family's own bulletin.
    {
        let store = state.store.lock().unwrap();
        store.groups_archive_for_creator(&a.member_pk, now_epoch()).unwrap();
    }
    assert_eq!(bulletin_of(&state, &b).unwrap()["archived"], json!(false));
}

#[test]
fn a_neighborhood_board_made_as_bulletin_board_becomes_the_group_chat() {
    // Will, Dec 26: the room is the Bulletin Board, the chat in it the
    // Group Chat. A box that made it under the old name renames it in
    // place: same id (messages are kept by it), same members.
    let mut ks = MemberKeystore::new();
    ks.generate_member_key().unwrap();
    let device_pk = ks.add_device_key("phone").unwrap();
    let member_pk = ks.member_public_key().unwrap();
    let signing = SigningKey::from_keypair_bytes(&ks.member_keystore().get_private_key().unwrap()).unwrap();
    let fa = GroupTestMember { ks, member_pk, device_pk, signing };
    let hood = empty_state().with_neighborhood(true);
    let now = now_epoch();
    let board_id = bulletin_group_id(&fa.member_pk);
    {
        let store = hood.store.lock().unwrap();
        store
            .clan_config_set(&crate::neighborhood::tables::ClanConfig {
                neighborhood_name: "Maple".to_string(),
                neighborhood_founder_pubkey: fa.member_pk,
                neighborhood_id: nid("Maple Clan"),
                founded_at: now,
                signature: vec![7u8; 64],
            })
            .unwrap();
        store.seed_active_member(&fa.member_pk, &fa.member_pk, now);
        let cert = crate::identity::issue_device_certificate(&fa.ks, "phone", now, 0).unwrap();
        store.family_says(&fa.member_pk, &[], &[&cert]);
        store.group_create_bulletin(&board_id, "Bulletin Board", &fa.member_pk, now).unwrap();
    }
    let board = bulletin_of(&hood, &fa).expect("the board is listed");
    assert_eq!(board["name"], "Group Chat");
    assert_eq!(NEIGHBORHOOD_BULLETIN_NAME, "Group Chat");
    assert_eq!(board["group_id"], hex_encode(&board_id));
    assert!(member_set(&board).contains(&hex_encode(&fa.member_pk)));
    assert_eq!(hood.store.lock().unwrap().group_bulletin_get().unwrap().unwrap().name, "Group Chat");
}

#[test]
fn no_bulletin_before_the_family_has_a_founder() {
    let state = empty_state();
    let store = state.store.lock().unwrap();
    assert!(reconcile_dataset_bulletin(&store, now_epoch()).unwrap().is_none());
    assert!(store.group_bulletin_get().unwrap().is_none());
}

fn submit(state: &ApiState, member: &GroupTestMember, msg: &Message) -> Response {
    let body = msg.encode_to_vec();
    let req = signed_request_with_body(
        &member.signing,
        &member.member_pk,
        "POST",
        "/messages/submit",
        "",
        now_epoch(),
        &body,
    );
    handle_request(state, &req)
}

fn fetch_recent(state: &ApiState, member: &GroupTestMember) -> Vec<Message> {
    let query = format!("user={}", hex_encode(&member.member_pk));
    let resp = handle_request(state, &signed_get(member, "/messages/recent", &query));
    assert_eq!(resp.status, 200);
    MessageList::decode(resp.body.as_slice())
        .unwrap()
        .messages
}

fn group_plaintext(group_id: &[u8], text: &str) -> Vec<u8> {
    GroupMessage {
        text: text.to_string(),
        group_id: group_id.to_vec(),
        media_ref: Vec::new(),
        reply_to_timestamp: 0,
    }
    .encode_to_vec()
}

/// Start the sender's B4 session against the shared store
/// and have every recipient accept their share (the client
/// half of the flow; distribution is computed by the B4
/// machinery from the store's current membership).
fn start_and_accept(
    state: &ApiState,
    sender: &GroupTestMember,
    group_id: &[u8; 16],
    recipients: &[&GroupTestMember],
) -> [u8; 16] {
    let store = state.store.lock().unwrap();
    let started =
        crate::sessions::start_session(&store, &sender.ks, "phone", group_id, now_epoch())
            .unwrap();
    for recipient in recipients {
        let envelope = started
            .shares
            .iter()
            .find(|e| {
                e.header.as_ref().unwrap().recipients_pubkey
                    == vec![recipient.device_pk.to_vec()]
            })
            .expect("a share envelope for every recipient");
        crate::sessions::accept_share(
            &store,
            envelope,
            &recipient.ks,
            "phone",
            now_epoch(),
        )
        .unwrap();
    }
    started.session_id
}

fn encrypt_group_msg(
    state: &ApiState,
    sender: &GroupTestMember,
    session_id: &[u8; 16],
    group_id: &[u8; 16],
    recipients: &[&GroupTestMember],
    text: &str,
) -> Message {
    let store = state.store.lock().unwrap();
    let recipient_pks: Vec<[u8; PUBKEY_SIZE]> =
        recipients.iter().map(|m| m.member_pk).collect();
    crate::sessions::encrypt_session_message(
        &store,
        session_id,
        &sender.ks,
        "phone",
        &recipient_pks,
        &group_plaintext(group_id, text),
        now_epoch(),
        now_epoch(),
    )
    .unwrap()
}

fn decrypt_text(
    state: &ApiState,
    member: &GroupTestMember,
    msg: &Message,
) -> Result<String, crate::sessions::Error> {
    let store = state.store.lock().unwrap();
    let plaintext = crate::sessions::decrypt_session_message(
        &store,
        &member.device_pk,
        msg,
        now_epoch(),
    )?;
    Ok(GroupMessage::decode(plaintext.as_slice()).unwrap().text)
}

fn group_id_of(created: &serde_json::Value) -> ([u8; 16], String) {
    let hex = created["group_id"].as_str().unwrap().to_string();
    let bytes: [u8; 16] = hex_decode(&hex).unwrap().try_into().unwrap();
    (bytes, hex)
}

#[test]
fn group_and_device_routes_match() {
    assert_eq!(route("/groups"), Route::Groups);
    assert_eq!(route("/devices"), Route::Devices);
    assert_eq!(route("/devices/revoke"), Route::RevokeDevice);
    assert_eq!(route("/household/devices"), Route::HouseholdDevices);
    let gid = "ab".repeat(16);
    assert_eq!(
        route(&format!("/groups/{gid}/members")),
        Route::GroupMembers {
            group_id: gid.clone()
        }
    );
    let member = "cd".repeat(32);
    assert_eq!(
        route(&format!("/groups/{gid}/members/{member}")),
        Route::GroupMember {
            group_id: gid,
            member
        }
    );
    assert_eq!(route("/groups/"), Route::NotFound);
    assert_eq!(route("/groups/ab"), Route::NotFound);
    assert_eq!(route("/groups/ab/members/"), Route::NotFound);
}

#[test]
fn group_create_list_and_membership_rules() {
    let state = empty_state();
    let a = group_test_member(&state, "A");
    let b = group_test_member(&state, "B");
    let c = group_test_member(&state, "C");
    let d = group_test_member(&state, "D"); // enrolled, never added

    let (status, created) = create_group(&state, &a, "Family", &[&b, &c]);
    assert_eq!(status, 200, "create body: {created}");
    let group_id = created["group_id"].as_str().unwrap().to_string();
    assert_eq!(created["members"].as_array().unwrap().len(), 3);
    assert_eq!(created["creator"], hex_encode(&a.member_pk));

    // Every member lists it; a non-member does not.
    for m in [&a, &b, &c] {
        let list = list_groups(&state, m);
        assert_eq!(list["count"], 1);
        assert_eq!(list["groups"][0]["group_id"], group_id);
        assert_eq!(list["groups"][0]["name"], "Family");
        assert_eq!(list["groups"][0]["members"].as_array().unwrap().len(), 3);
    }
    assert_eq!(list_groups(&state, &d)["count"], 0);

    // An unenrolled pubkey cannot be added at create time.
    let ghost = [0x77; 32];
    let resp = handle_request(
        &state,
        &signed_json(
            &a,
            "POST",
            "/groups",
            json!({ "name": "Nope", "members": [hex_encode(&ghost)] }),
        ),
    );
    assert_eq!(resp.status, 403);

    // A non-member cannot add members to the group.
    let path = format!("/groups/{group_id}/members");
    let resp = handle_request(
        &state,
        &signed_json(
            &d,
            "POST",
            &path,
            json!({ "member_pubkey": hex_encode(&d.member_pk) }),
        ),
    );
    assert_eq!(resp.status, 403);

    // Unknown group: 404.
    let bogus = "00".repeat(16);
    let resp = handle_request(
        &state,
        &signed_json(
            &a,
            "POST",
            &format!("/groups/{bogus}/members"),
            json!({ "member_pubkey": hex_encode(&d.member_pk) }),
        ),
    );
    assert_eq!(resp.status, 404);

    // Unauthenticated create is refused.
    assert_eq!(
        handle_request(&state, &bare_request("POST", "/groups")).status,
        401
    );
}

#[test]
fn group_session_messages_end_to_end_via_api() {
    let state = empty_state();
    let a = group_test_member(&state, "A");
    let b = group_test_member(&state, "B");
    let c = group_test_member(&state, "C");
    let d = group_test_member(&state, "D"); // enrolled, not a member
    let (_, created) = create_group(&state, &a, "Chat", &[&b, &c]);
    let (group_id, _hex) = group_id_of(&created);
    let all = [&a, &b, &c];

    // A and B each start a sender session; the other members
    // accept their shares (B4 machinery, client side).
    let session_a = start_and_accept(&state, &a, &group_id, &[&b, &c]);
    let session_b = start_and_accept(&state, &b, &group_id, &[&a, &c]);

    let msg_a = encrypt_group_msg(&state, &a, &session_a, &group_id, &all, "hello from A");
    let resp = submit(&state, &a, &msg_a);
    assert_eq!(
        resp.status, 202,
        "submit A: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let msg_b = encrypt_group_msg(&state, &b, &session_b, &group_id, &all, "hello from B");
    assert_eq!(submit(&state, &b, &msg_b).status, 202);

    // Every member reads both messages back through the API,
    // intact: session fields set, full member recipient list
    // preserved, and decryptable with their own ratchet state.
    for reader in [&a, &b, &c] {
        let recent = fetch_recent(&state, reader);
        let session_msgs: Vec<&Message> =
            recent.iter().filter(|m| !m.session_id.is_empty()).collect();
        assert_eq!(
            session_msgs.len(),
            2,
            "reader {} sees both group messages",
            hex_encode(&reader.member_pk)
        );
        for m in &session_msgs {
            let header = m.header.as_ref().unwrap();
            assert_eq!(header.recipients_pubkey.len(), 3);
            assert_eq!(header.group_id, group_id.to_vec());
            assert!(m.keywraps.is_empty());
        }
    }
    // Decryption matrix: everyone decrypts the others'
    // messages (a sender does not re-decrypt its own).
    assert_eq!(decrypt_text(&state, &b, &msg_a).unwrap(), "hello from A");
    assert_eq!(decrypt_text(&state, &c, &msg_a).unwrap(), "hello from A");
    assert_eq!(decrypt_text(&state, &a, &msg_b).unwrap(), "hello from B");
    assert_eq!(decrypt_text(&state, &c, &msg_b).unwrap(), "hello from B");

    // The one-to-one chat between two members never carries their
    // group messages: an app opening it as a private chat cannot
    // decrypt them (Dec 26: "Could not decrypt" in every chat).
    let query = format!(
        "user={}&with={}",
        hex_encode(&b.member_pk),
        hex_encode(&a.member_pk)
    );
    let resp = handle_request(&state, &signed_get(&b, "/messages/conversation", &query));
    assert_eq!(resp.status, 200);
    let conv = MessageList::decode(resp.body.as_slice()).unwrap();
    assert!(conv.messages.iter().all(|m| m.session_id.is_empty() && m.header.as_ref().map_or(true, |h| h.group_id.is_empty())));
    assert!(!conv.messages.iter().any(|m| m.session_id == session_a.to_vec()));

    // Non-member D: the group messages never appear in their
    // reads, and there is no session state to decrypt with.
    let recent_d = fetch_recent(&state, &d);
    assert!(recent_d.iter().all(|m| m.session_id.is_empty()));
    assert!(decrypt_text(&state, &d, &msg_a).is_err());
}

/// Dec 25, bug 2: on the Android the iPhone's bulletin posts showed
/// "[could not decrypt]". The iPhone kept sending under an old session
/// whose shares never reached the Android's device. A session that does
/// not reach every other member's trusted devices is refused as retired,
/// and a rotated session that does is accepted.
#[test]
fn a_session_that_misses_a_members_device_is_refused_until_rotated() {
    let state = empty_state();
    let mut a = group_test_member(&state, "iPhone");
    let mut b = group_test_member(&state, "Android");
    let (_, created) = create_group(&state, &a, "Bulletin", &[&b]);
    let (group_id, _) = group_id_of(&created);

    // Reaching every device: accepted, as before.
    let session1 = start_and_accept(&state, &a, &group_id, &[&b]);
    let m1 = encrypt_group_msg(&state, &a, &session1, &group_id, &[&a, &b], "reaches the Android");
    assert_eq!(submit(&state, &a, &m1).status, 202);

    // The Android's member gets a second trusted device that session1
    // was never shared to: a message under session1 could never be read
    // there, so it is refused as retired (the word both apps rotate on).
    let tablet = b.ks.add_device_key("tablet").unwrap();
    let now = now_epoch();
    let cert = crate::identity::issue_device_certificate(&b.ks, "tablet", now, 0).unwrap();
    state.store.lock().unwrap().device_add(&cert, now).unwrap();
    let m2 = encrypt_group_msg(&state, &a, &session1, &group_id, &[&a, &b], "misses the tablet");
    let resp = submit(&state, &a, &m2);
    assert_eq!(resp.status, 403, "{}", String::from_utf8_lossy(&resp.body));
    assert!(String::from_utf8_lossy(&resp.body).to_lowercase().contains("retired"));
    {
        let store = state.store.lock().unwrap();
        let missed = crate::sessions::session_misses_devices(&store, &group_id, &a.member_pk, &session1, now).unwrap();
        assert_eq!(missed, vec![(b.member_pk, tablet)]);
    }

    // A session that never went through this box at all reaches nobody.
    let unknown = [7u8; 16];
    {
        let store = state.store.lock().unwrap();
        let missed = crate::sessions::session_misses_devices(&store, &group_id, &a.member_pk, &unknown, now).unwrap();
        assert_eq!(missed.len(), 2, "both of the Android member's devices");
    }

    // The sender's own other devices do not count against it.
    a.ks.add_device_key("ipad").unwrap();
    let ipad = crate::identity::issue_device_certificate(&a.ks, "ipad", now, 0).unwrap();
    state.store.lock().unwrap().device_add(&ipad, now).unwrap();

    // Rotated to a session shared with both Android devices: accepted.
    let session2 = {
        let store = state.store.lock().unwrap();
        let started = crate::sessions::start_session(&store, &a.ks, "phone", &group_id, now_epoch()).unwrap();
        started.session_id
    };
    let m3 = encrypt_group_msg(&state, &a, &session2, &group_id, &[&a, &b], "reaches both");
    let resp = submit(&state, &a, &m3);
    assert_eq!(resp.status, 202, "{}", String::from_utf8_lossy(&resp.body));
}

#[test]
fn group_add_member_rotates_sessions() {
    let state = empty_state();
    let a = group_test_member(&state, "A");
    let b = group_test_member(&state, "B");
    let c = group_test_member(&state, "C");
    let (_, created) = create_group(&state, &a, "Rotating", &[&b]);
    let (group_id, group_id_hex) = group_id_of(&created);

    let session1 = start_and_accept(&state, &a, &group_id, &[&b]);
    let pair = [&a, &b];
    let m1 = encrypt_group_msg(&state, &a, &session1, &group_id, &pair, "before C joined");
    assert_eq!(submit(&state, &a, &m1).status, 202);
    assert_eq!(decrypt_text(&state, &b, &m1).unwrap(), "before C joined");
    // A second message under the same session, held back
    // until after the join.
    let m1b = encrypt_group_msg(
        &state,
        &a,
        &session1,
        &group_id,
        &pair,
        "still the old session",
    );

    // C joins through the API.
    let resp = handle_request(
        &state,
        &signed_json(
            &a,
            "POST",
            &format!("/groups/{group_id_hex}/members"),
            json!({ "member_pubkey": hex_encode(&c.member_pk) }),
        ),
    );
    assert_eq!(
        resp.status, 200,
        "add body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["status"], "added");
    assert!(v["retired_sessions"].as_u64().unwrap() >= 1);
    assert_eq!(v["members"].as_array().unwrap().len(), 3);

    // The held-back old-session message is refused at submit:
    // the membership change retired the session.
    let resp = submit(&state, &a, &m1b);
    assert_eq!(
        resp.status, 403,
        "old session submit: {}",
        String::from_utf8_lossy(&resp.body)
    );

    // A rotates: a fresh session whose shares cover B *and* C.
    let all = [&a, &b, &c];
    let session2 = start_and_accept(&state, &a, &group_id, &[&b, &c]);
    assert_ne!(session1, session2);
    let m2 = encrypt_group_msg(&state, &a, &session2, &group_id, &all, "after C joined");
    assert_eq!(submit(&state, &a, &m2).status, 202);
    assert_eq!(decrypt_text(&state, &b, &m2).unwrap(), "after C joined");
    assert_eq!(decrypt_text(&state, &c, &m2).unwrap(), "after C joined");

    // C never held the first session, so the pre-join message
    // does not decrypt for them.
    assert!(decrypt_text(&state, &c, &m1).is_err());
}

#[test]
fn group_remove_member_rotates_sessions() {
    let state = empty_state();
    let a = group_test_member(&state, "A");
    let b = group_test_member(&state, "B");
    let c = group_test_member(&state, "C");
    let (_, created) = create_group(&state, &a, "Rotating", &[&b, &c]);
    let (group_id, group_id_hex) = group_id_of(&created);

    let session1 = start_and_accept(&state, &a, &group_id, &[&b, &c]);
    let all = [&a, &b, &c];
    let m1 = encrypt_group_msg(&state, &a, &session1, &group_id, &all, "before removal");
    assert_eq!(submit(&state, &a, &m1).status, 202);
    assert_eq!(decrypt_text(&state, &b, &m1).unwrap(), "before removal");
    assert_eq!(decrypt_text(&state, &c, &m1).unwrap(), "before removal");
    let m1b = encrypt_group_msg(
        &state,
        &a,
        &session1,
        &group_id,
        &all,
        "still the old session",
    );

    // Remove C through the API.
    let path = format!(
        "/groups/{group_id_hex}/members/{}",
        hex_encode(&c.member_pk)
    );
    let req = signed_request(&a.signing, &a.member_pk, "DELETE", &path, "", now_epoch());
    let resp = handle_request(&state, &req);
    assert_eq!(
        resp.status, 200,
        "remove body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["status"], "removed");
    assert!(v["retired_sessions"].as_u64().unwrap() >= 1);
    assert_eq!(v["members"].as_array().unwrap().len(), 2);
    // C no longer lists the group.
    assert_eq!(list_groups(&state, &c)["count"], 0);

    // The held-back old-session message is refused at submit.
    assert_eq!(submit(&state, &a, &m1b).status, 403);

    // A rotates: the fresh distribution covers B only — no
    // share is addressed to C's device.
    let session2 = {
        let store = state.store.lock().unwrap();
        let started = crate::sessions::start_session(
            &store,
            &a.ks,
            "phone",
            &group_id,
            now_epoch(),
        )
        .unwrap();
        assert_eq!(started.shares.len(), 1, "only B receives a share");
        assert_eq!(
            started.shares[0].header.as_ref().unwrap().recipients_pubkey,
            vec![b.device_pk.to_vec()]
        );
        crate::sessions::accept_share(
            &store,
            &started.shares[0],
            &b.ks,
            "phone",
            now_epoch(),
        )
        .unwrap();
        started.session_id
    };
    let pair = [&a, &b];
    let m2 = encrypt_group_msg(&state, &a, &session2, &group_id, &pair, "after removal");
    assert_eq!(submit(&state, &a, &m2).status, 202);
    assert_eq!(decrypt_text(&state, &b, &m2).unwrap(), "after removal");
    // C holds no state for the new session: no decryption.
    assert!(decrypt_text(&state, &c, &m2).is_err());

    // A member may remove themselves.
    let path = format!(
        "/groups/{group_id_hex}/members/{}",
        hex_encode(&b.member_pk)
    );
    let req = signed_request(&b.signing, &b.member_pk, "DELETE", &path, "", now_epoch());
    let resp = handle_request(&state, &req);
    assert_eq!(resp.status, 200);
    assert_eq!(
        list_groups(&state, &a)["groups"][0]["members"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn devices_list_permissions() {
    let state = empty_state();
    let parent = group_test_member(&state, "Parent");
    let child = group_test_member(&state, "Child");
    let stranger = group_test_member(&state, "Stranger");
    {
        let store = state.store.lock().unwrap();
        store
            .parent_link_add(&parent.member_pk, &child.member_pk)
            .unwrap();
    }
    let query = format!("member={}", hex_encode(&child.member_pk));

    // The member themselves.
    let resp = handle_request(&state, &signed_get(&child, "/devices", &query));
    assert_eq!(resp.status, 200);
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["member"], hex_encode(&child.member_pk));
    assert_eq!(v["devices"].as_array().unwrap().len(), 1);
    assert_eq!(v["devices"][0]["label"], "phone");
    assert_eq!(v["devices"][0]["status"], "active");
    assert_eq!(
        v["devices"][0]["device_pubkey"],
        hex_encode(&child.device_pk)
    );

    // A recorded parent.
    assert_eq!(
        handle_request(&state, &signed_get(&parent, "/devices", &query)).status,
        200
    );
    // A stranger is refused.
    assert_eq!(
        handle_request(&state, &signed_get(&stranger, "/devices", &query)).status,
        403
    );
    // Missing member variable: 400. Unauthenticated: 401.
    assert_eq!(
        handle_request(&state, &signed_get(&child, "/devices", "")).status,
        400
    );
    assert_eq!(
        handle_request(&state, &bare_request("GET", "/devices")).status,
        401
    );
}

#[test]
fn household_devices_overview_for_any_enrolled_member() {
    let state = empty_state();
    let parent = group_test_member(&state, "Parent");
    let child = group_test_member(&state, "Child");
    let stranger = group_test_member(&state, "Stranger");
    {
        let store = state.store.lock().unwrap();
        store
            .parent_link_add(&parent.member_pk, &child.member_pk)
            .unwrap();
        // One revoked device in the household: the child's.
        store
            .device_revoke(&child.member_pk, &child.device_pk, now_epoch())
            .unwrap();
    }

    // Even a member who is neither the device owner nor a
    // recorded parent may read the overview — it is
    // household directory data.
    let resp = handle_request(&state, &signed_get(&stranger, "/household/devices", ""));
    assert_eq!(resp.status, 200);
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    let members = v["members"].as_array().unwrap();
    assert_eq!(members.len(), 3);
    let by_member = |pk: &[u8; 32]| {
        members
            .iter()
            .find(|m| m["member"] == hex_encode(pk))
            .unwrap()
            .clone()
    };
    // The household founder is reported once at the top
    // level (the first member created here became founder via
    // the role migration), not as per-member parents.
    assert_eq!(
        v["founder_member_pubkey"],
        hex_encode(&parent.member_pk)
    );
    let child_view = by_member(&child.member_pk);
    assert_eq!(child_view["username"], "Child");
    assert_eq!(child_view["parents"], json!([]));
    assert_eq!(child_view["devices"].as_array().unwrap().len(), 1);
    assert_eq!(
        child_view["devices"][0]["device_pubkey"],
        hex_encode(&child.device_pk)
    );
    assert_eq!(child_view["devices"][0]["label"], "phone");
    // Revoked devices show as revoked, with the time.
    assert_eq!(child_view["devices"][0]["status"], "revoked");
    assert!(child_view["devices"][0]["revoked_at"].as_u64().is_some());
    let parent_view = by_member(&parent.member_pk);
    assert_eq!(parent_view["devices"][0]["status"], "active");
    assert_eq!(parent_view["parents"], json!([]));
}

#[test]
fn household_devices_rows_carry_empty_parents_for_app_compat() {
    // Regression: shipped app decoders require a `parents`
    // key on every member row of GET /household/devices.
    // The field is always an empty array now (the parent-
    // links model grants nothing), but it must be present -
    // without it the app's member list fails to decode.
    let state = empty_state();
    let alice = group_test_member(&state, "Alice");
    let _bob = group_test_member(&state, "Bob");
    let resp = handle_request(&state, &signed_get(&alice, "/household/devices", ""));
    assert_eq!(resp.status, 200);
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    let members = v["members"].as_array().unwrap();
    assert_eq!(members.len(), 2);
    for row in members {
        let parents = row
            .get("parents")
            .expect("every member row must carry a `parents` key");
        assert!(parents.is_array(), "`parents` must be an array");
        assert!(parents.as_array().unwrap().is_empty());
    }
}

#[test]
fn household_devices_rejects_unknown_and_unenrolled() {
    let state = empty_state();
    let _member = group_test_member(&state, "Member");

    // Unknown requester: correctly signed, but the key is
    // not registered at all — refused 401.
    let ghost = SigningKey::from_bytes(&[77u8; 32]);
    let ghost_pk = ghost.verifying_key().to_bytes();
    let req = signed_request(
        &ghost,
        &ghost_pk,
        "GET",
        "/household/devices",
        "",
        now_epoch(),
    );
    assert_eq!(handle_request(&state, &req).status, 401);

    // Registered but not enrolled (a bare `users` row with
    // no device on record) — refused 403.
    let bare = SigningKey::from_bytes(&[78u8; 32]);
    let bare_pk = bare.verifying_key().to_bytes();
    {
        let store = state.store.lock().unwrap();
        store.user_register(&bare_pk, "Bare").unwrap();
    }
    let req = signed_request(
        &bare,
        &bare_pk,
        "GET",
        "/household/devices",
        "",
        now_epoch(),
    );
    assert_eq!(handle_request(&state, &req).status, 403);

    // No auth headers at all — refused 401.
    assert_eq!(
        handle_request(&state, &bare_request("GET", "/household/devices")).status,
        401
    );
}

#[test]
fn devices_revoke_founder_only_for_other_members_devices() {
    let state = empty_state();
    // First member created becomes founder via the role
    // migration; set roles explicitly so the test does not
    // depend on creation order alone.
    let founder = group_test_member(&state, "Founder");
    let parent = group_test_member(&state, "Parent");
    let child = group_test_member(&state, "Child");
    let linked = group_test_member(&state, "Linked");
    let stranger = group_test_member(&state, "Stranger");
    {
        let store = state.store.lock().unwrap();
        store
            .member_role_set(
                &founder.member_pk,
                crate::family::tables::HouseholdMemberRole::Founder,
                None,
                now_epoch(),
            )
            .unwrap();
        store
            .member_role_set(
                &parent.member_pk,
                crate::family::tables::HouseholdMemberRole::SuperUser,
                None,
                now_epoch(),
            )
            .unwrap();
    }
    // Body-signed (founder-mode) revoke attempt by `signer`
    // against `member`/`device` at `ts`, signed correctly.
    let founder_revoke = |signer: &GroupTestMember,
                          member: &[u8; PUBKEY_SIZE],
                          device: &[u8; PUBKEY_SIZE],
                          ts: u64,
                          reason: &str|
     -> Response {
        let digest = crate::identity::device_revocation_digest(member, device, ts, reason);
        let sig = device_signing(signer).sign(&digest).to_bytes();
        let mut req = bare_request("POST", "/devices/revoke");
        req.body = json!({
            "member_pubkey": hex_encode(member),
            "device_pubkey": hex_encode(device),
            "reason": reason,
            "founder_member_pubkey": hex_encode(&signer.member_pk),
            "founder_device_pubkey": hex_encode(&signer.device_pk),
            "timestamp": ts,
            "signature": hex_encode(&sig),
        })
        .to_string()
        .into_bytes();
        handle_request(&state, &req)
    };

    // The child's second device ("tablet"), enrolled at the
    // store level with a member-signed certificate.
    let tablet_signing = SigningKey::from_bytes(&[0x55; 32]);
    let tablet_pk = tablet_signing.verifying_key().to_bytes();
    {
        let now = now_epoch();
        let cert = crate::identity::create_device_certificate(
            child.ks.member_keystore(),
            &tablet_pk,
            "tablet",
            now,
            0,
        )
        .unwrap();
        let store = state.store.lock().unwrap();
        store.device_add(&cert, now).unwrap();
        store
            .parent_link_add(&parent.member_pk, &child.member_pk)
            .unwrap();
        store
            .parent_link_add(&linked.member_pk, &child.member_pk)
            .unwrap();
    }
    let trusted = |pk: &[u8; PUBKEY_SIZE]| {
        let store = state.store.lock().unwrap();
        store
            .device_is_trusted(&child.member_pk, pk, now_epoch())
            .unwrap()
    };
    assert!(trusted(&tablet_pk));
    assert!(trusted(&child.device_pk));

    // A stranger in member mode (not the member, no founder
    // authorization): refused, nothing changes.
    let resp = handle_request(
        &state,
        &signed_json(
            &stranger,
            "POST",
            "/devices/revoke",
            json!({
                "member_pubkey": hex_encode(&child.member_pk),
                "device_pubkey": hex_encode(&tablet_pk),
            }),
        ),
    );
    assert_eq!(resp.status, 403);
    assert!(trusted(&tablet_pk));

    // (b) A super user (parent) in founder mode: refused
    // 403 `Not the household founder`, nothing changes —
    // even though they are a recorded parent of the child.
    let resp = founder_revoke(&parent, &child.member_pk, &tablet_pk, now_epoch(), "");
    assert_eq!(
        resp.status, 403,
        "super-user revoke: {}",
        String::from_utf8_lossy(&resp.body)
    );
    assert!(String::from_utf8_lossy(&resp.body).contains("Not the household founder"));
    assert!(trusted(&tablet_pk));

    // (c) A signer recorded in parent_links but not founder
    // (plain user role): a parent_links row grants nothing.
    let resp = founder_revoke(&linked, &child.member_pk, &tablet_pk, now_epoch(), "");
    assert_eq!(resp.status, 403);
    assert!(String::from_utf8_lossy(&resp.body).contains("Not the household founder"));
    assert!(trusted(&tablet_pk));

    // A stranger signing in founder mode: also refused.
    let resp = founder_revoke(&stranger, &child.member_pk, &child.device_pk, now_epoch(), "");
    assert_eq!(resp.status, 403);
    assert!(trusted(&child.device_pk));

    // (f) Founder, but a signature over the wrong timestamp:
    // refused.
    let ts = now_epoch();
    let wrong_digest = crate::identity::device_revocation_digest(
        &child.member_pk,
        &child.device_pk,
        ts + 5,
        "",
    );
    let wrong_sig = device_signing(&founder).sign(&wrong_digest).to_bytes();
    let mut req = bare_request("POST", "/devices/revoke");
    req.body = json!({
        "member_pubkey": hex_encode(&child.member_pk),
        "device_pubkey": hex_encode(&child.device_pk),
        "founder_member_pubkey": hex_encode(&founder.member_pk),
        "founder_device_pubkey": hex_encode(&founder.device_pk),
        "timestamp": ts,
        "signature": hex_encode(&wrong_sig),
    })
    .to_string()
    .into_bytes();
    let resp = handle_request(&state, &req);
    assert_eq!(resp.status, 403);
    assert!(trusted(&child.device_pk));

    // (f) Founder with a correctly signed but stale
    // timestamp: refused (window is 300s).
    let stale = now_epoch().saturating_sub(REQUEST_TIMESTAMP_WINDOW + 100);
    let resp = founder_revoke(&founder, &child.member_pk, &child.device_pk, stale, "");
    assert_eq!(resp.status, 403);
    assert!(trusted(&child.device_pk));

    // The founder is never a target: even a correctly
    // founder-signed attempt against the founder is refused
    // 403, and the founder's device stays trusted.
    let resp = founder_revoke(
        &founder,
        &founder.member_pk,
        &founder.device_pk,
        now_epoch(),
        "",
    );
    assert_eq!(
        resp.status, 403,
        "founder target: {}",
        String::from_utf8_lossy(&resp.body)
    );
    {
        let store = state.store.lock().unwrap();
        assert!(store
            .device_is_trusted(&founder.member_pk, &founder.device_pk, now_epoch())
            .unwrap());
    }

    // (e) Self-revocation removed: the child revoking their
    // own tablet with the member key (TWREQUEST) is refused
    // 403 without valid founder authorization; nothing changes.
    let resp = handle_request(
        &state,
        &signed_json(
            &child,
            "POST",
            "/devices/revoke",
            json!({
                "member_pubkey": hex_encode(&child.member_pk),
                "device_pubkey": hex_encode(&tablet_pk),
            }),
        ),
    );
    assert_eq!(
        resp.status, 403,
        "self revoke: {}",
        String::from_utf8_lossy(&resp.body)
    );
    assert!(trusted(&tablet_pk));
    {
        let store = state.store.lock().unwrap();
        let devices = store.device_list(&child.member_pk).unwrap();
        let tablet = devices
            .iter()
            .find(|d| d.device_pubkey == tablet_pk)
            .unwrap();
        assert_eq!(tablet.status, DeviceStatus::Active);
    }

    // (a) Founder mode: the founder revokes the child's
    // phone with their device key — no TWREQUEST headers
    // involved, the device signature is the authorization.
    let resp = founder_revoke(
        &founder,
        &child.member_pk,
        &child.device_pk,
        now_epoch(),
        "lost",
    );
    assert_eq!(
        resp.status, 200,
        "founder revoke: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["status"], "revoked");
    assert!(!trusted(&child.device_pk));
    // The device shows revoked in the store listing.
    {
        let store = state.store.lock().unwrap();
        let devices = store.device_list(&child.member_pk).unwrap();
        let phone = devices
            .iter()
            .find(|d| d.device_pubkey == child.device_pk)
            .unwrap();
        assert_eq!(phone.status, DeviceStatus::Revoked);
        assert!(phone.revoked_at.is_some());
    }

    // The founder also revokes the child's tablet (the
    // device the refused self-revocation left active), so
    // both child devices end up revoked below.
    let resp = founder_revoke(&founder, &child.member_pk, &tablet_pk, now_epoch(), "");
    assert_eq!(
        resp.status, 200,
        "founder revoke tablet: {}",
        String::from_utf8_lossy(&resp.body)
    );
    assert!(!trusted(&tablet_pk));
    {
        let store = state.store.lock().unwrap();
        let devices = store.device_list(&child.member_pk).unwrap();
        let tablet = devices
            .iter()
            .find(|d| d.device_pubkey == tablet_pk)
            .unwrap();
        assert_eq!(tablet.status, DeviceStatus::Revoked);
    }

    // Unknown device (valid founder authorization): 404.
    let resp = founder_revoke(&founder, &child.member_pk, &[0x99; 32], now_epoch(), "");
    assert_eq!(resp.status, 404);

    // Both devices revoked: the B4 distribution for a group
    // containing parent + child now offers the child nothing
    // (revocation feeds distribution through the trust check
    // — verified here, not reimplemented). The group is created
    // at the store level because HTTP create requires enrolled
    // members and the child no longer has a trusted device.
    let mut group_id = [0u8; 16];
    getrandom::getrandom(&mut group_id).unwrap();
    {
        let now = now_epoch();
        let store = state.store.lock().unwrap();
        store
            .group_create(&group_id, "Family", &parent.member_pk, now)
            .unwrap();
        store
            .conversation_member_add(&group_id, &parent.member_pk, now)
            .unwrap();
        store
            .conversation_member_add(&group_id, &child.member_pk, now)
            .unwrap();
    }
    let store = state.store.lock().unwrap();
    let dist = crate::sessions::compute_distribution(
        &store,
        &group_id,
        &parent.member_pk,
        &parent.device_pk,
        now_epoch(),
    )
    .unwrap();
    assert!(
        dist.devices.is_empty(),
        "revoked devices receive no shares: {dist:?}"
    );
    drop(store);

    // (d) Founder revokes a super user's device: 200.
    let resp = founder_revoke(
        &founder,
        &parent.member_pk,
        &parent.device_pk,
        now_epoch(),
        "",
    );
    assert_eq!(
        resp.status, 200,
        "founder revoke super-user: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let store = state.store.lock().unwrap();
    assert!(
        !store
            .device_is_trusted(&parent.member_pk, &parent.device_pk, now_epoch())
            .unwrap()
    );
    let devices = store.device_list(&parent.member_pk).unwrap();
    assert_eq!(devices[0].status, DeviceStatus::Revoked);
}

// -- Phase C1 live proof (ignored: needs the running node) --

/// Minimal HTTPS client for the live proof: one request per
/// connection, `Connection: close`, status + body back. The node
/// API listener is TLS-only; set `C1_PROOF_TLS_PIN` (64-char hex)
/// to pin the box cert, or leave unset to accept any self-signed
/// cert (dev convenience only).
fn http_request(
    addr: &str,
    method: &str,
    path: &str,
    query: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> (u16, Vec<u8>) {
    use std::io::{Read, Write};
    let sock_addr: std::net::SocketAddr = addr.parse().expect("C1_PROOF_ADDR host:port");
    let host = match sock_addr {
        std::net::SocketAddr::V4(v4) => v4.ip().to_string(),
        std::net::SocketAddr::V6(v6) => format!("[{}]", v6.ip()),
    };
    let pin = std::env::var("C1_PROOF_TLS_PIN").ok();
    let mut stream =
        crate::tls::tests::tls_client_stream(sock_addr, pin.as_deref());
    let target = if query.is_empty() {
        path.to_string()
    } else {
        format!("{path}?{query}")
    };
    let mut req = format!(
        "{method} {target} HTTP/1.1\r\nHost: {host}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (name, value) in headers {
        req.push_str(&format!("{name}: {value}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    stream.write_all(body).unwrap();
    let mut raw = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => raw.extend_from_slice(&chunk[..n]),
            Err(e)
                if e.kind() == std::io::ErrorKind::UnexpectedEof
                    || e.kind() == std::io::ErrorKind::ConnectionAborted =>
            {
                break;
            }
            Err(e) => panic!("tls read: {e}"),
        }
    }
    let head = String::from_utf8_lossy(&raw).into_owned();
    let status: u16 = head
        .split_whitespace()
        .nth(1)
        .expect("status line")
        .parse()
        .unwrap();
    let split = head.find("\r\n\r\n").expect("header terminator");
    (status, raw[split + 4..].to_vec())
}

fn tw_headers(
    signing: &SigningKey,
    pubkey: &[u8; PUBKEY_SIZE],
    method: &str,
    path: &str,
    query: &str,
) -> Vec<(String, String)> {
    let ts = now_epoch();
    let digest = compute_request_digest(method, path, query, &ts.to_string(), pubkey, &[]);
    let signature = signing.sign(&digest).to_bytes();
    vec![
        ("X-User-Pubkey".to_string(), hex_encode(pubkey)),
        ("X-Signature".to_string(), hex_encode(&signature)),
        ("X-Timestamp".to_string(), ts.to_string()),
    ]
}

/// Live proof for Phase C1, against the real node over real
/// HTTP with real encryption: enroll three fresh members
/// (founder-approved, via the backup card's device key),
/// form a group through `POST /groups`, exchange B4 session
/// messages through the message endpoints, and read them
/// back decrypted on every side. Client-side session state
/// lives in a scratch store (what a member's own device
/// would hold); enrollment facts are mirrored into it the
/// way gossip replication will eventually carry them.
///
/// Ignored by default. Run with:
/// `cargo test group_live_proof_over_http -- --ignored --nocapture`
/// Env: `C1_PROOF_ADDR` (default 127.0.0.1:8000),
/// `C1_PROOF_TLS_PIN` (optional 64-char hex; pins the box cert),
/// `C1_PROOF_CARD` (default the node1 founder card),
/// `C1_PROOF_CLIENT_DB` (default /tmp/c1_proof_client.db),
/// `C1_PROOF_MANIFEST` (default /tmp/c1_proof_cleanup.txt —
/// receives the fresh member pubkeys + group id so the
/// operator can remove the proof rows from the node DB).
#[test]
#[ignore = "live proof against the running node (Phase C1)"]
fn group_live_proof_over_http() {
    let addr = std::env::var("C1_PROOF_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:8000".to_string());
    let card_path = std::env::var("C1_PROOF_CARD").unwrap_or_else(|_| {
        "/home/william/tinywebc-node1/founder-backup-card.txt".to_string()
    });
    let client_db = std::env::var("C1_PROOF_CLIENT_DB")
        .unwrap_or_else(|_| "/tmp/c1_proof_client.db".to_string());
    let manifest_path = std::env::var("C1_PROOF_MANIFEST")
        .unwrap_or_else(|_| "/tmp/c1_proof_cleanup.txt".to_string());

    // The founder's card: approver identity for enrollment.
    let card = std::fs::read_to_string(&card_path).expect("read founder card");
    let card_field = |label: &str| -> Vec<u8> {
        let line = card
            .lines()
            .find(|l| l.starts_with(label))
            .unwrap_or_else(|| panic!("card missing {label}"));
        hex_decode(line.split(':').nth(1).unwrap().trim()).unwrap()
    };
    let founder_member: [u8; PUBKEY_SIZE] =
        card_field("Member pubkey:").try_into().unwrap();
    let founder_device: [u8; PUBKEY_SIZE] =
        card_field("Device pubkey:").try_into().unwrap();
    let founder_seed: [u8; PUBKEY_SIZE] =
        card_field("Device secret (seed):").try_into().unwrap();
    let founder_device_signing = SigningKey::from_bytes(&founder_seed);
    assert_eq!(
        founder_device_signing.verifying_key().to_bytes(),
        founder_device
    );

    // Scratch client store (the members' "own devices").
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{client_db}{suffix}"));
    }
    let client_store = Store::open(&client_db).unwrap();
    client_store.init_schema().unwrap();

    // Enroll three fresh members over real HTTP.
    struct ProofMember {
        ks: MemberKeystore,
        member_pk: [u8; PUBKEY_SIZE],
        device_pk: [u8; PUBKEY_SIZE],
        signing: SigningKey,
    }
    let mut members: Vec<ProofMember> = Vec::new();
    for name in ["Proof One", "Proof Two", "Proof Three"] {
        let mut ks = MemberKeystore::new();
        ks.generate_member_key().unwrap();
        let device_pk = ks.add_device_key("phone").unwrap();
        let member_pk = ks.member_public_key().unwrap();
        let now = now_epoch();
        let cert =
            crate::identity::issue_device_certificate(&ks, "phone", now, 0).unwrap();
        let (status, body) = http_request(
            &addr,
            "POST",
            "/enroll/begin",
            "",
            &[],
            json!({
                "member_pubkey": hex_encode(&member_pk),
                "device_pubkey": hex_encode(&device_pk),
                "display_name": name,
                "device_cert": hex_encode(&cert.encode_to_vec()),
            })
            .to_string()
            .as_bytes(),
        );
        assert_eq!(status, 200, "begin {name}: {}", String::from_utf8_lossy(&body));
        let begin: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let code = begin["code"].as_str().unwrap().to_string();
        let cert_hash: [u8; 32] = Sha256::digest(cert.encode_to_vec()).into();
        let ts = now_epoch();
        let digest = crate::identity::enrollment_approval_digest(
            &member_pk, &device_pk, &cert_hash, ts,
        );
        let signature = founder_device_signing.sign(&digest).to_bytes();
        let (status, body) = http_request(
            &addr,
            "POST",
            "/enroll/approve",
            "",
            &[],
            json!({
                "code": code,
                "timestamp": ts,
                "signature": hex_encode(&signature),
                "approver_member_pubkey": hex_encode(&founder_member),
                "approver_device_pubkey": hex_encode(&founder_device),
            })
            .to_string()
            .as_bytes(),
        );
        assert_eq!(
            status, 200,
            "approve {name}: {}",
            String::from_utf8_lossy(&body)
        );
        client_store.user_register(&member_pk, name).unwrap();
        client_store.device_add(&cert, now).unwrap();
        let secret = ks.member_keystore().get_private_key().unwrap();
        let signing = SigningKey::from_keypair_bytes(&secret).unwrap();
        println!("PROOF enrolled {name}: member={}", hex_encode(&member_pk));
        members.push(ProofMember {
            ks,
            member_pk,
            device_pk,
            signing,
        });
    }

    // Create the group over HTTP (member One is the creator).
    let creator = &members[0];
    let headers = tw_headers(&creator.signing, &creator.member_pk, "POST", "/groups", "");
    let (status, body) = http_request(
        &addr,
        "POST",
        "/groups",
        "",
        &headers,
        json!({
            "name": "Proof Group",
            "members": [
                hex_encode(&members[1].member_pk),
                hex_encode(&members[2].member_pk)
            ],
        })
        .to_string()
        .as_bytes(),
    );
    assert_eq!(status, 200, "create group: {}", String::from_utf8_lossy(&body));
    let created: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let group_id_hex = created["group_id"].as_str().unwrap().to_string();
    let group_id: [u8; 16] = hex_decode(&group_id_hex).unwrap().try_into().unwrap();
    println!("PROOF group created: {group_id_hex}");
    for m in &members {
        client_store
            .conversation_member_add(&group_id, &m.member_pk, now_epoch())
            .unwrap();
    }
    // GET /groups over HTTP shows it to another member.
    let m1 = &members[1];
    let headers = tw_headers(&m1.signing, &m1.member_pk, "GET", "/groups", "");
    let (status, body) = http_request(&addr, "GET", "/groups", "", &headers, &[]);
    assert_eq!(status, 200);
    let listed: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(listed["count"], 1);
    assert_eq!(listed["groups"][0]["members"].as_array().unwrap().len(), 3);
    println!("PROOF GET /groups lists the group with 3 members");

    // Every member starts a sender session; all shares are
    // accepted by their recipients (client-side B4 flow).
    let mut session_ids: Vec<[u8; 16]> = Vec::new();
    let mut all_shares: Vec<Envelope> = Vec::new();
    for m in &members {
        let started = crate::sessions::start_session(
            &client_store,
            &m.ks,
            "phone",
            &group_id,
            now_epoch(),
        )
        .unwrap();
        session_ids.push(started.session_id);
        all_shares.extend(started.shares);
    }
    assert_eq!(all_shares.len(), 6, "3 senders x 2 recipients");
    for share in &all_shares {
        let recipient_device: [u8; PUBKEY_SIZE] = share
            .header
            .as_ref()
            .unwrap()
            .recipients_pubkey[0]
            .clone()
            .try_into()
            .unwrap();
        let recipient = members
            .iter()
            .find(|m| m.device_pk == recipient_device)
            .unwrap();
        crate::sessions::accept_share(
            &client_store,
            share,
            &recipient.ks,
            "phone",
            now_epoch(),
        )
        .unwrap();
    }
    println!("PROOF sessions started and all 6 shares accepted");

    // Each member sends one session message through the API.
    let recipient_pks: Vec<[u8; PUBKEY_SIZE]> =
        members.iter().map(|m| m.member_pk).collect();
    for (i, m) in members.iter().enumerate() {
        let text = format!("proof message from member {}", i + 1);
        let msg = crate::sessions::encrypt_session_message(
            &client_store,
            &session_ids[i],
            &m.ks,
            "phone",
            &recipient_pks,
            &group_plaintext(&group_id, &text),
            now_epoch(),
            now_epoch(),
        )
        .unwrap();
        let headers =
            tw_headers(&m.signing, &m.member_pk, "POST", "/messages/submit", "");
        let (status, body) = http_request(
            &addr,
            "POST",
            "/messages/submit",
            "",
            &headers,
            &msg.encode_to_vec(),
        );
        assert_eq!(
            status, 202,
            "submit member {}: {}",
            i + 1,
            String::from_utf8_lossy(&body)
        );
        println!("PROOF member {} submitted '{text}' -> 202", i + 1);
    }

    // Each member fetches recent over HTTP and decrypts the
    // other two members' messages.
    for (i, m) in members.iter().enumerate() {
        let query = format!("user={}", hex_encode(&m.member_pk));
        let headers = tw_headers(&m.signing, &m.member_pk, "GET", "/messages/recent", &query);
        let (status, body) =
            http_request(&addr, "GET", "/messages/recent", &query, &headers, &[]);
        assert_eq!(status, 200);
        let list = MessageList::decode(body.as_slice()).unwrap();
        let group_msgs: Vec<&Message> = list
            .messages
            .iter()
            .filter(|x| !x.session_id.is_empty())
            .collect();
        assert_eq!(group_msgs.len(), 3, "member {} recent", i + 1);
        let mut texts: Vec<String> = Vec::new();
        for gm in &group_msgs {
            if gm.header.as_ref().unwrap().sender_pubkey == m.member_pk.to_vec() {
                continue;
            }
            let plaintext = crate::sessions::decrypt_session_message(
                &client_store,
                &m.device_pk,
                gm,
                now_epoch(),
            )
            .unwrap();
            texts.push(GroupMessage::decode(plaintext.as_slice()).unwrap().text);
        }
        texts.sort();
        let expected: Vec<String> = (1..=3)
            .filter(|n| *n != i + 1)
            .map(|n| format!("proof message from member {n}"))
            .collect();
        assert_eq!(texts, expected, "member {} decrypted the others", i + 1);
        println!(
            "PROOF member {} decrypted both other messages: {texts:?}",
            i + 1
        );
    }

    // Devices over HTTP: self-list works, a fellow group
    // member (not a parent) is refused, and a member-mode
    // (self) revoke is refused 403 — only the founder can
    // revoke — so the device stays active in the list.
    let m2 = &members[2];
    let query = format!("member={}", hex_encode(&m2.member_pk));
    let headers = tw_headers(&m2.signing, &m2.member_pk, "GET", "/devices", &query);
    let (status, body) = http_request(&addr, "GET", "/devices", &query, &headers, &[]);
    assert_eq!(status, 200);
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["devices"][0]["status"], "active");
    let headers = tw_headers(&m1.signing, &m1.member_pk, "GET", "/devices", &query);
    let (status, _) = http_request(&addr, "GET", "/devices", &query, &headers, &[]);
    assert_eq!(status, 403, "non-parent member may not list devices");
    let headers = tw_headers(&m2.signing, &m2.member_pk, "POST", "/devices/revoke", "");
    let (status, body) = http_request(
        &addr,
        "POST",
        "/devices/revoke",
        "",
        &headers,
        json!({
            "member_pubkey": hex_encode(&m2.member_pk),
            "device_pubkey": hex_encode(&m2.device_pk),
        })
        .to_string()
        .as_bytes(),
    );
    assert_eq!(status, 403, "self revoke: {}", String::from_utf8_lossy(&body));
    let headers = tw_headers(&m2.signing, &m2.member_pk, "GET", "/devices", &query);
    let (status, body) = http_request(&addr, "GET", "/devices", &query, &headers, &[]);
    assert_eq!(status, 200);
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["devices"][0]["status"], "active");
    println!("PROOF devices list/self-revoke-refusal over HTTP verified");

    // Cleanup manifest for the operator: the fresh members
    // and the proof group to remove from the node DB (the
    // three household members are untouched).
    let mut manifest = format!("group_id={group_id_hex}\n");
    for m in &members {
        manifest.push_str(&format!(
            "member={} device={}\n",
            hex_encode(&m.member_pk),
            hex_encode(&m.device_pk)
        ));
    }
    std::fs::write(&manifest_path, manifest).unwrap();
    println!("PROOF PASS — cleanup manifest written to {manifest_path}");
}

// -- Phase C2: content path + share recipients -----------------

fn submit_content(
    state: &ApiState,
    member: &GroupTestMember,
    envelope: &Envelope,
) -> Response {
    let body = envelope.encode_to_vec();
    let req = signed_request_with_body(
        &member.signing,
        &member.member_pk,
        "POST",
        "/content/submit",
        "",
        now_epoch(),
        &body,
    );
    handle_request(state, &req)
}

fn fetch_content(
    state: &ApiState,
    member: &GroupTestMember,
    for_key: &[u8; PUBKEY_SIZE],
    content_type: u32,
) -> (u16, serde_json::Value) {
    let query = format!(
        "for={}&content_type={}",
        hex_encode(for_key),
        content_type
    );
    let resp = handle_request(state, &signed_get(member, "/content/recent", &query));
    let value: serde_json::Value =
        serde_json::from_slice(&resp.body).unwrap_or(serde_json::Value::Null);
    (resp.status, value)
}

#[test]
fn content_routes_match() {
    assert_eq!(route("/content/submit"), Route::ContentSubmit);
    assert_eq!(route("/content/recent"), Route::ContentRecent);
    let gid = "ab".repeat(16);
    assert_eq!(
        route(&format!("/groups/{gid}/share-recipients")),
        Route::GroupShareRecipients { group_id: gid }
    );
}

#[test]
fn share_submit_and_fetch_round_trip() {
    let state = empty_state();
    let a = group_test_member(&state, "A");
    let b = group_test_member(&state, "B");
    let c = group_test_member(&state, "C");
    let (status, created) = create_group(&state, &a, "Shares", &[&b, &c]);
    assert_eq!(status, 200);
    let (group_id, group_id_hex) = group_id_of(&created);

    // Share-recipients: B's and C's devices are in A's
    // distribution; A's own device is excluded when named.
    let query = format!("sender_device={}", hex_encode(&a.device_pk));
    let resp = handle_request(
        &state,
        &signed_get(
            &a,
            &format!("/groups/{group_id_hex}/share-recipients"),
            &query,
        ),
    );
    assert_eq!(resp.status, 200, "recipients: {}", String::from_utf8_lossy(&resp.body));
    let dist: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    let devices = dist["devices"].as_array().unwrap();
    assert_eq!(devices.len(), 2, "distribution: {dist}");
    assert!(devices
        .iter()
        .any(|d| d["device_pubkey"] == hex_encode(&b.device_pk)));
    assert!(devices
        .iter()
        .any(|d| d["device_pubkey"] == hex_encode(&c.device_pk)));

    // A non-member may not ask.
    let d = group_test_member(&state, "D");
    let resp = handle_request(
        &state,
        &signed_get(
            &d,
            &format!("/groups/{group_id_hex}/share-recipients"),
            "",
        ),
    );
    assert_eq!(resp.status, 403);

    // A builds a share for B's device (B4 machinery) and
    // submits it over the content path.
    let root_key = [0x42u8; 32];
    let session_id = [0x24u8; 16];
    let share_env = crate::sessions::build_share_envelope(
        &a.ks,
        "phone",
        &b.member_pk,
        &b.device_pk,
        &group_id,
        &session_id,
        &root_key,
        now_epoch(),
    )
    .unwrap();
    let resp = submit_content(&state, &a, &share_env);
    assert_eq!(
        resp.status, 202,
        "submit: {}",
        String::from_utf8_lossy(&resp.body)
    );

    // Resubmission is a duplicate, not an error.
    let resp = submit_content(&state, &a, &share_env);
    assert_eq!(resp.status, 202);
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["status"], "duplicate");

    // B fetches shares addressed to B's device and gets the
    // exact envelope back; B accepts it (B4) and holds the
    // session state.
    let (status, fetched) = fetch_content(&state, &b, &b.device_pk, 25);
    assert_eq!(status, 200);
    assert_eq!(fetched["count"], 1, "fetched: {fetched}");
    let env_hex = fetched["envelopes"][0]["envelope"].as_str().unwrap();
    let env_bytes = hex_decode(env_hex).unwrap();
    assert_eq!(env_bytes, share_env.encode_to_vec());
    let fetched_env = Envelope::decode(env_bytes.as_slice()).unwrap();
    {
        let store = state.store.lock().unwrap();
        let accepted = crate::sessions::accept_share(
            &store,
            &fetched_env,
            &b.ks,
            "phone",
            now_epoch(),
        )
        .unwrap();
        assert_eq!(accepted, session_id);
    }

    // C cannot fetch content addressed to B's device.
    let (status, _) = fetch_content(&state, &c, &b.device_pk, 25);
    assert_eq!(status, 403);

    // A share may not be submitted by someone other than its
    // sender member.
    let share_env_c = crate::sessions::build_share_envelope(
        &a.ks,
        "phone",
        &c.member_pk,
        &c.device_pk,
        &group_id,
        &[0x25u8; 16],
        &root_key,
        now_epoch(),
    )
    .unwrap();
    let resp = submit_content(&state, &b, &share_env_c);
    assert_eq!(resp.status, 403);

    // A tampered share (envelope signature stripped) is
    // rejected at envelope validation.
    let mut tampered = share_env_c.clone();
    tampered.signature = vec![0u8; 64];
    let resp = submit_content(&state, &a, &tampered);
    assert_eq!(resp.status, 400);
}

// -- Brief S5: box-share delivery via /content/submit -----

/// Household for box-share tests: founder + kid (role
/// user), master ON, kid monitored at Full, scanner attached
/// with a test reader keystore. `key_holder`: `Some(true)` /
/// `Some(false)` registers this box's reader in the household
/// box capabilities via `household_set_box_capabilities` (the
/// store write path the box-capability tests use); `None`
/// leaves the entry absent.
fn box_share_state(
    key_holder: Option<bool>,
) -> (ApiState, GroupTestMember, GroupTestMember, [u8; PUBKEY_SIZE], [u8; PUBKEY_SIZE]) {
    use crate::visibility::tables::VisibilityLevel;
    use crate::household::tables::BoxCapability;
    use crate::family::tables::HouseholdMemberRole;
    let mut reader = crate::keystore::Keystore::new();
    reader.generate_keypair().unwrap();
    let reader_pk = reader.get_public_key().unwrap();
    let node_signing = SigningKey::from_bytes(&[0x5Au8; 32]);
    let node_pk = node_signing.verifying_key().to_bytes();
    let scanner = crate::scanner::BoxScanner::with_classifier(
        node_signing,
        reader,
        Box::new(crate::scanner::WordlistClassifier),
    )
    .unwrap();
    let state = empty_state().with_scanner(Some(Arc::new(scanner)));
    let founder = group_test_member(&state, "Founder");
    let kid = group_test_member(&state, "Kid");
    let now = now_epoch();
    {
        let store = state.store.lock().unwrap();
        store
            .member_role_set(&founder.member_pk, HouseholdMemberRole::Founder, None, now)
            .unwrap();
        store.monitoring_set(true, &founder.member_pk, now).unwrap();
        store
            .visibility_set(&kid.member_pk, VisibilityLevel::Full, true, &founder.member_pk, now)
            .unwrap();
        if let Some(holder) = key_holder {
            let mut caps = std::collections::BTreeMap::new();
            caps.insert(
                hex_encode(&node_pk),
                BoxCapability { key_holder: holder, reader_pubkey: Some(reader_pk) },
            );
            store
                .household_set_box_capabilities(&caps, &founder.member_pk, now)
                .unwrap();
        }
    }
    (state, founder, kid, reader_pk, node_pk)
}

/// Record the sender's `own` session state and build the box
/// share envelope for it (the client half of the flow).
fn box_share_for(
    state: &ApiState,
    sender: &GroupTestMember,
    reader_pk: &[u8; PUBKEY_SIZE],
    group_id: &[u8; 16],
    session_id: &[u8; 16],
    root_key: &[u8; 32],
) -> Envelope {
    {
        let store = state.store.lock().unwrap();
        store
            .session_save(
                session_id,
                &sender.device_pk,
                group_id,
                &sender.member_pk,
                &sender.device_pk,
                "own",
                root_key,
                0,
                now_epoch(),
            )
            .unwrap();
    }
    crate::sessions::build_box_share_envelope(
        &sender.ks,
        "phone",
        reader_pk,
        group_id,
        session_id,
        root_key,
        now_epoch(),
    )
    .unwrap()
}

#[test]
fn box_share_accepted_kid_at_full_decrypts() {
    let (state, _founder, kid, reader_pk, _node_pk) = box_share_state(Some(true));
    let group_id = [0x6Au8; 16];
    let session_id = [0x51u8; 16];
    let envelope = box_share_for(&state, &kid, &reader_pk, &group_id, &session_id, &[0x42u8; 32]);
    let resp = submit_content(&state, &kid, &envelope);
    assert_eq!(resp.status, 202, "submit: {}", String::from_utf8_lossy(&resp.body));
    // The box holds session state for the reader.
    {
        let store = state.store.lock().unwrap();
        let row = store.session_get(&session_id, &reader_pk).unwrap();
        assert!(row.is_some(), "box must hold reader session state");
        assert_eq!(row.unwrap().direction, "received");
    }
    // A session message from the kid decrypts under the reader.
    let msg = encrypt_group_msg(&state, &kid, &session_id, &group_id, &[&kid], "box read this");
    let plaintext = {
        let store = state.store.lock().unwrap();
        crate::sessions::decrypt_session_message(&store, &reader_pk, &msg, now_epoch()).unwrap()
    };
    assert_eq!(
        GroupMessage::decode(plaintext.as_slice()).unwrap().text,
        "box read this"
    );
}

#[test]
fn light_refuses_box_share_with_and_without_scanner() {
    // With the scanner attached (the armed fixture has one):
    // posture, not scanner presence, is the gate.
    let (state, _founder, kid, reader_pk, _node_pk) = box_share_state(Some(true));
    let state = state.with_dataset_light(true);
    let group_id = [0x6Au8; 16];
    let session_id = [0x5Bu8; 16];
    let envelope = box_share_for(&state, &kid, &reader_pk, &group_id, &session_id, &[0x42u8; 32]);
    let resp = submit_content(&state, &kid, &envelope);
    assert_eq!(resp.status, 403, "light+scanner: {}", String::from_utf8_lossy(&resp.body));
    assert!(
        String::from_utf8_lossy(&resp.body)
            .contains("this box runs light for this dataset"),
        "light rejection body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    {
        let store = state.store.lock().unwrap();
        assert!(
            store.session_get(&session_id, &reader_pk).unwrap().is_none(),
            "light box must hold no reader session state"
        );
    }
    // Without a scanner attached the refusal is the same
    // light rejection, not the no-scanner one.
    let (state, _founder, kid, reader_pk, _node_pk) = box_share_state(Some(true));
    let mut state = state;
    state.scanner = None;
    let state = state.with_dataset_light(true);
    let session_id = [0x5Cu8; 16];
    let envelope = box_share_for(&state, &kid, &reader_pk, &group_id, &session_id, &[0x42u8; 32]);
    let resp = submit_content(&state, &kid, &envelope);
    assert_eq!(resp.status, 403, "light no-scanner: {}", String::from_utf8_lossy(&resp.body));
    assert!(
        String::from_utf8_lossy(&resp.body)
            .contains("this box runs light for this dataset"),
        "light rejection body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    {
        let store = state.store.lock().unwrap();
        assert!(store.session_get(&session_id, &reader_pk).unwrap().is_none());
    }
}

#[test]
fn light_never_scans_but_stores_message() {
    // Armed monitored kid at Full (box_share_state arms
    // monitoring + Full), whose session reaches the parent; the
    // submitted text flags on a full box.
    let (state, _founder, kid, _reader_pk, _node_pk) = box_share_state(Some(true));
    let group_id = [0x6Au8; 16];
    let session_id = {
        let store = state.store.lock().unwrap();
        store.group_create(&group_id, "friends", &kid.member_pk, now_epoch()).unwrap();
        store.conversation_member_add(&group_id, &kid.member_pk, now_epoch()).unwrap();
        crate::sessions::start_session(&store, &kid.ks, "phone", &group_id, now_epoch()).unwrap().session_id
    };
    let mut state = state;
    state.scanner = None;
    let state = state.with_dataset_light(true);
    assert!(state.scanner.is_none());
    assert!(state.dataset_light);
    let msg = encrypt_group_msg(
        &state,
        &kid,
        &session_id,
        &group_id,
        &[&kid],
        "this is fucking shit, damn it",
    );
    let resp = submit(&state, &kid, &msg);
    assert_eq!(resp.status, 202, "submit: {}", String::from_utf8_lossy(&resp.body));
    // Stored, and never scanned: no flags.
    assert_eq!(fetch_recent(&state, &kid).len(), 1);
    let store = state.store.lock().unwrap();
    assert!(
        store
            .monitoring_flags_list(Some(&kid.member_pk), 10)
            .unwrap()
            .is_empty(),
        "light box must create no monitoring flags"
    );
}

#[test]
fn light_still_rejects_tampered_share() {
    let (state, _founder, kid, reader_pk, _node_pk) = box_share_state(Some(true));
    let state = state.with_dataset_light(true);
    let group_id = [0x6Au8; 16];
    let envelope = box_share_for(&state, &kid, &reader_pk, &group_id, &[0x5Eu8; 16], &[0x42u8; 32]);
    // Signature stripped: envelope validation rejects before
    // any posture handling; posture must not weaken it.
    let mut tampered = envelope.clone();
    tampered.signature = vec![0u8; 64];
    let resp = submit_content(&state, &kid, &tampered);
    assert_eq!(resp.status, 400, "tampered: {}", String::from_utf8_lossy(&resp.body));
}

#[test]
fn box_share_rejected_when_not_key_holder() {
    // Capabilities entry absent.
    let (state, founder, kid, reader_pk, node_pk) = box_share_state(None);
    let group_id = [0x6Au8; 16];
    let envelope = box_share_for(&state, &kid, &reader_pk, &group_id, &[0x52u8; 16], &[0x42u8; 32]);
    let resp = submit_content(&state, &kid, &envelope);
    assert_eq!(resp.status, 403, "absent: {}", String::from_utf8_lossy(&resp.body));
    // Present with key_holder=false.
    {
        let store = state.store.lock().unwrap();
        let mut caps = std::collections::BTreeMap::new();
        caps.insert(
            hex_encode(&node_pk),
            crate::household::tables::BoxCapability { key_holder: false, reader_pubkey: Some(reader_pk) },
        );
        store
            .household_set_box_capabilities(&caps, &founder.member_pk, now_epoch())
            .unwrap();
    }
    let envelope = box_share_for(&state, &kid, &reader_pk, &group_id, &[0x53u8; 16], &[0x43u8; 32]);
    let resp = submit_content(&state, &kid, &envelope);
    assert_eq!(resp.status, 403, "not holder: {}", String::from_utf8_lossy(&resp.body));
}

#[test]
fn box_share_rejected_when_kid_not_effective_full() {
    use crate::visibility::tables::VisibilityLevel;
    let (state, founder, kid, reader_pk, _node_pk) = box_share_state(Some(true));
    let group_id = [0x6Au8; 16];
    // Monitored OFF (per-kid switch) at stored Full.
    {
        let store = state.store.lock().unwrap();
        store
            .visibility_set(&kid.member_pk, VisibilityLevel::Full, false, &founder.member_pk, now_epoch())
            .unwrap();
    }
    let envelope = box_share_for(&state, &kid, &reader_pk, &group_id, &[0x54u8; 16], &[0x42u8; 32]);
    let resp = submit_content(&state, &kid, &envelope);
    assert_eq!(resp.status, 403, "monitored off: {}", String::from_utf8_lossy(&resp.body));
    // Level RecipientsAndTimes (monitored ON, master ON).
    {
        let store = state.store.lock().unwrap();
        store
            .visibility_set(
                &kid.member_pk,
                VisibilityLevel::RecipientsAndTimes,
                true,
                &founder.member_pk,
                now_epoch(),
            )
            .unwrap();
    }
    let envelope = box_share_for(&state, &kid, &reader_pk, &group_id, &[0x55u8; 16], &[0x43u8; 32]);
    let resp = submit_content(&state, &kid, &envelope);
    assert_eq!(resp.status, 403, "recipients-and-times: {}", String::from_utf8_lossy(&resp.body));
}

#[test]
fn box_share_rejected_when_sender_not_kid() {
    let (state, founder, _kid, reader_pk, _node_pk) = box_share_state(Some(true));
    let group_id = [0x6Au8; 16];
    // Founder sender.
    let envelope = box_share_for(&state, &founder, &reader_pk, &group_id, &[0x56u8; 16], &[0x42u8; 32]);
    let resp = submit_content(&state, &founder, &envelope);
    assert_eq!(resp.status, 403, "founder: {}", String::from_utf8_lossy(&resp.body));
    // Super-user sender.
    let super_user = group_test_member(&state, "Super");
    {
        let store = state.store.lock().unwrap();
        store
            .member_role_set(
                &super_user.member_pk,
                crate::family::tables::HouseholdMemberRole::SuperUser,
                None,
                now_epoch(),
            )
            .unwrap();
    }
    let envelope = box_share_for(&state, &super_user, &reader_pk, &group_id, &[0x57u8; 16], &[0x43u8; 32]);
    let resp = submit_content(&state, &super_user, &envelope);
    assert_eq!(resp.status, 403, "super-user: {}", String::from_utf8_lossy(&resp.body));
}

#[test]
fn box_share_to_random_pubkey_preserves_existing_rejection() {
    let (state, _founder, kid, _reader_pk, _node_pk) = box_share_state(Some(true));
    let group_id = [0x6Au8; 16];
    let mut random_reader = crate::keystore::Keystore::new();
    random_reader.generate_keypair().unwrap();
    let random_pk = random_reader.get_public_key().unwrap();
    let envelope = box_share_for(&state, &kid, &random_pk, &group_id, &[0x58u8; 16], &[0x42u8; 32]);
    let resp = submit_content(&state, &kid, &envelope);
    assert_eq!(resp.status, 403, "random: {}", String::from_utf8_lossy(&resp.body));
    assert!(
        String::from_utf8_lossy(&resp.body).contains("recipient device not enrolled"),
        "existing rejection preserved: {}",
        String::from_utf8_lossy(&resp.body)
    );
}

#[test]
fn box_share_resubmission_does_not_rewind_ratchet() {
    let (state, _founder, kid, reader_pk, _node_pk) = box_share_state(Some(true));
    let group_id = [0x6Au8; 16];
    let session_id = [0x59u8; 16];
    let envelope = box_share_for(&state, &kid, &reader_pk, &group_id, &session_id, &[0x42u8; 32]);
    let resp = submit_content(&state, &kid, &envelope);
    assert_eq!(resp.status, 202, "first: {}", String::from_utf8_lossy(&resp.body));
    // Decrypt one message in between: reader ratchet advances.
    let msg = encrypt_group_msg(&state, &kid, &session_id, &group_id, &[&kid], "ratchet check");
    {
        let store = state.store.lock().unwrap();
        let plaintext =
            crate::sessions::decrypt_session_message(&store, &reader_pk, &msg, now_epoch())
                .unwrap();
        assert_eq!(
            GroupMessage::decode(plaintext.as_slice()).unwrap().text,
            "ratchet check"
        );
    }
    let before = {
        let store = state.store.lock().unwrap();
        store.session_get(&session_id, &reader_pk).unwrap().unwrap().next_index
    };
    assert_eq!(before, 1);
    // Re-submission is not an error and does not rewind.
    let resp = submit_content(&state, &kid, &envelope);
    assert!(
        resp.status == 200 || resp.status == 202,
        "second submit must not error: {} {}",
        resp.status,
        String::from_utf8_lossy(&resp.body)
    );
    let after = {
        let store = state.store.lock().unwrap();
        store.session_get(&session_id, &reader_pk).unwrap().unwrap().next_index
    };
    assert_eq!(after, before, "reader next_index must not rewind");
}

#[test]
fn metadata_submit_and_fetch() {
    let state = empty_state();
    let a = group_test_member(&state, "A");
    let b = group_test_member(&state, "B");
    let (status, created) = create_group(&state, &a, "Meta", &[&b]);
    assert_eq!(status, 200);
    let (group_id, _) = group_id_of(&created);
    let envelope = {
        let store = state.store.lock().unwrap();
        crate::sessions::build_metadata_envelope(
            &store,
            &a.ks,
            &group_id,
            &[0x31u8; 16],
            0,
            now_epoch(),
            &b.member_pk,
        )
        .unwrap()
    };
    let resp = submit_content(&state, &a, &envelope);
    assert_eq!(
        resp.status, 202,
        "metadata submit: {}",
        String::from_utf8_lossy(&resp.body)
    );
    // B (the addressed parent) fetches it by member key.
    let (status, fetched) = fetch_content(&state, &b, &b.member_pk, 35);
    assert_eq!(status, 200);
    assert_eq!(fetched["count"], 1, "fetched: {fetched}");
}

// -- Phase C3: calendar events -------------------------------

fn sample_event(id_byte: u8, title: &str, start: i64, updated_at: u64) -> CalendarEvent {
    CalendarEvent {
        event_id: vec![id_byte; 16],
        title: title.to_string(),
        notes: String::new(),
        location: String::new(),
        start_unix: start,
        end_unix: start + 3600,
        timezone: "America/Denver".to_string(),
        all_day: false,
        rrule: String::new(),
        created_by: Vec::new(),
        actor_member_pubkey: Vec::new(),
        actor_device_pubkey: Vec::new(),
        created_at: updated_at,
        updated_at,
        deleted: false,
        signature: Vec::new(),
    }
}

fn build_event_for(member: &GroupTestMember, event: &CalendarEvent) -> Envelope {
    crate::events::build_event_envelope(&member.ks, "phone", event).unwrap()
}

fn send_event(
    state: &ApiState,
    member: &GroupTestMember,
    method: &str,
    path: &str,
    envelope: &Envelope,
) -> Response {
    let body = envelope.encode_to_vec();
    let req = signed_request_with_body(
        &member.signing,
        &member.member_pk,
        method,
        path,
        "",
        now_epoch(),
        &body,
    );
    handle_request(state, &req)
}

fn list_events(
    state: &ApiState,
    member: &GroupTestMember,
    from: i64,
    to: i64,
    include_deleted: bool,
) -> (u16, serde_json::Value) {
    let query = format!(
        "from={from}&to={to}{}",
        if include_deleted { "&include_deleted=1" } else { "" }
    );
    let resp = handle_request(state, &signed_get(member, "/events", &query));
    let value: serde_json::Value =
        serde_json::from_slice(&resp.body).unwrap_or(serde_json::Value::Null);
    (resp.status, value)
}

// -- Message reactions --------------------------------------

fn sample_reaction(
    target_id: &str,
    emoji: &str,
    removed: bool,
    updated_at: u64,
) -> MessageReaction {
    MessageReaction {
        target_id: target_id.to_string(),
        context: "group-1".to_string(),
        emoji: emoji.to_string(),
        removed,
        updated_at,
        actor_member_pubkey: Vec::new(),
        actor_device_pubkey: Vec::new(),
        signature: Vec::new(),
    }
}

fn build_reaction_for(member: &GroupTestMember, reaction: &MessageReaction) -> Envelope {
    crate::reactions::build_reaction_envelope(&member.ks, "phone", reaction).unwrap()
}

fn send_reaction(
    state: &ApiState,
    member: &GroupTestMember,
    envelope: &Envelope,
) -> Response {
    let body = envelope.encode_to_vec();
    let req = signed_request_with_body(
        &member.signing,
        &member.member_pk,
        "POST",
        "/content/submit",
        "",
        now_epoch(),
        &body,
    );
    handle_request(state, &req)
}

fn list_reactions(
    state: &ApiState,
    member: &GroupTestMember,
    query: &str,
) -> (u16, serde_json::Value) {
    let resp = handle_request(state, &signed_get(member, "/reactions", query));
    let value: serde_json::Value =
        serde_json::from_slice(&resp.body).unwrap_or(serde_json::Value::Null);
    (resp.status, value)
}

#[test]
fn reaction_content_type_and_route_pin() {
    // Pinned: next free value after CONTENT_CALENDAR_EVENT
    // (162); the iPhone app build depends on this number.
    assert_eq!(crate::reactions::CONTENT_MESSAGE_REACTION, 163);
    assert_eq!(route("/reactions"), Route::Reactions);
}

#[test]
fn reaction_submit_fetch_supersede_and_removal_via_api() {
    let state = empty_state();
    let a = group_test_member(&state, "A");
    let b = group_test_member(&state, "B");
    let now = now_epoch();

    // Submit + fetch: A reacts, B (another member) reads
    // the thread's reactions.
    let resp = send_reaction(
        &state,
        &a,
        &build_reaction_for(&a, &sample_reaction("msg-1", "❤️", false, now)),
    );
    assert_eq!(resp.status, 202, "submit: {}", String::from_utf8_lossy(&resp.body));
    let (status, list) = list_reactions(&state, &b, "context=group-1");
    assert_eq!(status, 200);
    assert_eq!(list["count"], 1, "list: {list}");
    assert_eq!(list["reactions"][0]["target_id"], "msg-1");
    assert_eq!(list["reactions"][0]["emoji"], "❤️");
    assert_eq!(list["reactions"][0]["removed"], false);
    assert_eq!(
        list["reactions"][0]["actor_member_pubkey"],
        hex_encode(&a.member_pk)
    );
    // A target filter narrows the thread to one message.
    let (_, list) = list_reactions(&state, &b, "context=group-1&target_id=msg-1");
    assert_eq!(list["count"], 1);
    let (_, list) = list_reactions(&state, &b, "context=group-1&target_id=other");
    assert_eq!(list["count"], 0);
    // Missing context is a 400.
    let (status, _) = list_reactions(&state, &b, "");
    assert_eq!(status, 400);

    // Supersede: a newer updated_at replaces the emoji.
    let resp = send_reaction(
        &state,
        &a,
        &build_reaction_for(&a, &sample_reaction("msg-1", "🎉", false, now + 10)),
    );
    assert_eq!(resp.status, 202, "supersede: {}", String::from_utf8_lossy(&resp.body));
    let (_, list) = list_reactions(&state, &b, "context=group-1");
    assert_eq!(list["count"], 1);
    assert_eq!(list["reactions"][0]["emoji"], "🎉");
    assert_eq!(list["reactions"][0]["updated_at"], now + 10);

    // An older version is rejected and changes nothing.
    let resp = send_reaction(
        &state,
        &a,
        &build_reaction_for(&a, &sample_reaction("msg-1", "👎", false, now + 5)),
    );
    assert_eq!(resp.status, 403, "stale: {}", String::from_utf8_lossy(&resp.body));
    let (_, list) = list_reactions(&state, &b, "context=group-1");
    assert_eq!(list["reactions"][0]["emoji"], "🎉");

    // A second member's reaction on the same target is a
    // separate (target, member) entry.
    let resp = send_reaction(
        &state,
        &b,
        &build_reaction_for(&b, &sample_reaction("msg-1", "👍", false, now + 20)),
    );
    assert_eq!(resp.status, 202);
    let (_, list) = list_reactions(&state, &a, "context=group-1");
    assert_eq!(list["count"], 2, "list: {list}");

    // Removal: A's newer removed=true version hides A's
    // reaction; with include_removed it shows as removed.
    let resp = send_reaction(
        &state,
        &a,
        &build_reaction_for(&a, &sample_reaction("msg-1", "", true, now + 30)),
    );
    assert_eq!(resp.status, 202, "remove: {}", String::from_utf8_lossy(&resp.body));
    let (_, list) = list_reactions(&state, &b, "context=group-1");
    assert_eq!(list["count"], 1, "list: {list}");
    assert_eq!(list["reactions"][0]["emoji"], "👍");
    let (_, list) = list_reactions(&state, &b, "context=group-1&include_removed=1");
    assert_eq!(list["count"], 2);
    let a_entry = list["reactions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["actor_member_pubkey"] == hex_encode(&a.member_pk))
        .unwrap();
    assert_eq!(a_entry["removed"], true);
}

#[test]
fn reaction_bad_signature_rejected_via_api() {
    let state = empty_state();
    let a = group_test_member(&state, "A");
    let b = group_test_member(&state, "B");
    let now = now_epoch();
    let envelope = build_reaction_for(&a, &sample_reaction("msg-1", "❤️", false, now));

    // Record signature corrupted, envelope re-signed so
    // only the record-level check can catch it (403).
    let mut record =
        MessageReaction::decode(envelope.payload_ciphertext.as_slice()).unwrap();
    record.signature[0] ^= 0xFF;
    let mut forged = envelope.clone();
    forged.payload_ciphertext = record.encode_to_vec();
    forged.signature = Vec::new();
    let digest = validation::compute_envelope_signing_digest(&forged).unwrap();
    forged.signature = device_signing(&a).sign(&digest).to_bytes().to_vec();
    let resp = send_reaction(&state, &a, &forged);
    assert_eq!(resp.status, 403, "forged: {}", String::from_utf8_lossy(&resp.body));

    // Envelope signature stripped: validation refuses (400).
    let mut tampered = envelope.clone();
    tampered.signature = vec![0u8; 64];
    let resp = send_reaction(&state, &a, &tampered);
    assert_eq!(resp.status, 400, "tampered: {}", String::from_utf8_lossy(&resp.body));

    // A's envelope under B's request auth: actor is not
    // the requester (403).
    let resp = send_reaction(&state, &b, &envelope);
    assert_eq!(resp.status, 403, "wrong requester: {}", String::from_utf8_lossy(&resp.body));

    // Nothing was stored.
    let (_, list) = list_reactions(&state, &a, "context=group-1&include_removed=1");
    assert_eq!(list["count"], 0);
}

// -- Member locations -----------------------------------------

fn sample_location(
    latitude: f64,
    longitude: f64,
    accuracy: f64,
    sharing_off: bool,
    updated_at: u64,
) -> MemberLocation {
    MemberLocation {
        latitude,
        longitude,
        accuracy,
        updated_at,
        actor_member_pubkey: Vec::new(),
        actor_device_pubkey: Vec::new(),
        signature: Vec::new(),
        sharing_off,
    }
}

fn build_location_for(member: &GroupTestMember, location: &MemberLocation) -> Envelope {
    crate::locations::build_location_envelope(&member.ks, "phone", location).unwrap()
}

fn send_location(
    state: &ApiState,
    member: &GroupTestMember,
    envelope: &Envelope,
) -> Response {
    let body = envelope.encode_to_vec();
    let req = signed_request_with_body(
        &member.signing,
        &member.member_pk,
        "POST",
        "/content/submit",
        "",
        now_epoch(),
        &body,
    );
    handle_request(state, &req)
}

fn list_locations(
    state: &ApiState,
    member: &GroupTestMember,
) -> (u16, serde_json::Value) {
    let resp = handle_request(state, &signed_get(member, "/locations", ""));
    let value: serde_json::Value =
        serde_json::from_slice(&resp.body).unwrap_or(serde_json::Value::Null);
    (resp.status, value)
}

#[test]
fn location_content_type_and_route_pin() {
    // Pinned: next free value after CONTENT_MESSAGE_REACTION
    // (163); the phone apps depend on this number.
    assert_eq!(crate::locations::CONTENT_MEMBER_LOCATION, 164);
    assert_eq!(route("/locations"), Route::Locations);
}

// -- blobs + household config (Phase D1) ----------------

fn blob_scratch(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tinyweb-api-blob-{}-{}-{}",
        std::process::id(),
        tag,
        now_epoch()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn blob_state(tag: &str) -> (ApiState, GroupTestMember, GroupTestMember) {
    let mut state = empty_state();
    state.blob_dir = blob_scratch(tag);
    let parent = group_test_member(&state, "Parent");
    let child = group_test_member(&state, "Child");
    state
        .store
        .lock()
        .unwrap()
        .parent_link_add(&parent.member_pk, &child.member_pk)
        .unwrap();
    (state, parent, child)
}

fn blob_announcement(
    sender: &GroupTestMember,
    ciphertext: &[u8],
    updated_at: u64,
    deleted: bool,
) -> BlobAnnouncement {
    let blob_id: [u8; 32] = Sha256::digest(ciphertext).into();
    BlobAnnouncement {
        blob_id: blob_id.to_vec(),
        size: ciphertext.len() as u64,
        kind: "photo".to_string(),
        filename: "cat.jpg".to_string(),
        sender_member_pubkey: sender.member_pk.to_vec(),
        sender_device_pubkey: sender.device_pk.to_vec(),
        created_at: updated_at,
        updated_at,
        deleted,
        group_id: Vec::new(),
        session_id: Vec::new(),
        key_wraps: if deleted {
            Vec::new()
        } else {
            vec![crate::proto::BlobKeyWrap {
                recipient_member_pubkey: sender.member_pk.to_vec(),
                recipient_device_pubkey: sender.device_pk.to_vec(),
                ephemeral_pubkey: sender.device_pk.to_vec(),
                key_nonce: vec![7u8; 24],
                wrapped_key: vec![6u8; 48],
            }]
        },
        signature: Vec::new(),
        actor_member_pubkey: Vec::new(),
        actor_device_pubkey: Vec::new(),
        library: false,
    }
}

fn submit_blob(
    state: &ApiState,
    actor: &GroupTestMember,
    record: &BlobAnnouncement,
) -> Response {
    let envelope = crate::blobs::build_blob_envelope(&actor.ks, "phone", record).unwrap();
    let body = envelope.encode_to_vec();
    let req = signed_request_with_body(
        &actor.signing,
        &actor.member_pk,
        "POST",
        "/content/submit",
        "",
        now_epoch(),
        &body,
    );
    handle_request(state, &req)
}

fn put_blob(
    state: &ApiState,
    member: &GroupTestMember,
    blob_id_hex: &str,
    bytes: &[u8],
) -> Response {
    let path = format!("/blobs/{blob_id_hex}");
    let req = signed_request_with_body(
        &member.signing,
        &member.member_pk,
        "PUT",
        &path,
        "",
        now_epoch(),
        bytes,
    );
    handle_request(state, &req)
}

fn get_blob(
    state: &ApiState,
    member: &GroupTestMember,
    blob_id_hex: &str,
) -> Response {
    let path = format!("/blobs/{blob_id_hex}");
    handle_request(state, &signed_get(member, &path, ""))
}

#[test]
fn blob_content_type_and_route_pin() {
    assert_eq!(crate::blobs::CONTENT_BLOB_ANNOUNCEMENT, 165);
    let id = "ab".repeat(32);
    assert_eq!(
        route(&format!("/blobs/{id}")),
        Route::Blob { blob_id: id }
    );
    assert_eq!(route("/household/config"), Route::HouseholdConfig);
}

#[test]
fn blob_upload_download_round_trip_byte_exact() {
    let (state, parent, _child) = blob_state("roundtrip");
    let ciphertext: Vec<u8> = (0u8..=255).collect();
    let now = now_epoch();
    let record = blob_announcement(&parent, &ciphertext, now, false);
    let blob_id_hex = hex_encode(&record.blob_id);
    assert_eq!(submit_blob(&state, &parent, &record).status, 202);

    // Announced but not yet uploaded: download is a 404.
    assert_eq!(get_blob(&state, &parent, &blob_id_hex).status, 404);

    let put = put_blob(&state, &parent, &blob_id_hex, &ciphertext);
    assert_eq!(put.status, 200, "put: {}", String::from_utf8_lossy(&put.body));
    // Idempotent re-upload of identical bytes.
    assert_eq!(put_blob(&state, &parent, &blob_id_hex, &ciphertext).status, 200);

    let got = get_blob(&state, &parent, &blob_id_hex);
    assert_eq!(got.status, 200);
    assert_eq!(got.wire_body(), ciphertext);
    assert_eq!(
        got.content_type.as_deref(),
        Some("application/octet-stream")
    );
    let _ = std::fs::remove_dir_all(&state.blob_dir);
}

#[test]
fn blob_wrong_hash_and_size_and_oversize_refused() {
    let (state, parent, _child) = blob_state("refusals");
    let ciphertext = b"the real ciphertext";
    let record = blob_announcement(&parent, ciphertext, now_epoch(), false);
    let blob_id_hex = hex_encode(&record.blob_id);
    assert_eq!(submit_blob(&state, &parent, &record).status, 202);

    // Same length, different bytes: hash mismatch.
    let wrong = vec![b'x'; ciphertext.len()];
    let resp = put_blob(&state, &parent, &blob_id_hex, &wrong);
    assert_eq!(resp.status, 400, "wrong-hash: {}", String::from_utf8_lossy(&resp.body));
    // Shorter body: size mismatch.
    let resp = put_blob(&state, &parent, &blob_id_hex, b"short");
    assert_eq!(resp.status, 400);
    // Declared oversize (past the one-request cap) with a small body: 413.
    let path = format!("/blobs/{blob_id_hex}");
    let mut req = signed_request_with_body(
        &parent.signing,
        &parent.member_pk,
        "PUT",
        &path,
        "",
        now_epoch(),
        ciphertext,
    );
    req.headers.insert(
        "content-length".to_string(),
        (crate::blobs::MAX_ONE_REQUEST_BLOB_BYTES + 1).to_string(),
    );
    assert_eq!(handle_request(&state, &req).status, 413);
    // Nothing was stored by any refusal.
    assert_eq!(get_blob(&state, &parent, &blob_id_hex).status, 404);
    let _ = std::fs::remove_dir_all(&state.blob_dir);
}

#[test]
fn inbound_body_byte_limit_pins() {
    let blob_path = format!("/blobs/{}", "ab".repeat(32));
    assert_eq!(
        inbound_body_byte_limit("PUT", &blob_path),
        crate::blobs::MAX_ONE_REQUEST_BLOB_BYTES as usize
    );
    assert_eq!(inbound_body_byte_limit("POST", "/content/submit"), MAX_BODY_BYTES);
    assert_eq!(inbound_body_byte_limit("POST", "/sync/pull"), MAX_BODY_BYTES);
    assert_eq!(inbound_body_byte_limit("GET", "/health"), MAX_BODY_BYTES);
}

#[test]
fn a_blob_through_the_test_ui_gets_the_blob_limit() {
    // Will, Dec 25: a 5.2 MB movie on the upload page came back "Payload too
    // large". The page sends /api/blobs/:id; the limit was picked before the
    // /api was stripped, so it got the 1 MiB one.
    let id = "ab".repeat(32);
    for path in [
        format!("/api/blobs/{id}"),
        format!("/d/fam-1/blobs/{id}"),
        format!("/api/d/fam-1/blobs/{id}"),
    ] {
        assert_eq!(
            inbound_body_byte_limit("PUT", &path),
            crate::blobs::MAX_ONE_REQUEST_BLOB_BYTES as usize,
            "{path}"
        );
    }
    assert_eq!(inbound_body_byte_limit("GET", &format!("/api/blobs/{id}")), MAX_BODY_BYTES);
    assert_eq!(inbound_body_byte_limit("POST", "/api/content/submit"), MAX_BODY_BYTES);

    // Off the wire: a 5 MiB body to /api/blobs/:id is read whole.
    let body = vec![7u8; 5 * 1024 * 1024 + 3];
    let mut raw = format!(
        "PUT /api/blobs/{id}?offset=0 HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    raw.extend_from_slice(&body);
    match crate::api::http::read_request(&mut std::io::Cursor::new(raw)) {
        crate::api::http::ReadRequestResult::Ok(req) => {
            assert_eq!(req.path, format!("/api/blobs/{id}"));
            assert_eq!(req.query, "offset=0");
            assert_eq!(req.body.len(), body.len());
        }
        crate::api::http::ReadRequestResult::Refused(r) => {
            panic!("refused: {}", String::from_utf8_lossy(&r.body))
        }
        crate::api::http::ReadRequestResult::Malformed => panic!("malformed"),
    }
    // Anything else through /api keeps the 1 MiB limit.
    let mut raw = format!(
        "POST /api/content/submit HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    raw.extend_from_slice(&body);
    assert!(matches!(
        crate::api::http::read_request(&mut std::io::Cursor::new(raw)),
        crate::api::http::ReadRequestResult::Refused(_)
    ));
}

fn put_piece(
    state: &ApiState,
    member: &GroupTestMember,
    blob_id_hex: &str,
    offset: u64,
    bytes: &[u8],
) -> (u16, serde_json::Value) {
    let req = signed_request_with_body(
        &member.signing,
        &member.member_pk,
        "PUT",
        &format!("/blobs/{blob_id_hex}"),
        &format!("offset={offset}"),
        now_epoch(),
        bytes,
    );
    let resp = handle_request(state, &req);
    let body = serde_json::from_slice(&resp.body).unwrap_or(serde_json::Value::Null);
    (resp.status, body)
}

#[test]
fn a_big_blob_goes_up_in_pieces_and_counts_only_when_whole() {
    let (state, parent, _) = blob_state("pieces");
    let ciphertext: Vec<u8> = (0..10_000u32).map(|i| (i * 7 % 251) as u8).collect();
    let record = blob_announcement(&parent, &ciphertext, now_epoch(), false);
    let id = hex_encode(&record.blob_id);
    assert_eq!(submit_blob(&state, &parent, &record).status, 202);

    // Asking where to start: an empty piece at 0.
    let (status, body) = put_piece(&state, &parent, &id, 0, &[]);
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["status"], "partial");
    assert_eq!(body["received"], 0);

    let (status, body) = put_piece(&state, &parent, &id, 0, &ciphertext[..4000]);
    assert_eq!((status, body["received"].clone()), (200, 4000.into()), "{body}");
    // Not whole yet: nothing to download, nothing listed as a blob.
    assert_eq!(get_blob(&state, &parent, &id).status, 404);
    assert!(!crate::blobs::blob_has_bytes(&state.blob_dir, &record.blob_id));
    assert!(crate::sync::DirBlobStore { dir: state.blob_dir.clone() }.ids().unwrap().is_empty());

    // The connection dropped and the page asks again: carry on from 4000.
    let (status, body) = put_piece(&state, &parent, &id, 0, &[]);
    assert_eq!(status, 409, "{body}");
    assert_eq!(body["received"], 4000);
    // A piece sent twice (its answer was lost) is told where to carry on.
    let (status, body) = put_piece(&state, &parent, &id, 0, &ciphertext[..4000]);
    assert_eq!((status, body["received"].clone()), (409, 4000.into()));
    // A piece running past the announced size is refused and changes nothing.
    let mut long = ciphertext[4000..].to_vec();
    long.push(0);
    let (status, _) = put_piece(&state, &parent, &id, 4000, &long);
    assert_eq!(status, 400);

    let (status, body) = put_piece(&state, &parent, &id, 4000, &ciphertext[4000..8000]);
    assert_eq!((status, body["received"].clone()), (200, 8000.into()));
    let (status, body) = put_piece(&state, &parent, &id, 8000, &ciphertext[8000..]);
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["status"], "stored");

    let got = get_blob(&state, &parent, &id);
    assert_eq!(got.status, 200);
    assert_eq!(got.wire_body(), ciphertext);
    assert!(!crate::blobs::partial_path(&state.blob_dir, &record.blob_id).exists());
    // The last piece again (its answer lost): still stored.
    let (status, body) = put_piece(&state, &parent, &id, 8000, &ciphertext[8000..]);
    assert_eq!((status, body["status"].clone()), (200, "stored".into()));
    let _ = std::fs::remove_dir_all(&state.blob_dir);
}

#[test]
fn pieces_that_do_not_hash_to_the_id_are_dropped() {
    let (state, parent, child) = blob_state("pieces-bad");
    let ciphertext = vec![5u8; 3000];
    let record = blob_announcement(&parent, &ciphertext, now_epoch(), false);
    let id = hex_encode(&record.blob_id);
    assert_eq!(submit_blob(&state, &parent, &record).status, 202);
    assert_eq!(put_piece(&state, &parent, &id, 0, &ciphertext[..1000]).0, 200);
    let (status, _) = put_piece(&state, &parent, &id, 1000, &vec![6u8; 2000]);
    assert_eq!(status, 400);
    assert_eq!(get_blob(&state, &parent, &id).status, 404);
    assert!(!crate::blobs::partial_path(&state.blob_dir, &record.blob_id).exists());
    // It starts over cleanly.
    let (status, body) = put_piece(&state, &parent, &id, 0, &ciphertext);
    assert_eq!((status, body["status"].clone()), (200, "stored".into()));

    // A piece needs the same sign-in as a whole upload.
    let other = blob_announcement(&parent, &vec![9u8; 50], now_epoch(), false);
    assert_eq!(submit_blob(&state, &parent, &other).status, 202);
    let mut req = signed_request_with_body(
        &child.signing,
        &child.member_pk,
        "PUT",
        &format!("/blobs/{}", hex_encode(&other.blob_id)),
        "offset=0",
        now_epoch(),
        &[9u8; 10],
    );
    req.headers.remove("x-signature");
    assert_eq!(handle_request(&state, &req).status, 401);
    // Unannounced, and a bad offset.
    assert_eq!(put_piece(&state, &parent, &"cd".repeat(32), 0, b"x").0, 404);
    let req = signed_request_with_body(
        &parent.signing,
        &parent.member_pk,
        "PUT",
        &format!("/blobs/{}", hex_encode(&other.blob_id)),
        "offset=-1",
        now_epoch(),
        b"x",
    );
    assert_eq!(handle_request(&state, &req).status, 400);
    let _ = std::fs::remove_dir_all(&state.blob_dir);
}

#[test]
fn unfinished_uploads_are_cleaned_up() {
    let (state, parent, _) = blob_state("pieces-stale");
    let ciphertext = vec![3u8; 2000];
    let record = blob_announcement(&parent, &ciphertext, now_epoch(), false);
    let id = hex_encode(&record.blob_id);
    assert_eq!(submit_blob(&state, &parent, &record).status, 202);
    assert_eq!(put_piece(&state, &parent, &id, 0, &ciphertext[..500]).0, 200);
    let partial = crate::blobs::partial_path(&state.blob_dir, &record.blob_id);
    assert!(partial.exists());
    // Fresh uploads stay.
    assert_eq!(
        crate::blobs::sweep_stale_partials(&state.blob_dir, crate::blobs::PARTIAL_UPLOAD_MAX_IDLE_SECS),
        0
    );
    // Idle past the limit: dropped.
    let old = std::time::SystemTime::now()
        - std::time::Duration::from_secs(crate::blobs::PARTIAL_UPLOAD_MAX_IDLE_SECS + 60);
    std::fs::File::options()
        .write(true)
        .open(&partial)
        .unwrap()
        .set_modified(old)
        .unwrap();
    assert_eq!(
        crate::blobs::sweep_stale_partials(&state.blob_dir, crate::blobs::PARTIAL_UPLOAD_MAX_IDLE_SECS),
        1
    );
    assert!(!partial.exists());

    // A deleted blob takes its unfinished upload with it.
    assert_eq!(put_piece(&state, &parent, &id, 0, &ciphertext[..500]).0, 200);
    assert!(partial.exists());
    let tomb = blob_announcement(&parent, &ciphertext, now_epoch() + 1, true);
    assert_eq!(submit_blob(&state, &parent, &tomb).status, 202);
    assert_eq!(put_piece(&state, &parent, &id, 500, &ciphertext[500..]).0, 404);
    assert!(!partial.exists());
    let _ = std::fs::remove_dir_all(&state.blob_dir);
}

/// Read exactly one HTTP response (head + Content-Length body)
/// without waiting for the socket to close, so keep-alive
/// responses can be asserted mid-connection.
fn read_one_http_response(client: &mut TcpStream) -> (u16, String, Vec<u8>) {
    use std::io::Read;
    client
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .unwrap();
    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    let (header_end, content_length) = loop {
        if let Some(pos) = find_subslice(&raw, b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&raw[..pos]).into_owned();
            let len = head
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    if name.trim().eq_ignore_ascii_case("content-length") {
                        value.trim().parse::<usize>().ok()
                    } else {
                        None
                    }
                })
                .expect("Content-Length header");
            break (pos + 4, len);
        }
        let n = client.read(&mut chunk).expect("read response head");
        assert!(n > 0, "socket closed before response head completed");
        raw.extend_from_slice(&chunk[..n]);
    };
    while raw.len() < header_end + content_length {
        let n = client.read(&mut chunk).expect("read response body");
        assert!(n > 0, "socket closed before response body completed");
        raw.extend_from_slice(&chunk[..n]);
    }
    let head = String::from_utf8_lossy(&raw[..header_end]).into_owned();
    let status: u16 = head
        .split_whitespace()
        .nth(1)
        .expect("status line")
        .parse()
        .expect("status code");
    (status, head, raw[header_end..header_end + content_length].to_vec())
}

fn spawn_io_server(
    state: &ApiState,
) -> (std::net::SocketAddr, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let conn_state = state.clone();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let _ = handle_io_connection(&mut stream, &conn_state);
    });
    (addr, server)
}

#[test]
fn keep_alive_two_sequential_requests_on_one_connection() {
    use std::io::Write;
    let state = empty_state();
    let (addr, server) = spawn_io_server(&state);
    let mut client = TcpStream::connect(addr).expect("connect");
    client
        .write_all(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        .unwrap();
    let (status, head, _body) = read_one_http_response(&mut client);
    assert_eq!(status, 200, "first response: {head}");
    assert!(
        head.to_ascii_lowercase().contains("connection: keep-alive"),
        "first response must carry Connection: keep-alive: {head}"
    );
    client
        .write_all(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        .unwrap();
    let (status, head, _body) = read_one_http_response(&mut client);
    assert_eq!(status, 200, "second response: {head}");
    drop(client);
    server.join().unwrap();
}

#[test]
fn keep_alive_connection_close_request_closes_socket() {
    use std::io::{Read, Write};
    let state = empty_state();
    let (addr, server) = spawn_io_server(&state);
    let mut client = TcpStream::connect(addr).expect("connect");
    client
        .write_all(
            b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        )
        .unwrap();
    let (status, head, _body) = read_one_http_response(&mut client);
    assert_eq!(status, 200, "response: {head}");
    assert!(
        head.to_ascii_lowercase().contains("connection: close"),
        "response must carry Connection: close: {head}"
    );
    // Server must close the socket after that response.
    let mut byte = [0u8; 1];
    let n = client.read(&mut byte).expect("read after close response");
    assert_eq!(n, 0, "server must close socket after Connection: close response");
    drop(client);
    server.join().unwrap();
}

fn read_http_status(mut client: TcpStream) -> (u16, Vec<u8>) {
    use std::io::Read;
    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match client.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => raw.extend_from_slice(&chunk[..n]),
            Err(_) => break,
        }
    }
    let head = String::from_utf8_lossy(&raw);
    let status: u16 = head
        .split_whitespace()
        .nth(1)
        .expect("status line")
        .parse()
        .expect("status code");
    (status, raw)
}

/// Declared `Content-Length` above the route cap: 413 after
/// headers, before the body is buffered.
fn assert_declared_length_oversize_refused(
    state: &ApiState,
    method: &str,
    path: &str,
    headers: &[(String, String)],
    declared_len: usize,
) {
    use std::io::Write;
    let limit = inbound_body_byte_limit(method, path);
    assert!(declared_len > limit);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let conn_state = state.clone();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let _ = handle_io_connection(&mut stream, &conn_state);
    });
    let target = path.to_string();
    let mut req = format!(
        "{method} {target} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {declared_len}\r\nConnection: close\r\n"
    );
    for (name, value) in headers {
        req.push_str(&format!("{name}: {value}\r\n"));
    }
    req.push_str("\r\n");
    let mut client = TcpStream::connect(addr).expect("connect");
    client.write_all(req.as_bytes()).unwrap();
    let (status, raw) = read_http_status(client);
    assert_eq!(status, 413, "response: {}", String::from_utf8_lossy(&raw));
    server.join().unwrap();
}

/// Chunked body streamed past the route cap: 413 mid-read, not
/// after buffering the full stream.
fn assert_chunked_oversize_refused(
    state: &ApiState,
    method: &str,
    path: &str,
    headers: &[(String, String)],
) {
    use std::io::Write;
    let limit = inbound_body_byte_limit(method, path);
    let chunk_payload = 64 * 1024;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let conn_state = state.clone();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let _ = handle_io_connection(&mut stream, &conn_state);
    });
    let target = path.to_string();
    let mut req = format!(
        "{method} {target} HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n"
    );
    for (name, value) in headers {
        req.push_str(&format!("{name}: {value}\r\n"));
    }
    req.push_str("\r\n");
    let mut client = TcpStream::connect(addr).expect("connect");
    client.write_all(req.as_bytes()).unwrap();
    let mut sent = 0usize;
    let block = vec![b'x'; chunk_payload];
    while sent <= limit {
        let hdr = format!("{chunk_payload:x}\r\n");
        if client.write_all(hdr.as_bytes()).is_err() {
            break;
        }
        if client.write_all(&block).is_err() {
            break;
        }
        if client.write_all(b"\r\n").is_err() {
            break;
        }
        sent += chunk_payload;
    }
    let _ = client.write_all(b"0\r\n\r\n");
    let (status, raw) = read_http_status(client);
    assert_eq!(status, 413, "response: {}", String::from_utf8_lossy(&raw));
    assert!(
        sent > limit,
        "test should stream past the cap (sent {sent}, limit {limit})"
    );
    server.join().unwrap();
}

#[test]
fn oversized_content_submit_rejected_during_read_without_handler() {
    let state = empty_state();
    let member = group_test_member(&state, "A");
    let envelopes_before = {
        let store = state.store.lock().unwrap();
        store.gossip_store_envelope_digests().unwrap().len()
    };
    let headers = tw_headers(
        &member.signing,
        &member.member_pk,
        "POST",
        "/content/submit",
        "",
    );
    assert_declared_length_oversize_refused(
        &state,
        "POST",
        "/content/submit",
        &headers,
        MAX_BODY_BYTES + 1,
    );
    assert_chunked_oversize_refused(&state, "POST", "/content/submit", &headers);
    let envelopes_after = {
        let store = state.store.lock().unwrap();
        store.gossip_store_envelope_digests().unwrap().len()
    };
    assert_eq!(
        envelopes_before, envelopes_after,
        "handler must not have stored an envelope"
    );
}

#[test]
fn oversized_blob_put_rejected_during_read_without_handler() {
    let (state, parent, _) = blob_state("stream-cap");
    let ciphertext = b"small blob body";
    let record = blob_announcement(&parent, ciphertext, now_epoch(), false);
    let blob_id_hex = hex_encode(&record.blob_id);
    assert_eq!(submit_blob(&state, &parent, &record).status, 202);
    assert_eq!(get_blob(&state, &parent, &blob_id_hex).status, 404);
    let headers = tw_headers(
        &parent.signing,
        &parent.member_pk,
        "PUT",
        &format!("/blobs/{blob_id_hex}"),
        "",
    );
    assert_declared_length_oversize_refused(
        &state,
        "PUT",
        &format!("/blobs/{blob_id_hex}"),
        &headers,
        crate::blobs::MAX_ONE_REQUEST_BLOB_BYTES as usize + 1,
    );
    assert_eq!(get_blob(&state, &parent, &blob_id_hex).status, 404);
    let _ = std::fs::remove_dir_all(&state.blob_dir);
}

#[test]
fn blob_get_served_bytes_capped_at_announced_size() {
    let (state, parent, _) = blob_state("get-cap");
    let ciphertext = b"0123456789";
    let record = blob_announcement(&parent, ciphertext, now_epoch(), false);
    let blob_id_hex = hex_encode(&record.blob_id);
    assert_eq!(submit_blob(&state, &parent, &record).status, 202);
    let put = put_blob(&state, &parent, &blob_id_hex, ciphertext);
    assert_eq!(put.status, 200);
    // Poison the on-disk file with trailing junk beyond the announced size.
    let path = crate::blobs::blob_path(&state.blob_dir, &record.blob_id);
    let mut poisoned = ciphertext.to_vec();
    poisoned.extend_from_slice(b"EXTRA-JUNK-BYTES");
    std::fs::write(&path, &poisoned).unwrap();
    let got = get_blob(&state, &parent, &blob_id_hex);
    assert_eq!(got.status, 200);
    assert_eq!(got.wire_body(), ciphertext);
    let _ = std::fs::remove_dir_all(&state.blob_dir);
}

#[test]
fn blob_unknown_404_and_bad_signature_refused() {
    let (state, parent, _child) = blob_state("unknown");
    let unknown = hex_encode(&[9u8; 32]);
    assert_eq!(get_blob(&state, &parent, &unknown).status, 404);
    assert_eq!(put_blob(&state, &parent, &unknown, b"data").status, 404);
    // Unauthenticated download refuses before the lookup.
    let path = format!("/blobs/{unknown}");
    assert_eq!(
        handle_request(&state, &bare_request("GET", &path)).status,
        401
    );

    // A tampered record signature is refused at submit.
    let record = blob_announcement(&parent, b"sig bytes", now_epoch(), false);
    let mut envelope =
        crate::blobs::build_blob_envelope(&parent.ks, "phone", &record).unwrap();
    let mut rec =
        BlobAnnouncement::decode(envelope.payload_ciphertext.as_slice()).unwrap();
    rec.signature[0] ^= 0xFF;
    envelope.payload_ciphertext = rec.encode_to_vec();
    envelope.signature = Vec::new();
    let dsign = device_signing(&parent);
    let digest = validation::compute_envelope_signing_digest(&envelope).unwrap();
    envelope.signature = dsign.sign(&digest).to_bytes().to_vec();
    let body = envelope.encode_to_vec();
    let req = signed_request_with_body(
        &parent.signing,
        &parent.member_pk,
        "POST",
        "/content/submit",
        "",
        now_epoch(),
        &body,
    );
    assert_eq!(handle_request(&state, &req).status, 403);
    let _ = std::fs::remove_dir_all(&state.blob_dir);
}

#[test]
fn blob_tombstone_removes_bytes() {
    let (state, parent, child) = blob_state("tombstone");
    let now = now_epoch();
    // Sender tombstone.
    let ciphertext = b"tombstone me";
    let record = blob_announcement(&child, ciphertext, now, false);
    let blob_id_hex = hex_encode(&record.blob_id);
    assert_eq!(submit_blob(&state, &child, &record).status, 202);
    assert_eq!(put_blob(&state, &child, &blob_id_hex, ciphertext).status, 200);
    assert!(crate::blobs::blob_has_bytes(&state.blob_dir, &record.blob_id));
    let mut tomb = record.clone();
    tomb.deleted = true;
    tomb.updated_at = now + 10;
    tomb.key_wraps = Vec::new();
    assert_eq!(submit_blob(&state, &child, &tomb).status, 202);
    assert!(!crate::blobs::blob_has_bytes(&state.blob_dir, &record.blob_id));
    assert_eq!(get_blob(&state, &child, &blob_id_hex).status, 404);

    // Parent tombstone of the child's second blob.
    let ciphertext2 = b"parent deletes this";
    let record2 = blob_announcement(&child, ciphertext2, now, false);
    let blob2_hex = hex_encode(&record2.blob_id);
    assert_eq!(submit_blob(&state, &child, &record2).status, 202);
    assert_eq!(put_blob(&state, &child, &blob2_hex, ciphertext2).status, 200);
    let mut tomb2 = record2.clone();
    tomb2.deleted = true;
    tomb2.updated_at = now + 10;
    tomb2.key_wraps = Vec::new();
    assert_eq!(submit_blob(&state, &parent, &tomb2).status, 202);
    assert!(!crate::blobs::blob_has_bytes(&state.blob_dir, &record2.blob_id));
    let _ = std::fs::remove_dir_all(&state.blob_dir);
}

// -- Watch library (server half) ------------------------

fn library_announcement(sender: &GroupTestMember, bytes: &[u8], at: u64) -> BlobAnnouncement {
    let blob_id: [u8; 32] = Sha256::digest(bytes).into();
    BlobAnnouncement {
        blob_id: blob_id.to_vec(), size: bytes.len() as u64, kind: "library".to_string(),
        filename: "movie.mp4".to_string(), sender_member_pubkey: sender.member_pk.to_vec(),
        sender_device_pubkey: sender.device_pk.to_vec(), created_at: at, updated_at: at,
        deleted: false, group_id: Vec::new(), session_id: Vec::new(), key_wraps: Vec::new(),
        signature: Vec::new(), actor_member_pubkey: Vec::new(), actor_device_pubkey: Vec::new(),
        library: true,
    }
}

fn sample_watch_item(media: Vec<u8>, at: u64) -> crate::proto::WatchLibraryItem {
    crate::proto::WatchLibraryItem {
        item_id: vec![7u8; 16], title: "Test Movie".to_string(), kind: "movie".to_string(),
        show_title: String::new(), season: 0, episode: 0, runtime_seconds: 3600,
        media_blob_id: media, poster_blob_id: Vec::new(), format: "mp4".to_string(),
        added_by_member_pubkey: Vec::new(), added_by_device_pubkey: Vec::new(),
        created_at: at, updated_at: at, deleted: false, signature: Vec::new(),
        actor_member_pubkey: Vec::new(), actor_device_pubkey: Vec::new(),
    }
}

fn get_range(state: &ApiState, member: &GroupTestMember, blob_id_hex: &str, range: Option<&str>) -> Response {
    let path = format!("/blobs/{blob_id_hex}");
    let mut req = signed_get(member, &path, "");
    if let Some(r) = range { req.headers.insert("range".to_string(), r.to_string()); }
    handle_request(state, &req)
}

fn header_of(resp: &Response, name: &str) -> String {
    resp.extra_headers.iter().find(|(n, _)| n == name).map(|(_, v)| v.clone()).unwrap_or_default()
}

/// Uploads a library file + item as `parent`; returns (file, blob_hex).
fn seed_watch_item(state: &ApiState, parent: &GroupTestMember, file: Vec<u8>, now: u64) -> String {
    let rec = library_announcement(parent, &file, now);
    let blob_hex = hex_encode(&rec.blob_id);
    assert_eq!(submit_blob(state, parent, &rec).status, 202, "announce");
    assert_eq!(put_blob(state, parent, &blob_hex, &file).status, 200, "put");
    let env = crate::watch::build_watch_item_envelope(&parent.ks, "phone", &sample_watch_item(rec.blob_id.clone(), now)).unwrap();
    let resp = submit_content(state, parent, &env);
    assert_eq!(resp.status, 202, "item submit: {}", String::from_utf8_lossy(&resp.body));
    blob_hex
}

#[test]
fn watch_content_types_and_routes_pin() {
    assert_eq!(crate::watch::CONTENT_WATCH_LIBRARY_ITEM, 166);
    assert_eq!(crate::watch::CONTENT_WATCH_PROGRESS, 167);
    assert_eq!(route("/watch/items"), Route::WatchItems);
    assert_eq!(route("/watch/progress"), Route::WatchProgress);
}

#[test]
fn event_rsvps_submit_list_broadcast_and_flip() {
    assert_eq!(crate::rsvp::CONTENT_EVENT_RSVP, 180);
    assert_eq!(route("/events/rsvps"), Route::EventRsvps);
    let (state, _parent, child) = blob_state("event-rsvps");
    let event = [0xABu8; crate::events::EVENT_ID_SIZE];
    let event_hex = hex_encode(&event);
    let base = now_epoch();
    let yes = crate::rsvp::build_event_rsvp_envelope(
        &child.ks,
        "phone",
        event,
        "yes",
        base,
    )
    .unwrap();
    assert_eq!(submit_content(&state, &child, &yes).status, 202);
    let no = crate::rsvp::build_event_rsvp_envelope(
        &child.ks,
        "phone",
        event,
        "no",
        base + 1,
    )
    .unwrap();
    assert_eq!(submit_content(&state, &child, &no).status, 202);
    let query = format!("event={event_hex}");
    let resp = handle_request(&state, &signed_get(&child, "/events/rsvps", &query));
    assert_eq!(resp.status, 200);
    let body: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(body["count"], 1);
    assert_eq!(body["rsvps"][0]["status"], "no");
    let (status, recent) = fetch_content(&state, &child, &child.member_pk, 180);
    assert_eq!(status, 200);
    assert_eq!(recent["count"], 2);
    let mut bad = yes.clone();
    bad.payload_ciphertext = br#"{"event":"zz","status":"yes"}"#.to_vec();
    assert_eq!(submit_content(&state, &child, &bad).status, 400);
    let _ = std::fs::remove_dir_all(&state.blob_dir);
}

/// The poster picks 4 hours, 1 day or 1 week; a message that names no
/// time (old ones, the Dec 20 iPhone app's) shows for a day. When its
/// time is up it leaves GET /announcements and /content/recent alike,
/// and stays stored.
#[test]
fn an_announcement_shows_only_for_the_time_its_poster_picked() {
    let (state, parent, child) = blob_state("house-intercom-times");
    let now = now_epoch();
    let post = |text: &str, at: u64, show_for: Option<u64>| {
        let env = crate::intercom::build_house_announcement_envelope_showing(&parent.ks, "phone", text, at, show_for).unwrap();
        submit_content(&state, &parent, &env).status
    };
    // Still showing.
    assert_eq!(post("four hours, fresh", now - 60, Some(14400)), 202);
    assert_eq!(post("a week, two days in", now - 2 * 86400, Some(604800)), 202);
    assert_eq!(post("no time, an hour in", now - 3600, None), 202);
    // Time is up.
    assert_eq!(post("four hours, five in", now - 5 * 3600, Some(14400)), 202);
    assert_eq!(post("a day, 25 hours in", now - 25 * 3600, Some(86400)), 202);
    assert_eq!(post("no time, 25 hours in", now - 25 * 3600 - 1, None), 202);
    // A time nobody may pick is refused (403, as every bad record is).
    let odd = crate::intercom::build_house_announcement_envelope_showing(&parent.ks, "phone", "an hour", now, Some(3600)).unwrap();
    assert_eq!(submit_content(&state, &parent, &odd).status, 403);

    let resp = handle_request(&state, &signed_get(&child, "/announcements", ""));
    assert_eq!(resp.status, 200);
    let body: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    let texts: Vec<&str> = body["announcements"].as_array().unwrap().iter().map(|a| a["text"].as_str().unwrap()).collect();
    let mut sorted = texts.clone();
    sorted.sort();
    assert_eq!(sorted, vec!["a week, two days in", "four hours, fresh", "no time, an hour in"]);
    assert_eq!(body["count"], 3);
    for a in body["announcements"].as_array().unwrap() {
        let until = a["show_until"].as_u64().unwrap();
        let created = a["created_at"].as_u64().unwrap();
        let want = match a["text"].as_str().unwrap() {
            "four hours, fresh" => 14400,
            "a week, two days in" => 604800,
            _ => 86400,
        };
        assert_eq!(until, created + want);
    }

    let query = format!("for={}&content_type=179&limit=10", hex_encode(&child.member_pk));
    let recent = handle_request(&state, &signed_get(&child, "/content/recent", &query));
    assert_eq!(recent.status, 200);
    let recent_body: serde_json::Value = serde_json::from_slice(&recent.body).unwrap();
    assert_eq!(recent_body["count"], 3);

    // Hidden, not deleted: all six are still stored.
    let stored = state.store.lock().unwrap().gossip_store_fetch_recent_envelopes_by_type(179, 100).unwrap().len();
    assert_eq!(stored, 6);
    let _ = std::fs::remove_dir_all(&state.blob_dir);
}

/// Expired messages are left out before the cap of 20 is counted, so
/// newer short messages never push out a live 1-week one.
#[test]
fn expired_announcements_never_push_a_live_one_off_the_list() {
    let (state, parent, child) = blob_state("house-intercom-cap");
    let now = now_epoch();
    let week = crate::intercom::build_house_announcement_envelope_showing(&parent.ks, "phone", "all week", now - 3 * 86400, Some(604800)).unwrap();
    assert_eq!(submit_content(&state, &parent, &week).status, 202);
    for i in 0..25u64 {
        let short = crate::intercom::build_house_announcement_envelope_showing(
            &parent.ks, "phone", &format!("short {i}"), now - 2 * 86400 + i, Some(14400),
        ).unwrap();
        assert_eq!(submit_content(&state, &parent, &short).status, 202);
    }
    let resp = handle_request(&state, &signed_get(&child, "/announcements", ""));
    let body: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(body["count"], 1);
    assert_eq!(body["announcements"][0]["text"], "all week");
    let _ = std::fs::remove_dir_all(&state.blob_dir);
}

#[test]
fn house_intercom_parent_posts_child_refused_and_lists() {
    assert_eq!(crate::intercom::CONTENT_HOUSE_ANNOUNCEMENT, 179);
    assert_eq!(route("/announcements"), Route::Announcements);
    let (state, parent, child) = blob_state("house-intercom");
    let at = now_epoch();
    let text = "Dinner at six";
    let env =
        crate::intercom::build_house_announcement_envelope(&parent.ks, "phone", text, at)
            .unwrap();
    assert_eq!(submit_content(&state, &parent, &env).status, 202);
    let bad = crate::intercom::build_house_announcement_envelope(
        &child.ks,
        "phone",
        "Kids cannot post",
        at + 1,
    )
    .unwrap();
    assert_eq!(submit_content(&state, &child, &bad).status, 403);
    let resp = handle_request(&state, &signed_get(&child, "/announcements", ""));
    assert_eq!(resp.status, 200);
    let body: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(body["count"], 1);
    assert_eq!(body["announcements"][0]["text"], text);
    assert_eq!(body["announcements"][0]["member_pubkey"], hex_encode(&parent.member_pk));
    let query = format!(
        "for={}&content_type=179&limit=10",
        hex_encode(&child.member_pk)
    );
    let recent = handle_request(&state, &signed_get(&child, "/content/recent", &query));
    assert_eq!(recent.status, 200);
    let recent_body: serde_json::Value = serde_json::from_slice(&recent.body).unwrap();
    assert_eq!(recent_body["count"], 1);
    let _ = std::fs::remove_dir_all(&state.blob_dir);
}

#[test]
fn chore_chart_parent_kid_flow_and_refusals() {
    assert_eq!(crate::chores::CONTENT_CHORE_DEFINITION, 181);
    assert_eq!(crate::chores::CONTENT_CHORE_UPDATE, 182);
    assert_eq!(route("/chores"), Route::Chores);
    let (state, parent, child) = blob_state("chores-flow");
    let other = group_test_member(&state, "OtherKid");
    let at = now_epoch();
    let def_env = crate::chores::build_chore_definition_envelope(
        &parent.ks,
        "phone",
        "Take out trash",
        &child.member_pk,
        crate::chores::ChoreRepeat::Weekly,
        at,
    )
    .unwrap();
    assert_eq!(submit_content(&state, &parent, &def_env).status, 202);
    let bad_def = crate::chores::build_chore_definition_envelope(
        &child.ks,
        "phone",
        "Kid cannot create",
        &child.member_pk,
        crate::chores::ChoreRepeat::None,
        at + 1,
    )
    .unwrap();
    let refused = submit_content(&state, &child, &bad_def);
    assert_eq!(refused.status, 403);
    // In words, with no member key in them.
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&refused.body).unwrap(),
        json!({"error": "Only a parent may manage chores", "code": "parent_only"})
    );
    let list = handle_request(&state, &signed_get(&child, "/chores", ""));
    assert_eq!(list.status, 200);
    let body: serde_json::Value = serde_json::from_slice(&list.body).unwrap();
    assert_eq!(body["count"], 1);
    assert_eq!(body["chores"][0]["state"], "open");
    assert_eq!(body["chores"][0]["title"], "Take out trash");
    let chore_id: i64 = body["chores"][0]["chore_id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let mark = crate::chores::build_chore_update_envelope(
        &child.ks,
        "phone",
        chore_id,
        crate::chores::ChoreAction::MarkDone,
        at + 2,
    )
    .unwrap();
    assert_eq!(submit_content(&state, &child, &mark).status, 202);
    let wrong_kid = crate::chores::build_chore_update_envelope(
        &other.ks,
        "phone",
        chore_id,
        crate::chores::ChoreAction::MarkDone,
        at + 3,
    )
    .unwrap();
    assert_eq!(submit_content(&state, &other, &wrong_kid).status, 403);
    let after_mark = handle_request(&state, &signed_get(&parent, "/chores", ""));
    let mark_body: serde_json::Value = serde_json::from_slice(&after_mark.body).unwrap();
    assert_eq!(mark_body["chores"][0]["state"], "awaiting_confirmation");
    let confirm = crate::chores::build_chore_update_envelope(
        &parent.ks,
        "phone",
        chore_id,
        crate::chores::ChoreAction::Confirm,
        at + 4,
    )
    .unwrap();
    assert_eq!(submit_content(&state, &parent, &confirm).status, 202);
    let done = handle_request(&state, &signed_get(&child, "/chores", ""));
    let done_body: serde_json::Value = serde_json::from_slice(&done.body).unwrap();
    assert_eq!(done_body["chores"][0]["state"], "done");
    let reopen = crate::chores::build_chore_update_envelope(
        &parent.ks,
        "phone",
        chore_id,
        crate::chores::ChoreAction::Reopen,
        at + 5,
    )
    .unwrap();
    assert_eq!(submit_content(&state, &parent, &reopen).status, 202);
    let reopened = handle_request(&state, &signed_get(&child, "/chores", ""));
    let reopen_body: serde_json::Value = serde_json::from_slice(&reopened.body).unwrap();
    assert_eq!(reopen_body["chores"][0]["state"], "open");
    let del = crate::chores::build_chore_update_envelope(
        &parent.ks,
        "phone",
        chore_id,
        crate::chores::ChoreAction::Delete,
        at + 6,
    )
    .unwrap();
    assert_eq!(submit_content(&state, &parent, &del).status, 202);
    let gone = handle_request(&state, &signed_get(&parent, "/chores", ""));
    let gone_body: serde_json::Value = serde_json::from_slice(&gone.body).unwrap();
    assert_eq!(gone_body["count"], 0);
    let (_, recent) = fetch_content(&state, &child, &child.member_pk, 181);
    assert_eq!(recent["count"], 1);
    let (_, recent_u) = fetch_content(&state, &child, &child.member_pk, 182);
    assert!(recent_u["count"].as_u64().unwrap() >= 4);
    let _ = std::fs::remove_dir_all(&state.blob_dir);
}

#[test]
fn watch_item_delete_parent_only_and_removes_blobs() {
    let (state, parent, child) = blob_state("watch-delete");
    let now = now_epoch();
    let file = b"family movie bytes";
    let blob_hex = seed_watch_item(&state, &parent, file.to_vec(), now);
    let item_hex = hex_encode(&[7u8; 16]);
    assert_eq!(
        route(&format!("/watch/items/{item_hex}")),
        Route::WatchItem {
            item_id: item_hex.clone()
        }
    );
    let items_before = handle_request(&state, &signed_get(&parent, "/watch/items", ""));
    assert_eq!(items_before.status, 200);
    let listed: serde_json::Value = serde_json::from_slice(&items_before.body).unwrap();
    assert_eq!(listed["count"], 1);
    assert!(crate::blobs::blob_has_bytes(&state.blob_dir, &hex_decode(&blob_hex).unwrap()));
    let del_child = signed_request(
        &child.signing,
        &child.member_pk,
        "DELETE",
        &format!("/watch/items/{item_hex}"),
        "",
        now_epoch(),
    );
    assert_eq!(handle_request(&state, &del_child).status, 403);
    // Bare DELETE without a signed tombstone envelope is refused.
    let del_bare = signed_request(
        &parent.signing,
        &parent.member_pk,
        "DELETE",
        &format!("/watch/items/{item_hex}"),
        "",
        now_epoch(),
    );
    assert_eq!(handle_request(&state, &del_bare).status, 400);
    // Signed tombstone (adder's device) deletes via the synced path.
    let mut tomb = sample_watch_item(hex_decode(&blob_hex).unwrap(), now + 10);
    tomb.deleted = true;
    tomb.created_at = now;
    tomb.added_by_member_pubkey = parent.member_pk.to_vec();
    tomb.added_by_device_pubkey = parent.device_pk.to_vec();
    let tomb_env = crate::watch::build_watch_item_envelope(&parent.ks, "phone", &tomb).unwrap();
    let del_parent = signed_request_with_body(
        &parent.signing,
        &parent.member_pk,
        "DELETE",
        &format!("/watch/items/{item_hex}"),
        "",
        now_epoch(),
        &tomb_env.encode_to_vec(),
    );
    let del_resp = handle_request(&state, &del_parent);
    assert_eq!(del_resp.status, 200, "delete: {}", String::from_utf8_lossy(&del_resp.body));
    // Tombstone is held (deleted version), not a hard delete.
    {
        let store = state.store.lock().unwrap();
        let all = store.watch_items_list(true).unwrap();
        assert_eq!(all.len(), 1);
        assert!(all[0].deleted);
    }
    let items_after = handle_request(&state, &signed_get(&parent, "/watch/items", ""));
    let after: serde_json::Value = serde_json::from_slice(&items_after.body).unwrap();
    assert_eq!(after["count"], 0);
    assert!(!crate::blobs::blob_has_bytes(&state.blob_dir, &hex_decode(&blob_hex).unwrap()));
    let missing_id = hex_encode(&[0xdeu8; 16]);
    let del_missing = signed_request(
        &parent.signing,
        &parent.member_pk,
        "DELETE",
        &format!("/watch/items/{missing_id}"),
        "",
        now_epoch(),
    );
    assert_eq!(handle_request(&state, &del_missing).status, 404);
    let _ = std::fs::remove_dir_all(&state.blob_dir);
}

#[test]
fn watch_item_delete_keeps_shared_blob_bytes() {
    let (state, parent, _child) = blob_state("watch-shared-blob");
    let now = now_epoch();
    let file = b"shared movie bytes";
    let blob_hex = seed_watch_item(&state, &parent, file.to_vec(), now);
    // Second live item referencing the same media blob.
    let mut item2 = sample_watch_item(hex_decode(&blob_hex).unwrap(), now + 1);
    item2.item_id = vec![8u8; 16];
    let env2 = crate::watch::build_watch_item_envelope(&parent.ks, "phone", &item2).unwrap();
    assert_eq!(submit_content(&state, &parent, &env2).status, 202);
    let blob_id = hex_decode(&blob_hex).unwrap();
    assert!(crate::blobs::blob_has_bytes(&state.blob_dir, &blob_id));
    // Delete first item: bytes must survive (second item references them).
    let mut tomb = sample_watch_item(blob_id.clone(), now + 10);
    tomb.deleted = true;
    tomb.created_at = now;
    tomb.added_by_member_pubkey = parent.member_pk.to_vec();
    tomb.added_by_device_pubkey = parent.device_pk.to_vec();
    let tomb_env = crate::watch::build_watch_item_envelope(&parent.ks, "phone", &tomb).unwrap();
    let del = signed_request_with_body(
        &parent.signing,
        &parent.member_pk,
        "DELETE",
        &format!("/watch/items/{}", hex_encode(&[7u8; 16])),
        "",
        now_epoch(),
        &tomb_env.encode_to_vec(),
    );
    assert_eq!(handle_request(&state, &del).status, 200);
    assert!(
        crate::blobs::blob_has_bytes(&state.blob_dir, &blob_id),
        "shared blob bytes must be kept"
    );
    // Delete second item: now unreferenced, bytes are reclaimed.
    let mut tomb2 = sample_watch_item(blob_id.clone(), now + 20);
    tomb2.item_id = vec![8u8; 16];
    tomb2.deleted = true;
    tomb2.created_at = now + 1;
    tomb2.added_by_member_pubkey = parent.member_pk.to_vec();
    tomb2.added_by_device_pubkey = parent.device_pk.to_vec();
    let tomb2_env = crate::watch::build_watch_item_envelope(&parent.ks, "phone", &tomb2).unwrap();
    let del2 = signed_request_with_body(
        &parent.signing,
        &parent.member_pk,
        "DELETE",
        &format!("/watch/items/{}", hex_encode(&[8u8; 16])),
        "",
        now_epoch(),
        &tomb2_env.encode_to_vec(),
    );
    assert_eq!(handle_request(&state, &del2).status, 200);
    assert!(!crate::blobs::blob_has_bytes(&state.blob_dir, &blob_id));
    let _ = std::fs::remove_dir_all(&state.blob_dir);
}

#[test]
fn games_content_types_and_routes_pin() {
    assert_eq!(crate::games::CONTENT_GAME_RECORD, 174);
    assert_eq!(crate::games::CONTENT_GAME_CHAT, 175);
    assert_eq!(route("/games"), Route::Games);
    assert_eq!(route("/sync/fingerprint"), Route::SyncFingerprint);
    assert_eq!(route("/sync/digests"), Route::SyncDigests);
    assert_eq!(route("/sync/pull"), Route::SyncPull);
    assert_eq!(route("/sync/pair/request"), Route::SyncPairRequest);
    assert_eq!(route("/sync/pair/status"), Route::SyncPairStatus);
    assert_eq!(route("/game-chat"), Route::GameChat);
}

fn signed_node_request(
    signing: &SigningKey,
    method: &str,
    path: &str,
    body: Vec<u8>,
) -> Request {
    let pubkey = signing.verifying_key().to_bytes();
    let timestamp = crate::sync::now_unix();
    let (bare_path, query) = crate::sync::split_path_and_query(path);
    let signature = crate::sync::node_auth_sign(
        signing,
        method,
        bare_path,
        query,
        timestamp,
        &body,
    );
    let mut headers = HashMap::new();
    headers.insert("x-node-pubkey".to_string(), hex_encode(&pubkey));
    headers.insert("x-node-signature".to_string(), hex_encode(&signature));
    headers.insert("x-node-timestamp".to_string(), timestamp.to_string());
    Request {
        method: method.to_string(),
        path: bare_path.to_string(),
        query: query.to_string(),
        headers,
        body,
    }
}

#[test]
fn sync_data_endpoints_require_node_auth_not_enrolled_member() {
    let state = empty_state();
    let member = group_test_member(&state, "Member");
    // Enrolled member (even fledgling-grade) cannot pull sync data.
    for (method, path) in [
        ("GET", "/sync/fingerprint"),
        ("GET", "/sync/digests"),
        ("GET", "/sync/roster"),
        ("GET", "/sync/blob-ids"),
        ("POST", "/sync/pull"),
    ] {
        let resp = if method == "POST" {
            handle_request(&state, &signed_json(&member, method, path, json!({ "digests": [] })))
        } else {
            handle_request(&state, &signed_get(&member, path, ""))
        };
        assert_eq!(resp.status, 401, "{method} {path}: {}", String::from_utf8_lossy(&resp.body));
    }
    // Trusted node succeeds on fingerprint/digests.
    let node = SigningKey::from_bytes(&[0xDD; 32]);
    let node_pk = node.verifying_key().to_bytes();
    {
        let store = state.store.lock().unwrap();
        store.node_trust_add(&node_pk, Some("peer-box"), "pairing").unwrap();
    }
    assert_eq!(
        handle_request(&state, &signed_node_request(&node, "GET", "/sync/fingerprint", Vec::new())).status,
        200
    );
    assert_eq!(
        handle_request(&state, &signed_node_request(&node, "GET", "/sync/digests", Vec::new())).status,
        200
    );
    // Untrusted node is refused.
    let rogue = SigningKey::from_bytes(&[0x99; 32]);
    assert_eq!(
        handle_request(&state, &signed_node_request(&rogue, "GET", "/sync/fingerprint", Vec::new())).status,
        401
    );
}

#[test]
fn watch_tv_couch_and_chat_flow() {
    assert_eq!(crate::tv::CONTENT_TV_STATE, 169);
    assert_eq!(crate::tv::CONTENT_COUCH_SEAT, 170);
    assert_eq!(crate::tv::CONTENT_COUCH_CHAT, 171);
    assert_eq!(route("/watch/tv"), Route::WatchTv);
    assert_eq!(route("/watch/couch"), Route::WatchCouch);
    assert_eq!(route("/watch/chat"), Route::WatchChat);
    let (state, parent, child) = blob_state("watch-tv");
    let carol = group_test_member(&state, "Carol");
    let base = now_epoch();
    let get_json = |member: &GroupTestMember, path: &str, query: &str| -> (u16, serde_json::Value) {
        let resp = handle_request(&state, &signed_get(member, path, query));
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap_or(serde_json::Value::Null);
        (resp.status, v)
    };
    // No state yet: off state.
    let (status, v) = get_json(&child, "/watch/tv", "");
    assert_eq!(status, 200);
    assert_eq!(v["status"], "off");
    assert_eq!(v["item_id"], "");
    assert_eq!(v["playback_rate"], 1.0);
    assert_eq!(v["capabilities"], json!({"can_take_remote": false}));
    assert_eq!(handle_request(&state, &bare_request("GET", "/watch/tv")).status, 401);

    let mk_tv = |status: &str, pos: u64, remote: &GroupTestMember, at: u64| crate::proto::TvState {
        item_id: if status == "off" { Vec::new() } else { vec![7u8; 16] },
        status: status.into(), position_seconds: pos, stamped_at: at,
        remote_member_pubkey: remote.member_pk.to_vec(), remote_device_pubkey: remote.device_pk.to_vec(),
        session_id: vec![1u8; 16], updated_at: at,
        actor_member_pubkey: Vec::new(), actor_device_pubkey: Vec::new(), signature: Vec::new(),
        playback_rate: 0.0,
    };
    // Turn-on by child (non-holder while off) -> child holds remote.
    let env = crate::tv::build_tv_state_envelope(&child.ks, "phone", &mk_tv("playing", 0, &child, base)).unwrap();
    assert_eq!(submit_content(&state, &child, &env).status, 202);
    let (_, v) = get_json(&parent, "/watch/tv", "");
    assert_eq!(v["status"], "playing");
    assert_eq!(v["item_id"], hex_encode(&[7u8; 16]));
    assert_eq!(v["remote_member_pubkey"], hex_encode(&child.member_pk));
    assert_eq!(v["session_id"], hex_encode(&[1u8; 16]));
    assert_eq!(v["playback_rate"], 1.0);
    // Non-holder non-parent control rejected.
    let env = crate::tv::build_tv_state_envelope(&carol.ks, "phone", &mk_tv("paused", 5, &carol, base + 1)).unwrap();
    let refused = submit_content(&state, &carol, &env);
    assert_eq!(refused.status, 403);
    assert_eq!(serde_json::from_slice::<serde_json::Value>(&refused.body).unwrap()["code"], "parent_only");
    // Holder pause accepted; stale rejected with 403.
    let env = crate::tv::build_tv_state_envelope(&child.ks, "phone", &mk_tv("paused", 42, &child, base + 1)).unwrap();
    assert_eq!(submit_content(&state, &child, &env).status, 202);
    let env = crate::tv::build_tv_state_envelope(&child.ks, "phone", &mk_tv("playing", 0, &child, base)).unwrap();
    assert_eq!(submit_content(&state, &child, &env).status, 403);
    // Seats: child + carol sit; couch lists both.
    for (member, at) in [(&child, base + 2), (&carol, base + 2)] {
        let seat = crate::proto::CouchSeat { session_id: vec![1u8; 16], seated: true, updated_at: at, actor_member_pubkey: Vec::new(), actor_device_pubkey: Vec::new(), signature: Vec::new() };
        let env = crate::tv::build_couch_seat_envelope(&member.ks, "phone", &seat).unwrap();
        assert_eq!(submit_content(&state, member, &env).status, 202);
    }
    let (_, v) = get_json(&parent, "/watch/couch", "");
    assert_eq!(v["count"], 2, "couch: {v}");
    // Chat: post + fetch ordering, since filter.
    for (member, msg, text, at) in [(&child, 2u8, "second", base + 3), (&carol, 1, "first", base + 2)] {
        let chat = crate::proto::CouchChat { session_id: vec![1u8; 16], message_id: vec![msg; 16], kind: "text".into(), text: text.into(), created_at: at, actor_member_pubkey: Vec::new(), actor_device_pubkey: Vec::new(), signature: Vec::new() };
        let env = crate::tv::build_couch_chat_envelope(&member.ks, "phone", &chat).unwrap();
        assert_eq!(submit_content(&state, member, &env).status, 202);
    }
    let q = format!("session={}&since=0", hex_encode(&[1u8; 16]));
    let (_, v) = get_json(&parent, "/watch/chat", &q);
    assert_eq!(v["count"], 2, "chat: {v}");
    assert_eq!(v["lines"][0]["text"], "first");
    assert_eq!(v["lines"][1]["text"], "second");
    // Over-long chat rejected.
    let chat = crate::proto::CouchChat { session_id: vec![1u8; 16], message_id: vec![9u8; 16], kind: "text".into(), text: "x".repeat(501), created_at: base + 4, actor_member_pubkey: Vec::new(), actor_device_pubkey: Vec::new(), signature: Vec::new() };
    let env = crate::tv::build_couch_chat_envelope(&child.ks, "phone", &chat).unwrap();
    assert_eq!(submit_content(&state, &child, &env).status, 400);
    // The flag agrees with what the box does for each of them.
    let may_take = |member: &GroupTestMember| get_json(member, "/watch/tv", "").1["capabilities"]["can_take_remote"].as_bool().unwrap();
    assert!(may_take(&parent));
    assert!(!may_take(&carol));
    let env = crate::tv::build_tv_state_envelope(&carol.ks, "phone", &mk_tv("paused", 42, &carol, base + 4)).unwrap();
    assert_eq!(submit_content(&state, &carol, &env).status, 403);
    // Parent takeover.
    let env = crate::tv::build_tv_state_envelope(&parent.ks, "phone", &mk_tv("paused", 42, &parent, base + 5)).unwrap();
    assert_eq!(submit_content(&state, &parent, &env).status, 202);
    let (_, v) = get_json(&child, "/watch/tv", "");
    assert_eq!(v["remote_member_pubkey"], hex_encode(&parent.member_pk));
    let _ = std::fs::remove_dir_all(&state.blob_dir);
}

#[test]
fn watch_item_create_list_tombstone_and_range_forms() {
    let (state, parent, child) = blob_state("watch-range");
    let now = now_epoch();
    let file: Vec<u8> = (0u8..100).collect();
    let blob_hex = seed_watch_item(&state, &parent, file.clone(), now);

    // Listing: visible to another enrolled member, all fields.
    let resp = handle_request(&state, &signed_get(&child, "/watch/items", ""));
    assert_eq!(resp.status, 200);
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["count"], 1, "items: {v}");
    assert_eq!(v["items"][0]["item_id"], hex_encode(&[7u8; 16]));
    assert_eq!(v["items"][0]["title"], "Test Movie");
    assert_eq!(v["items"][0]["kind"], "movie");
    assert_eq!(v["items"][0]["show_title"], "");
    assert_eq!(v["items"][0]["season"], 0);
    assert_eq!(v["items"][0]["episode"], 0);
    assert_eq!(v["items"][0]["runtime_seconds"], 3600);
    assert_eq!(v["items"][0]["media_blob_id"], blob_hex);
    assert_eq!(v["items"][0]["poster_blob_id"], "");
    assert_eq!(v["items"][0]["format"], "mp4");
    assert_eq!(v["items"][0]["added_by_member_pubkey"], hex_encode(&parent.member_pk));
    assert_eq!(v["items"][0]["added_by_device_pubkey"], hex_encode(&parent.device_pk));
    assert_eq!(v["items"][0]["created_at"], now);
    // Unauthenticated listing refused.
    assert_eq!(handle_request(&state, &bare_request("GET", "/watch/items")).status, 401);

    // Full GET: correct Content-Type + Accept-Ranges, byte-exact.
    let full = get_range(&state, &child, &blob_hex, None);
    assert_eq!(full.status, 200);
    assert_eq!(full.wire_body(), file);
    assert_eq!(full.content_type.as_deref(), Some("video/mp4"));
    assert_eq!(header_of(&full, "Accept-Ranges"), "bytes");

    // Prefix range bytes=0-9
    let r = get_range(&state, &child, &blob_hex, Some("bytes=0-9"));
    assert_eq!(r.status, 206); assert_eq!(r.wire_body(), file[0..10].to_vec());
    assert_eq!(header_of(&r, "Content-Range"), "bytes 0-9/100");
    assert_eq!(header_of(&r, "Accept-Ranges"), "bytes");
    assert_eq!(r.content_type.as_deref(), Some("video/mp4"));
    // Open-ended bytes=90-
    let r = get_range(&state, &child, &blob_hex, Some("bytes=90-"));
    assert_eq!(r.status, 206); assert_eq!(r.wire_body(), file[90..].to_vec());
    assert_eq!(header_of(&r, "Content-Range"), "bytes 90-99/100");
    // Suffix bytes=-10
    let r = get_range(&state, &child, &blob_hex, Some("bytes=-10"));
    assert_eq!(r.status, 206); assert_eq!(r.wire_body(), file[90..].to_vec());
    assert_eq!(header_of(&r, "Content-Range"), "bytes 90-99/100");
    // Suffix larger than file clamps to whole file.
    let r = get_range(&state, &child, &blob_hex, Some("bytes=-1000"));
    assert_eq!(r.status, 206); assert_eq!(r.wire_body(), file);
    assert_eq!(header_of(&r, "Content-Range"), "bytes 0-99/100");
    // End beyond EOF clamps.
    let r = get_range(&state, &child, &blob_hex, Some("bytes=95-999"));
    assert_eq!(r.status, 206); assert_eq!(r.wire_body(), file[95..].to_vec());
    assert_eq!(header_of(&r, "Content-Range"), "bytes 95-99/100");
    // Unsatisfiable: start at EOF and zero suffix -> 416.
    let r = get_range(&state, &child, &blob_hex, Some("bytes=100-"));
    assert_eq!(r.status, 416); assert_eq!(header_of(&r, "Content-Range"), "bytes */100");
    let r = get_range(&state, &child, &blob_hex, Some("bytes=-0"));
    assert_eq!(r.status, 416); assert_eq!(header_of(&r, "Content-Range"), "bytes */100");
    // Invalid forms are ignored: full 200.
    for bad in ["bytes=abc", "items=0-9", "bytes=50-10", "bytes=0-1,5-6", "bytes="] {
        let r = get_range(&state, &child, &blob_hex, Some(bad));
        assert_eq!(r.status, 200, "range {bad}");
        assert_eq!(r.wire_body(), file, "range {bad}");
    }

    // Tombstone leaves the listing.
    let mut tomb = sample_watch_item(hex_decode(&blob_hex).unwrap(), now + 20);
    tomb.deleted = true;
    tomb.added_by_member_pubkey = parent.member_pk.to_vec();
    tomb.added_by_device_pubkey = parent.device_pk.to_vec();
    let env = crate::watch::build_watch_item_envelope(&parent.ks, "phone", &tomb).unwrap();
    assert_eq!(submit_content(&state, &parent, &env).status, 202);
    let resp = handle_request(&state, &signed_get(&child, "/watch/items", ""));
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["count"], 0, "after tombstone: {v}");
    let _ = std::fs::remove_dir_all(&state.blob_dir);
}

#[test]
fn watch_item_refused_when_media_missing() {
    let (state, parent, _child) = blob_state("watch-missing");
    let now = now_epoch();
    // No announcement at all -> refused.
    let env = crate::watch::build_watch_item_envelope(&parent.ks, "phone", &sample_watch_item(vec![9u8; 32], now)).unwrap();
    let resp = submit_content(&state, &parent, &env);
    assert_eq!(resp.status, 403, "no announcement: {}", String::from_utf8_lossy(&resp.body));
    // Announced but bytes not uploaded -> refused.
    let file = b"announced only";
    let rec = library_announcement(&parent, file, now);
    assert_eq!(submit_blob(&state, &parent, &rec).status, 202);
    let env = crate::watch::build_watch_item_envelope(&parent.ks, "phone", &sample_watch_item(rec.blob_id.clone(), now)).unwrap();
    let resp = submit_content(&state, &parent, &env);
    assert_eq!(resp.status, 400, "not uploaded: {}", String::from_utf8_lossy(&resp.body));
    let resp = handle_request(&state, &signed_get(&parent, "/watch/items", ""));
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["count"], 0);
    let _ = std::fs::remove_dir_all(&state.blob_dir);
}

#[test]
fn watch_progress_supersede_and_isolation() {
    let (state, parent, child) = blob_state("watch-progress");
    let now = now_epoch();
    let file: Vec<u8> = (0u8..50).collect();
    seed_watch_item(&state, &parent, file, now);
    let mk = |pos: u64, watched: bool, at: u64| crate::proto::WatchProgress {
        item_id: vec![7u8; 16], position_seconds: pos, watched, updated_at: at,
        actor_member_pubkey: Vec::new(), actor_device_pubkey: Vec::new(), signature: Vec::new(),
    };
    let submit_prog = |member: &GroupTestMember, p: &crate::proto::WatchProgress| {
        let env = crate::watch::build_watch_progress_envelope(&member.ks, "phone", p).unwrap();
        submit_content(&state, member, &env)
    };
    assert_eq!(submit_prog(&parent, &mk(10, false, now + 1)).status, 202);
    assert_eq!(submit_prog(&child, &mk(20, false, now + 1)).status, 202);
    // Supersede: parent's newer position wins.
    assert_eq!(submit_prog(&parent, &mk(42, true, now + 5)).status, 202);
    // Stale update refused.
    assert_eq!(submit_prog(&parent, &mk(11, false, now + 2)).status, 403);

    let resp = handle_request(&state, &signed_get(&parent, "/watch/progress", ""));
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["count"], 1, "parent progress: {v}");
    assert_eq!(v["progress"][0]["item_id"], hex_encode(&[7u8; 16]));
    assert_eq!(v["progress"][0]["position_seconds"], 42);
    assert_eq!(v["progress"][0]["watched"], true);
    assert_eq!(v["progress"][0]["member_pubkey"], hex_encode(&parent.member_pk));
    // Child sees only their own row, never the parent's.
    let resp = handle_request(&state, &signed_get(&child, "/watch/progress", ""));
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["count"], 1, "child progress: {v}");
    assert_eq!(v["progress"][0]["position_seconds"], 20);
    assert_eq!(v["progress"][0]["member_pubkey"], hex_encode(&child.member_pk));
    let _ = std::fs::remove_dir_all(&state.blob_dir);
}

// -- Call signals (Calls C1) ----------------------------

fn sample_call_signal(
    to: &GroupTestMember,
    kind: &str,
    payload: &str,
    created_at: u64,
) -> crate::proto::CallSignal {
    crate::proto::CallSignal {
        call_id: vec![7u8; 16],
        kind: kind.to_string(),
        from_member_pubkey: Vec::new(),
        from_device_pubkey: Vec::new(),
        to_member_pubkey: to.member_pk.to_vec(),
        to_device_pubkey: to.device_pk.to_vec(),
        media_fingerprint: "AA:BB:CC:DD".to_string(),
        payload: payload.to_string(),
        created_at,
        signature: Vec::new(),
    }
}

fn build_call_for(
    member: &GroupTestMember,
    signal: &crate::proto::CallSignal,
) -> Envelope {
    crate::calls::build_call_signal_envelope(&member.ks, "phone", signal).unwrap()
}

fn fetch_signals(
    state: &ApiState,
    member: &GroupTestMember,
    query: &str,
) -> (u16, serde_json::Value) {
    let resp = handle_request(state, &signed_get(member, "/calls/signals", query));
    let value: serde_json::Value =
        serde_json::from_slice(&resp.body).unwrap_or(serde_json::Value::Null);
    (resp.status, value)
}

#[test]
fn call_signal_content_type_and_route_pin() {
    // Pinned: next free value after CONTENT_WATCH_PROGRESS
    // (167); the phone apps depend on this number.
    assert_eq!(crate::calls::CONTENT_CALL_SIGNAL, 168);
    assert_eq!(route("/calls/signals"), Route::CallSignals);
}

#[test]
fn call_signal_submit_fetch_round_trip_and_isolation() {
    let state = empty_state();
    let a = group_test_member(&state, "A");
    let b = group_test_member(&state, "B");
    let c = group_test_member(&state, "C");
    let now = now_epoch();

    // A invites B; B fetches it addressed to B's device.
    let invite = build_call_for(&a, &sample_call_signal(&b, "invite", "v=0 offer-sdp", now));
    let resp = submit_content(&state, &a, &invite);
    assert_eq!(resp.status, 202, "invite: {}", String::from_utf8_lossy(&resp.body));
    let (status, list) = fetch_signals(&state, &b, &format!("since={}", now - 10));
    assert_eq!(status, 200);
    assert_eq!(list["count"], 1, "list: {list}");
    assert_eq!(list["signals"][0]["call_id"], hex_encode(&[7u8; 16]));
    assert_eq!(list["signals"][0]["kind"], "invite");
    assert_eq!(list["signals"][0]["from_member_pubkey"], hex_encode(&a.member_pk));
    assert_eq!(list["signals"][0]["from_device_pubkey"], hex_encode(&a.device_pk));
    assert_eq!(list["signals"][0]["media_fingerprint"], "AA:BB:CC:DD");
    assert_eq!(list["signals"][0]["payload"], "v=0 offer-sdp");
    assert_eq!(list["signals"][0]["created_at"], now);

    // A third member sees nothing; the sender sees nothing
    // addressed to them either.
    let (_, list) = fetch_signals(&state, &c, &format!("since={}", now - 10));
    assert_eq!(list["count"], 0, "third member: {list}");
    let (_, list) = fetch_signals(&state, &a, &format!("since={}", now - 10));
    assert_eq!(list["count"], 0, "sender: {list}");

    // since is exclusive: at the invite's own second it
    // drops out.
    let (_, list) = fetch_signals(&state, &b, &format!("since={now}"));
    assert_eq!(list["count"], 0, "since exclusive: {list}");

    // B answers with accept + a candidate; A fetches both,
    // oldest first, payloads passed through untouched.
    let accept = build_call_for(&b, &sample_call_signal(&a, "accept", "v=0 answer-sdp", now + 1));
    assert_eq!(submit_content(&state, &b, &accept).status, 202);
    let candidate_json = "{\"candidate\":\"candidate:1 1 udp 2122260223 192.0.2.10 54321 typ host\",\"sdpMid\":\"0\",\"sdpMLineIndex\":0}";
    let candidate = build_call_for(&b, &sample_call_signal(&a, "candidate", candidate_json, now + 2));
    assert_eq!(submit_content(&state, &b, &candidate).status, 202);
    let (_, list) = fetch_signals(&state, &a, &format!("since={}", now - 10));
    assert_eq!(list["count"], 2, "a list: {list}");
    assert_eq!(list["signals"][0]["kind"], "accept");
    assert_eq!(list["signals"][0]["payload"], "v=0 answer-sdp");
    assert_eq!(list["signals"][1]["kind"], "candidate");
    assert_eq!(list["signals"][1]["payload"], candidate_json);
    assert_eq!(list["signals"][1]["from_member_pubkey"], hex_encode(&b.member_pk));

    // Signals never appear in a content listing, even when
    // the call type is asked for by name.
    let (_, recent) = fetch_content(&state, &b, &b.device_pk, crate::calls::CONTENT_CALL_SIGNAL);
    assert_eq!(recent["count"], 0, "recent: {recent}");

    // Unauthenticated fetch refused; bad since is a 400.
    assert_eq!(handle_request(&state, &bare_request("GET", "/calls/signals")).status, 401);
    let (status, _) = fetch_signals(&state, &b, "since=abc");
    assert_eq!(status, 400);
}

#[test]
fn call_signal_bad_signature_refused_via_api() {
    let state = empty_state();
    let a = group_test_member(&state, "A");
    let b = group_test_member(&state, "B");
    let now = now_epoch();
    let envelope = build_call_for(&a, &sample_call_signal(&b, "invite", "v=0 sdp", now));

    // Record signature corrupted, envelope re-signed so
    // only the record-level check can catch it (403).
    let mut record =
        crate::proto::CallSignal::decode(envelope.payload_ciphertext.as_slice()).unwrap();
    record.signature[0] ^= 0xFF;
    let mut forged = envelope.clone();
    forged.payload_ciphertext = record.encode_to_vec();
    forged.signature = Vec::new();
    let digest = validation::compute_envelope_signing_digest(&forged).unwrap();
    forged.signature = device_signing(&a).sign(&digest).to_bytes().to_vec();
    let resp = submit_content(&state, &a, &forged);
    assert_eq!(resp.status, 403, "forged: {}", String::from_utf8_lossy(&resp.body));

    // A's envelope under B's request auth: sender is not
    // the requester (403).
    let resp = submit_content(&state, &b, &envelope);
    assert_eq!(resp.status, 403, "wrong requester: {}", String::from_utf8_lossy(&resp.body));

    // Nothing was stored.
    let (_, list) = fetch_signals(&state, &b, &format!("since={}", now - 10));
    assert_eq!(list["count"], 0);
}

#[test]
fn call_restart_signal_round_trip() {
    let state = empty_state();
    let a = group_test_member(&state, "A");
    let b = group_test_member(&state, "B");
    let now = now_epoch();
    let restart = build_call_for(&a, &sample_call_signal(&b, "restart", "v=0 restart-offer", now));
    assert_eq!(submit_content(&state, &a, &restart).status, 202);
    let (status, list) = fetch_signals(&state, &b, &format!("since={}", now - 10));
    assert_eq!(status, 200);
    assert_eq!(list["count"], 1, "list: {list}");
    assert_eq!(list["signals"][0]["kind"], "restart");
    assert_eq!(list["signals"][0]["payload"], "v=0 restart-offer");
    // Empty restart payload is rejected like an empty invite.
    let empty = build_call_for(&a, &sample_call_signal(&b, "restart", "", now + 1));
    assert_eq!(submit_content(&state, &a, &empty).status, 403);
}

// -- TURN credentials --------------------------------------

struct CountingTurnFetcher {
    calls: std::sync::atomic::AtomicUsize,
    fail: bool,
}

impl crate::turn::TurnFetcher for CountingTurnFetcher {
    fn fetch_turn_credentials(
        &self,
        _url: &str,
        _secret: &str,
    ) -> Result<crate::turn::TurnFetchResult, String> {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if self.fail {
            return Err("turn upstream returned status 503".to_string());
        }
        Ok(crate::turn::TurnFetchResult {
            ice_servers: vec![json!({"urls": "turn:example.invalid:3478", "username": "u", "credential": "p"})],
            upstream_ttl_seconds: None,
        })
    }
}

fn turn_state(fail: bool) -> (ApiState, Arc<CountingTurnFetcher>) {
    let fetcher = Arc::new(CountingTurnFetcher {
        calls: std::sync::atomic::AtomicUsize::new(0),
        fail,
    });
    let service = Arc::new(crate::turn::TurnService::with_fetcher(
        crate::turn::DEFAULT_TURN_URL,
        "test-wake-secret",
        fetcher.clone(),
    ));
    (
        empty_state()
            .with_turn_service(Some(service))
            .with_node_identity("home.box".to_string(), 8000, 9000, None),
        fetcher,
    )
}

#[test]
fn turn_credentials_auth_envelope_and_cache() {
    assert_eq!(route("/calls/turn-credentials"), Route::CallTurnCredentials);
    let (state, fetcher) = turn_state(false);
    let a = group_test_member(&state, "A");
    // Unauthenticated -> 401.
    assert_eq!(handle_request(&state, &bare_request("GET", "/calls/turn-credentials")).status, 401);
    let resp = handle_request(&state, &signed_get(&a, "/calls/turn-credentials", ""));
    assert_eq!(resp.status, 200, "turn: {}", String::from_utf8_lossy(&resp.body));
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["ice_servers"][0]["urls"], "turn:example.invalid:3478");
    assert_eq!(
        v["stun_url"],
        format!("stun:home.box:{}", crate::stun::DEFAULT_STUN_PORT)
    );
    assert!(v["fetched_at"].as_u64().unwrap() > 0);
    let first_fetched_at = v["fetched_at"].clone();
    // Second call serves the cache: no second fetch, same fetched_at.
    let resp = handle_request(&state, &signed_get(&a, "/calls/turn-credentials", ""));
    assert_eq!(resp.status, 200);
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["fetched_at"], first_fetched_at);
    assert_eq!(fetcher.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
}

#[test]
fn turn_credentials_stun_url_uses_request_host() {
    let (state, _) = turn_state(false);
    let a = group_test_member(&state, "A");
    let mut req = signed_get(&a, "/calls/turn-credentials", "");
    req.headers
        .insert("host".to_string(), "reachable.example:8000".to_string());
    let resp = handle_request(&state, &req);
    assert_eq!(resp.status, 200);
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(
        v["stun_url"],
        format!("stun:reachable.example:{}", crate::stun::DEFAULT_STUN_PORT)
    );
}

#[test]
fn turn_credentials_not_configured_and_upstream_failure_are_503() {
    // No turn service configured.
    let state = empty_state();
    let a = group_test_member(&state, "A");
    let resp = handle_request(&state, &signed_get(&a, "/calls/turn-credentials", ""));
    assert_eq!(resp.status, 503);
    assert_eq!(String::from_utf8_lossy(&resp.body), "TURN credentials unavailable");
    // Upstream failure (incl. control-plane 503) -> 503 plain.
    let (state, _) = turn_state(true);
    let a = group_test_member(&state, "A");
    let resp = handle_request(&state, &signed_get(&a, "/calls/turn-credentials", ""));
    assert_eq!(resp.status, 503);
    assert_eq!(String::from_utf8_lossy(&resp.body), "TURN credentials unavailable");
}

// -- Call stats --------------------------------------------

fn valid_call_stats() -> serde_json::Value {
    json!({
        "call_id": "call-1234567890",
        "role": "caller",
        "duration_seconds": 42.5,
        "path": "relayed",
        "packets_lost_pct": 1.25,
        "jitter_ms": 3.5,
        "rtt_ms": 88.0,
        "ended_reason": "hangup"
    })
}

#[test]
fn call_stats_accepted_summary_is_stored() {
    assert_eq!(route("/calls/stats"), Route::CallStats);
    let state = empty_state();
    let a = group_test_member(&state, "A");
    assert_eq!(handle_request(&state, &bare_request("POST", "/calls/stats")).status, 401);
    let resp = handle_request(&state, &signed_json(&a, "POST", "/calls/stats", valid_call_stats()));
    assert_eq!(resp.status, 200, "stats: {}", String::from_utf8_lossy(&resp.body));
    let store = state.store.lock().unwrap();
    let rows = store.call_stats_for_member(&a.member_pk).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].call_id, "call-1234567890");
    assert_eq!(rows[0].role, "caller");
    assert_eq!(rows[0].duration_seconds, 42.5);
    assert_eq!(rows[0].path, "relayed");
    assert_eq!(rows[0].packets_lost_pct, 1.25);
    assert_eq!(rows[0].jitter_ms, 3.5);
    assert_eq!(rows[0].rtt_ms, 88.0);
    assert_eq!(rows[0].ended_reason, "hangup");
    assert_eq!(rows[0].member_pubkey, a.member_pk);
    assert_eq!(rows[0].device_pubkey, a.device_pk);
    assert!(rows[0].received_at > 0);
}

#[test]
fn call_stats_requires_device_pubkey_when_member_has_several() {
    let state = empty_state();
    let a = group_test_member(&state, "A");
    let tablet_signing = SigningKey::from_bytes(&[0x71; 32]);
    let tablet_pk = tablet_signing.verifying_key().to_bytes();
    let now = now_epoch();
    let cert = crate::identity::create_device_certificate(
        a.ks.member_keystore(),
        &tablet_pk,
        "tablet",
        now,
        0,
    )
    .unwrap();
    state.store.lock().unwrap().device_add(&cert, now).unwrap();
    let resp = handle_request(
        &state,
        &signed_json(&a, "POST", "/calls/stats", valid_call_stats()),
    );
    assert_eq!(resp.status, 400, "{}", String::from_utf8_lossy(&resp.body));
    let mut body = valid_call_stats();
    body["device_pubkey"] = json!(hex_encode(&a.device_pk));
    let resp = handle_request(&state, &signed_json(&a, "POST", "/calls/stats", body));
    assert_eq!(resp.status, 200);
}

#[test]
fn json_error_body_escapes_special_characters() {
    let resp = Response::json_error(400, r#"say "hi"\"#);
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["error"].as_str().unwrap(), r#"say "hi"\"#);
}

#[test]
fn call_stats_malformed_body_is_rejected() {
    let state = empty_state();
    let a = group_test_member(&state, "A");
    for body in [
        json!({"call_id": 42, "role": "caller", "duration_seconds": 1, "path": "direct", "packets_lost_pct": 0, "jitter_ms": 0, "rtt_ms": 0, "ended_reason": "x"}),
        json!({"call_id": "c1", "role": "boss", "duration_seconds": 1, "path": "direct", "packets_lost_pct": 0, "jitter_ms": 0, "rtt_ms": 0, "ended_reason": "x"}),
        json!({"call_id": "c1", "role": "caller", "duration_seconds": "long", "path": "direct", "packets_lost_pct": 0, "jitter_ms": 0, "rtt_ms": 0, "ended_reason": "x"}),
        json!({"call_id": "c1", "role": "caller", "duration_seconds": 1, "path": "smoke-signal", "packets_lost_pct": 0, "jitter_ms": 0, "rtt_ms": 0, "ended_reason": "x"}),
        json!({"call_id": "c1", "role": "caller", "duration_seconds": 1, "path": "direct", "packets_lost_pct": 101, "jitter_ms": 0, "rtt_ms": 0, "ended_reason": "x"}),
        json!({"call_id": "c1", "role": "callee", "duration_seconds": -1, "path": "direct", "packets_lost_pct": 0, "jitter_ms": 0, "rtt_ms": 0, "ended_reason": "x"}),
        json!({"role": "caller"}),
    ] {
        let resp = handle_request(&state, &signed_json(&a, "POST", "/calls/stats", body));
        assert_eq!(resp.status, 400, "body should be rejected");
    }
    // Raw non-JSON body is also a 400.
    let req = signed_request_with_body(
        &a.signing,
        &a.member_pk,
        "POST",
        "/calls/stats",
        "",
        now_epoch(),
        b"not json",
    );
    assert_eq!(handle_request(&state, &req).status, 400);
    let store = state.store.lock().unwrap();
    assert!(store.call_stats_for_member(&a.member_pk).unwrap().is_empty());
}

// -- Push tokens + wake-ups --------------------------------

fn push_call(
    state: &ApiState,
    member: &GroupTestMember,
    path: &str,
    body: serde_json::Value,
) -> Response {
    handle_request(state, &signed_json(member, "POST", path, body))
}

struct CapturedWake {
    secret: String,
    body: serde_json::Value,
}

/// A local stand-in for the hosted wake endpoint: captures
/// each POST (secret header + JSON body) and replies with
/// `response_body`. Fake tokens/secrets only.
fn wake_listener(
    response_body: &'static str,
) -> (String, std::sync::mpsc::Receiver<CapturedWake>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let req = match read_request(&mut stream) {
                ReadRequestResult::Ok(r) => r,
                _ => continue,
            };
            let secret = req
                .header("X-Tinyweb-Wake-Secret")
                .unwrap_or("")
                .to_string();
            let body: serde_json::Value =
                serde_json::from_slice(&req.body).unwrap_or(serde_json::Value::Null);
            let _ = tx.send(CapturedWake { secret, body });
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                response_body.len(),
                response_body
            );
            let _ = stream.write_all(response.as_bytes());
        }
    });
    (format!("http://{addr}/v1/wake"), rx)
}

/// What the wake service turns down was not sent, unless it says the token
/// is dead.
#[test]
fn a_refused_wake_was_not_sent() {
    use crate::push::{UreqWakeSender, WakeKind, WakeSender};
    let to = crate::push::tables::PushTokenRecord {
        member_pubkey: [1; 32],
        device_pubkey: [2; 32],
        platform: "apns-alert".to_string(),
        token: "faketoken".to_string(),
        environment: "sandbox".to_string(),
        updated_at: 0,
    };
    for (status, reply, sent) in [
        ("200 OK", "{\"dead\":false}", Ok(false)),
        // What the hosted service said on Dec 25 to an iPhone's alert token:
        // the refusal keeps its words, so the log says why.
        (
            "400 Bad Request",
            "{\"error\":\"invalid_body\",\"detail\":\"platform must be apns or fcm.\"}",
            Err("the wake service answered 400: invalid_body: platform must be apns or fcm.".to_string()),
        ),
        ("400 Bad Request", "{}", Err("the wake service answered 400".to_string())),
        ("410 Gone", "{\"dead\":true}", Ok(true)),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/v1/wake", listener.local_addr().unwrap());
        let answering = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            assert!(matches!(read_request(&mut stream), ReadRequestResult::Ok(_)));
            let head = format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n", reply.len());
            stream.write_all(format!("{head}Connection: close\r\n\r\n{reply}").as_bytes()).unwrap();
        });
        assert_eq!(UreqWakeSender.send_wake(&url, "secret", WakeKind::Notice, &to), sent, "{status}");
        answering.join().unwrap();
    }
}

fn wake_state(url: String) -> ApiState {
    empty_state().with_wake_service(Some(Arc::new(crate::push::WakeService::new(
        url,
        "test-wake-secret",
    ))))
}

#[test]
fn push_register_unregister_upsert_and_auth() {
    assert_eq!(route("/push/register"), Route::PushRegister);
    assert_eq!(route("/push/unregister"), Route::PushUnregister);
    // No wake secret on this state: registration still works.
    let state = empty_state();
    assert!(state.wake_service.is_none());
    let a = group_test_member(&state, "A");
    let b = group_test_member(&state, "B");

    // Unauthenticated caller refused.
    let mut bare = bare_request("POST", "/push/register");
    bare.body = json!({"platform":"apns","token":"faketoken-a1"})
        .to_string()
        .into_bytes();
    assert_eq!(handle_request(&state, &bare).status, 401);

    // Unregistered key refused (401), and a registered member
    // with no enrolled device refused (403).
    let stranger = SigningKey::from_bytes(&[41u8; 32]);
    let stranger_pk = stranger.verifying_key().to_bytes();
    let body = json!({"platform":"apns","token":"faketoken-x1"})
        .to_string()
        .into_bytes();
    let req = signed_request_with_body(
        &stranger,
        &stranger_pk,
        "POST",
        "/push/register",
        "",
        now_epoch(),
        &body,
    );
    assert_eq!(handle_request(&state, &req).status, 401);
    let mut no_device_ks = MemberKeystore::new();
    no_device_ks.generate_member_key().unwrap();
    let no_device_pk = no_device_ks.member_public_key().unwrap();
    let no_device_signing = SigningKey::from_keypair_bytes(
        &no_device_ks.member_keystore().get_private_key().unwrap(),
    )
    .unwrap();
    {
        let store = state.store.lock().unwrap();
        store.user_register(&no_device_pk, "NoDevice").unwrap();
    }
    let body = json!({"platform":"apns","token":"faketoken-x2"})
        .to_string()
        .into_bytes();
    let req = signed_request_with_body(
        &no_device_signing,
        &no_device_pk,
        "POST",
        "/push/register",
        "",
        now_epoch(),
        &body,
    );
    assert_eq!(handle_request(&state, &req).status, 403);

    // Register (default environment sandbox), naming the
    // device explicitly.
    let resp = push_call(
        &state,
        &a,
        "/push/register",
        json!({"platform":"apns","token":"faketoken-a-apns-1","device_pubkey":hex_encode(&a.device_pk)}),
    );
    assert_eq!(resp.status, 200, "register: {}", String::from_utf8_lossy(&resp.body));
    {
        let store = state.store.lock().unwrap();
        let row = store.push_token_get(&a.device_pk, "apns").unwrap().unwrap();
        assert_eq!(row.member_pubkey, a.member_pk);
        assert_eq!(row.device_pubkey, a.device_pk);
        assert_eq!(row.token, "faketoken-a-apns-1");
        assert_eq!(row.environment, "sandbox");
        assert!(row.updated_at > 0);
    }

    // Upsert on (device, platform): new token + environment
    // replace the row, no second row appears.
    let resp = push_call(
        &state,
        &a,
        "/push/register",
        json!({"platform":"apns","token":"faketoken-a-apns-2","environment":"production"}),
    );
    assert_eq!(resp.status, 200);
    // A second platform is a second row.
    let resp = push_call(
        &state,
        &a,
        "/push/register",
        json!({"platform":"fcm","token":"faketoken-a-fcm-1"}),
    );
    assert_eq!(resp.status, 200);
    {
        let store = state.store.lock().unwrap();
        let row = store.push_token_get(&a.device_pk, "apns").unwrap().unwrap();
        assert_eq!(row.token, "faketoken-a-apns-2");
        assert_eq!(row.environment, "production");
        assert_eq!(store.push_tokens_for_member(&a.member_pk).unwrap().len(), 2);
    }

    // Validation: bad platform, bad environment, empty and
    // missing token are all 400 and change nothing.
    for body in [
        json!({"platform":"webpush","token":"faketoken-v1"}),
        json!({"platform":"apns","token":"faketoken-v1","environment":"staging"}),
        json!({"platform":"apns","token":""}),
        json!({"platform":"apns"}),
    ] {
        let resp = push_call(&state, &a, "/push/register", body);
        assert_eq!(resp.status, 400, "body should be refused");
    }
    // Naming another member's device is refused.
    let resp = push_call(
        &state,
        &a,
        "/push/register",
        json!({"platform":"apns","token":"faketoken-v2","device_pubkey":hex_encode(&b.device_pk)}),
    );
    assert_eq!(resp.status, 403);
    {
        let store = state.store.lock().unwrap();
        assert_eq!(
            store.push_token_get(&a.device_pk, "apns").unwrap().unwrap().token,
            "faketoken-a-apns-2"
        );
        assert!(store.push_tokens_for_member(&b.member_pk).unwrap().is_empty());
    }

    // Unregister deletes only the caller's (device, platform)
    // row; a repeat is still 200 with deleted=false.
    let resp = push_call(&state, &a, "/push/unregister", json!({"platform":"apns"}));
    assert_eq!(resp.status, 200);
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["deleted"], true);
    let resp = push_call(&state, &a, "/push/unregister", json!({"platform":"apns"}));
    assert_eq!(resp.status, 200);
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["deleted"], false);
    let resp = push_call(&state, &a, "/push/unregister", json!({"platform":"nope"}));
    assert_eq!(resp.status, 400);
    let mut bare = bare_request("POST", "/push/unregister");
    bare.body = json!({"platform":"fcm"}).to_string().into_bytes();
    assert_eq!(handle_request(&state, &bare).status, 401);
    {
        let store = state.store.lock().unwrap();
        assert!(store.push_token_get(&a.device_pk, "apns").unwrap().is_none());
        assert!(store.push_token_get(&a.device_pk, "fcm").unwrap().is_some());
    }
}

#[test]
fn push_invite_wakes_recipient_tokens_only() {
    let (url, rx) = wake_listener("{\"dead\":false}");
    let state = wake_state(url);
    let a = group_test_member(&state, "A");
    let b = group_test_member(&state, "B");
    let c = group_test_member(&state, "C");
    for (member, platform, token) in [
        (&b, "apns", "faketoken-b-apns-1"),
        (&b, "fcm", "faketoken-b-fcm-1"),
        (&c, "apns", "faketoken-c-apns-1"),
    ] {
        let resp = push_call(
            &state,
            member,
            "/push/register",
            json!({"platform":platform,"token":token}),
        );
        assert_eq!(resp.status, 200);
    }

    let now = now_epoch();
    let invite = build_call_for(&a, &sample_call_signal(&b, "invite", "v=0 offer-sdp", now));
    let resp = submit_content(&state, &a, &invite);
    assert_eq!(resp.status, 202, "invite: {}", String::from_utf8_lossy(&resp.body));

    // Exactly B's two tokens are woken, with the wake secret
    // header and platform/token/environment bodies.
    let mut wakes = Vec::new();
    for _ in 0..2 {
        wakes.push(
            rx.recv_timeout(std::time::Duration::from_secs(10))
                .expect("recipient wake should arrive"),
        );
    }
    wakes.sort_by(|x, y| x.body["platform"].as_str().cmp(&y.body["platform"].as_str()));
    assert_eq!(wakes[0].body["platform"], "apns");
    assert_eq!(wakes[0].body["token"], "faketoken-b-apns-1");
    assert_eq!(wakes[0].body["environment"], "sandbox");
    assert_eq!(wakes[1].body["platform"], "fcm");
    assert_eq!(wakes[1].body["token"], "faketoken-b-fcm-1");
    for wake in &wakes {
        assert_eq!(wake.secret, "test-wake-secret");
        assert_eq!(wake.body["kind"], "call");
    }
    // Nobody else is woken (not C, not the sender).
    assert!(rx
        .recv_timeout(std::time::Duration::from_millis(500))
        .is_err());
    // dead:false keeps the tokens.
    let store = state.store.lock().unwrap();
    assert_eq!(store.push_tokens_for_member(&b.member_pk).unwrap().len(), 2);
}

#[test]
fn push_non_invite_signals_do_not_wake() {
    let (url, rx) = wake_listener("{\"dead\":false}");
    let state = wake_state(url);
    let a = group_test_member(&state, "A");
    let b = group_test_member(&state, "B");
    let resp = push_call(
        &state,
        &b,
        "/push/register",
        json!({"platform":"apns","token":"faketoken-b-apns-1"}),
    );
    assert_eq!(resp.status, 200);

    let now = now_epoch();
    for (i, (kind, payload)) in [
        ("accept", "v=0 answer-sdp"),
        ("decline", ""),
        ("end", ""),
        ("candidate", "{\"candidate\":\"candidate:1 1 udp 1 192.0.2.1 9 typ host\"}"),
    ]
    .iter()
    .enumerate()
    {
        let signal = build_call_for(
            &a,
            &sample_call_signal(&b, kind, payload, now + i as u64),
        );
        let resp = submit_content(&state, &a, &signal);
        assert_eq!(resp.status, 202, "{kind}: {}", String::from_utf8_lossy(&resp.body));
    }
    assert!(
        rx.recv_timeout(std::time::Duration::from_millis(700)).is_err(),
        "non-invite signals must not wake"
    );
}

#[test]
fn push_dead_token_is_pruned() {
    let (url, rx) = wake_listener("{\"dead\":true}");
    let state = wake_state(url);
    let a = group_test_member(&state, "A");
    let b = group_test_member(&state, "B");
    let resp = push_call(
        &state,
        &b,
        "/push/register",
        json!({"platform":"apns","token":"faketoken-b-dead-1"}),
    );
    assert_eq!(resp.status, 200);

    let now = now_epoch();
    let invite = build_call_for(&a, &sample_call_signal(&b, "invite", "v=0 offer-sdp", now));
    assert_eq!(submit_content(&state, &a, &invite).status, 202);
    let wake = rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("wake should arrive");
    assert_eq!(wake.body["token"], "faketoken-b-dead-1");

    // The dead token row is pruned shortly after.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        {
            let store = state.store.lock().unwrap();
            if store.push_token_get(&b.device_pk, "apns").unwrap().is_none() {
                break;
            }
        }
        assert!(std::time::Instant::now() < deadline, "dead token was not pruned");
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

#[test]
fn push_wake_failure_never_breaks_signal_submit() {
    // A wake URL where nothing listens: the POST fails, the
    // signal submit must still succeed and stay fetchable.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    let state = wake_state(format!("http://{addr}/v1/wake"));
    let a = group_test_member(&state, "A");
    let b = group_test_member(&state, "B");
    let resp = push_call(
        &state,
        &b,
        "/push/register",
        json!({"platform":"fcm","token":"faketoken-b-fcm-1"}),
    );
    assert_eq!(resp.status, 200);

    let now = now_epoch();
    let invite = build_call_for(&a, &sample_call_signal(&b, "invite", "v=0 offer-sdp", now));
    let resp = submit_content(&state, &a, &invite);
    assert_eq!(resp.status, 202, "invite: {}", String::from_utf8_lossy(&resp.body));
    let (_, list) = fetch_signals(&state, &b, &format!("since={}", now - 10));
    assert_eq!(list["count"], 1);
    // Give the spawned wake a moment; the token survives a
    // plain failure (only dead:true prunes).
    std::thread::sleep(std::time::Duration::from_millis(300));
    let store = state.store.lock().unwrap();
    assert!(store.push_token_get(&b.device_pk, "fcm").unwrap().is_some());
}

// -- Notification decision wiring (Wave 6) ------

#[test]
fn push_dm_end_to_end_wakes_recipient_only() {
    let (url, rx) = wake_listener("{\"dead\":false}");
    let state = wake_state(url);
    let a = group_test_member(&state, "A");
    let b = group_test_member(&state, "B");
    let c = group_test_member(&state, "C");
    for (member, token) in [(&b, "faketoken-b-dm"), (&c, "faketoken-c-dm")] {
        let resp = push_call(
            &state,
            member,
            "/push/register",
            json!({"platform":"apns-alert","token":token}),
        );
        assert_eq!(resp.status, 200);
    }
    // A direct message A -> B: B is a kid-role member, but a
    // message aimed at them personally buzzes (Dec 21 #5).
    let mut msg = Message {
        header: Some(crate::proto::MessageHeader {
            version: 1,
            timestamp: now_epoch(),
            sender_pubkey: a.member_pk.to_vec(),
            recipients_pubkey: vec![b.member_pk.to_vec()],
            group_id: Vec::new(),
        }),
        payload_nonce: vec![9u8; 24],
        ephemeral_pubkey: vec![8u8; 32],
        payload_ciphertext: b"hello b".to_vec(),
        keywraps: Vec::new(),
        signature: Vec::new(),
        session_id: Vec::new(),
        message_index: 0,
        oversight: None,
    };
    let digest = validation::compute_message_signing_digest(&msg).unwrap();
    msg.signature = a.signing.sign(&digest).to_bytes().to_vec();
    let req = signed_request_with_body(
        &a.signing,
        &a.member_pk,
        "POST",
        "/messages/submit",
        "",
        now_epoch(),
        &msg.encode_to_vec(),
    );
    let resp = handle_request(&state, &req);
    assert_eq!(resp.status, 202, "{}", String::from_utf8_lossy(&resp.body));
    let wake = rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("direct message should wake the recipient");
    assert_eq!(wake.body["token"], "faketoken-b-dm");
    // The push says that there is something, and nothing about it.
    assert_eq!(
        wake.body,
        json!({"kind":"notice","platform":"apns-alert","token":"faketoken-b-dm","environment":"sandbox"})
    );
    // The phone asks its own box what it was, and is told once.
    assert_eq!(route("/push/notices"), Route::PushNotices);
    assert_eq!(handle_request(&state, &bare_request("POST", "/push/notices")).status, 401);
    let told = |who: &GroupTestMember, body: serde_json::Value| {
        let resp = push_call(&state, who, "/push/notices", body);
        assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
        serde_json::from_slice::<serde_json::Value>(&resp.body).unwrap()
    };
    let first = told(&b, json!({}));
    assert_eq!(first["notices"].as_array().unwrap().len(), 1);
    assert_eq!(first["notices"][0]["text"], "New message from A");
    assert_eq!(first["notices"][0]["id"], first["latest"]);
    assert_eq!(told(&b, json!({"after": first["latest"]}))["notices"], json!([]));
    assert_eq!(told(&c, json!({}))["notices"], json!([]));
    assert_eq!(push_call(&state, &b, "/push/notices", json!({"after": "x"})).status, 400);
    assert!(rx.recv_timeout(std::time::Duration::from_millis(500)).is_err());
}

#[test]
fn push_announcement_end_to_end_digests_for_kid() {
    let (url, rx) = wake_listener("{\"dead\":false}");
    let state = wake_state(url);
    let founder = group_test_member(&state, "Founder");
    let kid = group_test_member(&state, "Kid");
    let resp = push_call(
        &state,
        &kid,
        "/push/register",
        json!({"platform":"apns-alert","token":"faketoken-kid-ann"}),
    );
    assert_eq!(resp.status, 200);
    let ann = crate::intercom::build_house_announcement_envelope(
        &founder.ks,
        "phone",
        "BBQ Sunday",
        now_epoch(),
    )
    .unwrap();
    let resp = submit_content(&state, &founder, &ann);
    assert_eq!(resp.status, 202, "{}", String::from_utf8_lossy(&resp.body));
    // Kid default for a family announcement is Digest: queued
    // in the push tables, never sent, never faked as sent.
    let store = state.store.lock().unwrap();
    let pending = store.notification_digest_pending(&kid.member_pk).unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].category, "announcement");
    assert!(store
        .notification_digest_pending(&founder.member_pk)
        .unwrap()
        .is_empty());
    drop(store);
    assert!(rx.recv_timeout(std::time::Duration::from_millis(500)).is_err());
}

#[test]
fn a_photo_on_the_wall_notifies_only_who_turned_photo_notices_on() {
    let (url, rx) = wake_listener("{\"dead\":false}");
    let state = wake_state(url);
    let poster = group_test_member(&state, "Poster");
    let keen = group_test_member(&state, "Keen");
    let quiet = group_test_member(&state, "Quiet");
    // Keen turned photo notices on (digest, so nothing rings in this test).
    state.store.lock().unwrap().notification_control_put(&crate::push::tables::NotificationControlRecord {
        member_pubkey: keen.member_pk,
        categories: std::collections::BTreeMap::from([("photo_wall".to_string(), "digest".to_string())]),
        muted_senders: Vec::new(), quiet_start: None, quiet_end: None, content_preview: false,
        updated_at: 1, updated_by: None,
    }).unwrap();
    let ciphertext = b"wall-photo-bytes";
    let blob_id: [u8; 32] = {
        use sha2::Digest as _;
        sha2::Sha256::digest(ciphertext).into()
    };
    let blob_env = {
        let rec = crate::proto::BlobAnnouncement {
            blob_id: blob_id.to_vec(), size: ciphertext.len() as u64, kind: "photo".to_string(),
            filename: "wall.jpg".to_string(), sender_member_pubkey: poster.member_pk.to_vec(),
            sender_device_pubkey: poster.device_pk.to_vec(), created_at: now_epoch(), updated_at: now_epoch(),
            deleted: false, group_id: Vec::new(), session_id: Vec::new(),
            key_wraps: vec![crate::proto::BlobKeyWrap { recipient_member_pubkey: poster.member_pk.to_vec(), recipient_device_pubkey: poster.device_pk.to_vec(), ephemeral_pubkey: poster.device_pk.to_vec(), key_nonce: vec![7u8; 24], wrapped_key: vec![6u8; 48] }],
            signature: Vec::new(), actor_member_pubkey: Vec::new(), actor_device_pubkey: Vec::new(), library: false,
        };
        crate::blobs::build_blob_envelope(&poster.ks, "phone", &rec).unwrap()
    };
    assert_eq!(submit_content(&state, &poster, &blob_env).status, 202);
    let post = crate::photoposts::build_photo_post_envelope(&poster.ks, "phone", blob_id, "a private caption", now_epoch()).unwrap();
    let resp = submit_content(&state, &poster, &post);
    assert_eq!(resp.status, 202, "{}", String::from_utf8_lossy(&resp.body));
    // Keen hears of it; Quiet (default Off) and the poster do not.
    let store = state.store.lock().unwrap();
    let pending = store.notification_digest_pending(&keen.member_pk).unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].category, "photo_wall");
    assert!(store.notification_digest_pending(&quiet.member_pk).unwrap().is_empty());
    assert!(store.notification_digest_pending(&poster.member_pk).unwrap().is_empty());
    drop(store);
    // What Keen's phone is told is the fixed line, never the caption.
    let resp = push_call(&state, &keen, "/push/notices", json!({}));
    assert_eq!(resp.status, 200);
    let body = String::from_utf8_lossy(&resp.body).to_string();
    assert!(body.contains("added a photo to the wall"), "{body}");
    assert!(!body.contains("private caption"));
    assert!(rx.recv_timeout(std::time::Duration::from_millis(500)).is_err());
}

#[test]
fn push_game_invite_end_to_end_wakes_invited_player() {
    let (url, rx) = wake_listener("{\"dead\":false}");
    let state = wake_state(url);
    let a = group_test_member(&state, "A");
    let b = group_test_member(&state, "B");
    let resp = push_call(
        &state,
        &b,
        "/push/register",
        json!({"platform":"fcm","token":"faketoken-b-game"}),
    );
    assert_eq!(resp.status, 200);
    let record = crate::proto::GameRecord {
        game_id: vec![7u8; 16],
        seq: 0,
        kind: "setout".to_string(),
        game_kind: "checkers".to_string(),
        actor_member_pubkey: Vec::new(),
        actor_device_pubkey: Vec::new(),
        players: vec![a.member_pk.to_vec(), b.member_pk.to_vec()],
        payload: Vec::new(),
        created_at: now_epoch(),
        signature: Vec::new(),
    };
    let envelope = crate::games::build_game_record_envelope(&a.ks, "phone", &record).unwrap();
    let resp = submit_content(&state, &a, &envelope);
    assert_eq!(resp.status, 202, "{}", String::from_utf8_lossy(&resp.body));
    let wake = rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("game invite should wake the invited player");
    assert_eq!(wake.body["token"], "faketoken-b-game");
}

#[test]
fn push_neighborhood_knock_end_to_end_wakes_founder_and_super_approvers() {
    use crate::family::tables::HouseholdMemberRole;
    let (url, rx) = wake_listener("{\"dead\":false}");
    // The host family's home store owns its members' roles.
    let home = empty_state();
    let hood = wake_state(url)
        .with_neighborhood(true);
    let host_founder = group_test_member(&hood, "KnockHostFounder");
    let host_super = group_test_member(&hood, "KnockHostSuper");
    let host_member = group_test_member(&hood, "KnockHostMember");
    let visitor_founder = group_test_member(&hood, "KnockVisitorFounder");
    let guest = group_test_member(&hood, "KnockGuest");
    {
        let store = home.store.lock().unwrap();
        store
            .user_register_with_role(&host_founder.member_pk, "KnockHostFounder", HouseholdMemberRole::Founder)
            .unwrap();
        store
            .user_register_with_role(&host_super.member_pk, "KnockHostSuper", HouseholdMemberRole::SuperUser)
            .unwrap();
        store
            .user_register_with_role(&host_member.member_pk, "KnockHostMember", HouseholdMemberRole::User)
            .unwrap();
        for person in [&host_founder, &host_super, &host_member] {
            let cert = crate::identity::issue_device_certificate(&person.ks, "phone", now_epoch(), 0).unwrap();
            store.device_add(&cert, now_epoch()).unwrap();
        }
    }
    let hood = hood.with_hood_homes(crate::hood_homes::HoodHomeStores::with_entry(
        host_founder.member_pk,
        home.store.clone(),
        None,
    ));
    seed_hood_family(
        &hood,
        &host_founder.member_pk,
        &host_founder.member_pk,
        &[host_founder.member_pk, host_super.member_pk, host_member.member_pk],
    );
    seed_hood_family(
        &hood,
        &host_founder.member_pk,
        &visitor_founder.member_pk,
        &[visitor_founder.member_pk],
    );
    for (member, token) in [
        (&host_founder, "faketoken-host-founder-knock"),
        (&host_super, "faketoken-host-super-knock"),
        (&host_member, "faketoken-host-member-knock"),
    ] {
        let body = json!({"platform":"apns-alert","token":token});
        // A family holds its phones; a neighborhood takes none.
        assert_eq!(push_call(&hood, member, "/push/register", body.clone()).status, 404);
        let resp = push_call(&home, member, "/push/register", body);
        assert_eq!(resp.status, 200, "register {token}: {}", String::from_utf8_lossy(&resp.body));
    }
    let (status, knock) = guest_knock(
        &hood,
        &guest,
        &visitor_founder,
        &visitor_founder.member_pk,
        &host_founder.member_pk,
    );
    assert_eq!(status, 200, "knock: {knock}");
    assert_eq!(knock["status"], "pending");
    // BOTH approvers are woken instantly: the founder and the
    // host family's super user. The plain host member is not an
    // approver and is never woken.
    let mut tokens = Vec::new();
    for _ in 0..2 {
        let wake = rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("knock should wake both host approvers");
        tokens.push(wake.body["token"].as_str().unwrap().to_string());
    }
    tokens.sort();
    assert_eq!(
        tokens,
        vec![
            "faketoken-host-founder-knock".to_string(),
            "faketoken-host-super-knock".to_string()
        ]
    );
    assert!(rx.recv_timeout(std::time::Duration::from_millis(500)).is_err());
}

#[test]
fn push_frontdoor_end_to_end_wakes_founder_and_super() {
    use crate::family::tables::HouseholdMemberRole;
    let (url, rx) = wake_listener("{\"dead\":false}");
    let state = wake_state(url);
    let founder = group_test_member(&state, "DoorFounder");
    let super_user = group_test_member(&state, "DoorSuper");
    let plain = group_test_member(&state, "DoorPlain");
    {
        let store = state.store.lock().unwrap();
        store
            .member_role_set(&super_user.member_pk, HouseholdMemberRole::SuperUser, None, now_epoch())
            .unwrap();
    }
    for (member, token) in [
        (&founder, "faketoken-door-founder"),
        (&super_user, "faketoken-door-super"),
        (&plain, "faketoken-door-plain"),
    ] {
        let resp = push_call(
            &state,
            member,
            "/push/register",
            json!({"platform":"apns-alert","token":token}),
        );
        assert_eq!(resp.status, 200, "register {token}: {}", String::from_utf8_lossy(&resp.body));
    }
    let now = now_epoch();
    let fa = make_identity(0xD1, 0xD2, "phone", now);
    let household_id = hex_encode(&fa.member_pk);
    let invite_id = [0xF9u8; 16];
    let expires = now + crate::remoteinvites::routes::REMOTE_INVITE_TTL_SECONDS;
    let sig = hood_invite_signature(&fa, &nid("Maple Clan"), &invite_id, expires);
    let payload = json!({
        "invite_id": hex_encode(&invite_id),
        "neighborhood_name": "Maple Clan",
        "neighborhood_dataset": "hood",
        "neighborhood_founder_pubkey": household_id,
        "neighborhood_id": hex_encode(&nid("Maple Clan")),
        "founding_box_url": "",
        "invited_household_founder_pubkey": hex_encode(&founder.member_pk),
        "invited_household_name": "Door Household",
        "member_families": [{ "household_founder_pubkey": household_id, "household_name": "Founding Household" }],
        "expires_at": expires,
        "signature": sig,
    });
    let mut req = bare_request("POST", "/frontdoor/inbox/deliver");
    req.body = payload.to_string().into_bytes();
    let resp = handle_request(&state, &req);
    assert_eq!(resp.status, 200, "deliver: {}", String::from_utf8_lossy(&resp.body));
    let mut tokens = Vec::new();
    for _ in 0..2 {
        let wake = rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("frontdoor arrival should wake founder and super user");
        tokens.push(wake.body["token"].as_str().unwrap().to_string());
    }
    tokens.sort();
    assert_eq!(
        tokens,
        vec![
            "faketoken-door-founder".to_string(),
            "faketoken-door-super".to_string()
        ]
    );
    assert!(rx.recv_timeout(std::time::Duration::from_millis(500)).is_err());
}

#[test]
fn push_watch_end_to_end_wakes_other_household_member() {
    use crate::family::tables::HouseholdMemberRole;
    let (url, rx) = wake_listener("{\"dead\":false}");
    let state = wake_state(url);
    let a = group_test_member(&state, "WatchA");
    let b = group_test_member(&state, "WatchB");
    {
        let store = state.store.lock().unwrap();
        store
            .member_role_set(&b.member_pk, HouseholdMemberRole::SuperUser, None, now_epoch())
            .unwrap();
    }
    let resp = push_call(
        &state,
        &b,
        "/push/register",
        json!({"platform":"apns-alert","token":"faketoken-b-watch"}),
    );
    assert_eq!(resp.status, 200);
    let now = now_epoch();
    let tv = crate::proto::TvState {
        item_id: vec![7u8; 16],
        status: "playing".into(),
        position_seconds: 0,
        stamped_at: now,
        remote_member_pubkey: a.member_pk.to_vec(),
        remote_device_pubkey: a.device_pk.to_vec(),
        session_id: vec![1u8; 16],
        updated_at: now,
        actor_member_pubkey: Vec::new(),
        actor_device_pubkey: Vec::new(),
        signature: Vec::new(),
        playback_rate: 0.0,
    };
    let env = crate::tv::build_tv_state_envelope(&a.ks, "phone", &tv).unwrap();
    let resp = submit_content(&state, &a, &env);
    assert_eq!(resp.status, 202, "tv playing: {}", String::from_utf8_lossy(&resp.body));
    let wake = rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("watch playing should wake the other household member");
    assert_eq!(wake.body["token"], "faketoken-b-watch");
}

#[test]
fn push_your_turn_end_to_end_wakes_other_player() {
    let (url, rx) = wake_listener("{\"dead\":false}");
    let state = wake_state(url);
    let a = group_test_member(&state, "TurnA");
    let b = group_test_member(&state, "TurnB");
    let resp = push_call(
        &state,
        &b,
        "/push/register",
        json!({"platform":"fcm","token":"faketoken-b-turn"}),
    );
    assert_eq!(resp.status, 200);
    let mk = |actor: &GroupTestMember, seq: u64, kind: &str, payload: Vec<u8>| {
        let record = crate::proto::GameRecord {
            game_id: vec![9u8; 16],
            seq,
            kind: kind.to_string(),
            game_kind: if seq == 0 { "checkers".to_string() } else { String::new() },
            actor_member_pubkey: Vec::new(),
            actor_device_pubkey: Vec::new(),
            players: if seq == 0 {
                vec![a.member_pk.to_vec(), b.member_pk.to_vec()]
            } else {
                Vec::new()
            },
            payload,
            created_at: now_epoch(),
            signature: Vec::new(),
        };
        crate::games::build_game_record_envelope(&actor.ks, "phone", &record).unwrap()
    };
    // The setout wakes B with the game invite; drain it so the
    // next wake can only be the your-turn decision on the move.
    let resp = submit_content(&state, &a, &mk(&a, 0, "setout", Vec::new()));
    assert_eq!(resp.status, 202, "setout: {}", String::from_utf8_lossy(&resp.body));
    let wake = rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("game invite should wake the invited player");
    assert_eq!(wake.body["token"], "faketoken-b-turn");
    let resp = submit_content(&state, &a, &mk(&a, 1, "move", b"e2e4".to_vec()));
    assert_eq!(resp.status, 202, "move: {}", String::from_utf8_lossy(&resp.body));
    let wake = rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("a move should wake the other player (your turn)");
    assert_eq!(wake.body["token"], "faketoken-b-turn");
}

// -- Stream tokens (playback) ---------------------------

fn issue_stream_token(
    state: &ApiState,
    member: &GroupTestMember,
    blob_hex: &str,
) -> Response {
    handle_request(
        state,
        &signed_json(
            member,
            "POST",
            "/watch/stream-token",
            json!({ "blob_id": blob_hex }),
        ),
    )
}

fn get_blob_with_token(blob_hex: &str, token: &str, range: Option<&str>) -> Request {
    let mut req = Request {
        method: "GET".to_string(),
        path: format!("/blobs/{blob_hex}"),
        query: format!("stream_token={token}"),
        headers: HashMap::new(),
        body: Vec::new(),
    };
    if let Some(r) = range {
        req.headers.insert("range".to_string(), r.to_string());
    }
    req
}

#[test]
fn stream_token_route_pin() {
    assert_eq!(route("/watch/stream-token"), Route::WatchStreamToken);
    assert_eq!(STREAM_TOKEN_TTL_SECONDS, 6 * 60 * 60);
    assert_eq!(STREAM_TOKEN_BYTES, 32);
}

#[test]
fn stream_token_issue_use_round_trip_with_range() {
    let (state, parent, child) = blob_state("stream-roundtrip");
    let now = now_epoch();
    let file: Vec<u8> = (0u8..100).collect();
    let blob_hex = seed_watch_item(&state, &parent, file.clone(), now);

    // Unauthenticated issue refused; unknown blob is 404.
    let mut bare = bare_request("POST", "/watch/stream-token");
    bare.body = json!({ "blob_id": blob_hex }).to_string().into_bytes();
    assert_eq!(handle_request(&state, &bare).status, 401);
    let resp = issue_stream_token(&state, &parent, &hex_encode(&[9u8; 32]));
    assert_eq!(resp.status, 404, "unknown: {}", String::from_utf8_lossy(&resp.body));

    // Issue as one enrolled member; usable by the player
    // with no signed headers at all.
    let resp = issue_stream_token(&state, &child, &blob_hex);
    assert_eq!(resp.status, 200, "issue: {}", String::from_utf8_lossy(&resp.body));
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    let token = v["stream_token"].as_str().unwrap().to_string();
    assert_eq!(token.len(), 64, "token: {token}");
    assert!(hex_decode(&token).is_some_and(|b| b.len() == 32));
    let expires_at = v["expires_at"].as_u64().unwrap();
    assert!(expires_at > now && expires_at <= now + STREAM_TOKEN_TTL_SECONDS + 5,
        "expires_at {expires_at} vs now {now}");
    // Store holds only the hash, bound to member + blob.
    {
        let raw = hex_decode(&token).unwrap();
        let hash: [u8; 32] = Sha256::digest(&raw).into();
        let store = state.store.lock().unwrap();
        let record = store.stream_token_get(&hash).unwrap().unwrap();
        assert_eq!(record.member_pubkey, child.member_pk);
        assert_eq!(record.blob_id, hex_decode(&blob_hex).unwrap());
        assert_eq!(record.expires_at, expires_at);
        // The plaintext token appears nowhere as a hash key.
        assert_ne!(record.token_hash.to_vec(), raw);
    }

    // Full GET with only the token.
    let got = handle_request(&state, &get_blob_with_token(&blob_hex, &token, None));
    assert_eq!(got.status, 200, "get: {}", String::from_utf8_lossy(&got.body));
    assert_eq!(got.wire_body(), file);
    assert_eq!(got.content_type.as_deref(), Some("video/mp4"));
    // Ranged GET with only the token.
    let r = handle_request(&state, &get_blob_with_token(&blob_hex, &token, Some("bytes=10-19")));
    assert_eq!(r.status, 206);
    assert_eq!(r.wire_body(), file[10..20].to_vec());
    assert_eq!(header_of(&r, "Content-Range"), "bytes 10-19/100");
    // Normal header auth is unaffected.
    let signed = get_blob(&state, &parent, &blob_hex);
    assert_eq!(signed.status, 200);
    assert_eq!(signed.wire_body(), file);
    let _ = std::fs::remove_dir_all(&state.blob_dir);
}

#[test]
fn head_blob_answers_like_get_without_body_on_the_wire() {
    let (state, parent, _child) = blob_state("stream-head");
    let now = now_epoch();
    let file: Vec<u8> = (0u8..100).collect();
    let blob_hex = seed_watch_item(&state, &parent, file.clone(), now);
    let resp = issue_stream_token(&state, &parent, &blob_hex);
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    let token = v["stream_token"].as_str().unwrap().to_string();

    // HEAD with a range: same status and headers as GET,
    // body held back only at the wire.
    let mut req = get_blob_with_token(&blob_hex, &token, Some("bytes=10-19"));
    req.method = "HEAD".to_string();
    let head = handle_request(&state, &req);
    assert_eq!(head.status, 206);
    assert_eq!(head.content_type.as_deref(), Some("video/mp4"));
    assert_eq!(header_of(&head, "Content-Range"), "bytes 10-19/100");
    assert_eq!(header_of(&head, "Accept-Ranges"), "bytes");
    assert!(head.suppress_body);
    let mut wire: Vec<u8> = Vec::new();
    write_response(&mut wire, &head, true).unwrap();
    let text = String::from_utf8_lossy(&wire).into_owned();
    assert!(text.contains("Content-Length: 10\r\n"), "wire head: {text}");
    assert!(text.ends_with("\r\n\r\n"), "no body bytes on the wire: {text:?}");

    // HEAD without a range describes the full body.
    let mut req = get_blob_with_token(&blob_hex, &token, None);
    req.method = "HEAD".to_string();
    let head = handle_request(&state, &req);
    assert_eq!(head.status, 200);
    let mut wire: Vec<u8> = Vec::new();
    write_response(&mut wire, &head, true).unwrap();
    let text = String::from_utf8_lossy(&wire).into_owned();
    assert!(text.contains("Content-Length: 100\r\n"), "wire head: {text}");
    assert!(text.ends_with("\r\n\r\n"), "no body bytes on the wire: {text:?}");

    // A bad token is still refused, and other methods stay 405.
    let mut req = get_blob_with_token(&blob_hex, &"00".repeat(32), None);
    req.method = "HEAD".to_string();
    assert_eq!(handle_request(&state, &req).status, 401);
    let mut req = get_blob_with_token(&blob_hex, &token, None);
    req.method = "POST".to_string();
    assert_eq!(handle_request(&state, &req).status, 405);
    let _ = std::fs::remove_dir_all(&state.blob_dir);
}

#[test]
fn stream_token_refused_for_other_blob() {
    let (state, parent, _child) = blob_state("stream-crossblob");
    let now = now_epoch();
    let file_a: Vec<u8> = (0u8..50).collect();
    let blob_a = seed_watch_item(&state, &parent, file_a.clone(), now);
    // A second announced + uploaded blob (no item needed).
    let file_b = b"second file bytes".to_vec();
    let rec_b = library_announcement(&parent, &file_b, now);
    let blob_b = hex_encode(&rec_b.blob_id);
    assert_eq!(submit_blob(&state, &parent, &rec_b).status, 202);
    assert_eq!(put_blob(&state, &parent, &blob_b, &file_b).status, 200);

    let resp = issue_stream_token(&state, &parent, &blob_a);
    assert_eq!(resp.status, 200);
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    let token = v["stream_token"].as_str().unwrap().to_string();
    // Token for A works for A, never for B.
    assert_eq!(handle_request(&state, &get_blob_with_token(&blob_a, &token, None)).status, 200);
    let cross = handle_request(&state, &get_blob_with_token(&blob_b, &token, None));
    assert_eq!(cross.status, 401, "cross-blob: {}", String::from_utf8_lossy(&cross.body));
    // A correctly-scoped token for B still works.
    let resp = issue_stream_token(&state, &parent, &blob_b);
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    let token_b = v["stream_token"].as_str().unwrap().to_string();
    let got = handle_request(&state, &get_blob_with_token(&blob_b, &token_b, None));
    assert_eq!(got.status, 200);
    assert_eq!(got.wire_body(), file_b);
    let _ = std::fs::remove_dir_all(&state.blob_dir);
}

#[test]
fn stream_token_denied_when_issuer_is_no_longer_enrolled() {
    let (state, parent, child) = blob_state("stream-unenrolled");
    let blob_hex = seed_watch_item(&state, &parent, vec![1, 2, 3], now_epoch());
    let resp = issue_stream_token(&state, &child, &blob_hex);
    assert_eq!(resp.status, 200);
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    let token = v["stream_token"].as_str().unwrap().to_string();
    {
        let store = state.store.lock().unwrap();
        store
            .device_revoke(&child.member_pk, &child.device_pk, now_epoch())
            .unwrap();
    }
    let got = handle_request(&state, &get_blob_with_token(&blob_hex, &token, None));
    assert_eq!(got.status, 401, "{}", String::from_utf8_lossy(&got.body));
}

#[test]
fn stream_token_expired_and_unknown_refused() {
    let (state, parent, _child) = blob_state("stream-expiry");
    let now = now_epoch();
    let file: Vec<u8> = (0u8..20).collect();
    let blob_hex = seed_watch_item(&state, &parent, file, now);
    let resp = issue_stream_token(&state, &parent, &blob_hex);
    assert_eq!(resp.status, 200);
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    let token = v["stream_token"].as_str().unwrap().to_string();
    assert_eq!(handle_request(&state, &get_blob_with_token(&blob_hex, &token, None)).status, 200);
    // Force the token past its 6-hour expiry (too long to
    // wait out), the way other expiry tests do.
    {
        let store = state.store.lock().unwrap();
        store.connection().execute("UPDATE stream_tokens SET expires_at = 1", []).unwrap();
    }
    let resp = handle_request(&state, &get_blob_with_token(&blob_hex, &token, None));
    assert_eq!(resp.status, 401, "expired: {}", String::from_utf8_lossy(&resp.body));
    // The expired token was swept lazily on lookup.
    {
        let raw = hex_decode(&token).unwrap();
        let hash: [u8; 32] = Sha256::digest(&raw).into();
        let store = state.store.lock().unwrap();
        assert!(store.stream_token_get(&hash).unwrap().is_none());
    }
    // Unknown and malformed tokens refused.
    let unknown = hex_encode(&[7u8; 32]);
    assert_eq!(handle_request(&state, &get_blob_with_token(&blob_hex, &unknown, None)).status, 401);
    assert_eq!(handle_request(&state, &get_blob_with_token(&blob_hex, "abcd", None)).status, 401);
    assert_eq!(handle_request(&state, &get_blob_with_token(&blob_hex, "not-hex!", None)).status, 401);
    // Announced but never uploaded: issue is 404.
    let pending = b"announced only, no bytes";
    let rec = library_announcement(&parent, pending, now);
    assert_eq!(submit_blob(&state, &parent, &rec).status, 202);
    let resp = issue_stream_token(&state, &parent, &hex_encode(&rec.blob_id));
    assert_eq!(resp.status, 404, "not uploaded: {}", String::from_utf8_lossy(&resp.body));
    let _ = std::fs::remove_dir_all(&state.blob_dir);
}

#[test]
fn stream_token_cannot_call_other_endpoints() {
    let (state, parent, _child) = blob_state("stream-scope");
    let now = now_epoch();
    let file: Vec<u8> = (0u8..20).collect();
    let blob_hex = seed_watch_item(&state, &parent, file, now);
    let resp = issue_stream_token(&state, &parent, &blob_hex);
    assert_eq!(resp.status, 200);
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    let token = v["stream_token"].as_str().unwrap().to_string();
    // Token as the only credential on other endpoints: 401.
    let mut req = bare_request("GET", "/watch/items");
    req.query = format!("stream_token={token}");
    assert_eq!(handle_request(&state, &req).status, 401);
    let mut req = bare_request("GET", "/watch/progress");
    req.query = format!("stream_token={token}");
    assert_eq!(handle_request(&state, &req).status, 401);
    let mut req = bare_request("POST", "/watch/stream-token");
    req.query = format!("stream_token={token}");
    req.body = json!({ "blob_id": blob_hex }).to_string().into_bytes();
    assert_eq!(handle_request(&state, &req).status, 401);
    // The blob endpoint without any credential stays 401.
    let path = format!("/blobs/{blob_hex}");
    assert_eq!(handle_request(&state, &bare_request("GET", &path)).status, 401);
    // Wrong-method on the issue endpoint is 405.
    assert_eq!(handle_request(&state, &signed_get(&parent, "/watch/stream-token", "")).status, 405);
    let _ = std::fs::remove_dir_all(&state.blob_dir);
}

#[test]
fn watch_bad_signatures_refused() {
    let (state, parent, _child) = blob_state("watch-badsig");
    let now = now_epoch();
    let file: Vec<u8> = (0u8..50).collect();
    let blob_hex = seed_watch_item(&state, &parent, file, now);
    let _ = blob_hex;
    let resign = |member: &GroupTestMember, env: &mut Envelope| {
        env.signature = Vec::new();
        let d = validation::compute_envelope_signing_digest(env).unwrap();
        env.signature = device_signing(member).sign(&d).to_bytes().to_vec();
    };
    // Item: record signature corrupted, envelope re-signed -> 403
    // (record-signature check precedes the media-hold check).
    let mut item2 = sample_watch_item(hex_decode(&blob_hex).unwrap(), now);
    item2.item_id = vec![8u8; 16];
    let mut env = crate::watch::build_watch_item_envelope(&parent.ks, "phone", &item2).unwrap();
    let mut rec = crate::proto::WatchLibraryItem::decode(env.payload_ciphertext.as_slice()).unwrap();
    rec.signature[0] ^= 0xFF;
    env.payload_ciphertext = rec.encode_to_vec();
    resign(&parent, &mut env);
    let resp = submit_content(&state, &parent, &env);
    assert_eq!(resp.status, 403, "forged item: {}", String::from_utf8_lossy(&resp.body));
    // Progress: bad record signature -> 403 specifically (no other check precedes it).
    let p = crate::proto::WatchProgress { item_id: vec![7u8; 16], position_seconds: 5, watched: false, updated_at: now + 1, actor_member_pubkey: Vec::new(), actor_device_pubkey: Vec::new(), signature: Vec::new() };
    let mut env = crate::watch::build_watch_progress_envelope(&parent.ks, "phone", &p).unwrap();
    let mut rec = crate::proto::WatchProgress::decode(env.payload_ciphertext.as_slice()).unwrap();
    rec.signature[0] ^= 0xFF;
    env.payload_ciphertext = rec.encode_to_vec();
    resign(&parent, &mut env);
    let resp = submit_content(&state, &parent, &env);
    assert_eq!(resp.status, 403, "forged progress: {}", String::from_utf8_lossy(&resp.body));
    // Progress submitted under another member's auth -> 403.
    let p2 = crate::proto::WatchProgress { item_id: vec![7u8; 16], position_seconds: 6, watched: false, updated_at: now + 2, actor_member_pubkey: Vec::new(), actor_device_pubkey: Vec::new(), signature: Vec::new() };
    let env = crate::watch::build_watch_progress_envelope(&parent.ks, "phone", &p2).unwrap();
    let resp = submit_content(&state, &_child, &env);
    // _child is a different enrolled member; actor != requester.
    assert_eq!(resp.status, 403);
    let _ = std::fs::remove_dir_all(&state.blob_dir);
}

#[test]
fn flat_roles_enroll_super_user_passes_admin_gate() {
    let (state, founder, _recovery) = founder_and_state();
    let newcomer = make_identity(21, 22, "phone", now_epoch());
    let (status, begin) = enroll_begin(&state, &newcomer, "Super");
    assert_eq!(status, 200);
    let code = begin["code"].as_str().unwrap().to_string();
    // Admin enrollment requires the v2 digest signed by the founder.
    let resp = approve_v2_as_parent(
        &state,
        &code,
        &founder,
        &newcomer,
        now_epoch(),
        "super_user",
        None,
    );
    assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
    assert!(
        state
            .store
            .lock()
            .unwrap()
            .member_is_admin(&newcomer.member_pk)
            .unwrap()
    );
}

#[test]
fn flat_roles_change_rules_founder_super_self() {
    let state = empty_state();
    let founder = group_test_member(&state, "Founder");
    let victim = group_test_member(&state, "Victim");
    let super_u = group_test_member(&state, "Super");
    {
        let store = state.store.lock().unwrap();
        store
            .member_role_set(
                &super_u.member_pk,
                crate::family::tables::HouseholdMemberRole::SuperUser,
                None,
                now_epoch(),
            )
            .unwrap();
    }
    let role_path = "/family/roles";
    let set_role = |actor: &GroupTestMember, target: &[u8; 32], role: &str| {
        handle_request(
            &state,
            &signed_json(
                actor,
                "POST",
                role_path,
                json!({
                    "member_pubkey": hex_encode(target),
                    "role": role,
                }),
            ),
        )
    };
    // Super cannot change an admin (founder).
    let resp = set_role(&super_u, &founder.member_pk, "user");
    assert_eq!(resp.status, 403);
    // Founder is immutable even for founder.
    let resp = set_role(&founder, &founder.member_pk, "user");
    assert_eq!(resp.status, 403);
    // No self-change.
    let resp = set_role(&founder, &founder.member_pk, "super_user");
    assert_eq!(resp.status, 403);
    let resp = set_role(&super_u, &super_u.member_pk, "user");
    assert_eq!(resp.status, 403);
    // Founder may demote/promote others (not founder).
    assert_eq!(set_role(&founder, &victim.member_pk, "fledgling").status, 400);
    let sponsor = super_u.member_pk;
    let resp = handle_request(
        &state,
        &signed_json(
            &founder,
            "POST",
            role_path,
            json!({
                "member_pubkey": hex_encode(&victim.member_pk),
                "role": "fledgling",
                "fledgling_sponsor_member_pubkey": hex_encode(&sponsor),
            }),
        ),
    );
    assert_eq!(resp.status, 200);
    let set_v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(
        set_v["fledgling_sponsor_member_pubkey"],
        json!(hex_encode(&sponsor))
    );
    assert_eq!(
        state
            .store
            .lock()
            .unwrap()
            .member_role_get(&victim.member_pk)
            .unwrap(),
        crate::family::tables::HouseholdMemberRole::Fledgling
    );
    let resp = handle_request(&state, &signed_get(&founder, role_path, ""));
    assert_eq!(resp.status, 200);
    let list_v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    let entry = list_v["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["member_pubkey"] == hex_encode(&victim.member_pk))
        .unwrap();
    assert_eq!(
        entry["fledgling_sponsor_member_pubkey"],
        json!(hex_encode(&sponsor))
    );
}

#[test]
fn flat_roles_visibility_gates_and_self_read() {
    let state = empty_state();
    let founder = group_test_member(&state, "Founder");
    let kid = group_test_member(&state, "Kid");
    let stranger = group_test_member(&state, "Stranger");
    assert_eq!(handle_request(&state, &signed_json(&founder, "PUT", "/family/monitoring", json!({"enabled": true}))).status, 200);
    let put = |actor: &GroupTestMember, target: &[u8; 32], level: &str| {
        handle_request(
            &state,
            &signed_json(
                actor,
                "PUT",
                "/family/visibility",
                json!({
                    "member_pubkey": hex_encode(target),
                    "level": level,
                }),
            ),
        )
    };
    assert_eq!(put(&stranger, &kid.member_pk, "full").status, 403);
    assert_eq!(put(&founder, &founder.member_pk, "full").status, 403);
    assert_eq!(put(&founder, &kid.member_pk, "full").status, 200);
    let resp = handle_request(
        &state,
        &signed_get(&kid, "/family/visibility", &format!("member={}", hex_encode(&kid.member_pk))),
    );
    assert_eq!(resp.status, 200);
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["level"], "full");
    assert_eq!(
        handle_request(
            &state,
            &signed_get(
                &stranger,
                "/family/visibility",
                &format!("member={}", hex_encode(&kid.member_pk))
            )
        )
        .status,
        403
    );
}

#[test]
fn visibility_monitored_switch_gates_round_trips_and_fledgling_rejected() {
    // Brief S1b (b), (c), (d) over HTTP.
    let state = empty_state();
    let founder = group_test_member(&state, "Founder");
    let kid = group_test_member(&state, "Kid");
    let kid2 = group_test_member(&state, "Kid2");
    let guest = group_test_member(&state, "Guest");
    {
        let store = state.store.lock().unwrap();
        store
            .member_role_set(
                &guest.member_pk,
                crate::family::tables::HouseholdMemberRole::Fledgling,
                Some(founder.member_pk),
                now_epoch(),
            )
            .unwrap();
        // Pre-existing fledgling row (written before the
        // user-only PUT rule): remains readable, unchanged.
        store
            .visibility_set(
                &guest.member_pk,
                crate::visibility::tables::VisibilityLevel::RecipientsAndTimes,
                false,
                &founder.member_pk,
                now_epoch(),
            )
            .unwrap();
    }
    let put = |_target: &GroupTestMember, body: serde_json::Value| {
        handle_request(&state, &signed_json(&founder, "PUT", "/family/visibility", body))
    };
    // (c) monitored=true is rejected while the household
    // monitoring switch is off — even with level "none".
    let r = put(
        &kid,
        json!({"member_pubkey": hex_encode(&kid.member_pk), "level": "none", "monitored": true}),
    );
    assert_eq!(r.status, 403, "monitored gate: {}", String::from_utf8_lossy(&r.body));
    // A non-bool monitored is a clear 400.
    let r = put(
        &kid,
        json!({"member_pubkey": hex_encode(&kid.member_pk), "level": "none", "monitored": "yes"}),
    );
    assert_eq!(r.status, 400);
    // Turn the household switch on.
    assert_eq!(
        handle_request(&state, &signed_json(&founder, "PUT", "/family/monitoring", json!({"enabled": true}))).status,
        200
    );
    // (d) A fledgling (guest) target is rejected on PUT...
    let r = put(
        &guest,
        json!({"member_pubkey": hex_encode(&guest.member_pk), "level": "full", "monitored": true}),
    );
    assert_eq!(r.status, 403, "fledgling put: {}", String::from_utf8_lossy(&r.body));
    assert!(
        String::from_utf8_lossy(&r.body).contains("fledgling"),
        "fledgling error must be clear: {}",
        String::from_utf8_lossy(&r.body)
    );
    // ...while its pre-existing row stays readable via GET.
    let r = handle_request(
        &state,
        &signed_get(&founder, "/family/visibility", &format!("member={}", hex_encode(&guest.member_pk))),
    );
    assert_eq!(r.status, 200);
    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["level"], "recipients_and_times");
    assert_eq!(v["monitored"], false);

    // (b) PUT monitored=true round-trips through GET, for an
    // admin listing all rows and for the kid reading their own.
    let r = put(
        &kid,
        json!({"member_pubkey": hex_encode(&kid.member_pk), "level": "full", "monitored": true}),
    );
    assert_eq!(r.status, 200, "user put: {}", String::from_utf8_lossy(&r.body));
    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["monitored"], true);
    assert_eq!(v["level"], "full");
    let r = handle_request(&state, &signed_get(&founder, "/family/visibility", ""));
    assert_eq!(r.status, 200);
    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    let row = v["visibility"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["member_pubkey"] == hex_encode(&kid.member_pk))
        .unwrap();
    assert_eq!(row["monitored"], true);
    let r = handle_request(
        &state,
        &signed_get(&kid, "/family/visibility", &format!("member={}", hex_encode(&kid.member_pk))),
    );
    assert_eq!(r.status, 200);
    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["monitored"], true);
    assert_eq!(v["level"], "full");

    // Absent `monitored` keeps the stored value...
    let r = put(
        &kid,
        json!({"member_pubkey": hex_encode(&kid.member_pk), "level": "recipients_and_times"}),
    );
    assert_eq!(r.status, 200);
    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["monitored"], true);
    // ...and absent on a member with no row yet means false.
    let r = put(
        &kid2,
        json!({"member_pubkey": hex_encode(&kid2.member_pk), "level": "full"}),
    );
    assert_eq!(r.status, 200);
    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["monitored"], false);
    let r = handle_request(
        &state,
        &signed_get(&kid2, "/family/visibility", &format!("member={}", hex_encode(&kid2.member_pk))),
    );
    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["monitored"], false);
}

#[test]
fn monitoring_founder_only_default_off_and_visibility_gate() {
    let state = empty_state();
    let founder = group_test_member(&state, "Founder");
    let super_user = group_test_member(&state, "Super");
    let kid = group_test_member(&state, "Kid");
    { let s = state.store.lock().unwrap(); s.member_role_set(&super_user.member_pk, crate::family::tables::HouseholdMemberRole::SuperUser, None, now_epoch()).unwrap(); }
    let mon = |a: &GroupTestMember, en: bool| handle_request(&state, &signed_json(a, "PUT", "/family/monitoring", json!({"enabled": en})));
    let vis = |a: &GroupTestMember, lvl: &str| handle_request(&state, &signed_json(a, "PUT", "/family/visibility", json!({"member_pubkey": hex_encode(&kid.member_pk), "level": lvl})));
    // Default OFF readable by any enrolled member.
    let r = handle_request(&state, &signed_get(&kid, "/family/monitoring", ""));
    assert_eq!(r.status, 200);
    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["enabled"], false);
    // super_user and plain user refused; founder allowed.
    assert_eq!(mon(&super_user, true).status, 403);
    assert_eq!(mon(&kid, true).status, 403);
    // Visibility >none refused while OFF, none allowed.
    assert_eq!(vis(&founder, "full").status, 403);
    assert_eq!(vis(&founder, "none").status, 200);
    assert_eq!(mon(&founder, true).status, 200);
    let r = handle_request(&state, &signed_get(&kid, "/family/monitoring", ""));
    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["enabled"], true);
    assert_eq!(v["set_by"], hex_encode(&founder.member_pk));
    assert_eq!(vis(&founder, "full").status, 200);
    // Stored full but effective none after founder turns OFF.
    assert_eq!(mon(&founder, false).status, 200);
    let r = handle_request(&state, &signed_get(&founder, "/family/visibility", ""));
    assert_eq!(r.status, 200);
    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["monitoring_enabled"], false);
    let row = v["visibility"].as_array().unwrap().iter().find(|x| x["member_pubkey"] == hex_encode(&kid.member_pk)).unwrap();
    assert_eq!(row["level"], "full");
    assert_eq!(row["effective_level"], "none");
    // Single-member read also reports effective none.
    let r = handle_request(&state, &signed_get(&kid, "/family/visibility", &format!("member={}", hex_encode(&kid.member_pk))));
    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["level"], "full");
    assert_eq!(v["effective_level"], "none");
}

#[test]
fn health_includes_reader_pubkey_alongside_node_pubkey() {
    let mut state = empty_state();
    let node_pk = [0x11u8; 32];
    let reader_pk = [0x22u8; 32];
    assert_ne!(node_pk, reader_pk);
    state.node_pubkey = Some(node_pk);
    state.reader_pubkey = Some(reader_pk);
    let resp = handle_request(&state, &bare_request("GET", "/health"));
    assert_eq!(resp.status, 200);
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["node_pubkey"], hex_encode(&node_pk));
    assert_eq!(v["reader_pubkey"], hex_encode(&reader_pk));
}

#[test]
fn monitoring_roster_merge_founder_attribution_newest_wins() {
    use ed25519_dalek::SigningKey;
    let node = SigningKey::from_bytes(&[0xE3; 32]);
    let node_pk = node.verifying_key().to_bytes();
    let state = empty_state();
    let founder = group_test_member(&state, "Founder");
    let kid = group_test_member(&state, "Kid");
    let _ = kid;
    { let s = state.store.lock().unwrap(); s.monitoring_set(true, &founder.member_pk, 1_800_000_100).unwrap(); }
    let snapshot = { let s = state.store.lock().unwrap(); crate::sync::roster_snapshot_response_json(&s, &node_pk, &node, now_epoch()).unwrap() };
    assert_eq!(snapshot["monitoring"]["enabled"], true);
    assert_eq!(snapshot["monitoring"]["set_by"], hex_encode(&founder.member_pk));
    let peer = Store::open_in_memory().unwrap();
    peer.init_schema().unwrap();
    peer.user_register_with_role(&founder.member_pk, "Founder", crate::family::tables::HouseholdMemberRole::Founder).unwrap();
    peer.gossip_peers_add_or_update("peer-a", 9000, 9443, None).unwrap();
    peer.node_trust_add(&node_pk, Some("peer-a"), "seed").unwrap();
    let report = crate::sync::apply_peer_roster_snapshot(&peer, &snapshot).unwrap();
    assert!(report.monitoring_applied);
    assert!(peer.monitoring_enabled().unwrap());
    // Peer holds NEWER founder value: older snapshot must not overwrite.
    peer.monitoring_set(false, &founder.member_pk, 1_800_000_200).unwrap();
    let report2 = crate::sync::apply_peer_roster_snapshot(&peer, &snapshot).unwrap();
    assert!(!report2.monitoring_applied);
    assert!(!peer.monitoring_enabled().unwrap());
    // Non-founder attribution refused via direct merge.
    assert!(!peer.roster_merge_monitoring(&crate::monitoring::tables::MonitoringSetting { enabled: true, set_by: Some(kid.member_pk), updated_at: 1_800_000_300 }).unwrap());
    assert!(!peer.monitoring_enabled().unwrap());
}

/// Brief S4 (a), (b), (c), (f): authorization fails closed.
#[test]
fn monitoring_gates_fail_closed() {
    use crate::visibility::tables::VisibilityLevel;
    use crate::family::tables::HouseholdMemberRole;
    let state = empty_state();
    let founder = group_test_member(&state, "Founder");
    let admin = group_test_member(&state, "Admin");
    let kid = group_test_member(&state, "Kid");
    let stranger = group_test_member(&state, "Stranger");
    let guest = group_test_member(&state, "Guest");
    let now = now_epoch();
    {
        let store = state.store.lock().unwrap();
        store.member_role_set(&admin.member_pk, HouseholdMemberRole::SuperUser, None, now).unwrap();
        store.member_role_set(&guest.member_pk, HouseholdMemberRole::Fledgling, Some(founder.member_pk), now).unwrap();
        store.monitoring_set(true, &founder.member_pk, now).unwrap();
        store.visibility_set(&kid.member_pk, VisibilityLevel::Full, true, &founder.member_pk, now).unwrap();
        // Even a directly stored Full row must not serve a fledgling/admin target.
        store.visibility_set(&guest.member_pk, VisibilityLevel::Full, true, &founder.member_pk, now).unwrap();
        store.visibility_set(&admin.member_pk, VisibilityLevel::Full, true, &founder.member_pk, now).unwrap();
        store.conversation_member_add(&[0x6Au8; 16], &kid.member_pk, now).unwrap();
    }
    let gid_hex = hex_encode(&[0x6Au8; 16]);
    let paths: Vec<(String, String)> = vec![
        ("/monitoring/conversations".into(), format!("member={}", hex_encode(&kid.member_pk))),
        ("/monitoring/thread".into(), format!("member={}&group={gid_hex}", hex_encode(&kid.member_pk))),
        ("/monitoring/messages".into(), format!("member={}", hex_encode(&kid.member_pk))),
        ("/monitoring/flags".into(), format!("member={}", hex_encode(&kid.member_pk))),
    ];
    let get = |actor: &GroupTestMember, path: &str, query: &str| {
        handle_request(&state, &signed_get(actor, path, query)).status
    };
    // (a) non-admin callers -> 403 everywhere; super user is an admin.
    for (path, query) in &paths {
        assert_eq!(get(&kid, path, query), 403, "kid caller {path}");
        assert_eq!(get(&stranger, path, query), 403, "user caller {path}");
        assert_eq!(get(&admin, path, query), 200, "super user caller {path}");
    }
    let set_vis = |level: VisibilityLevel, monitored: bool| {
        state.store.lock().unwrap().visibility_set(&kid.member_pk, level, monitored, &founder.member_pk, now_epoch()).unwrap();
    };
    // (b) level None / monitored off / master off -> 403.
    set_vis(VisibilityLevel::None, true);
    for (path, query) in &paths { assert_eq!(get(&founder, path, query), 403, "none {path}"); }
    set_vis(VisibilityLevel::Full, false);
    for (path, query) in &paths { assert_eq!(get(&founder, path, query), 403, "unmonitored {path}"); }
    set_vis(VisibilityLevel::Full, true);
    state.store.lock().unwrap().monitoring_set(false, &founder.member_pk, now_epoch()).unwrap();
    for (path, query) in &paths { assert_eq!(get(&founder, path, query), 403, "master off {path}"); }
    state.store.lock().unwrap().monitoring_set(true, &founder.member_pk, now_epoch()).unwrap();
    // (c) metadata level: conversations + flags OK, bodies refused.
    set_vis(VisibilityLevel::RecipientsAndTimes, true);
    assert_eq!(get(&founder, "/monitoring/conversations", &paths[0].1), 200);
    assert_eq!(get(&founder, "/monitoring/flags", &paths[3].1), 200);
    assert_eq!(get(&founder, "/monitoring/thread", &paths[1].1), 403);
    assert_eq!(get(&founder, "/monitoring/messages", &paths[2].1), 403);
    // (f) fledgling and admin targets are never served.
    set_vis(VisibilityLevel::Full, true);
    for target in [&guest, &admin, &founder] {
        let query = format!("member={}", hex_encode(&target.member_pk));
        assert_eq!(get(&founder, "/monitoring/conversations", &query), 403);
        assert_eq!(get(&founder, "/monitoring/flags", &query), 403);
    }
}

/// Brief S4 (d), (e) plus conversation/message shapes and thread paging.
#[test]
fn monitoring_full_thread_decrypts_for_parent_and_flags_jump() {
    use crate::proto::{MessageHeader, MessageRecipientKeyWrap};
    use crate::visibility::tables::VisibilityLevel;
    let state = empty_state();
    let founder = group_test_member(&state, "Founder");
    let kid = group_test_member(&state, "Kid");
    let alice = group_test_member(&state, "Alice");
    let bob = group_test_member(&state, "Bob");
    let now = now_epoch();
    let group: [u8; 16] = [0x6A; 16];
    let dm: [u8; 16] = [0x6B; 16];
    {
        let store = state.store.lock().unwrap();
        store.monitoring_set(true, &founder.member_pk, now).unwrap();
        store.visibility_set(&kid.member_pk, VisibilityLevel::Full, true, &founder.member_pk, now).unwrap();
        store.group_create(&group, "friends", &alice.member_pk, now).unwrap();
        for m in [&alice, &bob, &kid] {
            store.conversation_member_add(&group, &m.member_pk, now).unwrap();
        }
        for m in [&alice, &kid] {
            store.conversation_member_add(&dm, &m.member_pk, now).unwrap();
        }
    }
    // S2 machinery: start alice's session at Full, founder (admin,
    // non-member) receives a share; founder accepts it.
    let start_and_accept_all = |gid: &[u8; 16]| -> [u8; 16] {
        let store = state.store.lock().unwrap();
        let started = crate::sessions::start_session(&store, &alice.ks, "phone", gid, now_epoch()).unwrap();
        assert!(started.distribution.full_parents.contains(&founder.member_pk));
        for recipient in [&bob, &kid, &founder] {
            if recipient.member_pk == bob.member_pk && *gid == dm { continue; }
            let envelope = started.shares.iter().find(|e| {
                e.header.as_ref().unwrap().recipients_pubkey == vec![recipient.device_pk.to_vec()]
            }).expect("share for recipient");
            crate::sessions::accept_share(&store, envelope, &recipient.ks, "phone", now_epoch()).unwrap();
        }
        started.session_id
    };
    let group_session = start_and_accept_all(&group);
    let dm_session = start_and_accept_all(&dm);
    let send = |session: &[u8; 16], gid: &[u8; 16], recipients: &[&GroupTestMember], text: &str| {
        let msg = encrypt_group_msg(&state, &alice, session, gid, recipients, text);
        assert_eq!(submit(&state, &alice, &msg).status, 202, "submit {text}");
        msg
    };
    let sent1 = send(&group_session, &group, &[&alice, &bob, &kid], "first group note");
    let sent2 = send(&group_session, &group, &[&alice, &bob, &kid], "second group note");
    send(&dm_session, &dm, &[&alice, &kid], "dm note");
    let get_json = |actor: &GroupTestMember, path: &str, query: &str| -> (u16, serde_json::Value) {
        let r = handle_request(&state, &signed_get(actor, path, query));
        let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap_or(serde_json::Value::Null);
        (r.status, v)
    };
    let kid_hex = hex_encode(&kid.member_pk);
    // Conversations: group + dm, metadata shape.
    let (status, v) = get_json(&founder, "/monitoring/conversations", &format!("member={kid_hex}"));
    assert_eq!(status, 200, "{v}");
    assert_eq!(v["level"], "full");
    let convs = v["conversations"].as_array().unwrap();
    assert_eq!(convs.len(), 2, "{v}");
    let g = convs.iter().find(|c| c["group_id"] == hex_encode(&group)).unwrap();
    assert_eq!(g["kind"], "group");
    assert_eq!(g["message_count"], 2);
    assert!(g["counterparties"].as_array().unwrap().contains(&json!(hex_encode(&alice.member_pk))));
    assert!(g["counterparties"].as_array().unwrap().contains(&json!(hex_encode(&bob.member_pk))));
    assert!(!g["counterparties"].as_array().unwrap().contains(&json!(kid_hex)));
    assert!(g["last_activity"].as_u64().unwrap() >= sent2.header.as_ref().unwrap().timestamp);
    let d = convs.iter().find(|c| c["group_id"] == hex_encode(&dm)).unwrap();
    assert_eq!(d["kind"], "dm");
    assert_eq!(d["counterparties"], json!([hex_encode(&alice.member_pk)]));
    assert_eq!(d["message_count"], 1);
    // (d) Thread: envelopes in order, exactly as stored.
    let (status, v) = get_json(&founder, "/monitoring/thread", &format!("member={kid_hex}&group={}", hex_encode(&group)));
    assert_eq!(status, 200, "{v}");
    let msgs = v["messages"].as_array().unwrap();
    assert_eq!(msgs.len(), 2, "{v}");
    assert!(msgs[0]["id"].as_i64().unwrap() < msgs[1]["id"].as_i64().unwrap());
    assert_eq!(msgs[0]["sender_member_pubkey"], hex_encode(&alice.member_pk));
    assert_eq!(msgs[0]["sender_device_pubkey"], hex_encode(&alice.device_pk));
    assert_eq!(msgs[0]["envelope"]["payload_ciphertext"], hex_encode(&sent1.payload_ciphertext));
    assert_eq!(msgs[1]["envelope"]["payload_ciphertext"], hex_encode(&sent2.payload_ciphertext));
    assert_eq!(msgs[0]["envelope"]["session_id"], hex_encode(&group_session));
    // Reconstruct the first returned envelope and decrypt it as the parent device.
    let rec = &msgs[0];
    let env = &rec["envelope"];
    let hexf = |val: &serde_json::Value| -> Vec<u8> { val.as_str().and_then(hex_decode).unwrap_or_default() };
    let rebuilt = Message {
        oversight: None,
        header: Some(MessageHeader {
            version: env["version"].as_u64().unwrap() as u32,
            timestamp: rec["timestamp"].as_u64().unwrap(),
            sender_pubkey: hexf(&rec["sender_member_pubkey"]),
            recipients_pubkey: env["recipients_pubkey"].as_array().unwrap().iter().map(|x| hexf(x)).collect(),
            group_id: hexf(&rec["group_id"]),
        }),
        payload_nonce: hexf(&env["payload_nonce"]),
        ephemeral_pubkey: hexf(&env["ephemeral_pubkey"]),
        payload_ciphertext: hexf(&env["payload_ciphertext"]),
        keywraps: env["keywraps"].as_array().unwrap().iter().map(|w| MessageRecipientKeyWrap {
            recipient_pubkey: hexf(&w["recipient_pubkey"]),
            key_nonce: hexf(&w["key_nonce"]),
            wrapped_key: hexf(&w["wrapped_key"]),
        }).collect(),
        signature: hexf(&env["signature"]),
        session_id: hexf(&env["session_id"]),
        message_index: env["message_index"].as_u64().unwrap(),
    };
    assert_eq!(decrypt_text(&state, &founder, &rebuilt).unwrap(), "first group note");
    // Paging: limit takes the newest page; before walks backwards.
    let second_id = msgs[1]["id"].as_i64().unwrap();
    let (status, v) = get_json(&founder, "/monitoring/thread", &format!("member={kid_hex}&group={}&limit=1", hex_encode(&group)));
    assert_eq!(status, 200);
    assert_eq!(v["messages"].as_array().unwrap().len(), 1);
    assert_eq!(v["messages"][0]["id"].as_i64().unwrap(), second_id);
    let (status, v) = get_json(&founder, "/monitoring/thread", &format!("member={kid_hex}&group={}&before={second_id}", hex_encode(&group)));
    assert_eq!(status, 200);
    assert_eq!(v["messages"].as_array().unwrap().len(), 1);
    assert_eq!(v["messages"][0]["id"].as_i64().unwrap(), msgs[0]["id"].as_i64().unwrap());
    // Recent across all conversations, newest first.
    let (status, v) = get_json(&founder, "/monitoring/messages", &format!("member={kid_hex}"));
    assert_eq!(status, 200, "{v}");
    assert_eq!(v["messages"].as_array().unwrap().len(), 3);
    // (e) A seeded flag returns with its jump-to fields.
    let first_id = msgs[0]["id"].as_i64().unwrap();
    {
        let store = state.store.lock().unwrap();
        store.monitoring_flag_insert(&[0xF1u8; 16], &kid.member_pk, Some(&group), first_id, Some(&alice.member_pk), "test_category", 0.87, now + 5).unwrap();
    }
    let (status, v) = get_json(&founder, "/monitoring/flags", &format!("member={kid_hex}"));
    assert_eq!(status, 200, "{v}");
    let flags = v["flags"].as_array().unwrap();
    assert_eq!(flags.len(), 1);
    assert_eq!(flags[0]["flag_id"], hex_encode(&[0xF1u8; 16]));
    assert_eq!(flags[0]["child_member"], kid_hex);
    assert_eq!(flags[0]["group_id"], hex_encode(&group));
    assert_eq!(flags[0]["message_id"], first_id);
    assert_eq!(flags[0]["sender_member"], hex_encode(&alice.member_pk));
    assert_eq!(flags[0]["category"], "test_category");
    assert!((flags[0]["score"].as_f64().unwrap() - 0.87).abs() < 1e-9);
    assert_eq!(flags[0]["created_at"], now + 5);
}

/// Brief S4b: the 32-byte digest a flag points at appears as
/// `message_id` on the thread/messages record for that message.
#[test]
fn monitoring_message_id_matches_flag_on_thread_and_messages() {
    use crate::visibility::tables::VisibilityLevel;
    let state = empty_state();
    let founder = group_test_member(&state, "Founder");
    let kid = group_test_member(&state, "Kid");
    let alice = group_test_member(&state, "Alice");
    let bob = group_test_member(&state, "Bob");
    let now = now_epoch();
    let group: [u8; 16] = [0x6A; 16];
    {
        let store = state.store.lock().unwrap();
        store.monitoring_set(true, &founder.member_pk, now).unwrap();
        store.visibility_set(&kid.member_pk, VisibilityLevel::Full, true, &founder.member_pk, now).unwrap();
        store.group_create(&group, "friends", &alice.member_pk, now).unwrap();
        for m in [&alice, &bob, &kid] {
            store.conversation_member_add(&group, &m.member_pk, now).unwrap();
        }
    }
    let group_session: [u8; 16] = {
        let store = state.store.lock().unwrap();
        let started = crate::sessions::start_session(&store, &alice.ks, "phone", &group, now_epoch()).unwrap();
        assert!(started.distribution.full_parents.contains(&founder.member_pk));
        for recipient in [&bob, &kid, &founder] {
            let envelope = started.shares.iter().find(|e| {
                e.header.as_ref().unwrap().recipients_pubkey == vec![recipient.device_pk.to_vec()]
            }).expect("share for recipient");
            crate::sessions::accept_share(&store, envelope, &recipient.ks, "phone", now_epoch()).unwrap();
        }
        started.session_id
    };
    let send = |session: &[u8; 16], text: &str| {
        let msg = encrypt_group_msg(&state, &alice, session, &group, &[&alice, &bob, &kid], text);
        assert_eq!(submit(&state, &alice, &msg).status, 202, "submit {text}");
        msg
    };
    let sent1 = send(&group_session, "flagged group note");
    let sent2 = send(&group_session, "other group note");
    // The flag's 32-byte id, computed the way the scanner does.
    let expected_digest = crate::messages::tables::message_store_compute_digest(&sent1);
    let expected_hex = hex_encode(&expected_digest);
    assert_eq!(expected_hex.len(), 64);
    assert!(expected_hex.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
    assert_ne!(expected_hex, hex_encode(&crate::messages::tables::message_store_compute_digest(&sent2)));
    {
        let store = state.store.lock().unwrap();
        store.connection().execute(
            "INSERT INTO monitoring_flags (flag_id, child_member, group_id, message_id, sender_member, category, score, created_at, envelope_id, envelope_digest, payload) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0, ?9, ?10)",
            rusqlite::params![
                crate::scanner::flag_id_for(&expected_digest, &kid.member_pk, "test_category"),
                &kid.member_pk[..],
                &group[..],
                &expected_digest[..],
                &alice.member_pk[..],
                "test_category",
                0.87f64,
                (now + 5) as i64,
                &b""[..],
                &b""[..]
            ],
        ).unwrap();
    }
    let get_json = |actor: &GroupTestMember, path: &str, query: &str| -> (u16, serde_json::Value) {
        let r = handle_request(&state, &signed_get(actor, path, query));
        let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap_or(serde_json::Value::Null);
        (r.status, v)
    };
    let kid_hex = hex_encode(&kid.member_pk);
    // Read the flag back: its message_id is the hex digest.
    let (status, v) = get_json(&founder, "/monitoring/flags", &format!("member={kid_hex}"));
    assert_eq!(status, 200, "{v}");
    let flags = v["flags"].as_array().unwrap();
    assert_eq!(flags.len(), 1, "{v}");
    let flag_message_id = flags[0]["message_id"].as_str().unwrap().to_string();
    assert_eq!(flag_message_id, expected_hex);
    // Thread: exactly one record carries the flag's message_id,
    // and it is the record for the seeded (first) message.
    let (status, v) = get_json(&founder, "/monitoring/thread", &format!("member={kid_hex}&group={}", hex_encode(&group)));
    assert_eq!(status, 200, "{v}");
    let msgs = v["messages"].as_array().unwrap();
    assert_eq!(msgs.len(), 2, "{v}");
    let matches: Vec<&serde_json::Value> = msgs.iter().filter(|m| m["message_id"] == flag_message_id).collect();
    assert_eq!(matches.len(), 1, "{v}");
    assert_eq!(matches[0]["id"], msgs[0]["id"]);
    assert_eq!(matches[0]["envelope"]["payload_ciphertext"], hex_encode(&sent1.payload_ciphertext));
    // Recent messages: the same record carries the same id.
    let (status, v) = get_json(&founder, "/monitoring/messages", &format!("member={kid_hex}"));
    assert_eq!(status, 200, "{v}");
    let recent = v["messages"].as_array().unwrap();
    assert_eq!(recent.len(), 2, "{v}");
    let recent_matches: Vec<&serde_json::Value> = recent.iter().filter(|m| m["message_id"] == flag_message_id).collect();
    assert_eq!(recent_matches.len(), 1, "{v}");
    assert_eq!(recent_matches[0]["id"], matches[0]["id"]);
}

#[test]
fn flat_roles_roster_merge_carries_roles_and_visibility() {
    use ed25519_dalek::SigningKey;

    let node = SigningKey::from_bytes(&[0xE2; 32]);
    let node_pk = node.verifying_key().to_bytes();
    let state = empty_state();
    let founder = group_test_member(&state, "Founder");
    let kid = group_test_member(&state, "Kid");
    {
        let store = state.store.lock().unwrap();
        store
            .visibility_set(
                &kid.member_pk,
                crate::visibility::tables::VisibilityLevel::RecipientsAndTimes,
                true,
                &founder.member_pk,
                1_800_000_000,
            )
            .unwrap();
        store
            .member_role_set(
                &kid.member_pk,
                crate::family::tables::HouseholdMemberRole::Fledgling,
                Some(founder.member_pk),
                1_800_000_010,
            )
            .unwrap();
    }
    let snapshot = {
        let store = state.store.lock().unwrap();
        crate::sync::roster_snapshot_response_json(&store, &node_pk, &node, now_epoch())
            .unwrap()
    };
    assert_eq!(snapshot["version"], 2);
    let users = snapshot["users"].as_array().unwrap();
    let kid_json = users
        .iter()
        .find(|u| u["pubkey"].as_str() == Some(&hex_encode(&kid.member_pk)))
        .unwrap();
    assert_eq!(kid_json["role"], "fledgling");
    assert!(snapshot["visibility_settings"].as_array().unwrap().len() >= 1);
    // (e) Roster export carries the per-kid Monitored flag.
    let vis_json = snapshot["visibility_settings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["child_member_pubkey"] == hex_encode(&kid.member_pk))
        .unwrap();
    assert_eq!(vis_json["monitored"], true);

    let peer = Store::open_in_memory().unwrap();
    peer.init_schema().unwrap();
    let local_founder = [0xF0u8; 32];
    peer.user_register_with_role(
        &local_founder,
        "PeerFounder",
        crate::family::tables::HouseholdMemberRole::Founder,
    )
    .unwrap();
    peer.gossip_peers_add_or_update("peer-a", 9000, 9443, None)
        .unwrap();
    peer.node_trust_add(&node_pk, Some("peer-a"), "seed")
        .unwrap();
    let report = crate::sync::apply_peer_roster_snapshot(&peer, &snapshot).unwrap();
    assert!(report.users_inserted + report.users_updated >= 1);
    assert!(report.visibility_inserted + report.visibility_updated >= 1);
    assert_eq!(
        peer.member_role_get(&kid.member_pk).unwrap(),
        crate::family::tables::HouseholdMemberRole::Fledgling
    );
    assert_eq!(
        peer.visibility_get(&kid.member_pk).unwrap(),
        crate::visibility::tables::VisibilityLevel::RecipientsAndTimes
    );
    // (e) Roster merge carries the flag to the peer.
    assert!(peer.visibility_monitored_get(&kid.member_pk).unwrap());
}

#[test]
fn family_remove_founder_removes_user_full_effect() {
    let state = empty_state();
    let founder = group_test_member(&state, "Founder");
    let victim = group_test_member(&state, "Victim");
    {
        let store = state.store.lock().unwrap();
        store
            .member_role_set(
                &founder.member_pk,
                crate::family::tables::HouseholdMemberRole::Founder,
                None,
                now_epoch(),
            )
            .unwrap();
    }
    assert_eq!(route("/family/remove"), Route::FamilyRemove);
    // Victim sends a record to the founder before removal.
    let mut msg = Message {
        header: Some(crate::proto::MessageHeader {
            version: 1,
            timestamp: now_epoch(),
            sender_pubkey: victim.member_pk.to_vec(),
            recipients_pubkey: vec![founder.member_pk.to_vec()],
            group_id: Vec::new(),
        }),
        payload_nonce: vec![9u8; 24],
        ephemeral_pubkey: vec![8u8; 32],
        payload_ciphertext: b"sent before removal".to_vec(),
        keywraps: Vec::new(),
        signature: Vec::new(),
        session_id: Vec::new(),
        message_index: 0,
        oversight: None,
    };
    let digest = validation::compute_message_signing_digest(&msg).unwrap();
    msg.signature = victim.signing.sign(&digest).to_bytes().to_vec();
    assert_eq!(submit(&state, &victim, &msg).status, 202);
    // Victim's own room (group they created).
    let (status, created) = create_group(&state, &victim, "VictimRoom", &[&founder]);
    assert_eq!(status, 200, "create: {created}");
    let (room_id, _room_hex) = group_id_of(&created);

    let resp = handle_request(
        &state,
        &signed_json(
            &founder,
            "POST",
            "/family/remove",
            json!({ "member_pubkey": hex_encode(&victim.member_pk) }),
        ),
    );
    assert_eq!(resp.status, 200, "remove: {}", String::from_utf8_lossy(&resp.body));
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["status"], "removed");
    assert_eq!(v["member_pubkey"], hex_encode(&victim.member_pk));
    assert_eq!(v["removed_by"], hex_encode(&founder.member_pk));
    assert!(v["removed_at"].as_u64().unwrap() > 0);

    {
        let store = state.store.lock().unwrap();
        assert!(!store.user_exists(&victim.member_pk).unwrap());
        let removal = store.member_removal_get(&victim.member_pk).unwrap().unwrap();
        assert_eq!(removal.removed_by, founder.member_pk);
        // Devices dropped (revoked, rows kept).
        let devices = store.device_list(&victim.member_pk).unwrap();
        assert!(!devices.is_empty());
        assert!(devices
            .iter()
            .all(|d| d.status == crate::devices::tables::DeviceStatus::Revoked));
        assert!(!store
            .device_is_trusted(&victim.member_pk, &victim.device_pk, now_epoch())
            .unwrap());
        // Room archived, not deleted; membership dropped.
        let room = store.group_get(&room_id).unwrap().unwrap();
        assert!(room.archived_at.is_some());
        assert!(!store
            .conversation_members(&room_id)
            .unwrap()
            .contains(&victim.member_pk));
    }
    // Disappears from the active roster.
    let users = handle_request(&state, &signed_get(&founder, "/users", ""));
    assert_eq!(users.status, 200);
    assert!(!String::from_utf8_lossy(&users.body).contains("Victim"));
    let roles = handle_request(&state, &signed_get(&founder, "/family/roles", ""));
    assert_eq!(roles.status, 200);
    assert!(!String::from_utf8_lossy(&roles.body).contains(&hex_encode(&victim.member_pk)));
    // Removed member's signed requests fail auth.
    assert_eq!(
        handle_request(&state, &signed_get(&victim, "/users", "")).status,
        401
    );
    // Records they already sent stay readable by the founder.
    let recent = fetch_recent(&state, &founder);
    assert!(recent.iter().any(|m| {
        m.header.as_ref().unwrap().sender_pubkey == victim.member_pk.to_vec()
    }));
    // Second removal is an idempotent already_removed.
    let again = handle_request(
        &state,
        &signed_json(
            &founder,
            "POST",
            "/family/remove",
            json!({ "member_pubkey": hex_encode(&victim.member_pk) }),
        ),
    );
    assert_eq!(again.status, 200);
    let v: serde_json::Value = serde_json::from_slice(&again.body).unwrap();
    assert_eq!(v["status"], "already_removed");
}

/// A family with everyone the rules tell apart, in a fixed order.
fn capability_family() -> (ApiState, Vec<(&'static str, GroupTestMember)>) {
    use crate::family::tables::HouseholdMemberRole as Role;
    use crate::family::tables::MembershipKind;
    let state = empty_state();
    let people: Vec<(&'static str, GroupTestMember)> =
        ["founder", "super", "super2", "helper", "kid", "kid2", "fledgling"]
            .into_iter()
            .map(|name| (name, group_test_member(&state, name)))
            .collect();
    let now = now_epoch();
    let store = state.store.lock().unwrap();
    for (name, who) in &people {
        let (role, sponsor) = match *name {
            "founder" => (Role::Founder, None),
            "super" | "super2" => (Role::SuperUser, None),
            "fledgling" => (Role::Fledgling, Some(people[0].1.member_pk)),
            _ => (Role::User, None),
        };
        store.member_role_set(&who.member_pk, role, sponsor, now).unwrap();
        if *name == "helper" {
            store.member_membership_kind_set(&who.member_pk, MembershipKind::Helper, now).unwrap();
        }
    }
    store.monitoring_set(true, &people[0].1.member_pk, now).unwrap();
    drop(store);
    (state, people)
}

fn get_json(state: &ApiState, who: &GroupTestMember, path: &str) -> serde_json::Value {
    let resp = handle_request(state, &signed_get(who, path, ""));
    assert_eq!(resp.status, 200, "{path}: {}", String::from_utf8_lossy(&resp.body));
    serde_json::from_slice(&resp.body).unwrap()
}

/// The promise of the capability flags: whatever the box tells a
/// phone, it then does. Every person, about every person, for
/// every per-person action, against the real endpoints.
#[test]
fn member_capability_flags_match_what_the_box_allows() {
    let (_, names) = capability_family();
    let mut checked = 0;
    for actor_i in 0..names.len() {
        for target_i in 0..names.len() {
            for action in ["super_user", "user", "fledgling", "remove", "monitor", "revoke"] {
                // Actions change the family, so each starts fresh.
                let (state, people) = capability_family();
                let (actor_name, actor) = &people[actor_i];
                let (target_name, target) = &people[target_i];
                let target_hex = hex_encode(&target.member_pk);
                let listed = get_json(&state, actor, "/family/roles");
                let caps = listed["members"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|m| m["member_pubkey"] == target_hex)
                    .unwrap()["capabilities"]
                    .clone();
                let (flag, request) = match action {
                    "remove" => (
                        caps["can_remove"].as_bool().unwrap(),
                        signed_json(actor, "POST", "/family/remove", json!({"member_pubkey": target_hex})),
                    ),
                    "monitor" => (
                        caps["can_monitor"].as_bool().unwrap(),
                        signed_json(actor, "PUT", "/family/visibility",
                            json!({"member_pubkey": target_hex, "level": "full"})),
                    ),
                    // The flag is about the person; the one phone a
                    // founder cannot take off is the one that signs.
                    "revoke" if actor_i == target_i => continue,
                    "revoke" => {
                        let ts = now_epoch();
                        let digest = crate::identity::device_revocation_digest(
                            &target.member_pk, &target.device_pk, ts, "",
                        );
                        let mut req = bare_request("POST", "/devices/revoke");
                        req.body = json!({
                            "member_pubkey": target_hex,
                            "device_pubkey": hex_encode(&target.device_pk),
                            "reason": "",
                            "founder_member_pubkey": hex_encode(&actor.member_pk),
                            "founder_device_pubkey": hex_encode(&actor.device_pk),
                            "timestamp": ts,
                            "signature": hex_encode(&device_signing(actor).sign(&digest).to_bytes()),
                        })
                        .to_string()
                        .into_bytes();
                        (caps["can_revoke_devices"].as_bool().unwrap(), req)
                    }
                    role => {
                        let mut body = json!({"member_pubkey": target_hex, "role": role});
                        if role == "fledgling" {
                            body["fledgling_sponsor_member_pubkey"] =
                                json!(hex_encode(&people[0].1.member_pk));
                        }
                        (
                            caps["assignable_roles"].as_array().unwrap().contains(&json!(role)),
                            signed_json(actor, "POST", "/family/roles", body),
                        )
                    }
                };
                let resp = handle_request(&state, &request);
                let body = String::from_utf8_lossy(&resp.body).into_owned();
                assert_eq!(
                    flag,
                    resp.status == 200,
                    "{actor_name} -> {target_name}: {action}: flag {flag}, box {} {body}",
                    resp.status
                );
                if !flag {
                    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
                    assert!(v["error"].as_str().is_some_and(|m| !m.is_empty()), "{body}");
                    assert!(v["code"].as_str().is_some_and(|c| !c.is_empty()), "{body}");
                }
                checked += 1;
            }
        }
    }
    assert_eq!(checked, 7 * 7 * 6 - 7);
}

/// The same promise for the house-wide switches and announcements.
#[test]
fn house_capability_flags_match_what_the_box_allows() {
    let (_, names) = capability_family();
    for i in 0..names.len() {
        let (state, people) = capability_family();
        let (name, who) = &people[i];
        for (path, flag) in [
            ("/family/monitoring", "can_change"),
            ("/family/remote-add", "can_change"),
        ] {
            let told = get_json(&state, who, path)["capabilities"][flag].as_bool().unwrap();
            let resp = handle_request(&state, &signed_json(who, "PUT", path, json!({"enabled": true})));
            assert_eq!(told, resp.status == 200, "{name} {path}");
        }
        let told = get_json(&state, who, "/family/monitoring")["capabilities"]["can_use"].as_bool().unwrap();
        let resp = handle_request(&state, &signed_get(who, "/family/visibility", ""));
        assert_eq!(told, resp.status == 200, "{name} visibility list");
        // An empty invite passes the permission check or fails it;
        // only the first gets as far as complaining about its body.
        state.store.lock().unwrap().remote_add_set(true, &people[0].1.member_pk, now_epoch()).unwrap();
        let told = get_json(&state, who, "/family/remote-add")["capabilities"]["can_invite"].as_bool().unwrap();
        let resp = handle_request(&state, &signed_json(who, "POST", "/enroll/remote-invite", json!({})));
        assert_eq!(resp.status, if told { 400 } else { 403 }, "{name} invite");
        let told = get_json(&state, who, "/announcements")["capabilities"]["can_post"].as_bool().unwrap();
        assert_eq!(told, matches!(*name, "founder" | "super" | "super2" | "helper"), "{name}");
        let envelope = crate::intercom::build_house_announcement_envelope(
            &who.ks, "phone", "Dinner", now_epoch(),
        )
        .unwrap();
        let resp = submit_content(&state, who, &envelope);
        assert_eq!(told, resp.status == 202, "{name} announce: {}", String::from_utf8_lossy(&resp.body));
    }
}

/// Chores, the house settings, backup keys and letting people in.
#[test]
fn everyday_capability_flags_match_what_the_box_allows() {
    let (_, names) = capability_family();
    let now = now_epoch();
    for i in 0..names.len() {
        let (state, people) = capability_family();
        let (name, who) = &people[i];
        let chore = |by: &GroupTestMember, at: u64| {
            crate::chores::build_chore_definition_envelope(
                &by.ks, "phone", "Dishes", &people[4].1.member_pk,
                crate::chores::ChoreRepeat::None, at,
            )
            .unwrap()
        };
        assert_eq!(submit_content(&state, &people[0].1, &chore(&people[0].1, now)).status, 202);
        let listed = get_json(&state, who, "/chores");
        let may_manage = listed["capabilities"]["can_manage"].as_bool().unwrap();
        let may_finish = listed["chores"][0]["capabilities"]["can_mark_done"].as_bool().unwrap();
        let chore_id: i64 = listed["chores"][0]["chore_id"].as_str().unwrap().parse().unwrap();
        let done = crate::chores::build_chore_update_envelope(
            &who.ks, "phone", chore_id, crate::chores::ChoreAction::MarkDone, now + 1,
        )
        .unwrap();
        assert_eq!(may_finish, submit_content(&state, who, &done).status == 202, "{name} done");
        let resp = submit_content(&state, who, &chore(who, now + 2));
        assert_eq!(may_manage, resp.status == 202, "{name} chore");

        let told = get_json(&state, who, "/household/config")["capabilities"]["can_edit"].as_bool().unwrap();
        let resp = handle_request(
            &state,
            &signed_json(who, "POST", "/household/config", json!({"household_name": "Ours"})),
        );
        assert_eq!(told, resp.status == 200, "{name} config");

        let told = get_json(&state, who, "/household/config")["capabilities"]["can_represent_family"].as_bool().unwrap();
        let inbox = handle_request(&state, &signed_get(who, "/frontdoor/inbox", ""));
        assert_eq!(told, inbox.status == 200, "{name} front door");
        // An empty invite gets past the rule and no further.
        let invite = handle_request(&state, &signed_json(who, "POST", "/neighborhood/invite", json!({})));
        assert_eq!(invite.status, if told { 400 } else { 403 }, "{name} invite");

        for (target_name, target) in &people {
            let query = format!("member={}", hex_encode(&target.member_pk));
            let resp = handle_request(&state, &signed_get(who, "/members/backup-key", &query));
            let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
            let told = v["capabilities"]["can_clear"].as_bool().unwrap();
            let resp = handle_request(
                &state,
                &signed_json(who, "DELETE", "/members/backup-key",
                    json!({"member_pubkey": hex_encode(&target.member_pk)})),
            );
            assert_eq!(told, resp.status != 403, "{name} clears {target_name}: {}", resp.status);
        }

        // An unsigned approval gets past the permission rule or is
        // stopped by it; only a rule's refusal carries a code.
        let newcomer = make_identity(61, 62, "phone", now);
        let (status, begin) = enroll_begin(&state, &newcomer, "Newcomer");
        assert_eq!(status, 200);
        let caps = get_json(&state, who, "/enroll/pending")["capabilities"].clone();
        let offered = caps["assignable_roles"].as_array().unwrap().clone();
        assert_eq!(caps["can_approve"].as_bool().unwrap(), !offered.is_empty(), "{name}");
        for role in ["super_user", "user", "fledgling"] {
            let mut req = bare_request("POST", "/enroll/approve");
            req.body = json!({
                "code": begin["code"],
                "timestamp": now_epoch(),
                "signature": "00".repeat(64),
                "approver_member_pubkey": hex_encode(&who.member_pk),
                "approver_device_pubkey": hex_encode(&who.device_pk),
                "presence_nonce": "00".repeat(32),
                "presence_signature": "00".repeat(64),
                "approval_version": 2,
                "role": role,
                "fledgling_sponsor_member_pubkey":
                    (role == "fledgling").then(|| hex_encode(&people[0].1.member_pk)),
            })
            .to_string()
            .into_bytes();
            let resp = handle_request(&state, &req);
            let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
            assert_eq!(offered.contains(&json!(role)), v["code"].is_null(), "{name} admits {role}: {v}");
            assert_eq!(resp.status, if v["code"].is_null() { 401 } else { 403 }, "{name} {role}: {v}");
        }
    }
}

/// Deleting from the library takes a parent who also added it.
#[test]
fn watch_delete_flag_matches_what_the_box_allows() {
    for (tag, by_parent) in [("watch-flag-parent", true), ("watch-flag-child", false)] {
        let (state, parent, child) = blob_state(tag);
        seed_watch_item(&state, if by_parent { &parent } else { &child }, b"film".to_vec(), now_epoch());
        for (who, expected) in [(&parent, by_parent), (&child, false)] {
            let listed = get_json(&state, who, "/watch/items");
            let told = listed["items"][0]["capabilities"]["can_delete"].as_bool().unwrap();
            assert_eq!(told, expected, "{tag}");
            let path = format!("/watch/items/{}", hex_encode(&[7u8; 16]));
            let resp = handle_request(
                &state,
                &signed_request(&who.signing, &who.member_pk, "DELETE", &path, "", now_epoch()),
            );
            // Allowed gets as far as the missing tombstone.
            assert_eq!(resp.status, if told { 400 } else { 403 }, "{tag}");
        }
    }
}

#[test]
fn family_remove_super_user_only_fledglings_others_nobody() {
    let state = empty_state();
    let founder = group_test_member(&state, "Founder");
    let super_u = group_test_member(&state, "Super");
    let kid = group_test_member(&state, "Kid");
    let guest = group_test_member(&state, "Guest");
    let plain = group_test_member(&state, "Plain");
    {
        let store = state.store.lock().unwrap();
        let now = now_epoch();
        store
            .member_role_set(&founder.member_pk, crate::family::tables::HouseholdMemberRole::Founder, None, now)
            .unwrap();
        store
            .member_role_set(&super_u.member_pk, crate::family::tables::HouseholdMemberRole::SuperUser, None, now)
            .unwrap();
        store
            .member_role_set(
                &guest.member_pk,
                crate::family::tables::HouseholdMemberRole::Fledgling,
                Some(super_u.member_pk),
                now,
            )
            .unwrap();
    }
    let remove = |actor: &GroupTestMember, target: &[u8; 32]| {
        handle_request(
            &state,
            &signed_json(
                actor,
                "POST",
                "/family/remove",
                json!({ "member_pubkey": hex_encode(target) }),
            ),
        )
    };
    // user and fledgling remove nobody.
    assert_eq!(remove(&plain, &kid.member_pk).status, 403);
    assert_eq!(remove(&guest, &kid.member_pk).status, 403);
    // super_user removes fledglings only, not a user.
    assert_eq!(remove(&super_u, &kid.member_pk).status, 403);
    assert_eq!(remove(&super_u, &guest.member_pk).status, 200);
    assert!(!state.store.lock().unwrap().user_exists(&guest.member_pk).unwrap());
    assert!(state.store.lock().unwrap().user_exists(&kid.member_pk).unwrap());
}

#[test]
fn family_remove_founder_self_refused() {
    let state = empty_state();
    let founder = group_test_member(&state, "Founder");
    let other = group_test_member(&state, "Other");
    {
        let store = state.store.lock().unwrap();
        store
            .member_role_set(
                &founder.member_pk,
                crate::family::tables::HouseholdMemberRole::Founder,
                None,
                now_epoch(),
            )
            .unwrap();
    }
    let resp = handle_request(
        &state,
        &signed_json(
            &founder,
            "POST",
            "/family/remove",
            json!({ "member_pubkey": hex_encode(&founder.member_pk) }),
        ),
    );
    assert_eq!(resp.status, 403);
    // Founder is untouched and still authenticates.
    assert!(state.store.lock().unwrap().user_exists(&founder.member_pk).unwrap());
    assert!(state
        .store
        .lock()
        .unwrap()
        .member_removal_get(&founder.member_pk)
        .unwrap()
        .is_none());
    assert_eq!(
        handle_request(&state, &signed_get(&founder, "/users", "")).status,
        200
    );
    let _ = other;
}

#[test]
fn family_remove_sponsor_leaving_keeps_fledgling() {
    let state = empty_state();
    let founder = group_test_member(&state, "Founder");
    let sponsor = group_test_member(&state, "Sponsor");
    let guest = group_test_member(&state, "Guest");
    {
        let store = state.store.lock().unwrap();
        let now = now_epoch();
        store
            .member_role_set(&founder.member_pk, crate::family::tables::HouseholdMemberRole::Founder, None, now)
            .unwrap();
        store
            .member_role_set(
                &guest.member_pk,
                crate::family::tables::HouseholdMemberRole::Fledgling,
                Some(sponsor.member_pk),
                now,
            )
            .unwrap();
    }
    let resp = handle_request(
        &state,
        &signed_json(
            &founder,
            "POST",
            "/family/remove",
            json!({ "member_pubkey": hex_encode(&sponsor.member_pk) }),
        ),
    );
    assert_eq!(resp.status, 200);
    let store = state.store.lock().unwrap();
    assert!(!store.user_exists(&sponsor.member_pk).unwrap());
    // No cascade: the fledgling is neither removed nor deactivated.
    assert!(store.user_exists(&guest.member_pk).unwrap());
    assert!(store.member_removal_get(&guest.member_pk).unwrap().is_none());
}

#[test]
fn family_remove_roster_merge_keeps_removal_against_stale_active() {
    use ed25519_dalek::SigningKey;
    let node = SigningKey::from_bytes(&[0xE4; 32]);
    let node_pk = node.verifying_key().to_bytes();
    let state = empty_state();
    let founder = group_test_member(&state, "Founder");
    let victim = group_test_member(&state, "Victim");
    {
        let store = state.store.lock().unwrap();
        store
            .member_role_set(
                &founder.member_pk,
                crate::family::tables::HouseholdMemberRole::Founder,
                None,
                now_epoch(),
            )
            .unwrap();
    }
    // Stale snapshot taken while the victim was still active.
    let stale = {
        let store = state.store.lock().unwrap();
        crate::sync::roster_snapshot_response_json(&store, &node_pk, &node, now_epoch()).unwrap()
    };
    let resp = handle_request(
        &state,
        &signed_json(
            &founder,
            "POST",
            "/family/remove",
            json!({ "member_pubkey": hex_encode(&victim.member_pk) }),
        ),
    );
    assert_eq!(resp.status, 200);
    let removed_snapshot = {
        let store = state.store.lock().unwrap();
        crate::sync::roster_snapshot_response_json(&store, &node_pk, &node, now_epoch()).unwrap()
    };
    let victim_json = removed_snapshot["users"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["pubkey"].as_str() == Some(&hex_encode(&victim.member_pk)))
        .unwrap();
    assert_eq!(victim_json["is_active"], false);
    assert!(victim_json["removed_at"].as_u64().unwrap() > 0);
    assert_eq!(victim_json["removed_by"], hex_encode(&founder.member_pk));

    let peer = Store::open_in_memory().unwrap();
    peer.init_schema().unwrap();
    peer.user_register_with_role(
        &founder.member_pk,
        "Founder",
        crate::family::tables::HouseholdMemberRole::Founder,
    )
    .unwrap();
    peer.gossip_peers_add_or_update("peer-a", 9000, 9443, None).unwrap();
    peer.node_trust_add(&node_pk, Some("peer-a"), "seed").unwrap();
    // Removal replicates to the peer...
    crate::sync::apply_peer_roster_snapshot(&peer, &removed_snapshot).unwrap();
    assert!(!peer.user_exists(&victim.member_pk).unwrap());
    assert!(peer.member_removal_get(&victim.member_pk).unwrap().is_some());
    // ...and a stale active roster never resurrects them.
    crate::sync::apply_peer_roster_snapshot(&peer, &stale).unwrap();
    assert!(!peer.user_exists(&victim.member_pk).unwrap());
    assert!(peer.member_removal_get(&victim.member_pk).unwrap().is_some());
    assert!(!peer
        .device_is_trusted(&victim.member_pk, &victim.device_pk, now_epoch())
        .unwrap());
}

#[test]
fn flat_roles_parent_link_alone_grants_no_admin_gate() {
    let state = empty_state();
    let _founder = group_test_member(&state, "Founder");
    let adult = group_test_member(&state, "Adult");
    let kid = group_test_member(&state, "Kid");
    {
        let store = state.store.lock().unwrap();
        store
            .parent_link_add(&adult.member_pk, &kid.member_pk)
            .unwrap();
    }
    assert!(
        !state
            .store
            .lock()
            .unwrap()
            .member_is_admin(&adult.member_pk)
            .unwrap()
    );
}

#[test]
fn household_config_default_parent_update_nonparent_refused() {
    let (state, parent, child) = blob_state("config");
    // Default: all base Apps, correct 200 for any member.
    let resp = handle_request(&state, &signed_get(&child, "/household/config", ""));
    assert_eq!(resp.status, 200, "get: {}", String::from_utf8_lossy(&resp.body));
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(
        v["enabled_apps"],
        json!(["messages", "calendar", "photos", "location", "files"])
    );
    // Non-parent update refused.
    let resp = handle_request(
        &state,
        &signed_json(
            &child,
            "POST",
            "/household/config",
            json!({ "enabled_apps": ["messages"] }),
        ),
    );
    assert_eq!(resp.status, 403, "non-parent: {}", String::from_utf8_lossy(&resp.body));
    // Parent update replaces the list and reads back.
    let resp = handle_request(
        &state,
        &signed_json(
            &parent,
            "POST",
            "/household/config",
            json!({ "enabled_apps": ["messages", "photos"] }),
        ),
    );
    assert_eq!(resp.status, 200, "parent: {}", String::from_utf8_lossy(&resp.body));
    let resp = handle_request(&state, &signed_get(&child, "/household/config", ""));
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["enabled_apps"], json!(["messages", "photos"]));
    // Unknown app id, empty list are rejected; duplicates are deduped.
    for (body, want) in [
        (json!({ "enabled_apps": ["messages", "bogus"] }), 400),
        (json!({ "enabled_apps": [] }), 400),
        (json!({ "enabled_apps": [""] }), 400),
    ] {
        let resp = handle_request(
            &state,
            &signed_json(&parent, "POST", "/household/config", body),
        );
        assert_eq!(resp.status, want, "{}", String::from_utf8_lossy(&resp.body));
    }
    let resp = handle_request(
        &state,
        &signed_json(
            &parent,
            "POST",
            "/household/config",
            json!({ "enabled_apps": ["photos", "messages", "photos"] }),
        ),
    );
    assert_eq!(resp.status, 200);
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["enabled_apps"], json!(["photos", "messages"]));
    // Unauthenticated read refuses (phones warn on this).
    assert_eq!(
        handle_request(&state, &bare_request("GET", "/household/config")).status,
        401
    );
    let _ = std::fs::remove_dir_all(&state.blob_dir);
}

#[test]
fn household_config_name_admin_set_nonadmin_refused() {
    let (state, parent, child) = blob_state("configname");
    // Unset name reads back as empty string, same route shape.
    let resp = handle_request(&state, &signed_get(&child, "/household/config", ""));
    assert_eq!(resp.status, 200);
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["household_name"], json!(""));
    // Non-admin set attempt is refused 403 (and logged server-side).
    let resp = handle_request(
        &state,
        &signed_json(
            &child,
            "POST",
            "/household/config",
            json!({ "household_name": "Nope House" }),
        ),
    );
    assert_eq!(resp.status, 403, "non-admin name set: {}", String::from_utf8_lossy(&resp.body));
    // Admin sets the name alone; it serves back on the same route.
    let resp = handle_request(
        &state,
        &signed_json(
            &parent,
            "POST",
            "/household/config",
            json!({ "household_name": "  Lab House A  " }),
        ),
    );
    assert_eq!(resp.status, 200, "admin name set: {}", String::from_utf8_lossy(&resp.body));
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["household_name"], json!("Lab House A"));
    assert_eq!(
        v["enabled_apps"],
        json!(["messages", "calendar", "photos", "location", "files"])
    );
    let resp = handle_request(&state, &signed_get(&child, "/household/config", ""));
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["household_name"], json!("Lab House A"));
    // Eighty characters fit, however many bytes they take.
    for (name, status) in [("é".repeat(80), 200), ("é".repeat(81), 400)] {
        let resp = handle_request(
            &state,
            &signed_json(&parent, "POST", "/household/config", json!({ "household_name": name })),
        );
        assert_eq!(resp.status, status, "{}", String::from_utf8_lossy(&resp.body));
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        if status == 400 {
            assert_eq!(v, json!({ "error": "That family name is too long.", "code": "too_long" }));
        }
    }
    // Empty name and empty body are real 400s, never silent.
    for body in [json!({ "household_name": "   " }), json!({})] {
        let resp = handle_request(
            &state,
            &signed_json(&parent, "POST", "/household/config", body),
        );
        assert_eq!(resp.status, 400, "{}", String::from_utf8_lossy(&resp.body));
    }
    let _ = std::fs::remove_dir_all(&state.blob_dir);
}

#[test]
fn location_submit_fetch_supersede_stale_and_tombstone_via_api() {
    let state = empty_state();
    let a = group_test_member(&state, "A");
    let b = group_test_member(&state, "B");
    let now = now_epoch();

    // Nobody is sharing yet; unauthenticated reads refuse.
    let (status, list) = list_locations(&state, &b);
    assert_eq!(status, 200);
    assert_eq!(list["count"], 0, "list: {list}");
    let unauthenticated = handle_request(
        &state,
        &Request {
            method: "GET".to_string(),
            path: "/locations".to_string(),
            query: String::new(),
            headers: HashMap::new(),
            body: Vec::new(),
        },
    );
    assert_eq!(unauthenticated.status, 401);

    // Submit + fetch: A publishes; A and B both see it.
    let resp = send_location(
        &state,
        &a,
        &build_location_for(&a, &sample_location(39.7392, -104.9903, 12.5, false, now)),
    );
    assert_eq!(resp.status, 202, "submit: {}", String::from_utf8_lossy(&resp.body));
    let (status, list) = list_locations(&state, &b);
    assert_eq!(status, 200);
    assert_eq!(list["count"], 1, "B sees A's shared location: {list}");
    let (status, list) = list_locations(&state, &a);
    assert_eq!(status, 200);
    assert_eq!(list["count"], 1, "list: {list}");
    assert_eq!(
        list["locations"][0]["member_pubkey"],
        hex_encode(&a.member_pk)
    );
    assert_eq!(list["locations"][0]["latitude"], 39.7392);
    assert_eq!(list["locations"][0]["longitude"], -104.9903);
    assert_eq!(list["locations"][0]["accuracy"], 12.5);
    assert_eq!(list["locations"][0]["updated_at"], now);

    // Supersede: a newer updated_at replaces the fix.
    let resp = send_location(
        &state,
        &a,
        &build_location_for(&a, &sample_location(39.75, -104.99, 8.0, false, now + 10)),
    );
    assert_eq!(resp.status, 202, "supersede: {}", String::from_utf8_lossy(&resp.body));
    let (_, list) = list_locations(&state, &a);
    assert_eq!(list["count"], 1);
    assert_eq!(list["locations"][0]["latitude"], 39.75);
    assert_eq!(list["locations"][0]["updated_at"], now + 10);

    // An older version is rejected and changes nothing.
    let resp = send_location(
        &state,
        &a,
        &build_location_for(&a, &sample_location(38.0, -103.0, 5.0, false, now + 5)),
    );
    assert_eq!(resp.status, 403, "stale: {}", String::from_utf8_lossy(&resp.body));
    let (_, list) = list_locations(&state, &a);
    assert_eq!(list["locations"][0]["latitude"], 39.75);

    // A second member's location is a separate entry.
    let resp = send_location(
        &state,
        &b,
        &build_location_for(&b, &sample_location(40.0, -105.0, 20.0, false, now + 20)),
    );
    assert_eq!(resp.status, 202);
    for viewer in [&a, &b] {
        let (_, list) = list_locations(&state, viewer);
        assert_eq!(list["count"], 2, "both members see both: {list}");
    }

    // Tombstone: A's newer sharing_off version removes A
    // from GET /locations; B's entry is untouched.
    let resp = send_location(
        &state,
        &a,
        &build_location_for(&a, &sample_location(0.0, 0.0, 0.0, true, now + 30)),
    );
    assert_eq!(resp.status, 202, "tombstone: {}", String::from_utf8_lossy(&resp.body));
    for viewer in [&a, &b] {
        let (_, list) = list_locations(&state, viewer);
        assert_eq!(list["count"], 1, "list: {list}");
        assert_eq!(
            list["locations"][0]["member_pubkey"],
            hex_encode(&b.member_pk)
        );
    }
}

#[test]
fn locations_list_hides_helpers_but_helpers_see_residents() {
    let state = empty_state();
    let resident = group_test_member(&state, "Resident");
    let helper = group_test_member(&state, "Helper");
    let now = now_epoch();
    {
        let store = state.store.lock().unwrap();
        store
            .member_membership_kind_set(
                &helper.member_pk,
                crate::family::tables::MembershipKind::Helper,
                now,
            )
            .unwrap();
    }
    for member in [&resident, &helper] {
        let resp = send_location(
            &state,
            member,
            &build_location_for(member, &sample_location(39.0, -104.0, 10.0, false, now)),
        );
        assert_eq!(resp.status, 202);
    }
    // Helpers do not live in the house: only the resident shows,
    // to the resident and to the helper alike.
    for viewer in [&resident, &helper] {
        let (_, list) = list_locations(&state, viewer);
        assert_eq!(list["count"], 1, "list: {list}");
        assert_eq!(list["locations"][0]["member_pubkey"], hex_encode(&resident.member_pk));
    }
}

#[test]
fn locations_list_shows_every_sharing_member_and_enrolled_gate() {
    let state = empty_state();
    let a = group_test_member(&state, "A");
    let b = group_test_member(&state, "B");
    let now = now_epoch();
    let resp = send_location(
        &state,
        &a,
        &build_location_for(&a, &sample_location(39.0, -104.0, 10.0, false, now)),
    );
    assert_eq!(resp.status, 202);
    // Every enrolled member sees every member who is sharing.
    assert_eq!(list_locations(&state, &a).1["count"], 1);
    let (_, list) = list_locations(&state, &b);
    assert_eq!(list["count"], 1, "list: {list}");
    assert_eq!(list["locations"][0]["member_pubkey"], hex_encode(&a.member_pk));
    // Turning sharing off hides A from everyone, A included.
    let resp = send_location(
        &state,
        &a,
        &build_location_for(&a, &sample_location(39.0, -104.0, 10.0, true, now + 1)),
    );
    assert_eq!(resp.status, 202);
    assert_eq!(list_locations(&state, &a).1["count"], 0);
    assert_eq!(list_locations(&state, &b).1["count"], 0);
    // Registered-but-not-enrolled member gets 403 on aligned read endpoints.
    let stranger = SigningKey::from_bytes(&[77u8; 32]);
    let stranger_pk = stranger.verifying_key().to_bytes();
    {
        let store = state.store.lock().unwrap();
        store.user_register(&stranger_pk, "Stranger").unwrap();
    }
    let mut req = signed_request(&stranger, &stranger_pk, "GET", "/locations", "", now_epoch());
    req.path = "/locations".to_string();
    assert_eq!(handle_request(&state, &req).status, 403);
    let mut req = signed_request(&stranger, &stranger_pk, "GET", "/events", "", now_epoch());
    req.path = "/events".to_string();
    assert_eq!(handle_request(&state, &req).status, 403);
    let mut req = signed_request(&stranger, &stranger_pk, "GET", "/reactions", "context=x", now_epoch());
    req.path = "/reactions".to_string();
    assert_eq!(handle_request(&state, &req).status, 403);
}

#[test]
fn location_bad_signatures_and_wrong_actor_via_api() {
    let state = empty_state();
    let a = group_test_member(&state, "A");
    let b = group_test_member(&state, "B");
    let now = now_epoch();
    let envelope =
        build_location_for(&a, &sample_location(39.7392, -104.9903, 12.5, false, now));

    // Record signature corrupted, envelope re-signed so
    // only the record-level check can catch it (403).
    let mut record =
        MemberLocation::decode(envelope.payload_ciphertext.as_slice()).unwrap();
    record.signature[0] ^= 0xFF;
    let mut forged = envelope.clone();
    forged.payload_ciphertext = record.encode_to_vec();
    forged.signature = Vec::new();
    let digest = validation::compute_envelope_signing_digest(&forged).unwrap();
    forged.signature = device_signing(&a).sign(&digest).to_bytes().to_vec();
    let resp = send_location(&state, &a, &forged);
    assert_eq!(resp.status, 403, "forged: {}", String::from_utf8_lossy(&resp.body));

    // Envelope signature stripped: validation refuses (400).
    let mut tampered = envelope.clone();
    tampered.signature = vec![0u8; 64];
    let resp = send_location(&state, &a, &tampered);
    assert_eq!(resp.status, 400, "tampered: {}", String::from_utf8_lossy(&resp.body));

    // A's envelope under B's request auth: a member cannot
    // publish another member's location (403).
    let resp = send_location(&state, &b, &envelope);
    assert_eq!(resp.status, 403, "wrong requester: {}", String::from_utf8_lossy(&resp.body));

    // Nothing was stored.
    let (_, list) = list_locations(&state, &a);
    assert_eq!(list["count"], 0);
}

#[test]
fn event_routes_match() {
    assert_eq!(route("/events"), Route::Events);
    let id = "ab".repeat(16);
    assert_eq!(
        route(&format!("/events/{id}")),
        Route::Event { event_id: id }
    );
}

#[test]
fn event_create_list_update_delete_via_api() {
    let state = empty_state();
    let a = group_test_member(&state, "A");
    let b = group_test_member(&state, "B");
    let now = now_epoch();
    let start = 1_900_000_000i64;
    let id_hex = hex_encode(&[0xE1u8; 16]);

    // Create via POST /events; the projected record comes
    // back with the 202.
    let create = sample_event(0xE1, "Picnic", start, now);
    let resp = send_event(&state, &a, "POST", "/events", &build_event_for(&a, &create));
    assert_eq!(resp.status, 202, "create: {}", String::from_utf8_lossy(&resp.body));
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["event"]["title"], "Picnic");
    assert_eq!(v["event"]["event_id"], id_hex);
    assert_eq!(v["event"]["created_by"], hex_encode(&a.member_pk));

    // Another household member lists it (household calendar).
    let (status, list) = list_events(&state, &b, start - 10, start + 10, false);
    assert_eq!(status, 200);
    assert_eq!(list["count"], 1, "list: {list}");
    // Range boundaries: start == from is in, start == to is out.
    let (_, list) = list_events(&state, &b, start, start + 10, false);
    assert_eq!(list["count"], 1);
    let (_, list) = list_events(&state, &b, 0, start, false);
    assert_eq!(list["count"], 0);

    // Update via PUT /events/:id — the new title wins.
    let mut update = sample_event(0xE1, "Picnic (moved)", start, now + 10);
    update.created_at = now;
    let resp = send_event(
        &state,
        &a,
        "PUT",
        &format!("/events/{id_hex}"),
        &build_event_for(&a, &update),
    );
    assert_eq!(resp.status, 202, "update: {}", String::from_utf8_lossy(&resp.body));
    let (_, list) = list_events(&state, &b, start - 10, start + 10, false);
    assert_eq!(list["events"][0]["title"], "Picnic (moved)");
    assert_eq!(list["events"][0]["created_at"], now);

    // GET /events/:id returns the held version.
    let resp = handle_request(&state, &signed_get(&a, &format!("/events/{id_hex}"), ""));
    assert_eq!(resp.status, 200);
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["event"]["title"], "Picnic (moved)");

    // A stranger (not creator, not a recorded parent)
    // may not update it.
    let c = group_test_member(&state, "C");
    let mut hijack = sample_event(0xE1, "Hijacked", start, now + 20);
    hijack.created_at = now;
    hijack.created_by = a.member_pk.to_vec();
    let resp = send_event(
        &state,
        &c,
        "PUT",
        &format!("/events/{id_hex}"),
        &build_event_for(&c, &hijack),
    );
    assert_eq!(resp.status, 403, "hijack: {}", String::from_utf8_lossy(&resp.body));

    // A stale version from the creator is refused.
    let mut stale = sample_event(0xE1, "Picnic (old)", start, now + 5);
    stale.created_at = now;
    let resp = send_event(
        &state,
        &a,
        "PUT",
        &format!("/events/{id_hex}"),
        &build_event_for(&a, &stale),
    );
    assert_eq!(resp.status, 403, "stale: {}", String::from_utf8_lossy(&resp.body));

    // A recorded parent may update and delete a child's
    // event.
    let child = group_test_member(&state, "Child");
    let parent = group_test_member(&state, "Parent");
    {
        let store = state.store.lock().unwrap();
        store
            .parent_link_add(&parent.member_pk, &child.member_pk)
            .unwrap();
    }
    let kid_start = start + 100_000;
    let kid_id_hex = hex_encode(&[0xE2u8; 16]);
    let kid = sample_event(0xE2, "Soccer practice", kid_start, now);
    let resp = send_event(&state, &child, "POST", "/events", &build_event_for(&child, &kid));
    assert_eq!(resp.status, 202, "kid create: {}", String::from_utf8_lossy(&resp.body));
    let mut kid_update = sample_event(0xE2, "Soccer practice (field 2)", kid_start, now + 10);
    kid_update.created_at = now;
    kid_update.created_by = child.member_pk.to_vec();
    let resp = send_event(
        &state,
        &parent,
        "PUT",
        &format!("/events/{kid_id_hex}"),
        &build_event_for(&parent, &kid_update),
    );
    assert_eq!(resp.status, 202, "parent update: {}", String::from_utf8_lossy(&resp.body));
    let mut kid_tombstone = kid_update.clone();
    kid_tombstone.updated_at = now + 20;
    kid_tombstone.deleted = true;
    let resp = send_event(
        &state,
        &parent,
        "DELETE",
        &format!("/events/{kid_id_hex}"),
        &build_event_for(&parent, &kid_tombstone),
    );
    assert_eq!(resp.status, 202, "parent delete: {}", String::from_utf8_lossy(&resp.body));
    let (_, list) = list_events(&state, &a, kid_start - 10, kid_start + 10, false);
    assert_eq!(list["count"], 0);
    let (_, list) = list_events(&state, &a, kid_start - 10, kid_start + 10, true);
    assert_eq!(list["count"], 1);
    assert_eq!(list["events"][0]["deleted"], true);

    // DELETE without the tombstone envelope is a 400.
    let req = signed_request(
        &a.signing,
        &a.member_pk,
        "DELETE",
        &format!("/events/{id_hex}"),
        "",
        now_epoch(),
    );
    let resp = handle_request(&state, &req);
    assert_eq!(resp.status, 400);

    // The creator deletes their own event.
    let mut tombstone = update.clone();
    tombstone.updated_at = now + 30;
    tombstone.deleted = true;
    let resp = send_event(
        &state,
        &a,
        "DELETE",
        &format!("/events/{id_hex}"),
        &build_event_for(&a, &tombstone),
    );
    assert_eq!(resp.status, 202, "delete: {}", String::from_utf8_lossy(&resp.body));
    let (_, list) = list_events(&state, &b, start - 10, start + 10, false);
    assert_eq!(list["count"], 0);
    let (_, list) = list_events(&state, &b, start - 10, start + 10, true);
    assert_eq!(list["count"], 1);
    assert_eq!(list["events"][0]["deleted"], true);
}

#[test]
fn event_bad_signatures_and_wrong_requester_rejected() {
    let state = empty_state();
    let a = group_test_member(&state, "A");
    let b = group_test_member(&state, "B");
    let now = now_epoch();
    let event = sample_event(0xE4, "Dentist", 1_900_000_000, now);
    let envelope = build_event_for(&a, &event);

    // Envelope signature stripped: envelope validation
    // refuses it (400).
    let mut tampered = envelope.clone();
    tampered.signature = vec![0u8; 64];
    let resp = send_event(&state, &a, "POST", "/events", &tampered);
    assert_eq!(resp.status, 400, "tampered envelope: {}", String::from_utf8_lossy(&resp.body));

    // Record signature corrupted, envelope re-signed so
    // only the record-level check can catch it (403).
    let mut record = CalendarEvent::decode(envelope.payload_ciphertext.as_slice()).unwrap();
    record.signature[0] ^= 0xFF;
    let mut forged = envelope.clone();
    forged.payload_ciphertext = record.encode_to_vec();
    forged.signature = Vec::new();
    let digest = validation::compute_envelope_signing_digest(&forged).unwrap();
    let device = device_signing(&a);
    forged.signature = device.sign(&digest).to_bytes().to_vec();
    let resp = send_event(&state, &a, "POST", "/events", &forged);
    assert_eq!(resp.status, 403, "forged record: {}", String::from_utf8_lossy(&resp.body));

    // A's envelope submitted under B's request auth: the
    // actor is not the requester (403).
    let resp = send_event(&state, &b, "POST", "/events", &envelope);
    assert_eq!(resp.status, 403, "wrong requester: {}", String::from_utf8_lossy(&resp.body));

    // None of the attempts stored anything.
    let (_, list) = list_events(&state, &a, 0, 4_102_444_800, true);
    assert_eq!(list["count"], 0);
}

#[test]
fn event_recurring_returned_for_later_range_via_api() {
    let state = empty_state();
    let a = group_test_member(&state, "A");
    let now = now_epoch();
    let start = 1_900_000_000i64;
    let mut recurring = sample_event(0xE5, "Weekly standup", start, now);
    recurring.rrule = "FREQ=WEEKLY".to_string();
    let resp = send_event(&state, &a, "POST", "/events", &build_event_for(&a, &recurring));
    assert_eq!(resp.status, 202);
    let one_off = sample_event(0xE6, "One-off", start, now);
    let resp = send_event(&state, &a, "POST", "/events", &build_event_for(&a, &one_off));
    assert_eq!(resp.status, 202);

    // A range well after both starts: only the series is
    // surfaced, RRULE intact.
    let (_, list) = list_events(&state, &a, start + 100_000, start + 200_000, false);
    assert_eq!(list["count"], 1, "list: {list}");
    assert_eq!(list["events"][0]["title"], "Weekly standup");
    assert_eq!(list["events"][0]["rrule"], "FREQ=WEEKLY");
    assert_eq!(list["events"][0]["recurring"], true);
}

#[test]
fn event_submit_via_content_path() {
    let state = empty_state();
    let a = group_test_member(&state, "A");
    let b = group_test_member(&state, "B");
    let now = now_epoch();
    let event = sample_event(0xE7, "Via content path", 1_900_000_000, now);
    let envelope = build_event_for(&a, &event);
    let resp = submit_content(&state, &a, &envelope);
    assert_eq!(resp.status, 202, "content submit: {}", String::from_utf8_lossy(&resp.body));
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["status"], "accepted");
    // Resubmission is a duplicate, not an error.
    let resp = submit_content(&state, &a, &envelope);
    assert_eq!(resp.status, 202);
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["status"], "duplicate");
    // B may not submit A's event.
    let other = sample_event(0xE8, "Not yours", 1_900_000_000, now);
    let other_env = build_event_for(&a, &other);
    let resp = submit_content(&state, &b, &other_env);
    assert_eq!(resp.status, 403);
    // The accepted event is listed.
    let (_, list) = list_events(&state, &b, 1_900_000_000 - 10, 1_900_000_000 + 10, false);
    assert_eq!(list["count"], 1);
    assert_eq!(list["events"][0]["title"], "Via content path");
}

/// Live proof for Phase C3, against the real node over
/// real HTTP: enroll one fresh member (founder-approved
/// via the backup card), then run the full event lifecycle
/// through the HTTP endpoints — create (POST /events),
/// read back in range, update (PUT /events/:id), delete
/// (DELETE /events/:id with the tombstone envelope) — and
/// confirm the default list is empty while include_deleted
/// shows the tombstone. Finally the FOUNDER creates the
/// one event that stays on the node for Muse's browser
/// check ("C3 proof event — family hike", 2026-11-22
/// 16:00 America/Denver, Deer Ridge Trailhead, Draper).
///
/// Ignored by default. Run with:
/// `cargo test events_live_proof_over_http -- --ignored --nocapture`
/// Env: `C3_PROOF_ADDR` (default 127.0.0.1:8000),
/// `C3_PROOF_CARD` (default the node1 founder card),
/// `C3_PROOF_MANIFEST` (default /tmp/c3_proof_cleanup.txt —
/// receives the fresh member pubkey + the proof event ids
/// so the operator can remove the proof rows from the
/// node DB; the founder's leftover event is NOT in it).
#[test]
#[ignore = "live proof against the running node (Phase C3)"]
fn events_live_proof_over_http() {
    let addr = std::env::var("C3_PROOF_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:8000".to_string());
    let card_path = std::env::var("C3_PROOF_CARD").unwrap_or_else(|_| {
        "/home/william/tinywebc-node1/founder-backup-card.txt".to_string()
    });
    let manifest_path = std::env::var("C3_PROOF_MANIFEST")
        .unwrap_or_else(|_| "/tmp/c3_proof_cleanup.txt".to_string());

    let card = std::fs::read_to_string(&card_path).expect("read founder card");
    let card_field = |label: &str| -> Vec<u8> {
        let line = card
            .lines()
            .find(|l| l.starts_with(label))
            .unwrap_or_else(|| panic!("card missing {label}"));
        hex_decode(line.split(':').nth(1).unwrap().trim()).unwrap()
    };
    let founder_member: [u8; PUBKEY_SIZE] =
        card_field("Member pubkey:").try_into().unwrap();
    let founder_member_seed: [u8; PUBKEY_SIZE] =
        card_field("Member secret (seed):").try_into().unwrap();
    let founder_device: [u8; PUBKEY_SIZE] =
        card_field("Device pubkey:").try_into().unwrap();
    let founder_device_seed: [u8; PUBKEY_SIZE] =
        card_field("Device secret (seed):").try_into().unwrap();
    let founder_member_signing = SigningKey::from_bytes(&founder_member_seed);
    let founder_device_signing = SigningKey::from_bytes(&founder_device_seed);
    assert_eq!(founder_member_signing.verifying_key().to_bytes(), founder_member);
    assert_eq!(founder_device_signing.verifying_key().to_bytes(), founder_device);

    // Enroll one fresh member over real HTTP.
    let mut ks = MemberKeystore::new();
    ks.generate_member_key().unwrap();
    let device_pk = ks.add_device_key("phone").unwrap();
    let member_pk = ks.member_public_key().unwrap();
    let now = now_epoch();
    let cert = crate::identity::issue_device_certificate(&ks, "phone", now, 0).unwrap();
    let (status, body) = http_request(
        &addr,
        "POST",
        "/enroll/begin",
        "",
        &[],
        json!({
            "member_pubkey": hex_encode(&member_pk),
            "device_pubkey": hex_encode(&device_pk),
            "display_name": "C3 Proof Member",
            "device_cert": hex_encode(&cert.encode_to_vec()),
        })
        .to_string()
        .as_bytes(),
    );
    assert_eq!(status, 200, "begin: {}", String::from_utf8_lossy(&body));
    let begin: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let code = begin["code"].as_str().unwrap().to_string();
    let cert_hash: [u8; 32] = Sha256::digest(cert.encode_to_vec()).into();
    let ts = now_epoch();
    let digest = crate::identity::enrollment_approval_digest(
        &member_pk, &device_pk, &cert_hash, ts,
    );
    let signature = founder_device_signing.sign(&digest).to_bytes();
    let (status, body) = http_request(
        &addr,
        "POST",
        "/enroll/approve",
        "",
        &[],
        json!({
            "code": code,
            "timestamp": ts,
            "signature": hex_encode(&signature),
            "approver_member_pubkey": hex_encode(&founder_member),
            "approver_device_pubkey": hex_encode(&founder_device),
        })
        .to_string()
        .as_bytes(),
    );
    assert_eq!(status, 200, "approve: {}", String::from_utf8_lossy(&body));
    let member_secret = ks.member_keystore().get_private_key().unwrap();
    let member_signing = SigningKey::from_keypair_bytes(&member_secret).unwrap();

    let send = |method: &str,
                path: &str,
                query: &str,
                body: &[u8]|
     -> (u16, serde_json::Value) {
        let headers = tw_headers(&member_signing, &member_pk, method, path, query);
        let (status, raw) = http_request(&addr, method, path, query, &headers, body);
        let value: serde_json::Value =
            serde_json::from_slice(&raw).unwrap_or(serde_json::Value::Null);
        (status, value)
    };

    // Create → read back → update → delete, over HTTP.
    let start = 1_893_000_000i64; // 2030-01-05, arbitrary future slot
    let mut event = sample_event(0xD3, "C3 live proof event", start, now_epoch());
    event.location = "Proof Park".to_string();
    let envelope = crate::events::build_event_envelope(&ks, "phone", &event).unwrap();
    let (status, v) = send("POST", "/events", "", &envelope.encode_to_vec());
    assert_eq!(status, 202, "create: {v}");
    assert_eq!(v["event"]["title"], "C3 live proof event");
    let event_id_hex = hex_encode(&event.event_id);
    println!("proof event created: id={event_id_hex}");

    let query = format!("from={}&to={}", start - 10, start + 10);
    let (status, v) = send("GET", "/events", &query, &[]);
    assert_eq!(status, 200);
    assert_eq!(v["count"], 1, "read back: {v}");
    assert_eq!(v["events"][0]["location"], "Proof Park");

    event.title = "C3 live proof event (updated)".to_string();
    event.updated_at = now_epoch() + 1;
    let envelope = crate::events::build_event_envelope(&ks, "phone", &event).unwrap();
    let (status, v) = send(
        "PUT",
        &format!("/events/{event_id_hex}"),
        "",
        &envelope.encode_to_vec(),
    );
    assert_eq!(status, 202, "update: {v}");
    assert_eq!(v["event"]["title"], "C3 live proof event (updated)");

    event.updated_at = now_epoch() + 2;
    event.deleted = true;
    let envelope = crate::events::build_event_envelope(&ks, "phone", &event).unwrap();
    let (status, v) = send(
        "DELETE",
        &format!("/events/{event_id_hex}"),
        "",
        &envelope.encode_to_vec(),
    );
    assert_eq!(status, 202, "delete: {v}");
    let (status, v) = send("GET", "/events", &query, &[]);
    assert_eq!(status, 200);
    assert_eq!(v["count"], 0, "default list after delete: {v}");
    let query_deleted = format!("{query}&include_deleted=1");
    let (status, v) = send("GET", "/events", &query_deleted, &[]);
    assert_eq!(status, 200);
    assert_eq!(v["count"], 1, "include_deleted after delete: {v}");
    assert_eq!(v["events"][0]["deleted"], true);
    println!("proof lifecycle PASS: create/read/update/delete over HTTP");

    // The leftover event, created by the founder: stays on
    // the node for Muse's browser check.
    // 2026-11-22T16:00:00 in America/Denver (MST, UTC-7) =
    // 2026-11-22T23:00:00Z = 1795388400.
    let leftover = CalendarEvent {
        event_id: vec![0xC3; 16],
        title: "C3 proof event — family hike".to_string(),
        notes: "Left by the Phase C3 live proof for the browser check.".to_string(),
        location: "Deer Ridge Trailhead, Draper".to_string(),
        start_unix: 1_795_388_400,
        end_unix: 1_795_388_400 + 5400,
        timezone: "America/Denver".to_string(),
        all_day: false,
        rrule: String::new(),
        created_by: founder_member.to_vec(),
        actor_member_pubkey: Vec::new(),
        actor_device_pubkey: Vec::new(),
        created_at: now_epoch(),
        updated_at: now_epoch(),
        deleted: false,
        signature: Vec::new(),
    };
    let envelope = crate::events::build_event_envelope_with_keys(
        &founder_member,
        &founder_device_signing,
        &leftover,
    )
    .unwrap();
    let headers = tw_headers(
        &founder_member_signing,
        &founder_member,
        "POST",
        "/events",
        "",
    );
    let (status, raw) = http_request(
        &addr,
        "POST",
        "/events",
        "",
        &headers,
        &envelope.encode_to_vec(),
    );
    let v: serde_json::Value =
        serde_json::from_slice(&raw).unwrap_or(serde_json::Value::Null);
    assert_eq!(status, 202, "leftover create: {v}");
    let leftover_id = hex_encode(&leftover.event_id);
    println!("leftover event for browser check: id={leftover_id} title={:?}", leftover.title);

    // Cleanup manifest: the fresh member + the proof event
    // (all its versions) — NOT the leftover.
    let manifest = format!(
        "member={}\ndevice={}\nproof_event_id={}\nleftover_event_id={}\n",
        hex_encode(&member_pk),
        hex_encode(&device_pk),
        event_id_hex,
        leftover_id,
    );
    std::fs::write(&manifest_path, manifest).unwrap();
    println!("PROOF PASS — cleanup manifest written to {manifest_path}");
}

#[test]
fn api_https_server_serves_node_info_and_health_with_fingerprint() {
    use std::net::TcpListener;
    let dir = std::env::temp_dir().join(format!(
        "tinyweb-api-tls-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let tls = crate::tls::ensure_node_tls_identity(&dir).unwrap();
    let pin = tls.cert_sha256.clone();
    let state = empty_state().with_tls_cert_sha256(Some(pin.clone()));
    let listener = TcpListener::bind("0.0.0.0:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut server = ApiServer::start_on_listener(listener, DatasetRouter::new(state), tls.server_config())
        .expect("tls api server");
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    for path in ["/health", "/node/info"] {
        let (status, body) = crate::tls::tests::https_get_path(addr, path, &pin);
        assert_eq!(status, 200, "{path}: {body}");
        let json: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(json["tls_cert_sha256"].as_str(), Some(pin.as_str()));
    }
    server.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

// -- backup keys (Brief BK1) --------------------------------

#[test]
fn backup_key_register_get_round_trip_and_roster_merge() {
    let state = empty_state();
    let founder = group_test_member(&state, "Founder");
    let member = group_test_member(&state, "Member");
    let backup = SigningKey::from_bytes(&[0xB1; 32]);
    let backup_pk = backup.verifying_key().to_bytes();
    // (a) register -> GET round-trip.
    let resp = backup_register(&state, &member, &backup);
    assert_eq!(resp.status, 200, "register: {}", String::from_utf8_lossy(&resp.body));
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["backup_pubkey"], hex_encode(&backup_pk));
    assert_eq!(v["member_pubkey"], hex_encode(&member.member_pk));
    let resp = handle_request(
        &state,
        &signed_get(&founder, "/members/backup-key", &format!("member={}", hex_encode(&member.member_pk))),
    );
    assert_eq!(resp.status, 200);
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["backup_pubkey"], hex_encode(&backup_pk));
    assert!(v["updated_at"].as_u64().unwrap() > 0);
    // No registration reads as none (both fields null).
    let resp = handle_request(
        &state,
        &signed_get(&member, "/members/backup-key", &format!("member={}", hex_encode(&founder.member_pk))),
    );
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["backup_pubkey"], serde_json::Value::Null);
    assert_eq!(v["updated_at"], serde_json::Value::Null);
    // (a) roster merge to a second store, via the signed snapshot.
    let node = SigningKey::from_bytes(&[0xE4; 32]);
    let node_pk = node.verifying_key().to_bytes();
    let snapshot = {
        let s = state.store.lock().unwrap();
        crate::sync::roster_snapshot_response_json(&s, &node_pk, &node, now_epoch()).unwrap()
    };
    let bk = snapshot["backup_keys"].as_array().unwrap().iter()
        .find(|x| x["member_pubkey"] == hex_encode(&member.member_pk)).unwrap();
    assert_eq!(bk["backup_pubkey"], hex_encode(&backup_pk));
    let peer = Store::open_in_memory().unwrap();
    peer.init_schema().unwrap();
    peer.gossip_peers_add_or_update("peer-a", 9000, 9443, None).unwrap();
    peer.node_trust_add(&node_pk, Some("peer-a"), "seed").unwrap();
    let report = crate::sync::apply_peer_roster_snapshot(&peer, &snapshot).unwrap();
    assert!(report.backup_keys_applied >= 1, "report: {report:?}");
    assert_eq!(
        peer.backup_key_get(&member.member_pk).unwrap().unwrap().backup_pubkey,
        Some(backup_pk)
    );
    // A forged registration (relaying box invents a backup key,
    // member signature missing/wrong) is refused on merge.
    let forged = crate::backupkeys::tables::BackupKeyRow {
        member_pubkey: member.member_pk,
        backup_pubkey: Some(SigningKey::from_bytes(&[0xEE; 32]).verifying_key().to_bytes()),
        set_by: member.member_pk,
        updated_at: now_epoch() + 100,
        signature: vec![0u8; 64],
    };
    assert!(!peer.roster_merge_backup_key(&forged).unwrap());
    assert_eq!(
        peer.backup_key_get(&member.member_pk).unwrap().unwrap().backup_pubkey,
        Some(backup_pk)
    );
}

#[test]
fn backup_blessing_enrolls_device_trusted_for_distribution() {
    let state = empty_state();
    let _founder = group_test_member(&state, "Founder");
    let member = group_test_member(&state, "Member");
    let backup = SigningKey::from_bytes(&[0xB2; 32]);
    assert_eq!(backup_register(&state, &member, &backup).status, 200);
    let new_device = SigningKey::from_bytes(&[0xD1; 32]);
    let new_device_pk = new_device.verifying_key().to_bytes();
    // (b) blessing enrolls the new device.
    let resp = backup_bless(&state, &member.member_pk, &new_device_pk, "replacement phone", &backup, now_epoch());
    assert_eq!(resp.status, 200, "bless: {}", String::from_utf8_lossy(&resp.body));
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["status"], "approved");
    assert_eq!(v["approver"], "backup");
    let (status, group) = create_group(&state, &member, "bk1-group", &[]);
    assert_eq!(status, 200, "group: {group}");
    let group_id = hex_decode(group["group_id"].as_str().unwrap()).unwrap();
    let store = state.store.lock().unwrap();
    assert!(store.device_is_trusted(&member.member_pk, &new_device_pk, now_epoch()).unwrap());
    // The trust check used by distribution (sessions::compute_distribution).
    let dist = crate::sessions::compute_distribution(
        &store, &group_id, &member.member_pk, &member.device_pk, now_epoch(),
    ).unwrap();
    assert!(dist.devices.contains(&(member.member_pk, new_device_pk)), "dist: {dist:?}");
    // Old device is NOT auto-revoked by the blessing.
    assert!(store.device_is_trusted(&member.member_pk, &member.device_pk, now_epoch()).unwrap());
    let enrollments = store.enrollments_for_member(&member.member_pk).unwrap();
    assert!(enrollments.iter().any(|e| e.approver_kind == "backup" && e.device_pubkey == new_device_pk));
    drop(store);
    // The blessed device also survives roster merge to a
    // second box (backup registration merges first, then the
    // device row is checked against it).
    let node = SigningKey::from_bytes(&[0xE5; 32]);
    let node_pk = node.verifying_key().to_bytes();
    let snapshot = {
        let s = state.store.lock().unwrap();
        crate::sync::roster_snapshot_response_json(&s, &node_pk, &node, now_epoch()).unwrap()
    };
    let peer = Store::open_in_memory().unwrap();
    peer.init_schema().unwrap();
    peer.gossip_peers_add_or_update("peer-a", 9000, 9443, None).unwrap();
    peer.node_trust_add(&node_pk, Some("peer-a"), "seed").unwrap();
    crate::sync::apply_peer_roster_snapshot(&peer, &snapshot).unwrap();
    assert!(peer.device_is_trusted(&member.member_pk, &new_device_pk, now_epoch()).unwrap());
}

#[test]
fn backup_approved_device_cert_verifies_after_sync_round_trip() {
    let state = empty_state();
    let _founder = group_test_member(&state, "Founder");
    let member = group_test_member(&state, "Member");
    let backup = SigningKey::from_bytes(&[0xB2; 32]);
    let backup_pk = backup.verifying_key().to_bytes();
    assert_eq!(backup_register(&state, &member, &backup).status, 200);
    let new_device_pk = SigningKey::from_bytes(&[0xD1; 32]).verifying_key().to_bytes();
    let resp = backup_bless(&state, &member.member_pk, &new_device_pk, "backup-proof", &backup, now_epoch());
    assert_eq!(resp.status, 200, "bless: {}", String::from_utf8_lossy(&resp.body));
    // Round-trip through the actual sync wire serialization,
    // as a receiving box does (not the parsed-Value shortcut).
    let node = SigningKey::from_bytes(&[0xE5; 32]);
    let node_pk = node.verifying_key().to_bytes();
    let wire = {
        let s = state.store.lock().unwrap();
        let snapshot = crate::sync::roster_snapshot_response_json(&s, &node_pk, &node, now_epoch()).unwrap();
        serde_json::to_vec(&snapshot).unwrap()
    };
    let peer = Store::open_in_memory().unwrap();
    peer.init_schema().unwrap();
    peer.gossip_peers_add_or_update("peer-a", 9000, 9443, None).unwrap();
    peer.node_trust_add(&node_pk, Some("peer-a"), "seed").unwrap();
    let report = crate::sync::apply_peer_roster_snapshot_from_wire(&peer, &wire).unwrap();
    assert_eq!(report.devices_skipped, 0, "report: {report:?}");
    // The receiving box holds the device active and trusted.
    let entry = peer.device_get(&member.member_pk, &new_device_pk).unwrap()
        .expect("backup-approved device must reach the peer");
    assert_eq!(entry.status, crate::devices::tables::DeviceStatus::Active);
    assert_eq!(entry.backup_pubkey, Some(backup_pk));
    assert!(peer.device_is_trusted(&member.member_pk, &new_device_pk, now_epoch()).unwrap());
    // The reconstructed cert itself verifies as the blessing
    // it carries (recorded backup key, cert label/timestamps).
    let cert = DeviceCertificate::decode(entry.cert.as_slice()).unwrap();
    assert_eq!(cert.label, "backup-proof");
    assert_eq!(cert.member_pubkey, member.member_pk.to_vec());
    assert_eq!(cert.device_pubkey, new_device_pk.to_vec());
    crate::identity::verify_backup_blessing(
        &backup_pk, &member.member_pk, &new_device_pk,
        &cert.label, cert.issued_at, &cert.signature,
    ).unwrap();
}

#[test]
fn backup_approved_device_tampered_cert_still_fails_after_round_trip() {
    let state = empty_state();
    let _founder = group_test_member(&state, "Founder");
    let member = group_test_member(&state, "Member");
    let backup = SigningKey::from_bytes(&[0xB2; 32]);
    assert_eq!(backup_register(&state, &member, &backup).status, 200);
    let new_device_pk = SigningKey::from_bytes(&[0xD1; 32]).verifying_key().to_bytes();
    assert_eq!(backup_bless(&state, &member.member_pk, &new_device_pk, "backup-proof", &backup, now_epoch()).status, 200);
    let entry = {
        let s = state.store.lock().unwrap();
        s.device_get(&member.member_pk, &new_device_pk).unwrap().unwrap()
    };
    let peer = Store::open_in_memory().unwrap();
    peer.init_schema().unwrap();
    // Relabelled cert (label is digest-bound by the blessing).
    let mut relabelled = entry.clone();
    let mut cert = DeviceCertificate::decode(entry.cert.as_slice()).unwrap();
    cert.label = "attacker phone".to_string();
    relabelled.cert = cert.encode_to_vec();
    assert!(peer.roster_merge_device(&relabelled, now_epoch()).is_err());
    // Cert with a flipped signature byte.
    let mut forged = entry.clone();
    let mut cert = DeviceCertificate::decode(entry.cert.as_slice()).unwrap();
    cert.signature[0] ^= 0xFF;
    forged.cert = cert.encode_to_vec();
    assert!(peer.roster_merge_device(&forged, now_epoch()).is_err());
    // Blessing claimed under a different (unrecorded) backup key.
    let mut wrong_key = entry.clone();
    wrong_key.backup_pubkey = Some(SigningKey::from_bytes(&[0xEE; 32]).verifying_key().to_bytes());
    assert!(peer.roster_merge_device(&wrong_key, now_epoch()).is_err());
    // None of the tampered rows landed or became trusted.
    assert!(peer.device_get(&member.member_pk, &new_device_pk).unwrap().is_none());
    assert!(!peer.device_is_trusted(&member.member_pk, &new_device_pk, now_epoch()).unwrap());
}

#[test]
fn backup_approved_device_verifies_after_backup_key_rotation_and_sync() {
    let state = empty_state();
    let _founder = group_test_member(&state, "Founder");
    let member = group_test_member(&state, "Member");
    let backup1 = SigningKey::from_bytes(&[0xB2; 32]);
    assert_eq!(backup_register(&state, &member, &backup1).status, 200);
    let new_device_pk = SigningKey::from_bytes(&[0xD1; 32]).verifying_key().to_bytes();
    assert_eq!(backup_bless(&state, &member.member_pk, &new_device_pk, "backup-proof", &backup1, now_epoch()).status, 200);
    // Rotate the backup key after the blessing (member-signed).
    let backup2 = SigningKey::from_bytes(&[0xB6; 32]);
    assert_eq!(backup_register(&state, &member, &backup2).status, 200);
    // Fresh peer sync.
    let node = SigningKey::from_bytes(&[0xE5; 32]);
    let node_pk = node.verifying_key().to_bytes();
    let wire = {
        let s = state.store.lock().unwrap();
        serde_json::to_vec(&crate::sync::roster_snapshot_response_json(&s, &node_pk, &node, now_epoch()).unwrap()).unwrap()
    };
    let peer = Store::open_in_memory().unwrap();
    peer.init_schema().unwrap();
    peer.gossip_peers_add_or_update("peer-a", 9000, 9443, None).unwrap();
    peer.node_trust_add(&node_pk, Some("peer-a"), "seed").unwrap();
    let report = crate::sync::apply_peer_roster_snapshot_from_wire(&peer, &wire).unwrap();
    assert_eq!(report.devices_skipped, 0, "report: {report:?}");
    assert!(peer.device_get(&member.member_pk, &new_device_pk).unwrap().is_some(), "device missing on peer after rotation sync");
    assert!(peer.device_is_trusted(&member.member_pk, &new_device_pk, now_epoch()).unwrap());
}

#[test]
fn backup_blessing_wrong_key_unregistered_and_stale_refused() {
    let state = empty_state();
    let _founder = group_test_member(&state, "Founder");
    let member = group_test_member(&state, "Member");
    let other = group_test_member(&state, "Other");
    let backup = SigningKey::from_bytes(&[0xB3; 32]);
    assert_eq!(backup_register(&state, &member, &backup).status, 200);
    let device_pk = SigningKey::from_bytes(&[0xD2; 32]).verifying_key().to_bytes();
    // (c) wrong key.
    let wrong = SigningKey::from_bytes(&[0xD3; 32]);
    let resp = backup_bless(&state, &member.member_pk, &device_pk, "phone", &wrong, now_epoch());
    assert_eq!(resp.status, 401, "wrong key: {}", String::from_utf8_lossy(&resp.body));
    // (c) unregistered member (no backup key recorded).
    let resp = backup_bless(&state, &other.member_pk, &device_pk, "phone", &backup, now_epoch());
    assert_eq!(resp.status, 403, "unregistered: {}", String::from_utf8_lossy(&resp.body));
    // (c) stale timestamp with the correct backup key.
    let resp = backup_bless(
        &state, &member.member_pk, &device_pk, "phone", &backup, now_epoch() - 10_000,
    );
    assert_eq!(resp.status, 400, "stale: {}", String::from_utf8_lossy(&resp.body));
    // Already-enrolled device cannot be blessed again.
    let resp = backup_bless(&state, &member.member_pk, &member.device_pk, "phone", &backup, now_epoch());
    assert_eq!(resp.status, 400, "already enrolled: {}", String::from_utf8_lossy(&resp.body));
    // A revoked device cannot be re-blessed.
    let revoked_pk = SigningKey::from_bytes(&[0xD4; 32]).verifying_key().to_bytes();
    assert_eq!(backup_bless(&state, &member.member_pk, &revoked_pk, "phone2", &backup, now_epoch()).status, 200);
    {
        let store = state.store.lock().unwrap();
        assert!(store.device_revoke(&member.member_pk, &revoked_pk, now_epoch()).unwrap());
    }
    let resp = backup_bless(&state, &member.member_pk, &revoked_pk, "phone2", &backup, now_epoch());
    assert_eq!(resp.status, 400, "revoked: {}", String::from_utf8_lossy(&resp.body));
    let store = state.store.lock().unwrap();
    assert!(!store.device_is_trusted(&member.member_pk, &device_pk, now_epoch()).unwrap());
}

#[test]
fn backup_key_has_no_standing_for_content_submit_or_role_change() {
    let state = empty_state();
    let founder = group_test_member(&state, "Founder");
    let member = group_test_member(&state, "Member");
    let backup = SigningKey::from_bytes(&[0xB4; 32]);
    assert_eq!(backup_register(&state, &member, &backup).status, 200);
    // (d) content submit: TWREQUEST signed by the backup key.
    let body = b"not-an-envelope".to_vec();
    let req = signed_request_with_body(
        &backup, &member.member_pk, "POST", "/content/submit", "", now_epoch(), &body,
    );
    let resp = handle_request(&state, &req);
    assert_eq!(resp.status, 401, "content submit: {}", String::from_utf8_lossy(&resp.body));
    let backup_pk = backup.verifying_key().to_bytes();
    let req = signed_request_with_body(
        &backup, &backup_pk, "POST", "/content/submit", "", now_epoch(), &body,
    );
    assert_eq!(handle_request(&state, &req).status, 401);
    // (d) role change: POST /family/roles signed by the backup key.
    let role_body = json!({
        "member_pubkey": hex_encode(&member.member_pk), "role": "super_user",
    }).to_string().into_bytes();
    let req = signed_request_with_body(
        &backup, &member.member_pk, "POST", "/family/roles", "", now_epoch(), &role_body,
    );
    let resp = handle_request(&state, &req);
    assert_eq!(resp.status, 401, "role change: {}", String::from_utf8_lossy(&resp.body));
    let store = state.store.lock().unwrap();
    assert_eq!(
        store.member_role_get(&member.member_pk).unwrap(),
        crate::family::tables::HouseholdMemberRole::User
    );
    drop(store);
    let _ = founder;
}

#[test]
fn backup_key_replace_by_member_and_backup_key_replace_refused() {
    let state = empty_state();
    let _founder = group_test_member(&state, "Founder");
    let member = group_test_member(&state, "Member");
    let backup1 = SigningKey::from_bytes(&[0xB5; 32]);
    let backup2 = SigningKey::from_bytes(&[0xB6; 32]);
    let backup2_pk = backup2.verifying_key().to_bytes();
    assert_eq!(backup_register(&state, &member, &backup1).status, 200);
    // (e) replace by the member works.
    let resp = backup_register(&state, &member, &backup2);
    assert_eq!(resp.status, 200, "replace: {}", String::from_utf8_lossy(&resp.body));
    // (e) replace attempted WITH the backup key: TWREQUEST
    // signed by the backup key naming the member.
    let backup3 = SigningKey::from_bytes(&[0xB7; 32]);
    let backup3_pk = backup3.verifying_key().to_bytes();
    let timestamp = now_epoch();
    let digest = crate::identity::backup_registration_digest(&member.member_pk, &backup3_pk, timestamp);
    let member_sig = backup2.sign(&digest).to_bytes();
    let body = json!({
        "backup_pubkey": hex_encode(&backup3_pk),
        "timestamp": timestamp,
        "signature": hex_encode(&member_sig),
    }).to_string().into_bytes();
    let req = signed_request_with_body(
        &backup2, &member.member_pk, "POST", "/members/backup-key", "", now_epoch(), &body,
    );
    assert_eq!(handle_request(&state, &req).status, 401);
    // Member TWREQUEST but registration digest signed by the
    // backup key (not the member key) is also refused.
    let req = signed_request_with_body(
        &member.signing, &member.member_pk, "POST", "/members/backup-key", "", now_epoch(), &body,
    );
    assert_eq!(handle_request(&state, &req).status, 401);
    let resp = handle_request(
        &state,
        &signed_get(&member, "/members/backup-key", &format!("member={}", hex_encode(&member.member_pk))),
    );
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["backup_pubkey"], hex_encode(&backup2_pk));
}

#[test]
fn backup_key_founder_clears_and_non_founder_admin_cannot() {
    let state = empty_state();
    let founder = group_test_member(&state, "Founder");
    let admin = group_test_member(&state, "Admin");
    let member = group_test_member(&state, "Member");
    {
        let store = state.store.lock().unwrap();
        store.member_role_set(
            &admin.member_pk, crate::family::tables::HouseholdMemberRole::SuperUser, None, now_epoch(),
        ).unwrap();
    }
    let backup = SigningKey::from_bytes(&[0xB8; 32]);
    assert_eq!(backup_register(&state, &member, &backup).status, 200);
    // (f) a non-founder admin cannot clear another member's.
    let resp = handle_request(
        &state,
        &signed_json(&admin, "DELETE", "/members/backup-key", json!({
            "member_pubkey": hex_encode(&member.member_pk),
        })),
    );
    assert_eq!(resp.status, 403, "admin clear: {}", String::from_utf8_lossy(&resp.body));
    // (f) the founder clears it; afterwards blessing is refused.
    let resp = handle_request(
        &state,
        &signed_json(&founder, "DELETE", "/members/backup-key", json!({
            "member_pubkey": hex_encode(&member.member_pk),
        })),
    );
    assert_eq!(resp.status, 200, "founder clear: {}", String::from_utf8_lossy(&resp.body));
    let device_pk = SigningKey::from_bytes(&[0xD5; 32]).verifying_key().to_bytes();
    let resp = backup_bless(&state, &member.member_pk, &device_pk, "phone", &backup, now_epoch());
    assert_eq!(resp.status, 403, "bless after clear: {}", String::from_utf8_lossy(&resp.body));
    // The member themself may clear their own (re-register first).
    assert_eq!(backup_register(&state, &member, &backup).status, 200);
    let resp = handle_request(
        &state,
        &signed_json(&member, "DELETE", "/members/backup-key", json!({})),
    );
    assert_eq!(resp.status, 200, "self clear: {}", String::from_utf8_lossy(&resp.body));
}

// -- B1: storage Err at a gate is 500 "Store error", ----
// -- genuine absence keeps the pre-existing denial. -----
// Tables are replaced by incompatible views (the hood test
// pattern in store.rs) so the self-healing inits cannot
// recreate them; each test asserts the genuine Ok outcome
// on the healthy store before breaking the read.

fn b1_break_table(state: &ApiState, table: &str) {
    let store = state.store.lock().unwrap();
    store
        .connection()
        .execute_batch(&format!("DROP TABLE {table}; CREATE VIEW {table} AS SELECT 1 AS x;"))
        .unwrap();
}

/// Break only the `role` read of `users`: a view carrying
/// every column the auth path reads (`user_exists`,
/// enrollment) but no `role`, so `member_role_get` fails at
/// its column init while request auth still passes.
fn b1_break_users_role(state: &ApiState) {
    let store = state.store.lock().unwrap();
    store
        .connection()
        .execute_batch(
            "ALTER TABLE users RENAME TO users_b1_hidden;\
             CREATE VIEW users AS SELECT id, pubkey, username, age, registration_transaction_id, created_at, updated_at, is_active, is_fledgling, fledgling_sponsor_pubkey, membership_kind, removed_at, removed_by FROM users_b1_hidden;",
        )
        .unwrap();
}

fn b1_body(resp: &Response) -> String {
    String::from_utf8_lossy(&resp.body).into_owned()
}

#[test]
fn b1_presence_challenge_device_read_failure_is_store_error_not_denial() {
    let (state, founder, _recovery) = founder_and_state();
    let now = now_epoch();
    let newcomer = make_identity(21, 22, "phone", now);
    let (status, begin) = enroll_begin(&state, &newcomer, "New Member");
    assert_eq!(status, 200);
    let code = begin["code"].as_str().unwrap().to_string();
    let newcomer2 = make_identity(23, 24, "phone", now);
    let (status, begin2) = enroll_begin(&state, &newcomer2, "Second Member");
    assert_eq!(status, 200);
    let code2 = begin2["code"].as_str().unwrap().to_string();
    // Genuine: the founder (admin with a trusted device) mints.
    let (status, body) = mint_presence_challenge(&state, &founder, &code);
    assert_eq!(status, 200, "healthy mint: {body}");
    // Storage failure listing/checking devices: 500, never
    // the 403 "no trusted device" denial.
    b1_break_table(&state, "devices");
    let (status, body) = mint_presence_challenge(&state, &founder, &code2);
    assert_eq!(status, 500, "device-read failure must be 500: {body}");
    assert!(body["error"].as_str().unwrap_or("").contains("Store error"), "{body}");
}

#[test]
fn b1_backup_key_delete_role_read_failure_is_store_error() {
    let state = empty_state();
    let founder = group_test_member(&state, "Founder");
    let member = group_test_member(&state, "Member");
    {
        let store = state.store.lock().unwrap();
        store
            .member_role_set(&founder.member_pk, crate::family::tables::HouseholdMemberRole::Founder, None, now_epoch())
            .unwrap();
    }
    let backup = SigningKey::from_bytes(&[0xB8; 32]);
    assert_eq!(backup_register(&state, &member, &backup).status, 200);
    // Genuine: a non-founder may not clear another member's key.
    let resp = handle_request(
        &state,
        &signed_json(&member, "DELETE", "/members/backup-key", json!({
            "member_pubkey": hex_encode(&founder.member_pk),
        })),
    );
    assert_eq!(resp.status, 403, "non-founder clear: {}", b1_body(&resp));
    // Storage failure on the role read: the founder gate
    // surface 500 "Store error", never the 403 denial.
    b1_break_users_role(&state);
    let resp = handle_request(
        &state,
        &signed_json(&founder, "DELETE", "/members/backup-key", json!({
            "member_pubkey": hex_encode(&member.member_pk),
        })),
    );
    assert_eq!(resp.status, 500, "role-read failure delete: {}", b1_body(&resp));
    assert!(b1_body(&resp).contains("Store error"));
}

#[test]
fn b1_devices_list_parents_read_failure_is_store_error_not_denial() {
    let state = empty_state();
    let parent = group_test_member(&state, "Parent");
    let child = group_test_member(&state, "Child");
    let stranger = group_test_member(&state, "Stranger");
    {
        let store = state.store.lock().unwrap();
        store.parent_link_add(&parent.member_pk, &child.member_pk).unwrap();
    }
    let query = format!("member={}", hex_encode(&child.member_pk));
    // Genuine: stranger refused, recorded parent allowed.
    assert_eq!(handle_request(&state, &signed_get(&stranger, "/devices", &query)).status, 403);
    assert_eq!(handle_request(&state, &signed_get(&parent, "/devices", &query)).status, 200);
    // Storage failure reading parents: 500 for the parent
    // path (was 403 "Forbidden"); the self path reads no
    // parents and stays 200.
    b1_break_table(&state, "parent_links");
    let resp = handle_request(&state, &signed_get(&parent, "/devices", &query));
    assert_eq!(resp.status, 500, "parents-read failure: {}", b1_body(&resp));
    assert!(b1_body(&resp).contains("Store error"));
    assert_eq!(handle_request(&state, &signed_get(&child, "/devices", &query)).status, 200);
}

#[test]
fn b1_device_revoke_role_read_failure_is_store_error_not_denial() {
    let state = empty_state();
    let founder = group_test_member(&state, "Founder");
    let child = group_test_member(&state, "Child");
    {
        let store = state.store.lock().unwrap();
        store
            .member_role_set(&founder.member_pk, crate::family::tables::HouseholdMemberRole::Founder, None, now_epoch())
            .unwrap();
    }
    let founder_revoke = |signer: &GroupTestMember,
                          member: &[u8; PUBKEY_SIZE],
                          device: &[u8; PUBKEY_SIZE],
                          ts: u64|
     -> Response {
        let digest = crate::identity::device_revocation_digest(member, device, ts, "");
        let sig = device_signing(signer).sign(&digest).to_bytes();
        let mut req = bare_request("POST", "/devices/revoke");
        req.body = json!({
            "member_pubkey": hex_encode(member),
            "device_pubkey": hex_encode(device),
            "reason": "",
            "founder_member_pubkey": hex_encode(&signer.member_pk),
            "founder_device_pubkey": hex_encode(&signer.device_pk),
            "timestamp": ts,
            "signature": hex_encode(&sig),
        })
        .to_string()
        .into_bytes();
        handle_request(&state, &req)
    };
    // Genuine: the phone the founder signs with is not one they
    // can take off, and a non-founder signer is refused. Both denials stay
    // byte-identical on the healthy store.
    let resp = founder_revoke(&founder, &founder.member_pk, &founder.device_pk, now_epoch());
    assert_eq!(resp.status, 403, "founder target: {}", b1_body(&resp));
    assert!(b1_body(&resp).contains("This is the phone you are using"));
    let resp = founder_revoke(&child, &child.member_pk, &child.device_pk, now_epoch());
    assert_eq!(resp.status, 403, "non-founder signer: {}", b1_body(&resp));
    assert!(b1_body(&resp).contains("Not the household founder"));
    // Storage failure on the role read: 500 "Store error"
    // at the target gate (the actor gate reads the same
    // role column and converts identically; see report),
    // and nothing is revoked.
    b1_break_users_role(&state);
    let resp = founder_revoke(&founder, &child.member_pk, &child.device_pk, now_epoch());
    assert_eq!(resp.status, 500, "role-read failure revoke: {}", b1_body(&resp));
    assert!(b1_body(&resp).contains("Store error"));
    let store = state.store.lock().unwrap();
    assert!(store
        .device_is_trusted(&child.member_pk, &child.device_pk, now_epoch())
        .unwrap());
}

#[test]
fn b1_device_revoke_device_trust_read_failure_is_store_error_not_denial() {
    let state = empty_state();
    let founder = group_test_member(&state, "Founder");
    let child = group_test_member(&state, "Child");
    {
        let store = state.store.lock().unwrap();
        store
            .member_role_set(&founder.member_pk, crate::family::tables::HouseholdMemberRole::Founder, None, now_epoch())
            .unwrap();
    }
    let founder_revoke = |signer: &GroupTestMember,
                          member: &[u8; PUBKEY_SIZE],
                          device: &[u8; PUBKEY_SIZE],
                          founder_device: &[u8; PUBKEY_SIZE],
                          ts: u64|
     -> Response {
        let digest = crate::identity::device_revocation_digest(member, device, ts, "");
        let sig = device_signing(signer).sign(&digest).to_bytes();
        let mut req = bare_request("POST", "/devices/revoke");
        req.body = json!({
            "member_pubkey": hex_encode(member),
            "device_pubkey": hex_encode(device),
            "reason": "",
            "founder_member_pubkey": hex_encode(&signer.member_pk),
            "founder_device_pubkey": hex_encode(founder_device),
            "timestamp": ts,
            "signature": hex_encode(&sig),
        })
        .to_string()
        .into_bytes();
        handle_request(&state, &req)
    };
    // Genuine: a founder member presenting an unenrolled
    // (hence untrusted) founder device is refused 403
    // "Founder device not trusted" on the healthy store.
    // This gate reads `devices`, distinctly from the role
    // gates above it (which read `users`).
    let untrusted_device = [0xEEu8; PUBKEY_SIZE];
    let resp = founder_revoke(
        &founder,
        &child.member_pk,
        &child.device_pk,
        &untrusted_device,
        now_epoch(),
    );
    assert_eq!(resp.status, 403, "untrusted founder device: {}", b1_body(&resp));
    assert!(b1_body(&resp).contains("Founder device not trusted"));
    // Storage failure checking device trust: the signed
    // founder revoke of a non-founder target is 500
    // "Store error", never the 403 above, and nothing is
    // revoked. The table is hidden behind a view (the
    // carry-test pattern) and restored afterwards so the
    // still-trusted outcome is directly observable.
    {
        let store = state.store.lock().unwrap();
        store
            .connection()
            .execute_batch("ALTER TABLE devices RENAME TO devices_b1_hidden; CREATE VIEW devices AS SELECT 1 AS x;")
            .unwrap();
    }
    let resp = founder_revoke(
        &founder,
        &child.member_pk,
        &child.device_pk,
        &founder.device_pk,
        now_epoch(),
    );
    assert_eq!(resp.status, 500, "device-trust-read failure revoke: {}", b1_body(&resp));
    assert!(b1_body(&resp).contains("Store error"));
    {
        let store = state.store.lock().unwrap();
        store
            .connection()
            .execute_batch("DROP VIEW devices; ALTER TABLE devices_b1_hidden RENAME TO devices;")
            .unwrap();
    }
    let store = state.store.lock().unwrap();
    assert!(store
        .device_is_trusted(&child.member_pk, &child.device_pk, now_epoch())
        .unwrap());
}

#[test]
fn b1_require_primary_founder_role_read_failure_is_store_error_not_denial() {
    let state = empty_state();
    let founder = group_test_member(&state, "Founder");
    let member = group_test_member(&state, "Member");
    {
        let store = state.store.lock().unwrap();
        store
            .member_role_set(&founder.member_pk, crate::family::tables::HouseholdMemberRole::Founder, None, now_epoch())
            .unwrap();
    }
    // Genuine: non-founder refused 403, founder reads inbox.
    let resp = handle_request(&state, &signed_get(&member, "/frontdoor/inbox", ""));
    assert_eq!(resp.status, 403, "non-founder inbox: {}", b1_body(&resp));
    assert_eq!(handle_request(&state, &signed_get(&founder, "/frontdoor/inbox", "")).status, 200);
    // Storage failure on the role read: 500, never 403.
    b1_break_users_role(&state);
    let resp = handle_request(&state, &signed_get(&founder, "/frontdoor/inbox", ""));
    assert_eq!(resp.status, 500, "role-read failure inbox: {}", b1_body(&resp));
    assert!(b1_body(&resp).contains("Store error"));
}

#[test]
fn b1_remote_redeem_and_invite_get_switch_read_failure_is_store_error() {
    let (state, founder, _recovery) = founder_and_state();
    let now = now_epoch();
    assert_eq!(remote_switch(&state, &founder, true).status, 200);
    let (s, invite) = issue_invite(&state, &founder, 0xC7, now + REMOTE_INVITE_TTL_SECONDS);
    assert_eq!(s, 200, "issue: {invite}");
    let invite_id = invite["invite_id"].as_str().unwrap().to_string();
    let joiner = make_identity(53, 54, "phone", now);
    // Genuine switch-off at redemption: the pre-existing 403.
    assert_eq!(remote_switch(&state, &founder, false).status, 200);
    let (s, v) = redeem_remote(&state, &joiner, "Switch Off", &invite_id, &test_word_key(0xC7, TEST_WORDS));
    assert_eq!(s, 403, "switch-off redeem: {v}");
    assert!(v["error"].as_str().unwrap_or("").contains("Remote add is disabled"), "{v}");
    assert_eq!(remote_switch(&state, &founder, true).status, 200);
    // Genuine invite-get reports the switch honestly.
    let resp = handle_request(&state, &signed_request(&founder.member, &founder.member_pk, "GET", "/enroll/remote-invite", "", now_epoch()));
    assert_eq!(resp.status, 200, "invite get: {}", b1_body(&resp));
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["remote_add_enabled"], true);
    // Storage failure reading the switch: both surfaces are
    // 500 "Store error" (redeem was 403 "disabled", the
    // invite-get body a false `remote_add_enabled:false`).
    b1_break_table(&state, "household_config");
    let (s, v) = redeem_remote(&state, &joiner, "Switch Broken", &invite_id, &test_word_key(0xC7, TEST_WORDS));
    assert_eq!(s, 500, "switch-read failure redeem: {v}");
    assert!(v["error"].as_str().unwrap_or("").contains("Store error"), "{v}");
    let resp = handle_request(&state, &signed_request(&founder.member, &founder.member_pk, "GET", "/enroll/remote-invite", "", now_epoch()));
    assert_eq!(resp.status, 500, "switch-read failure invite get: {}", b1_body(&resp));
    assert!(b1_body(&resp).contains("Store error"));
}

#[test]
fn b1_content_recent_and_share_recipients_device_read_failure_is_store_error() {
    let state = empty_state();
    let a = group_test_member(&state, "A");
    let b = group_test_member(&state, "B");
    let c = group_test_member(&state, "C");
    let (status, created) = create_group(&state, &a, "Shares", &[&b, &c]);
    assert_eq!(status, 200);
    let (_group_id, group_id_hex) = group_id_of(&created);
    let share_type = crate::sessions::CONTENT_GROUP_KEY_SHARE;
    // Genuine: an unknown `for` key is refused; the member
    // themself and their own sender device are allowed.
    let (s, _) = fetch_content(&state, &a, &[0xEEu8; 32], share_type);
    assert_eq!(s, 403);
    let (s, _) = fetch_content(&state, &a, &a.member_pk, share_type);
    assert_eq!(s, 200);
    let good_query = format!("sender_device={}", hex_encode(&a.device_pk));
    let resp = handle_request(&state, &signed_get(&a, &format!("/groups/{group_id_hex}/share-recipients"), &good_query));
    assert_eq!(resp.status, 200, "genuine share-recipients: {}", b1_body(&resp));
    let bad_query = format!("sender_device={}", hex_encode(&b.device_pk));
    let resp = handle_request(&state, &signed_get(&a, &format!("/groups/{group_id_hex}/share-recipients"), &bad_query));
    assert_eq!(resp.status, 403, "foreign sender_device: {}", b1_body(&resp));
    // Storage failure listing devices: 500 "Store error" at
    // both gates (share-recipients reaches its gate behind
    // header auth only; content-recent's same read is also
    // in its enrollment check, which already surfaces 500 —
    // the handler-level Err-vs-absent outcome is what is
    // asserted here).
    b1_break_table(&state, "devices");
    let (s, v) = fetch_content(&state, &a, &a.device_pk, share_type);
    assert_eq!(s, 500, "device-read failure recent: {v}");
    assert!(v["error"].as_str().unwrap_or("").contains("Store error"), "{v}");
    let resp = handle_request(&state, &signed_get(&a, &format!("/groups/{group_id_hex}/share-recipients"), &good_query));
    assert_eq!(resp.status, 500, "device-read failure recipients: {}", b1_body(&resp));
    assert!(b1_body(&resp).contains("Store error"));
}

#[test]
fn b1_carry_home_read_failures_skip_copy_and_genuine_copy_lands() {
    use crate::visibility::tables::VisibilityLevel;
    use crate::family::tables::HouseholdMemberRole;
    let home = empty_state();
    let founder = group_test_member(&home, "Founder");
    let now = now_epoch();
    let kid_pk = [0x37u8; PUBKEY_SIZE];
    {
        let store = home.store.lock().unwrap();
        store.member_role_set(&founder.member_pk, HouseholdMemberRole::Founder, None, now).unwrap();
        store.user_register_with_role(&kid_pk, "Kid", HouseholdMemberRole::User).unwrap();
        store.monitoring_set(true, &founder.member_pk, now).unwrap();
        store.visibility_set(&kid_pk, VisibilityLevel::Full, true, &founder.member_pk, now).unwrap();
    }
    let hood = empty_state()
        .with_neighborhood(true)
        .with_home_carry(Some(home.store.clone()), None);
    seed_hood_family(&hood, &founder.member_pk, &founder.member_pk, &[founder.member_pk, kid_pk]);
    let mkmsg = |n: u8| Message {
        header: Some(crate::proto::MessageHeader {
            version: 1,
            timestamp: now,
            sender_pubkey: kid_pk.to_vec(),
            recipients_pubkey: vec![founder.member_pk.to_vec()],
            group_id: Vec::new(),
        }),
        payload_nonce: vec![n; 24],
        ephemeral_pubkey: vec![2u8; 32],
        payload_ciphertext: vec![n; 8],
        keywraps: Vec::new(),
        signature: vec![6u8; 64],
        session_id: Vec::new(),
        message_index: 0,
        oversight: None,
    };
    let home_count = |home: &ApiState| -> i64 {
        let store = home.store.lock().unwrap();
        store
            .connection()
            .query_row("SELECT COUNT(*) FROM user_messages", [], |r| r.get(0))
            .unwrap()
    };
    // Genuine Full-at-home kid: the copy lands.
    carry_neighborhood_message_to_home(&hood, &mkmsg(1));
    assert_eq!(home_count(&home), 1, "genuine carry must land");
    // Seen-check storage failure: the copy is skipped (the
    // old `_ => {}` fell through and saved it anyway).
    {
        let store = home.store.lock().unwrap();
        store
            .connection()
            .execute_batch("ALTER TABLE gossip_seen RENAME TO gossip_seen_b1; CREATE VIEW gossip_seen AS SELECT 1 AS x;")
            .unwrap();
    }
    carry_neighborhood_message_to_home(&hood, &mkmsg(2));
    assert_eq!(home_count(&home), 1, "seen-check storage failure must skip the copy");
    // Visibility storage failure: skipped and logged as a
    // storage failure (outcome: no copy, no panic), never
    // treated as a genuine level read.
    {
        let store = home.store.lock().unwrap();
        store
            .connection()
            .execute_batch("DROP VIEW gossip_seen; ALTER TABLE gossip_seen_b1 RENAME TO gossip_seen; ALTER TABLE visibility_settings RENAME TO visibility_settings_b1; CREATE VIEW visibility_settings AS SELECT 1 AS x;")
            .unwrap();
    }
    carry_neighborhood_message_to_home(&hood, &mkmsg(3));
    assert_eq!(home_count(&home), 1, "visibility storage failure must skip the copy");
}

#[test]
fn backup_blessing_restores_founder_device_and_founder_auth() {
    let state = empty_state();
    let founder = group_test_member(&state, "Founder");
    let backup = SigningKey::from_bytes(&[0xB9; 32]);
    assert_eq!(backup_register(&state, &founder, &backup).status, 200);
    // The founder's only device is lost/revoked.
    {
        let store = state.store.lock().unwrap();
        assert!(store.device_revoke(&founder.member_pk, &founder.device_pk, now_epoch()).unwrap());
    }
    let resp = handle_request(&state, &signed_get(&founder, "/family/monitoring", ""));
    assert_eq!(resp.status, 401, "before blessing: {}", String::from_utf8_lossy(&resp.body));
    // (g) the founder's backup blessing restores a device.
    let new_device = SigningKey::from_bytes(&[0xD6; 32]);
    let new_device_pk = new_device.verifying_key().to_bytes();
    let resp = backup_bless(
        &state, &founder.member_pk, &new_device_pk, "replacement phone", &backup, now_epoch(),
    );
    assert_eq!(resp.status, 200, "bless: {}", String::from_utf8_lossy(&resp.body));
    {
        let store = state.store.lock().unwrap();
        assert!(store.device_is_trusted(&founder.member_pk, &new_device_pk, now_epoch()).unwrap());
        assert_eq!(
            store.member_role_get(&founder.member_pk).unwrap(),
            crate::family::tables::HouseholdMemberRole::Founder
        );
    }
    let on_new = |request| from_phone(request, &founder.member_pk, &new_device, "");
    // Founder-gated auth passes again (monitoring GET probe,
    // and the founder-only PUT confirms the role standing).
    let resp = handle_request(&state, &on_new(signed_get(&founder, "/family/monitoring", "")));
    assert_eq!(resp.status, 200, "monitoring get: {}", String::from_utf8_lossy(&resp.body));
    let resp = handle_request(
        &state,
        &on_new(signed_json(&founder, "PUT", "/family/monitoring", json!({"enabled": true}))),
    );
    assert_eq!(resp.status, 200, "monitoring put: {}", String::from_utf8_lossy(&resp.body));
}

// -- Relay gate (cloud relay) -------------------------------

fn relay_state() -> ApiState {
    empty_state().with_dataset_light(true).with_relay_mode(true)
}

#[test]
fn relay_gate_refuses_non_allowlist_routes() {
    assert!(relay_allows_content_type(crate::sessions::CONTENT_GROUP_KEY_SHARE));
    assert!(relay_allows_content_type(crate::blobs::CONTENT_BLOB_ANNOUNCEMENT));
    assert!(relay_allows_content_type(crate::calls::CONTENT_CALL_SIGNAL));
    assert!(!relay_allows_content_type(crate::events::CONTENT_CALENDAR_EVENT));
    assert!(!relay_allows_content_type(35));
    assert!(!relay_allows_content_type(crate::locations::CONTENT_MEMBER_LOCATION));

    let state = relay_state();
    for (method, path) in [
        ("GET", "/monitoring/flags"),
        ("POST", "/enroll/begin"),
        ("POST", "/groups"),
        ("GET", "/calls/turn-credentials"),
    ] {
        let resp = handle_request(&state, &bare_request(method, path));
        assert_eq!(resp.status, 403, "relay {method} {path}");
        assert_eq!(
            String::from_utf8_lossy(&resp.body),
            "{\"error\":\"relay serves encrypted traffic only\"}",
            "relay body {method} {path}"
        );
    }
    // Allowed control: health serves without auth, as off-relay.
    let resp = handle_request(&state, &bare_request("GET", "/health"));
    assert_eq!(resp.status, 200);
    // Groups GET passes the gate (then fails member auth, not relay).
    let resp = handle_request(&state, &bare_request("GET", "/groups"));
    assert_eq!(resp.status, 401);
    assert!(!String::from_utf8_lossy(&resp.body).contains("relay serves"));

    // Same routes with relay off are not relay refusals.
    let off = empty_state();
    let resp = handle_request(&off, &bare_request("GET", "/monitoring/flags"));
    assert_ne!(
        String::from_utf8_lossy(&resp.body),
        "{\"error\":\"relay serves encrypted traffic only\"}"
    );
    let resp = handle_request(&off, &bare_request("POST", "/enroll/begin"));
    assert_ne!(
        String::from_utf8_lossy(&resp.body),
        "{\"error\":\"relay serves encrypted traffic only\"}"
    );
    let resp = handle_request(&off, &bare_request("GET", "/health"));
    assert_eq!(resp.status, 200);
}

#[test]
fn relay_content_submit_refuses_unencrypted_accepts_encrypted() {
    let state = relay_state();
    let a = group_test_member(&state, "A");
    let b = group_test_member(&state, "B");
    let now = now_epoch();

    // Type 162 (calendar event, signed but not encrypted) refused.
    let event_env = build_event_for(&a, &sample_event(0xE1, "RelayEvt", now as i64, now));
    let resp = submit_content(&state, &a, &event_env);
    assert_eq!(resp.status, 403, "event: {}", String::from_utf8_lossy(&resp.body));
    {
        let store = state.store.lock().unwrap();
        assert_eq!(store.gossip_store_envelope_digests().unwrap().len(), 0);
    }

    // Type 165 (blob announcement) accepted and stored.
    let record = blob_announcement(&a, b"relay sealed blob", now, false);
    let blob_env = crate::blobs::build_blob_envelope(&a.ks, "phone", &record).unwrap();
    let resp = submit_content(&state, &a, &blob_env);
    assert_eq!(resp.status, 202, "blob: {}", String::from_utf8_lossy(&resp.body));

    // Type 168 (call signal) accepted and stored.
    let call_env = build_call_for(&a, &sample_call_signal(&b, "invite", "v=0 offer", now));
    let resp = submit_content(&state, &a, &call_env);
    assert_eq!(resp.status, 202, "call: {}", String::from_utf8_lossy(&resp.body));

    let store = state.store.lock().unwrap();
    assert_eq!(store.gossip_store_envelope_digests().unwrap().len(), 2);
}

#[test]
fn relay_content_submit_box_share_refused_member_share_accepted() {
    let (state, _founder, kid, reader_pk, _node_pk) = box_share_state(Some(true));
    let state = state.with_dataset_light(true).with_relay_mode(true);
    let group_id = [0x6Au8; 16];
    let session_id = [0x71u8; 16];
    let envelope = box_share_for(&state, &kid, &reader_pk, &group_id, &session_id, &[0x42u8; 32]);
    let resp = submit_content(&state, &kid, &envelope);
    assert_eq!(resp.status, 403, "box share: {}", String::from_utf8_lossy(&resp.body));
    {
        let store = state.store.lock().unwrap();
        assert!(store.session_get(&session_id, &reader_pk).unwrap().is_none());
    }

    // Member-to-member share is encrypted traffic: accepted.
    let m1 = group_test_member(&state, "M1");
    let m2 = group_test_member(&state, "M2");
    let share_env = crate::sessions::build_share_envelope(
        &m1.ks,
        "phone",
        &m2.member_pk,
        &m2.device_pk,
        &[0x6Bu8; 16],
        &[0x72u8; 16],
        &[0x43u8; 32],
        now_epoch(),
    )
    .unwrap();
    let resp = submit_content(&state, &m1, &share_env);
    assert_eq!(resp.status, 202, "member share: {}", String::from_utf8_lossy(&resp.body));
}

fn relay_plain_message(
    sender: &GroupTestMember,
    recipient: &[u8; PUBKEY_SIZE],
    group_id: &[u8],
    session_id: &[u8],
    text: &str,
) -> Message {
    let mut msg = Message {
        header: Some(crate::proto::MessageHeader {
            version: 1,
            timestamp: now_epoch(),
            sender_pubkey: sender.member_pk.to_vec(),
            recipients_pubkey: vec![recipient.to_vec()],
            group_id: group_id.to_vec(),
        }),
        payload_nonce: vec![9u8; 24],
        ephemeral_pubkey: vec![8u8; 32],
        payload_ciphertext: text.as_bytes().to_vec(),
        keywraps: Vec::new(),
        signature: Vec::new(),
        session_id: session_id.to_vec(),
        message_index: 0,
        oversight: None,
    };
    let digest = validation::compute_message_signing_digest(&msg).unwrap();
    msg.signature = sender.signing.sign(&digest).to_bytes().to_vec();
    msg
}

#[test]
fn relay_submit_message_1to1_and_group_session_gates() {
    let state = relay_state();
    let a = group_test_member(&state, "A");
    let b = group_test_member(&state, "B");

    // 1:1 message accepted.
    let msg = relay_plain_message(&a, &b.member_pk, &[], &[], "hello relay");
    let resp = submit(&state, &a, &msg);
    assert_eq!(resp.status, 202, "1to1: {}", String::from_utf8_lossy(&resp.body));
    assert_eq!(fetch_recent(&state, &b).len(), 1);

    // Group message without a session refused 400.
    let group_id = [0x6Au8; 16];
    let msg = relay_plain_message(&a, &b.member_pk, &group_id, &[], "no session");
    let resp = submit(&state, &a, &msg);
    assert_eq!(resp.status, 400, "no session: {}", String::from_utf8_lossy(&resp.body));
    assert!(String::from_utf8_lossy(&resp.body).contains("relay: group message without a session"));

    // Group session message with unknown session refused 403.
    let msg = relay_plain_message(&a, &b.member_pk, &group_id, &[0x77u8; 16], "unknown session");
    let resp = submit(&state, &a, &msg);
    assert_eq!(resp.status, 403, "unknown: {}", String::from_utf8_lossy(&resp.body));
    assert!(String::from_utf8_lossy(&resp.body).contains("relay: unknown group session"));

    // With session state present (share stored first, then
    // accepted by the recipient) the group message is accepted.
    let session_id = [0x78u8; 16];
    let share_env = crate::sessions::build_share_envelope(
        &a.ks,
        "phone",
        &b.member_pk,
        &b.device_pk,
        &group_id,
        &session_id,
        &[0x44u8; 32],
        now_epoch(),
    )
    .unwrap();
    let resp = submit_content(&state, &a, &share_env);
    assert_eq!(resp.status, 202, "share: {}", String::from_utf8_lossy(&resp.body));
    {
        let store = state.store.lock().unwrap();
        crate::sessions::accept_share(&store, &share_env, &b.ks, "phone", now_epoch()).unwrap();
        assert!(store.session_exists(&session_id).unwrap());
    }
    let msg = relay_plain_message(&a, &b.member_pk, &group_id, &session_id, "known session");
    let resp = submit(&state, &a, &msg);
    assert_eq!(resp.status, 202, "known: {}", String::from_utf8_lossy(&resp.body));
}

#[test]
fn relay_dispatch_routes_root_and_datasets() {
    let id = "ab".repeat(32);
    let state = relay_state().with_node_identity(
        String::new(),
        8003,
        0,
        Some([0x42u8; 32]),
    );
    let datasets = vec![(id.clone(), state)];
    // Root health: relay node info, no reader key advertised.
    let resp = relay_dispatch(&datasets, &bare_request("GET", "/health"));
    assert_eq!(resp.status, 200);
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["status"], "healthy");
    assert_eq!(v["node_pubkey"], hex_encode(&[0x42u8; 32]));
    assert!(v.get("reader_pubkey").is_none());
    // Dataset listing carries ids only.
    let resp = relay_dispatch(&datasets, &bare_request("GET", "/datasets"));
    assert_eq!(resp.status, 200);
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["datasets"], json!([{ "id": id }]));
    // Per-dataset prefix dispatches into that dataset.
    let resp = relay_dispatch(
        &datasets,
        &bare_request("GET", &format!("/d/{id}/health")),
    );
    assert_eq!(resp.status, 200);
    // Unknown dataset and unknown root paths are 404.
    let resp = relay_dispatch(
        &datasets,
        &bare_request("GET", "/d/deadbeef/health"),
    );
    assert_eq!(resp.status, 404);
    let resp = relay_dispatch(&datasets, &bare_request("GET", "/nope"));
    assert_eq!(resp.status, 404);
}

#[test]
fn relay_dispatch_routes_root_sync_by_box_node_key() {
    let id = "cd".repeat(32);
    let state = relay_state().with_node_identity(
        String::new(),
        8003,
        0,
        Some([0x42u8; 32]),
    );
    let box_key = [0x5Au8; 32];
    {
        let store = state.store.lock().unwrap();
        store
            .node_trust_add(&box_key, Some("localhost"), "pairing")
            .unwrap();
    }
    let datasets = vec![(id, state)];

    // Root /node/info serves the first dataset's node info.
    let resp = relay_dispatch(&datasets, &bare_request("GET", "/node/info"));
    assert_eq!(resp.status, 200);
    let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(v["node_pubkey"], hex_encode(&[0x42u8; 32]));

    // Trusted box key at a bare /sync/ path dispatches into
    // that dataset: the handler's own 401 for the unsigned
    // request proves dispatch (the refusal here would be 404).
    let mut req = bare_request("GET", "/sync/status");
    req.headers
        .insert("x-node-pubkey".to_string(), hex_encode(&box_key));
    let resp = relay_dispatch(&datasets, &req);
    assert_eq!(resp.status, 401, "dispatched: {}", String::from_utf8_lossy(&resp.body));
    assert_ne!(
        String::from_utf8_lossy(&resp.body),
        "{\"error\":\"Not Found\"}"
    );

    // Unknown box key is refused 404.
    let mut req = bare_request("GET", "/sync/status");
    req.headers
        .insert("x-node-pubkey".to_string(), hex_encode(&[0x6Bu8; 32]));
    let resp = relay_dispatch(&datasets, &req);
    assert_eq!(resp.status, 404);

    // No node key header is refused 404.
    let resp = relay_dispatch(&datasets, &bare_request("GET", "/sync/status"));
    assert_eq!(resp.status, 404);
}

// -- Web sign-in from a phone (web passes) -----------------------

/// A browser: its own key, its request id, what it calls itself.
struct TestBrowser {
    key: SigningKey,
    pk: [u8; 32],
    request_id: [u8; 16],
    label: String,
}

fn test_browser(seed: u8) -> TestBrowser {
    let key = SigningKey::from_bytes(&[seed; 32]);
    TestBrowser { pk: key.verifying_key().to_bytes(), key, request_id: [seed ^ 0x5A; 16], label: "Firefox on Linux".to_string() }
}

fn web_begin(state: &ApiState, browser: &TestBrowser) -> Response {
    let ts = now_epoch();
    let digest = crate::identity::web_signin_digest(&browser.pk, &browser.request_id, ts, &browser.label);
    let body = serde_json::json!({
        "request_id": hex_encode(&browser.request_id),
        "browser_pubkey": hex_encode(&browser.pk),
        "label": browser.label,
        "timestamp": ts,
        "signature": hex_encode(&browser.key.sign(&digest).to_bytes()),
    });
    let mut req = bare_request("POST", "/web/signin/begin");
    req.body = body.to_string().into_bytes();
    handle_request(state, &req)
}

fn web_status(state: &ApiState, browser: &TestBrowser) -> serde_json::Value {
    let mut req = bare_request("GET", "/web/signin/status");
    req.query = format!("request={}", hex_encode(&browser.request_id));
    let resp = handle_request(state, &req);
    assert_eq!(resp.status, 200);
    serde_json::from_slice(&resp.body).unwrap()
}

/// What the member's phone sends: a pass it signed with the member key.
fn web_pass_body(member: &GroupTestMember, browser: &TestBrowser, issued_at: u64, expires_at: u64) -> serde_json::Value {
    web_pass_body_for(crate::webpass::Scope::LivingRoomUploads, member, browser, issued_at, expires_at)
}

fn web_pass_body_for(scope: crate::webpass::Scope, member: &GroupTestMember, browser: &TestBrowser, issued_at: u64, expires_at: u64) -> serde_json::Value {
    let scope = scope.as_str();
    let digest = crate::identity::web_pass_digest(&member.member_pk, &browser.pk, scope, &browser.label, issued_at, expires_at);
    serde_json::json!({
        "request_id": hex_encode(&browser.request_id),
        "browser_pubkey": hex_encode(&browser.pk),
        "scope": scope,
        "label": browser.label,
        "issued_at": issued_at,
        "expires_at": expires_at,
        "signature": hex_encode(&member.signing.sign(&digest).to_bytes()),
    })
}

fn web_approve(state: &ApiState, member: &GroupTestMember, browser: &TestBrowser) -> Response {
    let now = now_epoch();
    let body = web_pass_body(member, browser, now, now + 30 * 24 * 60 * 60);
    handle_request(state, &signed_json(member, "POST", "/web/signin/approve", body))
}

/// A request the browser signs with its own key, under `X-Web-Pass`.
fn web_signed(browser: &TestBrowser, method: &str, path: &str, query: &str, body: &[u8]) -> Request {
    let ts = test_sign_timestamp(now_epoch());
    let digest = compute_request_digest(method, path, query, &ts.to_string(), &browser.pk, body);
    let mut headers = HashMap::new();
    headers.insert("x-web-pass".to_string(), hex_encode(&browser.pk));
    headers.insert("x-signature".to_string(), hex_encode(&browser.key.sign(&digest).to_bytes()));
    headers.insert("x-timestamp".to_string(), ts.to_string());
    Request { method: method.to_string(), path: path.to_string(), query: query.to_string(), headers, body: body.to_vec() }
}

fn household_browser(state: &ApiState, member: &GroupTestMember, seed: u8) -> TestBrowser {
    let browser = test_browser(seed);
    assert_eq!(web_begin(state, &browser).status, 200);
    let now = now_epoch();
    let body = web_pass_body_for(crate::webpass::Scope::Household, member, &browser, now, now + 3600);
    let resp = handle_request(state, &signed_json(member, "POST", "/web/signin/approve", body));
    assert_eq!(resp.status, 200, "approve: {}", String::from_utf8_lossy(&resp.body));
    browser
}

fn signed_in_browser(state: &ApiState, member: &GroupTestMember, seed: u8) -> TestBrowser {
    let browser = test_browser(seed);
    assert_eq!(web_begin(state, &browser).status, 200);
    let resp = web_approve(state, member, &browser);
    assert_eq!(resp.status, 200, "approve: {}", String::from_utf8_lossy(&resp.body));
    browser
}

#[test]
fn a_phone_lets_a_browser_in_and_the_browser_learns_who_it_is() {
    let (state, parent, _child) = blob_state("web-signin-flow");
    let browser = test_browser(0x41);
    assert_eq!(web_begin(&state, &browser).status, 200);
    assert_eq!(web_status(&state, &browser)["status"], "waiting");
    // Not let in yet: the browser's key opens nothing.
    assert_eq!(handle_request(&state, &web_signed(&browser, "GET", "/web/me", "", b"")).status, 401);

    let resp = web_approve(&state, &parent, &browser);
    assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
    let status = web_status(&state, &browser);
    assert_eq!(status["status"], "approved");
    assert_eq!(status["member_pubkey"], hex_encode(&parent.member_pk));

    let me = handle_request(&state, &web_signed(&browser, "GET", "/web/me", "", b""));
    assert_eq!(me.status, 200);
    let me: serde_json::Value = serde_json::from_slice(&me.body).unwrap();
    assert_eq!(me["username"], "Parent");
    assert_eq!(me["scope"], "living-room-uploads");

    // The phone sees it, and it is not one of the member's devices.
    let passes = handle_request(&state, &signed_get(&parent, "/web/passes", ""));
    let passes: serde_json::Value = serde_json::from_slice(&passes.body).unwrap();
    assert_eq!(passes["passes"][0]["browser_pubkey"], hex_encode(&browser.pk));
    let store = state.store.lock().unwrap();
    assert!(!store.device_is_trusted(&parent.member_pk, &browser.pk, now_epoch()).unwrap());
    assert!(store.device_list(&parent.member_pk).unwrap().iter().all(|d| d.device_pubkey != browser.pk));
    drop(store);
    let _ = std::fs::remove_dir_all(&state.blob_dir);
}

#[test]
fn a_signed_in_browser_adds_a_movie_to_the_living_room() {
    let (state, parent, _child) = blob_state("web-signin-upload");
    let browser = signed_in_browser(&state, &parent, 0x42);
    let now = now_epoch();
    let file = b"an mp4, more or less".to_vec();
    let mut rec = library_announcement(&parent, &file, now);
    rec.sender_device_pubkey = browser.pk.to_vec();
    let blob_hex = hex_encode(&rec.blob_id);
    let announce = crate::blobs::build_blob_envelope_with_keys(&parent.member_pk, &browser.key, &rec).unwrap();
    let resp = handle_request(&state, &web_signed(&browser, "POST", "/content/submit", "", &announce.encode_to_vec()));
    assert_eq!(resp.status, 202, "announce: {}", String::from_utf8_lossy(&resp.body));
    let path = format!("/blobs/{blob_hex}");
    assert_eq!(handle_request(&state, &web_signed(&browser, "PUT", &path, "", &file)).status, 200);
    let item = crate::watch::build_watch_item_envelope_with_keys(&parent.member_pk, &browser.key, &sample_watch_item(rec.blob_id.clone(), now)).unwrap();
    let resp = handle_request(&state, &web_signed(&browser, "POST", "/content/submit", "", &item.encode_to_vec()));
    assert_eq!(resp.status, 202, "item: {}", String::from_utf8_lossy(&resp.body));

    // The family sees it on their phones, added by the member.
    let listed = handle_request(&state, &signed_get(&parent, "/watch/items", ""));
    let listed: serde_json::Value = serde_json::from_slice(&listed.body).unwrap();
    assert_eq!(listed["items"][0]["title"], "Test Movie");
    // And the browser can see the library too.
    assert_eq!(handle_request(&state, &web_signed(&browser, "GET", "/watch/items", "", b"")).status, 200);
    let _ = std::fs::remove_dir_all(&state.blob_dir);
}

#[test]
fn a_browser_pass_reaches_only_living_room_uploads() {
    let (state, parent, child) = blob_state("web-signin-scope");
    let browser = signed_in_browser(&state, &parent, 0x43);
    let now = now_epoch();
    // Routes an uploads pass does not cover, whether or not a household
    // pass would.
    for (method, path) in [("GET", "/users"), ("GET", "/messages/recent"), ("GET", "/household/devices"), ("GET", "/watch/progress"), ("GET", "/web/passes"), ("GET", "/events"), ("GET", "/chores")] {
        assert_eq!(handle_request(&state, &web_signed(&browser, method, path, "", b"")).status, 403, "{method} {path}");
    }
    // A record outside the scope, even one the browser signed itself.
    let progress = crate::watch::build_watch_progress_envelope_with_keys(
        &parent.member_pk,
        &browser.key,
        &crate::proto::WatchProgress { item_id: vec![7u8; 16], position_seconds: 10, watched: false, updated_at: now, ..Default::default() },
    )
    .unwrap();
    assert_eq!(handle_request(&state, &web_signed(&browser, "POST", "/content/submit", "", &progress.encode_to_vec())).status, 403);
    // A file that is not for the library (a chat photo) is refused.
    let mut chat = library_announcement(&parent, b"a chat photo", now);
    chat.library = false;
    chat.sender_device_pubkey = browser.pk.to_vec();
    let env = crate::blobs::build_blob_envelope_with_keys(&parent.member_pk, &browser.key, &chat).unwrap();
    assert_ne!(handle_request(&state, &web_signed(&browser, "POST", "/content/submit", "", &env.encode_to_vec())).status, 202);
    // Nor may it act for another member.
    let rec = library_announcement(&child, b"someone else's", now);
    let env = crate::blobs::build_blob_envelope_with_keys(&child.member_pk, &browser.key, &rec).unwrap();
    assert_ne!(handle_request(&state, &web_signed(&browser, "POST", "/content/submit", "", &env.encode_to_vec())).status, 202);
    // A member request may not carry a pass alongside.
    let mut both = web_signed(&browser, "GET", "/web/me", "", b"");
    both.headers.insert("x-user-pubkey".to_string(), hex_encode(&parent.member_pk));
    assert_eq!(handle_request(&state, &both).status, 400);
    let _ = std::fs::remove_dir_all(&state.blob_dir);
}

#[test]
fn a_sign_in_is_answered_once_by_a_pass_that_matches_it() {
    let (state, parent, child) = blob_state("web-signin-approve");
    let now = now_epoch();
    // Nobody started this one.
    let stranger = test_browser(0x44);
    assert_eq!(web_approve(&state, &parent, &stranger).status, 404);

    let browser = test_browser(0x45);
    assert_eq!(web_begin(&state, &browser).status, 200);
    // The same request id cannot be started twice.
    assert_eq!(web_begin(&state, &browser).status, 409);
    // Longer than thirty days.
    let long = web_pass_body(&parent, &browser, now, now + 31 * 24 * 60 * 60);
    assert_eq!(handle_request(&state, &signed_json(&parent, "POST", "/web/signin/approve", long)).status, 400);
    // A pass signed by someone other than the phone's member.
    let mut forged = web_pass_body(&child, &browser, now, now + 3600);
    forged["signature"] = web_pass_body(&child, &browser, now, now + 3600)["signature"].clone();
    assert_eq!(handle_request(&state, &signed_json(&parent, "POST", "/web/signin/approve", forged)).status, 403);
    // A pass for another key than the browser registered.
    let other = TestBrowser { request_id: browser.request_id, ..test_browser(0x46) };
    assert_eq!(handle_request(&state, &signed_json(&parent, "POST", "/web/signin/approve", web_pass_body(&parent, &other, now, now + 3600))).status, 409);
    // A label other than the one the browser showed.
    let relabelled = TestBrowser { label: "Your bank".to_string(), ..test_browser(0x45) };
    assert_eq!(handle_request(&state, &signed_json(&parent, "POST", "/web/signin/approve", web_pass_body(&parent, &relabelled, now, now + 3600))).status, 409);

    assert_eq!(web_approve(&state, &parent, &browser).status, 200);
    // Answered: a second answer (a replayed or photographed QR) finds nothing.
    assert_eq!(web_approve(&state, &child, &browser).status, 404);
    let _ = std::fs::remove_dir_all(&state.blob_dir);
}

#[test]
fn a_browser_sign_in_ends_when_the_phone_takes_it_back_or_the_browser_signs_out() {
    let (state, parent, child) = blob_state("web-signin-revoke");
    let first = signed_in_browser(&state, &parent, 0x47);
    let second = signed_in_browser(&state, &parent, 0x48);
    let revoke = |by: &GroupTestMember, browser: &TestBrowser| {
        handle_request(&state, &signed_json(by, "POST", "/web/passes/revoke", serde_json::json!({ "browser_pubkey": hex_encode(&browser.pk) })))
    };
    // Only the member who let it in takes it back.
    assert_eq!(revoke(&child, &first).status, 404);
    assert_eq!(revoke(&parent, &first).status, 200);
    assert_eq!(handle_request(&state, &web_signed(&first, "GET", "/web/me", "", b"")).status, 401);
    assert_eq!(web_status(&state, &first)["status"], "gone");

    assert_eq!(handle_request(&state, &web_signed(&second, "POST", "/web/signout", "", b"")).status, 200);
    assert_eq!(handle_request(&state, &web_signed(&second, "GET", "/web/me", "", b"")).status, 401);
    let passes = handle_request(&state, &signed_get(&parent, "/web/passes", ""));
    let passes: serde_json::Value = serde_json::from_slice(&passes.body).unwrap();
    assert_eq!(passes["passes"].as_array().unwrap().len(), 0);
    let _ = std::fs::remove_dir_all(&state.blob_dir);
}

#[test]
fn unanswered_sign_ins_expire_and_cannot_pile_up() {
    let store = Store::open_in_memory().unwrap();
    store.init_schema().unwrap();
    let t0 = 1_800_000_000u64;
    let key = [9u8; 32];
    for i in 0..crate::webpass::MAX_WAITING_REQUESTS {
        let id = [i as u8; 16];
        assert!(matches!(store.web_signin_begin(&id, &key, "a", t0).unwrap(), crate::webpass::tables::Begun::Waiting { .. }));
    }
    assert_eq!(store.web_signin_begin(&[0xEE; 16], &key, "a", t0).unwrap(), crate::webpass::tables::Begun::Busy);
    assert!(matches!(store.web_signin_state(&[0u8; 16], t0 + 10).unwrap(), crate::webpass::tables::SigninState::Waiting { .. }));
    // Five minutes later nobody answered: gone, and there is room again.
    let later = t0 + crate::webpass::SIGNIN_REQUEST_SECONDS;
    assert_eq!(store.web_signin_state(&[0u8; 16], later).unwrap(), crate::webpass::tables::SigninState::Gone);
    assert!(matches!(store.web_signin_begin(&[0xEE; 16], &key, "a", later).unwrap(), crate::webpass::tables::Begun::Waiting { .. }));
}

#[test]
fn a_pass_lapses_on_its_date_and_never_lasts_past_thirty_days() {
    let member = SigningKey::from_bytes(&[3u8; 32]);
    let member_pk = member.verifying_key().to_bytes();
    let browser = [4u8; 32];
    let scope = crate::webpass::Scope::LivingRoomUploads;
    let pass = |issued: u64, expires: u64| {
        let digest = crate::identity::web_pass_digest(&member_pk, &browser, scope.as_str(), "x", issued, expires);
        crate::webpass::WebPass {
            browser_pubkey: browser, member_pubkey: member_pk, scope, label: "x".into(),
            issued_at: issued, expires_at: expires, signature: member.sign(&digest).to_bytes().to_vec(), revoked_at: None,
        }
    };
    let t = 1_800_000_000u64;
    let p = pass(t, t + 100);
    assert!(p.in_force(t + 99));
    assert!(!p.in_force(t + 100));
    assert!(!pass(t, t + crate::webpass::MAX_PASS_SECONDS + 1).in_force(t));
    let mut edited = p.clone();
    edited.expires_at += 1000;
    assert!(!edited.in_force(t), "a pass with a changed date no longer verifies");
}

/// Every route that lets a person, a device or a browser in, or hands
/// out keys or a backup, or reads what is encrypted: no browser reaches
/// any of them, whatever pass it holds.
const NO_BROWSER_ROUTES: &[(&str, &str)] = &[
    ("POST", "/enroll/begin"),
    ("POST", "/enroll/approve"),
    ("GET", "/enroll/pending"),
    ("POST", "/enroll/presence-challenge"),
    ("POST", "/enroll/backup-approve"),
    ("GET", "/enroll/remote-invite"),
    ("POST", "/enroll/remote-invite"),
    ("POST", "/enroll/remote-invite/cancel"),
    ("POST", "/enroll/remote-redeem"),
    ("GET", "/family/remote-add"),
    ("PUT", "/family/remote-add"),
    ("GET", "/members/backup-key"),
    ("POST", "/members/backup-key"),
    ("DELETE", "/members/backup-key"),
    ("POST", "/setup/founder"),
    ("POST", "/web/signin/approve"),
    ("GET", "/web/passes"),
    ("POST", "/web/passes/revoke"),
    ("GET", "/devices"),
    ("POST", "/devices/revoke"),
    ("POST", "/household/config"),
    ("POST", "/family/roles"),
    ("PUT", "/family/visibility"),
    ("PUT", "/family/monitoring"),
    ("POST", "/family/remove"),
    ("POST", "/family/id"),
    ("POST", "/groups"),
    ("POST", "/neighborhood/invite"),
    ("POST", "/neighborhood/admit"),
    ("POST", "/neighborhood/accept"),
    ("POST", "/neighborhood/remove"),
    ("POST", "/neighborhood/withdraw"),
    ("GET", "/messages/recent"),
    ("POST", "/messages/submit"),
    ("GET", "/messages/conversations"),
    ("GET", "/locations"),
    ("GET", "/calls/signals"),
    ("GET", "/monitoring/conversations"),
    ("GET", "/sync/status"),
    ("POST", "/push/register"),
];

#[test]
fn no_pass_covers_letting_anyone_in() {
    use crate::webpass::Scope;
    for scope in [Scope::LivingRoomUploads, Scope::Household] {
        for (method, path) in NO_BROWSER_ROUTES {
            assert!(!scope.covers_route(&route(path), method), "{} covers {method} {path}", scope.as_str());
        }
    }
    assert!(Scope::Household.includes(Scope::LivingRoomUploads));
    assert!(!Scope::LivingRoomUploads.includes(Scope::Household));
    assert_eq!(Scope::parse("household"), Some(Scope::Household));
    // Nothing encrypted is a record a pass signs.
    for ct in [
        crate::sessions::CONTENT_GROUP_KEY_SHARE,
        crate::sessions::CONTENT_CONVERSATION_METADATA,
        crate::reactions::CONTENT_MESSAGE_REACTION,
        crate::locations::CONTENT_MEMBER_LOCATION,
        crate::calls::CONTENT_CALL_SIGNAL,
        crate::lobby::CONTENT_LOBBY_SIGNAL,
        crate::scanner::CONTENT_MONITORING_FLAG,
    ] {
        assert!(!Scope::Household.allows_content_type(ct), "{ct}");
    }
}

#[test]
fn a_household_browser_lets_no_one_in() {
    let (state, parent, _child) = blob_state("web-household-closed");
    let browser = household_browser(&state, &parent, 0x51);
    for (method, path) in NO_BROWSER_ROUTES {
        let resp = handle_request(&state, &web_signed(&browser, method, path, "", b"{}"));
        assert_eq!(resp.status, 403, "{method} {path}: {}", String::from_utf8_lossy(&resp.body));
    }
    // An encrypted file outside the Living Room and the wall (a chat
    // attachment), signed by the browser itself.
    let now = now_epoch();
    let mut photo = library_announcement(&parent, b"a chat attachment", now);
    photo.library = false;
    photo.kind = "file".to_string();
    photo.key_wraps = browser_photo(&parent, &browser, b"x", now).key_wraps;
    photo.sender_device_pubkey = browser.pk.to_vec();
    let env = crate::blobs::build_blob_envelope_with_keys(&parent.member_pk, &browser.key, &photo).unwrap();
    assert_ne!(handle_request(&state, &web_signed(&browser, "POST", "/content/submit", "", &env.encode_to_vec())).status, 202);
    let _ = std::fs::remove_dir_all(&state.blob_dir);
}

#[test]
fn a_household_browser_does_the_house_as_its_member() {
    let (state, parent, child) = blob_state("web-household-open");
    let browser = household_browser(&state, &parent, 0x52);
    let me = handle_request(&state, &web_signed(&browser, "GET", "/web/me", "", b""));
    let me: serde_json::Value = serde_json::from_slice(&me.body).unwrap();
    assert_eq!(me["scope"], "household");
    for path in ["/users", "/events", "/chores", "/games", "/announcements", "/watch/items", "/watch/progress", "/watch/tv", "/household/config", "/household/devices", "/family/roles"] {
        let resp = handle_request(&state, &web_signed(&browser, "GET", path, "", b""));
        assert_eq!(resp.status, 200, "GET {path}: {}", String::from_utf8_lossy(&resp.body));
    }
    let submit = |env: Envelope| handle_request(&state, &web_signed(&browser, "POST", "/content/submit", "", &env.encode_to_vec()));
    let now = now_epoch();

    // Kitchen: a chore for the child, shown as the parent's.
    let chore = crate::chores::build_chore_definition_envelope_with_keys("Feed the cat", &child.member_pk, crate::chores::ChoreRepeat::Daily, now, &browser.key).unwrap();
    let resp = submit(chore);
    assert_eq!(resp.status, 202, "chore: {}", String::from_utf8_lossy(&resp.body));
    let chores = handle_request(&state, &signed_get(&parent, "/chores", ""));
    let chores: serde_json::Value = serde_json::from_slice(&chores.body).unwrap();
    let listed = chores.to_string();
    assert!(listed.contains("Feed the cat"), "{listed}");
    assert!(listed.contains(&hex_encode(&parent.member_pk)), "the chore is the parent's: {listed}");
    assert!(!listed.contains(&format!("\"creator_pubkey\":\"{}\"", hex_encode(&browser.pk))), "{listed}");

    // A house announcement, and watching: the member's own records.
    let resp = submit(crate::intercom::build_house_announcement_envelope_with_keys(&parent.member_pk, &browser.key, "Dinner at six", now).unwrap());
    assert_eq!(resp.status, 202, "announcement: {}", String::from_utf8_lossy(&resp.body));
    let progress = crate::watch::build_watch_progress_envelope_with_keys(
        &parent.member_pk,
        &browser.key,
        &crate::proto::WatchProgress { item_id: vec![7u8; 16], position_seconds: 10, watched: false, updated_at: now, ..Default::default() },
    )
    .unwrap();
    let resp = submit(progress);
    assert_eq!(resp.status, 202, "progress: {}", String::from_utf8_lossy(&resp.body));

    // An event from the browser, and the browser's answer to it, both
    // listed as the parent's.
    let event = crate::proto::CalendarEvent {
        event_id: vec![0xE7; 16],
        title: "Web hike".to_string(), notes: String::new(), location: String::new(),
        start_unix: now as i64 + 86_400, end_unix: now as i64 + 90_000, timezone: "UTC".to_string(), all_day: false, rrule: String::new(),
        created_by: Vec::new(), actor_member_pubkey: Vec::new(), actor_device_pubkey: Vec::new(),
        created_at: now, updated_at: now, deleted: false, signature: Vec::new(),
    };
    let env = crate::events::build_event_envelope_with_keys(&parent.member_pk, &browser.key, &event).unwrap();
    let resp = handle_request(&state, &web_signed(&browser, "POST", "/events", "", &env.encode_to_vec()));
    assert!(resp.status == 200 || resp.status == 201 || resp.status == 202, "event: {} {}", resp.status, String::from_utf8_lossy(&resp.body));
    let rsvp = crate::rsvp::build_event_rsvp_envelope_with_keys(&parent.member_pk, &browser.key, [0xE7; 16], "yes", now).unwrap();
    let resp = submit(rsvp);
    assert_eq!(resp.status, 202, "rsvp: {}", String::from_utf8_lossy(&resp.body));
    let events = handle_request(&state, &signed_get(&child, "/events", ""));
    let events: serde_json::Value = serde_json::from_slice(&events.body).unwrap();
    assert_eq!(events["events"][0]["created_by"], hex_encode(&parent.member_pk), "{events}");
    let rsvps = handle_request(&state, &signed_get(&child, "/events/rsvps", &format!("event={}", hex_encode(&[0xE7u8; 16]))));
    let rsvps: serde_json::Value = serde_json::from_slice(&rsvps.body).unwrap();
    assert_eq!(rsvps["rsvps"][0]["member_pubkey"], hex_encode(&parent.member_pk), "{rsvps}");
    assert_eq!(rsvps["rsvps"][0]["status"], "yes", "{rsvps}");

    // Game Room: the browser sets out a game for the parent and child.
    let setout = crate::proto::GameRecord {
        game_id: vec![9u8; 16], seq: 0, kind: "setout".into(), game_kind: "chess".into(),
        players: vec![parent.member_pk.to_vec(), child.member_pk.to_vec()], payload: Vec::new(), created_at: now,
        ..Default::default()
    };
    let resp = submit(crate::games::build_game_record_envelope_with_keys(&parent.member_pk, &browser.key, &setout).unwrap());
    assert_eq!(resp.status, 202, "game: {}", String::from_utf8_lossy(&resp.body));

    // It may not act for anyone else in the house.
    let as_child = crate::games::build_game_record_envelope_with_keys(&child.member_pk, &browser.key, &crate::proto::GameRecord { game_id: vec![8u8; 16], ..setout.clone() }).unwrap();
    assert_ne!(submit(as_child).status, 202);
    let _ = std::fs::remove_dir_all(&state.blob_dir);
}

/// A wall photo as a browser announces it: plain bytes, kind "photo", a
/// key wrapped to the browser itself (the box wants one wrap, as for the
/// phones), the member as sender.
fn browser_photo(member: &GroupTestMember, browser: &TestBrowser, bytes: &[u8], now: u64) -> BlobAnnouncement {
    let blob_id: [u8; 32] = Sha256::digest(bytes).into();
    BlobAnnouncement {
        blob_id: blob_id.to_vec(),
        size: bytes.len() as u64,
        kind: "photo".to_string(),
        filename: String::new(),
        sender_member_pubkey: member.member_pk.to_vec(),
        sender_device_pubkey: browser.pk.to_vec(),
        created_at: now,
        updated_at: now,
        key_wraps: vec![crate::proto::BlobKeyWrap {
            recipient_member_pubkey: member.member_pk.to_vec(),
            recipient_device_pubkey: browser.pk.to_vec(),
            ephemeral_pubkey: browser.pk.to_vec(),
            key_nonce: vec![7u8; 24],
            wrapped_key: vec![6u8; 48],
        }],
        ..Default::default()
    }
}

#[test]
fn a_household_browser_puts_photos_on_the_wall_as_its_member() {
    let (state, parent, child) = blob_state("web-household-photos");
    let browser = household_browser(&state, &parent, 0x56);
    let now = now_epoch();
    let submit = |b: &TestBrowser, env: Envelope| handle_request(&state, &web_signed(b, "POST", "/content/submit", "", &env.encode_to_vec()));

    // The photo, its bytes, the post and a comment, all from the browser.
    let jpeg = b"\xff\xd8\xff\xe0 not really a jpeg, but plain bytes all the same".to_vec();
    let record = browser_photo(&parent, &browser, &jpeg, now);
    let blob_id: [u8; 32] = record.blob_id.clone().try_into().unwrap();
    let resp = submit(&browser, crate::blobs::build_blob_envelope_with_keys(&parent.member_pk, &browser.key, &record).unwrap());
    assert_eq!(resp.status, 202, "photo: {}", String::from_utf8_lossy(&resp.body));
    let put = handle_request(&state, &web_signed(&browser, "PUT", &format!("/blobs/{}", hex_encode(&blob_id)), "", &jpeg));
    assert_eq!(put.status, 200, "put: {}", String::from_utf8_lossy(&put.body));
    let post = crate::photoposts::build_photo_post_envelope_with_keys(&parent.member_pk, &browser.key, blob_id, "From the laptop", now).unwrap();
    let resp = submit(&browser, post);
    assert_eq!(resp.status, 202, "post: {}", String::from_utf8_lossy(&resp.body));
    let comment = crate::photocomments::build_photo_comment_envelope_with_keys(&parent.member_pk, &browser.key, blob_id, [0xC0; 16], "Nice one", now).unwrap();
    let resp = submit(&browser, comment);
    assert_eq!(resp.status, 202, "comment: {}", String::from_utf8_lossy(&resp.body));

    // The child's phone sees the parent's photo, post and comment.
    let posts = handle_request(&state, &signed_get(&child, "/photo-posts", ""));
    let posts: serde_json::Value = serde_json::from_slice(&posts.body).unwrap();
    assert_eq!(posts["posts"][0]["caption"], "From the laptop", "{posts}");
    assert!(posts.to_string().contains(&hex_encode(&parent.member_pk)), "{posts}");
    let got = get_blob(&state, &child, &hex_encode(&blob_id));
    assert_eq!((got.status, got.wire_body()), (200, jpeg.clone()));
    let comments = handle_request(&state, &signed_get(&child, "/photo-comments", &format!("photo={}", hex_encode(&blob_id))));
    let comments: serde_json::Value = serde_json::from_slice(&comments.body).unwrap();
    assert!(comments.to_string().contains("Nice one") && comments.to_string().contains(&hex_encode(&parent.member_pk)), "{comments}");
    // And the browser reads the wall.
    for (path, query) in [("/photo-posts", String::new()), ("/photo-comments", format!("photo={}", hex_encode(&blob_id)))] {
        let resp = handle_request(&state, &web_signed(&browser, "GET", path, &query, b""));
        assert_eq!(resp.status, 200, "GET {path}: {}", String::from_utf8_lossy(&resp.body));
    }
    let resp = handle_request(&state, &web_signed(&browser, "GET", &format!("/blobs/{}", hex_encode(&blob_id)), "", b""));
    assert_eq!((resp.status, resp.wire_body()), (200, jpeg));

    // Never a photo for a chat or a group, and never as someone else.
    let mut chat = browser_photo(&parent, &browser, b"for a group", now);
    chat.group_id = vec![0x11; 16];
    chat.session_id = vec![0x22; 16];
    assert_ne!(submit(&browser, crate::blobs::build_blob_envelope_with_keys(&parent.member_pk, &browser.key, &chat).unwrap()).status, 202);
    let as_child = browser_photo(&child, &browser, b"the child's?", now);
    assert_ne!(submit(&browser, crate::blobs::build_blob_envelope_with_keys(&child.member_pk, &browser.key, &as_child).unwrap()).status, 202);

    // A browser let in for uploads only adds no photo, post or comment.
    let uploads = signed_in_browser(&state, &parent, 0x57);
    let photo = browser_photo(&parent, &uploads, b"uploads only", now);
    assert_ne!(submit(&uploads, crate::blobs::build_blob_envelope_with_keys(&parent.member_pk, &uploads.key, &photo).unwrap()).status, 202);
    // Not as a library file either: the wall would list it.
    let mut as_library = library_announcement(&parent, b"a photo dressed as a library file", now);
    as_library.kind = "photo".to_string();
    as_library.sender_device_pubkey = uploads.pk.to_vec();
    let resp = submit(&uploads, crate::blobs::build_blob_envelope_with_keys(&parent.member_pk, &uploads.key, &as_library).unwrap());
    assert_ne!(resp.status, 202, "{}", String::from_utf8_lossy(&resp.body));
    // A household browser may add it the way the test UI does.
    let mut library_photo = library_announcement(&parent, b"a library photo", now);
    library_photo.kind = "photo".to_string();
    library_photo.sender_device_pubkey = browser.pk.to_vec();
    let resp = submit(&browser, crate::blobs::build_blob_envelope_with_keys(&parent.member_pk, &browser.key, &library_photo).unwrap());
    assert_eq!(resp.status, 202, "{}", String::from_utf8_lossy(&resp.body));
    let comment = crate::photocomments::build_photo_comment_envelope_with_keys(&parent.member_pk, &uploads.key, blob_id, [0xC1; 16], "no", now).unwrap();
    assert_ne!(submit(&uploads, comment).status, 202);
    assert_eq!(handle_request(&state, &web_signed(&uploads, "GET", "/photo-posts", "", b"")).status, 403);
    let _ = std::fs::remove_dir_all(&state.blob_dir);
}

#[test]
fn a_browser_key_stays_with_the_member_who_let_it_in() {
    let (state, parent, child) = blob_state("web-household-owner");
    let browser = household_browser(&state, &parent, 0x53);
    assert_eq!(handle_request(&state, &web_signed(&browser, "POST", "/web/signout", "", b"")).status, 200);
    // The same browser key, offered to another member: refused, so the
    // parent's records it signed can never become the child's.
    let again = TestBrowser { request_id: [0x77; 16], ..test_browser(0x53) };
    assert_eq!(web_begin(&state, &again).status, 200);
    let now = now_epoch();
    let body = web_pass_body_for(crate::webpass::Scope::Household, &child, &again, now, now + 3600);
    assert_eq!(handle_request(&state, &signed_json(&child, "POST", "/web/signin/approve", body)).status, 409);
    // The parent may let it in again.
    let body = web_pass_body_for(crate::webpass::Scope::Household, &parent, &again, now, now + 3600);
    assert_eq!(handle_request(&state, &signed_json(&parent, "POST", "/web/signin/approve", body)).status, 200);
    // A member key is never a browser key.
    let member_key = TestBrowser { key: child.signing.clone(), pk: child.member_pk, request_id: [0x78; 16], label: "x".into() };
    assert_eq!(web_begin(&state, &member_key).status, 200);
    let body = web_pass_body_for(crate::webpass::Scope::Household, &child, &member_key, now, now + 3600);
    assert_eq!(handle_request(&state, &signed_json(&child, "POST", "/web/signin/approve", body)).status, 409);
    let _ = std::fs::remove_dir_all(&state.blob_dir);
}

#[test]
fn a_browser_record_is_judged_by_when_it_was_signed() {
    let (state, parent, child) = blob_state("web-household-time");
    let browser = household_browser(&state, &parent, 0x54);
    let chore = crate::chores::CONTENT_CHORE_DEFINITION;
    let now = now_epoch();
    let gate = |signed_at: u64, at: u64| {
        let store = state.store.lock().unwrap();
        store.check_actor_for(&parent.member_pk, &browser.pk, chore, signed_at, at).ok()
    };
    // Rebuilding the lists looks from far ahead; a record signed while
    // the pass was in force still counts.
    let far = u64::MAX / 2;
    assert_eq!(gate(now, far), Some(crate::webpass::tables::Actor::WebPass(crate::webpass::Scope::Household)));
    // Not before the pass, not after it ends, never ahead of now.
    assert_eq!(gate(now - 10, far), None);
    assert_eq!(gate(now + 3600, far), None);
    assert_eq!(gate(now + 60, now), None);
    // Not for a record outside the house, nor as someone else.
    assert!(state.store.lock().unwrap().check_actor_for(&parent.member_pk, &browser.pk, crate::sessions::CONTENT_GROUP_KEY_SHARE, now, far).is_err());
    assert!(state.store.lock().unwrap().check_actor_for(&child.member_pk, &browser.pk, chore, now, far).is_err());
    // Signing out stops new records, and keeps the ones made before.
    std::thread::sleep(std::time::Duration::from_millis(1100));
    assert_eq!(handle_request(&state, &web_signed(&browser, "POST", "/web/signout", "", b"")).status, 200);
    let after = now_epoch();
    assert!(gate(now, far).is_some(), "made before signing out");
    assert_eq!(gate(after, far), None, "made after signing out");
    assert_eq!(state.store.lock().unwrap().member_for_signer(&browser.pk).unwrap(), Some(parent.member_pk));
    let _ = std::fs::remove_dir_all(&state.blob_dir);
}

#[test]
fn web_sign_in_routes_are_the_familys_alone() {
    for path in ["/web/signin/begin", "/web/signin/status", "/web/signin/approve", "/web/passes", "/web/passes/revoke", "/web/me", "/web/signout"] {
        assert!(crate::api::paths::neighborhood_refuses_route(&route(path)), "{path}");
        assert!(!crate::api::paths::relay_allows_route(&route(path), "GET"), "{path}");
    }
}

/// The same vectors the page's tests pin (webui/src/utils/webSignin.test.ts),
/// so the browser, the phones and the box sign the same bytes.
#[test]
fn web_sign_in_digests_match_the_pages() {
    let browser = [1u8; 32];
    let request = [2u8; 16];
    let member = [3u8; 32];
    assert_eq!(
        hex_encode(&crate::identity::web_signin_digest(&browser, &request, 1_800_000_000, "Firefox on Linux")),
        "3b868f4a9406a4f23d63b679f35c52f5e6016f757165b71cedeb07ed149d95b4"
    );
    assert_eq!(
        hex_encode(&crate::identity::web_pass_digest(&member, &browser, "living-room-uploads", "Firefox on Linux", 1_800_000_000, 1_802_592_000)),
        "68ff548c0681cb8d2194c90d120bf47a849abd21a87a8c8193a8cc2f57716d7d"
    );
    assert_eq!(
        hex_encode(&crate::identity::web_pass_digest(&member, &browser, "household", "Firefox on Linux", 1_800_000_000, 1_802_592_000)),
        "8680ad89f89ffa16f8f5c96997f2268575551847c27e6cb686f15e85a265ca31"
    );
}

#[test]
fn a_blob_is_served_from_its_file_even_past_four_gib() {
    // Will, Dec 25: movies of more than 2 GB. The answer is read from the
    // file as it goes out (never loaded whole), and offsets past 4 GiB
    // stay exact. A sparse file stands in for a 5 GiB movie.
    let dir = std::env::temp_dir().join(format!("tinyweb-bigserve-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("movie");
    let len: u64 = 5 * 1024 * 1024 * 1024;
    let marker_at: u64 = 4 * 1024 * 1024 * 1024 + 123_456;
    {
        use std::io::{Seek, SeekFrom};
        let mut f = std::fs::File::create(&path).unwrap();
        f.set_len(len).unwrap();
        f.seek(SeekFrom::Start(marker_at)).unwrap();
        f.write_all(b"past four gib").unwrap();
    }
    let range = format!("bytes={}-{}", marker_at, marker_at + 12);
    let resp = crate::blobs::routes::blob_file_response(path.clone(), len, "video/mp4", Some(&range));
    assert_eq!(resp.status, 206);
    assert!(resp.body.is_empty(), "the movie is not loaded into the answer");
    assert_eq!(resp.body_len(), 13);
    assert!(resp.extra_headers.iter().any(|(k, v)| k == "Content-Range"
        && *v == format!("bytes {}-{}/{len}", marker_at, marker_at + 12)));
    let mut wire = Vec::new();
    write_response(&mut wire, &resp, true).unwrap();
    let text = String::from_utf8_lossy(&wire);
    assert!(text.contains("Content-Length: 13\r\n"), "{text}");
    assert!(wire.ends_with(b"\r\n\r\npast four gib"), "{text}");
    // The whole movie: Content-Length says all 5 GiB (HEAD, no body sent).
    let mut full = crate::blobs::routes::blob_file_response(path.clone(), len, "video/mp4", None);
    assert_eq!(full.status, 200);
    full.suppress_body = true;
    let mut wire = Vec::new();
    write_response(&mut wire, &full, true).unwrap();
    let text = String::from_utf8_lossy(&wire);
    assert!(text.contains(&format!("Content-Length: {len}\r\n")), "{text}");
    assert!(text.ends_with("\r\n\r\n"), "HEAD sends no body");
    // Only the announced size is ever served, whatever the file holds.
    let id = [0x5au8; 32];
    std::fs::write(crate::blobs::blob_path(&dir, &id), vec![1u8; 500]).unwrap();
    let (_, served) = crate::blobs::blob_file_capped(&dir, &id, 100).unwrap().unwrap();
    assert_eq!(served, 100);
    assert!(crate::blobs::blob_file_capped(&dir, &[0x5bu8; 32], 100).unwrap().is_none());
    let _ = std::fs::remove_dir_all(&dir);
}

/// The block world: a member's phone or a browser let in for the house
/// gets a one-time ticket for the world's socket; nobody else does.
#[test]
fn a_household_browser_or_a_phone_gets_a_world_ticket_and_no_one_else() {
    let (state, parent, child) = blob_state("world-ticket");
    let ticket_of = |resp: &Response| -> serde_json::Value { serde_json::from_slice(&resp.body).unwrap() };
    let browser = household_browser(&state, &parent, 0x61);
    let resp = handle_request(&state, &web_signed(&browser, "POST", "/world/ticket", "", b""));
    assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
    let t = ticket_of(&resp);
    assert_eq!(t["ticket"].as_str().map(str::len), Some(32));
    assert_eq!(t["expires_in"], crate::world::TICKET_SECONDS);
    assert!(!t["name"].as_str().unwrap_or("").is_empty());
    // A second ask is a different ticket.
    let again = ticket_of(&handle_request(&state, &web_signed(&browser, "POST", "/world/ticket", "", b"")));
    assert_ne!(again["ticket"], t["ticket"]);
    // The kid's phone, signed as a member.
    let resp = handle_request(&state, &signed_json(&child, "POST", "/world/ticket", serde_json::json!({})));
    assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
    // Nobody signed in, the wrong method, and a browser let in for uploads only.
    assert_eq!(handle_request(&state, &bare_request("POST", "/world/ticket")).status, 401);
    let uploads = signed_in_browser(&state, &parent, 0x62);
    assert_eq!(handle_request(&state, &web_signed(&uploads, "POST", "/world/ticket", "", b"")).status, 403);
    assert_eq!(handle_request(&state, &web_signed(&browser, "GET", "/world/ticket", "", b"")).status, 403);
    // The world is kept beside the family's files.
    assert!(crate::world::world_dir(&state).join("world.bin").exists());
    let _ = std::fs::remove_dir_all(crate::world::world_dir(&state));
    let _ = std::fs::remove_dir_all(&state.blob_dir);
}

#[test]
fn a_member_can_ask_whether_the_box_has_block_builder() {
    let (state, parent, child) = blob_state("world-info");
    let browser = household_browser(&state, &parent, 0x63);
    for resp in [
        handle_request(&state, &signed_json(&child, "GET", "/world", serde_json::json!({}))),
        handle_request(&state, &web_signed(&browser, "GET", "/world", "", b"")),
    ] {
        assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
        let info: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(info["game"], "block-builder");
        assert_eq!(info["protocol"], crate::world::PROTOCOL);
        assert_eq!(info["size"], serde_json::json!([256, 256, 64]));
    }
    // The iPhone app's own check: a signed GET of the ticket route answers
    // 405 on a box with the game (boxes without it answer 404).
    assert_eq!(handle_request(&state, &signed_json(&child, "GET", "/world/ticket", serde_json::json!({}))).status, 405);
    // Asking makes no world: only a ticket does.
    assert!(!crate::world::world_dir(&state).join("world.bin").exists());
    assert_eq!(handle_request(&state, &bare_request("GET", "/world")).status, 401);
    assert_eq!(handle_request(&state, &signed_json(&child, "POST", "/world", serde_json::json!({}))).status, 405);
    let uploads = signed_in_browser(&state, &parent, 0x64);
    assert_eq!(handle_request(&state, &web_signed(&uploads, "GET", "/world", "", b"")).status, 403);
    let _ = std::fs::remove_dir_all(&state.blob_dir);
}

#[test]
fn only_the_world_code_opens_beside_the_home_page() {
    use crate::api::bench::is_world_chunk;
    assert!(is_world_chunk("/assets/world-B1x_9-z.js"));
    for path in ["/assets/world-.js", "/assets/world-a/../dev.js", "/assets/world-a.js.map", "/assets/worlds-a.js", "/assets/dev-a.js", "/world-a.js"] {
        assert!(!is_world_chunk(path), "{path}");
    }
}
