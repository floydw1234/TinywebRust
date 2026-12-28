//! What a connection from the internet can make the box hold, off the wire.

use super::*;

use crate::api::intake::Intake;

/// A client that has sent `sent` and then nothing more; how much of it the
/// box read, and what it answered.
struct Wire {
    sent: std::io::Cursor<Vec<u8>>,
    answered: Vec<u8>,
    pieces: usize,
}

impl std::io::Read for Wire {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let most = buf.len().min(self.pieces);
        self.sent.read(&mut buf[..most])
    }
}

impl std::io::Write for Wire {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.answered.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Wire {
    fn new(sent: Vec<u8>) -> Self {
        Wire { sent: std::io::Cursor::new(sent), answered: Vec::new(), pieces: 8192 }
    }

    fn served(mut self, state: &ApiState) -> (u16, u64, String) {
        let router = DatasetRouter::new(state.clone());
        let peer = Some("198.51.100.7:4000".parse().unwrap());
        crate::api::server::handle_router_connection(&mut self, &router, &Arc::new(Intake::default()), peer).unwrap();
        let answer = String::from_utf8_lossy(&self.answered).into_owned();
        let status = answer.split(' ').nth(1).unwrap().parse().unwrap();
        (status, self.sent.position(), answer)
    }
}

/// `request` as bytes, saying its body is `length` long.
fn on_the_wire(request: &Request, length: usize) -> Vec<u8> {
    let query = if request.query.is_empty() { String::new() } else { format!("?{}", request.query) };
    let mut out = format!("{} {}{query} HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: {length}\r\n", request.method, request.path);
    for (name, value) in &request.headers {
        out.push_str(&format!("{name}: {value}\r\n"));
    }
    out.push_str("\r\n");
    let mut out = out.into_bytes();
    out.extend_from_slice(&request.body);
    out
}

const MOVIE: usize = 3 * 1024 * 1024 + 5;

/// A family with a film announced and ready to be sent.
fn ready_to_send() -> (ApiState, GroupTestMember, Vec<u8>, String) {
    let (state, parent, _) = blob_state("uploads-from-strangers");
    let film: Vec<u8> = (0..MOVIE).map(|i| (i % 251) as u8).collect();
    let record = blob_announcement(&parent, &film, now_epoch(), false);
    assert_eq!(submit_blob(&state, &parent, &record).status, 202);
    (state, parent, film, hex_encode(&record.blob_id))
}

fn put(who: &GroupTestMember, id: &str, query: &str, body: &[u8]) -> Request {
    signed_request_with_body(&who.signing, &who.member_pk, "PUT", &format!("/blobs/{id}"), query, now_epoch(), body)
}

/// The box reads on past the headers only for someone it knows.
#[test]
fn a_stranger_cannot_make_the_box_hold_a_big_upload() {
    let (state, parent, film, id) = ready_to_send();
    let headers_only = 64 * 1024;
    let refused_unread = |request: &Request| {
        let (status, read, answer) = Wire::new(on_the_wire(request, film.len())).served(&state);
        assert_eq!(status, 401, "{answer}");
        assert!(read < headers_only, "read {read} bytes of it");
    };
    let mut nobody = put(&parent, &id, "", &film);
    nobody.headers.clear();
    refused_unread(&nobody);

    // Naming a member is not enough: the signature covers the body, and the
    // body is what the blob's id says.
    let stranger = SigningKey::from_bytes(&[77; 32]);
    let mut posing = signed_request_with_body(
        &stranger, &parent.member_pk, "PUT", &format!("/blobs/{id}"), "", now_epoch(), &film,
    );
    refused_unread(&posing);
    posing.headers.insert("x-user-pubkey".to_string(), hex_encode(&stranger.verifying_key().to_bytes()));
    refused_unread(&posing);

    // A phone that was taken off is a stranger too.
    let good = put(&parent, &id, "", &film);
    state.store.lock().unwrap().device_revoke(&parent.member_pk, &parent.device_pk, now_epoch()).unwrap();
    refused_unread(&good);
}

/// What the apps send today still goes up, whole or in pieces, and a page
/// that says what a piece hashes to is proven before it is read.
#[test]
fn what_the_apps_send_still_goes_up() {
    let (state, parent, film, id) = ready_to_send();
    let (status, _, answer) = Wire::new(on_the_wire(&put(&parent, &id, "", &film), film.len())).served(&state);
    assert_eq!(status, 200, "{answer}");

    let (state, parent, film, id) = ready_to_send();
    let (first, second) = film.split_at(2 * 1024 * 1024);
    let piece = put(&parent, &id, "offset=0", first);
    let (status, _, answer) = Wire::new(on_the_wire(&piece, first.len())).served(&state);
    assert_eq!(status, 200, "an older app: {answer}");
    let mut piece = put(&parent, &id, &format!("offset={}", first.len()), second);
    piece.headers.insert("x-body-sha256".to_string(), hex_encode(&Sha256::digest(second)));
    let (status, _, answer) = Wire::new(on_the_wire(&piece, second.len())).served(&state);
    assert_eq!(status, 200, "{answer}");
    assert!(answer.contains("stored"), "{answer}");
}

/// The hash a page promises only decides whether to read on.
#[test]
fn a_promised_hash_does_not_stand_in_for_the_body() {
    let (state, parent, film, id) = ready_to_send();
    let mut request = put(&parent, &id, "offset=0", &film);
    request.headers.insert("x-body-sha256".to_string(), hex_encode(&Sha256::digest(&film)));
    request.body[0] ^= 1;
    assert_eq!(Wire::new(on_the_wire(&request, film.len())).served(&state).0, 401);
    // Nothing else may be big, whoever sends it.
    let request = signed_request_with_body(
        &parent.signing, &parent.member_pk, "POST", "/content/submit", "", now_epoch(), &film,
    );
    assert_eq!(Wire::new(on_the_wire(&request, film.len())).served(&state).0, 413);
}

/// A note only the box may write says nothing when a stranger sends it.
#[test]
fn nobody_can_write_the_boxs_own_notes() {
    let raw = b"GET /health HTTP/1.1\r\nX-Dataset-Prefix: /d/hood\r\nX-Client-Address: 10.0.0.1\r\n\r\n";
    match read_request(&mut std::io::Cursor::new(raw)) {
        ReadRequestResult::Ok(request) => {
            assert_eq!((request.dataset_prefix(), request.client()), ("", None));
        }
        other => panic!("{other:?}"),
    }
}

/// Chunks come apart the same however the bytes arrive.
#[test]
fn a_chunked_body_is_the_same_in_any_pieces() {
    let head = "POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n";
    let read = |body: &str, pieces: usize| {
        let mut wire = Wire::new(format!("{head}{body}").into_bytes());
        wire.pieces = pieces;
        match read_request(&mut wire) {
            ReadRequestResult::Ok(request) => Some(String::from_utf8(request.body).unwrap()),
            _ => None,
        }
    };
    for pieces in [1, 2, 3, 7, 8192] {
        let ok = |body| read(body, pieces);
        assert_eq!(ok("5\r\nhello\r\n1;note=x\r\n!\r\n0\r\n\r\n").as_deref(), Some("hello!"));
        assert_eq!(ok("5\r\nhello\r\n0\r\nTrailer: x\r\n\r\n").as_deref(), Some("hello"));
        assert_eq!(ok("0\r\n\r\n").as_deref(), Some(""));
        for bad in ["5\r\nhello", "5\r\nhelloXX0\r\n\r\n", "zz\r\n", "5\nhello\r\n0\r\n\r\n"] {
            assert_eq!(ok(bad), None, "{bad:?}");
        }
        assert_eq!(ok(&"1".repeat(3000)), None);
    }
}

/// The Front Door takes what a real neighborhood sends and no more.
#[test]
fn strangers_cannot_flood_the_front_door_or_the_queue() {
    let (state, _founder, _) = blob_state("flood");
    let from = |i: usize| format!("203.0.113.{i}");
    let begin = |client: &str| {
        let mut request = bare_request("POST", "/enroll/begin");
        request.body = b"{}".to_vec();
        handle_request(&state, &request.from_client(client)).status
    };
    let answers: Vec<u16> = (0..31).map(|_| begin(&from(1))).collect();
    assert_eq!((answers[29], answers[30]), (400, 429));
    assert_eq!(begin(&from(2)), 400, "someone else can still ask");

    let mut big = bare_request("POST", "/frontdoor/inbox/deliver");
    big.body = vec![b' '; 70 * 1024];
    assert_eq!(handle_request(&state, &big).status, 413);
}

/// A box that nobody has founded yet: the first one to reach it needs
/// the code it shows, and it tells a stranger nothing else.
#[test]
fn a_new_box_is_founded_only_with_its_setup_code() {
    let now = now_epoch();
    let person = make_identity(51, 52, "phone", now);
    let founder = json!({
        "display_name": "Founder",
        "device_label": "phone",
        "member_pubkey": hex_encode(&person.member_pk),
        "device_pubkey": hex_encode(&person.device_pk),
        "device_cert": hex_encode(&person.cert.encode_to_vec()),
    });
    let dir = std::env::temp_dir().join(format!("tinyweb-founding-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("setup-code");
    let code = Arc::new(crate::enroll::setup_code::SetupCode::at(&file).unwrap());
    let state = empty_state().with_setup_code(Some(Arc::clone(&code)));
    let status = |state: &ApiState| -> serde_json::Value {
        serde_json::from_slice(&handle_request(state, &bare_request("GET", "/setup/status")).body).unwrap()
    };
    assert_eq!(status(&state)["needs_setup_code"], json!(true));
    let found = |state: &ApiState, code: Option<&str>| {
        let mut body = founder.clone();
        if let Some(code) = code {
            body["setup_code"] = json!(code);
        }
        let mut request = bare_request("POST", "/setup/founder");
        request.body = body.to_string().into_bytes();
        handle_request(state, &request)
    };
    for wrong in [None, Some(""), Some("AAAA-AAAA")] {
        let answer = found(&state, wrong);
        assert_eq!(answer.status, 403);
        assert!(String::from_utf8_lossy(&answer.body).contains("setup_code_needed"));
    }
    assert_eq!(found(&state, Some(&code.shown().to_lowercase())).status, 200);
    assert!(!file.exists());
    assert_eq!(found(&state, None).status, 409, "founded once");
    let after = status(&state);
    assert_eq!((&after["fresh"], &after["needs_setup_code"], &after["member_count"]), (&json!(false), &json!(false), &json!(1)));
    let _ = std::fs::remove_dir_all(&dir);
}
