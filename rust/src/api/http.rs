//! Requests and answers as bytes: reading one off a connection, writing the
//! other back.

use serde_json::json;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::time::{Duration, Instant};

use crate::api::paths::{route, Route};

/// Body size limit enforced before protobuf decoding (C: 1 MiB).
pub const MAX_BODY_BYTES: usize = 1024 * 1024;

/// Maximum bytes to accept while reading an inbound HTTP body for
/// this method and path (streaming cap; matches handler limits).
pub fn inbound_body_byte_limit(method: &str, path: &str) -> usize {
    if is_blob_put(method, path) {
        crate::blobs::MAX_ONE_REQUEST_BLOB_BYTES as usize
    } else {
        MAX_BODY_BYTES
    }
}

/// Whether this is a blob upload, judged on the path as it will be routed:
/// the test UI sends `/api/blobs/:id` (the `/api` is stripped later) and a
/// dataset's blob is `/d/<name>/blobs/:id`. Judging the raw path gave those
/// the 1 MiB limit, so a 5 MB movie came back "Payload too large".
fn is_blob_put(method: &str, path: &str) -> bool {
    if !method.eq_ignore_ascii_case("PUT") {
        return false;
    }
    let path = crate::api::bench::strip_api_prefix(path).unwrap_or_else(|| path.to_string());
    matches!(route(&path), Route::Blob { .. }) || crate::api::bench::is_blob_path(&path)
}

fn payload_too_large_response(method: &str, path: &str) -> Response {
    let msg = if is_blob_put(method, path) {
        "Blob too large for one request; send it in pieces (PUT ?offset=N)"
    } else if method.eq_ignore_ascii_case("POST") && path == "/sync/pull" {
        "Body too large"
    } else {
        "Payload too large"
    };
    Response::json_error(413, msg)
}

/// One parsed HTTP request. `path` is the URI without the query
/// string (Mongoose `hm->uri`), `query` the raw query without `?`
/// (Mongoose `hm->query`).
#[derive(Debug, Clone, Default)]
pub struct Request {
    pub method: String,
    pub path: String,
    pub query: String,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

/// The box's own notes on a request: which dataset it was addressed to
/// (the router's) and which address it came from (the listener's). One
/// that arrives from outside is dropped.
const DATASET_PREFIX_NOTE: &str = "x-dataset-prefix";
const CLIENT_NOTE: &str = "x-client-address";

impl Request {
    /// The part of the address before `path`: `/d/<name>`, or nothing for
    /// the dataset at the root.
    pub fn dataset_prefix(&self) -> &str {
        self.headers.get(DATASET_PREFIX_NOTE).map_or("", |v| v.as_str())
    }

    /// The same request as the dataset `name` sees it.
    pub(crate) fn for_dataset(&self, name: &str, path: String) -> Request {
        let mut routed = self.clone();
        routed.path = path;
        routed.headers.insert(DATASET_PREFIX_NOTE.to_string(), format!("/d/{name}"));
        routed
    }

    /// The address this came from (`api::intake::client_address`), when it
    /// came through a listener.
    pub(crate) fn client(&self) -> Option<&str> {
        self.headers.get(CLIENT_NOTE).map(|v| v.as_str())
    }

    pub(crate) fn from_client(mut self, client: &str) -> Request {
        self.headers.insert(CLIENT_NOTE.to_string(), client.to_string());
        self
    }

    /// Case-insensitive header lookup (C `mg_http_get_header`).
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(&name.to_ascii_lowercase())
            .map(|v| v.as_str())
    }

    /// One URL-decoded query variable (C `mg_http_get_var`).
    pub fn query_var(&self, name: &str) -> Option<String> {
        for pair in self.query.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (key, value) = match pair.split_once('=') {
                Some((k, v)) => (k, v),
                None => (pair, ""),
            };
            if url_decode(key) == name {
                return Some(url_decode(value));
            }
        }
        None
    }
}

/// Percent/`+` decoding for query variables.
pub(crate) fn url_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
                match u8::from_str_radix(hex, 16) {
                    Ok(b) => {
                        out.push(b);
                        i += 3;
                    }
                    Err(_) => {
                        out.push(bytes[i]);
                        i += 1;
                    }
                }
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// One HTTP response: status, optional content type and raw body.
/// `Access-Control-Allow-Origin: *` is added on the wire for
/// every response, as every C handler does.
#[derive(Debug, Clone)]
pub struct Response {
    pub status: u16,
    pub content_type: Option<String>,
    pub body: Vec<u8>,
    /// Extra headers (used by the global OPTIONS reply).
    pub extra_headers: Vec<(String, String)>,
    /// HEAD answer: headers (incl. Content-Length) describe
    /// the body a GET would return, but no body goes on the wire.
    pub suppress_body: bool,
    /// A body read from disk as it is written, instead of `body`: a
    /// movie may be many gigabytes and must never be held in memory.
    pub file_body: Option<FileBody>,
}

/// `len` bytes of the file at `path`, starting at `offset`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileBody {
    pub path: std::path::PathBuf,
    pub offset: u64,
    pub len: u64,
}

impl Response {
    /// How many body bytes this answer carries (what Content-Length says).
    pub fn body_len(&self) -> u64 {
        match &self.file_body {
            Some(file) => file.len,
            None => self.body.len() as u64,
        }
    }

    /// The body bytes as they go on the wire, read from the file when the
    /// answer has a file body (tests compare what a client would receive).
    #[cfg(test)]
    pub(crate) fn wire_body(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match &self.file_body {
            Some(file) => write_file_body(&mut out, file).expect("file body readable"),
            None => out.extend_from_slice(&self.body),
        }
        out
    }
}

impl Response {
    pub(crate) fn json(status: u16, body: impl Into<String>) -> Self {
        Response {
            status,
            content_type: Some("application/json".to_string()),
            body: body.into().into_bytes(),
            extra_headers: Vec::new(),
            suppress_body: false,
            file_body: None,
        }
    }
    pub(crate) fn json_error(status: u16, error: &str) -> Self {
        Response::json(status, json!({ "error": error }).to_string())
    }

    /// A permission refusal: `error` is the sentence, `code` says
    /// which rule, so a phone can refresh its flags and explain.
    pub(crate) fn refused(refusal: &crate::policy::Refusal) -> Self {
        Response::json(
            refusal.status,
            json!({ "error": refusal.message, "code": refusal.code }).to_string(),
        )
    }
    pub(crate) fn content_refused(refusal: &crate::content::Refusal) -> Self {
        match refusal.code {
            Some(code) => Response::json(
                refusal.status,
                json!({ "error": refusal.message, "code": code }).to_string(),
            ),
            None => Response::json_error(refusal.status, &refusal.message),
        }
    }
    pub(crate) fn plain(status: u16, body: &str) -> Self {
        Response {
            status,
            content_type: None,
            body: body.as_bytes().to_vec(),
            extra_headers: Vec::new(),
            suppress_body: false,
            file_body: None,
        }
    }
    pub(crate) fn protobuf(status: u16, body: Vec<u8>) -> Self {
        Response {
            status,
            content_type: Some("application/x-protobuf".to_string()),
            body,
            extra_headers: Vec::new(),
            suppress_body: false,
            file_body: None,
        }
    }
    pub(crate) fn empty(status: u16) -> Self {
        Response {
            status,
            content_type: None,
            body: Vec::new(),
            extra_headers: Vec::new(),
            suppress_body: false,
            file_body: None,
        }
    }
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        202 => "Accepted",
        206 => "Partial Content",
        416 => "Range Not Satisfiable",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        409 => "Conflict",
        422 => "Unprocessable Entity",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "OK",
    }
}

pub(crate) fn write_response(
    stream: &mut impl Write,
    response: &Response,
    close: bool,
) -> std::io::Result<()> {
    let connection = if close { "close" } else { "keep-alive" };
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nAccess-Control-Allow-Origin: *\r\nX-Content-Type-Options: nosniff\r\nContent-Length: {}\r\nConnection: {}\r\n",
        response.status,
        reason_phrase(response.status),
        response.body_len(),
        connection
    );
    if let Some(content_type) = &response.content_type {
        head.push_str(&format!("Content-Type: {content_type}\r\n"));
    }
    for (name, value) in &response.extra_headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes())?;
    if !response.suppress_body {
        match &response.file_body {
            Some(file) => write_file_body(stream, file)?,
            None => stream.write_all(&response.body)?,
        }
    }
    stream.flush()
}

/// Copy a file body onto the wire in 1 MiB pieces. Content-Length is
/// already sent, so a file that is shorter than promised (cut while
/// being served) is an error: the connection must not be reused.
fn write_file_body(stream: &mut impl Write, file: &FileBody) -> std::io::Result<()> {
    use std::io::Seek as _;
    let mut source = std::fs::File::open(&file.path)?;
    source.seek(std::io::SeekFrom::Start(file.offset))?;
    let mut left = file.len;
    let mut buf = vec![0u8; 1 << 20];
    while left > 0 {
        let want = left.min(buf.len() as u64) as usize;
        let n = source.read(&mut buf[..want])?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                format!("{} ended {left} bytes early", file.path.display()),
            ));
        }
        stream.write_all(&buf[..n])?;
        left -= n as u64;
    }
    Ok(())
}

/// Outcome of reading one HTTP request from the wire.
#[derive(Debug)]
pub(crate) enum ReadRequestResult {
    Ok(Request),
    /// Refused before it was read in full. The connection is no good after.
    Refused(Response),
    Malformed,
}

/// How long the headers of a request may take from their first byte.
const HEAD_WITHIN: Duration = Duration::from_secs(15);
/// The slowest a body may come in, on average, after a first grace period:
/// slower than any phone's uplink, faster than a sender who only wants to
/// hold the connection.
const BODY_GRACE: Duration = Duration::from_secs(30);
const BODY_BYTES_PER_SECOND: u64 = 16 * 1024;

/// What a listener asks of a request while it is being read.
pub(crate) trait Reading {
    /// The headers are in: whether to go on, and for a body that may be
    /// large, whether from this sender.
    fn head(&mut self, head: &mut Request) -> Result<(), Response>;
    /// The body has grown to `bytes`.
    fn body_grew(&mut self, head: &Request, bytes: usize) -> Result<(), Response>;
}

/// Read and parse one HTTP request (headers + Content-Length or
/// chunked body), enforcing the per-route body size limit and what `at`
/// allows while reading.
pub(crate) fn read_request_for(stream: &mut impl Read, at: &mut dyn Reading) -> ReadRequestResult {
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 8192];
    let mut began: Option<Instant> = None;
    let header_end = loop {
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 64 * 1024 || began.is_some_and(|at| at.elapsed() > HEAD_WITHIN) {
            return ReadRequestResult::Malformed;
        }
        match stream.read(&mut chunk) {
            Ok(0) => return ReadRequestResult::Malformed,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(_) => return ReadRequestResult::Malformed,
        }
        began.get_or_insert_with(Instant::now);
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head.lines();
    let request_line = match lines.next() {
        Some(l) => l,
        None => return ReadRequestResult::Malformed,
    };
    let mut parts = request_line.split_whitespace();
    let method = match parts.next() {
        Some(m) => m.to_string(),
        None => return ReadRequestResult::Malformed,
    };
    let target = match parts.next() {
        Some(t) => t.to_string(),
        None => return ReadRequestResult::Malformed,
    };
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target, String::new()),
    };
    let limit = inbound_body_byte_limit(&method, &path);
    let mut headers = HashMap::new();
    let mut content_length: usize = 0;
    let mut chunked = false;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            let name = name.trim().to_ascii_lowercase();
            let value = value.trim().to_string();
            if name == "content-length" {
                content_length = value.parse().unwrap_or(0);
            }
            if name == "transfer-encoding" && value.eq_ignore_ascii_case("chunked") {
                chunked = true;
            }
            if name != DATASET_PREFIX_NOTE && name != CLIENT_NOTE {
                headers.insert(name, value);
            }
        }
    }
    let mut request = Request { method, path, query, headers, body: Vec::new() };
    if !chunked && content_length > limit {
        return ReadRequestResult::Refused(payload_too_large_response(&request.method, &request.path));
    }
    if let Err(refusal) = at.head(&mut request) {
        return ReadRequestResult::Refused(refusal);
    }
    let began = Instant::now();
    let too_slow = |bytes: usize| {
        began.elapsed() > BODY_GRACE + Duration::from_secs(bytes as u64 / BODY_BYTES_PER_SECOND)
    };
    let mut fresh = buf.split_off(header_end);
    let mut decoder = chunked.then(ChunkedDecoder::default);
    let mut body: Vec<u8> = Vec::new();
    loop {
        match &mut decoder {
            Some(decoder) => match decoder.take(&fresh, &mut body, limit) {
                Chunked::Complete => break,
                Chunked::NeedMore => {}
                Chunked::TooLarge => {
                    return ReadRequestResult::Refused(payload_too_large_response(&request.method, &request.path));
                }
                Chunked::Malformed => return ReadRequestResult::Malformed,
            },
            None => {
                let take = fresh.len().min(content_length - body.len());
                body.extend_from_slice(&fresh[..take]);
                if body.len() == content_length {
                    break;
                }
            }
        }
        if let Err(refusal) = at.body_grew(&request, body.len()) {
            return ReadRequestResult::Refused(refusal);
        }
        if too_slow(body.len()) {
            return ReadRequestResult::Malformed;
        }
        fresh.clear();
        match stream.read(&mut chunk) {
            Ok(n) if n > 0 => fresh.extend_from_slice(&chunk[..n]),
            // A chunked body that stops has no end to it. One with a length
            // is handed on short, for its handler to refuse by name.
            _ if chunked && !decoder.as_ref().is_some_and(|d| d.last_chunk_seen()) => {
                return ReadRequestResult::Malformed;
            }
            _ => break,
        }
    }
    request.body = body;
    ReadRequestResult::Ok(request)
}

/// [`read_request_for`] with nothing asked but the size limits: tests, and
/// nothing that listens to the internet.
#[cfg(test)]
pub(crate) fn read_request(stream: &mut impl Read) -> ReadRequestResult {
    struct Anyone;
    impl Reading for Anyone {
        fn head(&mut self, _: &mut Request) -> Result<(), Response> {
            Ok(())
        }
        fn body_grew(&mut self, _: &Request, _: usize) -> Result<(), Response> {
            Ok(())
        }
    }
    read_request_for(stream, &mut Anyone)
}

pub(crate) fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|w| w == needle)
}

enum Chunked {
    Complete,
    NeedMore,
    TooLarge,
    Malformed,
}

/// Longest line between two chunks (a size, or a trailer).
const MAX_CHUNK_LINE: usize = 1024;

/// Takes a chunked body apart as it arrives, each byte once.
#[derive(Default)]
struct ChunkedDecoder {
    /// Bytes of the current chunk still to come.
    left: usize,
    /// The line being read between chunks.
    line: Vec<u8>,
    /// The line being read ends a chunk's data, so it must be empty.
    after_data: bool,
    /// The zero-size chunk came; only trailers and an empty line follow.
    last: bool,
}

impl ChunkedDecoder {
    fn last_chunk_seen(&self) -> bool {
        self.last
    }

    fn take(&mut self, mut fresh: &[u8], body: &mut Vec<u8>, limit: usize) -> Chunked {
        while !fresh.is_empty() {
            if self.left > 0 {
                let n = self.left.min(fresh.len());
                body.extend_from_slice(&fresh[..n]);
                fresh = &fresh[n..];
                self.left -= n;
                self.after_data = self.left == 0;
                continue;
            }
            let byte = fresh[0];
            fresh = &fresh[1..];
            if byte != b'\n' {
                self.line.push(byte);
                if self.line.len() > MAX_CHUNK_LINE {
                    return Chunked::Malformed;
                }
                continue;
            }
            if self.line.pop() != Some(b'\r') {
                return Chunked::Malformed;
            }
            let line = std::mem::take(&mut self.line);
            if self.last {
                if line.is_empty() {
                    return Chunked::Complete;
                }
                continue;
            }
            if std::mem::take(&mut self.after_data) {
                if !line.is_empty() {
                    return Chunked::Malformed;
                }
                continue;
            }
            let size = std::str::from_utf8(&line).unwrap_or("").split(';').next().unwrap_or("").trim();
            let Ok(size) = usize::from_str_radix(size, 16) else {
                return Chunked::Malformed;
            };
            if body.len().saturating_add(size) > limit {
                return Chunked::TooLarge;
            }
            self.last = size == 0;
            self.left = size;
        }
        Chunked::NeedMore
    }
}

/// Whether the request asked to close the connection after its
/// response (header name is lowercased by [`read_request`]).
pub(crate) fn request_wants_close(request: &Request) -> bool {
    request
        .header("connection")
        .is_some_and(|value| value.trim().eq_ignore_ascii_case("close"))
}
