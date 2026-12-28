//! Requests and answers as bytes: reading one off a connection, writing the
//! other back.

use serde_json::json;
use std::collections::HashMap;
use std::io::{Read, Write};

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
#[derive(Debug, Clone)]
pub struct Request {
    pub method: String,
    pub path: String,
    pub query: String,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

/// Where the router notes which dataset a request was addressed to. It is
/// the box's own note: one that arrives from outside is dropped.
const DATASET_PREFIX_HEADER: &str = "x-dataset-prefix";

impl Request {
    /// The part of the address before `path`: `/d/<name>`, or nothing for
    /// the dataset at the root.
    pub fn dataset_prefix(&self) -> &str {
        self.headers.get(DATASET_PREFIX_HEADER).map_or("", |v| v.as_str())
    }

    /// The same request as the dataset `name` sees it.
    pub(crate) fn for_dataset(&self, name: &str, path: String) -> Request {
        let mut routed = self.clone();
        routed.path = path;
        routed.headers.insert(DATASET_PREFIX_HEADER.to_string(), format!("/d/{name}"));
        routed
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
        "HTTP/1.1 {} {}\r\nAccess-Control-Allow-Origin: *\r\nContent-Length: {}\r\nConnection: {}\r\n",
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
    PayloadTooLarge(Response),
    Malformed,
}

/// Read and parse one HTTP request (headers + Content-Length or
/// chunked body), enforcing the per-route body size limit while
/// reading. Oversize bodies stop reading and yield
/// [`ReadRequestResult::PayloadTooLarge`].
pub(crate) fn read_request(stream: &mut impl Read) -> ReadRequestResult {
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 8192];
    let header_end = loop {
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 64 * 1024 {
            return ReadRequestResult::Malformed;
        }
        match stream.read(&mut chunk) {
            Ok(0) => return ReadRequestResult::Malformed,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(_) => return ReadRequestResult::Malformed,
        }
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
            if name != DATASET_PREFIX_HEADER {
                headers.insert(name, value);
            }
        }
    }
    if !chunked && content_length > limit {
        return ReadRequestResult::PayloadTooLarge(payload_too_large_response(&method, &path));
    }
    let mut body = buf.split_off(header_end);
    if chunked {
        loop {
            match decode_chunked(&body, limit) {
                ChunkedDecode::Complete { body: decoded } => {
                    body = decoded;
                    break;
                }
                ChunkedDecode::NeedMore => match stream.read(&mut chunk) {
                    Ok(0) => return ReadRequestResult::Malformed,
                    Ok(n) => body.extend_from_slice(&chunk[..n]),
                    Err(_) => return ReadRequestResult::Malformed,
                },
                ChunkedDecode::TooLarge => {
                    return ReadRequestResult::PayloadTooLarge(payload_too_large_response(
                        &method, &path,
                    ));
                }
            }
        }
    } else {
        while body.len() < content_length {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    let take = n.min(content_length - body.len());
                    body.extend_from_slice(&chunk[..take]);
                    if body.len() > limit {
                        return ReadRequestResult::PayloadTooLarge(payload_too_large_response(
                            &method, &path,
                        ));
                    }
                }
                Err(_) => break,
            }
        }
        if body.len() > limit {
            return ReadRequestResult::PayloadTooLarge(payload_too_large_response(&method, &path));
        }
        body.truncate(content_length);
    }
    ReadRequestResult::Ok(Request {
        method,
        path,
        query,
        headers,
        body,
    })
}

pub(crate) fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|w| w == needle)
}

enum ChunkedDecode {
    Complete { body: Vec<u8> },
    NeedMore,
    TooLarge,
}

/// Decode a complete chunked body up to `limit` bytes of payload.
fn decode_chunked(data: &[u8], limit: usize) -> ChunkedDecode {
    let mut out = Vec::new();
    let mut pos = 0;
    loop {
        let Some(rel) = find_subslice(&data[pos..], b"\r\n") else {
            return ChunkedDecode::NeedMore;
        };
        let line_end = rel + pos;
        let size_str = match std::str::from_utf8(&data[pos..line_end]) {
            Ok(s) => s.trim(),
            Err(_) => return ChunkedDecode::NeedMore,
        };
        let size = match usize::from_str_radix(size_str.split(';').next().unwrap_or(""), 16) {
            Ok(s) => s,
            Err(_) => return ChunkedDecode::NeedMore,
        };
        pos = line_end + 2;
        if size == 0 {
            return ChunkedDecode::Complete { body: out };
        }
        if out.len().saturating_add(size) > limit {
            return ChunkedDecode::TooLarge;
        }
        if data.len() < pos + size + 2 {
            return ChunkedDecode::NeedMore;
        }
        out.extend_from_slice(&data[pos..pos + size]);
        pos += size + 2; // chunk + trailing CRLF
    }
}

/// Whether the request asked to close the connection after its
/// response (header name is lowercased by [`read_request`]).
pub(crate) fn request_wants_close(request: &Request) -> bool {
    request
        .header("connection")
        .is_some_and(|value| value.trim().eq_ignore_ascii_case("close"))
}
