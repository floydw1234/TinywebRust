//! The development page a box can serve from a folder.

use std::time::UNIX_EPOCH;

use crate::api::paths::{route, Route};
use crate::api::http::{Request, Response, url_decode};

/// Dev bench layer config (dev-vite-bypass): a directory of
/// pre-built bench files plus the optional dev gate key.
/// `None` on the router means the layer is disabled entirely.
#[derive(Clone, Debug)]
pub struct BenchConfig {
    pub dir: std::path::PathBuf,
    /// `TINYWEB_DEV_KEY`; `None` fails closed for gated traffic.
    pub dev_key: Option<String>,
}

/// Refuse a bench dir that cannot serve a bench at all.
pub fn validate_dev_bench_dir(dir: &std::path::Path) -> Result<(), String> {
    if !dir.is_dir() {
        return Err(format!(
            "bench dir {} is missing or not a directory (TINYWEB_BENCH_DIR)",
            dir.display()
        ));
    }
    for page in ["index.html", "dev.html"] {
        if !dir.join(page).is_file() {
            return Err(format!(
                "bench dir {} has no {page} (TINYWEB_BENCH_DIR)",
                dir.display()
            ));
        }
    }
    Ok(())
}

pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff: u8 = (a.len() != b.len()) as u8;
    let n = a.len().max(b.len());
    for i in 0..n {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        diff |= x ^ y;
    }
    diff == 0
}

/// Percent-decode a URL path (`+` stays literal, unlike query vars).
fn percent_decode_path(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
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
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub(crate) fn percent_encode_component(value: &str) -> String {
    let mut out = String::new();
    for b in value.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'!' | b'~'
            | b'*' | b'\'' | b'(' | b')' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Strip exactly one `/api` prefix; `/api` alone becomes `/`.
pub(crate) fn strip_api_prefix(path: &str) -> Option<String> {
    if path == "/api" {
        Some("/".to_string())
    } else {
        path.strip_prefix("/api/").map(|rest| format!("/{rest}"))
    }
}

pub(crate) fn is_blob_path(path: &str) -> bool {
    if let Some(rest) = path.strip_prefix("/blobs/") {
        return !rest.is_empty() && !rest.contains('/');
    }
    if let Some(rest) = path.strip_prefix("/d/") {
        if let Some((_name, tail)) = rest.split_once('/') {
            if let Some(blob) = tail.strip_prefix("blobs/") {
                return !blob.is_empty() && !blob.contains('/');
            }
        }
    }
    false
}

pub(crate) fn is_static_candidate(path: &str) -> bool {
    path != "/datasets"
        && path != "/neighborhoods/create"
        && !path.starts_with("/d/")
        && matches!(route(path), Route::NotFound)
}

/// The family's web app, signed in with a phone (Will, Dec 25: "if that is
/// now the home url then it should be changed to index.html"). It and the
/// files it loads open without the dev key; every other bench page stays
/// behind it.
pub(crate) const HOME_PAGE: &str = "/index.html";

/// The developer test UI, behind the dev key.
pub(crate) const DEV_PAGE: &str = "/dev.html";

/// Where the web app first lived; it now leads home, so open tabs and saved
/// links still work.
pub(crate) const OLD_UPLOAD_PAGE: &str = "/upload.html";

/// The files the home page itself names (`src`/`href` under `/assets/`), as
/// built: exactly what the page loads, read from the page rather than
/// guessed from a pattern.
pub(crate) fn home_page_files(bench_dir: &std::path::Path) -> Vec<String> {
    let Ok(page) = std::fs::read_to_string(bench_dir.join(HOME_PAGE.trim_start_matches('/'))) else {
        return Vec::new();
    };
    let mut files = Vec::new();
    for attribute in ["src=\"", "href=\""] {
        for (at, _) in page.match_indices(attribute) {
            let rest = &page[at + attribute.len()..];
            if let Some(end) = rest.find('"') {
                let path = &rest[..end];
                if path.starts_with("/assets/") && !path.contains("..") {
                    files.push(path.to_string());
                }
            }
        }
    }
    files
}

/// Whether the dev gate lets this through without the key: the home page
/// (`/` or `/index.html`), the files it loads, the old upload address (which
/// only leads home), and the two unsigned steps of signing in with a phone
/// (everything after that is signed with the browser's web pass, which the
/// API checks itself). `path` has `/api` already taken off.
pub(crate) fn opens_without_dev_key(bench_dir: &std::path::Path, method: &str, path: &str, is_api: bool) -> bool {
    if is_api {
        return matches!((method, path), ("POST", "/web/signin/begin") | ("GET", "/web/signin/status"));
    }
    matches!(method, "GET" | "HEAD")
        && (path == "/"
            || path == HOME_PAGE
            || path == OLD_UPLOAD_PAGE
            || home_page_files(bench_dir).iter().any(|file| file == path)
            || is_world_chunk(path))
}

/// The block world's code, loaded only when someone opens it (so the home
/// page does not name it): `/assets/world-<hash>.js` as the build names it.
pub(crate) fn is_world_chunk(path: &str) -> bool {
    path.strip_prefix("/assets/world-")
        .and_then(|rest| rest.strip_suffix(".js"))
        .is_some_and(|hash| !hash.is_empty() && hash.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-'))
}

/// A redirect to `location`.
pub(crate) fn see_other(location: &str, extra: Vec<(String, String)>) -> Response {
    let mut extra_headers = vec![("Location".to_string(), location.to_string())];
    extra_headers.extend(extra);
    Response { status: 302, content_type: None, body: Vec::new(), extra_headers, suppress_body: false, file_body: None }
}

/// Whether the request is signed, by a member key/// Whether the request is signed, by a member key (`X-User-Pubkey`) or by
/// a browser holding a web pass (`X-Web-Pass`): the API itself checks
/// either signature, so the dev gate lets both through.
pub(crate) fn has_twrequest_headers(request: &Request) -> bool {
    let present = |name: &str| request.header(name).is_some_and(|v| !v.is_empty());
    (present("x-user-pubkey") || present("x-web-pass")) && present("x-signature") && present("x-timestamp")
}

pub(crate) fn cookie_value(request: &Request, name: &str) -> Option<String> {
    let header = request.header("cookie")?;
    for part in header.split(';') {
        let part = part.trim();
        if let Some((k, v)) = part.split_once('=') {
            if k.trim() == name {
                return Some(url_decode(v.trim()));
            }
        }
    }
    None
}

/// What a web page of the box may run and who may show it: its own
/// scripts only (protobufjs makes some of its code as it runs), and no
/// other site around it to steal a tap.
const PAGE_POLICY: &str = "script-src 'self' 'unsafe-eval'; object-src 'none'; base-uri 'none'; \
     form-action 'self'; frame-ancestors 'none'";

/// Asks for the developer key: typed, so it is never part of an address
/// that a browser or a server on the way writes down.
const DEV_KEY_PAGE: &str = "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>Developer page</title>\
<form method=\"post\" action=\"/dev.html\"><label>Developer key \
<input type=\"password\" name=\"key\" autofocus></label> <button>Open</button></form></html>";

/// [`dev_gate_unauthorized`] for someone at the developer page itself.
pub(crate) fn dev_key_page() -> Response {
    Response {
        content_type: Some("text/html; charset=utf-8".to_string()),
        body: DEV_KEY_PAGE.as_bytes().to_vec(),
        extra_headers: vec![
            ("Cache-Control".to_string(), "no-store".to_string()),
            ("Content-Security-Policy".to_string(), PAGE_POLICY.to_string()),
        ],
        ..dev_gate_unauthorized()
    }
}

/// The key typed into [`dev_key_page`].
pub(crate) fn typed_dev_key(request: &Request) -> Option<String> {
    let body = std::str::from_utf8(&request.body).ok()?;
    let value = body.split('&').find_map(|field| field.strip_prefix("key="))?;
    Some(url_decode(&value.replace('+', " ")))
}

pub(crate) fn dev_gate_unauthorized() -> Response {
    Response {
        status: 401,
        content_type: Some("text/plain; charset=utf-8".to_string()),
        body: b"Unauthorized: a valid API key is required.".to_vec(),
        extra_headers: Vec::new(),
        suppress_body: false,
            file_body: None,
    }
}

pub(crate) fn bench_content_type(path: &std::path::Path) -> &'static str {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
        .as_str()
    {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" => "application/json",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "wasm" => "application/wasm",
        "map" => "application/json",
        _ => "application/octet-stream",
    }
}

pub(crate) fn bench_cache_control(request_path: &str, is_index: bool) -> &'static str {
    if is_index {
        return "no-cache";
    }
    let in_assets = request_path.split('/').any(|seg| seg == "assets");
    let file = request_path.rsplit('/').next().unwrap_or("");
    // Vite hashed names look like `index-a1b2c3d4.js`.
    let hashed = file.rsplit_once('-').is_some_and(|(_, tail)| {
        let stem = tail.split('.').next().unwrap_or("");
        stem.len() >= 6 && stem.bytes().all(|b| b.is_ascii_alphanumeric())
    });
    if in_assets || hashed {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    }
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = ((m + 9) % 12) as i64;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn format_http_date(epoch_secs: u64) -> String {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let days = (epoch_secs / 86400) as i64;
    let secs = epoch_secs % 86400;
    let (y, m, d) = civil_from_days(days);
    format!(
        "{}, {:02} {} {:04} {:02}:{:02}:{:02} GMT",
        DAYS[(days.rem_euclid(7)) as usize],
        d,
        MONTHS[(m - 1) as usize],
        y,
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

fn parse_http_date(value: &str) -> Option<u64> {
    // IMF-fixdate: `Sun, 06 Nov 1994 08:49:37 GMT`
    let s = value.trim();
    let (_, rest) = s.split_once(", ")?;
    let mut parts = rest.split(' ');
    let day: u32 = parts.next()?.parse().ok()?;
    let month_str = parts.next()?;
    let month = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ]
    .iter()
    .position(|m| *m == month_str)? as u32
        + 1;
    let year: i64 = parts.next()?.parse().ok()?;
    let time = parts.next()?;
    let mut t = time.split(':');
    let hh: u64 = t.next()?.parse().ok()?;
    let mm: u64 = t.next()?.parse().ok()?;
    let ss: u64 = t.next()?.parse().ok()?;
    let days = days_from_civil(year, month, day);
    if days < 0 {
        return None;
    }
    Some(days as u64 * 86400 + hh * 3600 + mm * 60 + ss)
}

pub(crate) enum BenchServe {
    Served(Response),
    Reject,
    Fallback,
}

pub(crate) fn bench_serve_file(
    file_path: &std::path::Path,
    request_path: &str,
    is_index: bool,
    request: &Request,
) -> BenchServe {
    let body = match std::fs::read(file_path) {
        Ok(b) => b,
        Err(_) => return BenchServe::Reject,
    };
    let metadata = std::fs::metadata(file_path).ok();
    let mtime = metadata
        .as_ref()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let etag = format!("\"{mtime}-{}\"", body.len());
    let cache = bench_cache_control(request_path, is_index);
    let not_modified = request
        .header("if-none-match")
        .is_some_and(|v| v.trim() == etag)
        || request
            .header("if-modified-since")
            .and_then(parse_http_date)
            .is_some_and(|since| mtime <= since);
    if not_modified {
        return BenchServe::Served(Response {
            status: 304,
            content_type: None,
            body: Vec::new(),
            extra_headers: vec![
                ("ETag".to_string(), etag),
                ("Cache-Control".to_string(), cache.to_string()),
            ],
            suppress_body: true,
            file_body: None,
        });
    }
    let content_type = bench_content_type(file_path);
    let mut extra_headers = vec![
        ("Cache-Control".to_string(), cache.to_string()),
        ("ETag".to_string(), etag),
        ("Last-Modified".to_string(), format_http_date(mtime)),
    ];
    if content_type.starts_with("text/html") {
        extra_headers.push(("Content-Security-Policy".to_string(), PAGE_POLICY.to_string()));
        extra_headers.push(("Referrer-Policy".to_string(), "same-origin".to_string()));
    }
    BenchServe::Served(Response {
        status: 200,
        content_type: Some(content_type.to_string()),
        body,
        extra_headers,
        suppress_body: request.method == "HEAD",
        file_body: None,
    })
}

pub(crate) fn bench_serve(bench_dir: &std::path::Path, request: &Request) -> BenchServe {
    let decoded = percent_decode_path(&request.path);
    if decoded.contains('\0') {
        return BenchServe::Reject;
    }
    if decoded == "/" || decoded == "/index.html" {
        return bench_serve_file(&bench_dir.join("index.html"), &decoded, true, request);
    }
    let mut relative = std::path::PathBuf::new();
    for seg in decoded.split('/').filter(|s| !s.is_empty()) {
        if seg == ".." || seg == "." || seg.starts_with('.') {
            return BenchServe::Reject;
        }
        relative.push(seg);
    }
    let candidate = bench_dir.join(&relative);
    if candidate.exists() {
        let (Ok(base), Ok(canon)) = (
            std::fs::canonicalize(bench_dir),
            std::fs::canonicalize(&candidate),
        ) else {
            return BenchServe::Reject;
        };
        if !canon.starts_with(&base) || canon.is_dir() {
            return BenchServe::Reject;
        }
        return bench_serve_file(&canon, &decoded, false, request);
    }
    BenchServe::Fallback
}
