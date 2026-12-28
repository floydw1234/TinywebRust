//! Listening for connections: the box on its own, and the relay.

use serde_json::json;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::net::TcpListener;
use std::io::{Read, Write};

use crate::api::{ApiState, handle_request, hex_decode_32, node_info_body};
use crate::api::datasets::DatasetRouter;
use crate::api::http::{
    read_request_for, ReadRequestResult, Reading, Request, request_wants_close, Response, write_response,
    MAX_BODY_BYTES,
};
#[cfg(test)]
use crate::api::http::read_request;
use crate::api::intake::{client_address, Intake, UnderWay};

/// How long the accept loop waits when no connection is queued.
const ACCEPT_IDLE_WAIT: std::time::Duration = std::time::Duration::from_millis(10);

/// How long the accept loop waits after a failed accept before
/// trying again (e.g. out of file descriptors, or a client that
/// dropped mid-handshake). Long enough not to spin while the box
/// is overloaded, short enough that service resumes promptly.
const ACCEPT_ERROR_WAIT: std::time::Duration = std::time::Duration::from_millis(100);

/// The one accept loop shared by [`ApiServer`] and [`RelayServer`].
///
/// Runs until `running` is cleared by `stop()`. A failed accept is
/// never fatal: it is logged and retried after [`ACCEPT_ERROR_WAIT`].
/// Before this, any accept error other than `WouldBlock` ended the
/// loop for good, so one transient failure (EMFILE under load,
/// ECONNABORTED) left a box that looked alive but refused every
/// new connection until it was restarted. Logging is throttled to
/// the first failure of a run and every 100th after, so a long
/// overload cannot flood the log.
pub(crate) fn run_accept_loop<C>(
    running: &AtomicBool,
    label: &str,
    mut accept: impl FnMut() -> std::io::Result<C>,
    mut on_connection: impl FnMut(C),
) {
    let mut consecutive_failures: u64 = 0;
    while running.load(Ordering::SeqCst) {
        match accept() {
            Ok(conn) => {
                if consecutive_failures > 0 {
                    eprintln!(
                        "{label}: accept recovered after {consecutive_failures} failure(s)"
                    );
                    consecutive_failures = 0;
                }
                on_connection(conn);
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(ACCEPT_IDLE_WAIT);
            }
            Err(e) => {
                consecutive_failures += 1;
                if consecutive_failures == 1 || consecutive_failures % 100 == 0 {
                    eprintln!(
                        "{label}: accept failed ({e}); retrying (failure {consecutive_failures} in a row)"
                    );
                }
                std::thread::sleep(ACCEPT_ERROR_WAIT);
            }
        }
    }
}

/// One request of a listener's connection, from its headers to its answer.
struct Arrival<'a> {
    intake: &'a Arc<Intake>,
    peer: Option<std::net::SocketAddr>,
    /// Whether the sender of a body bigger than [`MAX_BODY_BYTES`] may send
    /// it at all: true when they proved it, false when that can only be
    /// known once it is in.
    may_send_big: &'a dyn Fn(&Request) -> Result<bool, Response>,
    under_way: Option<UnderWay>,
    big_checked: bool,
}

impl<'a> Arrival<'a> {
    fn new(
        intake: &'a Arc<Intake>,
        peer: Option<std::net::SocketAddr>,
        may_send_big: &'a dyn Fn(&Request) -> Result<bool, Response>,
    ) -> Self {
        Arrival { intake, peer, may_send_big, under_way: None, big_checked: false }
    }
}

impl Reading for Arrival<'_> {
    fn head(&mut self, head: &mut Request) -> Result<(), Response> {
        let under_way = self.intake.begin(client_address(self.peer, head))?;
        if let Some(client) = under_way.client() {
            *head = std::mem::replace(head, Request::default()).from_client(client);
        }
        self.under_way = Some(under_way);
        let declared = head.header("Content-Length").and_then(|v| v.parse::<usize>().ok()).unwrap_or(0);
        self.body_grew(head, declared.min(MAX_BODY_BYTES + 1))
    }

    fn body_grew(&mut self, head: &Request, bytes: usize) -> Result<(), Response> {
        if bytes <= MAX_BODY_BYTES {
            return Ok(());
        }
        let under_way = self.under_way.as_mut().expect("the headers came first");
        if !self.big_checked {
            if !(self.may_send_big)(head)? {
                under_way.unproven()?;
            }
            self.big_checked = true;
        }
        under_way.hold(bytes)
    }
}

/// The HTTP API server.
pub struct ApiServer {
    port: u16,
    running: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl ApiServer {
    /// Bind `0.0.0.0:port` and serve HTTPS on a background thread
    /// (TLS wraps the same TCP listener).
    pub fn start(
        port: u16,
        state: ApiState,
        tls_config: std::sync::Arc<rustls::ServerConfig>,
    ) -> std::io::Result<Self> {
        Self::start_with_router(port, DatasetRouter::new(state), tls_config)
    }

    /// [`ApiServer::start`] serving every dataset in `router`
    /// (primary at the root, extras under `/d/<name>/`).
    pub fn start_with_router(
        port: u16,
        router: DatasetRouter,
        tls_config: std::sync::Arc<rustls::ServerConfig>,
    ) -> std::io::Result<Self> {
        let listener = TcpListener::bind(("0.0.0.0", port))?;
        Self::start_on_listener(listener, router, tls_config)
    }

    /// [`ApiServer::start_with_router`] on a listener that is already
    /// bound. Tests bind port 0 and keep the listener: finding a free port
    /// and then binding it again lets another socket take it in between.
    pub(crate) fn start_on_listener(
        listener: TcpListener,
        router: DatasetRouter,
        tls_config: std::sync::Arc<rustls::ServerConfig>,
    ) -> std::io::Result<Self> {
        let port = listener.local_addr()?.port();
        listener.set_nonblocking(true)?;
        let running = Arc::new(AtomicBool::new(true));
        let thread_running = running.clone();
        let intake = Arc::new(Intake::default());
        let thread = std::thread::spawn(move || {
            run_accept_loop(&thread_running, "api", || listener.accept(), |(stream, peer)| {
                    let Some(connection) = intake.connect() else {
                        return;
                    };
                    let conn_intake = intake.clone();
                    let conn_router = router.clone();
                    let cfg = std::sync::Arc::clone(&tls_config);
                    std::thread::spawn(move || {
                        let _connection = connection;
                        let _ = stream.set_nonblocking(false);
                        let _ = stream
                            .set_read_timeout(Some(std::time::Duration::from_secs(30)));
                        let _ = stream
                            .set_write_timeout(Some(std::time::Duration::from_secs(30)));
                        let Ok(mut tls) = crate::tls::accept_tls_connection(&cfg, stream) else {
                            return;
                        };
                        if let Ok(Some(upgrade)) = handle_router_connection(&mut tls, &conn_router, &conn_intake, Some(peer)) {
                            crate::world::serve_socket(tls, &upgrade);
                        }
                    });
            });
        });
        println!("Gossip HTTPS API listening on https://0.0.0.0:{port}");
        Ok(ApiServer {
            port,
            running,
            thread: Some(thread),
        })
    }

    /// The port the server was started on.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Whether the accept loop is running.
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }

    /// Stop accepting and join the accept thread.
    pub fn stop(&mut self) {
        self.running.store(false, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for ApiServer {
    fn drop(&mut self) {
        self.stop();
    }
}

/// The cloud relay HTTP server: one TLS listener serving many
/// household datasets, routed by `/d/<dataset-id>/` prefix.
pub struct RelayServer {
    running: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

/// Route one parsed request for the relay listener: root
/// health/dataset listing, per-dataset dispatch, else 404.
pub(crate) fn relay_dispatch(datasets: &[(String, ApiState)], request: &Request) -> Response {
    if request.method == "GET" && request.path == "/health" {
        return match datasets.first() {
            Some((_, state)) => Response::json(200, node_info_body(state).to_string()),
            None => Response::json(
                200,
                json!({ "status": "healthy", "service": "tinyweb-relay" }).to_string(),
            ),
        };
    }
    if request.method == "GET" && request.path == "/datasets" {
        let list: Vec<serde_json::Value> = datasets
            .iter()
            .map(|(id, _)| json!({ "id": id }))
            .collect();
        return Response::json(200, json!({ "datasets": list }).to_string());
    }
    if let Some(rest) = request.path.strip_prefix("/d/") {
        let (id, sub) = match rest.split_once('/') {
            Some((id, tail)) => (id, format!("/{tail}")),
            None => (rest, "/".to_string()),
        };
        if let Some((_, state)) = datasets.iter().find(|(ds_id, _)| ds_id == id) {
            return handle_request(state, &request.for_dataset(id, sub));
        }
        eprintln!("relay: unknown dataset {id}");
        return Response::json_error(404, "Unknown dataset");
    }
    if request.method == "GET" && request.path == "/node/info" {
        if let Some((_, state)) = datasets.first() {
            return Response::json(200, node_info_body(state).to_string());
        }
    }
    if request.path.starts_with("/sync/") {
        let matched = request
            .header("X-Node-Pubkey")
            .and_then(hex_decode_32)
            .and_then(|key| {
                datasets.iter().find(|(_, state)| {
                    matches!(
                        crate::store::lock_store(&state.store)
                            .node_trust_is_pairing_trusted(&key),
                        Ok(true)
                    )
                })
            });
        if let Some((_, state)) = matched {
            return handle_request(state, request);
        }
        eprintln!(
            "relay: refused root sync route {} {} — unknown box node",
            request.method, request.path
        );
        return Response::json_error(404, "Not Found");
    }
    eprintln!(
        "relay: refused route {} {} (relay serves encrypted traffic only)",
        request.method, request.path
    );
    Response::json_error(404, "Not Found")
}

impl RelayServer {
    /// Bind `0.0.0.0:port` and serve HTTPS on a background thread,
    /// one dataset ApiState per household dataset.
    pub fn start(
        port: u16,
        datasets: Vec<(String, ApiState)>,
        tls_config: std::sync::Arc<rustls::ServerConfig>,
    ) -> std::io::Result<Self> {
        let listener = TcpListener::bind(("0.0.0.0", port))?;
        listener.set_nonblocking(true)?;
        let running = Arc::new(AtomicBool::new(true));
        let thread_running = running.clone();
        let datasets = Arc::new(datasets);
        let intake = Arc::new(Intake::default());
        let thread = std::thread::spawn(move || {
            run_accept_loop(&thread_running, "relay", || listener.accept(), |(stream, peer)| {
                    let Some(connection) = intake.connect() else {
                        return;
                    };
                    let conn_intake = intake.clone();
                    let conn_datasets = datasets.clone();
                    let cfg = std::sync::Arc::clone(&tls_config);
                    std::thread::spawn(move || {
                        let _connection = connection;
                        let _ = stream.set_nonblocking(false);
                        let _ = stream
                            .set_read_timeout(Some(std::time::Duration::from_secs(30)));
                        let _ = stream
                            .set_write_timeout(Some(std::time::Duration::from_secs(30)));
                        let Ok(mut tls) = crate::tls::accept_tls_connection(&cfg, stream) else {
                            return;
                        };
                        // The relay takes no uploads; what passes through
                        // it is small.
                        let nothing_big = |_: &Request| Err(Response::json_error(413, "Payload too large"));
                        let mut arrival = Arrival::new(&conn_intake, Some(peer), &nothing_big);
                        let response = match read_request_for(&mut tls, &mut arrival) {
                            ReadRequestResult::Ok(request) => {
                                relay_dispatch(&conn_datasets, &request)
                            }
                            ReadRequestResult::Refused(response) => response,
                            ReadRequestResult::Malformed => return,
                        };
                        let _ = write_response(&mut tls, &response, true);
                    });
            });
        });
        println!("Relay HTTPS API listening on https://0.0.0.0:{port}");
        Ok(RelayServer {
            running,
            thread: Some(thread),
        })
    }

    /// Stop accepting and join the accept thread.
    pub fn stop(&mut self) {
        self.running.store(false, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for RelayServer {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Single-dataset connection handler (tests use it directly;
/// the server itself goes through [`handle_router_connection`]).
#[cfg(test)]
pub(crate) fn handle_io_connection(stream: &mut (impl Read + Write), state: &ApiState) -> std::io::Result<()> {
    for served in 0..100 {
        let (response, close) = match read_request(stream) {
            ReadRequestResult::Ok(request) => {
                let close = request_wants_close(&request) || served == 99;
                (handle_request(state, &request), close)
            }
            ReadRequestResult::Refused(response) => (response, true),
            ReadRequestResult::Malformed => return Ok(()),
        };
        write_response(stream, &response, close)?;
        if close {
            break;
        }
    }
    Ok(())
}

/// Serves requests on one connection until it closes. A request to open
/// the block world's socket is handed back, so the caller gives that
/// socket the whole connection.
pub(crate) fn handle_router_connection(
    stream: &mut (impl Read + Write),
    router: &DatasetRouter,
    intake: &Arc<Intake>,
    peer: Option<std::net::SocketAddr>,
) -> std::io::Result<Option<Request>> {
    let may_send_big = |head: &Request| router.check_upload_head(head);
    for served in 0..100 {
        // Kept until the answer is written.
        let mut arrival = Arrival::new(intake, peer, &may_send_big);
        let (response, close) = match read_request_for(stream, &mut arrival) {
            ReadRequestResult::Ok(request) if crate::world::is_world_socket(&request) => return Ok(Some(request)),
            ReadRequestResult::Ok(request) => {
                let close = request_wants_close(&request) || served == 99;
                (router.handle(&request), close)
            }
            ReadRequestResult::Refused(response) => (response, true),
            ReadRequestResult::Malformed => return Ok(None),
        };
        write_response(stream, &response, close)?;
        if close {
            break;
        }
    }
    Ok(None)
}
