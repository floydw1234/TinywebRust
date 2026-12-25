//! Minimal RFC 5389 STUN binding responder for enrolled phones.
//!
//! The box answers STUN Binding requests on UDP port
//! [`DEFAULT_STUN_PORT`] (3478, the IANA STUN port), bound on
//! `0.0.0.0` like the HTTP API. Phones learn the URL from
//! `stun_url` on `GET /calls/turn-credentials`.

use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};

/// UDP port for the box-hosted STUN server (RFC 5389 default).
pub const DEFAULT_STUN_PORT: u16 = 3478;

const MAGIC_COOKIE: u32 = 0x2112_A442;
const BINDING_REQUEST: u16 = 0x0001;
const BINDING_SUCCESS: u16 = 0x0101;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;

/// Build the `stun:<host>:<port>` URL advertised to apps.
pub fn format_stun_url(host: &str, port: u16) -> String {
    let host = host.trim();
    if host.contains(':') && !host.starts_with('[') {
        format!("stun:[{host}]:{port}")
    } else {
        format!("stun:{host}:{port}")
    }
}

/// Host for `stun_url`: prefer the HTTP `Host` header the client
/// used to reach the API (hostname only), else the configured node
/// address / hostname.
pub fn stun_advertised_host(host_header: Option<&str>, node_address: &str) -> String {
    if let Some(h) = host_header {
        let h = h.trim();
        if !h.is_empty() {
            return parse_host_header(h);
        }
    }
    let fallback = node_address.trim();
    if fallback.is_empty() {
        "localhost".to_string()
    } else {
        fallback.to_string()
    }
}

fn parse_host_header(h: &str) -> String {
    if let Some(stripped) = h.strip_prefix('[') {
        if let Some((inner, _)) = stripped.split_once(']') {
            if !inner.is_empty() {
                return inner.to_string();
            }
        }
    }
    if let Some(idx) = h.rfind(':') {
        let (host, port_part) = h.split_at(idx);
        let port_part = &port_part[1..];
        if host.contains(':') {
            return h.to_string();
        }
        if !host.is_empty() && port_part.chars().all(|c| c.is_ascii_digit()) {
            return host.to_string();
        }
    }
    h.to_string()
}

/// Returns a Binding Success response when `request` is a well-formed
/// RFC 5389 Binding Request; otherwise `None`.
pub fn binding_success_response(request: &[u8], mapped: SocketAddr) -> Option<Vec<u8>> {
    if request.len() < 20 {
        return None;
    }
    let msg_type = u16::from_be_bytes([request[0], request[1]]);
    if msg_type != BINDING_REQUEST {
        return None;
    }
    let cookie = u32::from_be_bytes([request[4], request[5], request[6], request[7]]);
    if cookie != MAGIC_COOKIE {
        return None;
    }
    let txn_id = &request[8..20];
    let attr = encode_xor_mapped_address(mapped, txn_id)?;
    let mut out = Vec::with_capacity(20 + attr.len());
    out.extend_from_slice(&BINDING_SUCCESS.to_be_bytes());
    out.extend_from_slice(&(attr.len() as u16).to_be_bytes());
    out.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
    out.extend_from_slice(txn_id);
    out.extend_from_slice(&attr);
    Some(out)
}

fn encode_xor_mapped_address(mapped: SocketAddr, txn_id: &[u8]) -> Option<Vec<u8>> {
    let mut value = Vec::new();
    value.push(0);
    match mapped {
        SocketAddr::V4(v4) => {
            value.push(0x01);
            let port = mapped.port() ^ (MAGIC_COOKIE >> 16) as u16;
            value.extend_from_slice(&port.to_be_bytes());
            let ip = u32::from(*v4.ip()) ^ MAGIC_COOKIE;
            value.extend_from_slice(&ip.to_be_bytes());
        }
        SocketAddr::V6(v6) => {
            value.push(0x02);
            let port = mapped.port() ^ (MAGIC_COOKIE >> 16) as u16;
            value.extend_from_slice(&port.to_be_bytes());
            let mut xor_key = [0u8; 16];
            xor_key[..4].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
            xor_key[4..16].copy_from_slice(txn_id);
            let ip = v6.ip().octets();
            for (i, b) in ip.iter().enumerate() {
                value.push(b ^ xor_key[i]);
            }
        }
    }
    let mut attr = Vec::with_capacity(4 + value.len());
    attr.extend_from_slice(&ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
    attr.extend_from_slice(&(value.len() as u16).to_be_bytes());
    attr.extend_from_slice(&value);
    Some(attr)
}

#[cfg(test)]
/// Parse XOR-MAPPED-ADDRESS from a Binding Success response (tests).
pub fn xor_mapped_address(response: &[u8]) -> Option<SocketAddr> {
    if response.len() < 20 {
        return None;
    }
    let msg_type = u16::from_be_bytes([response[0], response[1]]);
    if msg_type != BINDING_SUCCESS {
        return None;
    }
    let cookie = u32::from_be_bytes([response[4], response[5], response[6], response[7]]);
    if cookie != MAGIC_COOKIE {
        return None;
    }
    let txn_id = &response[8..20];
    let attr_len = u16::from_be_bytes([response[2], response[3]]) as usize;
    let mut off = 20;
    while off + 4 <= response.len() && off - 20 < attr_len {
        let atype = u16::from_be_bytes([response[off], response[off + 1]]);
        let alen = u16::from_be_bytes([response[off + 2], response[off + 3]]) as usize;
        off += 4;
        if off + alen > response.len() {
            break;
        }
        if atype == ATTR_XOR_MAPPED_ADDRESS {
            return decode_xor_mapped_address(&response[off..off + alen], txn_id);
        }
        off += alen;
    }
    None
}

#[cfg(test)]
fn decode_xor_mapped_address(value: &[u8], txn_id: &[u8]) -> Option<SocketAddr> {
    if value.len() < 4 {
        return None;
    }
    let family = value[1];
    let xport = u16::from_be_bytes([value[2], value[3]]) ^ (MAGIC_COOKIE >> 16) as u16;
    match family {
        0x01 if value.len() >= 8 => {
            let xip = u32::from_be_bytes([value[4], value[5], value[6], value[7]]) ^ MAGIC_COOKIE;
            Some(SocketAddr::from((std::net::Ipv4Addr::from(xip), xport)))
        }
        0x02 if value.len() >= 20 => {
            let mut xor_key = [0u8; 16];
            xor_key[..4].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
            xor_key[4..16].copy_from_slice(txn_id);
            let mut ip = [0u8; 16];
            for (i, b) in value[4..20].iter().enumerate() {
                ip[i] = b ^ xor_key[i];
            }
            Some(SocketAddr::from((std::net::Ipv6Addr::from(ip), xport)))
        }
        _ => None,
    }
}

#[cfg(test)]
/// Sample RFC 5389 Binding Request (magic cookie + transaction id).
pub fn sample_binding_request() -> Vec<u8> {
    let mut req = vec![0u8; 20];
    req[0..2].copy_from_slice(&BINDING_REQUEST.to_be_bytes());
    req[2..4].copy_from_slice(&0u16.to_be_bytes());
    req[4..8].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
    req[8..20].copy_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc]);
    req
}

/// Background UDP listener for STUN binding requests.
pub struct StunServer {
    port: u16,
    running: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl StunServer {
    pub fn start(port: u16) -> io::Result<Self> {
        let socket = UdpSocket::bind(("0.0.0.0", port))?;
        socket.set_nonblocking(true)?;
        let bound_port = socket.local_addr()?.port();
        let running = Arc::new(AtomicBool::new(true));
        let thread_running = running.clone();
        let thread = thread::spawn(move || {
            let mut buf = [0u8; 2048];
            while thread_running.load(Ordering::SeqCst) {
                match socket.recv_from(&mut buf) {
                    Ok((len, peer)) => {
                        if let Some(resp) = binding_success_response(&buf[..len], peer) {
                            let _ = socket.send_to(&resp, peer);
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(std::time::Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });
        Ok(StunServer {
            port: bound_port,
            running,
            thread: Some(thread),
        })
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn stop(&mut self) {
        self.running.store(false, Ordering::SeqCst);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::UdpSocket;

    #[test]
    fn binding_round_trip_ipv4() {
        let mapped = "127.0.0.1:54321".parse().unwrap();
        let req = sample_binding_request();
        let resp = binding_success_response(&req, mapped).unwrap();
        assert_eq!(xor_mapped_address(&resp), Some(mapped));
    }

    #[test]
    fn binding_round_trip_ipv6() {
        let mapped = "[::1]:12345".parse().unwrap();
        let req = sample_binding_request();
        let resp = binding_success_response(&req, mapped).unwrap();
        assert_eq!(xor_mapped_address(&resp), Some(mapped));
    }

    #[test]
    fn ignores_non_binding_request() {
        let mut req = sample_binding_request();
        req[0] = 0x01;
        req[1] = 0x02;
        assert!(binding_success_response(&req, "127.0.0.1:1".parse().unwrap()).is_none());
    }

    #[test]
    fn stun_url_host_precedence() {
        assert_eq!(
            stun_advertised_host(Some("phone-reachable.example:8000"), "configured.box"),
            "phone-reachable.example"
        );
        assert_eq!(
            stun_advertised_host(Some("[2001:db8::1]:8000"), "configured.box"),
            "2001:db8::1"
        );
        assert_eq!(
            stun_advertised_host(None, "configured.box"),
            "configured.box"
        );
        assert_eq!(format_stun_url("box", DEFAULT_STUN_PORT), "stun:box:3478");
        assert_eq!(
            format_stun_url("2001:db8::1", DEFAULT_STUN_PORT),
            "stun:[2001:db8::1]:3478"
        );
    }

    #[test]
    fn udp_server_returns_mapped_address() {
        let mut server = StunServer::start(0).expect("bind");
        let port = server.port();
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        let req = sample_binding_request();
        client.send_to(&req, ("127.0.0.1", port)).unwrap();
        let mut resp = [0u8; 256];
        client.set_read_timeout(Some(std::time::Duration::from_secs(2))).unwrap();
        let (len, _) = client.recv_from(&mut resp).unwrap();
        let mapped = client.local_addr().unwrap();
        assert_eq!(xor_mapped_address(&resp[..len]), Some(mapped));
        server.stop();
    }
}