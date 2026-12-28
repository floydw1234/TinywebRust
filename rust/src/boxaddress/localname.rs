//! The box's name on the home network, `tinyweb-<key>.local`, answered by
//! the box itself over multicast DNS. No router or outside service is
//! involved, so it works with the internet gone and nothing paid.

use mdns_sd::{IfKind, ServiceDaemon, ServiceInfo};

use crate::store::PUBKEY_SIZE;

const SERVICE: &str = "_tinyweb._tcp.local.";

/// Made from the box's key, so two boxes in one home never share it, it
/// never changes, and it says nothing about the family.
pub fn local_host(box_key: &[u8; PUBKEY_SIZE]) -> String {
    format!("tinyweb-{}.local", crate::hex_encode(&box_key[..6]))
}

/// Answers for the box's local name for as long as it is held.
pub struct LocalName(ServiceDaemon);

impl LocalName {
    pub fn announce(host: &str, port: u16) -> Result<Self, String> {
        Self::announce_with(ServiceDaemon::new().map_err(|e| e.to_string())?, host, port)
    }

    fn announce_with(daemon: ServiceDaemon, host: &str, port: u16) -> Result<Self, String> {
        // The API listens on IPv4 only.
        daemon.disable_interface(IfKind::IPv6).map_err(|e| e.to_string())?;
        let label = host.trim_end_matches(".local");
        let nothing: &[(&str, &str)] = &[];
        // The addresses are the ones this machine has, followed as they change.
        let service = ServiceInfo::new(SERVICE, label, &format!("{host}."), "", port, nothing)
            .map_err(|e| e.to_string())?
            .enable_addr_auto();
        daemon.register(service).map_err(|e| e.to_string())?;
        Ok(LocalName(daemon))
    }
}

impl Drop for LocalName {
    fn drop(&mut self) {
        let _ = self.0.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, UdpSocket};
    use std::time::{Duration, Instant};

    #[test]
    fn the_name_comes_from_the_key() {
        assert_eq!(local_host(&[0xab; 32]), "tinyweb-abababababab.local");
        assert_ne!(local_host(&[1; 32]), local_host(&[2; 32]));
    }

    /// One question for the host's IPv4 address, the way a phone's resolver
    /// asks it, and the addresses in the answer.
    fn ask(port: u16, host: &str) -> Vec<Ipv4Addr> {
        let mut question = vec![0, 7, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in host.split('.') {
            question.push(label.len() as u8);
            question.extend(label.as_bytes());
        }
        question.extend([0, 0, 1, 0, 1]);
        let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
        socket.set_read_timeout(Some(Duration::from_millis(250))).unwrap();
        socket.send_to(&question, (Ipv4Addr::new(224, 0, 0, 251), port)).unwrap();
        let mut answer = [0u8; 1500];
        let Ok((n, _)) = socket.recv_from(&mut answer) else { return Vec::new() };
        let answer = &answer[..n];
        // An A record: type 1, class 1, four bytes of TTL, length 4.
        answer
            .windows(14)
            .filter(|w| w[..4] == [0, 1, 0, 1] && w[8..10] == [0, 4])
            .map(|w| Ipv4Addr::new(w[10], w[11], w[12], w[13]))
            .collect()
    }

    #[test]
    fn a_phone_on_the_same_network_finds_the_box_by_its_name() {
        // Not the real port: other programs on a developer's machine use it.
        let port = 45353;
        let host = local_host(&[0x5a; 32]);
        let Ok(daemon) = ServiceDaemon::new_with_port(port) else {
            panic!("no multicast socket on this machine");
        };
        let _name = LocalName::announce_with(daemon, &host, 8000).unwrap();
        let started = Instant::now();
        let mut found = Vec::new();
        while found.is_empty() && started.elapsed() < Duration::from_secs(10) {
            found = ask(port, &host);
        }
        assert!(!found.is_empty(), "nobody answered for {host}");
        assert!(ask(port, "tinyweb-000000000000.local").is_empty(), "answered for another box");
    }
}
