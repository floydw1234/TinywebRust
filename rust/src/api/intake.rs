//! What the box takes in from someone it does not know yet.
//!
//! Anyone on the internet can open a connection and start sending, so what
//! that may cost is decided here, before a request is read in full: how
//! many connections are held, how many requests one address has under way,
//! how much memory uploads hold together, and how often an address may use
//! the few routes that are open to strangers. Who may do what once a
//! request is read is `api::auth`'s and the policies'.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use crate::api::http::{Request, Response, MAX_BODY_BYTES};

/// Connections held at once, the block world's sockets included. Each
/// costs a thread; a family uses a few dozen.
const MAX_CONNECTIONS: usize = 1024;

/// Requests one address may have under way at once. A family behind one
/// home router shares an address.
const MAX_UNDER_WAY_PER_CLIENT: usize = 64;

/// Memory that bodies bigger than [`MAX_BODY_BYTES`] may hold together.
const MAX_LARGE_BYTES: usize = 512 * 1024 * 1024;

/// Big uploads at once whose sender could not be proven before the body
/// was read (a piece from a page or app that does not say what it hashes
/// to). The rest of the memory stays free for the ones that can.
const MAX_UNPROVEN_UPLOADS: usize = 4;

const BUSY: &str = "This box is busy. Try again in a moment.";

/// The address a request came from. Through the box's own tunnel every
/// connection is from this machine, and the tunnel says whose it was; the
/// header counts for nothing on a connection from anywhere else.
pub(crate) fn client_address(peer: Option<SocketAddr>, head: &Request) -> Option<String> {
    let peer = plain(peer?.ip());
    if peer.is_loopback() {
        if let Some(told) = head.header("CF-Connecting-IP").and_then(|v| v.trim().parse::<IpAddr>().ok()) {
            return Some(one_home(plain(told)));
        }
    }
    Some(one_home(peer))
}

fn plain(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

/// A home gets a whole IPv6 /64, so its addresses count as one.
fn one_home(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => {
            let s = v6.segments();
            format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
        }
    }
}

/// One server's limits, shared by its connections.
#[derive(Default)]
pub(crate) struct Intake {
    connections: AtomicUsize,
    large_bytes: AtomicUsize,
    unproven_uploads: AtomicUsize,
    under_way: Mutex<HashMap<String, usize>>,
}

/// A connection the box holds, counted until it is dropped.
pub(crate) struct Connection(Arc<Intake>);

impl Drop for Connection {
    fn drop(&mut self) {
        self.0.connections.fetch_sub(1, Ordering::SeqCst);
    }
}

/// A request being read and answered: what it holds is given back when
/// this is dropped, which must be after the answer is written.
pub(crate) struct UnderWay {
    intake: Arc<Intake>,
    client: Option<String>,
    large_bytes: usize,
    unproven: bool,
}

impl Intake {
    /// Room for one more connection, or `None` when the box is full.
    pub(crate) fn connect(self: &Arc<Self>) -> Option<Connection> {
        if self.connections.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
            self.connections.fetch_sub(1, Ordering::SeqCst);
            return None;
        }
        Some(Connection(self.clone()))
    }

    /// Take on one request of `client`.
    pub(crate) fn begin(self: &Arc<Self>, client: Option<String>) -> Result<UnderWay, Response> {
        if let Some(client) = &client {
            let mut under_way = self.under_way.lock().unwrap_or_else(|e| e.into_inner());
            let count = under_way.entry(client.clone()).or_default();
            if *count >= MAX_UNDER_WAY_PER_CLIENT {
                eprintln!("api intake: {client} has {count} requests under way; refused another");
                return Err(Response::json_error(429, "Too many requests at once"));
            }
            *count += 1;
        }
        Ok(UnderWay { intake: self.clone(), client, large_bytes: 0, unproven: false })
    }
}

impl UnderWay {
    pub(crate) fn client(&self) -> Option<&str> {
        self.client.as_deref()
    }

    /// This big upload is from someone the box could not check yet.
    pub(crate) fn unproven(&mut self) -> Result<(), Response> {
        if self.unproven {
            return Ok(());
        }
        if self.intake.unproven_uploads.fetch_add(1, Ordering::SeqCst) >= MAX_UNPROVEN_UPLOADS {
            self.intake.unproven_uploads.fetch_sub(1, Ordering::SeqCst);
            return Err(Response::json_error(503, BUSY));
        }
        self.unproven = true;
        Ok(())
    }

    /// The body has grown to `bytes`. Small ones are bounded by the number
    /// of connections; what a big one holds is taken from the shared room.
    pub(crate) fn hold(&mut self, bytes: usize) -> Result<(), Response> {
        if bytes <= MAX_BODY_BYTES || bytes <= self.large_bytes {
            return Ok(());
        }
        // In steps, so a long body does not ask for every packet.
        let wanted = bytes.next_multiple_of(MAX_BODY_BYTES);
        let more = wanted - self.large_bytes;
        if self.intake.large_bytes.fetch_add(more, Ordering::SeqCst) + more > MAX_LARGE_BYTES {
            self.intake.large_bytes.fetch_sub(more, Ordering::SeqCst);
            eprintln!("api intake: uploads hold all the memory they may; refused one at {bytes} bytes");
            return Err(Response::json_error(503, BUSY));
        }
        self.large_bytes = wanted;
        Ok(())
    }
}

impl Drop for UnderWay {
    fn drop(&mut self) {
        self.intake.large_bytes.fetch_sub(self.large_bytes, Ordering::SeqCst);
        if self.unproven {
            self.intake.unproven_uploads.fetch_sub(1, Ordering::SeqCst);
        }
        if let Some(client) = &self.client {
            let mut under_way = self.intake.under_way.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(count) = under_way.get_mut(client) {
                *count -= 1;
                if *count == 0 {
                    under_way.remove(client);
                }
            }
        }
    }
}

/// A route anyone may use, signed in or not, that leaves something behind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum OpenDoor {
    /// Ask to join the family by QR code.
    Enroll,
    /// Bring a neighborhood invitation to the Front Door.
    FrontDoor,
    /// Show a computer's sign-in code.
    ComputerSignin,
    /// A new box introduces itself.
    BoxPairing,
    /// Come back with a backup key.
    Backup,
    /// Answer an invite link with its three words.
    InviteWords,
    /// Found the family of a new box.
    Setup,
}

impl OpenDoor {
    /// How often one address may use it: this many times in this long.
    fn allowance(self) -> (usize, u64) {
        match self {
            OpenDoor::Enroll => (30, 10 * 60),
            OpenDoor::FrontDoor => (10, 60 * 60),
            OpenDoor::ComputerSignin => (10, 5 * 60),
            OpenDoor::BoxPairing => (10, 60 * 60),
            OpenDoor::Backup => (10, 10 * 60),
            OpenDoor::InviteWords => (20, 10 * 60),
            OpenDoor::Setup => (10, 10 * 60),
        }
    }
}

/// Addresses remembered at once. Past this the box forgets them all rather
/// than grow; the caps on what the doors leave behind still hold.
const MAX_REMEMBERED: usize = 20_000;

/// When each address last used each open door.
#[derive(Default)]
pub struct OpenDoors {
    used: Mutex<HashMap<(OpenDoor, String), Vec<u64>>>,
}

impl OpenDoors {
    /// Count one use of `door` by whoever sent `request`, or the refusal
    /// when they have used it too often. A request with no address did not
    /// come through the box's listener.
    pub(crate) fn enter(&self, door: OpenDoor, request: &Request, now: u64) -> Result<(), Response> {
        let Some(client) = request.client() else {
            return Ok(());
        };
        let (times, within) = door.allowance();
        let mut used = self.used.lock().unwrap_or_else(|e| e.into_inner());
        if used.len() >= MAX_REMEMBERED {
            used.retain(|(door, _), at| at.last().is_some_and(|last| last + door.allowance().1 > now));
            if used.len() >= MAX_REMEMBERED {
                used.clear();
            }
        }
        let at = used.entry((door, client.to_string())).or_default();
        at.retain(|t| t + within > now);
        if at.len() >= times {
            eprintln!("api intake: {client} used {door:?} {times} times within {within} s; refused");
            return Err(Response::json_error(429, "Too many tries. Wait a while and try again"));
        }
        at.push(now);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn head(cf: Option<&str>) -> Request {
        Request {
            method: "GET".to_string(),
            path: "/health".to_string(),
            query: String::new(),
            headers: cf.iter().map(|v| ("cf-connecting-ip".to_string(), v.to_string())).collect(),
            body: Vec::new(),
        }
    }

    #[test]
    fn only_the_tunnel_on_this_machine_may_say_whose_a_request_is() {
        let at = |peer: &str, cf| client_address(Some(peer.parse().unwrap()), &head(cf)).unwrap();
        assert_eq!(at("127.0.0.1:5000", Some("203.0.113.9")), "203.0.113.9");
        assert_eq!(at("[::1]:5000", Some("2001:db8:1:2:3:4:5:6")), "2001:db8:1:2::/64");
        assert_eq!(at("127.0.0.1:5000", None), "127.0.0.1");
        assert_eq!(at("198.51.100.7:5000", Some("203.0.113.9")), "198.51.100.7", "anyone can write a header");
        assert_eq!(at("[::ffff:198.51.100.7]:5000", None), "198.51.100.7");
        assert_eq!(at("127.0.0.1:5000", Some("nonsense")), "127.0.0.1");
    }

    #[test]
    fn everything_taken_is_given_back() {
        let intake = Arc::new(Intake::default());
        let mut held: Vec<Connection> = (0..MAX_CONNECTIONS).map(|_| intake.connect().unwrap()).collect();
        assert!(intake.connect().is_none());
        held.pop();
        assert!(intake.connect().is_some());

        let begin = |who: &str| intake.begin(Some(who.to_string()));
        let all: Vec<UnderWay> = (0..MAX_UNDER_WAY_PER_CLIENT).map(|_| begin("a").ok().unwrap()).collect();
        assert_eq!(begin("a").err().unwrap().status, 429);
        assert!(begin("b").is_ok(), "one address does not shut out another");
        drop(all);
        let mut big = begin("a").ok().unwrap();
        assert!(big.hold(MAX_LARGE_BYTES - MAX_BODY_BYTES).is_ok());
        let mut other = begin("b").ok().unwrap();
        assert!(other.hold(MAX_BODY_BYTES).is_ok(), "an ordinary request always fits");
        assert_eq!(other.hold(2 * MAX_BODY_BYTES).err().unwrap().status, 503);
        drop(big);
        assert!(other.hold(2 * MAX_BODY_BYTES).is_ok());
        drop(other);
        assert_eq!(intake.large_bytes.load(Ordering::SeqCst), 0);

        let mut unproven: Vec<UnderWay> = Vec::new();
        for _ in 0..MAX_UNPROVEN_UPLOADS {
            let mut one = begin("a").ok().unwrap();
            assert!(one.unproven().is_ok() && one.unproven().is_ok());
            unproven.push(one);
        }
        assert_eq!(begin("a").ok().unwrap().unproven().err().unwrap().status, 503);
        unproven.pop();
        assert!(begin("a").ok().unwrap().unproven().is_ok());
    }

    #[test]
    fn an_address_may_use_an_open_door_only_so_often() {
        let doors = OpenDoors::default();
        let from = |who: &str| head(None).from_client(who);
        let (times, within) = OpenDoor::FrontDoor.allowance();
        for _ in 0..times {
            assert!(doors.enter(OpenDoor::FrontDoor, &from("a"), 1000).is_ok());
        }
        assert_eq!(doors.enter(OpenDoor::FrontDoor, &from("a"), 1000 + within - 1).unwrap_err().status, 429);
        assert!(doors.enter(OpenDoor::FrontDoor, &from("b"), 1000).is_ok());
        assert!(doors.enter(OpenDoor::Enroll, &from("a"), 1000).is_ok());
        assert!(doors.enter(OpenDoor::FrontDoor, &from("a"), 1000 + within).is_ok());
    }
}
