//! Peer discovery.
//!
//! Rust counterpart of the C discovery package
//! `src/packages/discovery/` (`discovery.c` plus the
//! `tailscale_discovery.c`, `dns_pattern_discovery.c`, and
//! `static_discovery.c` backends): finding gossip peers via
//! Tailscale, DNS hostname patterns, or a static configured peer
//! list, and registering them with the gossip service/store.
//! Not yet implemented.
