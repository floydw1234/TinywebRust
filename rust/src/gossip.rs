//! Gossip transport.
//!
//! Rust counterpart of the C gossip package
//! (`src/packages/comm/gossip/`, `gossip_service_*` in `gossip.c`):
//! the UDP peer-to-peer transport that broadcasts and rebroadcasts
//! signed, encrypted `Envelope`/`Message` protobufs to known peers,
//! tracks the peer list, and dispatches received datagrams to a
//! handler. Not yet implemented.
