//! SQLite persistence.
//!
//! Rust counterpart of the C storage package `src/packages/sql/`
//! (`schema.c`, `database_gossip.c`, `message_store.c`,
//! `location_store.c`, `gossip_peers.c`, `permissions.c`): schema
//! creation/migration, storing and fetching envelopes/messages and
//! locations, seen-digest deduplication, peer records, and TTL
//! cleanup (default 30 days). Backed by `rusqlite` (bundled SQLite).
//! Not yet implemented.
