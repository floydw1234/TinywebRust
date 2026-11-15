//! Envelope and message payload encryption.
//!
//! Rust counterpart of the C encryption package
//! (`src/packages/encryption/`, `encryption.c`): libsodium-based
//! payload encryption for `Envelope`/`Message` protobufs — a random
//! symmetric payload key per payload, encrypted once, with the key
//! wrapped per recipient via X25519 box (`RecipientKeyWrap`), plus
//! location payload encrypt/decrypt helpers. Not yet implemented.
