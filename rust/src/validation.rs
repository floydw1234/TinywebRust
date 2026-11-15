//! Message and request validation.
//!
//! Rust counterpart of the C validation package
//! `src/packages/validation/` (`gossip_validation.c`,
//! `message_validation.c`, `client_request_validation.c`):
//! cryptographic signature verification, timestamp/expiry checks,
//! and structural validation of envelopes, messages, and client
//! requests before they are stored or rebroadcast. Not yet
//! implemented.
