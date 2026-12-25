//! Generated protobuf types for the TinyWeb schemas.
//!
//! The types are generated at build time by `build.rs` (prost-build)
//! from the existing schemas in `../src/proto` (`envelope.proto`,
//! `content.proto`, `api.proto`, `message.proto`, package `tinyweb`).
//! They provide the Rust equivalents of the C `Tinyweb__*` structs
//! (e.g. `Envelope`, `Message`, and the content message types).

include!(concat!(env!("OUT_DIR"), "/tinyweb.rs"));
