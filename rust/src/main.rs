//! TinyWeb (Rust port) — binary entry point.
//!
//! This is a skeleton mirroring the C node's `src/main.c` service
//! orchestration. Real startup (config loading, store initialisation,
//! gossip/API service startup) will be wired up here as the modules
//! below are implemented.

pub mod api;
pub mod discovery;
pub mod encryption;
pub mod gossip;
pub mod keystore;
pub mod proto;
pub mod store;
pub mod validation;

fn main() {
    println!("tinyweb (Rust port skeleton)");
}
