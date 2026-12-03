//! TinyWeb (Rust port) — binary entry point (thin wrapper over the library).

fn main() {
    std::process::exit(tinyweb::run());
}
