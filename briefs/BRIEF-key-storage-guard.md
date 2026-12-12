# BRIEF: Key-storage guard for the Rust server (William, Dec 11, 2026)

## Rule
William's rule, verbatim intent: keys are only ever written to files covered by
`.gitignore` — never put keys in the source tree. This follows the TinywebRust
history-rewrite incident (`state/keys/*.key` committed in the prototype era,
cleaned by the Dec 11 history rewrite).

## ROUTES
No box routes touched — infrastructure only. No HTTP route, request, or
response shape changes. The only runtime paths affected are local key files
under the designated key directory.

## Audit (key writes on main `035ccb4`, before this change)
| # | File | Function | Path written |
|---|------|----------|--------------|
| 1 | `rust/src/keystore.rs` | `Keystore::save_private_key` | caller-supplied `filename` (passphrase-encrypted key file) |
| 2 | `rust/src/keystore.rs` | `MemberKeystore::save` | `dir/member.key` and `dir/devices/<label>.key` via `save_private_key` |
| 3 | `rust/src/keystore.rs` | `ensure_reader_keypair` | `keys_dir/reader_private.key` (raw 64-byte secret, 0600) |
| 4 | `rust/src/tls.rs` | `ensure_node_tls_identity` via `write_secret_file` | `keys_dir/tls_cert.pem` and `keys_dir/tls_key.pem` |
| 5 | `rust/src/bin/tinyweb-relay.rs` | `load_or_generate_node_key` | `keys_dir/node_private.key` (raw 64-byte secret) |
| 6 | `rust/src/lib.rs` | node startup (read-only) | reads `state/keys/node_private.key`; no write |

Callers pass `state/keys` as `keys_dir` (`rust/src/lib.rs` startup and the
relay's `~/state/keys`). No other `std::fs::write` of key material exists;
remaining `fs::write` hits store blobs, manifests, or test fixtures.

## What this branch does
1. `.gitignore` now covers `state/keys/` and `state/keys_backup/` in addition
   to the existing `*.key`, so the runtime key directory (including
   `tls_key.pem`, which `*.key` never matched) is ignored by construction.
2. One keystore API guards every key write: `keystore::write_key_bytes`
   (with `check_key_write_path` / `key_write_path_allowed`). It allows only
   the designated key directory — `TINYWEB_KEYS_DIR` when set, else
   `state/keys` — plus the system temp directory for tests. Any other target,
   in particular any source-tree path, is refused loudly (log line plus
   `Error::InvalidArgument`); nothing is written.
3. All write sites above are routed through the guard:
   `save_private_key` and `MemberKeystore::save` via `write_key_bytes`,
   `ensure_reader_keypair` via `check_key_write_path` before its create-new
   write, TLS via `check_key_write_path` in `write_secret_file`, and the
   relay node key via `write_key_bytes`.
4. Tests use in-memory keys or tempdirs only, never repo paths. New tests
   prove a source-tree write is refused and creates nothing, a normal write
   lands and round-trips, and the default designated dir is `state/keys`.
   Existing keystore, TLS, and relay behavior is unchanged.
