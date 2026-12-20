//! Node key storage.
//!
//! Rust counterpart of the C keystore package
//! (`src/packages/keystore/`, `keystore.h`/`keystore.c`): holds the
//! node Ed25519 identity keypair (with the X25519 encryption keypair
//! converted from it), generates keypairs, and saves/loads the
//! private key to/from a passphrase-encrypted file.
//!
//! The C package keeps one global keypair behind a mutex
//! (`sign_public_key`/`sign_secret_key`/`keypair_loaded` in
//! `keystore.c`); the Rust port replaces that global with an owned
//! [`Keystore`], and additionally keeps a module-level singleton
//! ([`GLOBAL_KEYSTORE`] plus the free `keystore_*` functions at the
//! bottom of this module) so other modules can use it the way C
//! code does. Every public function mirrors the C function named in
//! its doc comment, with `Result<T, Error>` in place of `int` error
//! codes and owned arrays in place of out-params.
//!
//! Byte compatibility with the C/libsodium build is the hard
//! requirement, and every primitive here is chosen for it:
//! Ed25519 keypairs are libsodium `crypto_sign` keypairs (64-byte
//! secret = 32-byte seed || 32-byte public key), the
//! Ed25519 -> X25519 conversions are libsodium
//! `crypto_sign_ed25519_pk_to_curve25519` /
//! `crypto_sign_ed25519_sk_to_curve25519`, the passphrase KDF is
//! libsodium `crypto_pwhash` (Argon2id, interactive limits), and
//! the file encryption is libsodium `crypto_secretbox_easy`
//! (XSalsa20-Poly1305). Known-answer tests at the bottom of this
//! module pin each of those against libsodium test vectors.
//!
//! Two locking defects in the C code are deliberately not
//! reproduced: `keystore_load_private_key` returns success without
//! unlocking `g_keystore_mutex`, and `keystore_load_user_key`
//! unlocks a mutex it never locked (and `keystore_cleanup`
//! destroys the mutex, making the keystore unusable afterwards).
//! The Rust port has no equivalent failure mode: [`Keystore`] is a
//! plain value, and cleanup only zeroizes the key material.
//!
//! The C design has exactly one key per process; the integrated
//! design (DESIGN.md §3.1) has three kinds — the **node key**
//! (this box on the gossip network), the **member key** (a
//! person), and a **device key** per phone/laptop. [`Keystore`]
//! remains the single-keypair primitive and the node key's home;
//! [`MemberKeystore`] holds a member key plus that member's
//! device keys, all in the same passphrase-encrypted file format.
//! Signing statements *about* device keys (certificates,
//! revocations) lives in the `identity` module.

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, OnceLock};

use argon2::{Algorithm, Argon2, Params, Version};
use crypto_secretbox::{
    aead::{Aead, KeyInit},
    XSalsa20Poly1305,
};
use curve25519_dalek::edwards::CompressedEdwardsY;
use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha512};
use zeroize::Zeroize;

/// Ed25519 public key size (`SIGN_PUBKEY_SIZE`: `crypto_sign_PUBLICKEYBYTES`).
pub const SIGN_PUBKEY_SIZE: usize = 32;
/// Ed25519 secret key size (`SIGN_SECRET_SIZE`: `crypto_sign_SECRETKEYBYTES`).
/// The 64 bytes are the 32-byte seed followed by the 32-byte public key.
pub const SIGN_SECRET_SIZE: usize = 64;
/// X25519 public key size (`PUBKEY_SIZE`: `crypto_box_PUBLICKEYBYTES`).
pub const PUBKEY_SIZE: usize = 32;
/// X25519 secret key size (`SECRET_SIZE`: `crypto_box_SECRETKEYBYTES`).
pub const SECRET_SIZE: usize = 32;
/// Symmetric key size for `crypto_secretbox` (`crypto_secretbox_KEYBYTES`).
pub const SECRETBOX_KEY_SIZE: usize = 32;
/// Nonce size for `crypto_secretbox`/`crypto_box` (24 bytes; the C
/// keystore sizes its file nonce with `crypto_box_NONCEBYTES`, which
/// is the same 24).
pub const SECRETBOX_NONCE_SIZE: usize = 24;
/// Poly1305 MAC size (`crypto_secretbox_MACBYTES`).
pub const SECRETBOX_MAC_SIZE: usize = 16;
/// `crypto_pwhash_SALTBYTES`.
pub const PWHASH_SALT_SIZE: usize = 16;
/// `crypto_pwhash_OPSLIMIT_INTERACTIVE`.
pub const PWHASH_OPSLIMIT_INTERACTIVE: u32 = 2;
/// `crypto_pwhash_MEMLIMIT_INTERACTIVE` (64 MiB, in bytes as libsodium
/// expresses it; the `argon2` crate takes the same quantity in KiB).
pub const PWHASH_MEMLIMIT_INTERACTIVE: usize = 67_108_864;
/// Total size of a key file written by `keystore_save_private_key`:
/// 16-byte salt || 24-byte nonce || 80-byte secretbox ciphertext
/// (64-byte secret key + 16-byte MAC).
pub const KEY_FILE_SIZE: usize =
    PWHASH_SALT_SIZE + SECRETBOX_NONCE_SIZE + SIGN_SECRET_SIZE + SECRETBOX_MAC_SIZE;

/// Which of the three identity tiers a keypair belongs to
/// (DESIGN.md §3.1). The tiers share one key format and one file
/// format; the kind records what the key *means* — which
/// statements it may sign and how it is revoked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyKind {
    /// The home node's key: identifies this box on the gossip
    /// network. Held by the node process (the [`Keystore`]
    /// singleton above).
    Node,
    /// A person's key: their identity across every feature.
    /// Signs registrations, role changes, and device
    /// certificates.
    Member,
    /// One phone/laptop's key: signs that device's envelope
    /// submissions and API auth. Trusted via a device
    /// certificate from its member key, and revocable without
    /// changing who the member is.
    Device,
}

/// Error type for all keystore operations.
#[derive(Debug)]
pub enum Error {
    /// No keypair is loaded (C returns `-1` with
    /// `TW_ERROR_INVALID_STATE` in this case).
    NotLoaded,
    /// Caller supplied an invalid argument (C `TW_ERROR_INVALID_ARGUMENT`
    /// / `TW_ERROR_NULL_POINTER`).
    InvalidArgument(String),
    /// Underlying filesystem failure (C `TW_ERROR_IO_ERROR`).
    Io(std::io::Error),
    /// Cryptographic failure (C `TW_ERROR_CRYPTO_ERROR`): key
    /// derivation failed, or the file could not be decrypted (wrong
    /// passphrase or corrupted file), or a key conversion failed.
    Crypto(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::NotLoaded => write!(f, "no keypair loaded"),
            Error::InvalidArgument(m) => write!(f, "invalid argument: {m}"),
            Error::Io(e) => write!(f, "io error: {e}"),
            Error::Crypto(m) => write!(f, "crypto error: {m}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}

/// Keystore result alias.
pub type Result<T> = std::result::Result<T, Error>;

fn invalid(msg: &str) -> Error {
    Error::InvalidArgument(msg.to_string())
}

fn crypto(msg: &str) -> Error {
    Error::Crypto(msg.to_string())
}

/// Fill `buf` with cryptographically secure random bytes
/// (libsodium `randombytes_buf`).
pub(crate) fn fill_random(buf: &mut [u8]) -> Result<()> {
    getrandom::getrandom(buf).map_err(|e| crypto(&format!("randombytes_buf failed: {e}")))
}

// ---------------------------------------------------------------------------
// Key-storage guard: one API for every key write
// ---------------------------------------------------------------------------
//
// William's rule (Dec 11, 2026): keys are only ever written to files
// covered by `.gitignore` — never put keys in the source tree. This
// follows the history-rewrite incident (`state/keys/*.key` was
// committed in the prototype era and the history had to be rewritten).
// Every key write in this crate goes through [`write_key_bytes`],
// which refuses loudly (log + error, never silent) any path whose
// canonical form lies outside the canonical designated key
// directory or the canonical system temp directory (the only place
// tests/fixtures may write keys), and refuses a designated
// directory that itself resolves inside the git-tracked tree
// without gitignore coverage.

/// Environment variable that overrides the designated key directory.
pub const KEYS_DIR_ENV: &str = "TINYWEB_KEYS_DIR";

/// The designated key directory: `TINYWEB_KEYS_DIR` when set,
/// otherwise `state/keys`. The default is covered by `.gitignore`
/// (`state/keys/` plus `*.key`), so keys written there are ignored
/// by construction, not by discipline.
pub fn designated_keys_dir() -> PathBuf {
    match std::env::var(KEYS_DIR_ENV) {
        Ok(v) if !v.trim().is_empty() => PathBuf::from(v),
        _ => PathBuf::from("state/keys"),
    }
}

/// Canonical form of `path` with symlinks resolved for the part
/// that already exists: the deepest existing ancestor is
/// canonicalized and the not-yet-existing tail is re-appended, so a
/// file that will be created inside an existing symlinked directory
/// is judged by where it will really land. Falls back to the
/// lexically normalized absolute form when nothing can be
/// canonicalized. This is still a check-then-write policy check,
/// not a race-proof filesystem jail.
fn canonical_lenient(path: &Path) -> PathBuf {
    let absolute = normalized_absolute(path);
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let mut cursor = absolute.clone();
    loop {
        if std::fs::symlink_metadata(&cursor).is_ok() {
            match std::fs::canonicalize(&cursor) {
                Ok(mut canon) => {
                    for part in tail.iter().rev() {
                        canon.push(part);
                    }
                    return canon;
                }
                Err(_) => return absolute,
            }
        }
        match (cursor.file_name(), cursor.parent()) {
            (Some(name), Some(parent)) => {
                tail.push(name.to_os_string());
                cursor = parent.to_path_buf();
            }
            _ => return absolute,
        }
    }
}

/// Lexically normalized absolute form of `path`: relative paths are
/// resolved against the current directory, and `.` / `..` components
/// are folded without touching the filesystem (the file need not
/// exist yet).
fn normalized_absolute(path: &Path) -> PathBuf {
    use std::path::Component;
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("/"))
            .join(path)
    };
    let mut out = PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn is_within(path: &Path, dir: &Path) -> bool {
    let mut path_components = path.components();
    for dir_component in dir.components() {
        match path_components.next() {
            Some(c) if c == dir_component => {}
            _ => return false,
        }
    }
    true
}

/// Git worktree top level containing `anchor`, or `None` when the
/// path is not inside a git worktree or `git` cannot be run. Key
/// writes happen at startup on machines that may have no checkout
/// at all, so an undetectable worktree means "not tracked
/// territory" here; the refusal below only fires on positive
/// evidence that the directory is tracked and not ignored.
fn git_toplevel(anchor: &Path) -> Option<PathBuf> {
    let mut dir = normalized_absolute(anchor);
    while std::fs::symlink_metadata(&dir).is_err() {
        if !dir.pop() {
            return None;
        }
    }
    let output = std::process::Command::new("git")
        .arg("-C")
        .arg(&dir)
        .args(["rev-parse", "--show-toplevel"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?;
    let top = text.trim();
    if top.is_empty() {
        return None;
    }
    Some(canonical_lenient(Path::new(top)))
}

/// Whether `probe_rel` (relative to the worktree top level) is
/// git-ignored, via `git check-ignore`. `None` when git gives no
/// usable answer.
fn git_path_ignored(toplevel: &Path, probe_rel: &Path) -> Option<bool> {
    let status = std::process::Command::new("git")
        .arg("-C")
        .arg(toplevel)
        .arg("check-ignore")
        .arg("-q")
        .arg("--")
        .arg(probe_rel)
        .status()
        .ok()?;
    match status.code() {
        Some(0) => Some(true),
        Some(1) => Some(false),
        _ => None,
    }
}

/// Validate one candidate key directory: refuse when its canonical
/// form resolves inside a git worktree without being git-ignored,
/// because keys written there would sit in tracked territory. The
/// ignore probe uses a `.pem` filename on purpose: the long-standing
/// `*.key` rule matches key files in any directory, so probing with
/// a `.key` name would call even a source directory "ignored"; a
/// directory only counts as safe when key material of any kind,
/// including the TLS `.pem` files, is ignored inside it.
fn validate_keys_dir(dir: &Path) -> Result<()> {
    let canonical = canonical_lenient(dir);
    let Some(toplevel) = git_toplevel(&canonical) else {
        return Ok(());
    };
    if !is_within(&canonical, &toplevel) {
        return Ok(());
    }
    let relative = canonical.strip_prefix(&toplevel).unwrap_or(Path::new(""));
    let probe = relative.join("keystore-guard-probe.pem");
    match git_path_ignored(&toplevel, &probe) {
        Some(true) => Ok(()),
        Some(false) => {
            eprintln!(
                "keystore: REFUSED designated key directory inside the \
                 git-tracked tree without gitignore coverage: dir={} \
                 canonical={} worktree={} (point {} at a git-ignored \
                 directory such as state/keys, or outside the worktree)",
                dir.display(),
                canonical.display(),
                toplevel.display(),
                KEYS_DIR_ENV
            );
            Err(invalid(&format!(
                "refused designated key directory inside git-tracked tree \
                 without gitignore coverage: {} (canonical: {}; worktree: {})",
                dir.display(),
                canonical.display(),
                toplevel.display()
            )))
        }
        None => {
            eprintln!(
                "keystore: REFUSED designated key directory whose \
                 gitignore coverage could not be verified: dir={} \
                 canonical={} worktree={}",
                dir.display(),
                canonical.display(),
                toplevel.display()
            );
            Err(invalid(&format!(
                "refused designated key directory with unverifiable \
                 gitignore coverage: {} (canonical: {}; worktree: {})",
                dir.display(),
                canonical.display(),
                toplevel.display()
            )))
        }
    }
}

/// Validate the configured designated key directory
/// ([`designated_keys_dir`]): canonicalize it and refuse when it
/// resolves inside the git-tracked tree without gitignore coverage.
/// Callers that must not run with a repointed key directory call
/// this at startup; the write guard calls it as well, so a bad
/// setting is refused even without a startup check.
pub fn validate_designated_keys_dir() -> Result<()> {
    validate_keys_dir(&designated_keys_dir())
}

/// Why `path` may not hold key material, or `None` when it may.
/// A target is judged against the root it lexically claims: the
/// canonical (symlink-resolved) target must stay inside the
/// canonical form of that same root, so a symlink planted inside
/// the designated directory (or the temp directory) cannot carry a
/// write into the tracked tree or anywhere else outside the root.
fn key_write_refusal(path: &Path) -> Option<String> {
    let target = normalized_absolute(path);
    let designated = designated_keys_dir();
    let designated_lexical = normalized_absolute(&designated);
    if is_within(&target, &designated_lexical) {
        if let Err(e) = validate_keys_dir(&designated) {
            return Some(e.to_string());
        }
        let canonical_target = canonical_lenient(path);
        let canonical_designated = canonical_lenient(&designated);
        if !is_within(&canonical_target, &canonical_designated) {
            return Some(format!(
                "refused key write whose canonical path escapes the \
                 designated key directory: path={} canonical={} \
                 designated={} canonical_designated={}",
                path.display(),
                canonical_target.display(),
                designated.display(),
                canonical_designated.display()
            ));
        }
        return None;
    }
    let temp_lexical = normalized_absolute(&std::env::temp_dir());
    if is_within(&target, &temp_lexical) {
        let canonical_target = canonical_lenient(path);
        let canonical_temp = canonical_lenient(&std::env::temp_dir());
        if !is_within(&canonical_target, &canonical_temp) {
            return Some(format!(
                "refused key write whose canonical path escapes the \
                 temp directory: path={} canonical={} temp={}",
                path.display(),
                canonical_target.display(),
                canonical_temp.display()
            ));
        }
        return None;
    }
    Some(format!(
        "refused key write outside designated key directory: {} \
         (designated: {}; temp dir is allowed for tests)",
        path.display(),
        designated.display()
    ))
}

/// True when `path` may hold key material: canonically inside the
/// designated key directory ([`designated_keys_dir`], itself
/// validated against the tracked tree) or canonically inside the
/// system temp directory (`std::env::temp_dir()`, where tests
/// write keys).
pub fn key_write_path_allowed(path: &Path) -> bool {
    key_write_refusal(path).is_none()
}

/// Refuse `path` as a key-file target when the guard does not allow
/// it. Refusal is loud by construction: a log line is printed and
/// an error is returned; the write never happens silently.
pub fn check_key_write_path(path: &Path) -> Result<()> {
    match key_write_refusal(path) {
        None => Ok(()),
        Some(reason) => {
            eprintln!("keystore: REFUSED {reason}");
            Err(invalid(&reason))
        }
    }
}

/// The one API every key write goes through. Writes `bytes` to
/// `path` (creating parent directories) with mode `0600` on Unix,
/// after [`check_key_write_path`] has approved the target. Any
/// caller that persists key material must use this function (or an
/// API layered on it, such as [`Keystore::save_private_key`]) so
/// the guard cannot be bypassed by a stray `std::fs::write`.
pub fn write_key_bytes(path: &Path, bytes: &[u8]) -> Result<()> {
    check_key_write_path(path)?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    std::fs::write(path, bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Ed25519 -> Curve25519 conversion (libsodium
// `crypto_sign_ed25519_pk_to_curve25519` /
// `crypto_sign_ed25519_sk_to_curve25519`)
// ---------------------------------------------------------------------------

/// Convert an Ed25519 public key to an X25519 public key, exactly
/// libsodium `crypto_sign_ed25519_pk_to_curve25519`: the Edwards
/// point `(x, y)` maps to the Montgomery `u = (1 + y) / (1 - y)`.
///
/// Returns [`Error::Crypto`] for bytes that are not a valid Edwards
/// point encoding (libsodium returns `-1`), including the identity
/// encoding `y = 1`, where `1 - y` has no inverse.
pub fn ed25519_pk_to_curve25519(
    ed25519_pubkey: &[u8; SIGN_PUBKEY_SIZE],
) -> Result<[u8; PUBKEY_SIZE]> {
    let point = CompressedEdwardsY(*ed25519_pubkey)
        .decompress()
        .ok_or_else(|| crypto("invalid Ed25519 public key encoding"))?;
    // libsodium rejects small-order points (the identity, y = 1, has
    // no Montgomery image at all, since 1 - y is not invertible).
    if point.is_small_order() {
        return Err(crypto("Ed25519 public key has small order"));
    }
    Ok(point.to_montgomery().to_bytes())
}

/// Convert an Ed25519 secret key to an X25519 secret key, exactly
/// libsodium `crypto_sign_ed25519_sk_to_curve25519`: SHA-512 of the
/// first 32 bytes (the seed) of the 64-byte secret, first 32 bytes
/// of the digest, clamped (`h[0] &= 248; h[31] &= 127; h[31] |= 64`).
///
/// This operation cannot fail for a well-formed 64-byte secret, as
/// in libsodium.
pub fn ed25519_sk_to_curve25519(ed25519_secret: &[u8; SIGN_SECRET_SIZE]) -> [u8; SECRET_SIZE] {
    let digest = Sha512::digest(&ed25519_secret[..32]);
    let mut out = [0u8; SECRET_SIZE];
    out.copy_from_slice(&digest[..32]);
    out[0] &= 248;
    out[31] &= 127;
    out[31] |= 64;
    out
}

/// The Ed25519 public key embedded in a 64-byte secret key
/// (libsodium `crypto_sign_ed25519_sk_to_pk`, which copies bytes
/// 32..64 of the secret).
fn ed25519_sk_to_pk(ed25519_secret: &[u8; SIGN_SECRET_SIZE]) -> [u8; SIGN_PUBKEY_SIZE] {
    let mut pk = [0u8; SIGN_PUBKEY_SIZE];
    pk.copy_from_slice(&ed25519_secret[32..]);
    pk
}

// ---------------------------------------------------------------------------
// libsodium-compatible primitives shared with the encryption module
// ---------------------------------------------------------------------------

/// Derive a 32-byte key from `passphrase` and `salt`, exactly
/// libsodium `crypto_pwhash` with `crypto_pwhash_ALG_DEFAULT`
/// (Argon2id v1.3), `OPSLIMIT_INTERACTIVE` (2) and
/// `MEMLIMIT_INTERACTIVE` (64 MiB, i.e. 65536 KiB in `argon2` units),
/// one lane — the parameter set the C keystore derives file keys with.
pub(crate) fn crypto_pwhash_interactive(
    passphrase: &[u8],
    salt: &[u8; PWHASH_SALT_SIZE],
) -> Result<[u8; SECRETBOX_KEY_SIZE]> {
    let params = Params::new(
        (PWHASH_MEMLIMIT_INTERACTIVE / 1024) as u32,
        PWHASH_OPSLIMIT_INTERACTIVE,
        1,
        Some(SECRETBOX_KEY_SIZE),
    )
    .map_err(|e| crypto(&format!("invalid Argon2 parameters: {e}")))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = [0u8; SECRETBOX_KEY_SIZE];
    argon
        .hash_password_into(passphrase, salt, &mut out)
        .map_err(|e| crypto(&format!("crypto_pwhash failed: {e}")))?;
    Ok(out)
}

/// Encrypt with libsodium `crypto_secretbox_easy` (XSalsa20-Poly1305):
/// the output is the 16-byte Poly1305 MAC followed by the ciphertext,
/// `plaintext.len() + 16` bytes in total. Byte-identical to libsodium;
/// pinned by a known-answer test in the encryption module.
pub(crate) fn secretbox_easy(
    key: &[u8; SECRETBOX_KEY_SIZE],
    nonce: &[u8; SECRETBOX_NONCE_SIZE],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let cipher = XSalsa20Poly1305::new(crypto_secretbox::Key::from_slice(key));
    cipher
        .encrypt(crypto_secretbox::Nonce::from_slice(nonce), plaintext)
        .map_err(|_| crypto("crypto_secretbox_easy failed"))
}

/// Decrypt with libsodium `crypto_secretbox_open_easy`; `ciphertext`
/// is the MAC-prefixed output of [`secretbox_easy`]. A wrong key or
/// tampered ciphertext yields [`Error::Crypto`], as libsodium's `-1`.
pub(crate) fn secretbox_open_easy(
    key: &[u8; SECRETBOX_KEY_SIZE],
    nonce: &[u8; SECRETBOX_NONCE_SIZE],
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    let cipher = XSalsa20Poly1305::new(crypto_secretbox::Key::from_slice(key));
    cipher
        .decrypt(crypto_secretbox::Nonce::from_slice(nonce), ciphertext)
        .map_err(|_| crypto("crypto_secretbox_open_easy failed"))
}

// ---------------------------------------------------------------------------
// Keystore (C: the global keypair in `keystore.c`)
// ---------------------------------------------------------------------------

/// The node keypair: the Rust replacement for the C keystore's
/// global `sign_public_key`/`sign_secret_key`/`keypair_loaded`.
///
/// Key material is zeroized on [`Keystore::cleanup`] and on drop
/// (the C code zeroizes only in `keystore_cleanup`).
#[derive(Clone)]
pub struct Keystore {
    kind: KeyKind,
    sign_public_key: [u8; SIGN_PUBKEY_SIZE],
    sign_secret_key: [u8; SIGN_SECRET_SIZE],
    keypair_loaded: bool,
}

impl Default for Keystore {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for Keystore {
    fn drop(&mut self) {
        self.sign_secret_key.zeroize();
        self.sign_public_key.zeroize();
    }
}

impl fmt::Debug for Keystore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never print key material.
        f.debug_struct("Keystore")
            .field("keypair_loaded", &self.keypair_loaded)
            .finish_non_exhaustive()
    }
}

impl Keystore {
    /// A keystore with no keypair loaded. The kind is
    /// [`KeyKind::Node`]: this type's original job, and still
    /// the node process's key.
    pub fn new() -> Self {
        Self::with_kind(KeyKind::Node)
    }

    /// A keystore with no keypair loaded, tagged with the given
    /// identity tier (DESIGN.md §3.1). The kind is metadata
    /// only — key generation, file format, and conversions are
    /// identical for every tier.
    pub fn with_kind(kind: KeyKind) -> Self {
        Keystore {
            kind,
            sign_public_key: [0u8; SIGN_PUBKEY_SIZE],
            sign_secret_key: [0u8; SIGN_SECRET_SIZE],
            keypair_loaded: false,
        }
    }

    /// Which identity tier this keystore's keypair belongs to.
    pub fn kind(&self) -> KeyKind {
        self.kind
    }

    /// Generate a new Ed25519 keypair (C `keystore_generate_keypair`,
    /// i.e. libsodium `crypto_sign_keypair`), replacing any loaded one.
    pub fn generate_keypair(&mut self) -> Result<()> {
        let mut seed = [0u8; 32];
        fill_random(&mut seed)?;
        let signing_key = SigningKey::from_bytes(&seed);
        seed.zeroize();
        self.sign_secret_key = signing_key.to_keypair_bytes();
        self.sign_public_key = signing_key.verifying_key().to_bytes();
        self.keypair_loaded = true;
        Ok(())
    }

    /// Save the Ed25519 private key to `filename`, encrypted with
    /// `passphrase` (C `keystore_save_private_key`).
    ///
    /// File format, byte-identical to the C build so key files are
    /// interchangeable: 16-byte random salt || 24-byte random nonce
    /// || `crypto_secretbox_easy` ciphertext of the 64-byte secret
    /// key under a key derived with `crypto_pwhash` (Argon2id,
    /// interactive limits) — 120 bytes in total.
    pub fn save_private_key(&self, filename: impl AsRef<Path>, passphrase: &str) -> Result<()> {
        if !self.keypair_loaded {
            return Err(Error::NotLoaded);
        }
        let mut salt = [0u8; PWHASH_SALT_SIZE];
        let mut nonce = [0u8; SECRETBOX_NONCE_SIZE];
        fill_random(&mut salt)?;
        fill_random(&mut nonce)?;
        let mut key = crypto_pwhash_interactive(passphrase.as_bytes(), &salt)?;
        let ciphertext = secretbox_easy(&key, &nonce, &self.sign_secret_key);
        key.zeroize();
        let ciphertext = ciphertext?;

        let mut file_bytes = Vec::with_capacity(KEY_FILE_SIZE);
        file_bytes.extend_from_slice(&salt);
        file_bytes.extend_from_slice(&nonce);
        file_bytes.extend_from_slice(&ciphertext);
        debug_assert_eq!(file_bytes.len(), KEY_FILE_SIZE);
        // Guard: every key write goes through the one checked API.
        write_key_bytes(filename.as_ref(), &file_bytes)?;
        Ok(())
    }

    /// Load an Ed25519 private key from `filename`, decrypting it
    /// with `passphrase` (C `keystore_load_private_key`); see
    /// [`Keystore::save_private_key`] for the file format.
    ///
    /// Like the C code, only the first 120 bytes of the file are
    /// read; trailing bytes are ignored. On failure the previously
    /// loaded keypair (if any) is left in place — the C code
    /// decrypts directly into its global buffer, the port decrypts
    /// into a temporary and only commits on success.
    pub fn load_private_key(&mut self, filename: impl AsRef<Path>, passphrase: &str) -> Result<()> {
        let file_bytes = std::fs::read(filename.as_ref())?;
        if file_bytes.len() < KEY_FILE_SIZE {
            return Err(Error::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "key file too short",
            )));
        }
        let mut salt = [0u8; PWHASH_SALT_SIZE];
        salt.copy_from_slice(&file_bytes[..PWHASH_SALT_SIZE]);
        let mut nonce = [0u8; SECRETBOX_NONCE_SIZE];
        nonce.copy_from_slice(
            &file_bytes[PWHASH_SALT_SIZE..PWHASH_SALT_SIZE + SECRETBOX_NONCE_SIZE],
        );
        let ciphertext = &file_bytes[PWHASH_SALT_SIZE + SECRETBOX_NONCE_SIZE..KEY_FILE_SIZE];

        let mut key = crypto_pwhash_interactive(passphrase.as_bytes(), &salt)?;
        let plaintext = secretbox_open_easy(&key, &nonce, ciphertext);
        key.zeroize();
        let plaintext = plaintext.map_err(|_| {
            crypto("failed to decrypt private key (wrong passphrase or corrupted file)")
        })?;

        let mut secret = [0u8; SIGN_SECRET_SIZE];
        secret.copy_from_slice(&plaintext);
        self.sign_public_key = ed25519_sk_to_pk(&secret);
        self.sign_secret_key = secret;
        self.keypair_loaded = true;
        Ok(())
    }

    /// [`ensure_node_keypair`], on this keystore.
    fn ensure_raw_keypair(&mut self, key_path: &Path) -> Result<bool> {
        let (mut secret, created) = match std::fs::read(key_path) {
            Ok(bytes) => {
                let secret = bytes.as_slice().try_into().map_err(|_| {
                    invalid(&format!(
                        "key file has invalid size {} (expected {SIGN_SECRET_SIZE})",
                        bytes.len()
                    ))
                })?;
                (secret, false)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let mut fresh = Keystore::new();
                fresh.generate_keypair()?;
                let secret = fresh.get_private_key()?;
                write_key_bytes(key_path, &secret)?;
                (secret, true)
            }
            Err(e) => return Err(Error::Io(e)),
        };
        let loaded = self.load_raw_ed25519_keypair(&secret);
        secret.zeroize();
        loaded.map(|()| created)
    }

    /// Load a raw 64-byte Ed25519 secret key (C
    /// `keystore_load_raw_ed25519_keypair`); the public key is the
    /// upper 32 bytes of the secret, as with libsodium
    /// `crypto_sign_ed25519_sk_to_pk`.
    pub fn load_raw_ed25519_keypair(&mut self, private_key: &[u8; SIGN_SECRET_SIZE]) -> Result<()> {
        self.sign_secret_key = *private_key;
        self.sign_public_key = ed25519_sk_to_pk(private_key);
        self.keypair_loaded = true;
        Ok(())
    }

    /// Load a raw 64-byte Ed25519 secret key from
    /// `{base_keys_path}/users/{user_id}/key.bin` (C
    /// `keystore_load_user_key`). Unlike the passphrase-protected
    /// format of [`Keystore::load_private_key`], that file holds the
    /// bare 64-byte secret.
    pub fn load_user_key(&mut self, base_keys_path: impl AsRef<Path>, user_id: &str) -> Result<()> {
        if user_id.is_empty() {
            return Err(invalid("user_id is empty"));
        }
        let key_path: PathBuf = base_keys_path
            .as_ref()
            .join("users")
            .join(user_id)
            .join("key.bin");
        let bytes = std::fs::read(&key_path)?;
        if bytes.len() < SIGN_SECRET_SIZE {
            return Err(Error::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "user key file too short",
            )));
        }
        let mut secret = [0u8; SIGN_SECRET_SIZE];
        secret.copy_from_slice(&bytes[..SIGN_SECRET_SIZE]);
        self.load_raw_ed25519_keypair(&secret)
    }

    /// The Ed25519 public key (C `keystore_get_public_key`).
    pub fn get_public_key(&self) -> Result<[u8; SIGN_PUBKEY_SIZE]> {
        if !self.keypair_loaded {
            return Err(Error::NotLoaded);
        }
        Ok(self.sign_public_key)
    }

    /// The X25519 public key converted from the Ed25519 public key
    /// (C `keystore_get_encryption_public_key`).
    ///
    /// Note the C name is a misnomer in one caller: the encryption
    /// package compares `RecipientKeyWrap.recipient_pubkey` (an
    /// Ed25519 key) against this converted key. See the decryption
    /// note in the encryption module.
    pub fn get_encryption_public_key(&self) -> Result<[u8; PUBKEY_SIZE]> {
        if !self.keypair_loaded {
            return Err(Error::NotLoaded);
        }
        ed25519_pk_to_curve25519(&self.sign_public_key)
    }

    /// The raw 64-byte Ed25519 secret key (C `_keystore_get_private_key`;
    /// internal use by the signing/encryption modules).
    pub fn get_private_key(&self) -> Result<[u8; SIGN_SECRET_SIZE]> {
        if !self.keypair_loaded {
            return Err(Error::NotLoaded);
        }
        Ok(self.sign_secret_key)
    }

    /// The X25519 secret key converted from the Ed25519 secret key
    /// (C `_keystore_get_encryption_private_key`).
    pub fn get_encryption_private_key(&self) -> Result<[u8; SECRET_SIZE]> {
        if !self.keypair_loaded {
            return Err(Error::NotLoaded);
        }
        Ok(ed25519_sk_to_curve25519(&self.sign_secret_key))
    }

    /// Whether a keypair is loaded (C `keystore_is_keypair_loaded`).
    pub fn is_keypair_loaded(&self) -> bool {
        self.keypair_loaded
    }

    /// Zeroize the key material and mark the keypair unloaded
    /// (C `keystore_cleanup`, minus its mutex destruction: the
    /// keystore remains usable afterwards).
    pub fn cleanup(&mut self) {
        self.sign_secret_key.zeroize();
        self.sign_public_key.zeroize();
        self.keypair_loaded = false;
    }
}

// ---------------------------------------------------------------------------
// Reader keypair (Brief S1): the node's dedicated encryption identity
// ---------------------------------------------------------------------------

/// Filename of the reader (box encryption) private key inside the
/// node's keys directory (`state/keys/reader_private.key`), parallel
/// to the node signing key's `node_private.key`. The reader key is a
/// SEPARATE Ed25519 keypair from the node signing key: it exists so
/// other boxes/phones can seal wrapped message keys to this box via
/// [`crate::encryption::wrap_key_for_recipient`] (which converts the
/// Ed25519 pubkey to Curve25519), without ever reusing signing material.
pub const READER_KEY_FILENAME: &str = "reader_private.key";

/// Path of the reader private key file inside `keys_dir`.
pub fn reader_key_path(keys_dir: &Path) -> PathBuf {
    keys_dir.join(READER_KEY_FILENAME)
}

fn reader_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

#[cfg(unix)]
fn set_permissions_0600(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
}

#[cfg(not(unix))]
fn set_permissions_0600(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

/// Load the reader keypair from `keys_dir`, generating and persisting
/// it (mode `0600`, raw 64-byte `seed || pubkey` layout identical to
/// the node key file) when absent. The same public key is returned
/// across restarts because the file is reused. Never logs secret key
/// material; failures are logged with their reason and returned.
pub fn ensure_reader_keypair(keys_dir: &Path) -> Result<Keystore> {
    let path = reader_key_path(keys_dir);
    // Guard before touching the filesystem: when no key file exists
    // yet a write will follow, so refuse a bad target before
    // creating any directory at it. An existing file is read-only
    // here and stays unaffected.
    if !path.is_file() {
        if let Err(e) = check_key_write_path(&path) {
            eprintln!("keystore reader: {e}");
            return Err(e);
        }
    }
    if let Err(e) = std::fs::create_dir_all(keys_dir) {
        eprintln!(
            "keystore reader: failed to create keys directory {}: {e}",
            keys_dir.display()
        );
        return Err(Error::Io(e));
    }
    if path.is_file() {
        let bytes = match std::fs::read(&path) {
            Ok(b) => b,
            Err(e) => {
                eprintln!(
                    "keystore reader: failed to read reader key file {}: {e}",
                    path.display()
                );
                return Err(Error::Io(e));
            }
        };
        if bytes.len() != SIGN_SECRET_SIZE {
            eprintln!(
                "keystore reader: rejected reader key file {}: invalid size {} (expected {})",
                path.display(),
                bytes.len(),
                SIGN_SECRET_SIZE
            );
            return Err(invalid(&format!(
                "reader key file has invalid size {} (expected {SIGN_SECRET_SIZE})",
                bytes.len()
            )));
        }
        let mut secret = [0u8; SIGN_SECRET_SIZE];
        secret.copy_from_slice(&bytes);
        let mut keystore = Keystore::new();
        if let Err(e) = keystore.load_raw_ed25519_keypair(&secret) {
            eprintln!("keystore reader: failed to load reader keypair: {e}");
            secret.zeroize();
            return Err(e);
        }
        secret.zeroize();
        if let Err(e) = set_permissions_0600(&path) {
            eprintln!(
                "keystore reader: failed to set 0600 on reader key file {}: {e}",
                path.display()
            );
        }
        return Ok(keystore);
    }
    // Absent: generate a fresh keypair and persist it 0600.
    let mut keystore = Keystore::new();
    if let Err(e) = keystore.generate_keypair() {
        eprintln!("keystore reader: failed to generate reader keypair: {e}");
        return Err(e);
    }
    let mut secret = match keystore.get_private_key() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("keystore reader: failed to read generated reader keypair: {e}");
            return Err(e);
        }
    };
    // Guard: refuse (loudly) any reader-key write outside the
    // designated key directory before touching the filesystem.
    if let Err(e) = check_key_write_path(&path) {
        eprintln!("keystore reader: {e}");
        return Err(e);
    }
    let write_result = (|| -> std::io::Result<()> {
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)?;
        file.write_all(&secret)?;
        file.sync_all()?;
        set_permissions_0600(&path)?;
        Ok(())
    })();
    secret.zeroize();
    if let Err(e) = write_result {
        eprintln!(
            "keystore reader: failed to persist reader key file {}: {e}",
            path.display()
        );
        return Err(Error::Io(e));
    }
    if let Ok(pubkey) = keystore.get_public_key() {
        println!(
            "Generated reader keypair (reader_pubkey={}) persisted to {}",
            reader_hex(&pubkey),
            path.display()
        );
    }
    Ok(keystore)
}

// ---------------------------------------------------------------------------
// Member keystore (DESIGN.md §3.1): a member key plus its device keys
// ---------------------------------------------------------------------------

/// Filename of the member key inside a [`MemberKeystore`]
/// directory.
pub const MEMBER_KEY_FILE: &str = "member.key";
/// Subdirectory of a [`MemberKeystore`] directory holding the
/// device key files, one `<label>.key` per device.
pub const DEVICE_KEYS_DIR: &str = "devices";
/// Maximum length of a device label. Labels double as filenames
/// (see [`MemberKeystore::save`]), so they are restricted to
/// `[A-Za-z0-9._-]` by [`MemberKeystore::add_device_key`].
pub const MAX_DEVICE_LABEL_LEN: usize = 64;

/// One device key held by a [`MemberKeystore`]: the label the
/// member gave the device and its public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceKeyInfo {
    /// The device label (unique within the member keystore).
    pub label: String,
    /// The device's Ed25519 public key.
    pub public_key: [u8; SIGN_PUBKEY_SIZE],
}

struct DeviceKey {
    label: String,
    public_key: [u8; SIGN_PUBKEY_SIZE],
    keystore: Keystore,
}

/// A member's keys (DESIGN.md §3.1): the member keypair plus one
/// device keypair per phone/laptop the member uses.
///
/// The member key is the person's identity; it is created once
/// and (per the enrollment design) rooted on their first device.
/// Device keys are cheap and revocable: losing a phone means
/// revoking that device key (the `identity` module's
/// certificates/revocations, recorded in the store's `devices`
/// table), never changing who the member is.
///
/// On disk the keystore is a directory: `member.key` plus
/// `devices/<label>.key`, every file the same 120-byte
/// passphrase-encrypted format as [`Keystore::save_private_key`],
/// all under one passphrase.
pub struct MemberKeystore {
    member: Keystore,
    devices: Vec<DeviceKey>,
}

impl Default for MemberKeystore {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for MemberKeystore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never print key material.
        f.debug_struct("MemberKeystore")
            .field("member_loaded", &self.member.is_keypair_loaded())
            .field(
                "device_labels",
                &self.devices.iter().map(|d| &d.label).collect::<Vec<_>>(),
            )
            .finish_non_exhaustive()
    }
}

impl MemberKeystore {
    /// An empty member keystore: no member key, no device keys.
    pub fn new() -> Self {
        MemberKeystore {
            member: Keystore::with_kind(KeyKind::Member),
            devices: Vec::new(),
        }
    }

    /// Generate the member keypair, replacing any current one.
    /// Replacing the member key orphans every certificate it
    /// previously signed (they verify against the old key), so
    /// this is a setup/recovery operation, not a routine one.
    pub fn generate_member_key(&mut self) -> Result<()> {
        self.member.generate_keypair()
    }

    /// The member keypair's keystore (kind [`KeyKind::Member`]),
    /// e.g. for the `identity` module to sign device
    /// certificates with.
    pub fn member_keystore(&self) -> &Keystore {
        &self.member
    }

    /// The member's Ed25519 public key — their identity across
    /// every feature.
    pub fn member_public_key(&self) -> Result<[u8; SIGN_PUBKEY_SIZE]> {
        self.member.get_public_key()
    }

    /// Generate a new device keypair under `label` and return
    /// its public key. Labels are unique per member and double
    /// as filenames on save, so they must be 1–64 characters of
    /// `[A-Za-z0-9._-]` (and not `.` or `..`).
    pub fn add_device_key(&mut self, label: &str) -> Result<[u8; SIGN_PUBKEY_SIZE]> {
        validate_device_label(label)?;
        if self.devices.iter().any(|d| d.label == label) {
            return Err(invalid("device label already in use"));
        }
        let mut keystore = Keystore::with_kind(KeyKind::Device);
        keystore.generate_keypair()?;
        let public_key = keystore.get_public_key()?;
        self.devices.push(DeviceKey {
            label: label.to_string(),
            public_key,
            keystore,
        });
        Ok(public_key)
    }

    /// All device keys, in the order they were added (or, after
    /// a load, in filename order).
    pub fn device_keys(&self) -> Vec<DeviceKeyInfo> {
        self.devices
            .iter()
            .map(|d| DeviceKeyInfo {
                label: d.label.clone(),
                public_key: d.public_key,
            })
            .collect()
    }

    /// The public key of the device labelled `label`, if any.
    pub fn device_public_key(&self, label: &str) -> Option<[u8; SIGN_PUBKEY_SIZE]> {
        self.devices
            .iter()
            .find(|d| d.label == label)
            .map(|d| d.public_key)
    }

    /// The keystore of the device labelled `label`, if any
    /// (kind [`KeyKind::Device`]).
    pub fn device_keystore(&self, label: &str) -> Option<&Keystore> {
        self.devices
            .iter()
            .find(|d| d.label == label)
            .map(|d| &d.keystore)
    }

    /// Save the member key and every device key under `dir`,
    /// each passphrase-encrypted in the standard key-file
    /// format: `dir/member.key` and `dir/devices/<label>.key`.
    /// The member key must be loaded.
    pub fn save(&self, dir: impl AsRef<Path>, passphrase: &str) -> Result<()> {
        if !self.member.is_keypair_loaded() {
            return Err(Error::NotLoaded);
        }
        let dir = dir.as_ref();
        // Guard: check before creating directories so a refused
        // target leaves nothing behind.
        check_key_write_path(&dir.join(MEMBER_KEY_FILE))?;
        std::fs::create_dir_all(dir)?;
        self.member
            .save_private_key(dir.join(MEMBER_KEY_FILE), passphrase)?;
        if !self.devices.is_empty() {
            let devices_dir = dir.join(DEVICE_KEYS_DIR);
            std::fs::create_dir_all(&devices_dir)?;
            for device in &self.devices {
                device
                    .keystore
                    .save_private_key(devices_dir.join(format!("{}.key", device.label)), passphrase)?;
            }
        }
        Ok(())
    }

    /// Load a member keystore saved by [`MemberKeystore::save`].
    /// Device files are read in filename order; a file whose
    /// stem is not a valid device label fails the whole load,
    /// as does any file that does not decrypt under
    /// `passphrase`.
    pub fn load(dir: impl AsRef<Path>, passphrase: &str) -> Result<Self> {
        let dir = dir.as_ref();
        let mut member = Keystore::with_kind(KeyKind::Member);
        member.load_private_key(dir.join(MEMBER_KEY_FILE), passphrase)?;
        let mut loaded = MemberKeystore {
            member,
            devices: Vec::new(),
        };
        let devices_dir = dir.join(DEVICE_KEYS_DIR);
        if devices_dir.is_dir() {
            let mut paths: Vec<PathBuf> = Vec::new();
            for entry in std::fs::read_dir(&devices_dir)? {
                let path = entry?.path();
                if path.extension().is_some_and(|e| e == "key") {
                    paths.push(path);
                }
            }
            paths.sort();
            for path in paths {
                let label = path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or_default()
                    .to_string();
                validate_device_label(&label)?;
                let mut keystore = Keystore::with_kind(KeyKind::Device);
                keystore.load_private_key(&path, passphrase)?;
                let public_key = keystore.get_public_key()?;
                loaded.devices.push(DeviceKey {
                    label,
                    public_key,
                    keystore,
                });
            }
        }
        Ok(loaded)
    }
}

/// Device labels double as filenames in
/// [`MemberKeystore::save`], so they are kept to a conservative
/// alphabet: 1–[`MAX_DEVICE_LABEL_LEN`] characters of
/// `[A-Za-z0-9._-]`, and never `.` or `..`.
pub(crate) fn validate_device_label(label: &str) -> Result<()> {
    let ok = !label.is_empty()
        && label.len() <= MAX_DEVICE_LABEL_LEN
        && label != "."
        && label != ".."
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if ok {
        Ok(())
    } else {
        Err(invalid(
            "device label must be 1-64 characters of [A-Za-z0-9._-] and not . or ..",
        ))
    }
}

// ---------------------------------------------------------------------------
// Module-level singleton (the C global keystore)
// ---------------------------------------------------------------------------

/// The module-level keystore singleton, replacing the C globals in
/// `keystore.c`. Prefer an owned [`Keystore`] in new code; this
/// exists so call sites shaped like the C code (which has no
/// keystore handle) keep working.
pub static GLOBAL_KEYSTORE: OnceLock<Mutex<Keystore>> = OnceLock::new();

fn global_keystore() -> &'static Mutex<Keystore> {
    GLOBAL_KEYSTORE.get_or_init(|| Mutex::new(Keystore::new()))
}

/// Lock the module-level keystore (see [`GLOBAL_KEYSTORE`]).
pub fn global_keystore_lock() -> MutexGuard<'static, Keystore> {
    global_keystore()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Initialize the keystore (C `keystore_init`, which calls
/// `sodium_init`). The pure-Rust primitives need no global
/// initialization, so this succeeds unconditionally; it exists for
/// call-site parity with the C code.
pub fn keystore_init() -> Result<()> {
    let _ = global_keystore();
    Ok(())
}

/// C `keystore_generate_keypair`, on the module-level keystore.
pub fn keystore_generate_keypair() -> Result<()> {
    global_keystore_lock().generate_keypair()
}

/// C `keystore_save_private_key`, on the module-level keystore.
pub fn keystore_save_private_key(filename: impl AsRef<Path>, passphrase: &str) -> Result<()> {
    global_keystore_lock().save_private_key(filename, passphrase)
}

/// C `keystore_load_private_key`, on the module-level keystore.
pub fn keystore_load_private_key(filename: impl AsRef<Path>, passphrase: &str) -> Result<()> {
    global_keystore_lock().load_private_key(filename, passphrase)
}

/// C `keystore_load_raw_ed25519_keypair`, on the module-level keystore.
pub fn keystore_load_raw_ed25519_keypair(private_key: &[u8; SIGN_SECRET_SIZE]) -> Result<()> {
    global_keystore_lock().load_raw_ed25519_keypair(private_key)
}

/// C `keystore_load_user_key`, on the module-level keystore.
pub fn keystore_load_user_key(base_keys_path: impl AsRef<Path>, user_id: &str) -> Result<()> {
    global_keystore_lock().load_user_key(base_keys_path, user_id)
}

/// Load this box's own signing identity into the process keystore,
/// creating it (0600) on first start. Returns whether it was created.
/// Only a missing file is ever written: one that cannot be read, or is
/// damaged, is an error, because a new identity would cut the box off
/// from every box it is paired with.
pub fn ensure_node_keypair(key_path: &Path) -> Result<bool> {
    global_keystore_lock().ensure_raw_keypair(key_path)
}

/// C `keystore_get_public_key`, on the module-level keystore.
pub fn keystore_get_public_key() -> Result<[u8; SIGN_PUBKEY_SIZE]> {
    global_keystore_lock().get_public_key()
}

/// C `keystore_get_encryption_public_key`, on the module-level keystore.
pub fn keystore_get_encryption_public_key() -> Result<[u8; PUBKEY_SIZE]> {
    global_keystore_lock().get_encryption_public_key()
}

/// C `_keystore_get_private_key`, on the module-level keystore.
pub fn keystore_get_private_key() -> Result<[u8; SIGN_SECRET_SIZE]> {
    global_keystore_lock().get_private_key()
}

/// C `keystore_is_keypair_loaded`, on the module-level keystore.
pub fn keystore_is_keypair_loaded() -> bool {
    global_keystore_lock().is_keypair_loaded()
}

/// C `keystore_cleanup`, on the module-level keystore.
pub fn keystore_cleanup() {
    global_keystore_lock().cleanup()
}

#[cfg(test)]
mod tests {
    use super::*;
    use curve25519_dalek::MontgomeryPoint;

    fn hex_bytes(hex: &str) -> Vec<u8> {
        assert_eq!(hex.len() % 2, 0);
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex digit"))
            .collect()
    }

    fn hex_array<const N: usize>(hex: &str) -> [u8; N] {
        let v = hex_bytes(hex);
        <[u8; N]>::try_from(v.as_slice()).expect("vector length")
    }

    fn temp_path(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "tinyweb-keystore-test-{}-{tag}.bin",
            std::process::id()
        ))
    }

    /// libsodium `crypto_sign_seed_keypair` with seed `00 01 .. 1f`.
    const SIGN1_PK: &str = "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8";
    const SIGN1_SK: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8";
    /// libsodium `crypto_sign_seed_keypair` with seed `42` repeated.
    const SIGN2_PK: &str = "2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12";
    const SIGN2_SK: &str = "42424242424242424242424242424242424242424242424242424242424242422152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12";

    #[test]
    fn ed25519_to_curve25519_conversion_kats() {
        // libsodium crypto_sign_ed25519_pk_to_curve25519 /
        // crypto_sign_ed25519_sk_to_curve25519 outputs.
        let pk1: [u8; 32] = hex_array(SIGN1_PK);
        let sk1: [u8; 64] = hex_array(SIGN1_SK);
        assert_eq!(
            ed25519_pk_to_curve25519(&pk1).expect("pk conversion"),
            hex_array::<32>("4701d08488451f545a409fb58ae3e58581ca40ac3f7f114698cd71deac73ca01")
        );
        assert_eq!(
            ed25519_sk_to_curve25519(&sk1),
            hex_array::<32>("3894eea49c580aef816935762be049559d6d1440dede12e6a125f1841fff8e6f")
        );

        let pk2: [u8; 32] = hex_array(SIGN2_PK);
        let sk2: [u8; 64] = hex_array(SIGN2_SK);
        assert_eq!(
            ed25519_pk_to_curve25519(&pk2).expect("pk conversion"),
            hex_array::<32>("cc4f2cdb695dd766f34118eb67b98652fed1d8bc49c330b119bbfa8a64989378")
        );
        assert_eq!(
            ed25519_sk_to_curve25519(&sk2),
            hex_array::<32>("90e7595fc89e52fdfddce9c6a43d74dbf6047025ee0462d2d172e8b6a2841d6e")
        );

        // The converted pair must agree as an X25519 keypair.
        for (pk, sk) in [(pk1, sk1), (pk2, sk2)] {
            let curve_pk = ed25519_pk_to_curve25519(&pk).expect("pk conversion");
            let curve_sk = ed25519_sk_to_curve25519(&sk);
            assert_eq!(
                MontgomeryPoint::mul_base_clamped(curve_sk).to_bytes(),
                curve_pk
            );
        }

        // The identity encoding has no Montgomery image.
        let mut identity = [0u8; 32];
        identity[0] = 1;
        assert!(ed25519_pk_to_curve25519(&identity).is_err());
    }

    #[test]
    fn crypto_pwhash_interactive_kat() {
        // libsodium crypto_pwhash(32, pw, salt, OPSLIMIT_INTERACTIVE,
        // MEMLIMIT_INTERACTIVE, ALG_ARGON2ID13) outputs.
        let salt: [u8; 16] = hex_array("000102030405060708090a0b0c0d0e0f");
        assert_eq!(
            crypto_pwhash_interactive(b"correct horse battery staple", &salt)
                .expect("pwhash"),
            hex_array::<32>("c05ce4c4dd7e0e45ee6011cc59d068ade47df1b01fc0cf9cd4678bdf68a5b7b0")
        );
        assert_eq!(
            crypto_pwhash_interactive(b"hunter2", &[0xFFu8; 16]).expect("pwhash"),
            hex_array::<32>("adb24cc7f10145d7148b022f5bfdbc27cb413c35c3f3cbb549f74ad0042e545f")
        );
    }

    #[test]
    fn generate_accessors_and_cleanup() {
        let mut ks = Keystore::new();
        assert!(!ks.is_keypair_loaded());
        assert!(matches!(ks.get_public_key(), Err(Error::NotLoaded)));
        assert!(matches!(
            ks.get_encryption_private_key(),
            Err(Error::NotLoaded)
        ));

        ks.generate_keypair().expect("generate");
        assert!(ks.is_keypair_loaded());
        let pk = ks.get_public_key().expect("public key");
        let secret = ks.get_private_key().expect("private key");
        // libsodium secret layout: seed || public key.
        assert_eq!(&secret[32..], &pk[..]);
        assert_eq!(
            ks.get_encryption_public_key().expect("encryption pk"),
            ed25519_pk_to_curve25519(&pk).expect("conversion")
        );
        let enc_sk = ks.get_encryption_private_key().expect("encryption sk");
        assert_eq!(enc_sk, ed25519_sk_to_curve25519(&secret));
        assert_eq!(
            MontgomeryPoint::mul_base_clamped(enc_sk).to_bytes(),
            ks.get_encryption_public_key().expect("encryption pk")
        );

        // A second generation replaces the keypair.
        ks.generate_keypair().expect("regenerate");
        assert!(ks.is_keypair_loaded());

        ks.cleanup();
        assert!(!ks.is_keypair_loaded());
        assert!(matches!(ks.get_public_key(), Err(Error::NotLoaded)));
        // Cleanup leaves the keystore reusable (unlike the C mutex).
        ks.generate_keypair().expect("generate after cleanup");
        assert!(ks.is_keypair_loaded());
    }

    #[test]
    fn load_raw_ed25519_keypair_kat() {
        let mut ks = Keystore::new();
        let sk: [u8; 64] = hex_array(SIGN2_SK);
        ks.load_raw_ed25519_keypair(&sk).expect("load raw");
        assert!(ks.is_keypair_loaded());
        assert_eq!(ks.get_public_key().expect("pk"), hex_array::<32>(SIGN2_PK));
        assert_eq!(ks.get_private_key().expect("sk"), sk);
        assert_eq!(
            ks.get_encryption_public_key().expect("enc pk"),
            hex_array::<32>("cc4f2cdb695dd766f34118eb67b98652fed1d8bc49c330b119bbfa8a64989378")
        );
        assert_eq!(
            ks.get_encryption_private_key().expect("enc sk"),
            hex_array::<32>("90e7595fc89e52fdfddce9c6a43d74dbf6047025ee0462d2d172e8b6a2841d6e")
        );
    }

    #[test]
    fn save_load_round_trip_and_wrong_passphrase() {
        let path = temp_path("roundtrip");
        let mut ks = Keystore::new();
        // Saving with nothing loaded fails, as in C.
        assert!(matches!(
            ks.save_private_key(&path, "pw"),
            Err(Error::NotLoaded)
        ));
        ks.generate_keypair().expect("generate");
        let pk = ks.get_public_key().expect("pk");
        let secret = ks.get_private_key().expect("sk");
        ks.save_private_key(&path, "s3cret passphrase")
            .expect("save");

        let file_bytes = std::fs::read(&path).expect("read key file");
        assert_eq!(file_bytes.len(), KEY_FILE_SIZE);
        assert_eq!(KEY_FILE_SIZE, 120);
        // The layout is salt || nonce || ciphertext: decrypting the
        // tail with the interactive-KDF key (both primitives are
        // KAT-anchored) must recover the secret, which pins the
        // offsets a C reader would use.
        let mut salt = [0u8; PWHASH_SALT_SIZE];
        salt.copy_from_slice(&file_bytes[..16]);
        let mut nonce = [0u8; SECRETBOX_NONCE_SIZE];
        nonce.copy_from_slice(&file_bytes[16..40]);
        let key = crypto_pwhash_interactive(b"s3cret passphrase", &salt).expect("kdf");
        let opened = secretbox_open_easy(&key, &nonce, &file_bytes[40..]).expect("open");
        assert_eq!(opened, secret.to_vec());

        let mut loaded = Keystore::new();
        // Wrong passphrase fails and loads nothing.
        assert!(loaded
            .load_private_key(&path, "wrong passphrase")
            .is_err());
        assert!(!loaded.is_keypair_loaded());
        loaded
            .load_private_key(&path, "s3cret passphrase")
            .expect("load");
        assert_eq!(loaded.get_public_key().expect("pk"), pk);
        assert_eq!(loaded.get_private_key().expect("sk"), secret);

        // A failed load keeps the previously loaded keypair.
        assert!(loaded.load_private_key(&path, "wrong again").is_err());
        assert_eq!(loaded.get_public_key().expect("pk"), pk);

        // Missing and short files fail.
        assert!(Keystore::new()
            .load_private_key(temp_path("does-not-exist"), "pw")
            .is_err());
        let short_path = temp_path("short");
        std::fs::write(&short_path, [0u8; 42]).expect("write short");
        assert!(Keystore::new().load_private_key(&short_path, "pw").is_err());
        let _ = std::fs::remove_file(&short_path);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn c_format_key_file_fixture_loads() {
        // A 120-byte key file produced byte-for-byte by libsodium
        // (salt 00..0f, nonce 00..17, crypto_pwhash interactive
        // Argon2id key for "fixture-passphrase", crypto_secretbox_easy
        // of the SIGN1 secret key above).
        let fixture = hex_bytes(
            "000102030405060708090a0b0c0d0e0f\
             000102030405060708090a0b0c0d0e0f1011121314151617\
             2cf0808253d0943d2dc76dd426231a56216dbff37e20be4936f3a3d5203520bc\
             2b2ac1deb4187d9d4b8560ea513d29cb9351b030953b86e1551a1588c21cd85e\
             556d768177f6bd790e93b0072efc04a4",
        );
        assert_eq!(fixture.len(), KEY_FILE_SIZE);
        let path = temp_path("c-fixture");
        std::fs::write(&path, &fixture).expect("write fixture");

        let mut ks = Keystore::new();
        ks.load_private_key(&path, "fixture-passphrase")
            .expect("load C fixture");
        assert_eq!(ks.get_public_key().expect("pk"), hex_array::<32>(SIGN1_PK));
        assert_eq!(ks.get_private_key().expect("sk"), hex_array::<64>(SIGN1_SK));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn load_user_key_reads_raw_secret_file() {
        let base = std::env::temp_dir().join(format!(
            "tinyweb-keystore-test-{}-userkey",
            std::process::id()
        ));
        let dir = base.join("users").join("alice");
        std::fs::create_dir_all(&dir).expect("mkdir");
        std::fs::write(dir.join("key.bin"), hex_array::<64>(SIGN2_SK)).expect("write");

        let mut ks = Keystore::new();
        ks.load_user_key(&base, "alice").expect("load user key");
        assert_eq!(ks.get_public_key().expect("pk"), hex_array::<32>(SIGN2_PK));
        assert!(Keystore::new().load_user_key(&base, "mallory").is_err());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn key_kinds_are_tagged() {
        assert_eq!(Keystore::new().kind(), KeyKind::Node);
        let mut member = MemberKeystore::new();
        assert_eq!(member.member_keystore().kind(), KeyKind::Member);
        assert!(matches!(
            member.member_public_key(),
            Err(Error::NotLoaded)
        ));
        member.generate_member_key().expect("member key");
        member.add_device_key("phone").expect("device key");
        assert_eq!(
            member.device_keystore("phone").expect("device").kind(),
            KeyKind::Device
        );
    }

    #[test]
    fn member_keystore_holds_member_plus_two_devices() {
        let mut member = MemberKeystore::new();
        member.generate_member_key().expect("member key");
        let phone = member.add_device_key("phone").expect("phone");
        let laptop = member.add_device_key("laptop").expect("laptop");
        assert_ne!(phone, laptop);
        assert_ne!(phone, member.member_public_key().expect("member pk"));

        let listed = member.device_keys();
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0].label, "phone");
        assert_eq!(listed[0].public_key, phone);
        assert_eq!(listed[1].label, "laptop");
        assert_eq!(member.device_public_key("laptop"), Some(laptop));
        assert_eq!(member.device_public_key("tablet"), None);

        // Duplicate and unsafe labels are refused.
        assert!(matches!(
            member.add_device_key("phone"),
            Err(Error::InvalidArgument(_))
        ));
        for bad in ["", ".", "..", "a/b", "a b", "ünïcode", &"x".repeat(65)] {
            assert!(
                matches!(member.add_device_key(bad), Err(Error::InvalidArgument(_))),
                "label {bad:?} must be rejected"
            );
        }
        assert_eq!(member.device_keys().len(), 2);
    }

    #[test]
    fn member_keystore_save_load_round_trip() {
        let dir = std::env::temp_dir().join(format!(
            "tinyweb-keystore-test-{}-memberks",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);

        let mut member = MemberKeystore::new();
        // Saving before a member key exists fails.
        assert!(matches!(
            member.save(&dir, "pw"),
            Err(Error::NotLoaded)
        ));
        member.generate_member_key().expect("member key");
        let member_pk = member.member_public_key().expect("member pk");
        let member_secret = member
            .member_keystore()
            .get_private_key()
            .expect("member secret");
        let phone = member.add_device_key("phone").expect("phone");
        let laptop = member.add_device_key("laptop").expect("laptop");
        member.save(&dir, "correct horse").expect("save");

        // The on-disk layout is one standard-format key file
        // per key.
        assert_eq!(
            std::fs::read(dir.join(MEMBER_KEY_FILE)).expect("member file").len(),
            KEY_FILE_SIZE
        );
        assert_eq!(
            std::fs::read(dir.join(DEVICE_KEYS_DIR).join("phone.key"))
                .expect("phone file")
                .len(),
            KEY_FILE_SIZE
        );

        // Wrong passphrase loads nothing.
        assert!(MemberKeystore::load(&dir, "wrong").is_err());

        let loaded = MemberKeystore::load(&dir, "correct horse").expect("load");
        assert_eq!(loaded.member_public_key().expect("member pk"), member_pk);
        assert_eq!(
            loaded
                .member_keystore()
                .get_private_key()
                .expect("member secret"),
            member_secret
        );
        assert_eq!(loaded.member_keystore().kind(), KeyKind::Member);
        let devices = loaded.device_keys();
        assert_eq!(devices.len(), 2);
        // Load order is filename order: laptop before phone.
        assert_eq!(devices[0].label, "laptop");
        assert_eq!(devices[0].public_key, laptop);
        assert_eq!(devices[1].label, "phone");
        assert_eq!(devices[1].public_key, phone);
        assert_eq!(
            loaded.device_keystore("phone").expect("device").kind(),
            KeyKind::Device
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reader_keypair_stable_across_restarts_and_persisted_0600() {
        // Brief S1 test (a): fresh store dir per test, start twice.
        let dir = std::env::temp_dir().join(format!(
            "tinyweb-keystore-test-{}-reader",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let first = ensure_reader_keypair(&dir).expect("first start");
        let first_pk = first.get_public_key().expect("reader pk");
        let first_secret = first.get_private_key().expect("reader secret");
        let key_file = dir.join(READER_KEY_FILENAME);
        assert!(key_file.is_file());
        assert_eq!(std::fs::read(&key_file).expect("read reader file").len(), 64);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&key_file)
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "reader key file must be 0600");
        }
        // Restart: same dir, same public key and secret.
        let second = ensure_reader_keypair(&dir).expect("restart");
        assert_eq!(second.get_public_key().expect("reader pk"), first_pk);
        assert_eq!(second.get_private_key().expect("reader secret"), first_secret);
        // The reader identity actually opens wraps sealed to it,
        // and is not the keystore's signing-key identity by reuse:
        // a wrap for the reader does not open under a different key.
        let sealed_key = [9u8; 32];
        let (ephemeral, wrap) =
            crate::encryption::wrap_key_for_recipient(&first_pk, &sealed_key).expect("wrap");
        assert_eq!(
            crate::encryption::unwrap_wrapped_key(&ephemeral, &wrap, &second)
                .expect("unwrap with reader"),
            sealed_key
        );
        let mut other = Keystore::new();
        other.generate_keypair().expect("other keypair");
        assert_ne!(other.get_public_key().expect("other pk"), first_pk);
        assert!(crate::encryption::unwrap_wrapped_key(&ephemeral, &wrap, &other).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn node_key_is_created_once_and_never_replaced() {
        let dir = std::env::temp_dir()
            .join(format!("tinyweb-keystore-test-{}-node", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("node_private.key");
        let mut keystore = Keystore::new();
        assert!(keystore.ensure_raw_keypair(&path).expect("first start"));
        let created = std::fs::read(&path).unwrap();
        assert_eq!(created.len(), 64);
        assert_eq!(keystore.get_private_key().unwrap()[..], created[..]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        assert!(!keystore.ensure_raw_keypair(&path).expect("restart"));
        assert_eq!(std::fs::read(&path).unwrap(), created);
        std::fs::write(&path, b"damaged").unwrap();
        assert!(keystore.ensure_raw_keypair(&path).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"damaged", "left for a person to look at");
        let _ = std::fs::remove_dir_all(&dir);
    }

    // The designated-dir setting is process-global, so every test
    // that reads or writes it holds this lock for its whole run.
    static KEYS_DIR_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn lock_keys_dir_env() -> std::sync::MutexGuard<'static, ()> {
        KEYS_DIR_ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Sets (or clears) `TINYWEB_KEYS_DIR` while holding the env
    /// lock; restores the previous value on drop.
    struct KeysDirEnvGuard {
        _lock: std::sync::MutexGuard<'static, ()>,
        previous: Option<String>,
    }

    impl KeysDirEnvGuard {
        fn set(dir: &Path) -> Self {
            let lock = lock_keys_dir_env();
            let previous = std::env::var(KEYS_DIR_ENV).ok();
            std::env::set_var(KEYS_DIR_ENV, dir.as_os_str());
            Self {
                _lock: lock,
                previous,
            }
        }

        fn unset() -> Self {
            let lock = lock_keys_dir_env();
            let previous = std::env::var(KEYS_DIR_ENV).ok();
            std::env::remove_var(KEYS_DIR_ENV);
            Self {
                _lock: lock,
                previous,
            }
        }
    }

    impl Drop for KeysDirEnvGuard {
        fn drop(&mut self) {
            match &self.previous {
                Some(value) => std::env::set_var(KEYS_DIR_ENV, value),
                None => std::env::remove_var(KEYS_DIR_ENV),
            }
        }
    }

    fn git_init(dir: &Path) {
        let output = std::process::Command::new("git")
            .arg("init")
            .arg("-q")
            .arg(dir)
            .output()
            .expect("run git init");
        assert!(
            output.status.success(),
            "git init failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn guard_refuses_key_write_to_source_tree_path() {
        let _env_lock = lock_keys_dir_env();
        // (a) A key write aimed at the source tree is refused and
        // creates nothing. The manifest dir is the crate root,
        // which is never the designated key dir or the temp dir.
        let source_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("guard-evil.key");
        assert!(!source_path.exists());
        assert!(check_key_write_path(&source_path).is_err());
        assert!(!key_write_path_allowed(&source_path));

        let mut ks = Keystore::new();
        ks.generate_keypair().expect("generate");
        let result = ks.save_private_key(&source_path, "pw");
        assert!(
            matches!(result, Err(Error::InvalidArgument(_))),
            "source-tree key write must be refused, got {result:?}"
        );
        assert!(!source_path.exists(), "refused write must create nothing");
    }

    #[test]
    fn guard_allows_designated_and_temp_and_round_trips() {
        let _env_lock = lock_keys_dir_env();
        // (b) A normal key write through the guarded API lands
        // where asked (here the temp dir, where tests must write)
        // and round-trips under its passphrase.
        let dir = std::env::temp_dir().join(format!(
            "tinyweb-keystore-test-{}-guard-ok",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("member.key");
        assert!(key_write_path_allowed(&path));

        let mut ks = Keystore::new();
        ks.generate_keypair().expect("generate");
        let pk = ks.get_public_key().expect("pk");
        write_key_bytes(&dir.join("raw.key"), &[7u8; 64]).expect("guarded raw write");
        ks.save_private_key(&path, "guard passphrase").expect("save");

        let file_bytes = std::fs::read(&path).expect("read saved key");
        assert_eq!(file_bytes.len(), KEY_FILE_SIZE);

        let mut loaded = Keystore::new();
        loaded
            .load_private_key(&path, "guard passphrase")
            .expect("load");
        assert_eq!(loaded.get_public_key().expect("pk"), pk);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn guard_designated_dir_is_state_keys_by_default() {
        let _env = KeysDirEnvGuard::unset();
        // The default designated dir is the gitignored runtime
        // dir; an explicit source-tree sibling is not within it.
        let default_dir = designated_keys_dir();
        assert!(
            default_dir.ends_with("state/keys") || default_dir.ends_with("state\\keys"),
            "default designated dir must be state/keys, got {}",
            default_dir.display()
        );
        let inside = designated_keys_dir().join("node_private.key");
        assert!(key_write_path_allowed(&inside));
    }

    #[cfg(unix)]
    #[test]
    fn guard_refuses_symlink_escape_from_designated_dir() {
        // Regression (review symlink bypass): a symlink planted
        // inside the designated key directory and pointing into a
        // tracked-tree stand-in must not carry a key write out.
        // Before the canonical check this write was allowed and
        // the key landed in the tree.
        let base = std::env::temp_dir().join(format!(
            "tinyweb-keystore-test-{}-guard-symlink",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let designated = base.join("keys");
        let tree_src = base.join("tree").join("src");
        std::fs::create_dir_all(&designated).expect("mkdir designated");
        std::fs::create_dir_all(&tree_src).expect("mkdir tree");
        std::os::unix::fs::symlink(&tree_src, designated.join("evil"))
            .expect("plant symlink");
        let _env = KeysDirEnvGuard::set(&designated);

        let escaped = designated.join("evil").join("probe.key");
        let landed = tree_src.join("probe.key");
        assert!(!landed.exists());
        assert!(
            matches!(
                check_key_write_path(&escaped),
                Err(Error::InvalidArgument(_))
            ),
            "symlink-escaped write must be refused"
        );
        assert!(!key_write_path_allowed(&escaped));
        let result = write_key_bytes(&escaped, &[9u8; 64]);
        assert!(
            matches!(result, Err(Error::InvalidArgument(_))),
            "symlink-escaped write must be refused, got {result:?}"
        );
        assert!(!landed.exists(), "refused write must land nothing in the tree");

        // A plain write directly inside the designated dir still works.
        let good = designated.join("good.key");
        write_key_bytes(&good, &[9u8; 64]).expect("designated write");
        assert_eq!(std::fs::read(&good).expect("read good"), [9u8; 64]);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn guard_refuses_symlink_escape_from_temp_dir() {
        // Same escape through the temp allowance: a symlink in the
        // temp dir pointing at the crate source tree must not let a
        // key write land in the tree.
        let _env_lock = lock_keys_dir_env();
        let base = std::env::temp_dir().join(format!(
            "tinyweb-keystore-test-{}-guard-temp-symlink",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).expect("mkdir base");
        let source_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src");
        std::os::unix::fs::symlink(&source_dir, base.join("evil"))
            .expect("plant symlink");
        let landed = source_dir.join("guard-temp-symlink-probe.key");
        assert!(!landed.exists());
        let escaped = base.join("evil").join("guard-temp-symlink-probe.key");
        let result = write_key_bytes(&escaped, &[9u8; 64]);
        assert!(
            matches!(result, Err(Error::InvalidArgument(_))),
            "temp symlink-escaped write must be refused, got {result:?}"
        );
        assert!(!landed.exists(), "refused write must land nothing in the tree");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn guard_refuses_repointed_keys_dir_inside_tracked_tree() {
        // Regression (review repointing bypass): pointing
        // TINYWEB_KEYS_DIR at a tracked, non-ignored directory made
        // that directory "designated", so writes there were
        // allowed. The fake worktree even carries the historical
        // `*.key` rule, which must not rescue the source dir: only
        // genuine directory-level gitignore coverage counts.
        let base = std::env::temp_dir().join(format!(
            "tinyweb-keystore-test-{}-guard-repoint",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let repo = base.join("repo");
        std::fs::create_dir_all(repo.join("src")).expect("mkdir src");
        std::fs::create_dir_all(repo.join("state").join("keys")).expect("mkdir keys");
        git_init(&repo);
        std::fs::write(repo.join(".gitignore"), "*.key\nstate/keys/\n")
            .expect("write gitignore");

        // Repointed at the tracked source dir: refused everywhere.
        {
            let _env = KeysDirEnvGuard::set(&repo.join("src"));
            assert!(
                matches!(
                    validate_designated_keys_dir(),
                    Err(Error::InvalidArgument(_))
                ),
                "repointed tracked dir must fail validation"
            );
            let target = repo.join("src").join("probe.key");
            assert!(!target.exists());
            assert!(!key_write_path_allowed(&target));
            let result = write_key_bytes(&target, &[9u8; 64]);
            assert!(
                matches!(result, Err(Error::InvalidArgument(_))),
                "write into repointed tracked dir must be refused, got {result:?}"
            );
            assert!(!target.exists(), "refused write must create nothing");
        }

        // Repointed at the git-ignored key dir: allowed, and the
        // write really lands there.
        {
            let _env = KeysDirEnvGuard::set(&repo.join("state").join("keys"));
            validate_designated_keys_dir().expect("ignored dir must validate");
            let target = repo.join("state").join("keys").join("probe.key");
            assert!(key_write_path_allowed(&target));
            write_key_bytes(&target, &[9u8; 64]).expect("ignored-dir write");
            assert_eq!(std::fs::read(&target).expect("read probe"), [9u8; 64]);
        }

        let _ = std::fs::remove_dir_all(&base);
    }
}
