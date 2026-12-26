//! Device identity: member-signed device certificates and
//! revocations (DESIGN.md §3).
//!
//! The design has three kinds of keys (DESIGN.md §3.1): the node
//! key identifies the home box, the member key identifies a person,
//! and a device key identifies one phone/laptop of one member. A
//! device key is trusted because a member vouches for it with a
//! **device certificate**: the member key signs the statement
//! "device key D belongs to member M". This module creates and
//! verifies those certificates, plus the matching signed
//! **device revocations** ("member M no longer vouches for D").
//!
//! Both records are the `DeviceCertificate` / `DeviceRevocation`
//! protobuf messages from `content.proto` (content types
//! `CONTENT_DEVICE_CERTIFICATE` / `CONTENT_DEVICE_REVOCATION`), so
//! they can travel as ordinary envelope content and be stored by
//! the `devices` table in the store module. The signature covers
//! a domain-separated SHA-256 digest of the statement fields —
//! the same shape as the envelope/message digests in the
//! validation module (`SHA256(domain || fields)`, NUL-terminated
//! domain, little-endian integers) — which makes each record
//! self-verifying wherever it turns up.
//!
//! Standing rule (project-wide): rejections are never silent.
//! Every failed verification logs one `eprintln!` line with the
//! reason before returning the error, mirroring the gossip
//! ingest rejection logs.

use std::fmt;

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::keystore::{Keystore, MemberKeystore, SIGN_PUBKEY_SIZE};
use crate::proto::DeviceCertificate;
#[cfg(test)]
use crate::proto::DeviceRevocation;

/// Domain separator for the device-certificate signing digest.
pub const DEVICE_CERT_DOMAIN: &[u8] = b"TWDEVCERT\0";
/// Domain separator for the device-revocation signing digest.
pub const DEVICE_REVOCATION_DOMAIN: &[u8] = b"TWDEVREVOKE\0";
/// Ed25519 signature size.
pub const SIGNATURE_SIZE: usize = 64;

/// Error type for certificate/revocation operations.
#[derive(Debug)]
pub enum Error {
    /// Keystore failure while reaching for the member key
    /// (not loaded, I/O, crypto).
    Keystore(crate::keystore::Error),
    /// The record is structurally invalid: a pubkey that is not
    /// 32 bytes, a signature that is not 64 bytes, and so on.
    Malformed(String),
    /// The member-key signature does not verify.
    BadSignature,
    /// The certificate's `expires_at` is set and is not in the
    /// future at the verification time.
    Expired { expires_at: u64, now: u64 },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Keystore(e) => write!(f, "keystore error: {e}"),
            Error::Malformed(m) => write!(f, "malformed record: {m}"),
            Error::BadSignature => write!(f, "signature does not verify"),
            Error::Expired { expires_at, now } => {
                write!(f, "certificate expired at {expires_at} (now {now})")
            }
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Keystore(e) => Some(e),
            _ => None,
        }
    }
}

impl From<crate::keystore::Error> for Error {
    fn from(e: crate::keystore::Error) -> Self {
        Error::Keystore(e)
    }
}

/// Identity result alias.
pub type Result<T> = std::result::Result<T, Error>;

fn malformed(msg: &str) -> Error {
    Error::Malformed(msg.to_string())
}

fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn pubkey_arg<'a>(field: &'a [u8], name: &str) -> Result<&'a [u8; SIGN_PUBKEY_SIZE]> {
    <&[u8; SIGN_PUBKEY_SIZE]>::try_from(field)
        .map_err(|_| malformed(&format!("{name} is not {SIGN_PUBKEY_SIZE} bytes")))
}

// ---------------------------------------------------------------------------
// Signing digests
// ---------------------------------------------------------------------------

/// Signing digest for a device certificate:
/// `SHA256("TWDEVCERT\0" || member_pubkey || device_pubkey ||
/// issued_at (LE u64) || expires_at (LE u64) || SHA256(label))`.
/// The label is hashed so the digest layout stays fixed-size
/// regardless of label length, as with the ciphertext hash in
/// the envelope digest.
pub fn device_certificate_digest(
    member_pubkey: &[u8; SIGN_PUBKEY_SIZE],
    device_pubkey: &[u8; SIGN_PUBKEY_SIZE],
    label: &str,
    issued_at: u64,
    expires_at: u64,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(DEVICE_CERT_DOMAIN);
    hasher.update(member_pubkey);
    hasher.update(device_pubkey);
    hasher.update(issued_at.to_le_bytes());
    hasher.update(expires_at.to_le_bytes());
    hasher.update(sha256(label.as_bytes()));
    hasher.finalize().into()
}

/// Signing digest for a device revocation:
/// `SHA256("TWDEVREVOKE\0" || member_pubkey || device_pubkey ||
/// revoked_at (LE u64) || SHA256(reason))`.
pub fn device_revocation_digest(
    member_pubkey: &[u8; SIGN_PUBKEY_SIZE],
    device_pubkey: &[u8; SIGN_PUBKEY_SIZE],
    revoked_at: u64,
    reason: &str,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(DEVICE_REVOCATION_DOMAIN);
    hasher.update(member_pubkey);
    hasher.update(device_pubkey);
    hasher.update(revoked_at.to_le_bytes());
    hasher.update(sha256(reason.as_bytes()));
    hasher.finalize().into()
}

fn signing_key_of(keystore: &Keystore) -> Result<SigningKey> {
    let secret = keystore.get_private_key()?;
    SigningKey::from_keypair_bytes(&secret)
        .map_err(|e| malformed(&format!("member secret key is not a valid keypair: {e}")))
}

fn verify_signature(
    pubkey: &[u8; SIGN_PUBKEY_SIZE],
    digest: &[u8; 32],
    signature: &[u8],
) -> Result<()> {
    let signature = <&[u8; SIGNATURE_SIZE]>::try_from(signature)
        .map_err(|_| malformed(&format!("signature is not {SIGNATURE_SIZE} bytes")))?;
    let verifying_key = VerifyingKey::from_bytes(pubkey)
        .map_err(|e| malformed(&format!("signer public key is invalid: {e}")))?;
    verifying_key
        .verify(digest, &Signature::from_bytes(signature))
        .map_err(|_| Error::BadSignature)
}

// ---------------------------------------------------------------------------
// Device certificates
// ---------------------------------------------------------------------------

/// Create a device certificate: `member` (a keystore holding the
/// member key) vouches that `device_pubkey` is a device of that
/// member. `expires_at` of 0 means the certificate never expires.
/// The returned record is fully signed and self-verifying.
pub fn create_device_certificate(
    member: &Keystore,
    device_pubkey: &[u8; SIGN_PUBKEY_SIZE],
    label: &str,
    issued_at: u64,
    expires_at: u64,
) -> Result<DeviceCertificate> {
    let member_pubkey = member.get_public_key()?;
    let digest = device_certificate_digest(&member_pubkey, device_pubkey, label, issued_at, expires_at);
    let signature = signing_key_of(member)?.sign(&digest);
    Ok(DeviceCertificate {
        member_pubkey: member_pubkey.to_vec(),
        device_pubkey: device_pubkey.to_vec(),
        label: label.to_string(),
        issued_at,
        expires_at,
        signature: signature.to_bytes().to_vec(),
    })
}

/// Issue a certificate for one of the devices in a
/// [`MemberKeystore`], looked up by label. This is the operation
/// enrollment performs after a member adds a device key.
pub fn issue_device_certificate(
    member: &MemberKeystore,
    device_label: &str,
    issued_at: u64,
    expires_at: u64,
) -> Result<DeviceCertificate> {
    let device_pubkey = member
        .device_public_key(device_label)
        .ok_or_else(|| malformed(&format!("no device key labelled {device_label:?}")))?;
    create_device_certificate(member.member_keystore(), &device_pubkey, device_label, issued_at, expires_at)
}

/// Verify a device certificate at time `now`: field shapes, the
/// member-key signature over the certificate digest, and expiry
/// (`expires_at` of 0 never expires; otherwise the certificate
/// is valid strictly before `expires_at`). Every rejection is
/// logged with its reason before the error is returned.
pub fn verify_device_certificate(cert: &DeviceCertificate, now: u64) -> Result<()> {
    match verify_device_certificate_inner(cert, now) {
        Ok(()) => Ok(()),
        Err(e) => {
            eprintln!(
                "identity: rejected device certificate member={} device={}: {e}",
                hex(&cert.member_pubkey),
                hex(&cert.device_pubkey)
            );
            Err(e)
        }
    }
}

fn verify_device_certificate_inner(cert: &DeviceCertificate, now: u64) -> Result<()> {
    let member_pubkey = pubkey_arg(&cert.member_pubkey, "member_pubkey")?;
    let device_pubkey = pubkey_arg(&cert.device_pubkey, "device_pubkey")?;
    let digest = device_certificate_digest(
        member_pubkey,
        device_pubkey,
        &cert.label,
        cert.issued_at,
        cert.expires_at,
    );
    verify_signature(member_pubkey, &digest, &cert.signature)?;
    if cert.expires_at != 0 && now >= cert.expires_at {
        return Err(Error::Expired {
            expires_at: cert.expires_at,
            now,
        });
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Web passes
// ---------------------------------------------------------------------------

/// Domain separator for the web-pass signing digest. A web pass is
/// its own statement, never a device certificate: a browser holding
/// one is not a device of the member (it receives no message keys and
/// counts for nothing a device counts for), only a key the member let
/// do the few things the pass's scope names.
pub const WEB_PASS_DOMAIN: &[u8] = b"TWWEBPASS\0";
/// Domain separator for a browser's proof that it holds the key it
/// asks a phone to vouch for.
pub const WEB_SIGNIN_DOMAIN: &[u8] = b"TWWEBSIGNIN\0";

/// Signing digest for a web pass, signed by the member key on the
/// member's phone:
/// `SHA256("TWWEBPASS\0" || member_pubkey || browser_pubkey ||
/// issued_at (LE u64) || expires_at (LE u64) || SHA256(scope) ||
/// SHA256(label))`.
pub fn web_pass_digest(
    member_pubkey: &[u8; SIGN_PUBKEY_SIZE],
    browser_pubkey: &[u8; SIGN_PUBKEY_SIZE],
    scope: &str,
    label: &str,
    issued_at: u64,
    expires_at: u64,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(WEB_PASS_DOMAIN);
    hasher.update(member_pubkey);
    hasher.update(browser_pubkey);
    hasher.update(issued_at.to_le_bytes());
    hasher.update(expires_at.to_le_bytes());
    hasher.update(sha256(scope.as_bytes()));
    hasher.update(sha256(label.as_bytes()));
    hasher.finalize().into()
}

/// Verify a web pass's member signature (shapes and expiry are the
/// caller's rules, in the webpass module).
pub fn verify_web_pass_signature(
    member_pubkey: &[u8; SIGN_PUBKEY_SIZE],
    browser_pubkey: &[u8; SIGN_PUBKEY_SIZE],
    scope: &str,
    label: &str,
    issued_at: u64,
    expires_at: u64,
    signature: &[u8],
) -> Result<()> {
    let digest = web_pass_digest(member_pubkey, browser_pubkey, scope, label, issued_at, expires_at);
    verify_signature(member_pubkey, &digest, signature)
}

/// The browser's proof of its key when it asks to be let in:
/// `SHA256("TWWEBSIGNIN\0" || browser_pubkey || request_id ||
/// timestamp (LE u64) || SHA256(label))`, signed by the browser key.
pub fn web_signin_digest(
    browser_pubkey: &[u8; SIGN_PUBKEY_SIZE],
    request_id: &[u8; 16],
    timestamp: u64,
    label: &str,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(WEB_SIGNIN_DOMAIN);
    hasher.update(browser_pubkey);
    hasher.update(request_id);
    hasher.update(timestamp.to_le_bytes());
    hasher.update(sha256(label.as_bytes()));
    hasher.finalize().into()
}

/// Verify a browser's sign-in proof.
pub fn verify_web_signin(
    browser_pubkey: &[u8; SIGN_PUBKEY_SIZE],
    request_id: &[u8; 16],
    timestamp: u64,
    label: &str,
    signature: &[u8],
) -> Result<()> {
    let digest = web_signin_digest(browser_pubkey, request_id, timestamp, label);
    verify_signature(browser_pubkey, &digest, signature)
}

// ---------------------------------------------------------------------------
// Device revocations
// ---------------------------------------------------------------------------

#[cfg(test)]
/// Create a device revocation: `member` withdraws its vouch for
/// `device_pubkey` at `revoked_at`. `reason` is free-form
/// ("lost", "replaced", ...) and may be empty.
pub fn create_device_revocation(
    member: &Keystore,
    device_pubkey: &[u8; SIGN_PUBKEY_SIZE],
    revoked_at: u64,
    reason: &str,
) -> Result<DeviceRevocation> {
    let member_pubkey = member.get_public_key()?;
    let digest = device_revocation_digest(&member_pubkey, device_pubkey, revoked_at, reason);
    let signature = signing_key_of(member)?.sign(&digest);
    Ok(DeviceRevocation {
        member_pubkey: member_pubkey.to_vec(),
        device_pubkey: device_pubkey.to_vec(),
        revoked_at,
        reason: reason.to_string(),
        signature: signature.to_bytes().to_vec(),
    })
}

#[cfg(test)]
/// Verify a device revocation: field shapes and the member-key
/// signature over the revocation digest. Every rejection is
/// logged with its reason before the error is returned.
pub fn verify_device_revocation(rev: &DeviceRevocation) -> Result<()> {
    match verify_device_revocation_inner(rev) {
        Ok(()) => Ok(()),
        Err(e) => {
            eprintln!(
                "identity: rejected device revocation member={} device={}: {e}",
                hex(&rev.member_pubkey),
                hex(&rev.device_pubkey)
            );
            Err(e)
        }
    }
}

#[cfg(test)]
fn verify_device_revocation_inner(rev: &DeviceRevocation) -> Result<()> {
    let member_pubkey = pubkey_arg(&rev.member_pubkey, "member_pubkey")?;
    let device_pubkey = pubkey_arg(&rev.device_pubkey, "device_pubkey")?;
    let digest = device_revocation_digest(member_pubkey, device_pubkey, rev.revoked_at, &rev.reason);
    verify_signature(member_pubkey, &digest, &rev.signature)
}

// ---------------------------------------------------------------------------
// Enrollment approvals (Phase B3)
// ---------------------------------------------------------------------------

/// Domain separator for the enrollment-approval signing digest.
pub const ENROLL_APPROVAL_DOMAIN: &[u8] = b"TWENROLLAPPROVE\0";

/// Signing digest for an enrollment approval:
/// `SHA256("TWENROLLAPPROVE\0" || member_pubkey || device_pubkey ||
/// cert_hash || timestamp (LE u64))`.
///
/// This is the signature that turns a pending pairing into an
/// enrollment (DESIGN.md §3.2). The signer is the approver's
/// *device key* (a parent approving from their phone) — never the
/// joining member's own key: for a brand-new member that key is
/// self-asserted, so the trust anchor is the approver's signature
/// binding exactly the member key, the device key, and the hash
/// of the member-signed device certificate being enrolled, at a
/// stated time. `cert_hash` is the store's hash of the serialized
/// certificate (`SHA256` of its protobuf encoding, as recorded by
/// the `devices` / `pairing_codes` tables).
pub fn enrollment_approval_digest(
    member_pubkey: &[u8; SIGN_PUBKEY_SIZE],
    device_pubkey: &[u8; SIGN_PUBKEY_SIZE],
    cert_hash: &[u8; 32],
    timestamp: u64,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(ENROLL_APPROVAL_DOMAIN);
    hasher.update(member_pubkey);
    hasher.update(device_pubkey);
    hasher.update(cert_hash);
    hasher.update(timestamp.to_le_bytes());
    hasher.finalize().into()
}

/// Domain separator for the v2 enrollment-approval signing digest.
pub const ENROLL_APPROVAL_DOMAIN_V2: &[u8] = b"TWENROLLAPPROVE2\0";

/// Role byte for plain `user` in the v2 approval digest.
pub const ENROLL_ROLE_BYTE_USER: u8 = 0;
/// Role byte for `super_user` in the v2 approval digest.
pub const ENROLL_ROLE_BYTE_SUPER_USER: u8 = 1;
/// Role byte for `fledgling` in the v2 approval digest.
pub const ENROLL_ROLE_BYTE_FLEDGLING: u8 = 2;

/// Signing digest for a v2 enrollment approval:
/// `SHA256("TWENROLLAPPROVE2\0" || member_pubkey (32) ||
/// device_pubkey (32) || cert_hash (32) || timestamp (u64 LE, 8) ||
/// role_byte (1) || sponsor_or_zero (32))`.
///
/// `role_byte` is [`ENROLL_ROLE_BYTE_USER`] (0),
/// [`ENROLL_ROLE_BYTE_SUPER_USER`] (1), or
/// [`ENROLL_ROLE_BYTE_FLEDGLING`] (2). `sponsor_or_zero` is the
/// fledgling sponsor member pubkey when `role_byte` is fledgling,
/// and 32 zero bytes otherwise. Unlike the v1 digest, the role and
/// sponsor the member is enrolled with are signed by the approver.
pub fn enrollment_approval_digest_v2(
    member_pubkey: &[u8; SIGN_PUBKEY_SIZE],
    device_pubkey: &[u8; SIGN_PUBKEY_SIZE],
    cert_hash: &[u8; 32],
    timestamp: u64,
    role_byte: u8,
    sponsor_or_zero: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(ENROLL_APPROVAL_DOMAIN_V2);
    hasher.update(member_pubkey);
    hasher.update(device_pubkey);
    hasher.update(cert_hash);
    hasher.update(timestamp.to_le_bytes());
    hasher.update([role_byte]);
    hasher.update(sponsor_or_zero);
    hasher.finalize().into()
}

/// Domain separator for the v3 enrollment-approval signing digest.
pub const ENROLL_APPROVAL_DOMAIN_V3: &[u8] = b"TWENROLLAPPROVE3\0";
/// Membership-kind byte for `resident` in the v3 approval digest.
pub const ENROLL_KIND_BYTE_RESIDENT: u8 = 0;
/// Membership-kind byte for `helper` in the v3 approval digest.
pub const ENROLL_KIND_BYTE_HELPER: u8 = 1;

/// Signing digest for a v3 enrollment approval: the v2 layout
/// plus `kind_byte (1)` after `sponsor_or_zero`. Binds the helper
/// grant so a relay cannot flip residency after signing.
#[allow(clippy::too_many_arguments)]
pub fn enrollment_approval_digest_v3(
    member_pubkey: &[u8; SIGN_PUBKEY_SIZE],
    device_pubkey: &[u8; SIGN_PUBKEY_SIZE],
    cert_hash: &[u8; 32],
    timestamp: u64,
    role_byte: u8,
    sponsor_or_zero: &[u8; 32],
    kind_byte: u8,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(ENROLL_APPROVAL_DOMAIN_V3);
    hasher.update(member_pubkey);
    hasher.update(device_pubkey);
    hasher.update(cert_hash);
    hasher.update(timestamp.to_le_bytes());
    hasher.update([role_byte]);
    hasher.update(sponsor_or_zero);
    hasher.update([kind_byte]);
    hasher.finalize().into()
}

/// Verify a v3 enrollment approval. Every rejection is logged.
#[allow(clippy::too_many_arguments)]
pub fn verify_enrollment_approval_v3(
    signer_pubkey: &[u8; SIGN_PUBKEY_SIZE],
    member_pubkey: &[u8; SIGN_PUBKEY_SIZE],
    device_pubkey: &[u8; SIGN_PUBKEY_SIZE],
    cert_hash: &[u8; 32],
    timestamp: u64,
    role_byte: u8,
    sponsor_or_zero: &[u8; 32],
    kind_byte: u8,
    signature: &[u8],
) -> Result<()> {
    let digest = enrollment_approval_digest_v3(
        member_pubkey,
        device_pubkey,
        cert_hash,
        timestamp,
        role_byte,
        sponsor_or_zero,
        kind_byte,
    );
    match verify_signature(signer_pubkey, &digest, signature) {
        Ok(()) => Ok(()),
        Err(e) => {
            eprintln!(
                "identity: rejected v3 enrollment approval signer={} member={} device={} role_byte={role_byte} kind_byte={kind_byte}: {e}",
                hex(signer_pubkey),
                hex(member_pubkey),
                hex(device_pubkey)
            );
            Err(e)
        }
    }
}

/// Domain separator for the backup-key registration digest.
pub const BACKUP_REGISTRATION_DOMAIN: &[u8] = b"TWBACKUPREG\0";
/// Domain separator for the backup device-blessing digest.
pub const BACKUP_BLESSING_DOMAIN: &[u8] = b"TWBACKUPBLESS\0";

/// Signing digest for a backup-key registration:
/// `SHA256("TWBACKUPREG\0" || member_pubkey || backup_pubkey ||
/// updated_at (LE u64))`. Signed by the member key; the
/// `updated_at` term stops a relaying box replaying an old
/// registration under a forged newer timestamp.
pub fn backup_registration_digest(
    member_pubkey: &[u8; SIGN_PUBKEY_SIZE],
    backup_pubkey: &[u8; SIGN_PUBKEY_SIZE],
    updated_at: u64,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(BACKUP_REGISTRATION_DOMAIN);
    hasher.update(member_pubkey);
    hasher.update(backup_pubkey);
    hasher.update(updated_at.to_le_bytes());
    hasher.finalize().into()
}

/// Signing digest for a backup device blessing:
/// `SHA256("TWBACKUPBLESS\0" || member_pubkey || device_pubkey ||
/// SHA256(label) || timestamp (LE u64))`. Signed by the backup
/// key; mirrors `device_certificate_digest` (label hashed).
pub fn backup_device_blessing_digest(
    member_pubkey: &[u8; SIGN_PUBKEY_SIZE],
    device_pubkey: &[u8; SIGN_PUBKEY_SIZE],
    label: &str,
    timestamp: u64,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(BACKUP_BLESSING_DOMAIN);
    hasher.update(member_pubkey);
    hasher.update(device_pubkey);
    hasher.update(sha256(label.as_bytes()));
    hasher.update(timestamp.to_le_bytes());
    hasher.finalize().into()
}

/// Verify a backup-key registration signed by the member key
/// over [`backup_registration_digest`]. Rejections are logged.
pub fn verify_backup_registration(
    member_pubkey: &[u8; SIGN_PUBKEY_SIZE],
    backup_pubkey: &[u8; SIGN_PUBKEY_SIZE],
    updated_at: u64,
    signature: &[u8],
) -> Result<()> {
    let digest = backup_registration_digest(member_pubkey, backup_pubkey, updated_at);
    match verify_signature(member_pubkey, &digest, signature) {
        Ok(()) => Ok(()),
        Err(e) => {
            eprintln!(
                "identity: rejected backup-key registration member={} backup={}: {e}",
                hex(member_pubkey),
                hex(backup_pubkey)
            );
            Err(e)
        }
    }
}

/// Verify a backup device blessing signed by the backup key
/// over [`backup_device_blessing_digest`]. Rejections are logged.
pub fn verify_backup_blessing(
    backup_pubkey: &[u8; SIGN_PUBKEY_SIZE],
    member_pubkey: &[u8; SIGN_PUBKEY_SIZE],
    device_pubkey: &[u8; SIGN_PUBKEY_SIZE],
    label: &str,
    timestamp: u64,
    signature: &[u8],
) -> Result<()> {
    let digest = backup_device_blessing_digest(member_pubkey, device_pubkey, label, timestamp);
    match verify_signature(backup_pubkey, &digest, signature) {
        Ok(()) => Ok(()),
        Err(e) => {
            eprintln!(
                "identity: rejected backup device blessing member={} device={} backup={}: {e}",
                hex(member_pubkey),
                hex(device_pubkey),
                hex(backup_pubkey)
            );
            Err(e)
        }
    }
}

/// A neighborhood's id: random, picked when it is founded.
pub const NEIGHBORHOOD_ID_SIZE: usize = 32;
/// A family's id: random, picked once by its founder's phone.
pub const FAMILY_ID_SIZE: usize = 32;

/// Domain separator for a family's id record.
pub const FAMILY_ID_DOMAIN: &[u8] = b"TWFAMILYID\0";

/// Signing digest for a family's id:
/// `SHA256("TWFAMILYID\0" || household_founder (32) || family_id (32) ||
/// created_at (u64 LE))`. The family's founder signs it once; every
/// neighborhood approval for the family then names this id.
pub fn family_id_digest(
    household_founder: &[u8; SIGN_PUBKEY_SIZE],
    family_id: &[u8; FAMILY_ID_SIZE],
    created_at: u64,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(FAMILY_ID_DOMAIN);
    hasher.update(household_founder);
    hasher.update(family_id);
    hasher.update(created_at.to_le_bytes());
    hasher.finalize().into()
}

/// Sign a family id with the founder's member key (`member`), as the
/// founder's phone does: for a family founded where its key was made.
pub fn sign_family_id(member: &Keystore, family_id: &[u8; FAMILY_ID_SIZE], created_at: u64) -> Result<Vec<u8>> {
    let founder: [u8; SIGN_PUBKEY_SIZE] = member.get_public_key()?;
    let digest = family_id_digest(&founder, family_id, created_at);
    Ok(signing_key_of(member)?.sign(&digest).to_bytes().to_vec())
}

/// Verify a family id record (household founder).
pub fn verify_family_id(
    household_founder: &[u8; SIGN_PUBKEY_SIZE],
    family_id: &[u8; FAMILY_ID_SIZE],
    created_at: u64,
    signature: &[u8],
) -> Result<()> {
    let digest = family_id_digest(household_founder, family_id, created_at);
    match verify_signature(household_founder, &digest, signature) {
        Ok(()) => Ok(()),
        Err(e) => {
            eprintln!("identity: rejected family id household={}: {e}", hex(household_founder));
            Err(e)
        }
    }
}

/// Domain separator for the neighborhood-admit signing digest.
pub const NEIGHBORHOOD_ADMIT_DOMAIN: &[u8] = b"TWNBHADMIT\0";
/// Domain separator for the neighborhood-accept signing digest.
pub const NEIGHBORHOOD_ACCEPT_DOMAIN: &[u8] = b"TWNBHACCEPT\0";

/// Signing digest for a neighborhood admission:
/// `SHA256("TWNBHADMIT\0" || neighborhood_founder (32) ||
/// neighborhood_id (32) || household_founder (32) || family_id (32) ||
/// admitted_at (u64 LE))`. It names the neighborhood and the family by
/// their ids, as every approval does, so it is good for no other one.
/// What either is called is not signed: names are labels and may
/// change. Signed by the neighborhood founder's member key.
pub fn neighborhood_admit_digest(
    neighborhood_founder: &[u8; SIGN_PUBKEY_SIZE],
    neighborhood_id: &[u8; NEIGHBORHOOD_ID_SIZE],
    household_founder: &[u8; SIGN_PUBKEY_SIZE],
    family_id: &[u8; FAMILY_ID_SIZE],
    admitted_at: u64,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(NEIGHBORHOOD_ADMIT_DOMAIN);
    hasher.update(neighborhood_founder);
    hasher.update(neighborhood_id);
    hasher.update(household_founder);
    hasher.update(family_id);
    hasher.update(admitted_at.to_le_bytes());
    hasher.finalize().into()
}

/// Signing digest for a household's neighborhood acceptance:
/// `SHA256("TWNBHACCEPT\0" || neighborhood_founder (32) ||
/// neighborhood_id (32) || household_founder (32) || family_id (32) ||
/// box_node_pubkey (32) || accepted_at (u64 LE))`.
/// It names the box the family lives on, so every box of the
/// neighborhood can check for itself which box speaks for the family.
/// What the household is called is not signed: names are labels and
/// may change. Signed by the household founder's member key.
pub fn neighborhood_accept_digest(
    neighborhood_founder: &[u8; SIGN_PUBKEY_SIZE],
    neighborhood_id: &[u8; NEIGHBORHOOD_ID_SIZE],
    household_founder: &[u8; SIGN_PUBKEY_SIZE],
    family_id: &[u8; FAMILY_ID_SIZE],
    box_node_pubkey: &[u8; SIGN_PUBKEY_SIZE],
    accepted_at: u64,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(NEIGHBORHOOD_ACCEPT_DOMAIN);
    hasher.update(neighborhood_founder);
    hasher.update(neighborhood_id);
    hasher.update(household_founder);
    hasher.update(family_id);
    hasher.update(box_node_pubkey);
    hasher.update(accepted_at.to_le_bytes());
    hasher.finalize().into()
}

/// Verify a neighborhood admission signature (neighborhood founder).
pub fn verify_neighborhood_admit(
    neighborhood_founder: &[u8; SIGN_PUBKEY_SIZE],
    neighborhood_id: &[u8; NEIGHBORHOOD_ID_SIZE],
    household_founder: &[u8; SIGN_PUBKEY_SIZE],
    family_id: &[u8; FAMILY_ID_SIZE],
    admitted_at: u64,
    signature: &[u8],
) -> Result<()> {
    let digest = neighborhood_admit_digest(neighborhood_founder, neighborhood_id, household_founder, family_id, admitted_at);
    match verify_signature(neighborhood_founder, &digest, signature) {
        Ok(()) => Ok(()),
        Err(e) => {
            eprintln!("identity: rejected neighborhood admit household={}: {e}", hex(household_founder));
            Err(e)
        }
    }
}

/// Verify a neighborhood acceptance signature (household founder).
pub fn verify_neighborhood_accept(
    neighborhood_founder: &[u8; SIGN_PUBKEY_SIZE],
    neighborhood_id: &[u8; NEIGHBORHOOD_ID_SIZE],
    household_founder: &[u8; SIGN_PUBKEY_SIZE],
    family_id: &[u8; FAMILY_ID_SIZE],
    box_node_pubkey: &[u8; SIGN_PUBKEY_SIZE],
    accepted_at: u64,
    signature: &[u8],
) -> Result<()> {
    let digest = neighborhood_accept_digest(
        neighborhood_founder,
        neighborhood_id,
        household_founder,
        family_id,
        box_node_pubkey,
        accepted_at,
    );
    match verify_signature(household_founder, &digest, signature) {
        Ok(()) => Ok(()),
        Err(e) => {
            eprintln!("identity: rejected neighborhood accept household={}: {e}", hex(household_founder));
            Err(e)
        }
    }
}

/// Domain separator for the clan-founding signing digest.
pub const CLAN_FOUNDING_DOMAIN: &[u8] = b"TWCLANFOUND\0";
/// Domain separator for the neighborhood-remove signing digest.
pub const NEIGHBORHOOD_REMOVE_DOMAIN: &[u8] = b"TWNBHREMOVE\0";
/// Domain separator for the neighborhood-withdraw signing digest.
pub const NEIGHBORHOOD_WITHDRAW_DOMAIN: &[u8] = b"TWNBHWITHDR\0";
/// Domain separator for the neighborhood-decline signing digest.
pub const NEIGHBORHOOD_DECLINE_DOMAIN: &[u8] = b"TWNBHDECLIN\0";

/// Signing digest for founding a neighborhood (clan-config):
/// `SHA256("TWCLANFOUND\0" || neighborhood_founder (32) ||
/// neighborhood_id (32) || founded_at (u64 LE))`. The founder's phone
/// picks the id at random. The name is not signed: it is only what the
/// neighborhood is called. Signed by the neighborhood founder's member key.
pub fn clan_founding_digest(
    neighborhood_founder: &[u8; SIGN_PUBKEY_SIZE],
    neighborhood_id: &[u8; NEIGHBORHOOD_ID_SIZE],
    founded_at: u64,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(CLAN_FOUNDING_DOMAIN);
    hasher.update(neighborhood_founder);
    hasher.update(neighborhood_id);
    hasher.update(founded_at.to_le_bytes());
    hasher.finalize().into()
}

/// Verify a clan-founding signature (neighborhood founder).
pub fn verify_clan_founding(
    neighborhood_founder: &[u8; SIGN_PUBKEY_SIZE],
    neighborhood_id: &[u8; NEIGHBORHOOD_ID_SIZE],
    founded_at: u64,
    signature: &[u8],
) -> Result<()> {
    let digest = clan_founding_digest(neighborhood_founder, neighborhood_id, founded_at);
    match verify_signature(neighborhood_founder, &digest, signature) {
        Ok(()) => Ok(()),
        Err(e) => {
            eprintln!("identity: rejected clan founding founder={}: {e}", hex(neighborhood_founder));
            Err(e)
        }
    }
}

/// Signing digest for a neighborhood-founder removal of a
/// household: `SHA256("TWNBHREMOVE\0" || neighborhood_founder
/// (32) || neighborhood_id (32) || household_founder (32) || removed_at (u64 LE))`.
/// Signed by the neighborhood founder's member key.
pub fn neighborhood_remove_digest(
    neighborhood_founder: &[u8; SIGN_PUBKEY_SIZE],
    neighborhood_id: &[u8; NEIGHBORHOOD_ID_SIZE],
    household_founder: &[u8; SIGN_PUBKEY_SIZE],
    removed_at: u64,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(NEIGHBORHOOD_REMOVE_DOMAIN);
    hasher.update(neighborhood_founder);
    hasher.update(neighborhood_id);
    hasher.update(household_founder);
    hasher.update(removed_at.to_le_bytes());
    hasher.finalize().into()
}

/// Verify a neighborhood removal signature (neighborhood founder).
pub fn verify_neighborhood_remove(
    neighborhood_founder: &[u8; SIGN_PUBKEY_SIZE],
    neighborhood_id: &[u8; NEIGHBORHOOD_ID_SIZE],
    household_founder: &[u8; SIGN_PUBKEY_SIZE],
    removed_at: u64,
    signature: &[u8],
) -> Result<()> {
    let digest = neighborhood_remove_digest(neighborhood_founder, neighborhood_id, household_founder, removed_at);
    match verify_signature(neighborhood_founder, &digest, signature) {
        Ok(()) => Ok(()),
        Err(e) => {
            eprintln!("identity: rejected neighborhood remove household={}: {e}", hex(household_founder));
            Err(e)
        }
    }
}

/// Signing digest for a household founder withdrawing their own
/// household: `SHA256("TWNBHWITHDR\0" || neighborhood_founder
/// (32) || neighborhood_id (32) || household_founder (32) || removed_at (u64 LE))`.
/// Signed by the household founder's member key.
pub fn neighborhood_withdraw_digest(
    neighborhood_founder: &[u8; SIGN_PUBKEY_SIZE],
    neighborhood_id: &[u8; NEIGHBORHOOD_ID_SIZE],
    household_founder: &[u8; SIGN_PUBKEY_SIZE],
    removed_at: u64,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(NEIGHBORHOOD_WITHDRAW_DOMAIN);
    hasher.update(neighborhood_founder);
    hasher.update(neighborhood_id);
    hasher.update(household_founder);
    hasher.update(removed_at.to_le_bytes());
    hasher.finalize().into()
}

/// Verify a neighborhood withdrawal signature (household founder).
pub fn verify_neighborhood_withdraw(
    neighborhood_founder: &[u8; SIGN_PUBKEY_SIZE],
    neighborhood_id: &[u8; NEIGHBORHOOD_ID_SIZE],
    household_founder: &[u8; SIGN_PUBKEY_SIZE],
    removed_at: u64,
    signature: &[u8],
) -> Result<()> {
    let digest = neighborhood_withdraw_digest(neighborhood_founder, neighborhood_id, household_founder, removed_at);
    match verify_signature(household_founder, &digest, signature) {
        Ok(()) => Ok(()),
        Err(e) => {
            eprintln!("identity: rejected neighborhood withdraw household={}: {e}", hex(household_founder));
            Err(e)
        }
    }
}

/// Signing digest for a household founder declining a founding
/// invitation: `SHA256("TWNBHDECLIN\0" || neighborhood_founder
/// (32) || household_founder (32) || SHA256(invite_id) ||
/// declined_at (u64 LE))`. Signed by the household founder.
pub fn neighborhood_decline_digest(
    neighborhood_founder: &[u8; SIGN_PUBKEY_SIZE],
    household_founder: &[u8; SIGN_PUBKEY_SIZE],
    invite_id: &str,
    declined_at: u64,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(NEIGHBORHOOD_DECLINE_DOMAIN);
    hasher.update(neighborhood_founder);
    hasher.update(household_founder);
    hasher.update(sha256(invite_id.as_bytes()));
    hasher.update(declined_at.to_le_bytes());
    hasher.finalize().into()
}

/// Verify a neighborhood decline signature (household founder).
pub fn verify_neighborhood_decline(
    neighborhood_founder: &[u8; SIGN_PUBKEY_SIZE],
    household_founder: &[u8; SIGN_PUBKEY_SIZE],
    invite_id: &str,
    declined_at: u64,
    signature: &[u8],
) -> Result<()> {
    let digest = neighborhood_decline_digest(neighborhood_founder, household_founder, invite_id, declined_at);
    match verify_signature(household_founder, &digest, signature) {
        Ok(()) => Ok(()),
        Err(e) => {
            eprintln!("identity: rejected neighborhood decline household={}: {e}", hex(household_founder));
            Err(e)
        }
    }
}

/// Domain separator for the neighborhood-invite signing digest.
pub const NEIGHBORHOOD_INVITE_DOMAIN: &[u8] = b"TWNBHINVITE\0";

/// Signing digest for inviting a family into a neighborhood:
/// `SHA256("TWNBHINVITE\0" || neighborhood_founder (32) ||
/// neighborhood_id (32) || invite_id (16 raw bytes) || expires_at (u64
/// LE))`. Signed by the neighborhood founder. The invite goes from the
/// founding family's box to the invited family's, so nothing else is
/// needed to open it.
pub fn neighborhood_invite_digest(
    neighborhood_founder: &[u8; SIGN_PUBKEY_SIZE],
    neighborhood_id: &[u8; NEIGHBORHOOD_ID_SIZE],
    invite_id: &[u8; 16],
    expires_at: u64,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(NEIGHBORHOOD_INVITE_DOMAIN);
    hasher.update(neighborhood_founder);
    hasher.update(neighborhood_id);
    hasher.update(invite_id);
    hasher.update(expires_at.to_le_bytes());
    hasher.finalize().into()
}

/// Verify a neighborhood invite (neighborhood founder).
pub fn verify_neighborhood_invite(
    neighborhood_founder: &[u8; SIGN_PUBKEY_SIZE],
    neighborhood_id: &[u8; NEIGHBORHOOD_ID_SIZE],
    invite_id: &[u8; 16],
    expires_at: u64,
    signature: &[u8],
) -> Result<()> {
    let digest = neighborhood_invite_digest(neighborhood_founder, neighborhood_id, invite_id, expires_at);
    match verify_signature(neighborhood_founder, &digest, signature) {
        Ok(()) => Ok(()),
        Err(e) => {
            eprintln!("identity: rejected neighborhood invite founder={}: {e}", hex(neighborhood_founder));
            Err(e)
        }
    }
}

/// Domain separator for a guest-visit knock digest.
pub const NEIGHBORHOOD_VISIT_KNOCK_DOMAIN: &[u8] = b"TWVISITKNOCK\0";
/// Domain separator for a guest-visit admit digest.
pub const NEIGHBORHOOD_VISIT_ADMIT_DOMAIN: &[u8] = b"TWVISITADMIT\0";

/// Signing digest for a neighborhood guest-visit knock:
/// `SHA256("TWVISITKNOCK\0" || visitor (32) ||
/// visitor_household_founder (32) || host_household_founder (32) ||
/// knocked_at (u64 LE))`. Signed by the
/// visitor's member key, or by the sponsoring parent's member key
/// for a kid visitor (the API checks that signer against the
/// visitor's own family). The server generates
/// the `visit_id` at knock time, so it is not in this digest.
pub fn neighborhood_visit_knock_digest(
    visitor: &[u8; SIGN_PUBKEY_SIZE],
    visitor_household_founder: &[u8; SIGN_PUBKEY_SIZE],
    host_household_founder: &[u8; SIGN_PUBKEY_SIZE],
    knocked_at: u64,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(NEIGHBORHOOD_VISIT_KNOCK_DOMAIN);
    hasher.update(visitor);
    hasher.update(visitor_household_founder);
    hasher.update(host_household_founder);
    hasher.update(knocked_at.to_le_bytes());
    hasher.finalize().into()
}

/// Verify a guest-visit knock signature against `signer`.
pub fn verify_neighborhood_visit_knock(
    signer: &[u8; SIGN_PUBKEY_SIZE],
    visitor: &[u8; SIGN_PUBKEY_SIZE],
    visitor_household_founder: &[u8; SIGN_PUBKEY_SIZE],
    host_household_founder: &[u8; SIGN_PUBKEY_SIZE],
    knocked_at: u64,
    signature: &[u8],
) -> Result<()> {
    let digest = neighborhood_visit_knock_digest(
        visitor,
        visitor_household_founder,
        host_household_founder,
        knocked_at,
    );
    match verify_signature(signer, &digest, signature) {
        Ok(()) => Ok(()),
        Err(e) => {
            eprintln!(
                "identity: rejected guest visit knock visitor={}: {e}",
                hex(visitor)
            );
            Err(e)
        }
    }
}

/// Signing digest for a host admitting a guest visit:
/// `SHA256("TWVISITADMIT\0" || SHA256(visit_id) || visitor (32) ||
/// host_household_founder (32) || admitted_at (u64 LE) ||
/// expires_at (u64 LE, 0 when none))`. The digest names the host
/// family by its founder; it is signed by the approving host
/// approver's own member key (the host founder, or one of the
/// host family's super users — FINAL knock model, Dec 15, 2026).
pub fn neighborhood_visit_admit_digest(
    visit_id: &str,
    visitor: &[u8; SIGN_PUBKEY_SIZE],
    host_household_founder: &[u8; SIGN_PUBKEY_SIZE],
    admitted_at: u64,
    expires_at: Option<u64>,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(NEIGHBORHOOD_VISIT_ADMIT_DOMAIN);
    hasher.update(sha256(visit_id.as_bytes()));
    hasher.update(visitor);
    hasher.update(host_household_founder);
    hasher.update(admitted_at.to_le_bytes());
    hasher.update(expires_at.unwrap_or(0).to_le_bytes());
    hasher.finalize().into()
}

/// Verify a guest-visit admit signature against `signer`, the
/// approving host approver (host founder or a host super user).
/// The digest still names the host family by its founder.
pub fn verify_neighborhood_visit_admit(
    signer: &[u8; SIGN_PUBKEY_SIZE],
    visit_id: &str,
    visitor: &[u8; SIGN_PUBKEY_SIZE],
    host_household_founder: &[u8; SIGN_PUBKEY_SIZE],
    admitted_at: u64,
    expires_at: Option<u64>,
    signature: &[u8],
) -> Result<()> {
    let digest = neighborhood_visit_admit_digest(
        visit_id,
        visitor,
        host_household_founder,
        admitted_at,
        expires_at,
    );
    match verify_signature(signer, &digest, signature) {
        Ok(()) => Ok(()),
        Err(e) => {
            eprintln!(
                "identity: rejected guest visit admit visit={visit_id}: {e}"
            );
            Err(e)
        }
    }
}

/// Domain separator for the founder-signed remote-invite digest (v2).
pub const REMOTE_INVITE_DOMAIN: &[u8] = b"TWREMOTEINVITE2\0";

/// Signing digest for a founder-signed remote enrollment invite (v2,
/// UX revision 2): `SHA256("TWREMOTEINVITE2\0" || invite_id (16 raw
/// bytes) || role_byte (1) || sponsor (32) || kind_byte (1) ||
/// SHA256(household_id) || expires_at (u64 LE) || verifier_hash (32))`.
/// No joiner key is bound: the joiner's key is bound at redemption.
/// `verifier_hash` is `SHA256(word_key)` for the 3 invite words; the
/// box stores only that hash, never the words or the word key.
/// `role_byte`/`kind_byte` use the enrollment-approval bytes.
#[allow(clippy::too_many_arguments)]
pub fn remote_invite_digest(
    invite_id: &[u8; 16],
    role_byte: u8,
    sponsor: &[u8; SIGN_PUBKEY_SIZE],
    kind_byte: u8,
    household_id: &str,
    expires_at: u64,
    verifier_hash: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(REMOTE_INVITE_DOMAIN);
    hasher.update(invite_id);
    hasher.update([role_byte]);
    hasher.update(sponsor);
    hasher.update([kind_byte]);
    hasher.update(sha256(household_id.as_bytes()));
    hasher.update(expires_at.to_le_bytes());
    hasher.update(verifier_hash);
    hasher.finalize().into()
}

/// Verify a remote invite signed by the issuing founder's member
/// key over [`remote_invite_digest`]. Rejections are logged.
#[allow(clippy::too_many_arguments)]
pub fn verify_remote_invite(
    founder_member_pubkey: &[u8; SIGN_PUBKEY_SIZE],
    invite_id: &[u8; 16],
    role_byte: u8,
    sponsor: &[u8; SIGN_PUBKEY_SIZE],
    kind_byte: u8,
    household_id: &str,
    expires_at: u64,
    verifier_hash: &[u8; 32],
    signature: &[u8],
) -> Result<()> {
    let digest = remote_invite_digest(
        invite_id,
        role_byte,
        sponsor,
        kind_byte,
        household_id,
        expires_at,
        verifier_hash,
    );
    match verify_signature(founder_member_pubkey, &digest, signature) {
        Ok(()) => Ok(()),
        Err(e) => {
            eprintln!(
                "identity: rejected remote invite founder={}: {e}",
                hex(founder_member_pubkey)
            );
            Err(e)
        }
    }
}

#[cfg(test)]
/// Word key for a remote invite (UX revision 2):
/// `SHA256("TWREMOTEWORDS1\0" || invite_id (16 raw) || words)` where
/// `words` is the 3 words lowercased, trimmed, joined by one space.
/// The same key seals the invite link payload (client side) and is
/// presented at redemption; the box stores only
/// [`remote_invite_verifier_hash`] of it.
pub fn remote_invite_word_key(invite_id: &[u8; 16], words_normalized: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"TWREMOTEWORDS1\0");
    hasher.update(invite_id);
    hasher.update(words_normalized.as_bytes());
    hasher.finalize().into()
}

/// Verifier the box stores for a remote invite:
/// `SHA256("TWREMOTEVERIFIER\0" || word_key (32))`.
pub fn remote_invite_verifier_hash(word_key: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"TWREMOTEVERIFIER\0");
    hasher.update(word_key);
    hasher.finalize().into()
}

/// Domain separator for the presence-proof signing digest.
pub const PRESENCE_DOMAIN: &[u8] = b"TWPRESENCE\0";

/// Signing digest for a Bluetooth presence proof:
/// `SHA256("TWPRESENCE\0" || nonce_bytes || enrollment_id_bytes
/// || parent_device_pubkey_bytes)`.
///
/// `nonce_bytes` is the raw 32-byte challenge nonce (not hex).
/// `enrollment_id_bytes` is the enrollment/pairing identifier as
/// this codebase canonically represents it: the 32-byte
/// `code_hash` — `SHA256` of the normalized (trimmed, lowercased)
/// pairing-code ASCII bytes — which is the `pairing_codes` primary
/// key and `PairingRecord::code_hash`. The plaintext pairing code
/// itself is never stored, so it cannot be the stored identifier.
/// `parent_device_pubkey_bytes` is the approving parent's device
/// public key (32 bytes). The joiner *device* key signs this
/// digest, proving that device was physically present when the
/// parent approved.
pub fn presence_digest(
    nonce_bytes: &[u8; 32],
    enrollment_id_bytes: &[u8; 32],
    parent_device_pubkey: &[u8; SIGN_PUBKEY_SIZE],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(PRESENCE_DOMAIN);
    hasher.update(nonce_bytes);
    hasher.update(enrollment_id_bytes);
    hasher.update(parent_device_pubkey);
    hasher.finalize().into()
}

/// Verify a presence proof signed by the joiner device key over
/// [`presence_digest`]. Every rejection is logged.
pub fn verify_presence_proof(
    joiner_device_pubkey: &[u8; SIGN_PUBKEY_SIZE],
    nonce_bytes: &[u8; 32],
    enrollment_id_bytes: &[u8; 32],
    parent_device_pubkey: &[u8; SIGN_PUBKEY_SIZE],
    signature: &[u8],
) -> Result<()> {
    let digest = presence_digest(nonce_bytes, enrollment_id_bytes, parent_device_pubkey);
    match verify_signature(joiner_device_pubkey, &digest, signature) {
        Ok(()) => Ok(()),
        Err(e) => {
            eprintln!(
                "identity: rejected presence proof joiner_device={} parent_device={}: {e}",
                hex(joiner_device_pubkey),
                hex(parent_device_pubkey)
            );
            Err(e)
        }
    }
}

/// Verify an enrollment approval signed by `signer_pubkey` (an
/// approving parent's device key)
/// over [`enrollment_approval_digest`]. Every rejection is logged
/// with its reason before the error is returned.
pub fn verify_enrollment_approval(
    signer_pubkey: &[u8; SIGN_PUBKEY_SIZE],
    member_pubkey: &[u8; SIGN_PUBKEY_SIZE],
    device_pubkey: &[u8; SIGN_PUBKEY_SIZE],
    cert_hash: &[u8; 32],
    timestamp: u64,
    signature: &[u8],
) -> Result<()> {
    let digest = enrollment_approval_digest(member_pubkey, device_pubkey, cert_hash, timestamp);
    match verify_signature(signer_pubkey, &digest, signature) {
        Ok(()) => Ok(()),
        Err(e) => {
            eprintln!(
                "identity: rejected enrollment approval signer={} member={} device={}: {e}",
                hex(signer_pubkey),
                hex(member_pubkey),
                hex(device_pubkey)
            );
            Err(e)
        }
    }
}

/// Verify a v2 enrollment approval signed over
/// [`enrollment_approval_digest_v2`]. Every rejection is logged.
#[allow(clippy::too_many_arguments)]
pub fn verify_enrollment_approval_v2(
    signer_pubkey: &[u8; SIGN_PUBKEY_SIZE],
    member_pubkey: &[u8; SIGN_PUBKEY_SIZE],
    device_pubkey: &[u8; SIGN_PUBKEY_SIZE],
    cert_hash: &[u8; 32],
    timestamp: u64,
    role_byte: u8,
    sponsor_or_zero: &[u8; 32],
    signature: &[u8],
) -> Result<()> {
    let digest = enrollment_approval_digest_v2(
        member_pubkey,
        device_pubkey,
        cert_hash,
        timestamp,
        role_byte,
        sponsor_or_zero,
    );
    match verify_signature(signer_pubkey, &digest, signature) {
        Ok(()) => Ok(()),
        Err(e) => {
            eprintln!(
                "identity: rejected v2 enrollment approval signer={} member={} device={} role_byte={role_byte}: {e}",
                hex(signer_pubkey),
                hex(member_pubkey),
                hex(device_pubkey)
            );
            Err(e)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keystore::Keystore;

    const NOW: u64 = 1_700_000_000;

    fn member_with_device() -> (MemberKeystore, [u8; SIGN_PUBKEY_SIZE]) {
        let mut member = MemberKeystore::new();
        member.generate_member_key().expect("member key");
        let device_pubkey = member.add_device_key("phone").expect("device key");
        (member, device_pubkey)
    }

    #[test]
    fn certificate_create_verify_round_trip() {
        let (member, device_pubkey) = member_with_device();
        let cert = issue_device_certificate(&member, "phone", NOW, 0).expect("issue");
        assert_eq!(
            cert.member_pubkey,
            member.member_public_key().expect("member pk").to_vec()
        );
        assert_eq!(cert.device_pubkey, device_pubkey.to_vec());
        assert_eq!(cert.label, "phone");
        assert_eq!(cert.signature.len(), SIGNATURE_SIZE);
        verify_device_certificate(&cert, NOW).expect("verify at issue time");
        // A no-expiry certificate stays valid arbitrarily far out.
        verify_device_certificate(&cert, NOW + 100 * 365 * 24 * 60 * 60).expect("verify later");
    }

    #[test]
    fn certificate_digests_are_domain_separated() {
        let member_pk = [7u8; SIGN_PUBKEY_SIZE];
        let device_pk = [9u8; SIGN_PUBKEY_SIZE];
        let cert_digest = device_certificate_digest(&member_pk, &device_pk, "phone", NOW, 0);
        let rev_digest = device_revocation_digest(&member_pk, &device_pk, NOW, "phone");
        assert_ne!(cert_digest, rev_digest);
        // Every signed field feeds the digest.
        assert_ne!(
            cert_digest,
            device_certificate_digest(&member_pk, &device_pk, "tablet", NOW, 0)
        );
        assert_ne!(
            cert_digest,
            device_certificate_digest(&member_pk, &device_pk, "phone", NOW, 1)
        );
        assert_ne!(
            cert_digest,
            device_certificate_digest(&member_pk, &[8u8; 32], "phone", NOW, 0)
        );
    }

    #[test]
    fn tampered_certificate_is_rejected() {
        let (member, _) = member_with_device();
        let cert = issue_device_certificate(&member, "phone", NOW, 0).expect("issue");

        // Relabelling after signing breaks the signature.
        let mut relabelled = cert.clone();
        relabelled.label = "attacker laptop".to_string();
        assert!(matches!(
            verify_device_certificate(&relabelled, NOW),
            Err(Error::BadSignature)
        ));

        // Swapping in a different device key breaks it too.
        let mut swapped = cert.clone();
        swapped.device_pubkey = [42u8; SIGN_PUBKEY_SIZE].to_vec();
        assert!(matches!(
            verify_device_certificate(&swapped, NOW),
            Err(Error::BadSignature)
        ));

        // A certificate signed by a different member does not
        // verify against the claimed member key.
        let mut other = MemberKeystore::new();
        other.generate_member_key().expect("other member");
        let device_pk = other.add_device_key("phone").expect("other device");
        let foreign = create_device_certificate(other.member_keystore(), &device_pk, "phone", NOW, 0)
            .expect("foreign cert");
        let mut forged = foreign.clone();
        forged.member_pubkey = cert.member_pubkey.clone();
        assert!(matches!(
            verify_device_certificate(&forged, NOW),
            Err(Error::BadSignature)
        ));

        // Truncated fields are malformed, not a panic.
        let mut short = cert.clone();
        short.member_pubkey = vec![1u8; 16];
        assert!(matches!(
            verify_device_certificate(&short, NOW),
            Err(Error::Malformed(_))
        ));
        let mut no_sig = cert;
        no_sig.signature = Vec::new();
        assert!(matches!(
            verify_device_certificate(&no_sig, NOW),
            Err(Error::Malformed(_))
        ));
    }

    #[test]
    fn expired_certificate_is_rejected() {
        let (member, device_pubkey) = member_with_device();
        let expires_at = NOW + 3600;
        let cert = create_device_certificate(
            member.member_keystore(),
            &device_pubkey,
            "phone",
            NOW,
            expires_at,
        )
        .expect("issue expiring cert");
        verify_device_certificate(&cert, NOW).expect("valid at issue");
        verify_device_certificate(&cert, expires_at - 1).expect("valid just before expiry");
        assert!(matches!(
            verify_device_certificate(&cert, expires_at),
            Err(Error::Expired { .. })
        ));
        assert!(matches!(
            verify_device_certificate(&cert, expires_at + 1),
            Err(Error::Expired { .. })
        ));
    }

    #[test]
    fn revocation_create_verify_round_trip_and_tamper() {
        let (member, device_pubkey) = member_with_device();
        let rev = create_device_revocation(member.member_keystore(), &device_pubkey, NOW, "lost")
            .expect("create revocation");
        assert_eq!(rev.signature.len(), SIGNATURE_SIZE);
        verify_device_revocation(&rev).expect("verify revocation");

        // Changing the reason after signing breaks the signature.
        let mut tampered = rev.clone();
        tampered.reason = "replaced".to_string();
        assert!(matches!(
            verify_device_revocation(&tampered),
            Err(Error::BadSignature)
        ));

        // A revocation from an unloaded keystore cannot be made.
        let empty = Keystore::new();
        assert!(create_device_revocation(&empty, &device_pubkey, NOW, "").is_err());
    }

    #[test]
    fn issue_for_unknown_device_label_fails() {
        let (member, _) = member_with_device();
        assert!(matches!(
            issue_device_certificate(&member, "no-such-device", NOW, 0),
            Err(Error::Malformed(_))
        ));
    }

    #[test]
    fn enrollment_approval_round_trip_and_tamper() {
        use ed25519_dalek::Signer;
        use prost::Message as _;
        let (member, device_pubkey) = member_with_device();
        let member_pubkey = member.member_public_key().expect("member pk");
        let cert = issue_device_certificate(&member, "phone", NOW, 0).expect("issue");
        let cert_hash: [u8; 32] = Sha256::digest(cert.encode_to_vec()).into();
        // The approver signs with their *device* key.
        let device_secret = member
            .device_keystore("phone")
            .expect("device keystore")
            .get_private_key()
            .expect("device secret");
        let device_signing = SigningKey::from_keypair_bytes(&device_secret).expect("device key");
        let digest = enrollment_approval_digest(&member_pubkey, &device_pubkey, &cert_hash, NOW);
        let signature = device_signing.sign(&digest).to_bytes();

        verify_enrollment_approval(
            &device_pubkey,
            &member_pubkey,
            &device_pubkey,
            &cert_hash,
            NOW,
            &signature,
        )
        .expect("approval verifies");

        // A different certificate hash (a different enrollment)
        // breaks the approval.
        let other_hash: [u8; 32] = Sha256::digest(b"other cert").into();
        assert!(matches!(
            verify_enrollment_approval(
                &device_pubkey,
                &member_pubkey,
                &device_pubkey,
                &other_hash,
                NOW,
                &signature
            ),
            Err(Error::BadSignature)
        ));
        // A later timestamp is a different approval.
        assert!(matches!(
            verify_enrollment_approval(
                &device_pubkey,
                &member_pubkey,
                &device_pubkey,
                &cert_hash,
                NOW + 1,
                &signature
            ),
            Err(Error::BadSignature)
        ));
        // The member key is not the approver: its signature over
        // the same digest does not verify as the device key.
        let member_secret = member
            .member_keystore()
            .get_private_key()
            .expect("member secret");
        let member_signing = SigningKey::from_keypair_bytes(&member_secret).expect("member key");
        let member_sig = member_signing.sign(&digest).to_bytes();
        assert!(matches!(
            verify_enrollment_approval(
                &device_pubkey,
                &member_pubkey,
                &device_pubkey,
                &cert_hash,
                NOW,
                &member_sig
            ),
            Err(Error::BadSignature)
        ));
        // The digest is domain-separated from the certificate digest.
        assert_ne!(
            digest,
            device_certificate_digest(&member_pubkey, &device_pubkey, "phone", NOW, 0)
        );
    }

    #[test]
    fn enrollment_approval_v2_known_answer_and_role_binding() {
        let member_pk = [0x11u8; 32];
        let device_pk = [0x22u8; 32];
        let cert_hash = [0x33u8; 32];
        let sponsor = [0x44u8; 32];
        let zero = [0u8; 32];
        // Known answer built byte-by-byte from the documented layout.
        let mut hasher = Sha256::new();
        hasher.update(b"TWENROLLAPPROVE2\0");
        hasher.update(member_pk);
        hasher.update(device_pk);
        hasher.update(cert_hash);
        hasher.update(NOW.to_le_bytes());
        hasher.update([ENROLL_ROLE_BYTE_FLEDGLING]);
        hasher.update(sponsor);
        let expected: [u8; 32] = hasher.finalize().into();
        assert_eq!(
            enrollment_approval_digest_v2(
                &member_pk,
                &device_pk,
                &cert_hash,
                NOW,
                ENROLL_ROLE_BYTE_FLEDGLING,
                &sponsor
            ),
            expected
        );
        // Role and sponsor are bound: changing either changes the digest.
        assert_ne!(
            expected,
            enrollment_approval_digest_v2(
                &member_pk,
                &device_pk,
                &cert_hash,
                NOW,
                ENROLL_ROLE_BYTE_USER,
                &zero
            )
        );
        assert_ne!(
            expected,
            enrollment_approval_digest_v2(
                &member_pk,
                &device_pk,
                &cert_hash,
                NOW,
                ENROLL_ROLE_BYTE_FLEDGLING,
                &zero
            )
        );
        // v2 is domain-separated from v1.
        assert_ne!(
            enrollment_approval_digest_v2(
                &member_pk,
                &device_pk,
                &cert_hash,
                NOW,
                ENROLL_ROLE_BYTE_USER,
                &zero
            ),
            enrollment_approval_digest(&member_pk, &device_pk, &cert_hash, NOW)
        );
    }

    #[test]
    fn enrollment_approval_v2_verify_rejects_role_tamper() {
        use ed25519_dalek::Signer;
        let signing = SigningKey::from_bytes(&[5u8; 32]);
        let signer_pk = signing.verifying_key().to_bytes();
        let member_pk = [0x11u8; 32];
        let device_pk = [0x22u8; 32];
        let cert_hash = [0x33u8; 32];
        let zero = [0u8; 32];
        let digest = enrollment_approval_digest_v2(
            &member_pk,
            &device_pk,
            &cert_hash,
            NOW,
            ENROLL_ROLE_BYTE_USER,
            &zero,
        );
        let signature = signing.sign(&digest).to_bytes();
        verify_enrollment_approval_v2(
            &signer_pk,
            &member_pk,
            &device_pk,
            &cert_hash,
            NOW,
            ENROLL_ROLE_BYTE_USER,
            &zero,
            &signature,
        )
        .expect("v2 user approval verifies");
        // The same signature presented as a super_user approval fails.
        assert!(verify_enrollment_approval_v2(
            &signer_pk,
            &member_pk,
            &device_pk,
            &cert_hash,
            NOW,
            ENROLL_ROLE_BYTE_SUPER_USER,
            &zero,
            &signature,
        )
        .is_err());
    }

    #[test]
    fn enrollment_approval_v3_binds_membership_kind() {
        use ed25519_dalek::Signer;
        let signing = SigningKey::from_bytes(&[7u8; 32]);
        let signer_pk = signing.verifying_key().to_bytes();
        let member_pk = [0x11u8; 32];
        let device_pk = [0x22u8; 32];
        let cert_hash = [0x33u8; 32];
        let digest = enrollment_approval_digest_v3(
            &member_pk,
            &device_pk,
            &cert_hash,
            NOW,
            ENROLL_ROLE_BYTE_USER,
            &[0u8; 32],
            ENROLL_KIND_BYTE_HELPER,
        );
        // Known answer from the documented layout.
        let mut hasher = Sha256::new();
        hasher.update(b"TWENROLLAPPROVE3\0");
        hasher.update(member_pk);
        hasher.update(device_pk);
        hasher.update(cert_hash);
        hasher.update(NOW.to_le_bytes());
        hasher.update([ENROLL_ROLE_BYTE_USER]);
        hasher.update([0u8; 32]);
        hasher.update([ENROLL_KIND_BYTE_HELPER]);
        let expected: [u8; 32] = hasher.finalize().into();
        assert_eq!(digest, expected);
        let signature = signing.sign(&digest).to_bytes();
        verify_enrollment_approval_v3(
            &signer_pk,
            &member_pk,
            &device_pk,
            &cert_hash,
            NOW,
            ENROLL_ROLE_BYTE_USER,
            &[0u8; 32],
            ENROLL_KIND_BYTE_HELPER,
            &signature,
        )
        .expect("v3 helper approval verifies");
        // Same signature presented as resident fails: kind is bound.
        assert!(verify_enrollment_approval_v3(
            &signer_pk,
            &member_pk,
            &device_pk,
            &cert_hash,
            NOW,
            ENROLL_ROLE_BYTE_USER,
            &[0u8; 32],
            ENROLL_KIND_BYTE_RESIDENT,
            &signature,
        )
        .is_err());
    }

    #[test]
    fn backup_digests_known_answers_and_domain_separation() {
        let member_pk = [0x11u8; 32];
        let backup_pk = [0x22u8; 32];
        let device_pk = [0x33u8; 32];
        let mut h = Sha256::new();
        h.update(b"TWBACKUPREG\0");
        h.update(member_pk);
        h.update(backup_pk);
        h.update(NOW.to_le_bytes());
        let expected_reg: [u8; 32] = h.finalize().into();
        assert_eq!(backup_registration_digest(&member_pk, &backup_pk, NOW), expected_reg);
        let mut h = Sha256::new();
        h.update(b"TWBACKUPBLESS\0");
        h.update(member_pk);
        h.update(device_pk);
        h.update(sha256(b"phone"));
        h.update(NOW.to_le_bytes());
        let expected_bless: [u8; 32] = h.finalize().into();
        assert_eq!(
            backup_device_blessing_digest(&member_pk, &device_pk, "phone", NOW),
            expected_bless
        );
        assert_ne!(expected_reg, expected_bless);
        assert_ne!(
            expected_bless,
            device_certificate_digest(&member_pk, &device_pk, "phone", NOW, 0)
        );
        assert_ne!(
            backup_registration_digest(&member_pk, &backup_pk, NOW),
            backup_registration_digest(&member_pk, &backup_pk, NOW + 1)
        );
        assert_ne!(
            backup_device_blessing_digest(&member_pk, &device_pk, "phone", NOW),
            backup_device_blessing_digest(&member_pk, &device_pk, "tablet", NOW)
        );
    }

    #[test]
    fn backup_verify_round_trip_and_wrong_key() {
        use ed25519_dalek::Signer as _;
        let member = SigningKey::from_bytes(&[3u8; 32]);
        let backup = SigningKey::from_bytes(&[4u8; 32]);
        let wrong = SigningKey::from_bytes(&[5u8; 32]);
        let member_pk = member.verifying_key().to_bytes();
        let backup_pk = backup.verifying_key().to_bytes();
        let device_pk = [9u8; 32];
        let reg_sig = member.sign(&backup_registration_digest(&member_pk, &backup_pk, NOW)).to_bytes();
        verify_backup_registration(&member_pk, &backup_pk, NOW, &reg_sig).expect("registration verifies");
        // A backup-key signature over the registration digest is not a member registration.
        let backup_sig = backup.sign(&backup_registration_digest(&member_pk, &backup_pk, NOW)).to_bytes();
        assert!(matches!(
            verify_backup_registration(&member_pk, &backup_pk, NOW, &backup_sig),
            Err(Error::BadSignature)
        ));
        let bless_sig = backup
            .sign(&backup_device_blessing_digest(&member_pk, &device_pk, "phone", NOW))
            .to_bytes();
        verify_backup_blessing(&backup_pk, &member_pk, &device_pk, "phone", NOW, &bless_sig)
            .expect("blessing verifies");
        let wrong_sig = wrong
            .sign(&backup_device_blessing_digest(&member_pk, &device_pk, "phone", NOW))
            .to_bytes();
        assert!(matches!(
            verify_backup_blessing(&backup_pk, &member_pk, &device_pk, "phone", NOW, &wrong_sig),
            Err(Error::BadSignature)
        ));
    }

    /// The phone apps pin these same values.
    #[test]
    fn neighborhood_approval_digests_known_answers() {
        let (founder, household, id, family) = ([0x11u8; 32], [0x22u8; 32], [0x44u8; 32], [0x55u8; 32]);
        let at = 1_800_000_000;
        assert_eq!(hex(&family_id_digest(&household, &family, at)), "e00d8936e5788a97d7d549fcf27cb52c4ac50bec4abadc8fcad05f79e308c6fc");
        assert_eq!(hex(&clan_founding_digest(&founder, &id, at)), "ee7803254ae72280126dc33d67f311623f263b61376c639e7db2df997a562af5");
        assert_eq!(hex(&neighborhood_admit_digest(&founder, &id, &household, &family, at)), "952add2b44d739762d753c2151fe0022f4d1e87ce9ee2a760fdd3ca1a236c4a2");
        assert_eq!(hex(&neighborhood_accept_digest(&founder, &id, &household, &family, &[0x33; 32], at)), "ba60a4cf508d5f24b0e5a9cd1a40bc9f2aa564137d7115b6a5926b101d10ea3a");
        assert_eq!(hex(&neighborhood_remove_digest(&founder, &id, &household, at)), "68df8271c8a47753a43d5447e75fcff0340f69e7a4ad9bf8dd56d8364231cab4");
        assert_eq!(hex(&neighborhood_withdraw_digest(&founder, &id, &household, at)), "e6bedaff6d5bb4897bc6f7069e0a14f9f5c2674d40469f5ab5fb0be2f99d1854");
        assert_eq!(hex(&neighborhood_invite_digest(&founder, &id, &[0x66; 16], at)), "c9f23d4cb47a72fb105dcede2f9b693ff45fb343babbec84441bf51ea3110881");
    }
}
