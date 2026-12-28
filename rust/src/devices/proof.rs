//! Which phone a request came from.
//!
//! A person has one key, on every phone of theirs, and it signs their
//! requests. So it says who is asking and not which phone, and taking one
//! phone off the family would leave it asking as before. A phone therefore
//! also signs each request with its own key ([`phone_proof_digest`]), and
//! this file decides what a request with or without that proof may do.
//!
//! Apps from before this proof send none. They keep working while the
//! request could be from a phone that is still theirs to use, and stop
//! where it no longer can be ([`Store::phone_standing`]).

use rusqlite::params;
use sha2::{Digest, Sha256};

use crate::store::{DatasetKind, Result, Store, PUBKEY_SIZE};

type Key = [u8; PUBKEY_SIZE];

/// What a phone signs with its own key:
/// `SHA256("TWPHONE\0" || request_digest || device_pubkey || SHA256(dataset))`.
///
/// `request_digest` is the digest the person's key signs for the same
/// request, so it covers the method, path, query, time, person, nonce and
/// body. `dataset` is the part of the address before that path, as the
/// phone called it: empty for the family's own, `/d/<name>` for a
/// neighborhood. The person's signature leaves it out, so without it the
/// box of a neighborhood could pass a request on to the person's own family.
pub fn phone_proof_digest(request_digest: &[u8; 32], device: &Key, dataset: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"TWPHONE\0");
    hasher.update(request_digest);
    hasher.update(device);
    hasher.update(Sha256::digest(dataset.as_bytes()));
    hasher.finalize().into()
}

/// What a person's request may do, given the phone it proved to be from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhoneStanding {
    /// From a phone of theirs, or possibly from one with an older app.
    Accepted,
    /// The phone it is from was taken off.
    Revoked,
    /// No phone was proven, and none that is still theirs could have left
    /// it out.
    ProofNeeded,
}

impl Store {
    /// When this dataset began asking phones to prove themselves.
    fn phone_proof_since(&self) -> Result<u64> {
        let value: String = self.conn.query_row(
            "SELECT value FROM household_settings WHERE key = 'phone_proof_since'",
            [],
            |row| row.get(0),
        )?;
        value.parse().map_err(|_| crate::store::invalid("phone_proof_since is not a time"))
    }

    fn phone_has_proven(&self, member: &Key, device: &Key) -> Result<bool> {
        Ok(self.conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM phone_proofs WHERE member_pubkey = ? AND device_pubkey = ?)",
            params![&member[..], &device[..]],
            |row| row.get(0),
        )?)
    }

    /// The phones that were taken off `member`, and when.
    fn phones_taken_off(&self, member: &Key) -> Result<Vec<(Key, u64)>> {
        if self.dataset_kind() == DatasetKind::Neighborhood {
            return self.neighbor_phones_taken_off(member);
        }
        Ok(self
            .device_list(member)?
            .iter()
            .filter_map(|d| Some((d.device_pubkey, d.taken_off_at()?)))
            .collect())
    }

    /// Judge a request signed by `member`, proven to be from `proven`.
    ///
    /// * A proven phone that is theirs and trusted is accepted, one that was
    ///   taken off is refused.
    /// * Without a proof the request is from an older app, or from someone
    ///   who holds the person's key and no phone of theirs. It is accepted
    ///   only while a trusted phone that has never proven itself is left to
    ///   have sent it, and never once a phone was taken off them since this
    ///   box began to ask.
    /// * Someone with no phone on record here (a neighborhood guest, or a
    ///   founder whose own box is off) has nothing to be judged by and is
    ///   left to the other checks.
    pub fn phone_standing(&self, member: &Key, proven: Option<&Key>, now: u64) -> Result<PhoneStanding> {
        let taken_off = self.phones_taken_off(member)?;
        if let Some(phone) = proven {
            if taken_off.iter().any(|(gone, _)| gone == phone) {
                return Ok(PhoneStanding::Revoked);
            }
            if self.device_is_trusted(member, phone, now)? {
                self.conn.execute(
                    "INSERT OR IGNORE INTO phone_proofs (member_pubkey, device_pubkey, first_proven_at) VALUES (?, ?, ?)",
                    params![&member[..], &phone[..], now as i64],
                )?;
                return Ok(PhoneStanding::Accepted);
            }
            // Not a phone this box knows for them: it proves nothing.
        }
        let phones = self.device_list(member)?;
        if phones.is_empty() && taken_off.is_empty() {
            return Ok(PhoneStanding::Accepted);
        }
        let since = self.phone_proof_since()?;
        if taken_off.iter().any(|(_, at)| *at >= since) {
            return Ok(PhoneStanding::ProofNeeded);
        }
        for phone in &phones {
            if self.device_is_trusted(member, &phone.device_pubkey, now)?
                && !self.phone_has_proven(member, &phone.device_pubkey)?
            {
                return Ok(PhoneStanding::Accepted);
            }
        }
        Ok(PhoneStanding::ProofNeeded)
    }
}
