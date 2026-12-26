//! The browsers' requests and the passes phones signed for them.

use rusqlite::{params, OptionalExtension};

use crate::store::{Result, Store};
use crate::webpass::{Scope, WebPass, MAX_WAITING_REQUESTS, SIGNIN_REQUEST_SECONDS};

/// What became of a browser's request to be let in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SigninState {
    /// Waiting for a phone until `expires_at`.
    Waiting { browser_pubkey: [u8; 32], label: String, expires_at: u64 },
    /// A phone let it in.
    Approved { browser_pubkey: [u8; 32] },
    /// Never made, or expired unanswered.
    Gone,
}

/// Whether a new request was taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Begun {
    Waiting { expires_at: u64 },
    /// Too many requests are waiting already.
    Busy,
    /// That request id is already used.
    Taken,
}

fn key32(bytes: Vec<u8>) -> Option<[u8; 32]> {
    <[u8; 32]>::try_from(bytes.as_slice()).ok()
}

impl Store {
    /// Drop requests nobody answered in time, and approved ones once their
    /// browser has had the time to see it.
    fn web_signin_prune(&self, now: u64) -> Result<()> {
        self.conn.execute("DELETE FROM web_signin_requests WHERE expires_at <= ?", params![now as i64])?;
        Ok(())
    }

    /// A browser asks to be let in. One request id, once.
    pub fn web_signin_begin(
        &self,
        request_id: &[u8; 16],
        browser_pubkey: &[u8; 32],
        label: &str,
        now: u64,
    ) -> Result<Begun> {
        self.web_signin_prune(now)?;
        let waiting: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM web_signin_requests WHERE approved_at IS NULL",
            [],
            |r| r.get(0),
        )?;
        if waiting as u64 >= MAX_WAITING_REQUESTS {
            return Ok(Begun::Busy);
        }
        let expires_at = now + SIGNIN_REQUEST_SECONDS;
        let inserted = self.conn.execute(
            "INSERT OR IGNORE INTO web_signin_requests (request_id, browser_pubkey, label, created_at, expires_at) VALUES (?, ?, ?, ?, ?)",
            params![&request_id[..], &browser_pubkey[..], label, now as i64, expires_at as i64],
        )?;
        Ok(if inserted == 1 { Begun::Waiting { expires_at } } else { Begun::Taken })
    }

    /// Where a request stands.
    pub fn web_signin_state(&self, request_id: &[u8; 16], now: u64) -> Result<SigninState> {
        self.web_signin_prune(now)?;
        let row: Option<(Vec<u8>, String, i64, Option<i64>)> = self
            .conn
            .query_row(
                "SELECT browser_pubkey, label, expires_at, approved_at FROM web_signin_requests WHERE request_id = ?",
                params![&request_id[..]],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        let Some((browser, label, expires_at, approved_at)) = row else {
            return Ok(SigninState::Gone);
        };
        let Some(browser_pubkey) = key32(browser) else {
            return Ok(SigninState::Gone);
        };
        Ok(match approved_at {
            Some(_) => SigninState::Approved { browser_pubkey },
            None => SigninState::Waiting { browser_pubkey, label, expires_at: expires_at as u64 },
        })
    }

    /// A phone answered a waiting request: keep its pass and close the
    /// request, in one transaction. False when the request was not
    /// waiting (answered already, expired, never made).
    pub fn web_signin_approve(&self, request_id: &[u8; 16], pass: &WebPass, now: u64) -> Result<bool> {
        let tx = self.conn.unchecked_transaction()?;
        let closed = tx.execute(
            "UPDATE web_signin_requests SET approved_at = ? WHERE request_id = ? AND browser_pubkey = ? AND approved_at IS NULL AND expires_at > ?",
            params![now as i64, &request_id[..], &pass.browser_pubkey[..], now as i64],
        )?;
        if closed != 1 {
            return Ok(false);
        }
        // The approved request stays only as long as the browser needs
        // to see the answer.
        tx.execute(
            "UPDATE web_signin_requests SET expires_at = ? WHERE request_id = ?",
            params![(now + SIGNIN_REQUEST_SECONDS) as i64, &request_id[..]],
        )?;
        tx.execute(
            "INSERT OR REPLACE INTO web_passes (browser_pubkey, member_pubkey, scope, label, issued_at, expires_at, signature, revoked_at) VALUES (?, ?, ?, ?, ?, ?, ?, NULL)",
            params![
                &pass.browser_pubkey[..],
                &pass.member_pubkey[..],
                pass.scope.as_str(),
                &pass.label,
                pass.issued_at as i64,
                pass.expires_at as i64,
                &pass.signature,
            ],
        )?;
        tx.commit()?;
        Ok(true)
    }

    fn web_pass_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Option<WebPass>> {
        let browser: Vec<u8> = row.get(0)?;
        let member: Vec<u8> = row.get(1)?;
        let scope: String = row.get(2)?;
        let (Some(browser_pubkey), Some(member_pubkey), Some(scope)) =
            (key32(browser), key32(member), Scope::parse(&scope))
        else {
            // A row this box cannot read grants nothing.
            return Ok(None);
        };
        Ok(Some(WebPass {
            browser_pubkey,
            member_pubkey,
            scope,
            label: row.get(3)?,
            issued_at: row.get::<_, i64>(4)? as u64,
            expires_at: row.get::<_, i64>(5)? as u64,
            signature: row.get(6)?,
            revoked_at: row.get::<_, Option<i64>>(7)?.map(|v| v as u64),
        }))
    }

    /// The pass a browser key holds, whatever its state.
    pub fn web_pass_get(&self, browser_pubkey: &[u8; 32]) -> Result<Option<WebPass>> {
        Ok(self
            .conn
            .query_row(
                "SELECT browser_pubkey, member_pubkey, scope, label, issued_at, expires_at, signature, revoked_at FROM web_passes WHERE browser_pubkey = ?",
                params![&browser_pubkey[..]],
                Self::web_pass_from_row,
            )
            .optional()?
            .flatten())
    }

    /// The pass a browser key holds, only when it is in force at `now`
    /// (re-verified every time, as device certificates are).
    pub fn web_pass_in_force(&self, browser_pubkey: &[u8; 32], now: u64) -> Result<Option<WebPass>> {
        Ok(self.web_pass_get(browser_pubkey)?.filter(|p| p.in_force(now)))
    }

    /// Every pass a member signed that has not lapsed, newest first.
    pub fn web_passes_of(&self, member_pubkey: &[u8; 32], now: u64) -> Result<Vec<WebPass>> {
        let mut stmt = self.conn.prepare(
            "SELECT browser_pubkey, member_pubkey, scope, label, issued_at, expires_at, signature, revoked_at FROM web_passes WHERE member_pubkey = ? AND revoked_at IS NULL AND expires_at > ? ORDER BY issued_at DESC",
        )?;
        let rows = stmt.query_map(params![&member_pubkey[..], now as i64], Self::web_pass_from_row)?;
        let mut out = Vec::new();
        for row in rows {
            if let Some(pass) = row? {
                out.push(pass);
            }
        }
        Ok(out)
    }

    /// The member takes a browser's pass back. False when the member holds
    /// no live pass for that browser.
    pub fn web_pass_revoke(&self, member_pubkey: &[u8; 32], browser_pubkey: &[u8; 32], now: u64) -> Result<bool> {
        let changed = self.conn.execute(
            "UPDATE web_passes SET revoked_at = ? WHERE browser_pubkey = ? AND member_pubkey = ? AND revoked_at IS NULL",
            params![now as i64, &browser_pubkey[..], &member_pubkey[..]],
        )?;
        Ok(changed == 1)
    }
}

impl Store {
    /// Whose key `signer` is, for a record kept here: the member a
    /// device belongs to, or the member a browser was let in by. A
    /// browser key belongs to one member for good (a pass for it from
    /// anyone else is refused), so a record it signed stays theirs
    /// after the pass ends. None for a key nobody here names.
    pub fn member_for_signer(&self, signer: &[u8; 32]) -> Result<Option<[u8; 32]>> {
        if let Some(member) = self.member_for_device_pubkey(signer)? {
            return Ok(Some(member));
        }
        Ok(self.web_pass_get(signer)?.map(|pass| pass.member_pubkey))
    }

    /// The member acting through `signer` on a record of
    /// `content_type`, when nothing else names them: a trusted device's
    /// member ([`Store::actor_member_for_device`]), or the member whose
    /// pass in force for this browser covers that record. `Ok(None)`
    /// when this box names the key for no one; `Err` when it names it
    /// but refuses it, never a fallback.
    pub fn actor_member_for_signer(
        &self,
        signer: &[u8; 32],
        content_type: u32,
        signed_at: u64,
        now: u64,
    ) -> Result<Option<[u8; 32]>> {
        if let Some(member) = self.actor_member_for_device(signer, now)? {
            return Ok(Some(member));
        }
        let Some(pass) = self.web_pass_get(signer)? else {
            return Ok(None);
        };
        self.check_actor_for(&pass.member_pubkey, signer, content_type, signed_at, now)?;
        Ok(Some(pass.member_pubkey))
    }
}

/// Who signed a record, as the actor gate found them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Actor {
    /// A trusted device of the member.
    Device,
    /// A browser holding a pass in force from the member, whose scope
    /// covers the record's type.
    WebPass(Scope),
}

impl Store {
    /// The actor gate for a record of `content_type` signed at
    /// `signed_at` (its envelope's time, [`crate::webpass::signed_at`]):
    /// a trusted device of the member ([`Store::check_actor`] at `now`),
    /// or else a browser whose pass from that member covers this type
    /// and covered that moment ([`WebPass::covered_at`]), the member
    /// still enrolled. A record is never signed after `now`. Anything
    /// else is the device gate's refusal.
    ///
    /// A live request is held to a pass in force on its own: the
    /// browser's request is refused unless its pass is in force now,
    /// and a browser submits only records it signed itself.
    pub fn check_actor_for(
        &self,
        member_pubkey: &[u8; 32],
        device_pubkey: &[u8; 32],
        content_type: u32,
        signed_at: u64,
        now: u64,
    ) -> Result<Actor> {
        let refusal = match self.check_actor(member_pubkey, device_pubkey, now) {
            Ok(()) => return Ok(Actor::Device),
            Err(e @ crate::store::Error::InvalidArgument(_)) => e,
            Err(e) => return Err(e),
        };
        if let Some(pass) = self.web_pass_get(device_pubkey)? {
            if pass.member_pubkey == *member_pubkey
                && pass.scope.allows_content_type(content_type)
                && signed_at <= now
                && pass.covered_at(signed_at)
                && self.membership().is_enrolled(member_pubkey, now)?
            {
                return Ok(Actor::WebPass(pass.scope));
            }
        }
        Err(refusal)
    }
}
