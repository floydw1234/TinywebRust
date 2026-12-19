//! Push wake-ups for incoming calls.
//!
//! A closed phone app can only be woken by Apple/Google push.
//! The hosted control plane (`POST /v1/wake`) holds the APNs/FCM
//! sender credentials and sends a content-free wake
//! (`{"kind":"call-wake"}`); this box's job is to hold each
//! enrolled device's push token (`push_tokens` in the store,
//! registered via `POST /push/register`) and, when a call INVITE
//! arrives for a member, ask the control plane to wake that
//! member's devices. A box can only wake its own family's
//! tokens because only enrolled devices can register here.
//!
//! Wake-ups are fire-and-forget: the HTTP call runs on a spawned
//! thread off the signal-submit request path, outcomes are
//! logged with a `push:` prefix, and a wake failure never
//! affects the signal submit's response. Tokens and the wake
//! secret are never logged in full (8-char token prefix only).

pub(crate) mod routes;
pub(crate) mod tables;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::api::hex_encode;
use crate::store::{Store, PUBKEY_SIZE};
use crate::push::tables::PushTokenRecord;

/// Default hosted control-plane wake endpoint.
pub const DEFAULT_WAKE_URL: &str = "https://tinyweb.win/v1/wake";

/// Platforms a push token may belong to.
pub const PUSH_PLATFORMS: [&str; 2] = ["apns", "fcm"];
/// APNs/FCM environment values a push token may carry.
pub const PUSH_ENVIRONMENTS: [&str; 2] = ["sandbox", "production"];
/// Environment used when registration omits one.
pub const DEFAULT_PUSH_ENVIRONMENT: &str = "sandbox";

/// Whether `platform` is a valid push platform.
pub fn is_valid_platform(platform: &str) -> bool {
    PUSH_PLATFORMS.contains(&platform)
}

/// Whether `environment` is a valid push environment.
pub fn is_valid_environment(environment: &str) -> bool {
    PUSH_ENVIRONMENTS.contains(&environment)
}

/// First 8 chars of a token, the only form ever logged.
pub fn token_prefix(token: &str) -> String {
    token.chars().take(8).collect()
}

/// First 8 hex chars of a pubkey, for logs.
fn key_prefix(key: &[u8; PUBKEY_SIZE]) -> String {
    hex_encode(&key[..4])
}

/// One wake attempt: ask the control plane to wake one token.
/// Returns whether the control plane reported the token dead
/// (`{"dead": true}`), so the caller can prune it.
pub trait WakeSender: Send + Sync {
    fn send_wake(
        &self,
        url: &str,
        secret: &str,
        platform: &str,
        token: &str,
        environment: &str,
    ) -> Result<bool, String>;
}

/// Production [`WakeSender`]: a small blocking POST via `ureq`
/// (rustls), with a bounded timeout. The wake call is small and
/// infrequent, so no async runtime is involved.
pub struct UreqWakeSender;

impl WakeSender for UreqWakeSender {
    fn send_wake(
        &self,
        url: &str,
        secret: &str,
        platform: &str,
        token: &str,
        environment: &str,
    ) -> Result<bool, String> {
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(10))
            .build();
        let body = serde_json::json!({
            "platform": platform,
            "token": token,
            "environment": environment,
        });
        let response = agent
            .post(url)
            .set("X-Tinyweb-Wake-Secret", secret)
            .send_json(body);
        let response = match response {
            Ok(r) => r,
            // A non-2xx reply can still carry {"dead": true}.
            Err(ureq::Error::Status(_, r)) => r,
            Err(e) => return Err(e.to_string()),
        };
        let value: serde_json::Value = response
            .into_json()
            .map_err(|e| format!("wake response is not JSON: {e}"))?;
        Ok(value.get("dead").and_then(|v| v.as_bool()).unwrap_or(false))
    }
}

/// Wake configuration plus its sender: the wake URL and the
/// shared secret proving this box may ask the control plane to
/// wake its family's tokens. Built only when a secret is
/// configured; `None` on `ApiState` disables wake-ups while
/// registration endpoints keep working.
pub struct WakeService {
    url: String,
    secret: String,
    sender: Arc<dyn WakeSender>,
}

impl WakeService {
    /// Production service using the blocking `ureq` sender.
    pub fn new(url: impl Into<String>, secret: impl Into<String>) -> Self {
        WakeService::with_sender(url, secret, Arc::new(UreqWakeSender))
    }

    /// Service with an injected sender (the test seam; tests
    /// also point the production sender at a local listener).
    pub fn with_sender(
        url: impl Into<String>,
        secret: impl Into<String>,
        sender: Arc<dyn WakeSender>,
    ) -> Self {
        WakeService {
            url: url.into(),
            secret: secret.into(),
            sender,
        }
    }

    /// Wake every push token belonging to `member`: one POST
    /// per token, pruning tokens the control plane reports
    /// dead. Runs synchronously; the caller spawns it off the
    /// request path. Never fails outward: every outcome is only
    /// logged (`push:` prefix, token prefixes only).
    pub fn wake_member(&self, store: &Arc<Mutex<Store>>, member: &[u8; PUBKEY_SIZE]) {
        let tokens: Vec<PushTokenRecord> = {
            let store = crate::store::lock_store(&store);
            match store.push_tokens_for_member(member) {
                Ok(rows) => rows,
                Err(e) => {
                    eprintln!(
                        "push: wake lookup failed member={}: {e}",
                        key_prefix(member)
                    );
                    return;
                }
            }
        };
        if tokens.is_empty() {
            eprintln!("push: no tokens for member={}", key_prefix(member));
            return;
        }
        for row in &tokens {
            let prefix = token_prefix(&row.token);
            match self
                .sender
                .send_wake(&self.url, &self.secret, &row.platform, &row.token, &row.environment)
            {
                Ok(true) => {
                    let pruned = {
                        let store = crate::store::lock_store(&store);
                        store.push_token_delete(&row.device_pubkey, &row.platform)
                    };
                    match pruned {
                        Ok(_) => eprintln!(
                            "push: pruned dead token platform={} token={prefix} member={}",
                            row.platform,
                            key_prefix(member)
                        ),
                        Err(e) => eprintln!(
                            "push: dead-token prune failed platform={} token={prefix}: {e}",
                            row.platform
                        ),
                    }
                }
                Ok(false) => eprintln!(
                    "push: wake sent platform={} token={prefix} member={}",
                    row.platform,
                    key_prefix(member)
                ),
                Err(e) => eprintln!(
                    "push: wake failed platform={} token={prefix} member={}: {e}",
                    row.platform,
                    key_prefix(member)
                ),
            }
        }
    }

    /// Fire-and-forget entry point for the call-signal submit
    /// path: spawn the wake attempts off the request path.
    pub fn spawn_wake_member(
        service: Arc<WakeService>,
        store: Arc<Mutex<Store>>,
        member: [u8; PUBKEY_SIZE],
    ) {
        std::thread::spawn(move || service.wake_member(&store, &member));
    }
}

/// Wake configuration read from the environment: where wakes go
/// and the secret proving this box may send them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WakeConfig {
    pub url: String,
    pub secret: Option<String>,
}

impl WakeConfig {
    /// `TINYWEB_WAKE_URL` (default [`DEFAULT_WAKE_URL`]) and
    /// `TINYWEB_WAKE_SECRET` (no default; unset/empty disables
    /// wake-ups).
    pub fn from_env() -> Self {
        let url = std::env::var("TINYWEB_WAKE_URL")
            .ok()
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| DEFAULT_WAKE_URL.to_string());
        let secret = std::env::var("TINYWEB_WAKE_SECRET")
            .ok()
            .filter(|v| !v.is_empty());
        WakeConfig { url, secret }
    }

    /// Build the wake service, or `None` when no secret is
    /// configured (wake-ups disabled; registration still works).
    pub fn service(&self) -> Option<Arc<WakeService>> {
        self.secret
            .as_ref()
            .map(|secret| Arc::new(WakeService::new(self.url.clone(), secret.clone())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validation_and_prefixes() {
        assert!(is_valid_platform("apns"));
        assert!(is_valid_platform("fcm"));
        assert!(!is_valid_platform("webpush"));
        assert!(is_valid_environment("sandbox"));
        assert!(is_valid_environment("production"));
        assert!(!is_valid_environment("staging"));
        assert_eq!(token_prefix("abcdefghijklmnop"), "abcdefgh");
        assert_eq!(token_prefix("short"), "short");
        assert_eq!(DEFAULT_WAKE_URL, "https://tinyweb.win/v1/wake");
        assert_eq!(DEFAULT_PUSH_ENVIRONMENT, "sandbox");
    }
}
