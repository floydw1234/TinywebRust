//! Cloudflare TURN credentials via the hosted control plane.
//!
//! `GET /calls/turn-credentials` serves fresh TURN `iceServers`
//! to enrolled phones. The box holds no Cloudflare credentials:
//! it POSTs to the control plane with the same wake secret the
//! push wake client uses (`TINYWEB_WAKE_SECRET`, sent as
//! `X-Tinyweb-Wake-Secret`), and the control plane mints the
//! short-lived Cloudflare credentials. A successful response is
//! cached for up to one hour. The secret and the credential
//! material are never logged; only `turn:` outcome lines are.

use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Hosted control-plane TURN credentials endpoint.
pub const DEFAULT_TURN_URL: &str = "https://tinyweb.win/v1/turn/credentials";

/// How long a successful fetch may be served from cache.
pub const TURN_CACHE_TTL_SECONDS: u64 = 3600;

/// Fetch fresh iceServers from the control plane. Returns the
/// `iceServers` array on success; errors carry no secret.
pub trait TurnFetcher: Send + Sync {
    fn fetch_ice_servers(
        &self,
        url: &str,
        secret: &str,
    ) -> Result<Vec<serde_json::Value>, String>;
}

/// Extract the iceServers array from a control-plane response:
/// `{"iceServers": [...]}` (or an object, wrapped), a bare
/// array, or `{"ice_servers": [...]}`.
pub fn parse_ice_servers(value: &serde_json::Value) -> Result<Vec<serde_json::Value>, String> {
    if let Some(array) = value.as_array() {
        return Ok(array.clone());
    }
    for key in ["iceServers", "ice_servers"] {
        match value.get(key) {
            Some(serde_json::Value::Array(array)) => return Ok(array.clone()),
            Some(object @ serde_json::Value::Object(_)) => return Ok(vec![object.clone()]),
            _ => {}
        }
    }
    Err("turn response has no iceServers array".to_string())
}

/// Production [`TurnFetcher`]: a small blocking POST via `ureq`.
pub struct UreqTurnFetcher;

impl TurnFetcher for UreqTurnFetcher {
    fn fetch_ice_servers(
        &self,
        url: &str,
        secret: &str,
    ) -> Result<Vec<serde_json::Value>, String> {
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(10))
            .build();
        let response = agent
            .post(url)
            .set("X-Tinyweb-Wake-Secret", secret)
            .send_json(serde_json::json!({}));
        let response = match response {
            Ok(r) => r,
            Err(ureq::Error::Status(status, _)) => {
                return Err(format!("turn upstream returned status {status}"));
            }
            Err(e) => return Err(format!("turn upstream unreachable: {e}")),
        };
        let value: serde_json::Value = response
            .into_json()
            .map_err(|e| format!("turn response is not JSON: {e}"))?;
        parse_ice_servers(&value)
    }
}

struct CachedCredentials {
    ice_servers: Vec<serde_json::Value>,
    fetched_at: u64,
}

/// TURN service: control-plane URL + wake secret + fetcher,
/// plus the one-hour cache of the last successful fetch.
pub struct TurnService {
    url: String,
    secret: String,
    fetcher: Arc<dyn TurnFetcher>,
    cache: Mutex<Option<CachedCredentials>>,
}

impl TurnService {
    pub fn new(url: impl Into<String>, secret: impl Into<String>) -> Self {
        TurnService::with_fetcher(url, secret, Arc::new(UreqTurnFetcher))
    }

    pub fn with_fetcher(
        url: impl Into<String>,
        secret: impl Into<String>,
        fetcher: Arc<dyn TurnFetcher>,
    ) -> Self {
        TurnService {
            url: url.into(),
            secret: secret.into(),
            fetcher,
            cache: Mutex::new(None),
        }
    }

    /// Credentials as of `now`: the cached copy when it is
    /// younger than [`TURN_CACHE_TTL_SECONDS`], otherwise a
    /// fresh fetch (which replaces the cache on success).
    /// Returns `(ice_servers, fetched_at, served_from_cache)`.
    pub fn credentials(
        &self,
        now: u64,
    ) -> Result<(Vec<serde_json::Value>, u64, bool), String> {
        {
            let cache = self.cache.lock().unwrap();
            if let Some(cached) = cache.as_ref() {
                if now >= cached.fetched_at
                    && now - cached.fetched_at < TURN_CACHE_TTL_SECONDS
                {
                    return Ok((cached.ice_servers.clone(), cached.fetched_at, true));
                }
            }
        }
        let ice_servers = self.fetcher.fetch_ice_servers(&self.url, &self.secret)?;
        let mut cache = self.cache.lock().unwrap();
        *cache = Some(CachedCredentials {
            ice_servers: ice_servers.clone(),
            fetched_at: now,
        });
        Ok((ice_servers, now, false))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingFetcher {
        calls: AtomicUsize,
    }

    impl TurnFetcher for CountingFetcher {
        fn fetch_ice_servers(
            &self,
            _url: &str,
            _secret: &str,
        ) -> Result<Vec<serde_json::Value>, String> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(vec![serde_json::json!({"urls": "turn:example.invalid:3478"})])
        }
    }

    struct FailingFetcher;

    impl TurnFetcher for FailingFetcher {
        fn fetch_ice_servers(
            &self,
            _url: &str,
            _secret: &str,
        ) -> Result<Vec<serde_json::Value>, String> {
            Err("turn upstream returned status 503".to_string())
        }
    }

    #[test]
    fn parses_ice_servers_shapes() {
        let v = serde_json::json!({"iceServers": [{"urls": "stun:a"}, {"urls": "turn:b"}]});
        assert_eq!(parse_ice_servers(&v).unwrap().len(), 2);
        let v = serde_json::json!({"iceServers": {"urls": "turn:b"}});
        assert_eq!(parse_ice_servers(&v).unwrap().len(), 1);
        let v = serde_json::json!([{"urls": "turn:b"}]);
        assert_eq!(parse_ice_servers(&v).unwrap().len(), 1);
        assert!(parse_ice_servers(&serde_json::json!({"nope": 1})).is_err());
    }

    #[test]
    fn cache_serves_for_an_hour_then_refetches() {
        let fetcher = Arc::new(CountingFetcher {
            calls: AtomicUsize::new(0),
        });
        let service = TurnService::with_fetcher(
            "https://control.invalid/v1/turn/credentials",
            "test-secret",
            fetcher.clone(),
        );
        let (servers, fetched_at, cached) = service.credentials(1_700_000_000).unwrap();
        assert_eq!(servers.len(), 1);
        assert_eq!(fetched_at, 1_700_000_000);
        assert!(!cached);
        let (_, fetched_at, cached) = service.credentials(1_700_000_000 + 3599).unwrap();
        assert_eq!(fetched_at, 1_700_000_000);
        assert!(cached);
        assert_eq!(fetcher.calls.load(Ordering::SeqCst), 1);
        let (_, fetched_at, cached) = service.credentials(1_700_000_000 + 3600).unwrap();
        assert_eq!(fetched_at, 1_700_000_000 + 3600);
        assert!(!cached);
        assert_eq!(fetcher.calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn fetch_failure_propagates() {
        let service = TurnService::with_fetcher(
            "https://control.invalid/v1/turn/credentials",
            "test-secret",
            Arc::new(FailingFetcher),
        );
        assert!(service.credentials(1_700_000_000).is_err());
    }
}
