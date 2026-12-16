//! Cloudflare TURN credentials via the hosted control plane.
//!
//! `GET /calls/turn-credentials` serves fresh TURN `iceServers`
//! to enrolled phones. The box holds no Cloudflare credentials:
//! it POSTs to the control plane with the same wake secret the
//! push wake client uses (`TINYWEB_WAKE_SECRET`, sent as
//! `X-Tinyweb-Wake-Secret`), and the control plane mints the
//! short-lived Cloudflare credentials. The endpoint defaults
//! to [`DEFAULT_TURN_URL`] and is overridable with
//! `TINYWEB_TURN_URL`, read once by the node-config layer
//! (`NodeConfig::turn_url`) like `TINYWEB_WAKE_URL`. A
//! successful response is cached for up to one hour. The
//! secret and the credential material are never logged; only
//! `turn:` outcome lines are.

use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Hosted control-plane TURN credentials endpoint.
pub const DEFAULT_TURN_URL: &str = "https://tinyweb.win/v1/turn/credentials";

/// How long a successful fetch may be served from cache.
pub const TURN_CACHE_TTL_SECONDS: u64 = 3600;

/// Successful control-plane fetch: ice servers plus an optional
/// upstream-advertised TTL in seconds (when present).
pub struct TurnFetchResult {
    pub ice_servers: Vec<serde_json::Value>,
    pub upstream_ttl_seconds: Option<u64>,
}

/// Optional TTL hints from the control-plane JSON (top-level only).
pub fn parse_turn_upstream_ttl(value: &serde_json::Value) -> Option<u64> {
    for key in ["ttl_seconds", "ttl", "expires_in", "credential_ttl"] {
        if let Some(n) = value.get(key).and_then(|v| v.as_u64()) {
            if n > 0 {
                return Some(n);
            }
        }
    }
    None
}

/// Fetch fresh TURN credentials from the control plane.
pub trait TurnFetcher: Send + Sync {
    fn fetch_turn_credentials(
        &self,
        url: &str,
        secret: &str,
    ) -> Result<TurnFetchResult, String>;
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
    fn fetch_turn_credentials(
        &self,
        url: &str,
        secret: &str,
    ) -> Result<TurnFetchResult, String> {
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
        Ok(TurnFetchResult {
            ice_servers: parse_ice_servers(&value)?,
            upstream_ttl_seconds: parse_turn_upstream_ttl(&value),
        })
    }
}

struct CachedCredentials {
    ice_servers: Vec<serde_json::Value>,
    fetched_at: u64,
    /// Epoch second through which this cache entry may be served
    /// (exclusive upper bound style: serve while `now < valid_until`).
    valid_until: u64,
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

    /// Credentials as of `now`: the cached copy while inside the
    /// effective lifetime (upstream TTL when present, capped at
    /// [`TURN_CACHE_TTL_SECONDS`]), otherwise a fresh fetch.
    /// Returns `(ice_servers, fetched_at, served_from_cache)`.
    pub fn credentials(
        &self,
        now: u64,
    ) -> Result<(Vec<serde_json::Value>, u64, bool), String> {
        {
            let cache = self.cache.lock().unwrap();
            if let Some(cached) = cache.as_ref() {
                if now < cached.valid_until {
                    return Ok((cached.ice_servers.clone(), cached.fetched_at, true));
                }
            }
        }
        let fetched = self.fetcher.fetch_turn_credentials(&self.url, &self.secret)?;
        const SAFETY_MARGIN_SECONDS: u64 = 30;
        let upstream = fetched
            .upstream_ttl_seconds
            .unwrap_or(TURN_CACHE_TTL_SECONDS);
        let capped = upstream.min(TURN_CACHE_TTL_SECONDS);
        let valid_for = capped.saturating_sub(SAFETY_MARGIN_SECONDS).max(1);
        let valid_until = now.saturating_add(valid_for);
        let mut cache = self.cache.lock().unwrap();
        *cache = Some(CachedCredentials {
            ice_servers: fetched.ice_servers.clone(),
            fetched_at: now,
            valid_until,
        });
        Ok((fetched.ice_servers, now, false))
    }
}

/// TURN configuration: where credentials are fetched from and
/// the shared wake secret proving this box may fetch them.
/// Built from `NodeConfig` at startup — the one config owner,
/// like `push::WakeConfig` — never read from the environment
/// again here.
#[derive(Clone, PartialEq, Eq)]
pub struct TurnConfig {
    pub url: String,
    pub secret: Option<String>,
}

impl TurnConfig {
    /// Build the TURN service, or `None` when no wake secret
    /// is configured (credentials disabled; the endpoint
    /// replies 503).
    pub fn service(&self) -> Option<Arc<TurnService>> {
        self.secret
            .as_ref()
            .map(|secret| Arc::new(TurnService::new(self.url.clone(), secret.clone())))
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
        fn fetch_turn_credentials(
            &self,
            _url: &str,
            _secret: &str,
        ) -> Result<TurnFetchResult, String> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(TurnFetchResult {
                ice_servers: vec![serde_json::json!({"urls": "turn:example.invalid:3478"})],
                upstream_ttl_seconds: None,
            })
        }
    }

    struct FailingFetcher;

    impl TurnFetcher for FailingFetcher {
        fn fetch_turn_credentials(
            &self,
            _url: &str,
            _secret: &str,
        ) -> Result<TurnFetchResult, String> {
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
    fn honors_shorter_upstream_ttl() {
        struct ShortTtlFetcher;

        impl TurnFetcher for ShortTtlFetcher {
            fn fetch_turn_credentials(
                &self,
                _url: &str,
                _secret: &str,
            ) -> Result<TurnFetchResult, String> {
                Ok(TurnFetchResult {
                    ice_servers: vec![serde_json::json!({"urls": "turn:short"})],
                    upstream_ttl_seconds: Some(120),
                })
            }
        }
        let service = TurnService::with_fetcher(
            "https://control.invalid/v1/turn/credentials",
            "test-secret",
            Arc::new(ShortTtlFetcher),
        );
        let base = 1_700_000_000u64;
        let (_, _, cached) = service.credentials(base).unwrap();
        assert!(!cached);
        // 120s upstream minus 30s margin => 90s cache window.
        let (_, _, cached) = service.credentials(base + 89).unwrap();
        assert!(cached);
        let (_, fetched_at, cached) = service.credentials(base + 90).unwrap();
        assert!(!cached);
        assert_eq!(fetched_at, base + 90);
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
        let (_, fetched_at, cached) = service.credentials(1_700_000_000 + 3569).unwrap();
        assert_eq!(fetched_at, 1_700_000_000);
        assert!(cached);
        assert_eq!(fetcher.calls.load(Ordering::SeqCst), 1);
        let (_, fetched_at, cached) = service.credentials(1_700_000_000 + 3570).unwrap();
        assert_eq!(fetched_at, 1_700_000_000 + 3570);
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
