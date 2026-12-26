//! rustls 0.21 client configs for `ureq` (the sync HTTP client). The
//! API listener uses rustls 0.23; `ureq` 2.x is pinned to 0.21.

use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use rustls21::{
    client::{ClientConfig, ServerCertVerified, ServerCertVerifier, HandshakeSignatureValid},
    Certificate, Error, ServerName, SignatureScheme,
};
use sha2::{Digest, Sha256};

use crate::tls;

/// TLS client that pins a peer box certificate (used by `ureq`).
pub fn pinned_client_config(expected_sha256: &str) -> Arc<ClientConfig> {
    Arc::new(
        ClientConfig::builder()
            .with_safe_defaults()
            .with_custom_certificate_verifier(Arc::new(PinnedVerifier {
                expected: expected_sha256.to_string(),
            }))
            .with_no_client_auth(),
    )
}

#[cfg(test)]
/// CA-trusting client: normal web trust against the Mozilla
/// (webpki) roots, verified for the dialed hostname. The same
/// construction `ureq` uses by default for the box's hosted
/// control-plane calls (push wake-ups, TURN credentials).
pub fn ca_client_config() -> Arc<ClientConfig> {
    ca_client_config_with_test_root(None)
}

fn ca_client_config_with_test_root(test_root_der: Option<&[u8]>) -> Arc<ClientConfig> {
    let mut roots = rustls21::RootCertStore::empty();
    roots.add_trust_anchors(webpki_roots::TLS_SERVER_ROOTS.iter().map(|ta| {
        rustls21::OwnedTrustAnchor::from_subject_spki_name_constraints(
            ta.subject,
            ta.spki,
            ta.name_constraints,
        )
    }));
    if let Some(der) = test_root_der {
        let _ = roots.add(&Certificate(der.to_vec()));
    }
    Arc::new(
        ClientConfig::builder()
            .with_safe_defaults()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

/// Host of a dial address, without port or brackets; `None`
/// when the address carries no usable authority. Accepts every
/// form the box's transports hold: a full URL
/// (`https://host:port/path`), a base URL, a bare host, and a
/// bare `host:port` pairing-style address.
fn dial_host(address: &str) -> Option<String> {
    let address = address.trim();
    let rest = address
        .strip_prefix("https://")
        .or_else(|| address.strip_prefix("http://"))
        .unwrap_or(address);
    let authority = rest.split(['/', '?', '#']).next()?;
    let hostport = authority.rsplit('@').next()?;
    if let Some(bracketed) = hostport.strip_prefix('[') {
        return bracketed
            .split(']')
            .next()
            .filter(|h| !h.is_empty())
            .map(|h| h.to_string());
    }
    hostport
        .split(':')
        .next()
        .filter(|h| !h.is_empty())
        .map(|h| h.to_string())
}

/// The ONE address-kind test, owned here next to the TLS config
/// builders: `address` names a public hostname when its host is
/// a DNS name a public CA can issue for — two or more labels,
/// and not an IP literal, not single-label, and not under a
/// special-use suffix (`localhost`, `.local`) no public CA
/// issues for. Every other shape — IP literal, `host:port`
/// pairing-style address, local name — is a direct route. An
/// unparseable address is never public (fail closed: callers
/// then need a pin, and the dial fails).
/// The base URL of a box at `address` and `port`. An address may carry the
/// path the box is served under (`example.com/tinyweb`): a box behind a
/// proxy that serves it below the root.
pub fn box_base_url(address: &str, port: u16) -> String {
    let (host, path) = address.find('/').map_or((address, ""), |at| address.split_at(at));
    format!("https://{host}:{port}{path}")
}

/// Whether `address` is a host, maybe followed by the path a box is
/// served under, that [`box_base_url`] can make a URL of.
pub fn box_address_valid(address: &str) -> bool {
    let (host, path) = address.find('/').map_or((address, ""), |at| address.split_at(at));
    !host.is_empty()
        && !address.contains(['@', ' ', '?', '#', '\\'])
        && !host.contains('/')
        && path.split('/').skip(1).all(|segment| !segment.is_empty() && segment != "." && segment != ".." && !segment.contains(':'))
}

pub fn is_public_hostname(address: &str) -> bool {
    let Some(host) = dial_host(address) else {
        return false;
    };
    if host.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host == "localhost" || host.ends_with(".localhost") || host.ends_with(".local") {
        return false;
    }
    let labels: Vec<&str> = host.split('.').collect();
    labels.len() >= 2 && labels.iter().all(|label| !label.is_empty())
}

/// The ONE verifier decision, shared by every ureq transport:
/// dial address + optional stored pin → the ureq TLS config. A
/// public hostname gets normal web trust (CA roots; the stored
/// pin is not consulted). A direct route verifies the stored
/// pin. A direct route with no valid pin fails plainly: never
/// accept-any, never a discarded observed fingerprint, and
/// neither verifier ever falls back to the other.
pub fn client_config_for_address(
    address: &str,
    pin: Option<&str>,
) -> std::result::Result<Arc<ClientConfig>, String> {
    client_config_for_address_inner(address, pin, None)
}

fn client_config_for_address_inner(
    address: &str,
    pin: Option<&str>,
    test_root_der: Option<&[u8]>,
) -> std::result::Result<Arc<ClientConfig>, String> {
    if is_public_hostname(address) {
        return Ok(ca_client_config_with_test_root(test_root_der));
    }
    match pin.filter(|p| crate::tls::is_tls_pin_hex(p)) {
        Some(p) => Ok(pinned_client_config(&p.to_ascii_lowercase())),
        None => Err(
            "no stored certificate pin for this direct address; \
             refusing to send without verification"
                .to_string(),
        ),
    }
}

/// [`client_config_for_address`] as a ready ureq agent.
pub fn agent_for_address(
    address: &str,
    pin: Option<&str>,
    timeout: std::time::Duration,
) -> std::result::Result<ureq::Agent, String> {
    Ok(ureq::AgentBuilder::new()
        .timeout(timeout)
        .tls_config(client_config_for_address(address, pin)?)
        .build())
}

/// [`agent_for_address`] for transfers that may take hours (a movie of
/// many gigabytes between boxes): no limit on the whole request, only on
/// silence. It gives up when connecting, or any one read or write, takes
/// longer than `stall`.
pub fn stall_agent_for_address(
    address: &str,
    pin: Option<&str>,
    stall: std::time::Duration,
) -> std::result::Result<ureq::Agent, String> {
    Ok(stall_limits(ureq::AgentBuilder::new(), stall)
        .tls_config(client_config_for_address(address, pin)?)
        .build())
}

fn stall_limits(builder: ureq::AgentBuilder, stall: std::time::Duration) -> ureq::AgentBuilder {
    builder
        .timeout_connect(stall)
        .timeout_read(stall)
        .timeout_write(stall)
}

/// Test-only agent: the shared decision with a test CA root
/// standing in for public trust and a resolver that sends the
/// dialed hostname to `resolve_to` (the port comes from the
/// dialed address). Production callers always get the webpki
/// roots and system DNS via [`agent_for_address`]; there is no
/// production-reachable trust or resolver override.
#[cfg(test)]
pub(crate) fn agent_for_address_with_test_trust(
    address: &str,
    pin: Option<&str>,
    timeout: std::time::Duration,
    test_ca_der: &[u8],
    resolve_to: std::net::SocketAddr,
) -> std::result::Result<ureq::Agent, String> {
    test_trust_agent(
        ureq::AgentBuilder::new().timeout(timeout),
        address,
        pin,
        test_ca_der,
        resolve_to,
    )
}

/// [`stall_agent_for_address`] under test trust.
#[cfg(test)]
pub(crate) fn stall_agent_for_address_with_test_trust(
    address: &str,
    pin: Option<&str>,
    stall: std::time::Duration,
    test_ca_der: &[u8],
    resolve_to: std::net::SocketAddr,
) -> std::result::Result<ureq::Agent, String> {
    test_trust_agent(
        stall_limits(ureq::AgentBuilder::new(), stall),
        address,
        pin,
        test_ca_der,
        resolve_to,
    )
}

#[cfg(test)]
fn test_trust_agent(
    builder: ureq::AgentBuilder,
    address: &str,
    pin: Option<&str>,
    test_ca_der: &[u8],
    resolve_to: std::net::SocketAddr,
) -> std::result::Result<ureq::Agent, String> {
    Ok(builder
        .tls_config(client_config_for_address_inner(
            address,
            pin,
            Some(test_ca_der),
        )?)
        .resolver(move |netloc: &str| {
            let port = netloc
                .rsplit(':')
                .next()
                .and_then(|p| p.parse::<u16>().ok())
                .unwrap_or(resolve_to.port());
            Ok(vec![std::net::SocketAddr::new(resolve_to.ip(), port)])
        })
        .build())
}

/// Bootstrap-only client that records the peer cert pin in `observed`.
pub fn observed_client_config(observed: Arc<Mutex<Option<String>>>) -> Arc<ClientConfig> {
    Arc::new(
        ClientConfig::builder()
            .with_safe_defaults()
            .with_custom_certificate_verifier(Arc::new(ObservedVerifier { observed }))
            .with_no_client_auth(),
    )
}

#[derive(Debug)]
struct PinnedVerifier {
    expected: String,
}

impl ServerCertVerifier for PinnedVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &Certificate,
        _intermediates: &[Certificate],
        _server_name: &ServerName,
        _scts: &mut dyn Iterator<Item = &[u8]>,
        _ocsp_response: &[u8],
        _now: SystemTime,
    ) -> Result<ServerCertVerified, Error> {
        let hash = tls::hex_lower(&Sha256::digest(end_entity.0.as_slice()));
        if hash == self.expected {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(Error::General("certificate pin mismatch".into()))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &Certificate,
        _dss: &rustls21::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &Certificate,
        _dss: &rustls21::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ED25519,
            SignatureScheme::RSA_PSS_SHA256,
        ]
    }
}

#[derive(Debug)]
struct ObservedVerifier {
    observed: Arc<Mutex<Option<String>>>,
}

impl ServerCertVerifier for ObservedVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &Certificate,
        _intermediates: &[Certificate],
        _server_name: &ServerName,
        _scts: &mut dyn Iterator<Item = &[u8]>,
        _ocsp_response: &[u8],
        _now: SystemTime,
    ) -> Result<ServerCertVerified, Error> {
        let hash = tls::hex_lower(&Sha256::digest(end_entity.0.as_slice()));
        if let Ok(mut slot) = self.observed.lock() {
            *slot = Some(hash);
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &Certificate,
        _dss: &rustls21::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &Certificate,
        _dss: &rustls21::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        PinnedVerifier {
            expected: String::new(),
        }
        .supported_verify_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_address_kind_test_covers_bare_host_forms() {
        // The sync transport holds a bare hostname + port, not a
        // URL: the same one test must classify those forms.
        for public in ["founding.example.org", "devbox.tinyweb.win:443"] {
            assert!(is_public_hostname(public), "{public}");
        }
        for direct in [
            "10.0.0.2:8000",
            "box2.local:8000",
            "myserver",
            "myserver:8000",
            "localhost:8000",
            "[fd00::1]:8000",
            "",
        ] {
            assert!(!is_public_hostname(direct), "{direct}");
        }
    }

    #[test]
    fn ca_trust_builds_from_the_webpki_roots() {
        assert!(!webpki_roots::TLS_SERVER_ROOTS.is_empty());
        let _config = ca_client_config();
    }

    #[test]
    fn the_pinned_verifier_accepts_only_the_stored_hash() {
        let cert = Certificate(vec![1, 2, 3, 4]);
        let name = ServerName::try_from("box.example").unwrap();
        let verify = |expected: String| {
            PinnedVerifier { expected }.verify_server_cert(
                &cert,
                &[],
                &name,
                &mut std::iter::empty(),
                &[],
                SystemTime::now(),
            )
        };
        let stored = tls::hex_lower(&Sha256::digest(cert.0.as_slice()));
        assert!(verify(stored).is_ok());
        assert!(verify("00".repeat(32)).is_err());
    }
}