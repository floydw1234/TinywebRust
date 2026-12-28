//! Whom the box trusts when it calls out over `ureq` (the sync HTTP
//! client): other boxes and the hosted services.

use std::sync::{Arc, Mutex};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{ring, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error, RootCertStore, SignatureScheme};
use sha2::{Digest, Sha256};

use crate::tls;

fn config_builder() -> rustls::ConfigBuilder<ClientConfig, rustls::WantsVerifier> {
    ClientConfig::builder_with_provider(Arc::new(ring::default_provider()))
        .with_safe_default_protocol_versions()
        .expect("ring speaks the default TLS versions")
}

fn config_with(verifier: OneCertificate) -> Arc<ClientConfig> {
    Arc::new(
        config_builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth(),
    )
}

/// TLS client that pins a peer box certificate.
pub fn pinned_client_config(expected_sha256: &str) -> Arc<ClientConfig> {
    config_with(OneCertificate::Pinned(expected_sha256.to_string()))
}

/// Web trust: the Mozilla (webpki) roots, verified for the dialed
/// hostname, with a test's own root beside them.
fn ca_client_config(test_root_der: Option<&[u8]>) -> Arc<ClientConfig> {
    let mut roots = RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
    if let Some(der) = test_root_der {
        let _ = roots.add(CertificateDer::from(der.to_vec()));
    }
    Arc::new(config_builder().with_root_certificates(roots).with_no_client_auth())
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
        return Ok(ca_client_config(test_root_der));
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
    config_with(OneCertificate::Observed(observed))
}

/// A box known by its certificate alone, with no authority behind it.
/// Certificates are public, so the box at the other end must also show
/// it holds this one's key: the handshake's signature is always checked.
#[derive(Debug)]
enum OneCertificate {
    /// Only the certificate with this hash.
    Pinned(String),
    /// Whatever certificate it is, its hash noted here.
    Observed(Arc<Mutex<Option<String>>>),
}

impl ServerCertVerifier for OneCertificate {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let hash = tls::hex_lower(&Sha256::digest(end_entity.as_ref()));
        match self {
            OneCertificate::Pinned(expected) if hash != *expected => {
                return Err(Error::General("certificate pin mismatch".into()));
            }
            OneCertificate::Pinned(_) => {}
            OneCertificate::Observed(observed) => {
                if let Ok(mut slot) = observed.lock() {
                    *slot = Some(hash);
                }
            }
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(message, cert, dss, &ring::default_provider().signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(message, cert, dss, &ring::default_provider().signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        ring::default_provider().signature_verification_algorithms.supported_schemes()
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
        let _config = ca_client_config(None);
    }

    /// A box answering with `cert` while holding `key`; its address.
    fn box_with(cert: &CertificateDer<'static>, key: Vec<u8>) -> std::net::SocketAddr {
        #[derive(Debug)]
        struct Whatever(Arc<rustls::sign::CertifiedKey>);
        impl rustls::server::ResolvesServerCert for Whatever {
            fn resolve(&self, _: rustls::server::ClientHello<'_>) -> Option<Arc<rustls::sign::CertifiedKey>> {
                Some(Arc::clone(&self.0))
            }
        }
        let key = rustls::pki_types::PrivateKeyDer::try_from(key).unwrap();
        let signer = ring::sign::any_supported_type(&key).unwrap();
        let certified = rustls::sign::CertifiedKey::new(vec![cert.clone()], signer);
        let config = Arc::new(
            rustls::ServerConfig::builder_with_provider(Arc::new(ring::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(Whatever(Arc::new(certified)))),
        );
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            use std::io::{Read, Write};
            for stream in listener.incoming().flatten() {
                let Ok(mut tls) = tls::accept_tls_connection(&config, stream) else { continue };
                let _ = tls.read(&mut [0u8; 1024]);
                let _ = tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
                tls.conn.send_close_notify();
                let _ = tls.conn.complete_io(&mut tls.sock);
            }
        });
        addr
    }

    /// Anyone can fetch a box's certificate and present it; only the
    /// box can sign with it.
    #[test]
    fn a_pinned_box_must_hold_its_certificates_key() {
        let mine = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let theirs = rcgen::KeyPair::generate().unwrap();
        let cert = mine.cert.der().clone();
        let pin = tls::hex_lower(&Sha256::digest(cert.as_ref()));
        let call = |addr: std::net::SocketAddr, pin: &str| {
            let url = format!("https://{addr}/");
            agent_for_address(&url, Some(pin), std::time::Duration::from_secs(5))
                .unwrap()
                .get(&url)
                .call()
                .is_ok()
        };
        let real = box_with(&cert, mine.signing_key.serialize_der());
        assert!(call(real, &pin));
        assert!(!call(real, &"00".repeat(32)));
        let copy = box_with(&cert, theirs.serialize_der());
        assert!(!call(copy, &pin), "a copied certificate is not the box");

        let seen = Arc::new(Mutex::new(None));
        let look = |addr: std::net::SocketAddr| {
            ureq::AgentBuilder::new()
                .tls_config(observed_client_config(Arc::clone(&seen)))
                .build()
                .get(&format!("https://{addr}/"))
                .call()
                .is_ok()
        };
        assert!(look(real));
        assert_eq!(seen.lock().unwrap().as_deref(), Some(pin.as_str()));
        assert!(!look(copy));
    }
}
