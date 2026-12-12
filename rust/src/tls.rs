//! Self-signed TLS identity for the box HTTP API (audit: encrypt
//! phone-to-box traffic). Certificate and key live under
//! `state/keys/` and are reused across restarts so the SHA-256
//! fingerprint stays stable for pinning.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::{Arc, Mutex};

use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair};
use rustls::pki_types::CertificateDer;
use rustls::server::WebPkiClientVerifier;
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use rustls_pemfile::{certs, private_key};
use sha2::{Digest, Sha256};

pub const TLS_CERT_FILENAME: &str = "tls_cert.pem";
pub const TLS_KEY_FILENAME: &str = "tls_key.pem";

/// Loaded or freshly generated box TLS material.
pub struct NodeTlsIdentity {
    /// Lowercase hex SHA-256 over the certificate DER (pinning value).
    pub cert_sha256: String,
    server_config: Arc<ServerConfig>,
}

impl NodeTlsIdentity {
    pub fn server_config(&self) -> Arc<ServerConfig> {
        Arc::clone(&self.server_config)
    }
}

/// Load existing TLS files or create a self-signed certificate on
/// first run. The key file is written mode `600` on Unix.
pub fn ensure_node_tls_identity(keys_dir: &Path) -> std::io::Result<NodeTlsIdentity> {
    let cert_path = keys_dir.join(TLS_CERT_FILENAME);
    let key_path = keys_dir.join(TLS_KEY_FILENAME);
    // Guard before touching the filesystem: when either file is
    // missing a write will follow, so refuse a bad target before
    // creating any directory at it. Existing files are read-only
    // here and stay unaffected.
    if !(cert_path.is_file() && key_path.is_file()) {
        for path in [&cert_path, &key_path] {
            crate::keystore::check_key_write_path(path).map_err(|e| {
                eprintln!("tls: REFUSED TLS key write outside designated key directory: {e}");
                std::io::Error::other(e.to_string())
            })?;
        }
    }
    fs::create_dir_all(keys_dir)?;

    let (cert_pem, key_pem) = if cert_path.is_file() && key_path.is_file() {
        (
            fs::read(&cert_path)?,
            fs::read(&key_path)?,
        )
    } else {
        let (cert_pem, key_pem) = generate_self_signed_pem()?;
        write_secret_file(&cert_path, &cert_pem, 0o644)?;
        write_secret_file(&key_path, &key_pem, 0o600)?;
        (cert_pem.into_bytes(), key_pem.into_bytes())
    };

    let cert_sha256 = cert_sha256_hex(&cert_pem)?;
    let server_config = build_server_config(&cert_pem, &key_pem)?;
    Ok(NodeTlsIdentity {
        cert_sha256,
        server_config,
    })
}

fn generate_self_signed_pem() -> std::io::Result<(String, String)> {
    let key_pair = KeyPair::generate().map_err(|e| std::io::Error::other(e.to_string()))?;
    let mut params = CertificateParams::default();
    params.distinguished_name = DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::CommonName, "TinyWeb Node");
    params
        .subject_alt_names
        .push(rcgen::SanType::DnsName("localhost".try_into().unwrap()));
    params
        .subject_alt_names
        .push(rcgen::SanType::DnsName("tinyweb".try_into().unwrap()));
    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    Ok((cert.pem(), key_pair.serialize_pem()))
}

fn write_secret_file(path: &Path, contents: &str, mode: u32) -> std::io::Result<()> {
    // Key-storage guard: TLS private keys (and their cert) are key
    // material and may only be written inside the designated key
    // directory (or the temp dir in tests). Refuse loudly otherwise.
    crate::keystore::check_key_write_path(path).map_err(|e| {
        eprintln!("tls: REFUSED TLS key write outside designated key directory: {e}");
        std::io::Error::other(e.to_string())
    })?;
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)?;
    file.write_all(contents.as_bytes())?;
    file.sync_all()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
    }
    Ok(())
}

fn cert_sha256_hex(cert_pem: &[u8]) -> std::io::Result<String> {
    let mut reader = cert_pem;
    let der = certs(&mut reader)
        .next()
        .transpose()
        .map_err(|e| std::io::Error::other(e.to_string()))?
        .ok_or_else(|| std::io::Error::other("TLS certificate PEM is empty"))?;
    let hash = Sha256::digest(der.as_ref());
    Ok(hex_lower(&hash))
}

pub fn hex_lower(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len() * 2);
    for byte in data {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// True when `s` is a 64-char lowercase/uppercase hex SHA-256 pin.
pub fn is_tls_pin_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Install the ring crypto provider once (required for rustls clients).
pub fn ensure_rustls_crypto_provider() {
    static INSTALLED: std::sync::Once = std::sync::Once::new();
    INSTALLED.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// Refuse the handshake unless the peer certificate DER matches `expected`.
#[derive(Debug)]
pub struct PinnedServerCertVerifier {
    pub expected: String,
}

impl rustls::client::danger::ServerCertVerifier for PinnedServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let hash = hex_lower(&Sha256::digest(end_entity.as_ref()));
        if hash == self.expected {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General("certificate pin mismatch".into()))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// First-contact bootstrap only: records the presented certificate pin
/// and accepts the handshake. The caller must compare the observed pin
/// to an out-of-band value (e.g. `GET /node/info` `tls_cert_sha256`).
#[derive(Debug)]
pub struct ObservedServerCertVerifier {
    observed: Arc<Mutex<Option<String>>>,
}

impl ObservedServerCertVerifier {
    pub fn new(observed: Arc<Mutex<Option<String>>>) -> Self {
        Self { observed }
    }
}

impl rustls::client::danger::ServerCertVerifier for ObservedServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let hash = hex_lower(&Sha256::digest(end_entity.as_ref()));
        if let Ok(mut slot) = self.observed.lock() {
            *slot = Some(hash);
        }
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn client_config_with_verifier(
    verifier: Arc<dyn rustls::client::danger::ServerCertVerifier>,
) -> Arc<rustls::ClientConfig> {
    ensure_rustls_crypto_provider();
    Arc::new(
        rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth(),
    )
}

/// TLS client config that pins a single peer box certificate.
pub fn pinned_client_config(expected_sha256: &str) -> Arc<rustls::ClientConfig> {
    client_config_with_verifier(Arc::new(PinnedServerCertVerifier {
        expected: expected_sha256.to_string(),
    }))
}

/// TLS client for bootstrap `/node/info` fetch; stores the cert pin in `observed`.
pub fn observed_client_config(observed: Arc<Mutex<Option<String>>>) -> Arc<rustls::ClientConfig> {
    client_config_with_verifier(Arc::new(ObservedServerCertVerifier::new(observed)))
}

fn build_server_config(cert_pem: &[u8], key_pem: &[u8]) -> std::io::Result<Arc<ServerConfig>> {
    let mut cert_reader = cert_pem;
    let cert_chain: Vec<CertificateDer<'static>> = certs(&mut cert_reader)
        .filter_map(|r| r.ok())
        .collect();
    if cert_chain.is_empty() {
        return Err(std::io::Error::other("no certificates in PEM"));
    }
    let mut key_reader = key_pem;
    let key = private_key(&mut key_reader)
        .map_err(|e| std::io::Error::other(e.to_string()))?
        .ok_or_else(|| std::io::Error::other("no private key in PEM"))?;
    ensure_rustls_crypto_provider();
    let client_verifier = WebPkiClientVerifier::no_client_auth();
    let config = ServerConfig::builder()
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(cert_chain, key)
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    Ok(Arc::new(config))
}

/// Perform a TLS server handshake on `tcp`. Used by the API accept loop.
pub fn accept_tls_connection(
    config: &Arc<ServerConfig>,
    tcp: std::net::TcpStream,
) -> Result<StreamOwned<ServerConnection, std::net::TcpStream>, std::io::Error> {
    let conn = ServerConnection::new(Arc::clone(config))
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    let mut tls = StreamOwned::new(conn, tcp);
    tls.conn
        .complete_io(&mut tls.sock)
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    Ok(tls)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    pub(crate) fn tls_client_stream(
        addr: std::net::SocketAddr,
        cert_sha256: Option<&str>,
    ) -> rustls::StreamOwned<rustls::ClientConnection, std::net::TcpStream> {
        let config = if let Some(expected) = cert_sha256 {
            pinned_client_config(expected)
        } else {
            client_config_with_verifier(Arc::new(AcceptAnyVerifier))
        };
        let server_name = rustls::pki_types::ServerName::try_from("localhost".to_string())
            .expect("server name");
        let tcp = std::net::TcpStream::connect(addr).expect("connect");
        let conn = rustls::ClientConnection::new(config, server_name).unwrap();
        let mut stream = rustls::StreamOwned::new(conn, tcp);
        stream
            .conn
            .complete_io(&mut stream.sock)
            .expect("client handshake");
        stream
    }

    pub(crate) fn https_get_path(
        addr: std::net::SocketAddr,
        path: &str,
        cert_sha256: &str,
    ) -> (u16, String) {
        let mut stream = tls_client_stream(addr, Some(cert_sha256));
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => raw.extend_from_slice(&chunk[..n]),
                Err(e)
                    if e.kind() == std::io::ErrorKind::UnexpectedEof
                        || e.kind() == std::io::ErrorKind::ConnectionAborted =>
                {
                    break;
                }
                Err(e) => panic!("tls read: {e}"),
            }
        }
        let text = String::from_utf8_lossy(&raw).into_owned();
        let status: u16 = text
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let body_start = text.find("\r\n\r\n").unwrap() + 4;
        (status, text[body_start..].to_string())
    }

    #[derive(Debug)]
    struct AcceptAnyVerifier;

    impl rustls::client::danger::ServerCertVerifier for AcceptAnyVerifier {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &rustls::pki_types::ServerName<'_>,
            _ocsp_response: &[u8],
            _now: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            rustls::crypto::ring::default_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    #[test]
    fn tls_cert_persists_same_fingerprint_across_restarts() {
        let dir = std::env::temp_dir().join(format!(
            "tinyweb-tls-persist-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let first = ensure_node_tls_identity(&dir).unwrap();
        let second = ensure_node_tls_identity(&dir).unwrap();
        assert_eq!(first.cert_sha256, second.cert_sha256);
        assert_eq!(first.cert_sha256.len(), 64);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn https_health_serves_with_stable_fingerprint_field() {
        let dir = std::env::temp_dir().join(format!(
            "tinyweb-tls-server-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let tls = ensure_node_tls_identity(&dir).unwrap();
        let pin = tls.cert_sha256.clone();
        let config = tls.server_config();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let cfg = Arc::clone(&config);
        let pin_for_server = pin.clone();
        let handle = thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            let Ok(mut tls_stream) = accept_tls_connection(&cfg, tcp) else {
                return;
            };
            let mut buf = [0u8; 4096];
            let n = tls_stream.read(&mut buf).unwrap_or(0);
            if n == 0 {
                return;
            }
            let req = String::from_utf8_lossy(&buf[..n]);
            if !req.starts_with("GET /health") {
                return;
            }
            let body = format!(
                "{{\"status\":\"healthy\",\"service\":\"tinyweb\",\"tls_cert_sha256\":\"{pin_for_server}\"}}"
            );
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = tls_stream.write_all(resp.as_bytes());
            let _ = tls_stream.conn.send_close_notify();
        });

        let (status, body) = https_get_path(addr, "/health", &pin);
        handle.join().unwrap();
        assert_eq!(status, 200);
        let json: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            json.get("tls_cert_sha256").and_then(|v| v.as_str()),
            Some(pin.as_str())
        );
        let _ = fs::remove_dir_all(&dir);
    }
}