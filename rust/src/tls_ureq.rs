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

/// CA-trusting client: normal web trust against the Mozilla
/// (webpki) roots, verified for the dialed hostname. The same
/// construction `ureq` uses by default for the box's hosted
/// control-plane calls (push wake-ups, TURN credentials).
pub fn ca_client_config() -> Arc<ClientConfig> {
    let mut roots = rustls21::RootCertStore::empty();
    roots.add_trust_anchors(webpki_roots::TLS_SERVER_ROOTS.iter().map(|ta| {
        rustls21::OwnedTrustAnchor::from_subject_spki_name_constraints(
            ta.subject,
            ta.spki,
            ta.name_constraints,
        )
    }));
    Arc::new(
        ClientConfig::builder()
            .with_safe_defaults()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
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