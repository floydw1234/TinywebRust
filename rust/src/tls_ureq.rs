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