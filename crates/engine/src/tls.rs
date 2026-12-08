//! Client TLS 1.3 configuration using `rustls` + `aws-lc-rs`.

use std::io::BufReader;
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as RustlsError, RootCertStore, SignatureScheme};

/// Builds a TLS 1.3 `rustls::ClientConfig` with the specified ALPN protocols.
pub fn build_rustls_client_config(
    alpn_protocols: Vec<Vec<u8>>,
    ca_cert_path: Option<&Path>,
    insecure_skip_verify: bool,
) -> Result<rustls::ClientConfig> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());

    let mut cfg = if insecure_skip_verify {
        rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .context("failed to configure TLS 1.3")?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(InsecureSkipVerifier))
            .with_no_client_auth()
    } else {
        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

        let native = rustls_native_certs::load_native_certs();
        for cert in native.certs {
            let _ = root_store.add(cert);
        }

        if let Some(ca_path) = ca_cert_path {
            let pem = std::fs::read(ca_path)
                .with_context(|| format!("failed to read CA cert: {}", ca_path.display()))?;
            let mut reader = BufReader::new(&pem[..]);
            for cert in rustls_pemfile::certs(&mut reader) {
                let cert = cert.context("failed to parse CA cert PEM")?;
                root_store
                    .add(cert)
                    .context("failed to add CA cert to root store")?;
            }
        }

        rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .context("failed to configure TLS 1.3")?
            .with_root_certificates(root_store)
            .with_no_client_auth()
    };

    cfg.alpn_protocols = alpn_protocols;
    Ok(cfg)
}

#[derive(Debug)]
struct InsecureSkipVerifier;

impl ServerCertVerifier for InsecureSkipVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, RustlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}
