use std::fs;
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result, anyhow};
use rustls::crypto::aws_lc_rs::sign::any_supported_type;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use tracing::{info, warn};

/// Hot-reloadable TLS certificate resolver backed by `RwLock<Arc<CertifiedKey>>`.
///
/// Allows zero-downtime certificate rotation (e.g., from certbot/acme.sh renewals)
/// without restarting `windhop-server` or dropping active QUIC/TCP connections.
#[derive(Debug)]
pub struct HotReloadCertResolver {
    current: Arc<RwLock<Arc<CertifiedKey>>>,
}

impl HotReloadCertResolver {
    /// Loads PEM certificate chain and private key from disk and optionally spawns a
    /// periodic file-mtime hot-reload background task.
    pub fn from_files(
        cert_path: PathBuf,
        key_path: PathBuf,
        reload_interval: Duration,
    ) -> Result<Arc<Self>> {
        let initial = load_certified_key_from_files(&cert_path, &key_path)?;
        let current = Arc::new(RwLock::new(Arc::new(initial)));
        let resolver = Arc::new(Self {
            current: current.clone(),
        });

        if !reload_interval.is_zero() {
            let mut last_cert_mtime = file_mtime(&cert_path);
            let mut last_key_mtime = file_mtime(&key_path);
            tokio::spawn(async move {
                let mut ticker = tokio::time::interval(reload_interval);
                ticker.tick().await; // skip immediate first tick
                loop {
                    ticker.tick().await;
                    let cur_cert_mtime = file_mtime(&cert_path);
                    let cur_key_mtime = file_mtime(&key_path);
                    if cur_cert_mtime != last_cert_mtime || cur_key_mtime != last_key_mtime {
                        match load_certified_key_from_files(&cert_path, &key_path) {
                            Ok(new_key) => {
                                if let Ok(mut guard) = current.write() {
                                    *guard = Arc::new(new_key);
                                }
                                last_cert_mtime = cur_cert_mtime;
                                last_key_mtime = cur_key_mtime;
                                info!(
                                    cert = %cert_path.display(),
                                    "reloaded TLS certificate from disk"
                                );
                            }
                            Err(err) => {
                                warn!(
                                    cert = %cert_path.display(),
                                    error = %err,
                                    "failed to hot-reload TLS certificate; keeping previous cert"
                                );
                            }
                        }
                    }
                }
            });
        }

        Ok(resolver)
    }

    /// Creates a resolver from in-memory PEM bytes (primarily for integration tests or ACME).
    pub fn from_pem_bytes(cert_pem: &[u8], key_pem: &[u8]) -> Result<Arc<Self>> {
        let key = load_certified_key_from_pem(cert_pem, key_pem)?;
        Ok(Arc::new(Self {
            current: Arc::new(RwLock::new(Arc::new(key))),
        }))
    }

    /// Hot-swaps the active certificate in memory from PEM bytes without dropping connections.
    pub fn update_from_pem(&self, cert_pem: &[u8], key_pem: &[u8]) -> Result<()> {
        let new_key = load_certified_key_from_pem(cert_pem, key_pem)?;
        if let Ok(mut guard) = self.current.write() {
            *guard = Arc::new(new_key);
        }
        Ok(())
    }
}

impl ResolvesServerCert for HotReloadCertResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.current.read().ok().map(|guard| Arc::clone(&guard))
    }
}

fn file_mtime(path: &Path) -> Option<SystemTime> {
    fs::metadata(path).and_then(|m| m.modified()).ok()
}

fn load_certified_key_from_files(cert_path: &Path, key_path: &Path) -> Result<CertifiedKey> {
    let cert_bytes = fs::read(cert_path)
        .with_context(|| format!("failed to read cert file: {}", cert_path.display()))?;
    let key_bytes = fs::read(key_path)
        .with_context(|| format!("failed to read key file: {}", key_path.display()))?;
    load_certified_key_from_pem(&cert_bytes, &key_bytes)
}

fn load_certified_key_from_pem(cert_pem: &[u8], key_pem: &[u8]) -> Result<CertifiedKey> {
    let mut cert_reader = BufReader::new(cert_pem);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("failed to parse PEM certificates")?;
    if certs.is_empty() {
        return Err(anyhow!("no certificates found in PEM data"));
    }

    let mut key_reader = BufReader::new(key_pem);
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_reader)
        .context("failed to parse PEM private key")?
        .ok_or_else(|| anyhow!("no private key found in PEM data"))?;

    let signing_key =
        any_supported_type(&key).map_err(|e| anyhow!("unsupported private key type: {e}"))?;
    Ok(CertifiedKey::new(certs, signing_key))
}

/// Builds a TLS 1.3 `rustls::ServerConfig` with the given ALPN protocols and cert resolver.
pub fn build_rustls_server_config(
    cert_resolver: Arc<dyn ResolvesServerCert>,
    alpn_protocols: Vec<Vec<u8>>,
) -> Result<rustls::ServerConfig> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut tls_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .context("failed to configure TLS 1.3")?
        .with_no_client_auth()
        .with_cert_resolver(cert_resolver);
    tls_cfg.alpn_protocols = alpn_protocols;
    tls_cfg.max_early_data_size = 0;
    Ok(tls_cfg)
}
