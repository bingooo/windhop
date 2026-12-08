//! Built-in pure-Rust ACME (RFC 8555 / Let's Encrypt) automatic certificate manager.
//!
//! Keeps deployment zero-dependency: when `acme_domain` is set in `server.toml`,
//! `windhop-server` automatically obtains and renews a Let's Encrypt certificate
//! using an **ephemeral** HTTP-01 challenge listener that only binds port 80 for
//! the few seconds needed during issuance/renewal, then immediately closes it.

use std::collections::HashMap;
use std::fs;
use std::io::BufReader;
#[cfg(test)]
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, ChallengeType, Identifier, LetsEncrypt,
    NewAccount, NewOrder, OrderStatus, RetryPolicy,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tracing::{info, warn};
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::FromDer;

use crate::cert::HotReloadCertResolver;

/// Renew certificates automatically when fewer than 30 days remain.
const RENEW_BEFORE_SECS: i64 = 30 * 24 * 60 * 60;
/// Periodic check interval for the background renewal loop (12 hours).
const RENEW_CHECK_INTERVAL: Duration = Duration::from_secs(12 * 60 * 60);
/// Retry delay if an automatic background renewal attempt fails (1 hour).
const RENEW_RETRY_INTERVAL: Duration = Duration::from_secs(60 * 60);

#[derive(Clone, Debug)]
pub struct AcmeOptions {
    pub domain: String,
    pub email: Option<String>,
    pub cache_dir: PathBuf,
    pub http_listen: String,
    pub staging: bool,
}

impl AcmeOptions {
    fn domain_dir(&self) -> PathBuf {
        let safe_domain: String = self
            .domain
            .trim()
            .to_ascii_lowercase()
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        self.cache_dir.join(safe_domain)
    }

    fn account_path(&self) -> PathBuf {
        let filename = if self.staging {
            "account-staging.json"
        } else {
            "account.json"
        };
        self.cache_dir.join(filename)
    }

    fn cert_path(&self) -> PathBuf {
        self.domain_dir().join("fullchain.pem")
    }

    fn key_path(&self) -> PathBuf {
        self.domain_dir().join("privkey.pem")
    }
}

/// Initializes a `HotReloadCertResolver` backed by built-in Let's Encrypt ACME HTTP-01
/// and spawns a quiet background auto-renewal task.
pub async fn init_acme_resolver(opts: AcmeOptions) -> Result<Arc<HotReloadCertResolver>> {
    let domain = opts.domain.trim().to_ascii_lowercase();
    if domain.is_empty() {
        bail!("`acme_domain` must not be empty");
    }
    let opts = AcmeOptions { domain, ..opts };

    fs::create_dir_all(opts.domain_dir()).with_context(|| {
        format!(
            "failed to create ACME cache directory: {}",
            opts.domain_dir().display()
        )
    })?;

    let (cert_pem, key_pem) = match load_cached_pair(&opts) {
        Some((c, k)) if !cert_needs_renewal(&c, &opts.domain) => {
            info!(
                domain = %opts.domain,
                cert = %opts.cert_path().display(),
                "loaded valid cached ACME certificate (skipping port 80 challenge)"
            );
            (c, k)
        }
        existing => {
            if existing.is_some() {
                info!(
                    domain = %opts.domain,
                    "cached ACME certificate is expiring soon; renewing via HTTP-01"
                );
            } else {
                info!(
                    domain = %opts.domain,
                    http_listen = %opts.http_listen,
                    staging = opts.staging,
                    "no cached certificate found; provisioning via Let's Encrypt HTTP-01"
                );
            }
            match provision_http01(&opts).await {
                Ok(pair) => pair,
                Err(err) => {
                    // If we still have an unexpired (though <30d) cached cert on startup,
                    // keep serving it and let the background loop retry renewal!
                    if let Some((c, k)) = existing {
                        if !cert_is_expired(&c) {
                            warn!(
                                domain = %opts.domain,
                                error = %err,
                                "ACME renewal at startup failed; using existing unexpired certificate and retrying in background"
                            );
                            (c, k)
                        } else {
                            return Err(err);
                        }
                    } else {
                        return Err(err);
                    }
                }
            }
        }
    };

    let resolver = HotReloadCertResolver::from_pem_bytes(cert_pem.as_bytes(), key_pem.as_bytes())?;

    // Spawn quiet background renewal task (zero downtime hot-swap on renewal).
    let bg_resolver = resolver.clone();
    tokio::spawn(async move {
        let mut next_wait = RENEW_CHECK_INTERVAL;
        loop {
            tokio::time::sleep(next_wait).await;
            let needs = match load_cached_pair(&opts) {
                Some((c, _)) => cert_needs_renewal(&c, &opts.domain),
                None => true,
            };
            if !needs {
                next_wait = RENEW_CHECK_INTERVAL;
                continue;
            }
            info!(
                domain = %opts.domain,
                "ACME certificate approaching expiry; starting background HTTP-01 renewal"
            );
            match provision_http01(&opts).await {
                Ok((new_cert, new_key)) => {
                    if let Err(err) =
                        bg_resolver.update_from_pem(new_cert.as_bytes(), new_key.as_bytes())
                    {
                        warn!(error = %err, "failed to hot-swap renewed ACME certificate");
                        next_wait = RENEW_RETRY_INTERVAL;
                    } else {
                        info!(
                            domain = %opts.domain,
                            "renewed and hot-swapped ACME certificate with zero downtime"
                        );
                        next_wait = RENEW_CHECK_INTERVAL;
                    }
                }
                Err(err) => {
                    warn!(
                        domain = %opts.domain,
                        error = %err,
                        "background ACME renewal failed; will retry in 1 hour"
                    );
                    next_wait = RENEW_RETRY_INTERVAL;
                }
            }
        }
    });

    Ok(resolver)
}

fn load_cached_pair(opts: &AcmeOptions) -> Option<(String, String)> {
    let cert = fs::read_to_string(opts.cert_path()).ok()?;
    let key = fs::read_to_string(opts.key_path()).ok()?;
    if cert.trim().is_empty() || key.trim().is_empty() {
        return None;
    }
    Some((cert, key))
}

async fn load_or_create_account(opts: &AcmeOptions) -> Result<Account> {
    let account_path = opts.account_path();
    if let Ok(raw) = fs::read_to_string(&account_path) {
        if let Ok(creds) = serde_json::from_str::<AccountCredentials>(&raw) {
            match Account::builder()
                .context("failed to build ACME HTTP client")?
                .from_credentials(creds)
                .await
            {
                Ok(account) => return Ok(account),
                Err(err) => {
                    warn!(
                        error = %err,
                        "failed to restore cached ACME account credentials; registering a fresh account"
                    );
                }
            }
        }
    }

    let directory_url = if opts.staging {
        LetsEncrypt::Staging.url()
    } else {
        LetsEncrypt::Production.url()
    };

    let contact_owned: Option<String> = opts
        .email
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|e| {
            if e.starts_with("mailto:") {
                e.to_string()
            } else {
                format!("mailto:{e}")
            }
        });
    let contact_refs: Vec<&str> = contact_owned.as_deref().into_iter().collect();

    let (account, credentials) = Account::builder()
        .context("failed to build ACME HTTP client")?
        .create(
            &NewAccount {
                contact: &contact_refs,
                terms_of_service_agreed: true,
                only_return_existing: false,
            },
            directory_url.to_owned(),
            None,
        )
        .await
        .context("failed to register ACME account with Let's Encrypt")?;

    let json = serde_json::to_string_pretty(&credentials)?;
    write_secret_file(&account_path, json.as_bytes())?;
    Ok(account)
}

async fn provision_http01(opts: &AcmeOptions) -> Result<(String, String)> {
    let account = load_or_create_account(opts).await?;

    let identifiers = [Identifier::Dns(opts.domain.clone())];
    let mut order = account
        .new_order(&NewOrder::new(&identifiers))
        .await
        .context("failed to create ACME certificate order")?;

    let tokens: Arc<RwLock<HashMap<String, String>>> = Arc::new(RwLock::new(HashMap::new()));
    let mut http_server: Option<EphemeralHttp01Server> = None;

    let mut authorizations = order.authorizations();
    while let Some(res) = authorizations.next().await {
        let mut authz = res.context("failed to fetch ACME authorization")?;
        match authz.status {
            AuthorizationStatus::Valid => continue,
            AuthorizationStatus::Pending => {}
            other => bail!("unexpected ACME authorization status: {other:?}"),
        }

        let mut challenge = authz
            .challenge(ChallengeType::Http01)
            .ok_or_else(|| anyhow!("ACME server did not offer HTTP-01 challenge"))?;

        let token = challenge.token.clone();
        let key_auth = challenge.key_authorization().as_str().to_owned();
        tokens.write().unwrap().insert(token, key_auth);

        // Bind ephemeral port 80 only when at least one pending HTTP-01 challenge exists.
        if http_server.is_none() {
            http_server = Some(
                EphemeralHttp01Server::start(&opts.http_listen, tokens.clone())
                    .await
                    .with_context(|| {
                        format!(
                            "failed to bind ephemeral HTTP-01 listener on {} \
                             (ensure port 80 is free and open, or configure `cert_path`/`key_path` manually)",
                            opts.http_listen
                        )
                    })?,
            );
        }

        challenge
            .set_ready()
            .await
            .context("failed to notify ACME server that HTTP-01 challenge is ready")?;
    }

    let status = order
        .poll_ready(&RetryPolicy::default())
        .await
        .context("ACME HTTP-01 validation failed (check DNS record and port 80 firewall)")?;

    // Release port 80 immediately once authorization finishes!
    drop(http_server);

    if status != OrderStatus::Ready {
        bail!(
            "ACME order did not become ready (status: {status:?}); check that DNS for {} points to this server and TCP port 80 is reachable",
            opts.domain
        );
    }

    let private_key_pem = order
        .finalize()
        .await
        .context("failed to finalize ACME certificate order")?;
    let cert_chain_pem = order
        .poll_certificate(&RetryPolicy::default())
        .await
        .context("failed to download issued certificate chain from Let's Encrypt")?;

    fs::create_dir_all(opts.domain_dir())?;
    write_public_file(&opts.cert_path(), cert_chain_pem.as_bytes())?;
    write_secret_file(&opts.key_path(), private_key_pem.as_bytes())?;

    info!(
        domain = %opts.domain,
        cert = %opts.cert_path().display(),
        "successfully obtained and saved Let's Encrypt certificate"
    );
    Ok((cert_chain_pem, private_key_pem))
}

struct EphemeralHttp01Server {
    shutdown: Option<oneshot::Sender<()>>,
    #[cfg(test)]
    local_addr: SocketAddr,
}

impl EphemeralHttp01Server {
    async fn start(listen_addr: &str, tokens: Arc<RwLock<HashMap<String, String>>>) -> Result<Self> {
        let listener = match TcpListener::bind(listen_addr).await {
            Ok(l) => l,
            Err(err) if listen_addr.starts_with("[::]:") => {
                let port = &listen_addr["[::]:".len()..];
                let v4_addr = format!("0.0.0.0:{port}");
                TcpListener::bind(&v4_addr).await.map_err(|_| err)?
            }
            Err(err) => return Err(err.into()),
        };
        let local_addr = listener.local_addr()?;
        info!(addr = %local_addr, "started ephemeral HTTP-01 ACME challenge listener");

        let (tx, mut rx) = oneshot::channel::<()>();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut rx => break,
                    accept = listener.accept() => {
                        let Ok((mut stream, _peer)) = accept else {
                            break;
                        };
                        let tokens = tokens.clone();
                        tokio::spawn(async move {
                            let mut buf = [0u8; 2048];
                            let Ok(Ok(n)) = tokio::time::timeout(
                                Duration::from_secs(5),
                                stream.read(&mut buf),
                            ).await else {
                                return;
                            };
                            if n == 0 {
                                return;
                            }
                            let req = String::from_utf8_lossy(&buf[..n]);
                            let path = req
                                .lines()
                                .next()
                                .and_then(|line| line.split_whitespace().nth(1))
                                .unwrap_or("");
                            let prefix = "/.well-known/acme-challenge/";
                            if let Some(token) = path.strip_prefix(prefix) {
                                let token = token.split('?').next().unwrap_or(token);
                                let body = tokens.read().ok().and_then(|m| m.get(token).cloned());
                                if let Some(body) = body {
                                    let resp = format!(
                                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                        body.len(),
                                        body
                                    );
                                    let _ = stream.write_all(resp.as_bytes()).await;
                                    let _ = stream.shutdown().await;
                                    return;
                                }
                            }
                            let resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nNot Found";
                            let _ = stream.write_all(resp.as_bytes()).await;
                            let _ = stream.shutdown().await;
                        });
                    }
                }
            }
            info!(addr = %local_addr, "stopped ephemeral HTTP-01 ACME challenge listener");
        });

        Ok(Self {
            shutdown: Some(tx),
            #[cfg(test)]
            local_addr,
        })
    }

    #[cfg(test)]
    fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }
}

impl Drop for EphemeralHttp01Server {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
    }
}

/// Returns `true` if the leaf certificate in `cert_pem` cannot be parsed, does not cover
/// `expected_domain`, or expires within [`RENEW_BEFORE_SECS`] (30 days).
pub fn cert_needs_renewal(cert_pem: &str, expected_domain: &str) -> bool {
    let Some((not_after_unix, matches_domain)) = inspect_leaf_cert(cert_pem, expected_domain)
    else {
        return true;
    };
    if !matches_domain {
        return true;
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    not_after_unix - now <= RENEW_BEFORE_SECS
}

fn cert_is_expired(cert_pem: &str) -> bool {
    let Some((not_after_unix, _)) = inspect_leaf_cert(cert_pem, "") else {
        return true;
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    not_after_unix <= now
}

fn inspect_leaf_cert(cert_pem: &str, expected_domain: &str) -> Option<(i64, bool)> {
    let mut reader = BufReader::new(cert_pem.as_bytes());
    let first_der = rustls_pemfile::certs(&mut reader).next()?.ok()?;
    let (_, cert) = x509_parser::certificate::X509Certificate::from_der(first_der.as_ref()).ok()?;
    let not_after = cert.validity().not_after.timestamp();

    if expected_domain.is_empty() {
        return Some((not_after, true));
    }
    let want = expected_domain.trim().to_ascii_lowercase();
    let mut matched = false;
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for name in &san.value.general_names {
            if let GeneralName::DNSName(dns) = name {
                if dns.eq_ignore_ascii_case(&want) {
                    matched = true;
                    break;
                }
            }
        }
    }
    if !matched {
        for cn in cert.subject().iter_common_name() {
            if let Ok(val) = cn.as_str() {
                if val.eq_ignore_ascii_case(&want) {
                    matched = true;
                    break;
                }
            }
        }
    }
    Some((not_after, matched))
}

fn write_public_file(path: &Path, data: &[u8]) -> Result<()> {
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, data)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

fn write_secret_file(path: &Path, data: &[u8]) -> Result<()> {
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, data)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renewal_check_validates_expiry_and_domain() {
        let cert = rcgen::generate_simple_self_signed(vec!["node.example.com".to_string()])
            .expect("generate self-signed");
        let pem = cert.cert.pem();

        // rcgen default validity is well beyond 30 days.
        assert!(!cert_needs_renewal(&pem, "node.example.com"));
        assert!(!cert_needs_renewal(&pem, "NODE.EXAMPLE.COM"));
        // Mismatched domain triggers renewal.
        assert!(cert_needs_renewal(&pem, "other.example.com"));
        // Corrupted PEM triggers renewal.
        assert!(cert_needs_renewal("not a pem", "node.example.com"));
    }

    #[tokio::test]
    async fn ephemeral_http01_responder_serves_token_and_stops_cleanly() {
        let tokens = Arc::new(RwLock::new(HashMap::from([(
            "tok123".to_string(),
            "tok123.thumbprint456".to_string(),
        )])));
        let srv = EphemeralHttp01Server::start("127.0.0.1:0", tokens)
            .await
            .expect("start http01 server");
        let addr = srv.local_addr();

        // Valid challenge path -> 200 OK
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(b"GET /.well-known/acme-challenge/tok123 HTTP/1.1\r\nHost: example.com\r\n\r\n")
            .await
            .unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK"));
        assert!(resp.ends_with("tok123.thumbprint456"));

        // Unknown token -> 404 Not Found
        let mut s2 = tokio::net::TcpStream::connect(addr).await.unwrap();
        s2.write_all(b"GET /.well-known/acme-challenge/missing HTTP/1.1\r\nHost: example.com\r\n\r\n")
            .await
            .unwrap();
        let mut resp2 = String::new();
        s2.read_to_string(&mut resp2).await.unwrap();
        assert!(resp2.starts_with("HTTP/1.1 404 Not Found"));

        drop(srv);
    }
}
