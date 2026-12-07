//! Native `rustls` TLS/mTLS listener and HTTP/1.1 + WebSocket upgrade server for `pumice-hub`.

use std::future::Future;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use axum::Router;
use axum::body::Body;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio::net::TcpListener;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt as _;
use tracing::debug;

const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Load optional server TLS (and optional client mTLS) configuration into a [`TlsAcceptor`].
///
/// # Errors
/// Returns an error if only one of `cert_path`/`key_path` is provided, if `client_ca_path` is
/// supplied without server TLS, or if any PEM file fails validation.
pub fn load_tls_acceptor(
    cert_path: Option<&Path>,
    key_path: Option<&Path>,
    client_ca_path: Option<&Path>,
) -> Result<Option<TlsAcceptor>> {
    match (cert_path, key_path) {
        (None, None) => {
            if client_ca_path.is_some() {
                bail!("--tls-client-ca requires both --tls-cert and --tls-key");
            }
            Ok(None)
        }
        (Some(_), None) | (None, Some(_)) => {
            bail!("--tls-cert and --tls-key must be specified together");
        }
        (Some(cert_p), Some(key_p)) => {
            let mut certs = Vec::new();
            for item in CertificateDer::pem_file_iter(cert_p)
                .with_context(|| format!("opening TLS cert file {}", cert_p.display()))?
            {
                certs.push(item.with_context(|| format!("parsing cert in {}", cert_p.display()))?);
            }
            if certs.is_empty() {
                bail!(
                    "TLS certificate file {} contained no certificates",
                    cert_p.display()
                );
            }

            let key = PrivateKeyDer::from_pem_file(key_p)
                .with_context(|| format!("loading TLS private key {}", key_p.display()))?;
            let provider = Arc::new(default_provider());

            let builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
                .with_safe_default_protocol_versions()
                .context("configuring TLS protocol versions")?;

            let mut server_cfg = if let Some(ca_p) = client_ca_path {
                let mut roots = RootCertStore::empty();
                let mut ca_count = 0_usize;
                for item in CertificateDer::pem_file_iter(ca_p)
                    .with_context(|| format!("opening client CA file {}", ca_p.display()))?
                {
                    let der =
                        item.with_context(|| format!("parsing client CA in {}", ca_p.display()))?;
                    roots.add(der).context("adding client CA certificate")?;
                    ca_count += 1;
                }
                if ca_count == 0 {
                    bail!(
                        "--tls-client-ca {} contained no certificates",
                        ca_p.display()
                    );
                }
                let verifier =
                    WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
                        .build()
                        .context("building mTLS client verifier")?;
                builder
                    .with_client_cert_verifier(verifier)
                    .with_single_cert(certs, key)
                    .context("configuring server mTLS certificate")?
            } else {
                builder
                    .with_no_client_auth()
                    .with_single_cert(certs, key)
                    .context("configuring server TLS certificate")?
            };

            // Keep HTTP/1.1 ALPN so RFC 6455 WebSocket upgrades work reliably across clients.
            server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
            Ok(Some(TlsAcceptor::from(Arc::new(server_cfg))))
        }
    }
}

/// Serve `app` over TLS (including HTTP/1.1 upgrades for WebSocket tunnels) until `shutdown` resolves.
///
/// # Errors
/// Returns an error if the accept loop encounters a fatal I/O failure.
pub async fn serve_tls_with_shutdown<F>(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    app: Router,
    shutdown: F,
) -> Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            accepted = listener.accept() => {
                let (tcp, peer) = match accepted {
                    Ok(pair) => pair,
                    Err(err) => {
                        debug!(error = %err, "TLS accept error");
                        continue;
                    }
                };
                let acceptor_clone = acceptor.clone();
                let app_clone = app.clone();
                tokio::spawn(async move {
                    let tls_stream = match timeout(TLS_HANDSHAKE_TIMEOUT, acceptor_clone.accept(tcp)).await {
                        Ok(Ok(s)) => s,
                        Ok(Err(err)) => {
                            debug!(%peer, error = %err, "TLS handshake failed");
                            return;
                        }
                        Err(_) => {
                            debug!(%peer, "TLS handshake timed out");
                            return;
                        }
                    };
                    let io = TokioIo::new(tls_stream);
                    let svc = service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                        let router = app_clone.clone();
                        async move { router.oneshot(req.map(Body::new)).await }
                    });
                    if let Err(err) = http1::Builder::new()
                        .serve_connection(io, svc)
                        .with_upgrades()
                        .await
                    {
                        debug!(%peer, error = %err, "TLS HTTP connection ended");
                    }
                });
            }
        }
    }
    Ok(())
}
