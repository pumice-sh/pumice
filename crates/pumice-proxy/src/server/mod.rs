mod connect;
mod http_forward;
mod http_parse;
mod transport;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, UnixListener};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::JoinHandle;
use tracing::{debug, warn};

use crate::audit::{
    AuditDecision, AuditEvent, AuditSink, MetricsSnapshot, ProxyMetrics, TracingAuditSink,
};
use crate::config::ProxyLimits;
use crate::error::ProxyError;
use crate::resolver::{DnsResolver, SystemResolver};
use crate::sandbox::{SandboxId, SandboxProfile, SandboxRegistry};
use crate::tls::{EphemeralMitmCa, ProxyTlsInspector, UpstreamTlsConfig};

#[derive(Debug, Clone)]
pub(super) enum ProfileSource {
    Static(Arc<SandboxProfile>),
    Registry(SandboxRegistry),
}

impl ProfileSource {
    pub(super) fn resolve(&self, sandbox_id: &SandboxId) -> Option<Arc<SandboxProfile>> {
        match self {
            Self::Static(profile) => Some(Arc::clone(profile)),
            Self::Registry(registry) => registry.get(sandbox_id),
        }
    }
}

#[derive(Debug)]
pub(super) struct ProxyState {
    pub(super) sandbox_id: SandboxId,
    pub(super) profile_source: ProfileSource,
    pub(super) limits: ProxyLimits,
    pub(super) resolver: Arc<dyn DnsResolver>,
    pub(super) audit_sink: Arc<dyn AuditSink>,
    pub(super) metrics: Arc<ProxyMetrics>,
    pub(super) upstream_tls: UpstreamTlsConfig,
    pub(super) mitm_ca: Option<EphemeralMitmCa>,
}

impl ProxyState {
    pub(super) fn record_audit(
        &self,
        method: &Method,
        host: &str,
        port: u16,
        decision: AuditDecision,
    ) {
        self.audit_sink.record(AuditEvent::now(
            self.sandbox_id.as_str(),
            method.as_str(),
            host,
            port,
            decision,
        ));
    }
}

/// Configured host-side egress and secret-injection proxy ready to bind to TCP or Unix sockets.
#[derive(Debug)]
pub struct ProxyServer {
    state: Arc<ProxyState>,
}

impl ProxyServer {
    /// Start configuring a [`ProxyServer`] bound to a static [`SandboxProfile`].
    #[must_use]
    pub fn builder(sandbox_id: SandboxId, profile: SandboxProfile) -> ProxyServerBuilder {
        ProxyServerBuilder {
            sandbox_id,
            profile_source: ProfileSource::Static(Arc::new(profile)),
            limits: ProxyLimits::default(),
            resolver: Arc::new(SystemResolver::default()),
            audit_sink: Arc::new(TracingAuditSink),
            upstream_tls: None,
            mitm_ca: None,
        }
    }

    /// Start configuring a [`ProxyServer`] backed by a dynamic [`SandboxRegistry`].
    ///
    /// Policy or secret updates via [`SandboxRegistry::upsert`] take effect immediately for
    /// subsequent requests; removing the sandbox causes requests to fail closed with `403`.
    #[must_use]
    pub fn builder_with_registry(
        sandbox_id: SandboxId,
        registry: SandboxRegistry,
    ) -> ProxyServerBuilder {
        ProxyServerBuilder {
            sandbox_id,
            profile_source: ProfileSource::Registry(registry),
            limits: ProxyLimits::default(),
            resolver: Arc::new(SystemResolver::default()),
            audit_sink: Arc::new(TracingAuditSink),
            upstream_tls: None,
            mitm_ca: None,
        }
    }

    /// Inspect the active upstream TLS and opt-in MITM CA state on this server.
    #[must_use]
    pub fn tls_inspector(&self) -> ProxyTlsInspector {
        ProxyTlsInspector::new(&self.state.upstream_tls, self.state.mitm_ca.as_ref())
    }

    /// Bind a TCP listener at `bind_addr` and spawn the proxy accept loop on the current Tokio
    /// runtime.
    ///
    /// # Errors
    /// Returns [`ProxyError::Io`] if binding `bind_addr` fails.
    pub async fn spawn_tcp(self, bind_addr: SocketAddr) -> Result<TcpProxyHandle, ProxyError> {
        let listener = TcpListener::bind(bind_addr).await?;
        let local_addr = listener.local_addr()?;
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let metrics = Arc::clone(&self.state.metrics);
        let tls_inspector = self.tls_inspector();
        let state = self.state;

        let task = tokio::spawn(async move {
            run_tcp_loop(listener, state, shutdown_rx).await;
        });

        Ok(TcpProxyHandle {
            local_addr,
            metrics,
            tls_inspector,
            shutdown_tx,
            task: Some(task),
        })
    }

    /// Bind a Unix domain socket listener at `socket_path` and spawn the proxy accept loop on the
    /// current Tokio runtime.
    ///
    /// # Errors
    /// Returns [`ProxyError::Io`] if binding `socket_path` fails.
    pub async fn spawn_unix(
        self,
        socket_path: impl AsRef<Path>,
    ) -> Result<UnixProxyHandle, ProxyError> {
        let path = socket_path.as_ref().to_path_buf();
        let listener = UnixListener::bind(&path)?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            if let Err(err) =
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            {
                drop(listener);
                let _ = std::fs::remove_file(&path);
                return Err(ProxyError::Io(err));
            }
        }

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let metrics = Arc::clone(&self.state.metrics);
        let tls_inspector = self.tls_inspector();
        let state = self.state;

        let task = tokio::spawn(async move {
            run_unix_loop(listener, state, shutdown_rx).await;
        });

        Ok(UnixProxyHandle {
            socket_path: path,
            metrics,
            tls_inspector,
            shutdown_tx,
            task: Some(task),
            socket_removed: false,
        })
    }
}

/// Builder for [`ProxyServer`].
#[derive(Debug)]
pub struct ProxyServerBuilder {
    sandbox_id: SandboxId,
    profile_source: ProfileSource,
    limits: ProxyLimits,
    resolver: Arc<dyn DnsResolver>,
    audit_sink: Arc<dyn AuditSink>,
    upstream_tls: Option<UpstreamTlsConfig>,
    mitm_ca: Option<EphemeralMitmCa>,
}

impl ProxyServerBuilder {
    /// Override resource limits and timeouts.
    pub fn limits(&mut self, limits: ProxyLimits) -> &mut Self {
        self.limits = limits;
        self
    }

    /// Supply a custom [`DnsResolver`] (for example [`crate::resolver::StaticResolver`] in tests).
    pub fn resolver(&mut self, resolver: Arc<dyn DnsResolver>) -> &mut Self {
        self.resolver = resolver;
        self
    }

    /// Supply a custom [`AuditSink`] (for example [`crate::audit::MemoryAuditSink`]).
    pub fn audit_sink(&mut self, sink: Arc<dyn AuditSink>) -> &mut Self {
        self.audit_sink = sink;
        self
    }

    /// Override upstream TLS root verification configuration (for custom test/enterprise CAs).
    pub fn upstream_tls(&mut self, config: UpstreamTlsConfig) -> &mut Self {
        self.upstream_tls = Some(config);
        self
    }

    /// Enable opt-in `CONNECT` TLS MITM using the supplied host-only [`EphemeralMitmCa`].
    pub fn mitm_ca(&mut self, ca: EphemeralMitmCa) -> &mut Self {
        self.mitm_ca = Some(ca);
        self
    }

    /// Finalize the [`ProxyServer`], defaulting upstream TLS trust to `webpki-roots`.
    ///
    /// # Errors
    /// Returns [`ProxyError::Tls`] if initializing the default `rustls` TLS config fails.
    pub fn try_build(self) -> Result<ProxyServer, ProxyError> {
        let upstream_tls = match self.upstream_tls {
            Some(cfg) => cfg,
            None => UpstreamTlsConfig::webpki_default()?,
        };
        Ok(ProxyServer {
            state: Arc::new(ProxyState {
                sandbox_id: self.sandbox_id,
                profile_source: self.profile_source,
                limits: self.limits,
                resolver: self.resolver,
                audit_sink: self.audit_sink,
                metrics: Arc::new(ProxyMetrics::default()),
                upstream_tls,
                mitm_ca: self.mitm_ca,
            }),
        })
    }

    /// Finalize the [`ProxyServer`].
    ///
    /// # Panics
    /// Panics only if initializing the embedded `webpki-roots` + `aws-lc-rs` TLS config fails.
    #[must_use]
    pub fn build(self) -> ProxyServer {
        self.try_build()
            .expect("embedded webpki-roots and aws-lc-rs initialize")
    }
}

/// Handle to a running TCP proxy listener.
#[derive(Debug)]
pub struct TcpProxyHandle {
    local_addr: SocketAddr,
    metrics: Arc<ProxyMetrics>,
    tls_inspector: ProxyTlsInspector,
    shutdown_tx: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
}

impl TcpProxyHandle {
    /// Local socket address bound by this proxy.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Capture an immutable telemetry snapshot.
    #[must_use]
    pub fn metrics(&self) -> MetricsSnapshot {
        self.metrics.snapshot()
    }

    /// Inspect runtime TLS trust roots and opt-in MITM CA metadata (including exportable PEM).
    #[must_use]
    pub const fn tls_inspector(&self) -> &ProxyTlsInspector {
        &self.tls_inspector
    }

    /// Signal graceful shutdown and wait for the accept loop task to terminate.
    pub async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for TcpProxyHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

/// Handle to a running Unix domain socket proxy listener.
#[derive(Debug)]
pub struct UnixProxyHandle {
    socket_path: PathBuf,
    metrics: Arc<ProxyMetrics>,
    tls_inspector: ProxyTlsInspector,
    shutdown_tx: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
    socket_removed: bool,
}

impl UnixProxyHandle {
    /// Filesystem path of the bound Unix domain socket.
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Capture an immutable telemetry snapshot.
    #[must_use]
    pub fn metrics(&self) -> MetricsSnapshot {
        self.metrics.snapshot()
    }

    /// Inspect runtime TLS trust roots and opt-in MITM CA metadata (including exportable PEM).
    #[must_use]
    pub const fn tls_inspector(&self) -> &ProxyTlsInspector {
        &self.tls_inspector
    }

    /// Signal graceful shutdown, wait for the accept loop to finish, and remove the socket file.
    pub async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
        if !self.socket_removed {
            self.socket_removed = true;
            let _ = std::fs::remove_file(&self.socket_path);
        }
    }
}

impl Drop for UnixProxyHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if !self.socket_removed {
            self.socket_removed = true;
            let _ = std::fs::remove_file(&self.socket_path);
        }
    }
}

async fn run_tcp_loop(
    listener: TcpListener,
    state: Arc<ProxyState>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let permits = Arc::new(Semaphore::new(
        state.limits.max_concurrent_connections.max(1),
    ));
    loop {
        tokio::select! {
            biased;
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _peer)) => {
                        let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                            warn!(sandbox_id = %state.sandbox_id, "dropping TCP proxy connection: concurrency limit reached");
                            drop(stream);
                            continue;
                        };
                        let conn_state = Arc::clone(&state);
                        let conn_permit = Arc::new(permit);
                        let conn_shutdown = shutdown_rx.clone();
                        tokio::spawn(async move {
                            serve_connection(stream, conn_state, conn_permit, conn_shutdown).await;
                        });
                    }
                    Err(err) => {
                        warn!(error = %err, "TCP proxy accept error");
                    }
                }
            }
        }
    }
}

async fn run_unix_loop(
    listener: UnixListener,
    state: Arc<ProxyState>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let permits = Arc::new(Semaphore::new(
        state.limits.max_concurrent_connections.max(1),
    ));
    loop {
        tokio::select! {
            biased;
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _peer)) => {
                        let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                            warn!(sandbox_id = %state.sandbox_id, "dropping UDS proxy connection: concurrency limit reached");
                            drop(stream);
                            continue;
                        };
                        let conn_state = Arc::clone(&state);
                        let conn_permit = Arc::new(permit);
                        let conn_shutdown = shutdown_rx.clone();
                        tokio::spawn(async move {
                            serve_connection(stream, conn_state, conn_permit, conn_shutdown).await;
                        });
                    }
                    Err(err) => {
                        warn!(error = %err, "UDS proxy accept error");
                    }
                }
            }
        }
    }
}

async fn serve_connection<S>(
    stream: S,
    state: Arc<ProxyState>,
    permit: Arc<OwnedSemaphorePermit>,
    shutdown_rx: watch::Receiver<bool>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let header_timeout = state.limits.request_timeout;
    let io = TokioIo::new(stream);
    let service = service_fn(move |req: Request<Incoming>| {
        let req_state = Arc::clone(&state);
        let req_permit = Arc::clone(&permit);
        let req_shutdown = shutdown_rx.clone();
        async move {
            Ok::<_, std::convert::Infallible>(
                handle_request(req, req_state, req_permit, req_shutdown).await,
            )
        }
    });

    let conn = server_http1::Builder::new()
        .half_close(true)
        .preserve_header_case(true)
        .title_case_headers(true)
        .timer(TokioTimer::new())
        .header_read_timeout(header_timeout)
        .serve_connection(io, service)
        .with_upgrades();

    if let Err(err) = conn.await {
        debug!(error = %err, "proxy client connection closed with error");
    }
}

async fn handle_request(
    req: Request<Incoming>,
    state: Arc<ProxyState>,
    permit: Arc<OwnedSemaphorePermit>,
    shutdown_rx: watch::Receiver<bool>,
) -> Response<Full<Bytes>> {
    state.metrics.requests_total.fetch_add(1, Ordering::Relaxed);

    let Some(profile) = state.profile_source.resolve(&state.sandbox_id) else {
        state.metrics.denied_policy.fetch_add(1, Ordering::Relaxed);
        state.record_audit(
            req.method(),
            "",
            0,
            AuditDecision::DeniedPolicy {
                reason: "sandbox profile revoked or missing".to_owned(),
            },
        );
        return http_parse::text_response(
            StatusCode::FORBIDDEN,
            "sandbox egress profile not active",
        );
    };

    if req.method() == Method::CONNECT {
        connect::handle_connect(req, state, profile, permit, shutdown_rx).await
    } else {
        http_forward::handle_http_forward(req, state, profile).await
    }
}
