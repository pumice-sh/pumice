//! Multi-host microVM fleet control plane (`pumice-hub`) for Pumice.

pub mod api;
pub mod auth;
pub mod config;
pub mod host_client;
pub mod metrics;
pub mod poller;
pub mod proxy;
mod proxy_body;
pub mod scheduler;
pub mod state;
pub mod store;
pub mod tls;
pub mod tunnel;
pub mod warm;

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;
use tracing::info;

use api::{HubState, build_metrics_router, build_router};
use auth::oidc::OidcVerifier;
use config::{HubConfig, validate_hub_bind};
use host_client::HostHttpClient;
use poller::spawn_background_loops;
use store::FleetStore;
use store::sqlite::SqliteFleetStore;
use tls::{load_tls_acceptor, serve_tls_with_shutdown};

/// Bound `pumice-hub` HTTP/HTTPS control plane server with background poller and reaper tasks.
pub struct HubServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    tls_acceptor: Option<TlsAcceptor>,
    metrics_listener: Option<TcpListener>,
    metrics_addr: Option<SocketAddr>,
    state: HubState,
}

impl std::fmt::Debug for HubServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HubServer")
            .field("local_addr", &self.local_addr)
            .field("metrics_addr", &self.metrics_addr)
            .field("tls_enabled", &self.tls_acceptor.is_some())
            .finish_non_exhaustive()
    }
}

impl HubServer {
    /// Bind `pumice-hub` opening an embedded SQLite WAL database at `config.db_path`.
    ///
    /// # Errors
    /// Returns an error if bind validation, SQLite initialization, or TCP binding fails.
    pub async fn bind(config: HubConfig) -> Result<Self> {
        let store: Arc<dyn FleetStore> = Arc::new(
            SqliteFleetStore::open(&config.db_path)
                .map_err(|e| anyhow::anyhow!("open hub SQLite DB: {e}"))?,
        );
        Self::bind_with_store(config, store).await
    }

    /// Bind `pumice-hub` using a caller-supplied [`FleetStore`] (useful for in-memory tests).
    ///
    /// # Errors
    /// Returns an error if bind validation, TLS loading, or TCP binding fails.
    pub async fn bind_with_store(config: HubConfig, store: Arc<dyn FleetStore>) -> Result<Self> {
        validate_hub_bind(
            config.bind,
            config.allow_remote,
            config.bootstrap_admin_token.as_deref(),
        )?;
        let tls_acceptor = load_tls_acceptor(
            config.tls_cert.as_deref(),
            config.tls_key.as_deref(),
            config.tls_client_ca.as_deref(),
        )?;
        if let Some(maddr) = config.metrics_bind
            && !maddr.ip().is_loopback()
            && !config.allow_remote
        {
            bail!(
                "refusing non-loopback --metrics-bind `{maddr}` without explicit `--allow-remote`"
            );
        }

        let listener = TcpListener::bind(config.bind)
            .await
            .with_context(|| format!("failed to bind pumice-hub on {}", config.bind))?;
        let local_addr = listener.local_addr()?;

        let (metrics_listener, metrics_addr) = match config.metrics_bind {
            Some(maddr) => {
                let ml = TcpListener::bind(maddr)
                    .await
                    .with_context(|| format!("failed to bind pumice-hub metrics on {maddr}"))?;
                let addr = ml.local_addr()?;
                (Some(ml), Some(addr))
            }
            None => (None, None),
        };

        let http = HostHttpClient::new();
        let oidc = Arc::new(OidcVerifier::new(
            config.oidc_issuer.clone(),
            config.oidc_audience.clone(),
            config.oidc_jwks_url.clone(),
            Duration::from_secs(config.jwks_refresh_cooldown_secs),
            http.clone(),
        ));
        let state = HubState::new(store, http, oidc, config);

        Ok(Self {
            listener,
            local_addr,
            tls_acceptor,
            metrics_listener,
            metrics_addr,
            state,
        })
    }

    /// Actual bound local socket address.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Bound Prometheus metrics listener address when `--metrics-bind` is configured.
    #[must_use]
    pub const fn metrics_addr(&self) -> Option<SocketAddr> {
        self.metrics_addr
    }

    /// Return `true` when native TLS is enabled on the main listener.
    #[must_use]
    pub const fn tls_enabled(&self) -> bool {
        self.tls_acceptor.is_some()
    }

    /// Shared hub state (useful for unit/E2E tests triggering `poll_once` or seeding JWKS).
    #[must_use]
    pub const fn state(&self) -> &HubState {
        &self.state
    }

    /// Serve HTTP/HTTPS requests and run background host polling & lease reaping until `shutdown` fires.
    ///
    /// # Errors
    /// Returns an error if Axum/TLS serving fails.
    pub async fn serve_with_shutdown<F>(self, shutdown: F) -> Result<()>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let (stop_tx, mut stop_rx) = watch::channel(false);
        let bg = spawn_background_loops(self.state.clone(), stop_rx.clone());
        let app = build_router(self.state.clone());

        let metrics_task = self.metrics_listener.map(|ml| {
            let m_app = build_metrics_router(self.state.clone());
            let mut m_stop = stop_rx.clone();
            let m_addr = self.metrics_addr;
            tokio::spawn(async move {
                info!(addr = ?m_addr, "pumice-hub Prometheus /metrics listening");
                let _ = axum::serve(ml, m_app)
                    .with_graceful_shutdown(async move {
                        let _ = m_stop.changed().await;
                    })
                    .await;
            })
        });

        let tls_mode = self.tls_acceptor.is_some();
        info!(addr = %self.local_addr, tls = tls_mode, "pumice-hub fleet control plane listening");
        let serve_res = match self.tls_acceptor {
            Some(acceptor) => {
                let mut main_stop = stop_rx.clone();
                let stop_tx_inner = stop_tx.clone();
                tokio::spawn(async move {
                    shutdown.await;
                    let _ = stop_tx_inner.send(true);
                });
                serve_tls_with_shutdown(self.listener, acceptor, app, async move {
                    let _ = main_stop.changed().await;
                })
                .await
            }
            None => axum::serve(self.listener, app)
                .with_graceful_shutdown(async move {
                    shutdown.await;
                    let _ = stop_tx.send(true);
                })
                .await
                .context("pumice-hub server failed"),
        };

        let _ = stop_rx.borrow_and_update();
        if let Some(mt) = metrics_task {
            let _ = mt.await;
        }
        let _ = bg.await;
        serve_res
    }
}
