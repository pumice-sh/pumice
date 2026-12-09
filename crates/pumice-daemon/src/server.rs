//! Unix domain socket gRPC server (`tonic` + `tonic-reflection`) with single-instance locking
//! and graceful `SIGTERM`/`SIGINT` shutdown.

use std::fs;
use std::future::Future;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use pumice_proto::v1::FILE_DESCRIPTOR_SET;
use pumice_proto::v1::sandbox_service_server::SandboxServiceServer;
use tokio::net::UnixListener;
use tokio::sync::oneshot;
use tokio_stream::wrappers::UnixListenerStream;
use tonic::transport::Server;
use tracing::info;

use crate::config::{DaemonConfig, InstanceLock};
use crate::sandbox::SandboxManager;
use crate::service::SandboxServiceImpl;

/// Running daemon handle returned by [`DaemonServer::bind`], useful for both production signal
/// shutdown and programmatic shutdown in integration tests.
#[derive(Debug)]
pub struct BoundDaemon {
    lock: InstanceLock,
    listener: UnixListener,
    socket_path: PathBuf,
    manager: Arc<SandboxManager>,
}

impl BoundDaemon {
    /// Access the underlying [`SandboxManager`].
    #[must_use]
    pub fn manager(&self) -> &Arc<SandboxManager> {
        &self.manager
    }

    /// Path to the bound Unix domain socket.
    #[must_use]
    pub fn socket_path(&self) -> &PathBuf {
        &self.socket_path
    }

    /// Serve gRPC requests until `shutdown` resolves, then cleanly terminate all VMM children
    /// and release the socket/PID/lockfile.
    pub async fn serve_with_shutdown<F>(self, shutdown: F) -> Result<()>
    where
        F: Future<Output = ()> + Send,
    {
        let BoundDaemon {
            lock,
            listener,
            socket_path,
            manager,
        } = self;

        manager.start_background_prewarm();

        let reflection_service = tonic_reflection::server::Builder::configure()
            .register_encoded_file_descriptor_set(FILE_DESCRIPTOR_SET)
            .build_v1()
            .context("failed to build gRPC reflection v1 service")?;

        let service = SandboxServiceImpl::new(Arc::clone(&manager));
        let incoming = UnixListenerStream::new(listener);

        info!(
            socket = %socket_path.display(),
            pid = std::process::id(),
            "pumiced listening on UDS"
        );

        let serve_res = Server::builder()
            .add_service(reflection_service)
            .add_service(SandboxServiceServer::new(service))
            .serve_with_incoming_shutdown(incoming, shutdown)
            .await
            .context("tonic UDS server failed");

        info!("pumiced shutting down managed sandboxes and spare VMM pool");
        manager.shutdown_all().await;
        drop(lock);
        serve_res
    }
}

/// Handle to a background daemon spawned via [`DaemonServer::spawn_with_shutdown`].
#[derive(Debug)]
pub struct SpawnedDaemon {
    pub manager: Arc<SandboxManager>,
    pub shutdown_tx: oneshot::Sender<()>,
    pub task: tokio::task::JoinHandle<Result<()>>,
}

/// Top-level `pumiced` daemon server entrypoint.
#[derive(Debug)]
pub struct DaemonServer;

impl DaemonServer {
    /// Acquire the single-instance `flock`, bind the UDS listener with `0600` permissions inside
    /// a `0700` directory, and prepare [`SandboxManager`].
    pub fn bind(config: DaemonConfig) -> Result<BoundDaemon> {
        let lock = InstanceLock::acquire(&config.socket_path)?;

        if config.socket_path.exists() {
            fs::remove_file(&config.socket_path).with_context(|| {
                format!(
                    "failed to remove stale socket {}",
                    config.socket_path.display()
                )
            })?;
        }

        let listener = UnixListener::bind(&config.socket_path).with_context(|| {
            format!(
                "failed to bind daemon Unix socket {}",
                config.socket_path.display()
            )
        })?;
        fs::set_permissions(&config.socket_path, fs::Permissions::from_mode(0o600)).with_context(
            || {
                format!(
                    "failed to set 0600 permissions on {}",
                    config.socket_path.display()
                )
            },
        )?;

        let socket_path = config.socket_path.clone();
        let manager = SandboxManager::new(config)?;
        Ok(BoundDaemon {
            lock,
            listener,
            socket_path,
            manager,
        })
    }

    /// Bind the UDS listener using a pre-constructed [`SandboxManager`] (for integration tests
    /// that customize host-side proxy policies).
    pub fn bind_with_manager(
        config: &DaemonConfig,
        manager: Arc<SandboxManager>,
    ) -> Result<BoundDaemon> {
        let lock = InstanceLock::acquire(&config.socket_path)?;
        if config.socket_path.exists() {
            fs::remove_file(&config.socket_path).with_context(|| {
                format!(
                    "failed to remove stale socket {}",
                    config.socket_path.display()
                )
            })?;
        }
        let listener = UnixListener::bind(&config.socket_path).with_context(|| {
            format!(
                "failed to bind daemon Unix socket {}",
                config.socket_path.display()
            )
        })?;
        fs::set_permissions(&config.socket_path, fs::Permissions::from_mode(0o600)).with_context(
            || {
                format!(
                    "failed to set 0600 permissions on {}",
                    config.socket_path.display()
                )
            },
        )?;
        Ok(BoundDaemon {
            lock,
            listener,
            socket_path: config.socket_path.clone(),
            manager,
        })
    }

    /// Spawn a daemon with a pre-constructed [`SandboxManager`] and explicit shutdown trigger.
    pub fn spawn_with_manager(
        config: &DaemonConfig,
        manager: Arc<SandboxManager>,
    ) -> Result<SpawnedDaemon> {
        let bound = Self::bind_with_manager(config, manager)?;
        let manager = Arc::clone(bound.manager());
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            bound
                .serve_with_shutdown(async {
                    let _ = shutdown_rx.await;
                })
                .await
        });
        Ok(SpawnedDaemon {
            manager,
            shutdown_tx,
            task,
        })
    }

    /// Bind and run `pumiced` until `SIGTERM` or `SIGINT` is received.
    pub async fn run_until_signal(config: DaemonConfig) -> Result<()> {
        let shutdown = ShutdownSignal::install();
        let bound = Self::bind(config)?;
        bound.serve_with_shutdown(shutdown.wait()).await
    }

    /// Spawn a daemon onto a background task with an explicit shutdown trigger (ideal for tests).
    pub fn spawn_with_shutdown(config: DaemonConfig) -> Result<SpawnedDaemon> {
        let bound = Self::bind(config)?;
        let manager = Arc::clone(bound.manager());
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            bound
                .serve_with_shutdown(async {
                    let _ = shutdown_rx.await;
                })
                .await
        });
        Ok(SpawnedDaemon {
            manager,
            shutdown_tx,
            task,
        })
    }
}

/// Pre-installed `SIGTERM`/`SIGINT` watcher so signal handlers exist before sockets bind.
pub struct ShutdownSignal {
    #[cfg(unix)]
    sigterm: Option<tokio::signal::unix::Signal>,
    #[cfg(unix)]
    sigint: Option<tokio::signal::unix::Signal>,
}

impl std::fmt::Debug for ShutdownSignal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        #[cfg(unix)]
        {
            f.debug_struct("ShutdownSignal")
                .field("sigterm_installed", &self.sigterm.is_some())
                .field("sigint_installed", &self.sigint.is_some())
                .finish()
        }
        #[cfg(not(unix))]
        {
            f.debug_struct("ShutdownSignal").finish()
        }
    }
}

impl ShutdownSignal {
    /// Install OS shutdown signal handlers synchronously before binding listeners.
    #[must_use]
    pub fn install() -> Self {
        #[cfg(unix)]
        {
            Self {
                sigterm: tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                    .ok(),
                sigint: tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
                    .ok(),
            }
        }
        #[cfg(not(unix))]
        {
            Self {}
        }
    }

    /// Wait until `SIGTERM` or `SIGINT` (Ctrl-C on non-Unix) fires.
    pub async fn wait(mut self) {
        #[cfg(unix)]
        {
            tokio::select! {
                _ = async {
                    if let Some(ref mut s) = self.sigterm {
                        s.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    info!("received SIGTERM");
                }
                _ = async {
                    if let Some(ref mut s) = self.sigint {
                        s.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    info!("received SIGINT");
                }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
    }
}
