use std::process::ExitCode;
use std::sync::Arc;

use clap::Parser;
use pumice_daemon::config::{CliArgs, DaemonConfig, validate_http_agent_token, validate_http_bind};
use pumice_daemon::doctor::set_default_rootfs_fs;
use pumice_daemon::http_gateway::HttpGatewayServer;
use pumice_daemon::hub_tunnel::{HubTunnelAgent, HubTunnelConfig};
use pumice_daemon::metrics::{DaemonMetrics, MetricsServer, validate_metrics_addr};
use pumice_daemon::server::{DaemonServer, ShutdownSignal};
use pumice_daemon::vmm_proc::pin_process_to_perf_cores;
use tokio::sync::{oneshot, watch};
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let args = CliArgs::parse();
    let config = DaemonConfig::from_cli(args);

    set_default_rootfs_fs(config.rootfs_fs);

    if let Some(cpus) = pin_process_to_perf_cores() {
        info!(cpus = ?cpus, count = cpus.len(), "pinned pumiced to performance CPU cores");
    }

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            error!(error = %err, "failed to build Tokio runtime for pumiced");
            return ExitCode::FAILURE;
        }
    };

    runtime.block_on(async move {
        let res = run_daemon(config).await;
        match res {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                error!(error = %err, "pumiced exited with error");
                ExitCode::FAILURE
            }
        }
    })
}

async fn run_daemon(config: DaemonConfig) -> anyhow::Result<()> {
    if let Some(metrics_addr) = config.metrics_addr {
        validate_metrics_addr(metrics_addr)?;
    }
    if let Some(http_addr) = config.http_addr {
        validate_http_bind(
            http_addr,
            config.http_allow_remote,
            config.http_auth_token.as_deref(),
        )?;
        validate_http_agent_token(config.http_agent_token.as_deref())?;
        if let (Some(op), Some(ag)) = (
            config.http_auth_token.as_deref(),
            config.http_agent_token.as_deref(),
        ) && op == ag
        {
            anyhow::bail!("--http-agent-token must differ from --http-auth-token");
        }
    }
    if config.metrics_addr.is_none()
        && config.http_addr.is_none()
        && config.hub_tunnel_url.is_none()
    {
        return DaemonServer::run_until_signal(config).await;
    }

    let tunnel_config = if let Some(raw_url) = config.hub_tunnel_url.as_deref() {
        let hub_url = raw_url.trim();
        if !hub_url.starts_with("http://")
            && !hub_url.starts_with("https://")
            && !hub_url.starts_with("ws://")
            && !hub_url.starts_with("wss://")
        {
            anyhow::bail!("--hub-tunnel-url must use http://, https://, ws://, or wss://");
        }
        let host_id = config
            .hub_host_id
            .clone()
            .or_else(|| config.node_id.clone())
            .ok_or_else(|| {
                anyhow::anyhow!("--hub-tunnel-url requires --hub-host-id (or --node-id)")
            })?;
        let auth_token = config
            .hub_tunnel_token
            .clone()
            .or_else(|| config.http_auth_token.clone())
            .filter(|t| !t.trim().is_empty())
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "--hub-tunnel-url requires --hub-tunnel-token (or --http-auth-token)"
                )
            })?;
        let ca_cert_pem = match config.hub_ca_cert.as_deref() {
            Some(path) => Some(std::fs::read_to_string(path).map_err(|e| {
                anyhow::anyhow!("failed reading --hub-ca-cert `{}`: {e}", path.display())
            })?),
            None => None,
        };
        Some(HubTunnelConfig::new(
            hub_url.to_owned(),
            host_id,
            auth_token,
            ca_cert_pem,
        ))
    } else {
        None
    };

    let metrics_addr = config.metrics_addr;
    let http_addr = config.http_addr;
    let http_auth_token = config.http_auth_token.clone();
    let http_allow_remote = config.http_allow_remote;
    let http_agent_token = config.http_agent_token.clone();

    let shutdown = ShutdownSignal::install();
    let bound = DaemonServer::bind(config)?;
    let metrics_server = match metrics_addr {
        Some(addr) => Some(
            MetricsServer::bind(
                addr,
                Some(Arc::clone(bound.manager())),
                DaemonMetrics::global().clone(),
            )
            .await?,
        ),
        None => None,
    };
    let http_server = match http_addr {
        Some(addr) => Some(
            HttpGatewayServer::bind_with_options(
                addr,
                Arc::clone(bound.manager()),
                http_auth_token.clone(),
                http_allow_remote,
                http_agent_token.clone(),
            )
            .await?,
        ),
        None => None,
    };
    let tunnel_handle = match tunnel_config {
        Some(cfg) => {
            let app_router = match http_server.as_ref() {
                Some(srv) => srv.tunnel_axum_router(&cfg.auth_token)?,
                None => {
                    let tunnel_auth_token = http_auth_token
                        .filter(|t| !t.trim().is_empty())
                        .or_else(|| Some(cfg.auth_token.clone()));
                    HttpGatewayServer::tunnel_router(
                        Arc::clone(bound.manager()),
                        tunnel_auth_token,
                        http_agent_token,
                    )?
                }
            };
            let (tx, rx) = watch::channel(false);
            let task = tokio::spawn(async move {
                HubTunnelAgent::run_until_shutdown(cfg, app_router, rx, None).await;
            });
            Some((tx, task))
        }
        None => None,
    };

    let metrics_handle = metrics_server.map(|server| {
        let (tx, rx) = oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            server
                .serve_with_shutdown(async {
                    let _ = rx.await;
                })
                .await
        });
        (tx, task)
    });

    let http_handle = http_server.map(|server| {
        let (tx, rx) = oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            server
                .serve_with_shutdown(async {
                    let _ = rx.await;
                })
                .await
        });
        (tx, task)
    });

    let serve_res = bound.serve_with_shutdown(shutdown.wait()).await;

    if let Some((tx, task)) = tunnel_handle {
        let _ = tx.send(true);
        if let Err(err) = task.await {
            warn!(error = %err, "pumiced hub tunnel task failed on shutdown");
        }
    }
    if let Some((tx, task)) = http_handle {
        let _ = tx.send(());
        if let Ok(Err(err)) = task.await {
            warn!(error = %err, "pumiced HTTP gateway listener exited with error");
        }
    }
    if let Some((tx, task)) = metrics_handle {
        let _ = tx.send(());
        if let Ok(Err(err)) = task.await {
            warn!(error = %err, "pumiced metrics HTTP listener exited with error");
        }
    }

    serve_res
}
