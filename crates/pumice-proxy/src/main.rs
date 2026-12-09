use std::io::Write as _;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{ArgGroup, Parser};
use pumice_proxy::{ProxyFileConfig, ProxyServer};
use tracing::{error, info};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "pumice-proxy",
    about = "Host-side default-deny egress proxy and zero-trust secret injection engine for Pumice",
    group(
        ArgGroup::new("listener")
            .required(true)
            .args(["listen", "unix_socket"])
    )
)]
struct CliArgs {
    /// TCP socket address to listen on (for example `127.0.0.1:3128`).
    #[arg(long, value_name = "ADDR")]
    listen: Option<SocketAddr>,

    /// Unix domain socket path to listen on (for example `/run/pumice/proxy.sock`).
    #[arg(long, value_name = "PATH")]
    unix_socket: Option<PathBuf>,

    /// Path to a JSON policy & secret configuration file. If omitted, runs strict default-deny.
    #[arg(long, value_name = "FILE")]
    config: Option<PathBuf>,

    /// Print the guest-safe `{ secret_name -> placeholder }` JSON map to stdout on startup.
    #[arg(long)]
    print_guest_env: bool,

    /// Optional host path to write the ephemeral MITM root CA PEM certificate (requires
    /// `tls.mitm_enabled = true` in `--config`).
    #[arg(long, value_name = "FILE")]
    export_mitm_ca: Option<PathBuf>,
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let args = CliArgs::parse();
    match run(args).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            error!(error = %err, "pumice-proxy exited with error");
            ExitCode::FAILURE
        }
    }
}

async fn run(args: CliArgs) -> Result<(), pumice_proxy::ProxyError> {
    let file_cfg = match args.config {
        Some(path) => ProxyFileConfig::from_json_file(&path)?,
        None => ProxyFileConfig::default(),
    };
    let runtime = file_cfg.into_runtime_config()?;
    let sandbox_id = runtime.sandbox_id;
    let profile = runtime.profile;

    let guest_env_json = if args.print_guest_env {
        Some(
            serde_json::to_string_pretty(&profile.guest_env())
                .map_err(|err| pumice_proxy::ProxyError::Config(err.to_string()))?,
        )
    } else {
        None
    };

    let export_path = args.export_mitm_ca.or(runtime.mitm_ca_export_pem_path);
    if let Some(ref path) = export_path {
        let Some(ref ca) = runtime.mitm_ca else {
            return Err(pumice_proxy::ProxyError::Config(
                "--export-mitm-ca requires `tls.mitm_enabled = true`".to_owned(),
            ));
        };
        std::fs::write(path, ca.root_cert_pem())?;
    }

    let mut builder = ProxyServer::builder(sandbox_id.clone(), profile);
    builder.upstream_tls(runtime.upstream_tls);
    if let Some(ca) = runtime.mitm_ca {
        builder.mitm_ca(ca);
    }
    let server = builder.build();

    if let Some(addr) = args.listen {
        let handle = server.spawn_tcp(addr).await?;
        info!(
            sandbox_id = %sandbox_id,
            listen = %handle.local_addr(),
            "pumice-proxy listening on TCP"
        );
        if let Some(json) = guest_env_json {
            let mut stdout = std::io::stdout().lock();
            writeln!(stdout, "{json}")?;
            stdout.flush()?;
        }
        wait_for_shutdown_signal().await;
        handle.shutdown().await;
    } else if let Some(sock_path) = args.unix_socket {
        let handle = server.spawn_unix(&sock_path).await?;
        info!(
            sandbox_id = %sandbox_id,
            unix_socket = %handle.socket_path().display(),
            "pumice-proxy listening on Unix socket"
        );
        if let Some(json) = guest_env_json {
            let mut stdout = std::io::stdout().lock();
            writeln!(stdout, "{json}")?;
            stdout.flush()?;
        }
        wait_for_shutdown_signal().await;
        handle.shutdown().await;
    }

    Ok(())
}

async fn wait_for_shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sigterm) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sigterm.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }
}
