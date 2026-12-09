use std::process::ExitCode;

use clap::Parser;
use pumice_hub::HubServer;
use pumice_hub::config::{HubArgs, HubConfig};
use tracing::error;
use tracing_subscriber::EnvFilter;

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let args = HubArgs::parse();
    let config = HubConfig::from_cli(args);

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            error!(error = %err, "failed to build Tokio runtime for pumice-hub");
            return ExitCode::FAILURE;
        }
    };

    runtime.block_on(async move {
        let server = match HubServer::bind(config).await {
            Ok(srv) => srv,
            Err(err) => {
                error!(error = %err, "pumice-hub failed to bind");
                return ExitCode::FAILURE;
            }
        };
        let shutdown = async {
            let _ = tokio::signal::ctrl_c().await;
        };
        match server.serve_with_shutdown(shutdown).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                error!(error = %err, "pumice-hub exited with error");
                ExitCode::FAILURE
            }
        }
    })
}
