//! Unified CLI (`pumice`) and stdio MCP server for Pumice MVP 1.

pub mod archive;
pub mod client;
pub mod commands;
pub mod image_build;
pub mod mcp;
pub mod mcp_hub;
pub mod mcp_tools;
pub mod oci;
pub mod output;
pub mod profile;
pub mod project_config;
pub mod remote_http;
pub mod remote_sync;

use std::ffi::OsString;
use std::process::ExitCode;

use clap::Parser;

use crate::commands::{Cli, dispatch};

/// Parse arguments from `std::env::args_os` and execute the requested command.
pub async fn run_from_env() -> ExitCode {
    run_with_args(std::env::args_os()).await
}

/// Parse arguments from an iterator and execute the requested command.
pub async fn run_with_args<I, T>(args: I) -> ExitCode
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let cli = match Cli::try_parse_from(args) {
        Ok(cli) => cli,
        Err(err) => {
            let exit_code = err.exit_code();
            let _ = err.print();
            return exit_code_from_i32(exit_code);
        }
    };

    match dispatch(cli).await {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::FAILURE
        }
    }
}

/// Convert a signed process exit code to `std::process::ExitCode`.
pub fn exit_code_from_i32(code: i32) -> ExitCode {
    match u8::try_from(code) {
        Ok(byte) => ExitCode::from(byte),
        Err(_) if code == 0 => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}
