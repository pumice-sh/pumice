use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use pumice_proto::v1::{
    CreateSandboxRequest, ForkSandboxRequest, GetSandboxRequest, ListSandboxesRequest,
    ReloadSecretsRequest, RemoveSandboxRequest, RollbackSandboxRequest, SandboxNetworkInfo,
    UpdateSandboxNetworkRequest,
};

use super::args::{
    CpArgs, CreateArgs, ForkArgs, GetArgs, LsArgs, ReloadSecretsArgs, RmArgs, RollbackArgs,
    UpdateNetworkArgs, resolve_and_validate_secrets,
};
use super::specs::{
    CopyEndpoint, merge_create_args_with_project, merge_fork_args_with_project,
    parse_copy_endpoint, parse_sandbox_state,
};
use crate::archive::{ExtractLimits, copy_from_sandbox, copy_to_sandbox};
use crate::client::connect_uds;
use crate::commands::CommandContext;
use crate::output::{
    CopyView, CreateSandboxView, ForkSandboxView, RollbackSandboxView, SandboxNetworkView,
    SandboxView, print_json, print_sandbox_attachments, print_sandbox_detail, print_sandbox_table,
    upstream_tls_mode_name,
};
use crate::project_config::load_project_config;

pub async fn run_create(ctx: &CommandContext, mut args: CreateArgs) -> Result<ExitCode> {
    if let Some(loaded) = load_project_config(
        args.project_config.config.as_deref(),
        args.project_config.no_project_config,
    )? {
        merge_create_args_with_project(&mut args, &loaded);
    }

    let _cold = args.cold;
    let assets_dir = if let Some(ref image) = args.image {
        crate::image_build::resolve_image_to_assets_dir(image, args.images_dir.as_deref(), None)?
            .display()
            .to_string()
    } else {
        args.assets_dir
            .map(|p| p.display().to_string())
            .unwrap_or_default()
    };

    let network = args.extensions.to_network_config()?;
    let workspace = args.extensions.to_workspace_config()?;
    let disk = args.extensions.to_disk_config();

    let mut client = connect_uds(&ctx.socket_path).await?;
    let resp = client
        .create_sandbox(CreateSandboxRequest {
            name: args.name.unwrap_or_default(),
            vcpu_count: args.vcpus.unwrap_or(0),
            mem_size_mib: args.mem_mib.unwrap_or(0),
            env: args.env.into_iter().collect(),
            labels: args.labels.into_iter().collect(),
            assets_dir,
            boot_timeout_ms: args.boot_timeout_ms.unwrap_or(0),
            network,
            workspace,
            disk,
        })
        .await
        .context("CreateSandbox RPC failed")?
        .into_inner();

    if ctx.json {
        print_json(&CreateSandboxView::from(&resp))?;
    } else if let Some(ref sb) = resp.sandbox {
        println!(
            "Created sandbox {} (state: {}, boot: {} us)",
            sb.id,
            crate::output::sandbox_state_name(sb.state),
            resp.boot_us
        );
        print_sandbox_attachments(sb);
    }
    Ok(ExitCode::SUCCESS)
}

pub async fn run_ls(ctx: &CommandContext, args: LsArgs) -> Result<ExitCode> {
    let mut states = Vec::with_capacity(args.states.len());
    for raw in &args.states {
        states.push(parse_sandbox_state(raw)? as i32);
    }

    let mut client = connect_uds(&ctx.socket_path).await?;
    let resp = client
        .list_sandboxes(ListSandboxesRequest {
            states,
            label_selector: args.labels.into_iter().collect(),
            parent_checkpoint_id: args.checkpoint.unwrap_or_default(),
        })
        .await
        .context("ListSandboxes RPC failed")?
        .into_inner();

    if ctx.json {
        let views: Vec<SandboxView> = resp.sandboxes.iter().map(SandboxView::from).collect();
        print_json(&serde_json::json!({ "sandboxes": views }))?;
    } else {
        print_sandbox_table(&resp.sandboxes);
    }
    Ok(ExitCode::SUCCESS)
}

pub async fn run_get(ctx: &CommandContext, args: GetArgs) -> Result<ExitCode> {
    let mut client = connect_uds(&ctx.socket_path).await?;
    let resp = client
        .get_sandbox(GetSandboxRequest {
            sandbox_id: args.id,
        })
        .await
        .context("GetSandbox RPC failed")?
        .into_inner();

    let sb = resp
        .sandbox
        .context("daemon returned empty GetSandboxResponse")?;

    if ctx.json {
        print_json(&SandboxView::from(&sb))?;
    } else {
        print_sandbox_detail(&sb);
    }
    Ok(ExitCode::SUCCESS)
}

pub async fn run_cp(ctx: &CommandContext, args: CpArgs) -> Result<ExitCode> {
    let src_spec = parse_copy_endpoint(&args.src);
    let dst_spec = parse_copy_endpoint(&args.dst);
    let mut client = connect_uds(&ctx.socket_path).await?;

    match (src_spec, dst_spec) {
        (
            CopyEndpoint::Local(host_path),
            CopyEndpoint::Remote {
                sandbox_id,
                guest_path,
            },
        ) => {
            let resp = copy_to_sandbox(&mut client, &sandbox_id, &host_path, &guest_path).await?;
            let view = CopyView::from_upload(
                &sandbox_id,
                &guest_path,
                &host_path.display().to_string(),
                &resp,
            );
            if ctx.json {
                print_json(&view)?;
            } else {
                println!(
                    "Copied {} -> {}:{} ({} bytes, {} files)",
                    host_path.display(),
                    sandbox_id,
                    guest_path,
                    resp.bytes_transferred,
                    resp.files_transferred
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        (
            CopyEndpoint::Remote {
                sandbox_id,
                guest_path,
            },
            CopyEndpoint::Local(host_path),
        ) => {
            let limits = ExtractLimits {
                max_bytes: args.max_bytes,
                max_files: args.max_files,
            };
            let res = copy_from_sandbox(&mut client, &sandbox_id, &guest_path, &host_path, limits)
                .await?;
            let view = CopyView::from_download(&sandbox_id, &guest_path, &res);
            if ctx.json {
                print_json(&view)?;
            } else {
                println!(
                    "Copied {}:{} -> {} ({} bytes, {} files)",
                    sandbox_id,
                    guest_path,
                    host_path.display(),
                    res.bytes_transferred,
                    res.files_transferred
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        (CopyEndpoint::Local(_), CopyEndpoint::Local(_)) => {
            bail!(
                "either source or destination must specify `<sandbox_id>:<guest_path>` (both \
                 paths look local)"
            )
        }
        (CopyEndpoint::Remote { .. }, CopyEndpoint::Remote { .. }) => {
            bail!("sandbox-to-sandbox copy is not supported; one endpoint must be a local path")
        }
    }
}

pub async fn run_rm(ctx: &CommandContext, args: RmArgs) -> Result<ExitCode> {
    let mut client = connect_uds(&ctx.socket_path).await?;
    let resp = client
        .remove_sandbox(RemoveSandboxRequest {
            sandbox_id: args.id,
            force: args.force,
        })
        .await
        .context("RemoveSandbox RPC failed")?
        .into_inner();

    if ctx.json {
        print_json(&serde_json::json!({
            "sandbox_id": resp.sandbox_id,
            "removed": true,
        }))?;
    } else {
        println!("Removed sandbox {}", resp.sandbox_id);
    }
    Ok(ExitCode::SUCCESS)
}

pub async fn run_fork(ctx: &CommandContext, mut args: ForkArgs) -> Result<ExitCode> {
    let loaded = load_project_config(
        args.project_config.config.as_deref(),
        args.project_config.no_project_config,
    )?;
    let checkpoint_id = merge_fork_args_with_project(&mut args, loaded.as_ref())?;

    let network = args.extensions.to_network_config()?;
    let workspace = args.extensions.to_workspace_config()?;
    let disk = args.extensions.to_disk_config();

    let mut client = connect_uds(&ctx.socket_path).await?;
    let resp = client
        .fork_sandbox(ForkSandboxRequest {
            checkpoint_id,
            name: args.name.unwrap_or_default(),
            labels: args.labels.into_iter().collect(),
            prewarm_hot_pages: args.prewarm_hot_pages,
            network,
            workspace,
            disk,
        })
        .await
        .context("ForkSandbox RPC failed")?
        .into_inner();

    if ctx.json {
        print_json(&ForkSandboxView::from(&resp))?;
    } else if let Some(ref sb) = resp.sandbox {
        println!(
            "Forked sandbox {} from {} (fork: {} us, epoch: {})",
            sb.id, sb.parent_checkpoint_id, resp.fork_us, sb.epoch_id
        );
        print_sandbox_attachments(sb);
    }
    Ok(ExitCode::SUCCESS)
}

pub async fn run_rollback(ctx: &CommandContext, args: RollbackArgs) -> Result<ExitCode> {
    let mut client = connect_uds(&ctx.socket_path).await?;
    let resp = client
        .rollback_sandbox(RollbackSandboxRequest {
            sandbox_id: args.sandbox_id,
        })
        .await
        .context("RollbackSandbox RPC failed")?
        .into_inner();

    if ctx.json {
        print_json(&RollbackSandboxView::from(&resp))?;
    } else {
        let id = resp.sandbox.as_ref().map_or("", |s| s.id.as_str());
        println!(
            "Rolled back sandbox {} to epoch {} ({} dirty pages discarded, {} us)",
            id, resp.epoch_id, resp.dirty_pages_discarded, resp.rollback_us
        );
    }
    Ok(ExitCode::SUCCESS)
}

pub async fn run_update_network(ctx: &CommandContext, args: UpdateNetworkArgs) -> Result<ExitCode> {
    let network = args.to_network_config()?;
    let sandbox_id = args.sandbox_id;

    let mut client = connect_uds(&ctx.socket_path).await?;
    let resp = client
        .update_sandbox_network(UpdateSandboxNetworkRequest {
            sandbox_id: sandbox_id.clone(),
            network: Some(network),
        })
        .await
        .context("UpdateSandboxNetwork RPC failed")?
        .into_inner();

    if ctx.json {
        print_json(&serde_json::json!({
            "sandbox": resp.sandbox.as_ref().map(SandboxView::from),
            "network": resp.network.as_ref().map(SandboxNetworkView::from),
        }))?;
    } else {
        let id = resp
            .sandbox
            .as_ref()
            .map_or(sandbox_id.as_str(), |s| s.id.as_str());
        match resp.network.as_ref() {
            Some(net) if net.enabled => {
                println!("Updated network for sandbox {id} (enabled)");
                print_network_summary(net);
            }
            _ => {
                println!("Updated network for sandbox {id} (disabled)");
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

pub async fn run_reload_secrets(ctx: &CommandContext, args: ReloadSecretsArgs) -> Result<ExitCode> {
    if args.sandbox_id.trim().is_empty() {
        bail!("sandbox ID must not be empty");
    }
    let secrets = resolve_and_validate_secrets(&args.secrets)?;
    let sandbox_id = args.sandbox_id;

    let mut client = connect_uds(&ctx.socket_path).await?;
    let resp = client
        .reload_secrets(ReloadSecretsRequest {
            sandbox_id: sandbox_id.clone(),
            secrets,
        })
        .await
        .context("ReloadSecrets RPC failed")?
        .into_inner();

    if ctx.json {
        print_json(&serde_json::json!({
            "sandbox": resp.sandbox.as_ref().map(SandboxView::from),
            "network": resp.network.as_ref().map(SandboxNetworkView::from),
            "reloaded_secret_names": resp.reloaded_secret_names,
        }))?;
    } else {
        let id = resp
            .sandbox
            .as_ref()
            .map_or(sandbox_id.as_str(), |s| s.id.as_str());
        let names = if resp.reloaded_secret_names.is_empty() {
            "(none)".to_string()
        } else {
            resp.reloaded_secret_names.join(", ")
        };
        println!("Reloaded secrets for sandbox {id}: {names}");
        if let Some(ref net) = resp.network
            && net.enabled
        {
            print_network_summary(net);
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn print_network_summary(net: &SandboxNetworkInfo) {
    println!("Proxy URL:     {}", net.proxy_url);
    println!(
        "Allowlist:     {}",
        if net.allowed_hosts.is_empty() {
            "(default-deny)".to_string()
        } else {
            net.allowed_hosts.join(", ")
        }
    );
    if !net.secret_names.is_empty() {
        println!("Secrets:       {}", net.secret_names.join(", "));
    }
    if net.deny_connect {
        println!("Deny CONNECT:  enabled");
    }
    println!(
        "Upstream TLS:  {}",
        upstream_tls_mode_name(net.upstream_tls_mode)
    );
    println!(
        "MITM:          {}",
        if net.mitm_enabled {
            "enabled"
        } else {
            "disabled"
        }
    );
    if !net.mitm_hosts.is_empty() {
        println!("MITM Hosts:    {}", net.mitm_hosts.join(", "));
    }
    if !net.mitm_ca_guest_path.is_empty() {
        println!("MITM CA Path:  {}", net.mitm_ca_guest_path);
    }
}
