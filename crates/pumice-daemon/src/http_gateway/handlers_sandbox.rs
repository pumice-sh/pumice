use std::collections::HashMap;

use axum::extract::{Path, State};
use axum::http::{StatusCode, Uri};
use pumice_proto::v1::sandbox_service_server::SandboxService;
use pumice_proto::v1::{
    ClosePtySessionRequest, CommandExit, CommandExitStatus, CreateCheckpointRequest,
    ListCheckpointsRequest, ListPtySessionsRequest, ListSandboxesRequest, NetworkConfig,
    ReloadSecretsRequest, RemoveCheckpointRequest, RemoveSandboxRequest, RollbackSandboxRequest,
    RunCommandRequest, SandboxState, UpdateSandboxNetworkRequest, run_command_event,
};
use tokio_stream::StreamExt;
use tonic::Request as TonicRequest;

use super::GatewayState;
use super::convert::command_exit_status_from_i32;
use super::types::{
    ClosePtySessionResponseJson, CreateCheckpointRequestJson, CreateCheckpointResponseJson,
    CreateSandboxRequestJson, ForkSandboxRequestJson, ForkSandboxResponseJson, HttpGatewayError,
    JsonBody, JsonResponse, ListCheckpointsResponseJson, ListPtySessionsResponseJson,
    ListSandboxesResponseJson, OptionalJsonBody, ReloadSecretsRequestJson,
    ReloadSecretsResponseJson, RemoveCheckpointResponseJson, RemovedResponseJson,
    RollbackResponseJson, RunCommandRequestJson, RunCommandResponseJson, SandboxEnvelopeJson,
    UpdateNetworkRequestJson, UpdateNetworkResponseJson, encode_base64, parse_bool_query,
    parse_i32_query, parse_query_pairs,
};

pub(super) async fn handle_create_sandbox(
    State(state): State<GatewayState>,
    OptionalJsonBody(body): OptionalJsonBody<CreateSandboxRequestJson>,
) -> Result<(StatusCode, JsonResponse<SandboxEnvelopeJson>), HttpGatewayError> {
    let resp = state
        .service
        .create_sandbox(TonicRequest::new(body.into()))
        .await
        .map_err(HttpGatewayError::from)?
        .into_inner();
    let sandbox = resp.sandbox.ok_or_else(|| {
        HttpGatewayError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "CreateSandbox response omitted sandbox metadata",
        )
    })?;
    Ok((
        StatusCode::CREATED,
        JsonResponse(SandboxEnvelopeJson {
            sandbox: sandbox.into(),
        }),
    ))
}

pub(super) async fn handle_list_sandboxes(
    State(state): State<GatewayState>,
    uri: Uri,
) -> Result<JsonResponse<ListSandboxesResponseJson>, HttpGatewayError> {
    let mut include_stopped = false;
    let mut parent_checkpoint_id = String::new();
    for (k, v) in parse_query_pairs(uri.query())? {
        match k.as_str() {
            "include_stopped" => include_stopped = parse_bool_query(&v, "include_stopped")?,
            "parent_checkpoint_id" => parent_checkpoint_id = v,
            _ => {}
        }
    }
    let states = if include_stopped {
        Vec::new()
    } else {
        vec![
            SandboxState::Starting as i32,
            SandboxState::Ready as i32,
            SandboxState::Running as i32,
            SandboxState::Checkpointing as i32,
            SandboxState::RollingBack as i32,
            SandboxState::Stopping as i32,
            SandboxState::Failed as i32,
        ]
    };
    let resp = state
        .service
        .list_sandboxes(TonicRequest::new(ListSandboxesRequest {
            states,
            label_selector: HashMap::new(),
            parent_checkpoint_id,
        }))
        .await
        .map_err(HttpGatewayError::from)?
        .into_inner();
    Ok(JsonResponse(ListSandboxesResponseJson {
        sandboxes: resp.sandboxes.into_iter().map(Into::into).collect(),
    }))
}

pub(super) async fn handle_get_sandbox(
    State(state): State<GatewayState>,
    Path(id): Path<String>,
) -> Result<JsonResponse<SandboxEnvelopeJson>, HttpGatewayError> {
    let resp = state
        .service
        .get_sandbox(TonicRequest::new(pumice_proto::v1::GetSandboxRequest {
            sandbox_id: id,
        }))
        .await
        .map_err(HttpGatewayError::from)?
        .into_inner();
    let sandbox = resp.sandbox.ok_or_else(|| {
        HttpGatewayError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "GetSandbox response omitted sandbox metadata",
        )
    })?;
    Ok(JsonResponse(SandboxEnvelopeJson {
        sandbox: sandbox.into(),
    }))
}

pub(super) async fn handle_remove_sandbox(
    State(state): State<GatewayState>,
    Path(id): Path<String>,
    uri: Uri,
) -> Result<JsonResponse<RemovedResponseJson>, HttpGatewayError> {
    let mut force = false;
    for (k, v) in parse_query_pairs(uri.query())? {
        if k == "force" {
            force = parse_bool_query(&v, "force")?;
        }
    }
    state
        .service
        .remove_sandbox(TonicRequest::new(RemoveSandboxRequest {
            sandbox_id: id,
            force,
        }))
        .await
        .map_err(HttpGatewayError::from)?;
    Ok(JsonResponse(RemovedResponseJson { removed: true }))
}

pub(super) async fn handle_run_command(
    State(state): State<GatewayState>,
    Path(id): Path<String>,
    JsonBody(body): JsonBody<RunCommandRequestJson>,
) -> Result<JsonResponse<RunCommandResponseJson>, HttpGatewayError> {
    let mut stream = state
        .service
        .run_command(TonicRequest::new(RunCommandRequest {
            sandbox_id: id,
            argv: body.argv,
            env: body.env.into_iter().collect(),
            cwd: body.cwd,
            timeout_ms: body.timeout_ms,
            pty: None,
        }))
        .await
        .map_err(HttpGatewayError::from)?
        .into_inner();

    let mut stdout_bytes = Vec::new();
    let mut stderr_bytes = Vec::new();
    let mut exit: Option<CommandExit> = None;

    while let Some(item) = stream.next().await {
        let ev = item.map_err(HttpGatewayError::from)?;
        match ev.event {
            Some(run_command_event::Event::Stdout(chunk)) => stdout_bytes.extend_from_slice(&chunk),
            Some(run_command_event::Event::Stderr(chunk)) => stderr_bytes.extend_from_slice(&chunk),
            Some(run_command_event::Event::Exit(ex)) => exit = Some(ex),
            None => {}
        }
    }

    let exit = exit.ok_or_else(|| {
        HttpGatewayError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "command stream ended without exit status",
        )
    })?;

    let status = command_exit_status_from_i32(exit.status);
    let timed_out = exit.status == CommandExitStatus::TimedOut as i32;
    let cancelled = exit.status == CommandExitStatus::Cancelled as i32;

    Ok(JsonResponse(RunCommandResponseJson {
        exit_code: exit.exit_code,
        signal: exit.signal,
        status,
        stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
        stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
        stdout_b64: encode_base64(&stdout_bytes),
        stderr_b64: encode_base64(&stderr_bytes),
        timed_out,
        cancelled,
        error_message: exit.error_message,
        duration_ms: exit.duration_ms,
    }))
}

pub(super) async fn handle_rollback_sandbox(
    State(state): State<GatewayState>,
    Path(id): Path<String>,
) -> Result<JsonResponse<RollbackResponseJson>, HttpGatewayError> {
    let resp = state
        .service
        .rollback_sandbox(TonicRequest::new(RollbackSandboxRequest { sandbox_id: id }))
        .await
        .map_err(HttpGatewayError::from)?
        .into_inner();
    let sandbox = resp.sandbox.ok_or_else(|| {
        HttpGatewayError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "RollbackSandbox response omitted sandbox metadata",
        )
    })?;
    Ok(JsonResponse(RollbackResponseJson {
        sandbox: sandbox.into(),
        epoch_id: resp.epoch_id,
        dirty_pages_discarded: resp.dirty_pages_discarded,
        rollback_us: resp.rollback_us,
    }))
}

pub(super) async fn handle_create_checkpoint(
    State(state): State<GatewayState>,
    Path(id): Path<String>,
    OptionalJsonBody(body): OptionalJsonBody<CreateCheckpointRequestJson>,
) -> Result<(StatusCode, JsonResponse<CreateCheckpointResponseJson>), HttpGatewayError> {
    let resp = state
        .service
        .create_checkpoint(TonicRequest::new(CreateCheckpointRequest {
            sandbox_id: id,
            name: body.name,
            labels: body.labels.into_iter().collect(),
        }))
        .await
        .map_err(HttpGatewayError::from)?
        .into_inner();
    let checkpoint = resp.checkpoint.ok_or_else(|| {
        HttpGatewayError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "CreateCheckpoint response omitted checkpoint metadata",
        )
    })?;
    Ok((
        StatusCode::CREATED,
        JsonResponse(CreateCheckpointResponseJson {
            checkpoint: checkpoint.into(),
            capture_us: resp.checkpoint_us,
        }),
    ))
}

pub(super) async fn handle_update_sandbox_network(
    State(state): State<GatewayState>,
    Path(id): Path<String>,
    JsonBody(body): JsonBody<UpdateNetworkRequestJson>,
) -> Result<JsonResponse<UpdateNetworkResponseJson>, HttpGatewayError> {
    let network = Some(
        body.network
            .map(Into::into)
            .unwrap_or_else(|| NetworkConfig {
                enabled: false,
                ..Default::default()
            }),
    );
    let resp = state
        .service
        .update_sandbox_network(TonicRequest::new(UpdateSandboxNetworkRequest {
            sandbox_id: id,
            network,
        }))
        .await
        .map_err(HttpGatewayError::from)?
        .into_inner();
    let sandbox = resp.sandbox.ok_or_else(|| {
        HttpGatewayError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "UpdateSandboxNetwork response omitted sandbox metadata",
        )
    })?;
    Ok(JsonResponse(UpdateNetworkResponseJson {
        sandbox: sandbox.into(),
        network: resp.network.map(Into::into),
    }))
}

pub(super) async fn handle_reload_secrets(
    State(state): State<GatewayState>,
    Path(id): Path<String>,
    OptionalJsonBody(body): OptionalJsonBody<ReloadSecretsRequestJson>,
) -> Result<JsonResponse<ReloadSecretsResponseJson>, HttpGatewayError> {
    let resp = state
        .service
        .reload_secrets(TonicRequest::new(ReloadSecretsRequest {
            sandbox_id: id,
            secrets: body.secrets.into_iter().map(Into::into).collect(),
        }))
        .await
        .map_err(HttpGatewayError::from)?
        .into_inner();
    let sandbox = resp.sandbox.ok_or_else(|| {
        HttpGatewayError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "ReloadSecrets response omitted sandbox metadata",
        )
    })?;
    Ok(JsonResponse(ReloadSecretsResponseJson {
        sandbox: sandbox.into(),
        network: resp.network.map(Into::into),
        reloaded_secret_names: resp.reloaded_secret_names,
    }))
}

pub(super) async fn handle_list_pty_sessions(
    State(state): State<GatewayState>,
    Path(id): Path<String>,
) -> Result<JsonResponse<ListPtySessionsResponseJson>, HttpGatewayError> {
    let resp = state
        .service
        .list_pty_sessions(TonicRequest::new(ListPtySessionsRequest { sandbox_id: id }))
        .await
        .map_err(HttpGatewayError::from)?
        .into_inner();
    Ok(JsonResponse(ListPtySessionsResponseJson {
        sessions: resp.sessions.into_iter().map(Into::into).collect(),
    }))
}

pub(super) async fn handle_close_pty_session(
    State(state): State<GatewayState>,
    Path((id, session_id)): Path<(String, String)>,
    uri: Uri,
) -> Result<JsonResponse<ClosePtySessionResponseJson>, HttpGatewayError> {
    let mut signal = 0i32;
    for (k, v) in parse_query_pairs(uri.query())? {
        if k == "signal" {
            signal = parse_i32_query(&v, "signal")?;
        }
    }
    let resp = state
        .service
        .close_pty_session(TonicRequest::new(ClosePtySessionRequest {
            sandbox_id: id,
            session_id,
            signal,
        }))
        .await
        .map_err(HttpGatewayError::from)?
        .into_inner();
    Ok(JsonResponse(ClosePtySessionResponseJson {
        sandbox_id: resp.sandbox_id,
        session_id: resp.session_id,
        closed: resp.closed,
    }))
}

pub(super) async fn handle_list_checkpoints(
    State(state): State<GatewayState>,
    uri: Uri,
) -> Result<JsonResponse<ListCheckpointsResponseJson>, HttpGatewayError> {
    let mut sandbox_id = String::new();
    let mut parent_checkpoint_id = String::new();
    let mut ancestor_checkpoint_id = String::new();
    for (k, v) in parse_query_pairs(uri.query())? {
        match k.as_str() {
            "sandbox_id" => sandbox_id = v,
            "parent_checkpoint_id" => parent_checkpoint_id = v,
            "ancestor_checkpoint_id" => ancestor_checkpoint_id = v,
            _ => {}
        }
    }
    let mut checkpoints = state
        .service
        .list_checkpoints(TonicRequest::new(ListCheckpointsRequest {
            label_selector: HashMap::new(),
            parent_checkpoint_id,
            ancestor_checkpoint_id,
        }))
        .await
        .map_err(HttpGatewayError::from)?
        .into_inner()
        .checkpoints;
    if !sandbox_id.is_empty() {
        checkpoints.retain(|cp| cp.source_sandbox_id == sandbox_id);
    }
    Ok(JsonResponse(ListCheckpointsResponseJson {
        checkpoints: checkpoints.into_iter().map(Into::into).collect(),
    }))
}

pub(super) async fn handle_fork_sandbox(
    State(state): State<GatewayState>,
    Path(id): Path<String>,
    OptionalJsonBody(body): OptionalJsonBody<ForkSandboxRequestJson>,
) -> Result<(StatusCode, JsonResponse<ForkSandboxResponseJson>), HttpGatewayError> {
    let resp = state
        .service
        .fork_sandbox(TonicRequest::new(body.into_proto(id)))
        .await
        .map_err(HttpGatewayError::from)?
        .into_inner();
    let sandbox = resp.sandbox.ok_or_else(|| {
        HttpGatewayError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "ForkSandbox response omitted sandbox metadata",
        )
    })?;
    Ok((
        StatusCode::CREATED,
        JsonResponse(ForkSandboxResponseJson {
            sandbox: sandbox.into(),
            fork_us: resp.fork_us,
        }),
    ))
}

pub(super) async fn handle_remove_checkpoint(
    State(state): State<GatewayState>,
    Path(id): Path<String>,
    uri: Uri,
) -> Result<JsonResponse<RemoveCheckpointResponseJson>, HttpGatewayError> {
    let mut force = false;
    let mut recursive = false;
    for (k, v) in parse_query_pairs(uri.query())? {
        match k.as_str() {
            "force" => force = parse_bool_query(&v, "force")?,
            "recursive" => recursive = parse_bool_query(&v, "recursive")?,
            _ => {}
        }
    }
    let resp = state
        .service
        .remove_checkpoint(TonicRequest::new(RemoveCheckpointRequest {
            checkpoint_id: id,
            force,
            recursive,
        }))
        .await
        .map_err(HttpGatewayError::from)?
        .into_inner();
    Ok(JsonResponse(RemoveCheckpointResponseJson {
        removed: true,
        removed_checkpoint_ids: resp.removed_checkpoint_ids,
    }))
}
