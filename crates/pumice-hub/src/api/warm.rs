use std::collections::BTreeMap;
use std::sync::Arc;

use axum::Extension;
use axum::extract::State;
use axum::response::IntoResponse;
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use uuid::Uuid;

use crate::auth::HubPrincipal;
use crate::host_client::{CreateHostSandboxReq, HostSandboxDiskReq};
use crate::poller::poll_host_once;
use crate::state::{CacheMode, HostState};
use crate::store::{ArtifactKind, HostArtifact, HostRecord};
use crate::warm::{LABEL_WARM_SPEC_HASH, WarmCacheSpec, WarmSpec};

use super::{ApiError, HubState, JsonBody, JsonResp};

const DEFAULT_SETUP_TIMEOUT_SECS: u64 = 300;
const MAX_SETUP_TIMEOUT_SECS: u64 = 1800;
const MAX_FANOUT_CONCURRENCY: usize = 4;

#[derive(Debug, Deserialize)]
pub(super) struct WarmFleetReq {
    pub spec: WarmSpec,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    #[serde(default)]
    pub host_ids: Vec<String>,
    #[serde(default)]
    pub checkpoint_name: Option<String>,
    #[serde(default = "default_setup_timeout")]
    pub setup_timeout_secs: u64,
    #[serde(default)]
    pub force: bool,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub cache: Option<WarmCacheSpec>,
}

const fn default_setup_timeout() -> u64 {
    DEFAULT_SETUP_TIMEOUT_SECS
}

#[derive(Debug, Serialize)]
pub(super) struct WarmHostResult {
    pub host_id: String,
    pub c0_status: &'static str,
    pub checkpoint_id: Option<String>,
    pub cache_status: Option<&'static str>,
    pub error: Option<String>,
}

#[derive(Debug, Serialize)]
struct WarmFleetResp {
    warm_spec_hash: String,
    setup_script_sha256: String,
    matched_hosts: usize,
    warmed_hosts: usize,
    skipped_hosts: usize,
    failed_hosts: usize,
    results: Vec<WarmHostResult>,
}

pub(super) async fn handle_warm_fleet(
    State(state): State<HubState>,
    Extension(principal): Extension<HubPrincipal>,
    JsonBody(mut body): JsonBody<WarmFleetReq>,
) -> Result<impl IntoResponse, ApiError> {
    authorize_warm(&principal, &mut body)?;
    if body.setup_timeout_secs == 0 || body.setup_timeout_secs > MAX_SETUP_TIMEOUT_SECS {
        return Err(ApiError::bad_request(format!(
            "`setup_timeout_secs` must be within 1..={MAX_SETUP_TIMEOUT_SECS}"
        )));
    }
    let warm_spec_hash = body
        .spec
        .compute_hash()
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    let setup_script_sha256 = body
        .spec
        .canonical_setup_script_hash()
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    if let Some(ref cache) = body.cache {
        cache
            .validate()
            .map_err(|e| ApiError::bad_request(e.to_string()))?;
    }

    let org = principal.org_id().to_owned();
    let arch = body.spec.arch.trim().to_owned();
    let (hosts, mut artifacts_map) = state
        .store_call(move |s| Ok((s.list_hosts(Some(&org))?, s.list_all_host_artifacts()?)))
        .await
        .map_err(ApiError::from_store)?;

    let matched: Vec<(HostRecord, Vec<HostArtifact>)> = hosts
        .into_iter()
        .filter(|h| {
            h.state == HostState::Ready
                && h.arch == arch
                && body.labels.iter().all(|(k, v)| h.labels.get(k) == Some(v))
                && (body.host_ids.is_empty() || body.host_ids.iter().any(|id| id == &h.host_id))
        })
        .map(|h| {
            let arts = artifacts_map.remove(&h.host_id).unwrap_or_default();
            (h, arts)
        })
        .collect();

    if body.dry_run {
        let results: Vec<WarmHostResult> = matched
            .iter()
            .map(|(h, arts)| {
                let existing_cp = find_warm_c0(arts, &warm_spec_hash).map(str::to_owned);
                let cache_status = body.cache.as_ref().map(|c| {
                    if !c.force_refresh && has_cache_key(arts, &c.cache_key) {
                        "SKIPPED_ALREADY_WARM"
                    } else {
                        "DRY_RUN"
                    }
                });
                WarmHostResult {
                    host_id: h.host_id.clone(),
                    c0_status: if !body.force && existing_cp.is_some() {
                        "SKIPPED_ALREADY_WARM"
                    } else {
                        "DRY_RUN"
                    },
                    checkpoint_id: existing_cp,
                    cache_status,
                    error: None,
                }
            })
            .collect();
        let skipped = results
            .iter()
            .filter(|r| {
                r.c0_status == "SKIPPED_ALREADY_WARM"
                    && r.cache_status.is_none_or(|cs| cs == "SKIPPED_ALREADY_WARM")
            })
            .count();
        return Ok(JsonResp(WarmFleetResp {
            warm_spec_hash,
            setup_script_sha256,
            matched_hosts: results.len(),
            warmed_hosts: 0,
            skipped_hosts: skipped,
            failed_hosts: 0,
            results,
        }));
    }

    let sem = Arc::new(Semaphore::new(MAX_FANOUT_CONCURRENCY));
    let mut set = JoinSet::new();
    let shared_req = Arc::new(body);
    let shared_hash = Arc::new(warm_spec_hash.clone());

    for (host, arts) in matched {
        let permit = Arc::clone(&sem);
        let st = state.clone();
        let req = Arc::clone(&shared_req);
        let hash = Arc::clone(&shared_hash);
        set.spawn(async move {
            let _guard = permit.acquire_owned().await;
            warm_single_host(st, host, arts, &req, &hash).await
        });
    }

    let mut results = Vec::new();
    while let Some(joined) = set.join_next().await {
        match joined {
            Ok(res) => results.push(res),
            Err(err) => results.push(WarmHostResult {
                host_id: "<task-panicked>".to_owned(),
                c0_status: "FAILED",
                checkpoint_id: None,
                cache_status: None,
                error: Some(err.to_string()),
            }),
        }
    }
    results.sort_by(|a, b| a.host_id.cmp(&b.host_id));

    let failed_hosts = results.iter().filter(|r| r.error.is_some()).count();
    let warmed_hosts = results
        .iter()
        .filter(|r| {
            r.error.is_none() && (r.c0_status == "WARMED" || r.cache_status == Some("WARMED"))
        })
        .count();
    let skipped_hosts = results.len().saturating_sub(failed_hosts + warmed_hosts);

    Ok(JsonResp(WarmFleetResp {
        warm_spec_hash,
        setup_script_sha256,
        matched_hosts: results.len(),
        warmed_hosts,
        skipped_hosts,
        failed_hosts,
        results,
    }))
}

fn authorize_warm(principal: &HubPrincipal, body: &mut WarmFleetReq) -> Result<(), ApiError> {
    match principal {
        HubPrincipal::FleetAdmin { .. } => Ok(()),
        HubPrincipal::OidcWorkflow(grant) => {
            if grant.cache_mode != CacheMode::Rw {
                return Err(ApiError::forbidden(
                    "OIDC policy must grant RW cache_mode to warm fleet baselines",
                ));
            }
            if body.spec.vcpu > grant.max_vcpu || body.spec.mem_mib > grant.max_mem_mib {
                return Err(ApiError::forbidden(format!(
                    "WarmSpec exceeds OIDC policy resource limits (max_vcpu={}, max_mem_mib={})",
                    grant.max_vcpu, grant.max_mem_mib
                )));
            }
            body.labels
                .insert("tier".to_owned(), grant.target_tier.clone());
            Ok(())
        }
        HubPrincipal::StaticToken { .. } => Err(ApiError::forbidden(
            "FleetAdmin or RW OIDC policy privileges required",
        )),
    }
}

fn find_warm_c0<'a>(arts: &'a [HostArtifact], hash: &str) -> Option<&'a str> {
    arts.iter()
        .find(|a| a.kind == ArtifactKind::WarmC0 && a.artifact_key == hash)
        .and_then(|a| a.checkpoint_id.as_deref())
}

fn has_cache_key(arts: &[HostArtifact], key: &str) -> bool {
    arts.iter()
        .any(|a| a.kind == ArtifactKind::CacheKey && a.artifact_key == key)
}

async fn warm_single_host(
    state: HubState,
    host: HostRecord,
    arts: Vec<HostArtifact>,
    req: &WarmFleetReq,
    warm_spec_hash: &str,
) -> WarmHostResult {
    let mut changed = false;
    let existing_cp = find_warm_c0(&arts, warm_spec_hash).map(str::to_owned);

    let (c0_status, checkpoint_id) = if !req.force && existing_cp.is_some() {
        ("SKIPPED_ALREADY_WARM", existing_cp)
    } else {
        match run_c0_warmup(&state, &host, req, warm_spec_hash).await {
            Ok(cp_id) => {
                changed = true;
                ("WARMED", Some(cp_id))
            }
            Err(err) => {
                return WarmHostResult {
                    host_id: host.host_id,
                    c0_status: "FAILED",
                    checkpoint_id: None,
                    cache_status: None,
                    error: Some(err.to_string()),
                };
            }
        }
    };

    let mut cache_status = None;
    let mut cache_err = None;
    if let Some(ref cache_spec) = req.cache {
        let had_cache = has_cache_key(&arts, &cache_spec.cache_key);
        if !cache_spec.force_refresh && had_cache {
            cache_status = Some("SKIPPED_ALREADY_WARM");
        } else {
            match run_cache_refresh(&state, &host, &req.spec, cache_spec, had_cache).await {
                Ok(()) => {
                    changed = true;
                    cache_status = Some("WARMED");
                }
                Err(err) => {
                    cache_status = Some("FAILED");
                    cache_err = Some(err.to_string());
                }
            }
        }
    }

    if changed {
        let _ = poll_host_once(&state, &host).await;
    }

    WarmHostResult {
        host_id: host.host_id,
        c0_status,
        checkpoint_id,
        cache_status,
        error: cache_err,
    }
}

async fn run_c0_warmup(
    state: &HubState,
    host: &HostRecord,
    req: &WarmFleetReq,
    warm_spec_hash: &str,
) -> anyhow::Result<String> {
    let sb_id = state
        .http
        .create_sandbox(
            host,
            &CreateHostSandboxReq {
                name: Some(format!(
                    "warm-c0-{}",
                    &Uuid::new_v4().simple().to_string()[..10]
                )),
                vcpu_count: Some(req.spec.vcpu),
                mem_size_mib: Some(req.spec.mem_mib),
                labels: BTreeMap::from([
                    (LABEL_WARM_SPEC_HASH.to_owned(), warm_spec_hash.to_owned()),
                    (
                        "pumice.warm.oci_image_digest".to_owned(),
                        req.spec.oci_image_digest.trim().to_owned(),
                    ),
                    (
                        "pumice.warm.arch".to_owned(),
                        req.spec.arch.trim().to_owned(),
                    ),
                ]),
                network: None,
                disk: None,
            },
        )
        .await?;

    let outcome: anyhow::Result<String> = async {
        if let Some(ref script) = req.spec.setup_script
            && !script.trim().is_empty()
        {
            let res = state
                .http
                .run_command(
                    host,
                    &sb_id,
                    vec!["/bin/sh".to_owned(), "-euc".to_owned(), script.clone()],
                    req.setup_timeout_secs.saturating_mul(1000),
                )
                .await?;
            if res.timed_out || res.exit_code != 0 {
                anyhow::bail!(
                    "setup_script failed (exit_code={}, timed_out={}, stderr={})",
                    res.exit_code,
                    res.timed_out,
                    res.stderr.trim()
                );
            }
        }

        let cp_name = req
            .checkpoint_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map_or_else(
                || format!("warm-{}", &warm_spec_hash[7..19]),
                ToOwned::to_owned,
            );
        let cp_labels = BTreeMap::from([
            (LABEL_WARM_SPEC_HASH.to_owned(), warm_spec_hash.to_owned()),
            (
                "pumice.warm.oci_image_digest".to_owned(),
                req.spec.oci_image_digest.trim().to_owned(),
            ),
            (
                "pumice.warm.arch".to_owned(),
                req.spec.arch.trim().to_owned(),
            ),
        ]);
        state
            .http
            .create_checkpoint(host, &sb_id, cp_name, cp_labels)
            .await
    }
    .await;

    let _ = state.http.remove_sandbox(host, &sb_id).await;
    outcome
}

async fn run_cache_refresh(
    state: &HubState,
    host: &HostRecord,
    spec: &WarmSpec,
    cache: &WarmCacheSpec,
    had_cache: bool,
) -> anyhow::Result<()> {
    let temp_disk_id = format!("warm-cache-{}", &Uuid::new_v4().simple().to_string()[..12]);
    let size_bytes = cache.size_mib.saturating_mul(1024 * 1024);
    state
        .http
        .create_disk(
            host,
            &temp_disk_id,
            size_bytes,
            &format!("warm cache staging for {}", cache.cache_key),
        )
        .await?;

    let refresh_outcome: anyhow::Result<()> = async {
        let sb_id = state
            .http
            .create_sandbox(
                host,
                &CreateHostSandboxReq {
                    name: Some(format!(
                        "warm-disk-{}",
                        &Uuid::new_v4().simple().to_string()[..10]
                    )),
                    vcpu_count: Some(spec.vcpu),
                    mem_size_mib: Some(spec.mem_mib),
                    labels: BTreeMap::from([(
                        "pumice.warm.cache_key".to_owned(),
                        cache.cache_key.clone(),
                    )]),
                    network: None,
                    disk: Some(HostSandboxDiskReq {
                        disk_id: temp_disk_id.clone(),
                        mount_path: cache.mount_path.trim().to_owned(),
                        read_only: false,
                        cache_key: None,
                    }),
                },
            )
            .await?;

        let run_res = state
            .http
            .run_command(
                host,
                &sb_id,
                vec![
                    "/bin/sh".to_owned(),
                    "-euc".to_owned(),
                    cache.refresh_script.clone(),
                ],
                cache.timeout_secs.saturating_mul(1000),
            )
            .await;

        let _ = state.http.remove_sandbox(host, &sb_id).await;
        let out = run_res?;
        if out.timed_out || out.exit_code != 0 {
            anyhow::bail!(
                "cache refresh_script failed (exit_code={}, timed_out={}, stderr={})",
                out.exit_code,
                out.timed_out,
                out.stderr.trim()
            );
        }

        if cache.force_refresh || had_cache {
            state.http.delete_cache_base(host, &cache.cache_key).await?;
        }
        state
            .http
            .promote_cache_base(host, &temp_disk_id, &cache.cache_key)
            .await?;

        if state.host_has_artifact_store(&host.host_id)
            && let Err(err) = state.http.publish_cache_base(host, &cache.cache_key).await
        {
            tracing::warn!(
                host_id = %host.host_id,
                cache_key = %cache.cache_key,
                error = %err,
                "best-effort S3/R2 publish of refreshed cache base failed"
            );
        }
        Ok(())
    }
    .await;

    let _ = state.http.delete_disk(host, &temp_disk_id).await;
    refresh_outcome
}
