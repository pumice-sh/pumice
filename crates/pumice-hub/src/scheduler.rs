//! Deterministic locality-first host placement scheduler (pure, IO-free).

use std::collections::BTreeMap;

use thiserror::Error;

use crate::store::{ArtifactKind, HostArtifact, HostRecord};

/// Scheduling constraints and artifact locality hints for placing a compute lease.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlacementRequest {
    pub org_id: String,
    pub arch: String,
    pub required_labels: BTreeMap<String, String>,
    pub mem_mib: u64,
    pub warm_spec_hash: Option<String>,
    pub cache_key: Option<String>,
}

/// Host state plus local artifact inventory and in-flight reserved `PLACED` load.
#[derive(Debug, Clone)]
pub struct HostCandidate {
    pub host: HostRecord,
    pub artifacts: Vec<HostArtifact>,
    pub placed_leases: u32,
    pub placed_mem_mib: u64,
}

/// Selected host and optional warm checkpoint ID for instant fork placement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlacementDecision {
    pub host_id: String,
    pub endpoint_url: String,
    pub matched_checkpoint_id: Option<String>,
    pub matched_cache_key: bool,
    pub score: i64,
}

/// Failure when zero hosts pass hard scheduling constraints.
#[derive(Debug, Error)]
pub enum ScheduleError {
    #[error("no eligible host available: {0}")]
    NoEligibleHost(String),
}

const SCORE_WARM_C0: i64 = 10_000;
const SCORE_CACHE_KEY: i64 = 2_000;
const SCORE_LOW_MEM_PENALTY: i64 = -5_000;
const LOW_MEM_THRESHOLD_PERMILLE: u64 = 200;

/// Select the best host matching hard constraints, maximizing warm `C0` / `CacheKey` locality.
///
/// # Errors
/// Returns [`ScheduleError::NoEligibleHost`] if no candidate passes hard filters.
pub fn select_host(
    req: &PlacementRequest,
    candidates: &[HostCandidate],
) -> Result<PlacementDecision, ScheduleError> {
    if candidates.is_empty() {
        return Err(ScheduleError::NoEligibleHost(
            "no hosts enrolled".to_owned(),
        ));
    }

    struct RankedHost<'a> {
        score: i64,
        effective_active: u64,
        host_id: &'a str,
        endpoint_url: &'a str,
        matched_checkpoint_id: Option<String>,
        matched_cache_key: bool,
    }

    let mut rejections = Vec::new();
    let mut ranked: Vec<RankedHost<'_>> = Vec::new();

    for cand in candidates {
        if let Err(reason) = passes_hard_filters(req, cand) {
            rejections.push(format!("{}: {reason}", cand.host.host_id));
            continue;
        }

        let (score, matched_checkpoint_id, matched_cache_key) = score_candidate(req, cand);
        let effective_active = cand
            .host
            .active_sandboxes
            .saturating_add(u64::from(cand.placed_leases));
        ranked.push(RankedHost {
            score,
            effective_active,
            host_id: cand.host.host_id.as_str(),
            endpoint_url: cand.host.endpoint_url.as_str(),
            matched_checkpoint_id,
            matched_cache_key,
        });
    }

    ranked.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| a.effective_active.cmp(&b.effective_active))
            .then_with(|| a.host_id.cmp(b.host_id))
    });

    if let Some(best) = ranked.into_iter().next() {
        Ok(PlacementDecision {
            host_id: best.host_id.to_owned(),
            endpoint_url: best.endpoint_url.to_owned(),
            matched_checkpoint_id: best.matched_checkpoint_id,
            matched_cache_key: best.matched_cache_key,
            score: best.score,
        })
    } else {
        Err(ScheduleError::NoEligibleHost(rejections.join("; ")))
    }
}

fn passes_hard_filters(req: &PlacementRequest, cand: &HostCandidate) -> Result<(), &'static str> {
    let host = &cand.host;
    if !host.state.is_schedulable() {
        return Err("not READY");
    }
    if host.org_id != req.org_id {
        return Err("org_id mismatch");
    }
    if host.arch != req.arch {
        return Err("arch mismatch");
    }
    for (k, v) in &req.required_labels {
        if host.labels.get(k) != Some(v) {
            return Err("label mismatch");
        }
    }

    let effective_active = host
        .active_sandboxes
        .saturating_add(u64::from(cand.placed_leases));
    if effective_active >= u64::from(host.max_sandboxes) {
        return Err("max_sandboxes reached");
    }

    let effective_avail_mem = host.mem_available_mib.saturating_sub(cand.placed_mem_mib);
    let required_mem = req.mem_mib.saturating_add(host.mem_reserve_mib);
    if effective_avail_mem < required_mem {
        return Err("insufficient memory headroom");
    }

    Ok(())
}

fn score_candidate(req: &PlacementRequest, cand: &HostCandidate) -> (i64, Option<String>, bool) {
    let mut score: i64 = 0;
    let mut matched_checkpoint_id = None;
    let mut matched_cache_key = false;

    if let Some(ref warm_hash) = req.warm_spec_hash
        && let Some(hit) = cand
            .artifacts
            .iter()
            .find(|a| a.kind == ArtifactKind::WarmC0 && a.artifact_key == *warm_hash)
    {
        score += SCORE_WARM_C0;
        matched_checkpoint_id = hit.checkpoint_id.clone();
    }

    if let Some(ref cache_key) = req.cache_key
        && cand
            .artifacts
            .iter()
            .any(|a| a.kind == ArtifactKind::CacheKey && a.artifact_key == *cache_key)
    {
        score += SCORE_CACHE_KEY;
        matched_cache_key = true;
    }

    let effective_avail = cand
        .host
        .mem_available_mib
        .saturating_sub(cand.placed_mem_mib);
    let denom = cand
        .host
        .mem_total_mib
        .max(cand.host.mem_available_mib)
        .max(1);
    let free_ratio_permille = effective_avail
        .saturating_mul(1000)
        .checked_div(denom)
        .unwrap_or(0)
        .min(1000);
    score += i64::try_from(free_ratio_permille).unwrap_or(1000);

    if free_ratio_permille < LOW_MEM_THRESHOLD_PERMILLE {
        score += SCORE_LOW_MEM_PENALTY;
    }

    (score, matched_checkpoint_id, matched_cache_key)
}

#[cfg(test)]
mod tests {
    use crate::state::HostState;
    use crate::store::DEFAULT_ORG_ID;

    use super::*;

    fn mk_host(id: &str, state: HostState, avail_mib: u64, total_mib: u64) -> HostRecord {
        HostRecord {
            host_id: id.to_owned(),
            org_id: DEFAULT_ORG_ID.to_owned(),
            endpoint_url: format!("http://{id}:8080"),
            auth_token_ref: "env:TOK".to_owned(),
            ca_cert_pem: None,
            state,
            arch: "x86_64".to_owned(),
            labels: BTreeMap::from([("tier".to_owned(), "untrusted-pr".to_owned())]),
            mem_total_mib: total_mib,
            mem_available_mib: avail_mib,
            mem_reserve_mib: 1024,
            active_sandboxes: 2,
            max_sandboxes: 16,
            spare_pool_warm: 2,
            ficlone_supported: true,
            last_heartbeat_ms: Some(100),
            created_at_ms: 50,
        }
    }

    fn base_req() -> PlacementRequest {
        PlacementRequest {
            org_id: DEFAULT_ORG_ID.to_owned(),
            arch: "x86_64".to_owned(),
            required_labels: BTreeMap::from([("tier".to_owned(), "untrusted-pr".to_owned())]),
            mem_mib: 512,
            warm_spec_hash: Some("sha256:warm-1".to_owned()),
            cache_key: Some("rust-main".to_owned()),
        }
    }

    #[test]
    fn prefers_warm_c0_over_more_free_memory_and_spills_under_backpressure() {
        let req = base_req();
        let warm_host = HostCandidate {
            host: mk_host("host-warm", HostState::Ready, 10_000, 32_000),
            artifacts: vec![HostArtifact {
                kind: ArtifactKind::WarmC0,
                artifact_key: "sha256:warm-1".to_owned(),
                checkpoint_id: Some("cp-c0".to_owned()),
            }],
            placed_leases: 0,
            placed_mem_mib: 0,
        };
        let cold_rich = HostCandidate {
            host: mk_host("host-cold", HostState::Ready, 30_000, 32_000),
            artifacts: vec![HostArtifact {
                kind: ArtifactKind::CacheKey,
                artifact_key: "rust-main".to_owned(),
                checkpoint_id: None,
            }],
            placed_leases: 0,
            placed_mem_mib: 0,
        };

        let decision = select_host(&req, &[cold_rich.clone(), warm_host]).unwrap();
        assert_eq!(decision.host_id, "host-warm");
        assert_eq!(decision.matched_checkpoint_id.as_deref(), Some("cp-c0"));
        assert!(!decision.matched_cache_key);

        let cache_starved = HostCandidate {
            host: mk_host("host-cache-low", HostState::Ready, 4_000, 32_000),
            artifacts: vec![HostArtifact {
                kind: ArtifactKind::CacheKey,
                artifact_key: "rust-main".to_owned(),
                checkpoint_id: None,
            }],
            placed_leases: 0,
            placed_mem_mib: 0,
        };
        let empty_rich = HostCandidate {
            host: mk_host("host-empty-rich", HostState::Ready, 30_000, 32_000),
            artifacts: Vec::new(),
            placed_leases: 0,
            placed_mem_mib: 0,
        };
        let mut cache_req = base_req();
        cache_req.warm_spec_hash = None;
        let spilled = select_host(&cache_req, &[cache_starved, empty_rich]).unwrap();
        assert_eq!(spilled.host_id, "host-empty-rich");
        assert!(!spilled.matched_cache_key);

        let matched_cache = select_host(&cache_req, &[cold_rich]).unwrap();
        assert!(matched_cache.matched_cache_key);
    }

    #[test]
    fn filters_draining_arch_labels_slots_and_placed_memory() {
        let req = base_req();
        let mut wrong_arch = mk_host("h1", HostState::Ready, 16_000, 32_000);
        wrong_arch.arch = "aarch64".to_owned();

        let draining = mk_host("h2", HostState::Draining, 16_000, 32_000);
        let full_slots = HostCandidate {
            host: mk_host("h3", HostState::Ready, 16_000, 32_000),
            artifacts: Vec::new(),
            placed_leases: 14,
            placed_mem_mib: 0,
        };
        let mem_reserved = HostCandidate {
            host: mk_host("h4", HostState::Ready, 4_000, 32_000),
            artifacts: Vec::new(),
            placed_leases: 0,
            placed_mem_mib: 2_600,
        };
        let ok_host = HostCandidate {
            host: mk_host("h5", HostState::Ready, 16_000, 32_000),
            artifacts: Vec::new(),
            placed_leases: 0,
            placed_mem_mib: 0,
        };

        let res = select_host(
            &req,
            &[
                HostCandidate {
                    host: wrong_arch,
                    artifacts: Vec::new(),
                    placed_leases: 0,
                    placed_mem_mib: 0,
                },
                HostCandidate {
                    host: draining,
                    artifacts: Vec::new(),
                    placed_leases: 0,
                    placed_mem_mib: 0,
                },
                full_slots,
                mem_reserved,
                ok_host,
            ],
        )
        .unwrap();
        assert_eq!(res.host_id, "h5");
    }
}
