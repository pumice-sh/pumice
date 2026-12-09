//! GitHub Actions OIDC RS256 JWKS verification and declarative policy mapping.

use std::collections::HashMap;
use std::sync::RwLock;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use serde::Deserialize;
use tokio::sync::Mutex as AsyncMutex;

use crate::host_client::HostHttpClient;
use crate::state::CacheMode;
use crate::store::{FleetStore, OidcPolicyRecord};

/// Verified GitHub Actions OIDC claims bound to an explicit policy grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedOidcGrant {
    pub org_id: String,
    pub policy_id: String,
    pub subject: String,
    pub repository: String,
    pub event_name: String,
    pub pr_number: Option<u64>,
    pub target_tier: String,
    pub egress_profile: String,
    pub cache_mode: CacheMode,
    pub max_concurrent_per_repo: u32,
    pub max_concurrent_per_pr: u32,
    pub max_lease_ttl_secs: u64,
    pub max_vcpu: u32,
    pub max_mem_mib: u64,
}

#[derive(Debug, Deserialize)]
struct GitHubOidcClaims {
    iss: String,
    sub: String,
    #[serde(default)]
    #[expect(
        dead_code,
        reason = "validated by jsonwebtoken Validation::set_audience"
    )]
    aud: Option<serde_json::Value>,
    #[serde(default)]
    repository: Option<String>,
    #[serde(default)]
    event_name: Option<String>,
    #[serde(rename = "ref", default)]
    git_ref: Option<String>,
    #[serde(default)]
    job_workflow_ref: Option<String>,
    #[serde(default)]
    workflow_ref: Option<String>,
}

#[derive(Default)]
struct JwksState {
    keys: HashMap<String, DecodingKey>,
    last_refresh: Option<Instant>,
}

/// Caching JWKS verifier with unknown-`kid` refresh cooldown to prevent JWKS amplification DoS.
pub struct OidcVerifier {
    issuer: String,
    audience: String,
    jwks_url: String,
    refresh_cooldown: Duration,
    http: HostHttpClient,
    state: RwLock<JwksState>,
    refresh_lock: AsyncMutex<()>,
}

impl std::fmt::Debug for OidcVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OidcVerifier")
            .field("issuer", &self.issuer)
            .field("audience", &self.audience)
            .field("jwks_url", &self.jwks_url)
            .field("refresh_cooldown", &self.refresh_cooldown)
            .finish_non_exhaustive()
    }
}

impl OidcVerifier {
    /// Construct a new [`OidcVerifier`].
    #[must_use]
    pub fn new(
        issuer: String,
        audience: String,
        jwks_url: String,
        refresh_cooldown: Duration,
        http: HostHttpClient,
    ) -> Self {
        Self {
            issuer,
            audience,
            jwks_url,
            refresh_cooldown,
            http,
            state: RwLock::new(JwksState::default()),
            refresh_lock: AsyncMutex::new(()),
        }
    }

    /// Seed keys directly (primarily for offline unit tests).
    ///
    /// # Errors
    /// Returns an error if parsing the `JwkSet` or locking fails.
    pub fn seed_jwks(&self, jwks: &JwkSet) -> Result<()> {
        let parsed = build_decoding_keys(jwks)?;
        let mut guard = self
            .state
            .write()
            .map_err(|_| anyhow!("jwks lock poisoned"))?;
        guard.keys = parsed;
        guard.last_refresh = Some(Instant::now());
        Ok(())
    }

    /// Verify a JWT using `RS256` strictly and match against enabled declarative OIDC policies.
    ///
    /// # Errors
    /// Returns an error if the JWT header/signature/claims are invalid or no policy matches.
    pub async fn verify_and_authorize(
        &self,
        jwt: &str,
        store: &dyn FleetStore,
    ) -> Result<ResolvedOidcGrant> {
        let header = decode_header(jwt).context("invalid OIDC JWT header")?;
        if header.alg != Algorithm::RS256 {
            bail!(
                "unsupported OIDC JWT algorithm `{:?}`; only RS256 is permitted",
                header.alg
            );
        }
        let kid = header
            .kid
            .ok_or_else(|| anyhow!("OIDC JWT header missing `kid`"))?;

        let key = self.resolve_key(&kid).await?;

        let mut validation = Validation::new(Algorithm::RS256);
        validation.validate_exp = true;
        validation.validate_nbf = true;
        validation.leeway = 30;
        validation.set_issuer(&[&self.issuer]);
        validation.set_audience(&[&self.audience]);
        validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);

        let token_data = decode::<GitHubOidcClaims>(jwt, &key, &validation)
            .context("OIDC JWT signature or claims verification failed")?;
        let claims = token_data.claims;
        if claims.iss != self.issuer {
            bail!("OIDC issuer mismatch");
        }

        let repo = claims
            .repository
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("OIDC JWT missing `repository` claim"))?;
        let event_name = claims
            .event_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("OIDC JWT missing `event_name` claim"))?;
        let workflow_ref = claims
            .job_workflow_ref
            .as_deref()
            .or(claims.workflow_ref.as_deref());

        let policies = store
            .list_oidc_policies(None)
            .map_err(|e| anyhow!("load oidc policies: {e}"))?;
        let matched = select_matching_policy(
            &policies,
            &claims.iss,
            &self.audience,
            repo,
            event_name,
            claims.git_ref.as_deref(),
            workflow_ref,
        )
        .ok_or_else(|| anyhow!("no enabled OIDC policy permits `{repo}` ({event_name})"))?;

        let pr_number = if event_name == "pull_request" || event_name == "pull_request_target" {
            claims.git_ref.as_deref().and_then(parse_pr_number_from_ref)
        } else {
            None
        };

        Ok(ResolvedOidcGrant {
            org_id: matched.org_id.clone(),
            policy_id: matched.policy_id.clone(),
            subject: claims.sub,
            repository: repo.to_owned(),
            event_name: event_name.to_owned(),
            pr_number,
            target_tier: matched.target_tier.clone(),
            egress_profile: matched.egress_profile.clone(),
            cache_mode: matched.cache_mode,
            max_concurrent_per_repo: matched.max_concurrent_per_repo,
            max_concurrent_per_pr: matched.max_concurrent_per_pr,
            max_lease_ttl_secs: matched.max_lease_ttl_secs,
            max_vcpu: matched.max_vcpu,
            max_mem_mib: matched.max_mem_mib,
        })
    }

    async fn resolve_key(&self, kid: &str) -> Result<DecodingKey> {
        {
            let guard = self
                .state
                .read()
                .map_err(|_| anyhow!("jwks lock poisoned"))?;
            if let Some(key) = lookup_key_or_cooldown(&guard, kid, self.refresh_cooldown)? {
                return Ok(key);
            }
        }

        let _refresh_guard = self.refresh_lock.lock().await;
        if let Some(key) = self.claim_refresh_cooldown(kid)? {
            return Ok(key);
        }

        let resp = self
            .http
            .fetch_url(&self.jwks_url)
            .await
            .context("fetch OIDC JWKS")?;
        if !resp.status.is_success() {
            bail!("JWKS fetch failed with HTTP {}", resp.status);
        }
        let jwk_set: JwkSet = serde_json::from_slice(&resp.body).context("parse JWKS JSON")?;
        let parsed = build_decoding_keys(&jwk_set)?;

        let mut guard = self
            .state
            .write()
            .map_err(|_| anyhow!("jwks lock poisoned"))?;
        guard.keys = parsed;
        guard.last_refresh = Some(Instant::now());
        guard
            .keys
            .get(kid)
            .cloned()
            .ok_or_else(|| anyhow!("OIDC `kid` `{kid}` not present in JWKS"))
    }

    fn claim_refresh_cooldown(&self, kid: &str) -> Result<Option<DecodingKey>> {
        let mut guard = self
            .state
            .write()
            .map_err(|_| anyhow!("jwks lock poisoned"))?;
        if let Some(key) = lookup_key_or_cooldown(&guard, kid, self.refresh_cooldown)? {
            return Ok(Some(key));
        }
        guard.last_refresh = Some(Instant::now());
        Ok(None)
    }
}

fn lookup_key_or_cooldown(
    state: &JwksState,
    kid: &str,
    cooldown: Duration,
) -> Result<Option<DecodingKey>> {
    if let Some(key) = state.keys.get(kid) {
        return Ok(Some(key.clone()));
    }
    if let Some(last) = state.last_refresh
        && last.elapsed() < cooldown
    {
        bail!("unknown OIDC `kid` `{kid}` and JWKS refresh cooldown active");
    }
    Ok(None)
}

fn build_decoding_keys(jwk_set: &JwkSet) -> Result<HashMap<String, DecodingKey>> {
    let mut keys = HashMap::new();
    for jwk in &jwk_set.keys {
        if let Some(ref kid) = jwk.common.key_id
            && let Ok(key) = DecodingKey::from_jwk(jwk)
        {
            keys.insert(kid.clone(), key);
        }
    }
    if keys.is_empty() {
        bail!("JWKS contained zero usable signing keys");
    }
    Ok(keys)
}

fn select_matching_policy<'a>(
    policies: &'a [OidcPolicyRecord],
    issuer: &str,
    audience: &str,
    repo: &str,
    event_name: &str,
    git_ref: Option<&str>,
    workflow_ref: Option<&str>,
) -> Option<&'a OidcPolicyRecord> {
    let mut matches: Vec<(usize, &'a OidcPolicyRecord)> = policies
        .iter()
        .filter(|p| p.enabled)
        .filter(|p| p.issuer == issuer && p.audience == audience)
        .filter(|p| glob_matches(&p.repo_pattern, repo))
        .filter(|p| p.events.iter().any(|ev| ev == event_name || ev == "*"))
        .filter(|p| match &p.ref_pattern {
            Some(pat) => git_ref.is_some_and(|r| glob_matches(pat, r)),
            None => true,
        })
        .filter(|p| match &p.workflow_ref_pattern {
            Some(pat) => workflow_ref.is_some_and(|w| glob_matches(pat, w)),
            None => true,
        })
        .map(|p| (policy_specificity(p), p))
        .collect();

    matches.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| a.1.policy_id.cmp(&b.1.policy_id))
    });
    matches.into_iter().next().map(|(_, p)| p)
}

fn policy_specificity(p: &OidcPolicyRecord) -> usize {
    let literal_len = |s: &str| s.chars().filter(|c| *c != '*' && *c != '?').count();
    let mut score = literal_len(&p.repo_pattern) * 4;
    if !p.repo_pattern.contains('*') && !p.repo_pattern.contains('?') {
        score += 100;
    }
    if let Some(ref r) = p.ref_pattern {
        score += 20 + literal_len(r);
    }
    if let Some(ref w) = p.workflow_ref_pattern {
        score += 20 + literal_len(w);
    }
    if p.events.iter().all(|e| e != "*") {
        score += 10;
    }
    score
}

/// Match `*` and `?` globs in O(N*M) time without regex allocations or backtracking explosions.
#[must_use]
pub fn glob_matches(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0_usize, 0_usize);
    let (mut star_pi, mut star_ti) = (None::<usize>, 0_usize);

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn parse_pr_number_from_ref(git_ref: &str) -> Option<u64> {
    let rest = git_ref.strip_prefix("refs/pull/")?;
    let num_part = rest.split('/').next()?;
    num_part.parse::<u64>().ok()
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use jsonwebtoken::{EncodingKey, Header, encode};
    use serde::Serialize;

    use crate::config::{DEFAULT_GITHUB_OIDC_AUDIENCE, DEFAULT_GITHUB_OIDC_ISSUER};
    use crate::store::sqlite::SqliteFleetStore;
    use crate::store::{DEFAULT_ORG_ID, now_unix_ms};

    use super::*;

    const TEST_N_B64: &str = "-RJ3kVoTQmvVTsSC_oqMBgnMPZcaV80nKvpq1FOtytMGWj0dQtL2pUaKZ6OwpW6-MEVU6eEqr3EOaie--jmVHkqkslSbANNGAMPB5ddzWKVQgtDqG1KteOPuHXLdTufFzbJNTDEsJOyEf13h4NTyABQ6_agLJJ-zZdnQ_Z0ROKpyRHyyA3Ue98VEFsYCqPo41hZ_50_YS18ipdVdUYhViVIVY30vwcJ_euo5y2jNdrc2Q8h3lbwscNq65_CqHQm61UoAGg6kG2jxziduC6EW7uZUoAXwTkHgKUN1WbybvNf1TvsQdp3uqwG8gV0CpldpS3IiMf4RI-TPi8RkvTlzFQ";
    const TEST_E_B64: &str = "AQAB";
    const TEST_DER_B64: &str = "MIIEowIBAAKCAQEA+RJ3kVoTQmvVTsSC/oqMBgnMPZcaV80nKvpq1FOtytMGWj0dQtL2pUaKZ6OwpW6+MEVU6eEqr3EOaie++jmVHkqkslSbANNGAMPB5ddzWKVQgtDqG1KteOPuHXLdTufFzbJNTDEsJOyEf13h4NTyABQ6/agLJJ+zZdnQ/Z0ROKpyRHyyA3Ue98VEFsYCqPo41hZ/50/YS18ipdVdUYhViVIVY30vwcJ/euo5y2jNdrc2Q8h3lbwscNq65/CqHQm61UoAGg6kG2jxziduC6EW7uZUoAXwTkHgKUN1WbybvNf1TvsQdp3uqwG8gV0CpldpS3IiMf4RI+TPi8RkvTlzFQIDAQABAoIBADndPfUBSa8pMS2y/sHW+y/d79qxM5gJW9uiwNXiOOKBgxzMzPL84vtDt5zbTQsp/rplKRSK0KlgqRolcLteTFP0wG2DtV0MOFuuHupgUvZZtaomkfTWEOIghe3GhT6zHuOqVEXquJg9cIzMiVD799rn2Eqc0zXnejyjzWdWKa2RilU+cihUYQSE5yIqsPAdgZah22DfvYlWRovHyzJ4JPX0tw94db0/IRjR3TG5wymkcUVFA7nUrKzX9x/kC1T7xWnCaVgS19iUc/H5S7aCgoupEHxIHa+YzQqhKPSnj/pdajkvyiQTkABD5WPQTupv+3DNqLRVzBlRBLb01pV7uMMCgYEA/SHES8WQDTmt27FdxmOREyB0gMYP9YpFlfYL3y+P13HwiHj8+JUTshNQBoriYTrFq9yFp1a+owbBXOHJCaN8ifdqQYFbbDVZyb0BpFEQ/QNgsUU0Fqv72BKHIUuxIDQojRUI3MtyntMJVi0BJZsRvh+97eYjxYlq8ksL9bBK1k8CgYEA++TsrxEI4q6h5JUYJioDb8W7p4i0Fo5+PdZCjZr/8TkKHi9aeSPxGik3DGTEpySr2137u5fAq50VukR7J5DLhZDx6QKBvIUDRMcnbJmP1vbV/2ewZkDao49HjexKaAXKcUDy6TGXxuwsh1LCGLQ6collzzHGOqLjsL8xle1gK1sCgYAgUxyPFIaFudTi1i6EdBiFmcJm42QMVgD22nm/oYI73/f4ZYLgd6ERP3gbrcak5e1yOfHzYZdsmCM/KjITAgaYU7kE7nDvS4zQv0sjYZrKxJCnco/pSUMa35rT/Kd81kxLX+FG2NAlSgvKLmsUE05bug/1/kqZIig/EqhPUpjr7wKBgQCAMpAqwRaul4YZWbACrFs3ZYEN0Msmt7qUKhmRDBO6Zvc5SYxYHuy0DcnQavCSyF0WtgxJ+v+516aZOAUdq9mIzq3vkrEIiwGQ3XK5GKZWFyXuaI0kXVlo6KDYICv2KQxQ+2clO3ItcUFwVbQm8oLUjAzemEx0xzXuXEAWN8s8BQKBgGB6Q4yO+sSPmwHsv0bAjyx6Wcjkh+gD6JQbIb+e5z72UZsXECmJboEn16e4ILuLycb1MoLp102OmfTLWsg9L0jU1syBOpEZw5Yg8lbifEJlj1hndaslPqHtPnv5u3XHE3o2rRBcBQtGf0htfx06SSNSRV1FHzKqaFCjXNtfI9a2";

    #[derive(Serialize)]
    struct TestClaims<'a> {
        iss: &'a str,
        aud: &'a str,
        sub: &'a str,
        exp: u64,
        nbf: u64,
        repository: &'a str,
        event_name: &'a str,
        #[serde(rename = "ref")]
        git_ref: &'a str,
    }

    fn test_jwk_set(kid: &str) -> JwkSet {
        serde_json::from_value(serde_json::json!({
            "keys": [{
                "kty": "RSA",
                "kid": kid,
                "alg": "RS256",
                "use": "sig",
                "n": TEST_N_B64,
                "e": TEST_E_B64
            }]
        }))
        .unwrap()
    }

    fn test_encoding_key() -> EncodingKey {
        let der = base64::engine::general_purpose::STANDARD
            .decode(TEST_DER_B64)
            .unwrap();
        EncodingKey::from_rsa_der(&der)
    }

    #[test]
    fn glob_and_pr_ref_parsing_work() {
        assert!(glob_matches("pumice-sh/*", "pumice-sh/pumice"));
        assert!(!glob_matches("pumice-sh/*", "other/pumice"));
        assert!(glob_matches("refs/pull/*/merge", "refs/pull/42/merge"));
        assert_eq!(parse_pr_number_from_ref("refs/pull/42/merge"), Some(42));
        assert_eq!(parse_pr_number_from_ref("refs/heads/main"), None);
    }

    #[tokio::test]
    async fn oidc_verifier_validates_rs256_claims_and_rejects_bad_tokens() {
        let store = SqliteFleetStore::open_in_memory().unwrap();
        store
            .insert_oidc_policy(OidcPolicyRecord {
                policy_id: "pol-pr".to_owned(),
                org_id: DEFAULT_ORG_ID.to_owned(),
                name: "fork-pr".to_owned(),
                issuer: DEFAULT_GITHUB_OIDC_ISSUER.to_owned(),
                audience: DEFAULT_GITHUB_OIDC_AUDIENCE.to_owned(),
                repo_pattern: "pumice-sh/*".to_owned(),
                events: vec!["pull_request".to_owned()],
                ref_pattern: Some("refs/pull/*/merge".to_owned()),
                workflow_ref_pattern: None,
                target_tier: "untrusted-pr".to_owned(),
                egress_profile: "strict-pr".to_owned(),
                cache_mode: CacheMode::Ro,
                max_concurrent_per_repo: 8,
                max_concurrent_per_pr: 2,
                max_lease_ttl_secs: 900,
                max_vcpu: 4,
                max_mem_mib: 2048,
                enabled: true,
                created_at_ms: now_unix_ms(),
            })
            .unwrap();

        let verifier = OidcVerifier::new(
            DEFAULT_GITHUB_OIDC_ISSUER.to_owned(),
            DEFAULT_GITHUB_OIDC_AUDIENCE.to_owned(),
            "http://127.0.0.1:9/jwks".to_owned(),
            Duration::from_secs(60),
            HostHttpClient::new(),
        );
        verifier.seed_jwks(&test_jwk_set("k1")).unwrap();

        let now_secs = jsonwebtoken::get_current_timestamp();
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some("k1".to_owned());
        let claims = TestClaims {
            iss: DEFAULT_GITHUB_OIDC_ISSUER,
            aud: DEFAULT_GITHUB_OIDC_AUDIENCE,
            sub: "repo:pumice-sh/pumice:pull_request",
            exp: now_secs + 300,
            nbf: now_secs.saturating_sub(5),
            repository: "pumice-sh/pumice",
            event_name: "pull_request",
            git_ref: "refs/pull/42/merge",
        };
        let valid_jwt = encode(&header, &claims, &test_encoding_key()).unwrap();
        let grant = verifier
            .verify_and_authorize(&valid_jwt, &store)
            .await
            .unwrap();
        assert_eq!(grant.target_tier, "untrusted-pr");
        assert_eq!(grant.cache_mode, CacheMode::Ro);
        assert_eq!(grant.pr_number, Some(42));

        let expired = TestClaims {
            exp: now_secs.saturating_sub(120),
            ..claims
        };
        let expired_jwt = encode(&header, &expired, &test_encoding_key()).unwrap();
        let _ = verifier
            .verify_and_authorize(&expired_jwt, &store)
            .await
            .unwrap_err();

        let wrong_aud = TestClaims {
            aud: "wrong-audience",
            ..claims
        };
        let wrong_aud_jwt = encode(&header, &wrong_aud, &test_encoding_key()).unwrap();
        let _ = verifier
            .verify_and_authorize(&wrong_aud_jwt, &store)
            .await
            .unwrap_err();

        let hs_header = Header::new(Algorithm::HS256);
        let hs_jwt = encode(
            &hs_header,
            &claims,
            &EncodingKey::from_secret(b"secret").unwrap(),
        )
        .unwrap();
        let _ = verifier
            .verify_and_authorize(&hs_jwt, &store)
            .await
            .unwrap_err();

        let mut bad_kid = Header::new(Algorithm::RS256);
        bad_kid.kid = Some("unknown-kid".to_owned());
        let bad_kid_jwt = encode(&bad_kid, &claims, &test_encoding_key()).unwrap();
        let err = verifier
            .verify_and_authorize(&bad_kid_jwt, &store)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("cooldown"));
    }
}
