use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use bytes::Bytes;
use http::header::{AUTHORIZATION, CONTENT_LENGTH, HeaderName, HeaderValue};
use http::{HeaderMap, Uri};

use super::scrub::{decode_basic_auth_value, json_escape_secret, percent_encode_rfc3986};
use super::*;
use crate::error::{SecretError, SecretInjectionError};

fn sample_vault(
    action: PlaceholderMismatchAction,
) -> (SecretVault, PlaceholderToken, PlaceholderToken) {
    let openai_ph = PlaceholderToken::generate();
    let github_ph = PlaceholderToken::generate();

    let openai = SecretBinding::try_new(
        "OPENAI_API_KEY",
        openai_ph.clone(),
        SecretValue::try_new("OPENAI_API_KEY", "sk-live-super-secret-openai-987654321")
            .expect("valid secret"),
        vec!["api.openai.com".parse().expect("valid host")],
        InjectionTargets::headers_only(),
    )
    .expect("valid binding");

    let github = SecretBinding::try_new(
        "GITHUB_TOKEN",
        github_ph.clone(),
        SecretValue::try_new("GITHUB_TOKEN", "ghp_realTokenValue0123456789").expect("valid secret"),
        vec![
            "github.com".parse().expect("valid host"),
            "*.github.com".parse().expect("valid wildcard"),
        ],
        InjectionTargets::headers_and_body(),
    )
    .expect("valid binding");

    let mut builder = SecretVault::builder();
    builder
        .add_binding(openai)
        .add_binding(github)
        .mismatch_action(action);
    let vault = builder.build().expect("valid vault");
    (vault, openai_ph, github_ph)
}

#[test]
fn secret_value_debug_is_redacted_and_guest_env_never_contains_real_secret() {
    let (vault, openai_ph, _) = sample_vault(PlaceholderMismatchAction::RejectRequest);
    let secret = SecretValue::try_new("KEY", "sk-super-secret-value").expect("valid secret");
    let debug_str = format!("{secret:?}");
    assert!(!debug_str.contains("sk-super-secret-value"));
    assert!(debug_str.contains("REDACTED"));

    let vault_debug = format!("{vault:?}");
    assert!(!vault_debug.contains("sk-live-super-secret"));
    assert!(!vault_debug.contains("ghp_realTokenValue"));

    let env = vault.guest_env();
    assert_eq!(env.get("OPENAI_API_KEY"), Some(&openai_ph.to_string()));
    assert!(!env.values().any(|v| v.contains("sk-live")));
}

#[test]
fn injects_bearer_and_basic_auth_on_allowed_host_only() {
    let (vault, openai_ph, github_ph) = sample_vault(PlaceholderMismatchAction::RejectRequest);

    let mut headers = HeaderMap::new();
    headers.insert(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {openai_ph}")).expect("valid header"),
    );
    let mut uri: Uri = "/v1/responses".parse().expect("valid uri");
    let mut body = Bytes::from_static(b"{}");

    let report = vault
        .inject_request("API.OPENAI.COM.", &mut headers, &mut uri, &mut body)
        .expect("allowed host should inject");
    assert_eq!(report.injected_secret_names, vec!["OPENAI_API_KEY"]);
    assert_eq!(
        headers.get(AUTHORIZATION).expect("auth header"),
        "Bearer sk-live-super-secret-openai-987654321"
    );

    let mut git_headers = HeaderMap::new();
    let basic_payload = BASE64_STD.encode(format!("x-access-token:{github_ph}"));
    git_headers.insert(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Basic {basic_payload}")).expect("valid header"),
    );
    let mut git_uri: Uri = "/org/repo.git/info/refs".parse().expect("valid uri");
    let mut git_body = Bytes::new();

    let git_report = vault
        .inject_request("github.com", &mut git_headers, &mut git_uri, &mut git_body)
        .expect("github.com should inject Basic auth");
    assert_eq!(git_report.injected_secret_names, vec!["GITHUB_TOKEN"]);
    let expected_basic = format!(
        "Basic {}",
        BASE64_STD.encode("x-access-token:ghp_realTokenValue0123456789")
    );
    assert_eq!(
        git_headers.get(AUTHORIZATION).expect("auth header"),
        expected_basic.as_str()
    );
}

#[test]
fn blocks_cross_host_exfiltration_in_header_basic_query_and_body() {
    let (vault, openai_ph, _) = sample_vault(PlaceholderMismatchAction::RejectRequest);

    let mut headers = HeaderMap::new();
    headers.insert(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {openai_ph}")).expect("valid header"),
    );
    let mut uri: Uri = "/steal".parse().expect("valid uri");
    let mut body = Bytes::new();
    let err = vault
        .inject_request("github.com", &mut headers, &mut uri, &mut body)
        .expect_err("cross-host header exfil must be rejected");
    assert!(matches!(err, SecretInjectionError::HostMismatch { .. }));
    assert_eq!(
        headers.get(AUTHORIZATION).expect("header"),
        &format!("Bearer {openai_ph}")
    );

    let mut basic_headers = HeaderMap::new();
    let b64 = BASE64_STD.encode(format!("user:{openai_ph}"));
    basic_headers.insert(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Basic {b64}")).expect("valid header"),
    );
    let err = vault
        .inject_request("evil.com", &mut basic_headers, &mut uri, &mut body)
        .expect_err("cross-host Basic auth exfil must be rejected");
    assert!(matches!(err, SecretInjectionError::HostMismatch { .. }));

    let mut empty_headers = HeaderMap::new();
    let mut exfil_body = Bytes::from(format!(r#"{{"leak":"{openai_ph}"}}"#));
    let err = vault
        .inject_request("evil.com", &mut empty_headers, &mut uri, &mut exfil_body)
        .expect_err("cross-host body exfil must be rejected");
    assert!(matches!(err, SecretInjectionError::HostMismatch { .. }));

    let mut body_on_openai = Bytes::from(format!(r#"{{"key":"{openai_ph}"}}"#));
    let err = vault
        .inject_request(
            "api.openai.com",
            &mut empty_headers,
            &mut uri,
            &mut body_on_openai,
        )
        .expect_err("body target disallowed for headers_only secret");
    assert!(matches!(
        err,
        SecretInjectionError::TargetDisallowed {
            location: "body",
            ..
        }
    ));
}

#[test]
fn response_scrubbing_replaces_echoed_real_secrets_with_placeholders() {
    let (vault, openai_ph, _) = sample_vault(PlaceholderMismatchAction::RejectRequest);

    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(
        "x-echo-auth",
        HeaderValue::from_static("Bearer sk-live-super-secret-openai-987654321"),
    );
    resp_headers.insert(CONTENT_LENGTH, HeaderValue::from_static("60"));

    let mut resp_body = Bytes::from_static(b"{\"echo\":\"sk-live-super-secret-openai-987654321\"}");
    let report = vault.scrub_response(&mut resp_headers, &mut resp_body);

    assert_eq!(report.scrubbed_secret_names, vec!["OPENAI_API_KEY"]);
    assert_eq!(report.occurrences, 2);

    let body_str = std::str::from_utf8(&resp_body).expect("utf8");
    assert!(!body_str.contains("sk-live-super-secret-openai-987654321"));
    assert!(body_str.contains(openai_ph.as_str()));

    let hdr_str = resp_headers
        .get("x-echo-auth")
        .expect("header")
        .to_str()
        .expect("str");
    assert!(!hdr_str.contains("sk-live-super-secret-openai-987654321"));
    assert!(hdr_str.contains(openai_ph.as_str()));

    assert_eq!(
        resp_headers.get(CONTENT_LENGTH).expect("content-length"),
        resp_body.len().to_string().as_str()
    );
}

#[test]
fn rejects_overlapping_placeholders() {
    let a = SecretBinding::try_new(
        "A",
        PlaceholderToken::try_new("pumice_tok_1234").expect("valid"),
        SecretValue::try_new("A", "secret_a").expect("valid"),
        vec!["api.example.com".parse().expect("valid")],
        InjectionTargets::headers_only(),
    )
    .expect("valid");
    let b = SecretBinding::try_new(
        "B",
        PlaceholderToken::try_new("pumice_tok_123456").expect("valid"),
        SecretValue::try_new("B", "secret_b").expect("valid"),
        vec!["api.example.com".parse().expect("valid")],
        InjectionTargets::headers_only(),
    )
    .expect("valid");

    let mut builder = SecretVault::builder();
    builder.add_binding(a).add_binding(b);
    assert!(matches!(
        builder.build(),
        Err(SecretError::ConflictingPlaceholder { .. })
    ));
}

#[test]
fn scrub_text_redacts_raw_and_encoded_secrets_in_errors() {
    let (vault, openai_ph, github_ph) = sample_vault(PlaceholderMismatchAction::RejectRequest);

    let mut git_headers = HeaderMap::new();
    let guest_basic = BASE64_STD.encode(format!("x-access-token:{github_ph}"));
    let real_basic = BASE64_STD.encode("x-access-token:ghp_realTokenValue0123456789");
    git_headers.insert(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Basic {guest_basic}")).expect("hdr"),
    );
    let mut git_uri: Uri = "/org/repo".parse().expect("uri");
    let mut git_body = Bytes::new();
    let report = vault
        .inject_request("github.com", &mut git_headers, &mut git_uri, &mut git_body)
        .expect("inject");

    let raw_err = format!(
        "upstream rejected Bearer sk-live-super-secret-openai-987654321 and Basic {real_basic}"
    );
    let scrubbed = vault.scrub_text(&report, &raw_err);
    assert!(!scrubbed.contains("sk-live-super-secret-openai-987654321"));
    assert!(!scrubbed.contains(&real_basic));
    assert!(scrubbed.contains(openai_ph.as_str()));
    assert!(scrubbed.contains(&guest_basic));
}

#[test]
fn has_secrets_for_host_distinguishes_bound_and_unbound_hosts() {
    let empty = SecretVault::empty();
    assert!(!empty.has_secrets_for_host("api.openai.com"));

    let (vault, _, _) = sample_vault(PlaceholderMismatchAction::RejectRequest);
    assert!(vault.has_secrets_for_host("api.openai.com"));
    assert!(vault.has_secrets_for_host("API.OPENAI.COM."));
    assert!(!vault.has_secrets_for_host("cdn.example.com"));
}

#[test]
fn prop_scrub_response_zero_leakage_across_overlapping_and_encoded_secrets() {
    const ALPHABET: &[u8] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_/+?&=\"\\:%!";
    let mut seed: u64 = 0xA24B_AED4_963E_E407;
    let mut next_u64 = || -> u64 {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };

    for case_idx in 0..150usize {
        let num_secrets = 1 + usize::try_from(next_u64() % 3).unwrap_or(0);
        let mut raw_secrets: Vec<String> = Vec::with_capacity(num_secrets);
        let mut placeholders: Vec<PlaceholderToken> = Vec::with_capacity(num_secrets);
        let mut builder = SecretVault::builder();

        let base_len = 10 + usize::try_from(next_u64() % 10).unwrap_or(0);
        let alpha_len = u64::try_from(ALPHABET.len()).unwrap_or(1);
        let base: String = (0..base_len)
            .map(|_| ALPHABET[usize::try_from(next_u64() % alpha_len).unwrap_or(0)] as char)
            .collect();

        for idx in 0..num_secrets {
            let name = format!("SEC_{case_idx}_{idx}");
            let val = if idx == 1 && (next_u64() & 1) == 0 {
                format!("{base}_ext_{}", next_u64() % 1000)
            } else if idx == 0 {
                base.clone()
            } else {
                let s_len = 10 + usize::try_from(next_u64() % 12).unwrap_or(0);
                (0..s_len)
                    .map(|_| ALPHABET[usize::try_from(next_u64() % alpha_len).unwrap_or(0)] as char)
                    .collect()
            };
            if raw_secrets.contains(&val) {
                continue;
            }
            let ph = PlaceholderToken::generate();
            let binding = SecretBinding::try_new(
                &name,
                ph.clone(),
                SecretValue::try_new(&name, val.clone()).expect("valid generated secret"),
                vec!["api.example.com".parse().expect("valid host")],
                InjectionTargets::headers_and_body(),
            )
            .expect("valid binding");
            builder.add_binding(binding);
            raw_secrets.push(val);
            placeholders.push(ph);
        }

        let vault = builder.build().expect("vault build");
        let first_ph = &placeholders[0];
        let basic_guest = BASE64_STD.encode(format!("user:{first_ph}"));
        let mut req_headers = HeaderMap::new();
        req_headers.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Basic {basic_guest}")).expect("auth header"),
        );
        let mut req_uri: Uri = "/v1/echo".parse().expect("uri");
        let mut req_body = Bytes::new();
        let report = vault
            .inject_request(
                "api.example.com",
                &mut req_headers,
                &mut req_uri,
                &mut req_body,
            )
            .expect("inject_request");

        let mut resp_headers = HeaderMap::new();
        let mut body_parts = Vec::new();
        for (idx, raw) in raw_secrets.iter().enumerate() {
            let pct_upper =
                String::from_utf8_lossy(&percent_encode_rfc3986(raw.as_bytes(), true)).into_owned();
            let json_esc =
                String::from_utf8_lossy(&json_escape_secret(raw.as_bytes())).into_owned();
            let raw_basic = BASE64_STD.encode(format!("user:{raw}"));
            if let Ok(hv) = HeaderValue::from_str(&format!("bearer {raw} pct={pct_upper}")) {
                resp_headers.insert(
                    HeaderName::from_bytes(format!("x-echo-{idx}").as_bytes()).unwrap(),
                    hv,
                );
            }
            if idx == 0 {
                resp_headers.insert(
                    AUTHORIZATION,
                    HeaderValue::from_str(&format!("Basic {raw_basic}")).unwrap(),
                );
            }
            body_parts.push(format!(
                "raw={raw}|pct={pct_upper}|json={json_esc}|basic={raw_basic}"
            ));
        }
        for pair in &report.encoded_pairs {
            body_parts.push(format!(
                "pair={}",
                String::from_utf8_lossy(pair.encoded_real.as_bytes())
            ));
        }

        let mut resp_body = Bytes::from(body_parts.join("\n"));
        let _scrub = vault.scrub_response_with_report(&report, &mut resp_headers, &mut resp_body);

        let resp_body_bytes = resp_body.as_ref();
        for raw in &raw_secrets {
            let pct_upper = percent_encode_rfc3986(raw.as_bytes(), true);
            let pct_lower = percent_encode_rfc3986(raw.as_bytes(), false);
            let json_esc = json_escape_secret(raw.as_bytes());
            assert!(
                !resp_body_bytes
                    .windows(raw.len())
                    .any(|w| w == raw.as_bytes()),
                "case {case_idx}: raw secret leaked in response body"
            );
            assert!(
                !resp_body_bytes
                    .windows(pct_upper.len())
                    .any(|w| w == pct_upper.as_slice()),
                "case {case_idx}: percent-upper secret leaked in response body"
            );
            assert!(
                !resp_body_bytes
                    .windows(pct_lower.len())
                    .any(|w| w == pct_lower.as_slice()),
                "case {case_idx}: percent-lower secret leaked in response body"
            );
            assert!(
                !resp_body_bytes
                    .windows(json_esc.len())
                    .any(|w| w == json_esc.as_slice()),
                "case {case_idx}: json-escaped secret leaked in response body"
            );
            for (hdr_name, hdr_val) in &resp_headers {
                let hb = hdr_val.as_bytes();
                assert!(
                    !hb.windows(raw.len()).any(|w| w == raw.as_bytes()),
                    "case {case_idx}: raw secret leaked in header {hdr_name}"
                );
                if let Some((_, decoded)) = decode_basic_auth_value(hb) {
                    assert!(
                        !decoded.windows(raw.len()).any(|w| w == raw.as_bytes()),
                        "case {case_idx}: basic-auth decoded secret leaked in header {hdr_name}"
                    );
                }
            }
        }
        for pair in &report.encoded_pairs {
            let encoded_bytes = pair.encoded_real.as_bytes();
            assert!(
                !resp_body_bytes
                    .windows(encoded_bytes.len())
                    .any(|w| w == encoded_bytes),
                "case {case_idx}: encoded secret pair leaked in response body"
            );
            for (hdr_name, hdr_val) in &resp_headers {
                assert!(
                    !hdr_val
                        .as_bytes()
                        .windows(encoded_bytes.len())
                        .any(|w| w == encoded_bytes),
                    "case {case_idx}: encoded secret pair leaked in header {hdr_name}"
                );
            }
        }
    }
}

#[test]
fn scoped_secret_enforces_allowed_methods_and_path_prefixes_even_under_leave_opaque() {
    let gh_ph = PlaceholderToken::generate();
    let real_gh = "ghp_scopedSecretToken987654321";

    let scoped_binding = SecretBinding::try_new_scoped(
        "GITHUB_TOKEN",
        gh_ph.clone(),
        SecretValue::try_new("GITHUB_TOKEN", real_gh).expect("valid secret"),
        vec!["api.github.com".parse().expect("valid host")],
        InjectionTargets::headers_only(),
        vec!["get".into(), "head".into()],
        vec!["/repos/myorg".into()],
    )
    .expect("valid scoped binding");
    assert_eq!(scoped_binding.allowed_methods(), &["GET", "HEAD"]);
    assert_eq!(scoped_binding.allowed_path_prefixes(), &["/repos/myorg"]);

    assert!(matches!(
        SecretBinding::try_new_scoped(
            "BAD",
            PlaceholderToken::generate(),
            SecretValue::try_new("BAD", "val-12345678").expect("secret"),
            vec!["api.github.com".parse().expect("host")],
            InjectionTargets::headers_only(),
            vec!["GET".into()],
            vec!["repos/myorg".into()],
        ),
        Err(SecretError::InvalidScope { .. })
    ));

    for action in [
        PlaceholderMismatchAction::RejectRequest,
        PlaceholderMismatchAction::LeaveOpaque,
    ] {
        let mut builder = SecretVault::builder();
        builder
            .add_binding(scoped_binding.clone())
            .mismatch_action(action);
        let vault = builder.build().expect("vault");

        let mut headers = HeaderMap::new();
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {gh_ph}")).expect("hdr"),
        );
        let mut uri: Uri = "/repos/myorg/pulls?state=open".parse().expect("uri");
        let mut body = Bytes::new();
        let report = vault
            .inject_request_for_method("api.github.com", "GET", &mut headers, &mut uri, &mut body)
            .expect("matching method and path should inject");
        assert_eq!(report.injected_secret_names, vec!["GITHUB_TOKEN"]);
        assert_eq!(
            headers.get(AUTHORIZATION).expect("auth"),
            &format!("Bearer {real_gh}")
        );

        let mut post_headers = HeaderMap::new();
        post_headers.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {gh_ph}")).expect("hdr"),
        );
        let mut post_uri: Uri = "/repos/myorg/issues".parse().expect("uri");
        let mut post_body = Bytes::new();
        let err = vault
            .inject_request_for_method(
                "api.github.com",
                "POST",
                &mut post_headers,
                &mut post_uri,
                &mut post_body,
            )
            .expect_err("disallowed method must be rejected");
        assert!(matches!(err, SecretInjectionError::ScopeDenied { .. }));
        assert_eq!(
            post_headers.get(AUTHORIZATION).expect("hdr"),
            &format!("Bearer {gh_ph}")
        );

        for bad_path in ["/repos/myorg-evil", "/repos/myorg/../other", "/user"] {
            let mut bad_headers = HeaderMap::new();
            bad_headers.insert(
                AUTHORIZATION,
                HeaderValue::from_str(&format!("Bearer {gh_ph}")).expect("hdr"),
            );
            let mut bad_uri: Uri = bad_path.parse().expect("uri");
            let mut bad_body = Bytes::new();
            let err = vault
                .inject_request_for_method(
                    "api.github.com",
                    "GET",
                    &mut bad_headers,
                    &mut bad_uri,
                    &mut bad_body,
                )
                .expect_err("disallowed path must be rejected");
            assert!(matches!(err, SecretInjectionError::ScopeDenied { .. }));
        }
    }
}
