use std::collections::BTreeSet;

use aho_corasick::AhoCorasick;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use bytes::Bytes;
use http::header::{HeaderName, HeaderValue};
use http::{HeaderMap, Uri};

use super::scrub::{decode_basic_auth_header, update_content_length};
use super::types::{
    EncodedScrubPair, InjectionReport, PlaceholderMismatchAction, RequestLocation, SecretValue,
};
use super::vault::SecretVault;
use crate::error::SecretInjectionError;
use crate::policy::{
    normalize_and_validate_http_method, normalize_host, normalize_http_path, path_matches_prefix,
    sanitize_path_for_error,
};

#[derive(Clone, Copy)]
struct RequestScope<'a> {
    host: &'a str,
    method: Option<&'a str>,
    raw_path: &'a str,
}

impl SecretVault {
    /// Validate an outbound HTTP request targeting `target_host` for placeholder scope violations
    /// without mutating the request or materializing any real secret values.
    ///
    /// # Errors
    /// Returns [`SecretInjectionError::HostMismatch`],
    /// [`SecretInjectionError::ScopeDenied`], or
    /// [`SecretInjectionError::TargetDisallowed`] when a placeholder violates host, method/path
    /// scope, or component scope.
    pub fn validate_request(
        &self,
        target_host: &str,
        headers: &HeaderMap,
        uri: &Uri,
        body: &[u8],
    ) -> Result<(), SecretInjectionError> {
        self.validate_request_inner(target_host, None, headers, uri, body)
    }

    /// Validate an outbound HTTP request targeting `(target_host, method, uri)` for placeholder
    /// host, method, path prefix, and component scope violations without mutating the request.
    ///
    /// # Errors
    /// Returns [`SecretInjectionError::HostMismatch`],
    /// [`SecretInjectionError::ScopeDenied`], or
    /// [`SecretInjectionError::TargetDisallowed`] when a placeholder violates authorization.
    pub fn validate_request_for_method(
        &self,
        target_host: &str,
        method: &str,
        headers: &HeaderMap,
        uri: &Uri,
        body: &[u8],
    ) -> Result<(), SecretInjectionError> {
        self.validate_request_inner(target_host, Some(method), headers, uri, body)
    }

    fn validate_request_inner(
        &self,
        target_host: &str,
        method: Option<&str>,
        headers: &HeaderMap,
        uri: &Uri,
        body: &[u8],
    ) -> Result<(), SecretInjectionError> {
        let Some(matcher) = &self.placeholder_matcher else {
            return Ok(());
        };

        let normalized_host =
            normalize_host(target_host).unwrap_or_else(|_| target_host.to_ascii_lowercase());
        let raw_path = uri
            .path_and_query()
            .map_or("/", http::uri::PathAndQuery::as_str);
        let scope = RequestScope {
            host: &normalized_host,
            method,
            raw_path,
        };

        self.validate_headers(matcher, scope, headers)?;
        if let Some(pq) = uri.path_and_query() {
            self.validate_bytes(
                matcher,
                scope,
                RequestLocation::Query,
                pq.as_str().as_bytes(),
            )?;
        }
        self.validate_bytes(matcher, scope, RequestLocation::Body, body)?;
        Ok(())
    }

    /// Inspect an outbound HTTP request targeting `target_host`, enforce per-secret host/location
    /// authorization, and substitute authorized placeholders with real secrets in-flight.
    ///
    /// Performs two-phase validation and prepares all rewritten components before committing so a
    /// rejected or malformed request is never partially mutated with real secrets.
    ///
    /// # Errors
    /// Returns [`SecretInjectionError::HostMismatch`],
    /// [`SecretInjectionError::ScopeDenied`],
    /// [`SecretInjectionError::TargetDisallowed`], or
    /// [`SecretInjectionError::InvalidRewrittenHttp`] if substituting a secret fails or violates
    /// scope.
    pub fn inject_request(
        &self,
        target_host: &str,
        headers: &mut HeaderMap,
        uri: &mut Uri,
        body: &mut Bytes,
    ) -> Result<InjectionReport, SecretInjectionError> {
        self.inject_request_inner(target_host, None, headers, uri, body)
    }

    /// Inspect an outbound HTTP request targeting `(target_host, method, uri)`, enforce per-secret
    /// host, HTTP method, URL path prefix, and component authorization, and substitute authorized
    /// placeholders with real secrets in-flight.
    ///
    /// # Errors
    /// Returns [`SecretInjectionError::HostMismatch`],
    /// [`SecretInjectionError::ScopeDenied`],
    /// [`SecretInjectionError::TargetDisallowed`], or
    /// [`SecretInjectionError::InvalidRewrittenHttp`].
    pub fn inject_request_for_method(
        &self,
        target_host: &str,
        method: &str,
        headers: &mut HeaderMap,
        uri: &mut Uri,
        body: &mut Bytes,
    ) -> Result<InjectionReport, SecretInjectionError> {
        self.inject_request_inner(target_host, Some(method), headers, uri, body)
    }

    fn inject_request_inner(
        &self,
        target_host: &str,
        method: Option<&str>,
        headers: &mut HeaderMap,
        uri: &mut Uri,
        body: &mut Bytes,
    ) -> Result<InjectionReport, SecretInjectionError> {
        let Some(matcher) = &self.placeholder_matcher else {
            return Ok(InjectionReport::default());
        };

        let normalized_host =
            normalize_host(target_host).unwrap_or_else(|_| target_host.to_ascii_lowercase());
        let raw_path = uri
            .path_and_query()
            .map_or("/", http::uri::PathAndQuery::as_str);
        let scope = RequestScope {
            host: &normalized_host,
            method,
            raw_path,
        };

        self.validate_headers(matcher, scope, headers)?;
        if let Some(pq) = uri.path_and_query() {
            self.validate_bytes(
                matcher,
                scope,
                RequestLocation::Query,
                pq.as_str().as_bytes(),
            )?;
        }
        self.validate_bytes(matcher, scope, RequestLocation::Body, body.as_ref())?;

        let mut injected = BTreeSet::new();
        let mut encoded_pairs = Vec::new();

        let new_headers = self.prepare_rewritten_headers(
            matcher,
            scope,
            headers,
            &mut injected,
            &mut encoded_pairs,
        )?;
        let new_uri = self.prepare_rewritten_uri(matcher, scope, uri, &mut injected)?;
        let new_body = self
            .replace_authorized(matcher, scope, RequestLocation::Body, body.as_ref())
            .map(|(rewritten, names)| {
                injected.extend(names);
                Bytes::from(rewritten)
            });

        if let Some(rebuilt) = new_headers {
            headers.clear();
            for (name, value) in rebuilt {
                headers.append(name, value);
            }
        }
        if let Some(updated_uri) = new_uri {
            *uri = updated_uri;
        }
        if let Some(updated_body) = new_body {
            *body = updated_body;
            update_content_length(headers, body.len());
        }

        Ok(InjectionReport {
            injected_secret_names: injected.into_iter().collect(),
            encoded_pairs,
        })
    }

    fn validate_headers(
        &self,
        matcher: &AhoCorasick,
        scope: RequestScope<'_>,
        headers: &HeaderMap,
    ) -> Result<(), SecretInjectionError> {
        for (name, value) in headers {
            let raw = value.as_bytes();
            self.validate_bytes(matcher, scope, RequestLocation::Headers, raw)?;
            if let Some((_, decoded)) = decode_basic_auth_header(name, raw) {
                self.validate_bytes(matcher, scope, RequestLocation::Headers, &decoded)?;
            }
        }
        Ok(())
    }

    fn validate_bytes(
        &self,
        matcher: &AhoCorasick,
        scope: RequestScope<'_>,
        location: RequestLocation,
        haystack: &[u8],
    ) -> Result<(), SecretInjectionError> {
        for m in matcher.find_iter(haystack) {
            let binding = &self.bindings[m.pattern().as_usize()];
            if !binding.allows_host(scope.host) {
                if self.mismatch_action == PlaceholderMismatchAction::RejectRequest {
                    return Err(SecretInjectionError::HostMismatch {
                        secret_name: binding.name.clone(),
                        target_host: scope.host.to_owned(),
                    });
                }
                continue;
            }
            if !binding.allowed_methods.is_empty() {
                let Some(raw_method) = scope.method else {
                    return Err(SecretInjectionError::ScopeDenied {
                        secret_name: binding.name.clone(),
                        target_host: scope.host.to_owned(),
                        method: String::new(),
                        path: sanitize_path_for_error(scope.raw_path),
                        reason: "HTTP method required for method-scoped secret",
                    });
                };
                let normalized_method =
                    normalize_and_validate_http_method(raw_method).map_err(|reason| {
                        SecretInjectionError::ScopeDenied {
                            secret_name: binding.name.clone(),
                            target_host: scope.host.to_owned(),
                            method: raw_method.to_owned(),
                            path: sanitize_path_for_error(scope.raw_path),
                            reason,
                        }
                    })?;
                if !binding
                    .allowed_methods
                    .iter()
                    .any(|m| m == &normalized_method)
                {
                    return Err(SecretInjectionError::ScopeDenied {
                        secret_name: binding.name.clone(),
                        target_host: scope.host.to_owned(),
                        method: normalized_method,
                        path: sanitize_path_for_error(scope.raw_path),
                        reason: "HTTP method not permitted by secret scope",
                    });
                }
            }
            if !binding.allowed_path_prefixes.is_empty() {
                let method_str = scope
                    .method
                    .and_then(|m| normalize_and_validate_http_method(m).ok())
                    .unwrap_or_default();
                let norm_path = normalize_http_path(scope.raw_path).map_err(|reason| {
                    SecretInjectionError::ScopeDenied {
                        secret_name: binding.name.clone(),
                        target_host: scope.host.to_owned(),
                        method: method_str.clone(),
                        path: sanitize_path_for_error(scope.raw_path),
                        reason,
                    }
                })?;
                if !binding
                    .allowed_path_prefixes
                    .iter()
                    .any(|prefix| path_matches_prefix(&norm_path, prefix))
                {
                    return Err(SecretInjectionError::ScopeDenied {
                        secret_name: binding.name.clone(),
                        target_host: scope.host.to_owned(),
                        method: method_str,
                        path: norm_path,
                        reason: "request path not permitted by secret scope",
                    });
                }
            }
            if !binding.targets.allows_location(location)
                && self.mismatch_action == PlaceholderMismatchAction::RejectRequest
            {
                return Err(SecretInjectionError::TargetDisallowed {
                    secret_name: binding.name.clone(),
                    location: location.as_str(),
                });
            }
        }
        Ok(())
    }

    fn prepare_rewritten_headers(
        &self,
        matcher: &AhoCorasick,
        scope: RequestScope<'_>,
        headers: &HeaderMap,
        injected: &mut BTreeSet<String>,
        encoded_pairs: &mut Vec<EncodedScrubPair>,
    ) -> Result<Option<Vec<(HeaderName, HeaderValue)>>, SecretInjectionError> {
        let mut rebuilt: Option<Vec<(HeaderName, HeaderValue)>> = None;

        for (idx, (name, value)) in headers.iter().enumerate() {
            let raw = value.as_bytes();
            if let Some((prefix, decoded)) = decode_basic_auth_header(name, raw)
                && let Some((rewritten, names)) =
                    self.replace_authorized(matcher, scope, RequestLocation::Headers, &decoded)
            {
                let original_b64 = BASE64_STD.encode(&decoded);
                let real_b64 = BASE64_STD.encode(&rewritten);
                let encoded = format!("{prefix}{real_b64}");
                let hv = HeaderValue::from_str(&encoded).map_err(|_| {
                    SecretInjectionError::InvalidRewrittenHttp {
                        secret_name: names.first().cloned().unwrap_or_default(),
                        location: "header",
                    }
                })?;
                if let Some(first_name) = names.first() {
                    let unique_names: Vec<String> = names
                        .iter()
                        .cloned()
                        .collect::<BTreeSet<_>>()
                        .into_iter()
                        .collect();
                    if let Ok(encoded_real) = SecretValue::try_new(first_name, real_b64.clone()) {
                        encoded_pairs.push(EncodedScrubPair {
                            secret_names: unique_names.clone(),
                            encoded_real,
                            encoded_placeholder: original_b64.clone(),
                        });
                    }
                    let unpadded_real = real_b64.trim_end_matches('=');
                    if unpadded_real.len() < real_b64.len()
                        && let Ok(encoded_real) =
                            SecretValue::try_new(first_name, unpadded_real.to_owned())
                    {
                        encoded_pairs.push(EncodedScrubPair {
                            secret_names: unique_names,
                            encoded_real,
                            encoded_placeholder: original_b64.trim_end_matches('=').to_owned(),
                        });
                    }
                }
                injected.extend(names);
                let buf = rebuilt.get_or_insert_with(|| {
                    headers
                        .iter()
                        .take(idx)
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect()
                });
                buf.push((name.clone(), hv));
                continue;
            }

            if let Some((rewritten, names)) =
                self.replace_authorized(matcher, scope, RequestLocation::Headers, raw)
            {
                let hv = HeaderValue::from_bytes(&rewritten).map_err(|_| {
                    SecretInjectionError::InvalidRewrittenHttp {
                        secret_name: names.first().cloned().unwrap_or_default(),
                        location: "header",
                    }
                })?;
                injected.extend(names);
                let buf = rebuilt.get_or_insert_with(|| {
                    headers
                        .iter()
                        .take(idx)
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect()
                });
                buf.push((name.clone(), hv));
            } else if let Some(buf) = rebuilt.as_mut() {
                buf.push((name.clone(), value.clone()));
            }
        }

        Ok(rebuilt)
    }

    fn prepare_rewritten_uri(
        &self,
        matcher: &AhoCorasick,
        scope: RequestScope<'_>,
        uri: &Uri,
        injected: &mut BTreeSet<String>,
    ) -> Result<Option<Uri>, SecretInjectionError> {
        let Some(pq) = uri.path_and_query() else {
            return Ok(None);
        };
        let Some((rewritten, names)) = self.replace_authorized(
            matcher,
            scope,
            RequestLocation::Query,
            pq.as_str().as_bytes(),
        ) else {
            return Ok(None);
        };

        let mut parts = uri.clone().into_parts();
        let new_pq = http::uri::PathAndQuery::try_from(rewritten).map_err(|_| {
            SecretInjectionError::InvalidRewrittenHttp {
                secret_name: names.first().cloned().unwrap_or_default(),
                location: "uri",
            }
        })?;
        parts.path_and_query = Some(new_pq);
        let updated =
            Uri::from_parts(parts).map_err(|_| SecretInjectionError::InvalidRewrittenHttp {
                secret_name: names.first().cloned().unwrap_or_default(),
                location: "uri",
            })?;
        injected.extend(names);
        Ok(Some(updated))
    }

    fn replace_authorized(
        &self,
        matcher: &AhoCorasick,
        scope: RequestScope<'_>,
        location: RequestLocation,
        input: &[u8],
    ) -> Option<(Vec<u8>, Vec<String>)> {
        let mut out: Option<Vec<u8>> = None;
        let mut last_end = 0usize;
        let mut used_names = Vec::new();

        for m in matcher.find_iter(input) {
            let binding = &self.bindings[m.pattern().as_usize()];
            if !binding.allows_host(scope.host)
                || !binding.allows_scope_opt(scope.method, scope.raw_path)
                || !binding.targets.allows_location(location)
            {
                continue;
            }
            let buf = out.get_or_insert_with(|| Vec::with_capacity(input.len() + 32));
            buf.extend_from_slice(&input[last_end..m.start()]);
            buf.extend_from_slice(binding.secret.as_bytes());
            last_end = m.end();
            used_names.push(binding.name.clone());
        }

        out.map(|mut buf| {
            buf.extend_from_slice(&input[last_end..]);
            (buf, used_names)
        })
    }
}
