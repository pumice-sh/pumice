use std::borrow::Cow;
use std::collections::BTreeSet;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as BASE64_STD, STANDARD_NO_PAD as BASE64_NO_PAD};
use bytes::Bytes;
use http::HeaderMap;
use http::header::{AUTHORIZATION, CONTENT_LENGTH, HeaderName, HeaderValue};

use super::types::{EncodedScrubPair, InjectionReport, ScrubReport};
use super::vault::SecretVault;

impl SecretVault {
    /// Scrub any registered real secret values from upstream HTTP response headers and body,
    /// replacing them with their opaque placeholders so real credentials cannot be echoed back
    /// into guest RAM.
    pub fn scrub_response(&self, headers: &mut HeaderMap, body: &mut Bytes) -> ScrubReport {
        self.scrub_response_with_report(&InjectionReport::default(), headers, body)
    }

    /// Scrub both raw registered real secrets AND any request-derived credential encodings (such
    /// as rewritten `Authorization: Basic <base64>` payloads from `report`) out of upstream
    /// response headers and body.
    pub fn scrub_response_with_report(
        &self,
        report: &InjectionReport,
        headers: &mut HeaderMap,
        body: &mut Bytes,
    ) -> ScrubReport {
        let Some(matcher) = &self.secret_matcher else {
            return ScrubReport::default();
        };

        let mut scrubbed_names = BTreeSet::new();
        let mut occurrences = 0usize;

        let encoded_matcher = build_encoded_scrub_matcher(&report.encoded_pairs);

        let mut rebuilt_headers: Option<Vec<(HeaderName, HeaderValue)>> = None;

        for (idx, (name, value)) in headers.iter().enumerate() {
            let mut current = Cow::Borrowed(value.as_bytes());
            let mut changed = false;

            if let Some(ref enc_matcher) = encoded_matcher
                && let Some((new_bytes, count)) = scrub_encoded_bytes(
                    enc_matcher,
                    &report.encoded_pairs,
                    &current,
                    &mut scrubbed_names,
                )
            {
                occurrences += count;
                current = Cow::Owned(new_bytes);
                changed = true;
            }

            if let Some((new_bytes, count)) =
                self.scrub_bytes(matcher, &current, &mut scrubbed_names)
            {
                occurrences += count;
                current = Cow::Owned(new_bytes);
                changed = true;
            }

            if let Some((prefix, decoded)) = decode_basic_auth_value(&current)
                && let Some((new_decoded, count)) =
                    self.scrub_bytes(matcher, &decoded, &mut scrubbed_names)
            {
                occurrences += count;
                current =
                    Cow::Owned(format!("{prefix}{}", BASE64_STD.encode(new_decoded)).into_bytes());
                changed = true;
            }

            if changed {
                let buf = rebuilt_headers.get_or_insert_with(|| {
                    let mut prefix = Vec::with_capacity(headers.len());
                    for (prev_name, prev_val) in headers.iter().take(idx) {
                        prefix.push((prev_name.clone(), prev_val.clone()));
                    }
                    prefix
                });
                let hv = HeaderValue::from_bytes(&current)
                    .unwrap_or_else(|_| HeaderValue::from_static("[REDACTED]"));
                buf.push((name.clone(), hv));
            } else if let Some(buf) = rebuilt_headers.as_mut() {
                buf.push((name.clone(), value.clone()));
            }
        }

        if let Some(rebuilt) = rebuilt_headers {
            headers.clear();
            for (name, value) in rebuilt {
                headers.append(name, value);
            }
        }

        let mut current_body = Cow::Borrowed(body.as_ref());
        let mut body_changed = false;

        if let Some(ref enc_matcher) = encoded_matcher
            && let Some((new_body, count)) = scrub_encoded_bytes(
                enc_matcher,
                &report.encoded_pairs,
                &current_body,
                &mut scrubbed_names,
            )
        {
            occurrences += count;
            current_body = Cow::Owned(new_body);
            body_changed = true;
        }

        if let Some((new_body, count)) =
            self.scrub_bytes(matcher, &current_body, &mut scrubbed_names)
        {
            occurrences += count;
            current_body = Cow::Owned(new_body);
            body_changed = true;
        }

        if body_changed {
            *body = Bytes::from(current_body.into_owned());
            if headers.contains_key(CONTENT_LENGTH) {
                update_content_length(headers, body.len());
            }
        }

        ScrubReport {
            scrubbed_secret_names: scrubbed_names.into_iter().collect(),
            occurrences,
        }
    }

    /// Scrub any registered real secrets (and request-derived encoded credentials from `report`)
    /// out of an arbitrary diagnostic or error string before it reaches audit logs.
    #[must_use]
    pub fn scrub_text(&self, report: &InjectionReport, text: &str) -> String {
        let Some(matcher) = &self.secret_matcher else {
            return text.to_owned();
        };
        let mut scrubbed_names = BTreeSet::new();
        let mut current = Cow::Borrowed(text.as_bytes());

        if let Some(ref enc_matcher) = build_encoded_scrub_matcher(&report.encoded_pairs)
            && let Some((new_bytes, _)) = scrub_encoded_bytes(
                enc_matcher,
                &report.encoded_pairs,
                &current,
                &mut scrubbed_names,
            )
        {
            current = Cow::Owned(new_bytes);
        }

        if let Some((new_bytes, _)) = self.scrub_bytes(matcher, &current, &mut scrubbed_names) {
            current = Cow::Owned(new_bytes);
        }

        String::from_utf8_lossy(&current).into_owned()
    }

    fn scrub_bytes(
        &self,
        matcher: &AhoCorasick,
        input: &[u8],
        scrubbed_names: &mut BTreeSet<String>,
    ) -> Option<(Vec<u8>, usize)> {
        let mut out: Option<Vec<u8>> = None;
        let mut last_end = 0usize;
        let mut count = 0usize;

        for m in matcher.find_iter(input) {
            let entry = &self.scrub_entries[m.pattern().as_usize()];
            let buf = out.get_or_insert_with(|| Vec::with_capacity(input.len()));
            buf.extend_from_slice(&input[last_end..m.start()]);
            buf.extend_from_slice(entry.placeholder.as_bytes());
            last_end = m.end();
            count += 1;
            scrubbed_names.insert(entry.secret_name.clone());
        }

        out.map(|mut buf| {
            buf.extend_from_slice(&input[last_end..]);
            (buf, count)
        })
    }
}

fn build_encoded_scrub_matcher(pairs: &[EncodedScrubPair]) -> Option<AhoCorasick> {
    if pairs.is_empty() {
        return None;
    }
    let patterns: Vec<&[u8]> = pairs.iter().map(|p| p.encoded_real.as_bytes()).collect();
    AhoCorasickBuilder::new()
        .match_kind(MatchKind::LeftmostLongest)
        .build(&patterns)
        .ok()
}

fn scrub_encoded_bytes(
    matcher: &AhoCorasick,
    pairs: &[EncodedScrubPair],
    input: &[u8],
    scrubbed_names: &mut BTreeSet<String>,
) -> Option<(Vec<u8>, usize)> {
    let mut out: Option<Vec<u8>> = None;
    let mut last_end = 0usize;
    let mut count = 0usize;

    for m in matcher.find_iter(input) {
        let pair = &pairs[m.pattern().as_usize()];
        let buf = out.get_or_insert_with(|| Vec::with_capacity(input.len()));
        buf.extend_from_slice(&input[last_end..m.start()]);
        buf.extend_from_slice(pair.encoded_placeholder.as_bytes());
        last_end = m.end();
        count += 1;
        for name in &pair.secret_names {
            scrubbed_names.insert(name.clone());
        }
    }

    out.map(|mut buf| {
        buf.extend_from_slice(&input[last_end..]);
        (buf, count)
    })
}

pub(super) fn decode_basic_auth_header(
    name: &HeaderName,
    raw: &[u8],
) -> Option<(&'static str, Vec<u8>)> {
    if name != AUTHORIZATION {
        return None;
    }
    decode_basic_auth_value(raw)
}

pub(super) fn decode_basic_auth_value(raw: &[u8]) -> Option<(&'static str, Vec<u8>)> {
    let s = std::str::from_utf8(raw).ok()?;
    let rest = if let Some(r) = s.strip_prefix("Basic ") {
        r
    } else if s.len() >= 6 && s[..6].eq_ignore_ascii_case("basic ") {
        &s[6..]
    } else {
        return None;
    };
    let trimmed = rest.trim();
    let decoded = BASE64_STD
        .decode(trimmed)
        .or_else(|_| BASE64_NO_PAD.decode(trimmed))
        .ok()?;
    Some(("Basic ", decoded))
}

pub(super) fn percent_encode_rfc3986(input: &[u8], uppercase: bool) -> Vec<u8> {
    const UPPER: &[u8; 16] = b"0123456789ABCDEF";
    const LOWER: &[u8; 16] = b"0123456789abcdef";
    let hex = if uppercase { UPPER } else { LOWER };
    let mut out = Vec::with_capacity(input.len());
    for &b in input {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b);
        } else {
            out.push(b'%');
            out.push(hex[usize::from(b >> 4)]);
            out.push(hex[usize::from(b & 0x0f)]);
        }
    }
    out
}

pub(super) fn json_escape_secret(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    for &b in input {
        match b {
            b'"' => out.extend_from_slice(br#"\""#),
            b'\\' => out.extend_from_slice(br#"\\"#),
            _ => out.push(b),
        }
    }
    out
}

pub(super) fn update_content_length(headers: &mut HeaderMap, len: usize) {
    if let Ok(val) = HeaderValue::from_str(&len.to_string()) {
        headers.insert(CONTENT_LENGTH, val);
    }
}
