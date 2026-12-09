//! AWS Signature Version 4 (`AWS4-HMAC-SHA256`) request signing using `aws-lc-rs`.

use std::fmt::{self, Write as _};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Result, bail};
use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::hmac::{HMAC_SHA256, Key, sign};

/// Static or temporary S3/R2 credentials used for SigV4 request signing.
#[derive(Clone, PartialEq, Eq)]
pub struct SigV4Credentials {
    pub access_key_id: String,
    pub secret_access_key: String,
    pub session_token: Option<String>,
}

impl SigV4Credentials {
    /// Construct credentials, validating that key ID and secret are non-empty.
    ///
    /// # Errors
    /// Returns an error if `access_key_id` or `secret_access_key` is blank.
    pub fn new(
        access_key_id: impl Into<String>,
        secret_access_key: impl Into<String>,
        session_token: Option<String>,
    ) -> Result<Self> {
        let access_key_id = access_key_id.into().trim().to_owned();
        let secret_access_key = secret_access_key.into().trim().to_owned();
        if access_key_id.is_empty() || secret_access_key.is_empty() {
            bail!("S3 access_key_id and secret_access_key must be non-empty");
        }
        let session_token = session_token
            .map(|t| t.trim().to_owned())
            .filter(|t| !t.is_empty());
        Ok(Self {
            access_key_id,
            secret_access_key,
            session_token,
        })
    }
}

impl fmt::Debug for SigV4Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigV4Credentials")
            .field("access_key_id", &self.access_key_id)
            .field("secret_access_key", &"[REDACTED]")
            .field("has_session_token", &self.session_token.is_some())
            .finish()
    }
}

/// Lowercase hex-encoded SHA-256 digest of `data`.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    let sum = digest(&SHA256, data);
    hex_encode(sum.as_ref())
}

/// Encode raw bytes as lowercase hexadecimal.
#[must_use]
pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let signing_key = Key::new(HMAC_SHA256, key);
    sign(&signing_key, data).as_ref().to_vec()
}

/// Format Unix epoch seconds into `(YYYYMMDD, YYYYMMDDTHHMMSSZ)` UTC timestamps.
#[must_use]
pub fn format_amz_date(unix_secs: u64) -> (String, String) {
    let secs_of_day = unix_secs % 86_400;
    let days = i64::try_from(unix_secs / 86_400).unwrap_or(i64::MAX);

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = u64::try_from(z - era * 146_097).unwrap_or(0);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = i64::try_from(yoe).unwrap_or(0) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);

    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;

    let date_stamp = format!("{year:04}{m:02}{d:02}");
    let amz_date = format!("{date_stamp}T{hour:02}{minute:02}{second:02}Z");
    (date_stamp, amz_date)
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Percent-encode per AWS SigV4 rules (RFC 3986 unreserved characters kept literal).
#[must_use]
pub fn uri_encode(input: &str, encode_slash: bool) -> String {
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        let is_unreserved = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~');
        if is_unreserved || (!encode_slash && b == b'/') {
            out.push(char::from(b));
        } else {
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    out
}

fn canonical_query(raw_query: &str) -> String {
    if raw_query.is_empty() {
        return String::new();
    }
    let mut pairs: Vec<(String, String)> = raw_query
        .split('&')
        .filter(|part| !part.is_empty())
        .map(|part| match part.split_once('=') {
            Some((k, v)) => (uri_encode(k, true), uri_encode(v, true)),
            None => (uri_encode(part, true), String::new()),
        })
        .collect();
    pairs.sort();
    pairs
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

/// Sign an HTTP request using AWS SigV4 (`AWS4-HMAC-SHA256`), returning the headers to attach.
///
/// Pass `unix_secs = None` to use current UTC wall-clock time.
///
/// # Errors
/// Returns an error if `region` or `service` is empty.
#[expect(
    clippy::too_many_arguments,
    reason = "explicit inputs keep canonical SigV4 inputs unambiguous and testable"
)]
pub fn sign_request(
    creds: &SigV4Credentials,
    region: &str,
    service: &str,
    method: &str,
    host_header: &str,
    raw_path: &str,
    raw_query: &str,
    payload_sha256_hex: &str,
    unix_secs: Option<u64>,
) -> Result<Vec<(String, String)>> {
    let region = region.trim();
    let service = service.trim();
    if region.is_empty() || service.is_empty() {
        bail!("SigV4 region and service must be non-empty");
    }

    let (date_stamp, amz_date) = format_amz_date(unix_secs.unwrap_or_else(now_unix_secs));
    let canonical_uri = if raw_path.is_empty() {
        "/".to_owned()
    } else {
        uri_encode(raw_path, false)
    };
    let canonical_qs = canonical_query(raw_query);

    let mut header_pairs = vec![
        ("host", host_header.trim().to_owned()),
        ("x-amz-content-sha256", payload_sha256_hex.to_owned()),
        ("x-amz-date", amz_date.clone()),
    ];
    if let Some(ref token) = creds.session_token {
        header_pairs.push(("x-amz-security-token", token.clone()));
    }
    header_pairs.sort_by(|a, b| a.0.cmp(b.0));

    let mut canonical_headers = String::new();
    let mut signed_names = Vec::with_capacity(header_pairs.len());
    for (name, val) in &header_pairs {
        let _ = writeln!(&mut canonical_headers, "{name}:{val}");
        signed_names.push(*name);
    }
    let signed_headers = signed_names.join(";");

    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        method.to_ascii_uppercase(),
        canonical_uri,
        canonical_qs,
        canonical_headers,
        signed_headers,
        payload_sha256_hex
    );

    let scope = format!("{date_stamp}/{region}/{service}/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );

    let k_secret = format!("AWS4{}", creds.secret_access_key);
    let k_date = hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex_encode(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
        creds.access_key_id
    );

    let mut out = vec![
        ("x-amz-date".to_owned(), amz_date),
        (
            "x-amz-content-sha256".to_owned(),
            payload_sha256_hex.to_owned(),
        ),
        ("authorization".to_owned(), authorization),
    ];
    if let Some(ref token) = creds.session_token {
        out.push(("x-amz-security-token".to_owned(), token.clone()));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utc_date_formatting_matches_known_epochs() {
        assert_eq!(
            format_amz_date(0),
            ("19700101".to_owned(), "19700101T000000Z".to_owned())
        );
        assert_eq!(
            format_amz_date(1_369_353_600),
            ("20130524".to_owned(), "20130524T000000Z".to_owned())
        );
        assert_eq!(
            format_amz_date(1_796_311_740),
            ("20261203".to_owned(), "20261203T152900Z".to_owned())
        );
    }

    #[test]
    fn canonical_query_and_path_encoding_follow_rfc3986() {
        assert_eq!(
            uri_encode("/bucket/dir/a b+c.img", false),
            "/bucket/dir/a%20b%2Bc.img"
        );
        assert_eq!(
            canonical_query("z=1&a=hello world&b"),
            "a=hello%20world&b=&z=1"
        );
    }

    #[test]
    fn sign_request_includes_expected_headers_and_redacts_debug() {
        let creds = SigV4Credentials::new("AKIDTEST", "SECRETTEST", Some("TOK123".to_owned()))
            .expect("creds");
        let dbg = format!("{creds:?}");
        assert!(dbg.contains("AKIDTEST"));
        assert!(!dbg.contains("SECRETTEST"));
        assert!(!dbg.contains("TOK123"));

        let empty_hash = sha256_hex(b"");
        let headers = sign_request(
            &creds,
            "us-east-1",
            "s3",
            "GET",
            "s3.example.com",
            "/bucket/cas/v1/ab/cd/hex",
            "",
            &empty_hash,
            Some(1_700_000_000),
        )
        .expect("sign");

        let auth = headers
            .iter()
            .find(|(k, _)| k == "authorization")
            .expect("auth header")
            .1
            .as_str();
        assert!(
            auth.contains(
                "AWS4-HMAC-SHA256 Credential=AKIDTEST/20231114/us-east-1/s3/aws4_request"
            )
        );
        assert!(
            auth.contains(
                "SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-security-token"
            )
        );
        assert!(
            headers
                .iter()
                .any(|(k, v)| k == "x-amz-security-token" && v == "TOK123")
        );

        let creds_other =
            SigV4Credentials::new("AKIDTEST", "DIFFERENTSECRET", None).expect("creds");
        let headers_other = sign_request(
            &creds_other,
            "us-east-1",
            "s3",
            "GET",
            "s3.example.com",
            "/bucket/cas/v1/ab/cd/hex",
            "",
            &empty_hash,
            Some(1_700_000_000),
        )
        .expect("sign");
        assert_ne!(headers, headers_other);
    }
}
