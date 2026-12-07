//! Binary multiplexed HTTP/1.1 request/response framing over WebSocket tunnel messages.

use anyhow::{Result, bail};
use bytes::{BufMut, Bytes, BytesMut};
use serde::{Deserialize, Serialize};

/// Current binary tunnel protocol version.
pub const TUNNEL_PROTOCOL_VERSION: u8 = 1;
/// Maximum HTTP metadata JSON block size (256 KiB).
pub const MAX_TUNNEL_META_BYTES: usize = 256 * 1024;
/// Maximum HTTP body payload forwarded in one unary tunnel frame (64 MiB).
pub const MAX_TUNNEL_BODY_BYTES: usize = 64 * 1024 * 1024;
/// Maximum payload bytes carried in a single streaming `ResponseChunk` frame (1 MiB).
pub const MAX_TUNNEL_STREAM_CHUNK_BYTES: usize = 1024 * 1024;
/// Header size `[ver:1][kind:1][req_id:8][meta_len:4]`.
const FRAME_HEADER_LEN: usize = 1 + 1 + 8 + 4;

const KIND_REQUEST: u8 = 1;
const KIND_RESPONSE: u8 = 2;
const KIND_ERROR: u8 = 3;
const KIND_RESPONSE_START: u8 = 4;
const KIND_RESPONSE_CHUNK: u8 = 5;
const KIND_RESPONSE_END: u8 = 6;
const KIND_CANCEL: u8 = 7;

/// Serialized HTTP request metadata carried over a multiplexed tunnel stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelRequestMeta {
    pub method: String,
    pub path_and_query: String,
    #[serde(default)]
    pub headers: Vec<(String, String)>,
}

/// Serialized HTTP response metadata carried back from `pumiced` to `pumice-hub`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelResponseMeta {
    pub status: u16,
    #[serde(default)]
    pub headers: Vec<(String, String)>,
}

/// Multiplexed tunnel RPC message identified by `request_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TunnelMessage {
    Request {
        request_id: u64,
        meta: TunnelRequestMeta,
        body: Bytes,
    },
    Response {
        request_id: u64,
        meta: TunnelResponseMeta,
        body: Bytes,
    },
    Error {
        request_id: u64,
        message: String,
    },
    ResponseStart {
        request_id: u64,
        meta: TunnelResponseMeta,
    },
    ResponseChunk {
        request_id: u64,
        data: Bytes,
    },
    ResponseEnd {
        request_id: u64,
    },
    Cancel {
        request_id: u64,
    },
}

/// Encode a [`TunnelMessage`] into the canonical versioned binary envelope.
///
/// # Errors
/// Returns an error if metadata or body exceeds protocol limits or JSON serialization fails.
pub fn encode_message(msg: &TunnelMessage) -> Result<Bytes> {
    let (kind, request_id, meta_bytes, body): (u8, u64, Vec<u8>, &[u8]) = match msg {
        TunnelMessage::Request {
            request_id,
            meta,
            body,
        } => (
            KIND_REQUEST,
            *request_id,
            serde_json::to_vec(meta)?,
            body.as_ref(),
        ),
        TunnelMessage::Response {
            request_id,
            meta,
            body,
        } => (
            KIND_RESPONSE,
            *request_id,
            serde_json::to_vec(meta)?,
            body.as_ref(),
        ),
        TunnelMessage::Error {
            request_id,
            message,
        } => (KIND_ERROR, *request_id, message.as_bytes().to_vec(), &[]),
        TunnelMessage::ResponseStart { request_id, meta } => (
            KIND_RESPONSE_START,
            *request_id,
            serde_json::to_vec(meta)?,
            &[],
        ),
        TunnelMessage::ResponseChunk { request_id, data } => {
            if data.len() > MAX_TUNNEL_STREAM_CHUNK_BYTES {
                bail!(
                    "tunnel stream chunk {} exceeds {MAX_TUNNEL_STREAM_CHUNK_BYTES} bytes",
                    data.len()
                );
            }
            (KIND_RESPONSE_CHUNK, *request_id, Vec::new(), data.as_ref())
        }
        TunnelMessage::ResponseEnd { request_id } => {
            (KIND_RESPONSE_END, *request_id, Vec::new(), &[])
        }
        TunnelMessage::Cancel { request_id } => (KIND_CANCEL, *request_id, Vec::new(), &[]),
    };

    if meta_bytes.len() > MAX_TUNNEL_META_BYTES {
        bail!(
            "tunnel metadata {} exceeds {MAX_TUNNEL_META_BYTES} bytes",
            meta_bytes.len()
        );
    }
    if body.len() > MAX_TUNNEL_BODY_BYTES {
        bail!(
            "tunnel body {} exceeds {MAX_TUNNEL_BODY_BYTES} bytes",
            body.len()
        );
    }
    let meta_len = u32::try_from(meta_bytes.len())
        .map_err(|_| anyhow::anyhow!("tunnel metadata length exceeds u32"))?;

    let mut out = BytesMut::with_capacity(FRAME_HEADER_LEN + meta_bytes.len() + body.len());
    out.put_u8(TUNNEL_PROTOCOL_VERSION);
    out.put_u8(kind);
    out.put_u64(request_id);
    out.put_u32(meta_len);
    out.extend_from_slice(&meta_bytes);
    out.extend_from_slice(body);
    Ok(out.freeze())
}

/// Decode a canonical binary envelope into a [`TunnelMessage`].
///
/// # Errors
/// Returns an error on truncated buffers, unsupported protocol versions, or corrupt metadata.
pub fn decode_message(buf: Bytes) -> Result<TunnelMessage> {
    if buf.len() < FRAME_HEADER_LEN {
        bail!("truncated tunnel frame header: {} bytes", buf.len());
    }
    let version = buf[0];
    if version != TUNNEL_PROTOCOL_VERSION {
        bail!("unsupported tunnel protocol version {version}");
    }
    let kind = buf[1];
    let mut id_bytes = [0_u8; 8];
    id_bytes.copy_from_slice(&buf[2..10]);
    let request_id = u64::from_be_bytes(id_bytes);

    let mut len_bytes = [0_u8; 4];
    len_bytes.copy_from_slice(&buf[10..14]);
    let meta_len = usize::try_from(u32::from_be_bytes(len_bytes))
        .map_err(|_| anyhow::anyhow!("meta_len exceeds usize"))?;

    if meta_len > MAX_TUNNEL_META_BYTES {
        bail!("tunnel metadata length {meta_len} exceeds limit {MAX_TUNNEL_META_BYTES}");
    }
    let meta_end = FRAME_HEADER_LEN
        .checked_add(meta_len)
        .ok_or_else(|| anyhow::anyhow!("tunnel frame length overflow"))?;
    if buf.len() < meta_end {
        bail!(
            "truncated tunnel frame metadata: expected {meta_end}, got {}",
            buf.len()
        );
    }
    let body_len = buf.len() - meta_end;
    if body_len > MAX_TUNNEL_BODY_BYTES {
        bail!("tunnel body length {body_len} exceeds limit {MAX_TUNNEL_BODY_BYTES}");
    }

    let meta_slice = &buf[FRAME_HEADER_LEN..meta_end];
    let body = buf.slice(meta_end..);

    match kind {
        KIND_REQUEST => {
            let meta: TunnelRequestMeta = serde_json::from_slice(meta_slice)?;
            Ok(TunnelMessage::Request {
                request_id,
                meta,
                body,
            })
        }
        KIND_RESPONSE => {
            let meta: TunnelResponseMeta = serde_json::from_slice(meta_slice)?;
            Ok(TunnelMessage::Response {
                request_id,
                meta,
                body,
            })
        }
        KIND_ERROR => {
            let message = std::str::from_utf8(meta_slice)?.to_owned();
            Ok(TunnelMessage::Error {
                request_id,
                message,
            })
        }
        KIND_RESPONSE_START => {
            if !body.is_empty() {
                bail!("tunnel ResponseStart frame must not carry body bytes");
            }
            let meta: TunnelResponseMeta = serde_json::from_slice(meta_slice)?;
            Ok(TunnelMessage::ResponseStart { request_id, meta })
        }
        KIND_RESPONSE_CHUNK => {
            if !meta_slice.is_empty() {
                bail!("tunnel ResponseChunk frame must have empty metadata");
            }
            if body.len() > MAX_TUNNEL_STREAM_CHUNK_BYTES {
                bail!(
                    "tunnel ResponseChunk length {} exceeds limit {MAX_TUNNEL_STREAM_CHUNK_BYTES}",
                    body.len()
                );
            }
            Ok(TunnelMessage::ResponseChunk {
                request_id,
                data: body,
            })
        }
        KIND_RESPONSE_END => {
            if !meta_slice.is_empty() || !body.is_empty() {
                bail!("tunnel ResponseEnd frame must have empty metadata and body");
            }
            Ok(TunnelMessage::ResponseEnd { request_id })
        }
        KIND_CANCEL => {
            if !meta_slice.is_empty() || !body.is_empty() {
                bail!("tunnel Cancel frame must have empty metadata and body");
            }
            Ok(TunnelMessage::Cancel { request_id })
        }
        other => bail!("unknown tunnel frame kind {other}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_request_response_and_error() {
        let req = TunnelMessage::Request {
            request_id: 42,
            meta: TunnelRequestMeta {
                method: "POST".to_owned(),
                path_and_query: "/v1/sandboxes/sb-1/run?wait=1".to_owned(),
                headers: vec![("authorization".to_owned(), "Bearer tok".to_owned())],
            },
            body: Bytes::from_static(br#"{"argv":["true"]}"#),
        };
        let encoded = encode_message(&req).expect("encode req");
        assert_eq!(decode_message(encoded).expect("decode req"), req);

        let resp = TunnelMessage::Response {
            request_id: 42,
            meta: TunnelResponseMeta {
                status: 200,
                headers: vec![("content-type".to_owned(), "application/json".to_owned())],
            },
            body: Bytes::from_static(b"{}"),
        };
        assert_eq!(
            decode_message(encode_message(&resp).expect("encode resp")).expect("decode resp"),
            resp
        );

        let err = TunnelMessage::Error {
            request_id: 99,
            message: "host overloaded".to_owned(),
        };
        assert_eq!(
            decode_message(encode_message(&err).expect("encode err")).expect("decode err"),
            err
        );
    }

    #[test]
    fn rejects_bad_version_and_truncated_frames() {
        let err_short = decode_message(Bytes::from_static(&[1, 1, 0])).expect_err("short");
        assert!(err_short.to_string().contains("truncated"));

        let mut bad_ver = encode_message(&TunnelMessage::Error {
            request_id: 1,
            message: "x".to_owned(),
        })
        .expect("encode")
        .to_vec();
        bad_ver[0] = 99;
        let err_ver = decode_message(Bytes::from(bad_ver)).expect_err("bad version");
        assert!(
            err_ver
                .to_string()
                .contains("unsupported tunnel protocol version")
        );
    }

    #[test]
    fn roundtrips_streaming_and_cancel_frames() {
        let frames = [
            TunnelMessage::ResponseStart {
                request_id: 7,
                meta: TunnelResponseMeta {
                    status: 200,
                    headers: vec![(
                        "content-type".to_owned(),
                        "application/x-ndjson; charset=utf-8".to_owned(),
                    )],
                },
            },
            TunnelMessage::ResponseChunk {
                request_id: 7,
                data: Bytes::from_static(b"{\"type\":\"stdout\",\"data\":\"hi\"}\n"),
            },
            TunnelMessage::ResponseEnd { request_id: 7 },
            TunnelMessage::Cancel { request_id: 7 },
        ];
        for msg in frames {
            let encoded = encode_message(&msg).expect("encode stream msg");
            assert_eq!(decode_message(encoded).expect("decode stream msg"), msg);
        }

        let oversize = TunnelMessage::ResponseChunk {
            request_id: 8,
            data: Bytes::from(vec![0_u8; MAX_TUNNEL_STREAM_CHUNK_BYTES + 1]),
        };
        let err = encode_message(&oversize).expect_err("oversize chunk must fail");
        assert!(err.to_string().contains("exceeds"));
    }
}
