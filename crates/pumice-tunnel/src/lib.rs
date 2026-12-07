//! Shared RFC 6455 WebSocket and multiplexed HTTP tunnel framing for Pumice NAT traversal.

pub mod frame;
pub mod ws;

pub use frame::{
    MAX_TUNNEL_BODY_BYTES, MAX_TUNNEL_META_BYTES, MAX_TUNNEL_STREAM_CHUNK_BYTES,
    TUNNEL_PROTOCOL_VERSION, TunnelMessage, TunnelRequestMeta, TunnelResponseMeta, decode_message,
    encode_message,
};
pub use ws::{
    MAX_WS_CONTROL_PAYLOAD, WS_GUID, WsFrame, WsOpcode, compute_ws_accept, generate_ws_key,
    read_ws_frame, write_ws_frame,
};
