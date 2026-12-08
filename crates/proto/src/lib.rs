//! # Windhop Protocol v1 (`windhop-proto`)
//!
//! Pure, dependency-minimal protocol core implementing `docs/SPEC.md`:
//! - [`auth`]: PSK normalization, RFC 8446 TLS Exporter 32-byte `AuthToken` derivation & constant-time verification
//! - [`addr`]: Compact binary `TargetAddr` (IPv4 / Domain / IPv6) codec and validation
//! - [`wire`]: QUIC stream headers, QUIC RFC 9221 datagram codec, UDP-over-Stream frames, TCP fallback header
//! - [`brutal`]: Windhop-Brutal QUIC congestion controller & high-loss/reordering transport tuning

pub mod addr;
pub mod auth;
pub mod brutal;
pub mod error;
pub mod wire;

pub use addr::TargetAddr;
pub use auth::{
    AUTH_TOKEN_LEN, AuthToken, AuthVerifier, EXPORTER_CONTEXT, EXPORTER_LABEL, PskKey,
    SESSION_SEED_LEN,
};
pub use brutal::{
    ActiveCcMode, AdaptiveConfig, AdaptiveController, BrutalConfig, BrutalController, BrutalHandle,
    CcSwitchEvent, CcSwitchReason, configure_transport_for_high_loss,
};
pub use error::{ProtoError, Result};
pub use wire::{
    ALPN_H2, ALPN_H3, ALPN_HTTP11, Command, DATAGRAM_FLAG_COMPLETE, DEFAULT_AUTH_PATH, HEADER_AUTH,
    HEADER_PAD, HEADER_RX, HEADER_TX, PROTO_VERSION_V1, QUIC_STREAM_MAGIC, QuicClientStreamHeader,
    QuicDatagram, QuicServerStreamHeader, StreamStatus, TcpClientHeader, UdpFrame,
    random_ascii_pad, random_bytes_pad,
};
