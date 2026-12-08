//! Windhop desktop & CLI frontend backed by `windhop-engine` and `windhop-tun`.

pub mod macos_tun;
pub mod platform;
pub mod sysproxy;
#[cfg(feature = "tray")]
pub mod tray;

pub use windhop_engine::{
    Engine, api, config, dns, http_proxy, outbound, quic_client, router, sniffer, socks5, stats,
    tcp_client, tls, transport,
};

pub type ClientApp = Engine;
pub type ClientConfig = config::EngineConfig;
