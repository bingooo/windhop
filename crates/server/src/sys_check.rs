//! Startup kernel parameter self-check (UDP socket buffers & TCP BBR on Linux).

use tracing::info;
#[cfg(target_os = "linux")]
use tracing::warn;

const RECOMMENDED_UDP_BUF_BYTES: u64 = 4 * 1024 * 1024; // 4 MiB

/// Inspects OS network tuning parameters at startup and logs recommendations.
pub fn run_startup_self_check() {
    #[cfg(target_os = "linux")]
    {
        check_sysctl_u64(
            "/proc/sys/net/core/rmem_max",
            "net.core.rmem_max",
            RECOMMENDED_UDP_BUF_BYTES,
        );
        check_sysctl_u64(
            "/proc/sys/net/core/wmem_max",
            "net.core.wmem_max",
            RECOMMENDED_UDP_BUF_BYTES,
        );

        match std::fs::read_to_string("/proc/sys/net/ipv4/tcp_congestion_control") {
            Ok(val) => {
                let cc = val.trim();
                if cc == "bbr" {
                    info!(tcp_cc = cc, "kernel TCP congestion control check OK");
                } else {
                    warn!(
                        tcp_cc = cc,
                        "kernel TCP congestion control is not BBR; for best TCP fallback performance run: \
                         sysctl -w net.core.default_qdisc=fq net.ipv4.tcp_congestion_control=bbr"
                    );
                }
            }
            Err(_) => {}
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = RECOMMENDED_UDP_BUF_BYTES;
        info!(
            os = std::env::consts::OS,
            "running on non-Linux platform; skipping Linux /proc/sys network tuning check"
        );
    }
}

#[cfg(target_os = "linux")]
fn check_sysctl_u64(path: &str, name: &str, min_recommended: u64) {
    if let Ok(raw) = std::fs::read_to_string(path) {
        if let Ok(val) = raw.trim().parse::<u64>() {
            if val < min_recommended {
                warn!(
                    param = name,
                    current = val,
                    recommended = min_recommended,
                    "UDP buffer limit is low for high-BDP QUIC; consider: sysctl -w {name}=8388608"
                );
            } else {
                info!(param = name, current = val, "kernel UDP buffer check OK");
            }
        }
    }
}
