use std::path::PathBuf;

use anyhow::Result;
use clap::Parser;
use tracing_subscriber::EnvFilter;

use windhop_server::Server;
use windhop_server::config::ServerConfig;
use windhop_server::sys_check::run_startup_self_check;

#[derive(Debug, Parser)]
#[command(
    name = "windhop-server",
    version,
    about = "Windhop Protocol v1 high-performance proxy server (QUIC/H3 + TCP TLS 1.3 fallback)"
)]
struct Cli {
    /// Path to TOML server configuration file.
    #[arg(short = 'c', long = "config", default_value = "server.toml")]
    config: PathBuf,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let cfg = ServerConfig::from_file(&cli.config)?;

    let env_filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(&cfg.log_level));
    tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_target(false)
        .init();

    run_startup_self_check();

    let server = Server::bind(cfg).await?;
    tokio::select! {
        _ = server.run() => {}
        _ = shutdown_signal() => {}
    }
    Ok(())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                tracing::info!("received Ctrl-C, shutting down windhop-server");
            }
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                tracing::info!("received SIGTERM, shutting down windhop-server");
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
        tracing::info!("received Ctrl-C, shutting down windhop-server");
    }
}
