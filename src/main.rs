//! xpilot-edge: co-located WebTransport + WSS sidecar for XPilot game servers.

use anyhow::Context;
use tokio_util::sync::CancellationToken;
use tracing::info;
use xpilot_edge::config::Config;
use xpilot_edge::spawn;

fn install_crypto() -> anyhow::Result<()> {
    // rustls 0.23 requires an explicit crypto provider. Use ring (pure-Rust
    // assembly, no aws-lc C toolchain) so the musl/alpine build stays simple.
    rustls::crypto::ring::default_provider()
        .install_default()
        .map_err(|_| anyhow::anyhow!("rustls crypto provider already installed"))
        .or_else(|e| {
            // Already installed (e.g. by tests) is fine.
            let _ = e;
            Ok(())
        })
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    install_crypto()?;
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_target(false)
        .init();

    let cfg = Config::from_env().context("config")?;
    info!(
        bind = %cfg.bind,
        game = %cfg.game_addr,
        host = %cfg.public_host,
        "starting xpilot-edge {}",
        env!("CARGO_PKG_VERSION")
    );

    let shutdown = CancellationToken::new();
    let stop = shutdown.clone();
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        info!("SIGINT, shutting down");
        stop.cancel();
    });
    // SIGTERM (docker/systemd)
    #[cfg(unix)]
    {
        let stop = shutdown.clone();
        tokio::spawn(async move {
            if let Ok(mut sig) =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            {
                let _ = sig.recv().await;
                info!("SIGTERM, shutting down");
                stop.cancel();
            }
        });
    }

    let running = spawn(cfg, shutdown.clone()).await?;
    info!(
        addr = %running.addr,
        cert_hash = %running.cert_hash_b64(),
        "ready"
    );
    shutdown.cancelled().await;
    running.stop().await?;
    info!("bye");
    Ok(())
}
