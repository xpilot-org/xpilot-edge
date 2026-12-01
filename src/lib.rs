//! xpilot-edge: co-located WebTransport + WebSocket ↔ UDP sidecar for XPilot.
//!
//! Browser clients speak WebTransport datagrams (or binary WebSocket frames)
//! using the same `[u16be dest/src port][payload]` framing as
//! `xpilot-web`'s gateway. This process sits next to `xpilots` / `xpilots-tng`
//! and forwards each session through one ephemeral UDP socket to the local
//! game ports. It never relays to arbitrary hosts.

pub mod cert;
pub mod config;
pub mod frame;
pub mod http;
pub mod session;
pub mod wt;

pub use config::Config;

use anyhow::Context;
use arc_swap::ArcSwap;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};

/// A running edge listener, used by the binary and by integration tests.
pub struct Running {
    pub addr: SocketAddr,
    pub bind: SocketAddr,
    pub cert: Arc<ArcSwap<cert::EdgeCert>>,
    pub shutdown: CancellationToken,
    handle: tokio::task::JoinHandle<anyhow::Result<()>>,
}

impl Running {
    pub fn port(&self) -> u16 {
        self.addr.port()
    }

    pub fn cert_hash_b64(&self) -> String {
        self.cert.load().hash_b64.clone()
    }

    pub fn cert_der_sha256(&self) -> [u8; 32] {
        self.cert.load().hash_sha256
    }

    /// Signal shutdown and wait for tasks to finish.
    pub async fn stop(self) -> anyhow::Result<()> {
        self.shutdown.cancel();
        match tokio::time::timeout(std::time::Duration::from_secs(5), self.handle).await {
            Ok(joined) => joined.unwrap_or_else(|e| Err(anyhow::anyhow!("edge task: {e}"))),
            Err(_) => {
                warn!("edge did not stop within 5s");
                Ok(())
            }
        }
    }
}

/// Bind TCP + QUIC on `cfg.bind` and serve until cancelled.
pub async fn serve(cfg: Config, shutdown: CancellationToken) -> anyhow::Result<()> {
    let running = spawn(cfg, shutdown.clone()).await?;
    tokio::select! {
        _ = shutdown.cancelled() => {}
        res = async {
            // The serve task is inside Running; just wait for cancel or failure
            // by polling a never-ready future here — spawn() already runs the
            // accept loops. We wait on its handle via a cloned token.
            shutdown.cancelled().await;
            Ok::<(), anyhow::Error>(())
        } => { res?; }
    }
    let _ = running.stop().await;
    Ok(())
}

/// Bind and spawn accept loops. The TCP port is chosen first (so `bind.port == 0`
/// works); the QUIC / WebTransport endpoint is then bound to the same port.
pub fn install_crypto() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

pub async fn spawn(cfg: Config, shutdown: CancellationToken) -> anyhow::Result<Running> {
    install_crypto();
    let cfg = Arc::new(cfg);
    let registry = session::Registry::new(cfg.clone());
    let cert = cert::store(cfg.clone()).context("certificate")?;
    let cert = Arc::new(ArcSwap::from(Arc::new(cert)));

    let tcp = TcpListener::bind(cfg.bind)
        .await
        .with_context(|| format!("bind tcp {}", cfg.bind))?;
    let addr = tcp.local_addr().context("tcp local_addr")?;
    info!(
        %addr,
        game = %cfg.game_addr,
        host = %cfg.public_host,
        "xpilot-edge listening"
    );

    let http_task = {
        let cert = cert.clone();
        let cfg = cfg.clone();
        let registry = registry.clone();
        let shutdown = shutdown.clone();
        tokio::spawn(async move {
            if let Err(e) = http::serve_tls(tcp, cert, cfg, registry, shutdown).await {
                error!("https/wss server: {e:#}");
                return Err(e);
            }
            Ok(())
        })
    };

    let wt_task = {
        let cert = cert.clone();
        let cfg = cfg.clone();
        let registry = registry.clone();
        let shutdown = shutdown.clone();
        let bind = SocketAddr::new(cfg.bind.ip(), addr.port());
        tokio::spawn(async move {
            if let Err(e) = wt::serve(bind, cert, cfg, registry, shutdown).await {
                error!("webtransport server: {e:#}");
                return Err(e);
            }
            Ok(())
        })
    };

    let rotate_task = {
        let cert = cert.clone();
        let cfg = cfg.clone();
        let shutdown = shutdown.clone();
        tokio::spawn(async move {
            cert::rotation_loop(cfg, cert, shutdown).await;
            Ok(())
        })
    };

    let handle = tokio::spawn(async move {
        tokio::select! {
            r = http_task => { r.unwrap_or_else(|e| Err(anyhow::anyhow!("https task join: {e}"))) }
            r = wt_task => { r.unwrap_or_else(|e| Err(anyhow::anyhow!("wt task join: {e}"))) }
            r = rotate_task => { r.unwrap_or_else(|e| Err(anyhow::anyhow!("rotate task join: {e}"))) }
        }
    });

    Ok(Running {
        addr,
        bind: addr,
        cert,
        shutdown,
        handle,
    })
}
