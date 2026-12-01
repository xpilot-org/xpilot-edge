//! WebTransport (HTTP/3 QUIC datagrams) accept loop.

use crate::cert::EdgeCert;
use crate::config::Config;
use crate::frame;
use crate::session::{Out, Registry, Session};
use anyhow::Context;
use arc_swap::ArcSwap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info};
use wtransport::endpoint::IncomingSession;
use wtransport::{Endpoint, ServerConfig};

pub async fn serve(
    bind: SocketAddr,
    cert: Arc<ArcSwap<EdgeCert>>,
    cfg: Arc<Config>,
    registry: Registry,
    shutdown: CancellationToken,
) -> anyhow::Result<()> {
    info!(%bind, "webtransport accept loop");
    loop {
        if shutdown.is_cancelled() {
            return Ok(());
        }
        let identity = cert.load().identity();
        let config = ServerConfig::builder()
            .with_bind_address(bind)
            .with_identity(identity)
            .keep_alive_interval(Some(Duration::from_secs(3)))
            .max_idle_timeout(Some(Duration::from_secs(30)))
            .expect("idle timeout is a valid quinn config")
            .build();
        let endpoint = Endpoint::server(config).context("webtransport endpoint")?;
        let seen = cert.load().hash_sha256;
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => {
                    info!("webtransport shutting down");
                    endpoint.close(0u32.into(), b"shutdown");
                    return Ok(());
                }
                _ = tokio::time::sleep(Duration::from_secs(5)) => {
                    let now = cert.load().hash_sha256;
                    if now != seen {
                        info!("webtransport identity changed; rebinding endpoint");
                        endpoint.close(0u32.into(), b"rotate");
                        break;
                    }
                }
                incoming = endpoint.accept() => {
                    let cfg = cfg.clone();
                    let registry = registry.clone();
                    let shutdown = shutdown.clone();
                    tokio::spawn(async move {
                        if let Err(e) = handle_incoming(incoming, cfg, registry, shutdown).await {
                            debug!("webtransport session: {e:#}");
                        }
                    });
                }
            }
        }
    }
}

async fn handle_incoming(
    incoming: IncomingSession,
    cfg: Arc<Config>,
    registry: Registry,
    shutdown: CancellationToken,
) -> anyhow::Result<()> {
    let request = incoming.await.context("session request")?;
    let origin = request.origin().map(|s| s.to_string());
    if !cfg.origin_allowed(origin.as_deref()) {
        let _ = request.not_found().await;
        anyhow::bail!("origin not allowed: {origin:?}");
    }
    let path = request.path().to_string();
    let (route, query) = split_path(&path);
    if route != "/udp" && route != "/native-ws" && route != "/" {
        let _ = request.not_found().await;
        anyhow::bail!("unknown path {path}");
    }
    let contact = parse_port(query).unwrap_or(15345);
    if !cfg.game_ports.contains(contact) {
        let _ = request.not_found().await;
        anyhow::bail!("port {contact} is not a local game port");
    }
    let peer = request.remote_address();
    let connection = request.accept().await.context("accept session")?;
    let mut sess = match Session::open(&registry, peer, contact).await {
        Ok(s) => s,
        Err(e) => {
            connection.close(0u32.into(), e.to_string().as_bytes());
            return Ok(());
        }
    };
    let cancel = CancellationToken::new();
    let recv = sess.spawn_recv(cancel.clone());
    let idle = cfg.idle;
    let mut ticker = tokio::time::interval(Duration::from_secs(5));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            _ = shutdown.cancelled() => break,
            _ = ticker.tick() => {
                if sess.idle_for(idle) {
                    connection.close(4408u32.into(), b"idle");
                    break;
                }
            }
            dgram = connection.receive_datagram() => {
                match dgram {
                    Ok(buf) => {
                        if frame::is_json_control(&buf) {
                            let text = String::from_utf8_lossy(&buf);
                            sess.handle_client_text(&text).await;
                        } else {
                            let _ = sess.handle_client_binary(&buf);
                        }
                    }
                    Err(e) => {
                        debug!(id = %sess.id, "wt datagram: {e}");
                        break;
                    }
                }
            }
            out = sess.out_rx.recv() => {
                match out {
                    Some(Out::Binary(b)) => {
                        if let Err(e) = connection.send_datagram(b) {
                            debug!(id = %sess.id, "wt send: {e}");
                            break;
                        }
                    }
                    Some(Out::Text(t)) => {
                        // Control messages are also datagrams on this path
                        // (there is no WS text opcode). The Phase 2 client
                        // treats a leading `{` as JSON.
                        if let Err(e) = connection.send_datagram(t.into_bytes()) {
                            debug!(id = %sess.id, "wt send text: {e}");
                            break;
                        }
                    }
                    None => break,
                }
            }
        }
    }
    cancel.cancel();
    sess.close_stats();
    let _ = recv.await;
    Ok(())
}

fn split_path(path: &str) -> (&str, &str) {
    match path.split_once('?') {
        Some((p, q)) => (p, q),
        None => (path, ""),
    }
}

fn parse_port(query: &str) -> Option<u16> {
    for part in query.split('&') {
        if let Some((k, v)) = part.split_once('=') {
            if k == "port" {
                return v.parse().ok().filter(|&p| p != 0);
            }
        }
    }
    None
}
