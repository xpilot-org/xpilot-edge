//! HTTPS (`/healthz`, `/info`) and WSS (`/udp`) listener.

use crate::cert::EdgeCert;
use crate::config::Config;
use crate::session::{Out, Registry, Session};
use anyhow::Context;
use arc_swap::ArcSwap;
use axum::body::Body;
use axum::extract::ws::{Message, WebSocket};
use axum::extract::{Query, State, WebSocketUpgrade};
use axum::http::{header, HeaderValue, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, options};
use axum::{Extension, Json, Router};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use hyper_util::service::TowerToHyperService;
use serde::Deserialize;
use serde::Serialize;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

#[derive(Clone)]
struct AppState {
    cfg: Arc<Config>,
    cert: Arc<ArcSwap<EdgeCert>>,
    registry: Registry,
    bound_port: u16,
}

#[derive(Deserialize, Default)]
struct UdpQuery {
    /// Destination contact port on the co-located game host.
    port: Option<u16>,
    /// Ignored (host is always the co-located game). Accepted so the
    /// existing `xpilot-web` client can point at us without a URL change
    /// besides host/port.
    host: Option<String>,
}

pub async fn serve_tls(
    listener: TcpListener,
    cert: Arc<ArcSwap<EdgeCert>>,
    cfg: Arc<Config>,
    registry: Registry,
    shutdown: CancellationToken,
) -> anyhow::Result<()> {
    let bound = listener.local_addr()?.port();
    let state = AppState {
        cfg: cfg.clone(),
        cert: cert.clone(),
        registry,
        bound_port: bound,
    };
    let app = router(state);

    // Build the first acceptor; rebuild when the ArcSwap version changes.
    let acceptor = Arc::new(ArcSwap::from(Arc::new(make_acceptor(&cert.load())?)));
    let mut seen = cert_fingerprint(&cert.load());

    info!(port = bound, "https/wss accept loop");
    loop {
        // Hot-swap the TCP cert if the slot rotated (or an operator PEM appeared).
        let current = cert.load();
        let fp = cert_fingerprint(&current);
        if fp != seen {
            match make_acceptor(&current) {
                Ok(a) => {
                    acceptor.store(Arc::new(a));
                    seen = fp;
                    info!("reloaded TCP TLS acceptor");
                }
                Err(e) => warn!("TCP TLS reload failed: {e:#}"),
            }
        }

        tokio::select! {
            _ = shutdown.cancelled() => {
                info!("https/wss shutting down");
                return Ok(());
            }
            recvd = listener.accept() => {
                let (stream, peer) = match recvd {
                    Ok(v) => v,
                    Err(e) => {
                        debug!("tcp accept: {e}");
                        continue;
                    }
                };
                let acc = acceptor.load_full();
                let app = app.clone();
                let shutdown = shutdown.clone();
                tokio::spawn(async move {
                    let tls = match acc.accept(stream).await {
                        Ok(s) => s,
                        Err(e) => {
                            debug!(%peer, "tls accept: {e}");
                            return;
                        }
                    };
                    let app = app.layer(Extension(Peer(peer)));
                    let io = TokioIo::new(tls);
                    let svc = TowerToHyperService::new(app);
                    let conn = hyper::server::conn::http1::Builder::new()
                        .serve_connection(io, svc)
                        .with_upgrades();
                    tokio::select! {
                        _ = shutdown.cancelled() => {}
                        r = conn => {
                            if let Err(e) = r {
                                debug!(%peer, "http conn: {e}");
                            }
                        }
                    }
                });
            }
        }
    }
}

fn router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(healthz).options(preflight))
        .route("/info", get(info).options(preflight))
        .route("/udp", get(udp_ws).options(preflight))
        .route("/native-ws", get(udp_ws).options(preflight))
        .fallback(options(preflight).get(not_found))
        .layer(axum::middleware::from_fn(cors))
        .with_state(state)
}

fn make_acceptor(cert: &EdgeCert) -> anyhow::Result<TlsAcceptor> {
    let certs: Vec<_> = rustls_pemfile::certs(&mut cert.tcp_cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .context("tcp cert pem")?;
    let key = rustls_pemfile::private_key(&mut cert.tcp_key_pem.as_bytes())
        .context("tcp key pem")?
        .ok_or_else(|| anyhow::anyhow!("tcp key pem is empty"))?;
    let mut cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("rustls server cert")?;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

fn cert_fingerprint(c: &EdgeCert) -> (bool, [u8; 32], u64) {
    // Change when the WT hash rotates *or* the operator TCP material changes.
    let mut h = [0u8; 32];
    h.copy_from_slice(&c.hash_sha256);
    (c.tcp_is_operator, h, c.tcp_cert_pem.len() as u64)
}

#[derive(Clone, Copy)]
struct Peer(SocketAddr);

async fn cors(req: Request<Body>, next: axum::middleware::Next) -> Response {
    let origin = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let mut res = next.run(req).await;
    let headers = res.headers_mut();
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, OPTIONS"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("Content-Type, Authorization"),
    );
    headers.insert(
        header::ACCESS_CONTROL_MAX_AGE,
        HeaderValue::from_static("86400"),
    );
    // Vary on Origin so caches don't mix CORS answers (even though we use *).
    headers.insert(header::VARY, HeaderValue::from_static("Origin"));
    let _ = origin;
    res
}

async fn preflight() -> impl IntoResponse {
    StatusCode::NO_CONTENT
}

async fn not_found() -> impl IntoResponse {
    (StatusCode::NOT_FOUND, "not found")
}

async fn healthz(State(st): State<AppState>) -> impl IntoResponse {
    format!("ok {}\n", st.registry.active())
}

#[derive(Serialize)]
struct InfoBody {
    service: &'static str,
    version: &'static str,
    host: String,
    port: u16,
    webtransport: String,
    wss: String,
    #[serde(rename = "gameAddr")]
    game_addr: String,
    #[serde(rename = "gamePorts")]
    game_ports: Vec<u16>,
    games: Vec<GameInfo>,
    #[serde(rename = "certAlgo")]
    cert_algo: &'static str,
    #[serde(rename = "certHashSha256")]
    cert_hash_sha256: String,
    #[serde(rename = "certNotBefore")]
    cert_not_before: String,
    #[serde(rename = "certNotAfter")]
    cert_not_after: String,
    #[serde(rename = "certSans")]
    cert_sans: Vec<String>,
    tls: &'static str,
    sessions: usize,
}

#[derive(Serialize)]
struct GameInfo {
    name: &'static str,
    port: u16,
    variant: &'static str,
}

async fn info(State(st): State<AppState>) -> Json<InfoBody> {
    let cert = st.cert.load();
    let port = st.cfg.advertised_port(st.bound_port);
    let host = &st.cfg.public_host;
    let game_ports = st.cfg.game_ports.advertised();
    let games = game_ports
        .iter()
        .map(|&p| match p {
            15345 => GameInfo {
                name: "Tournament",
                port: p,
                variant: "classic",
            },
            15346 => GameInfo {
                name: "The Globe",
                port: p,
                variant: "tng",
            },
            _ => GameInfo {
                name: "XPilot",
                port: p,
                variant: "unknown",
            },
        })
        .collect();
    Json(InfoBody {
        service: "xpilot-edge",
        version: env!("CARGO_PKG_VERSION"),
        host: host.clone(),
        port,
        webtransport: format!("https://{host}:{port}/udp"),
        wss: format!("wss://{host}:{port}/udp"),
        game_addr: st.cfg.game_addr.to_string(),
        game_ports,
        games,
        cert_algo: "ecdsa-p256",
        cert_hash_sha256: cert.hash_b64.clone(),
        cert_not_before: cert.not_before_rfc3339(),
        cert_not_after: cert.not_after_rfc3339(),
        cert_sans: cert.sans.clone(),
        tls: if cert.tcp_is_operator {
            "operator-pem"
        } else {
            "self-signed"
        },
        sessions: st.registry.active(),
    })
}

async fn udp_ws(
    ws: WebSocketUpgrade,
    Query(q): Query<UdpQuery>,
    Extension(peer): Extension<Peer>,
    State(st): State<AppState>,
    req: Request<Body>,
) -> Response {
    let origin = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok());
    if !st.cfg.origin_allowed(origin) {
        return (StatusCode::FORBIDDEN, "origin not allowed").into_response();
    }
    let contact = q.port.unwrap_or(15345);
    if !st.cfg.game_ports.contains(contact) {
        return (StatusCode::BAD_REQUEST, "port is not a local game port").into_response();
    }
    let _ = q.host;
    ws.max_message_size(st.cfg.max_dgram.saturating_add(2))
        .on_upgrade(move |socket| run_ws(socket, peer.0, contact, st))
}

async fn run_ws(mut socket: WebSocket, peer: SocketAddr, contact: u16, st: AppState) {
    let mut sess = match Session::open(&st.registry, peer, contact).await {
        Ok(s) => s,
        Err(e) => {
            let _ = socket
                .send(Message::Close(Some(axum::extract::ws::CloseFrame {
                    code: axum::extract::ws::close_code::POLICY,
                    reason: e.to_string().into(),
                })))
                .await;
            return;
        }
    };
    let cancel = CancellationToken::new();
    let recv = sess.spawn_recv(cancel.clone());
    let idle = st.cfg.idle;
    let mut ticker = tokio::time::interval(Duration::from_secs(5));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let reason;

    loop {
        tokio::select! {
            _ = ticker.tick() => {
                if sess.idle_for(idle) {
                    let _ = socket.send(Message::Close(Some(axum::extract::ws::CloseFrame {
                        code: 4408,
                        reason: "Disconnected after being idle.".into(),
                    }))).await;
                    reason = "idle".into();
                    break;
                }
            }
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(Message::Binary(b))) => {
                        let _ = sess.handle_client_binary(&b);
                    }
                    Some(Ok(Message::Text(t))) => {
                        sess.handle_client_text(&t).await;
                    }
                    Some(Ok(Message::Ping(p))) => {
                        let _ = socket.send(Message::Pong(p)).await;
                    }
                    Some(Ok(Message::Pong(_))) => {}
                    Some(Ok(Message::Close(_))) | None => {
                        reason = "client_closed".into();
                        break;
                    }
                    Some(Err(e)) => {
                        reason = format!("ws_recv_err={e}");
                        break;
                    }
                }
            }
            out = sess.out_rx.recv() => {
                match out {
                    Some(Out::Binary(b)) => {
                        if socket.send(Message::Binary(b.into())).await.is_err() {
                            reason = "ws_send_err".into();
                            break;
                        }
                    }
                    Some(Out::Text(t)) => {
                        if socket.send(Message::Text(t.into())).await.is_err() {
                            reason = "ws_send_err".into();
                            break;
                        }
                    }
                    None => {
                        reason = "shutdown".into();
                        break;
                    }
                }
            }
        }
    }
    cancel.cancel();
    sess.close_stats(&reason);
    let _ = recv.await;
}

// hyper 1's http1::Builder::serve_connection wants a `hyper::service::Service`.
// TowerToHyperService wraps the axum Router once we give it a Body type it
// understands. Silence an unused import if rustc sees Incoming only in comments.
#[allow(dead_code)]
fn _incoming_ty(_: Incoming) {}
