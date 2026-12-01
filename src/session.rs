//! One browser session ↔ one ephemeral UDP socket to the co-located game.

use crate::config::Config;
use crate::frame::{self, Bucket};
use serde::Serialize;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tracing::{debug, info};

/// Shared session counters and per-IP caps.
#[derive(Clone)]
pub struct Registry {
    inner: Arc<Mutex<Inner>>,
    pub cfg: Arc<Config>,
}

struct Inner {
    total: usize,
    per_ip: HashMap<IpAddr, usize>,
}

impl Registry {
    pub fn new(cfg: Arc<Config>) -> Self {
        Self {
            inner: Arc::new(Mutex::new(Inner {
                total: 0,
                per_ip: HashMap::new(),
            })),
            cfg,
        }
    }

    pub fn active(&self) -> usize {
        self.inner.lock().map(|g| g.total).unwrap_or(0)
    }

    /// Try to reserve a session slot for `ip`. Returns a [`Permit`] that
    /// releases the slot on drop, or `None` if caps are hit.
    pub fn try_acquire(&self, ip: IpAddr) -> Option<Permit> {
        let mut g = self.inner.lock().ok()?;
        let n = g.per_ip.get(&ip).copied().unwrap_or(0);
        if g.total >= self.cfg.max_sessions || n >= self.cfg.max_per_ip {
            return None;
        }
        g.total += 1;
        g.per_ip.insert(ip, n + 1);
        Some(Permit {
            inner: self.inner.clone(),
            ip,
        })
    }
}

pub struct Permit {
    inner: Arc<Mutex<Inner>>,
    ip: IpAddr,
}

impl Drop for Permit {
    fn drop(&mut self) {
        if let Ok(mut g) = self.inner.lock() {
            g.total = g.total.saturating_sub(1);
            if let Some(n) = g.per_ip.get_mut(&self.ip) {
                *n = n.saturating_sub(1);
                if *n == 0 {
                    g.per_ip.remove(&self.ip);
                }
            }
        }
    }
}

#[derive(Serialize, Clone)]
pub struct Hello {
    pub op: &'static str,
    pub host: String,
    pub ip: String,
    pub port: u16,
    pub local: u16,
}

/// Outbound message to the browser (binary datagram or text control).
pub enum Out {
    Binary(Vec<u8>),
    Text(String),
}

#[derive(Debug)]
pub enum OpenError {
    BadPort,
    Overloaded,
    Bind(String),
}

impl std::fmt::Display for OpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OpenError::BadPort => write!(f, "destination port is not a local game port"),
            OpenError::Overloaded => write!(f, "too many sessions"),
            OpenError::Bind(e) => write!(f, "udp bind: {e}"),
        }
    }
}

/// Fully working bridge with shareable state (used by the HTTP and WT servers).
pub struct Session {
    pub id: String,
    pub contact_port: u16,
    udp: Arc<UdpSocket>,
    allowed: Arc<Mutex<Vec<u16>>>,
    cfg: Arc<Config>,
    pps: Arc<Mutex<Bucket>>,
    bps: Arc<Mutex<Bucket>>,
    last: Arc<Mutex<Instant>>,
    out_tx: mpsc::Sender<Out>,
    pub out_rx: mpsc::Receiver<Out>,
    dropped: Arc<Mutex<u64>>,
    up: Arc<Mutex<u64>>,
    down: Arc<Mutex<u64>>,
    uni_fallback: Arc<Mutex<u64>>,
    _permit: Permit,
}

impl Session {
    pub async fn open(
        registry: &Registry,
        peer: SocketAddr,
        contact_port: u16,
    ) -> Result<Self, OpenError> {
        if contact_port == 0 || !registry.cfg.game_ports.contains(contact_port) {
            return Err(OpenError::BadPort);
        }
        let permit = registry
            .try_acquire(peer.ip())
            .ok_or(OpenError::Overloaded)?;
        let cfg = registry.cfg.clone();
        let sock = UdpSocket::bind(SocketAddr::new(cfg.udp_bind, 0))
            .await
            .map_err(|e| OpenError::Bind(e.to_string()))?;
        let local = sock.local_addr().map(|a| a.port()).unwrap_or(0);
        let udp = Arc::new(sock);
        let (out_tx, out_rx) = mpsc::channel(128);
        let id = random_id();
        let hello = Hello {
            op: "hello",
            host: cfg.public_host.clone(),
            ip: cfg.game_addr.to_string(),
            port: contact_port,
            local,
        };
        let text = serde_json::to_string(&hello).unwrap_or_else(|_| r#"{"op":"hello"}"#.into());
        let _ = out_tx.try_send(Out::Text(text));
        info!(id = %id, peer = %peer, contact = contact_port, local, "session open");
        Ok(Self {
            id,
            contact_port,
            udp,
            allowed: Arc::new(Mutex::new(vec![contact_port])),
            cfg,
            pps: Arc::new(Mutex::new(Bucket::new(registry.cfg.pps))),
            bps: Arc::new(Mutex::new(Bucket::new(registry.cfg.bps))),
            last: Arc::new(Mutex::new(Instant::now())),
            out_tx,
            out_rx,
            dropped: Arc::new(Mutex::new(0)),
            up: Arc::new(Mutex::new(0)),
            down: Arc::new(Mutex::new(0)),
            uni_fallback: Arc::new(Mutex::new(0)),
            _permit: permit,
        })
    }

    /// Game → client. Stops when `out_tx` is closed or the token is cancelled.
    pub fn spawn_recv(
        &self,
        cancel: tokio_util::sync::CancellationToken,
    ) -> tokio::task::JoinHandle<()> {
        let udp = self.udp.clone();
        let tx = self.out_tx.clone();
        let contact = self.contact_port;
        let game = self.cfg.game_addr;
        let allowed = self.allowed.clone();
        let down = self.down.clone();
        let dropped = self.dropped.clone();
        let last = self.last.clone();
        let id = self.id.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    recvd = udp.recv_from(&mut buf) => {
                        let (n, src) = match recvd {
                            Ok(v) => v,
                            Err(e) => {
                                debug!(%id, "udp recv: {e}");
                                break;
                            }
                        };
                        if src.ip() != game || n == 0 || n > 65000 {
                            continue;
                        }
                        let payload = &buf[..n];
                        if src.port() == contact {
                            if let Some(lp) = frame::enter_game_login_port(payload) {
                                allow(&allowed, lp);
                            }
                        }
                        allow(&allowed, src.port());
                        if tx.capacity() == 0 {
                            bump(&dropped);
                            continue;
                        }
                        bump_n(&down, n as u64);
                        touch(&last);
                        let frame = frame::prepend(src.port(), payload);
                        if tx.send(Out::Binary(frame)).await.is_err() {
                            break;
                        }
                    }
                }
            }
        })
    }

    pub fn handle_client_binary(&self, data: &[u8]) -> Result<(), ()> {
        touch(&self.last);
        let Some((port, payload)) = frame::split(data, self.cfg.max_dgram) else {
            bump(&self.dropped);
            return Ok(());
        };
        if !is_allowed(&self.allowed, port) && !self.cfg.game_ports.contains(port) {
            bump(&self.dropped);
            return Ok(());
        }
        // Even if the operator listed the port in GAME_PORTS, only send if
        // the session is allowed to use it (contact, learned login, or the
        // original allowlist intersection).
        if !is_allowed(&self.allowed, port) {
            // Permit well-known game ports from the same host so a client
            // that starts on 15346 can still reach 15345 only if both are
            // in GAME_PORTS *and* we explicitly add contact-adjacent ports?
            // No: keep the session pinned to its contact + learned ports.
            bump(&self.dropped);
            return Ok(());
        }
        {
            let mut pps = self.pps.lock().map_err(|_| ())?;
            let mut bps = self.bps.lock().map_err(|_| ())?;
            if !pps.take(1.0) || !bps.take(payload.len() as f64) {
                bump(&self.dropped);
                return Ok(());
            }
        }
        bump_n(&self.up, payload.len() as u64);
        let dest = SocketAddr::new(self.cfg.game_addr, port);
        let udp = self.udp.clone();
        let pkt = payload.to_vec();
        tokio::spawn(async move {
            let _ = udp.send_to(&pkt, dest).await;
        });
        Ok(())
    }

    pub async fn handle_client_text(&self, text: &str) {
        touch(&self.last);
        let v: serde_json::Value = match serde_json::from_str(text) {
            Ok(v) => v,
            Err(_) => return,
        };
        match v.get("op").and_then(|o| o.as_str()) {
            Some("rebind") => self.rebind().await,
            Some("ping") => {
                let t = v.get("t").cloned().unwrap_or(serde_json::Value::Null);
                let body = serde_json::json!({"op":"pong","t": t});
                let _ = self.out_tx.try_send(Out::Text(body.to_string()));
            }
            _ => {}
        }
    }

    async fn rebind(&self) {
        // We cannot re-bind the existing UdpSocket to a new port in place
        // without replacing it. Opening a new socket and swapping would
        // require an ArcSwap; for v0.1 we keep the same socket (the NAT
        // concern that `rebind` solved on the multi-IP cloud gateway does
        // not apply on a co-located host). We *do* reset the learned
        // allowlist so a re-join starts clean, and we emit a fresh hello.
        if let Ok(mut g) = self.allowed.lock() {
            g.clear();
            g.push(self.contact_port);
        }
        let local = self.udp.local_addr().map(|a| a.port()).unwrap_or(0);
        let hello = Hello {
            op: "hello",
            host: self.cfg.public_host.clone(),
            ip: self.cfg.game_addr.to_string(),
            port: self.contact_port,
            local,
        };
        if let Ok(text) = serde_json::to_string(&hello) {
            let _ = self.out_tx.try_send(Out::Text(text));
        }
        debug!(id = %self.id, "rebind (allowlist reset, same udp socket)");
    }

    /// True when no client or game traffic (including JSON `ping`) has been
    /// seen for longer than `limit`. The timer is touched on both upstream
    /// (`handle_client_binary` / `handle_client_text`) and downstream
    /// (`spawn_recv`) paths, so it does not fire during active play. A
    /// poisoned lock is treated as "not idle" so we never falsely close.
    pub fn idle_for(&self, limit: Duration) -> bool {
        self.last
            .lock()
            .map(|g| g.elapsed() > limit)
            .unwrap_or(false)
    }

    /// Count a packet sent on a WebTransport unidirectional stream because
    /// it would not fit in a QUIC datagram. Returns the new total.
    pub fn note_uni_fallback(&self) -> u64 {
        if let Ok(mut g) = self.uni_fallback.lock() {
            *g = g.saturating_add(1);
            *g
        } else {
            0
        }
    }

    pub fn close_stats(&self, reason: &str) {
        let up = self.up.lock().map(|g| *g).unwrap_or(0);
        let down = self.down.lock().map(|g| *g).unwrap_or(0);
        let dropped = self.dropped.lock().map(|g| *g).unwrap_or(0);
        let uni_fallback = self.uni_fallback.lock().map(|g| *g).unwrap_or(0);
        info!(id = %self.id, reason, up, down, dropped, uni_fallback, "session close");
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        // Permit drops automatically. UDP socket drops when Arc hits 0.
    }
}

fn allow(slot: &Mutex<Vec<u16>>, port: u16) {
    if let Ok(mut g) = slot.lock() {
        if !g.contains(&port) {
            if g.len() < 32 {
                g.push(port);
            }
        }
    }
}

fn is_allowed(slot: &Mutex<Vec<u16>>, port: u16) -> bool {
    slot.lock().map(|g| g.contains(&port)).unwrap_or(false)
}

fn bump(slot: &Mutex<u64>) {
    if let Ok(mut g) = slot.lock() {
        *g = g.saturating_add(1);
    }
}

fn bump_n(slot: &Mutex<u64>, n: u64) {
    if let Ok(mut g) = slot.lock() {
        *g = g.saturating_add(n);
    }
}

fn touch(slot: &Arc<Mutex<Instant>>) {
    if let Ok(mut g) = slot.lock() {
        *g = Instant::now();
    }
}

fn random_id() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let t = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    // 6 hex chars plus a little entropy from the address of t.
    format!("{:05x}{:x}", (t as u32) & 0xfffff, ((t >> 20) as u8) & 0xf)
}
