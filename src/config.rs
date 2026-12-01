//! Runtime configuration, loaded from environment variables.

use std::collections::HashSet;
use std::env;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

/// Default public edge port (TCP HTTPS/WSS + UDP QUIC/WebTransport).
/// Chosen so we never collide with Caddy on :443, which serves play.xpilot.org.
pub const DEFAULT_PORT: u16 = 4433;

/// Largest UDP / datagram payload we will accept (excluding the 2-byte port prefix).
pub const DEFAULT_MAX_DGRAM: usize = 2048;

#[derive(Debug, Clone)]
pub struct Config {
    pub bind: SocketAddr,
    pub public_host: String,
    pub public_port: Option<u16>,
    /// Address of the co-located game servers. On game1 this is the NIC IP
    /// (`157.230.15.236`) because `xpilots` binds `SERVER_HOST`, not 127.0.0.1.
    /// Tests and a truly loopback-bound server use 127.0.0.1.
    pub game_addr: IpAddr,
    /// Bind address for the per-session ephemeral UDP sockets. Defaults to
    /// `game_addr` so replies come back on the same interface the game uses.
    pub udp_bind: IpAddr,
    pub game_ports: PortSet,
    pub allowed_origins: Vec<String>,
    pub max_sessions: usize,
    pub max_per_ip: usize,
    pub idle: Duration,
    pub pps: f64,
    pub bps: f64,
    pub max_dgram: usize,
    /// Optional Let's Encrypt / operator PEM for the TCP (HTTPS + WSS) listener.
    /// WebTransport always uses the 14-day self-signed ECDSA P-256 cert.
    pub tls_cert_pem: Option<PathBuf>,
    pub tls_key_pem: Option<PathBuf>,
    pub cert_dir: Option<PathBuf>,
    /// Rotate when less than this much validity remains (default 24h).
    pub rotate_before: Duration,
    pub subject_alt_names: Vec<String>,
}

impl Config {
    pub fn from_env() -> anyhow::Result<Self> {
        let host = env_or("BIND", "0.0.0.0");
        let port = env_parse("PORT", DEFAULT_PORT)?;
        let bind: SocketAddr = format!("{host}:{port}")
            .parse()
            .map_err(|e| anyhow::anyhow!("BIND/PORT: {e}"))?;

        let game_addr: IpAddr = env_or("GAME_ADDR", "127.0.0.1")
            .parse()
            .map_err(|e| anyhow::anyhow!("GAME_ADDR: {e}"))?;
        let udp_bind: IpAddr = match env::var("UDP_BIND") {
            Ok(v) if !v.is_empty() => v.parse().map_err(|e| anyhow::anyhow!("UDP_BIND: {e}"))?,
            _ => game_addr,
        };

        let public_host = env_or("GAME_HOST", "game1.xpilot.org");
        let public_port = match env::var("PUBLIC_PORT") {
            Ok(v) if !v.is_empty() => Some(v.parse().map_err(|e| anyhow::anyhow!("PUBLIC_PORT: {e}"))?),
            _ => None,
        };

        let game_ports = PortSet::parse(&env_or("GAME_PORTS", "15345,15346,15400-15415"))?;

        let allowed_origins = env::var("ALLOWED_ORIGINS")
            .ok()
            .map(|s| {
                s.split(',')
                    .map(|x| x.trim().to_string())
                    .filter(|x| !x.is_empty())
                    .collect()
            })
            .unwrap_or_else(|| vec!["https://play.xpilot.org".into()]);

        let mut sans: Vec<String> = env::var("CERT_SANS")
            .ok()
            .map(|s| {
                s.split(',')
                    .map(|x| x.trim().to_string())
                    .filter(|x| !x.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        for extra in [
            public_host.as_str(),
            "localhost",
            "127.0.0.1",
            &game_addr.to_string(),
            &udp_bind.to_string(),
        ] {
            if !sans.iter().any(|s| s == extra) {
                sans.push(extra.to_string());
            }
        }

        Ok(Self {
            bind,
            public_host,
            public_port,
            game_addr,
            udp_bind,
            game_ports,
            allowed_origins,
            max_sessions: env_parse("MAX_SESSIONS", 200)?,
            max_per_ip: env_parse("MAX_PER_IP", 8)?,
            idle: Duration::from_secs(env_parse("IDLE_SECS", 120)?),
            pps: env_parse("PPS", 120.0)?,
            bps: env_parse("BPS", 65536.0)?,
            max_dgram: env_parse("MAX_DGRAM", DEFAULT_MAX_DGRAM)?,
            tls_cert_pem: env_path("TLS_CERT_PEM"),
            tls_key_pem: env_path("TLS_KEY_PEM"),
            cert_dir: env_path("CERT_DIR"),
            rotate_before: Duration::from_secs(env_parse("ROTATE_BEFORE_SECS", 24 * 3600)?),
            subject_alt_names: sans,
        })
    }

    /// Config for tests: bind 127.0.0.1:0, no origin restriction, short idle.
    pub fn test(game_addr: IpAddr, game_ports: PortSet) -> Self {
        Self {
            bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            public_host: "localhost".into(),
            public_port: None,
            game_addr,
            udp_bind: game_addr,
            game_ports,
            allowed_origins: vec!["*".into()],
            max_sessions: 32,
            max_per_ip: 16,
            idle: Duration::from_secs(8),
            pps: 1000.0,
            bps: 1_000_000.0,
            max_dgram: DEFAULT_MAX_DGRAM,
            tls_cert_pem: None,
            tls_key_pem: None,
            cert_dir: None,
            rotate_before: Duration::from_secs(24 * 3600),
            subject_alt_names: vec![
                "localhost".into(),
                "127.0.0.1".into(),
                game_addr.to_string(),
            ],
        }
    }

    pub fn advertised_port(&self, bound: u16) -> u16 {
        self.public_port.unwrap_or(bound)
    }

    pub fn origin_allowed(&self, origin: Option<&str>) -> bool {
        if self.allowed_origins.iter().any(|o| o == "*") {
            return true;
        }
        match origin {
            None | Some("") => true, // non-browser clients
            Some(o) => self.allowed_origins.iter().any(|a| a == o),
        }
    }
}

fn env_or(key: &str, default: &str) -> String {
    match env::var(key) {
        Ok(v) if !v.is_empty() => v,
        _ => default.to_string(),
    }
}

fn env_parse<T: std::str::FromStr>(key: &str, default: T) -> anyhow::Result<T>
where
    T::Err: std::fmt::Display,
{
    match env::var(key) {
        Ok(v) if !v.is_empty() => v
            .parse()
            .map_err(|e| anyhow::anyhow!("{key}={v:?}: {e}")),
        _ => Ok(default),
    }
}

fn env_path(key: &str) -> Option<PathBuf> {
    env::var(key).ok().filter(|s| !s.is_empty()).map(PathBuf::from)
}

/// A set of UDP ports this sidecar is allowed to talk to on `game_addr`.
#[derive(Debug, Clone)]
pub struct PortSet {
    ports: HashSet<u16>,
}

impl PortSet {
    pub fn new(ports: impl IntoIterator<Item = u16>) -> Self {
        Self {
            ports: ports.into_iter().collect(),
        }
    }

    pub fn parse(spec: &str) -> anyhow::Result<Self> {
        let mut ports = HashSet::new();
        for part in spec.split(',') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            if let Some((a, b)) = part.split_once('-') {
                let start: u16 = a.trim().parse().map_err(|e| anyhow::anyhow!("port {a}: {e}"))?;
                let end: u16 = b.trim().parse().map_err(|e| anyhow::anyhow!("port {b}: {e}"))?;
                if start > end {
                    anyhow::bail!("port range {part} is inverted");
                }
                for p in start..=end {
                    ports.insert(p);
                }
            } else {
                let p: u16 = part.parse().map_err(|e| anyhow::anyhow!("port {part}: {e}"))?;
                ports.insert(p);
            }
        }
        if ports.is_empty() {
            anyhow::bail!("GAME_PORTS is empty");
        }
        Ok(Self { ports })
    }

    pub fn contains(&self, port: u16) -> bool {
        self.ports.contains(&port)
    }

    pub fn iter(&self) -> impl Iterator<Item = u16> + '_ {
        self.ports.iter().copied()
    }

    /// Stable, unique contact-style ports for /info (the well-known game ports).
    pub fn advertised(&self) -> Vec<u16> {
        let mut v: Vec<u16> = self
            .ports
            .iter()
            .copied()
            .filter(|&p| p == 15345 || p == 15346 || (p < 15400 && p >= 1024))
            .collect();
        if v.is_empty() {
            v = self.ports.iter().copied().collect();
        }
        v.sort_unstable();
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ranges() {
        let s = PortSet::parse("15345,15346,15400-15402").unwrap();
        assert!(s.contains(15345));
        assert!(s.contains(15401));
        assert!(!s.contains(15403));
        assert!(!s.contains(5500));
    }

    #[test]
    fn rejects_empty() {
        assert!(PortSet::parse("").is_err());
    }
}
