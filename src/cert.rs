//! 14-day self-signed ECDSA P-256 certificates for WebTransport
//! `serverCertificateHashes`, plus optional operator PEM for TCP TLS.

use crate::config::Config;
use anyhow::{bail, Context, Result};
use arc_swap::ArcSwap;
use base64::Engine;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};
use wtransport::tls::Sha256Digest;
use wtransport::Identity;
use x509_parser::prelude::*;

/// Maximum allowed validity of a WebTransport self-signed certificate,
/// per https://w3c.github.io/webtransport/#server-certificate-hashes
/// ("validity period MUST NOT exceed two weeks"). We issue 13 days so
/// clock skew and inclusive-day counting cannot push us over 14.
pub const WT_VALIDITY_DAYS: u32 = 13;

/// Current serving certificates: the 14-day WT identity, and the TLS material
/// used for the TCP HTTPS/WSS listener (either the same identity, or a
/// Let's Encrypt / operator PEM).
pub struct EdgeCert {
    identity: Identity,
    pub cert_pem: String,
    pub key_pem: String,
    /// PEM used on the TCP listener (may be an operator cert).
    pub tcp_cert_pem: String,
    pub tcp_key_pem: String,
    pub tcp_is_operator: bool,
    pub hash_sha256: [u8; 32],
    pub hash_b64: String,
    pub not_before_unix: i64,
    pub not_after_unix: i64,
    pub sans: Vec<String>,
}

impl EdgeCert {
    pub fn identity(&self) -> Identity {
        self.identity.clone_identity()
    }

    pub fn remaining(&self) -> Duration {
        let now = now_unix();
        if self.not_after_unix <= now {
            Duration::ZERO
        } else {
            Duration::from_secs((self.not_after_unix - now) as u64)
        }
    }

    pub fn validity(&self) -> Duration {
        let secs = (self.not_after_unix - self.not_before_unix).max(0) as u64;
        Duration::from_secs(secs)
    }

    pub fn is_valid_webtransport_cert(&self) -> bool {
        self.remaining() > Duration::from_secs(60)
            && self.validity() <= Duration::from_secs(14 * 24 * 3600)
    }

    pub fn not_before_rfc3339(&self) -> String {
        rfc3339(self.not_before_unix)
    }

    pub fn not_after_rfc3339(&self) -> String {
        rfc3339(self.not_after_unix)
    }
}

/// Load or generate the serving certificate.
pub fn store(cfg: Arc<Config>) -> Result<EdgeCert> {
    if let Some(dir) = &cfg.cert_dir {
        std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");
        if cert_path.exists() && key_path.exists() {
            match load_identity_from_pem_files(&cert_path, &key_path) {
                Ok(identity) => match inspect(identity, &cfg) {
                    Ok(mut cert) => {
                        if cert.is_valid_webtransport_cert()
                            && cert.remaining() > cfg.rotate_before
                        {
                            apply_operator_tcp(&mut cert, &cfg)?;
                            info!(
                                expires = %cert.not_after_rfc3339(),
                                hash = %cert.hash_b64,
                                "reusing stored WebTransport certificate"
                            );
                            return Ok(cert);
                        }
                        info!("stored certificate is close to expiry or invalid; rotating");
                    }
                    Err(e) => warn!("stored certificate unusable: {e:#}"),
                },
                Err(e) => warn!("cannot load stored certificate: {e:#}"),
            }
        }
        let mut cert = generate(&cfg)?;
        save_identity(&cert, &cert_path, &key_path)?;
        apply_operator_tcp(&mut cert, &cfg)?;
        return Ok(cert);
    }

    let mut cert = generate(&cfg)?;
    apply_operator_tcp(&mut cert, &cfg)?;
    Ok(cert)
}

pub fn generate(cfg: &Config) -> Result<EdgeCert> {
    let identity = Identity::self_signed_builder()
        .subject_alt_names(&cfg.subject_alt_names)
        .from_now_utc()
        .validity_days(WT_VALIDITY_DAYS)
        .build()
        .map_err(|e| anyhow::anyhow!("self-signed identity: {e}"))?;
    let cert = inspect(identity, cfg)?;
    info!(
        expires = %cert.not_after_rfc3339(),
        hash = %cert.hash_b64,
        sans = ?cfg.subject_alt_names,
        "issued 13-day ECDSA P-256 WebTransport certificate"
    );
    Ok(cert)
}

fn inspect(identity: Identity, _cfg: &Config) -> Result<EdgeCert> {
    let leaf = identity
        .certificate_chain()
        .as_slice()
        .first()
        .ok_or_else(|| anyhow::anyhow!("identity has an empty certificate chain"))?;
    let der = leaf.der();
    let digest: Sha256Digest = leaf.hash();
    let hash_sha256 = digest_bytes(&digest);
    // Confirm the published hash is SHA-256(cert DER), as required by
    // WebTransport serverCertificateHashes.
    let expected = sha256(der);
    if hash_sha256 != expected {
        bail!("wtransport cert hash does not match SHA-256(DER)");
    }
    let (not_before_unix, not_after_unix, sans, ecdsa_p256) = parse_x509(der)?;
    if !ecdsa_p256 {
        bail!("certificate is not ECDSA P-256 (required for serverCertificateHashes)");
    }
    let validity = (not_after_unix - not_before_unix).max(0) as u64;
    if validity > 14 * 24 * 3600 {
        bail!(
            "certificate validity {}s exceeds the 14-day WebTransport limit",
            validity
        );
    }
    let cert_pem = leaf.to_pem();
    let key_pem = identity.private_key().to_secret_pem();
    Ok(EdgeCert {
        identity,
        tcp_cert_pem: cert_pem.clone(),
        tcp_key_pem: key_pem.clone(),
        tcp_is_operator: false,
        cert_pem,
        key_pem,
        hash_sha256,
        hash_b64: base64::engine::general_purpose::STANDARD.encode(hash_sha256),
        not_before_unix,
        not_after_unix,
        sans,
    })
}

fn apply_operator_tcp(cert: &mut EdgeCert, cfg: &Config) -> Result<()> {
    match (&cfg.tls_cert_pem, &cfg.tls_key_pem) {
        (Some(c), Some(k)) => {
            let cert_pem = std::fs::read_to_string(c)
                .with_context(|| format!("read TLS_CERT_PEM {}", c.display()))?;
            let key_pem = std::fs::read_to_string(k)
                .with_context(|| format!("read TLS_KEY_PEM {}", k.display()))?;
            // Sanity: the files must parse as a certificate and a key.
            let _ = rustls_pemfile::certs(&mut cert_pem.as_bytes())
                .collect::<Result<Vec<_>, _>>()
                .context("parse TLS_CERT_PEM")?;
            let key = rustls_pemfile::private_key(&mut key_pem.as_bytes())
                .context("parse TLS_KEY_PEM")?
                .ok_or_else(|| anyhow::anyhow!("TLS_KEY_PEM contains no private key"))?;
            let _ = key; // rustls will validate the pair when we build ServerConfig
            cert.tcp_cert_pem = cert_pem;
            cert.tcp_key_pem = key_pem;
            cert.tcp_is_operator = true;
            info!("TCP HTTPS/WSS will use operator certificate {}", c.display());
            Ok(())
        }
        (None, None) => Ok(()),
        _ => bail!("TLS_CERT_PEM and TLS_KEY_PEM must be set together"),
    }
}

fn load_identity_from_pem_files(
    cert: &std::path::Path,
    key: &std::path::Path,
) -> Result<Identity> {
    // Identity::load_pemfiles is async; we are on a sync start path, so read
    // the files and construct the identity from DER.
    let cert_pem = std::fs::read_to_string(cert)?;
    let key_pem = std::fs::read_to_string(key)?;
    identity_from_pem(&cert_pem, &key_pem)
}

fn identity_from_pem(cert_pem: &str, key_pem: &str) -> Result<Identity> {
    use wtransport::tls::{Certificate, CertificateChain, PrivateKey};
    let certs: Vec<Certificate> = rustls_pemfile::certs(&mut cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .context("parse cert pem")?
        .into_iter()
        .map(|der| {
            Certificate::from_der(der.to_vec())
                .map_err(|e| anyhow::anyhow!("cert der: {e}"))
        })
        .collect::<Result<Vec<_>>>()?;
    if certs.is_empty() {
        bail!("no certificates in pem");
    }
    let chain = CertificateChain::new(certs);
    let key_der = rustls_pemfile::private_key(&mut key_pem.as_bytes())
        .context("parse key pem")?
        .ok_or_else(|| anyhow::anyhow!("no private key in pem"))?;
    let key = PrivateKey::from_der_pkcs8(key_der.secret_der().to_vec());
    Ok(Identity::new(chain, key))
}

fn save_identity(cert: &EdgeCert, cert_path: &std::path::Path, key_path: &std::path::Path) -> Result<()> {
    std::fs::write(cert_path, &cert.cert_pem)
        .with_context(|| format!("write {}", cert_path.display()))?;
    std::fs::write(key_path, &cert.key_pem)
        .with_context(|| format!("write {}", key_path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(key_path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

fn parse_x509(der: &[u8]) -> Result<(i64, i64, Vec<String>, bool)> {
    let (_, cert) = X509Certificate::from_der(der).context("parse x509")?;
    let nb = cert.validity().not_before.timestamp();
    let na = cert.validity().not_after.timestamp();
    let mut sans = Vec::new();
    if let Ok(Some(ext)) = cert.subject_alternative_name() {
        for name in &ext.value.general_names {
            match name {
                GeneralName::DNSName(d) => sans.push((*d).to_string()),
                GeneralName::IPAddress(ip) => sans.push(format_ip(ip)),
                _ => {}
            }
        }
    }
    // Algorithm: id-ecPublicKey + prime256v1 (OID 1.2.840.10045.3.1.7).
    let ecdsa_p256 = cert
        .public_key()
        .parsed()
        .ok()
        .map(|k| matches!(k, x509_parser::public_key::PublicKey::EC(_)))
        .unwrap_or(false)
        && cert
            .public_key()
            .algorithm
            .parameters
            .as_ref()
            .and_then(|p| p.as_oid().ok())
            .map(|oid| oid.to_id_string() == "1.2.840.10045.3.1.7")
            .unwrap_or(false);
    Ok((nb, na, sans, ecdsa_p256))
}

fn format_ip(raw: &[u8]) -> String {
    match raw.len() {
        4 => format!("{}.{}.{}.{}", raw[0], raw[1], raw[2], raw[3]),
        16 => {
            let mut a = [0u8; 16];
            a.copy_from_slice(raw);
            std::net::Ipv6Addr::from(a).to_string()
        }
        _ => format!("{raw:?}"),
    }
}

fn digest_bytes(d: &Sha256Digest) -> [u8; 32] {
    // Sha256Digest formats as dotted hex or a byte array; AsRef<[u8]> is the
    // stable way to get the 32 raw bytes.
    let s: &[u8] = d.as_ref();
    let mut out = [0u8; 32];
    out.copy_from_slice(s);
    out
}

fn sha256(data: &[u8]) -> [u8; 32] {
    sha256_soft(data)
}

/// Pure-Rust SHA-256 so we don't take a second crypto crate just to audit hashes.
fn sha256_soft(data: &[u8]) -> [u8; 32] {
    // Correct, compact SHA-256 (FIPS 180-4).
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).saturating_mul(8);
    let mut buf = data.to_vec();
    buf.push(0x80);
    while (buf.len() % 64) != 56 {
        buf.push(0);
    }
    buf.extend_from_slice(&bit_len.to_be_bytes());
    let _ = data;
    for chunk in buf.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(chunk[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let mut a = h;
        for i in 0..64 {
            let s1 = a[4].rotate_right(6) ^ a[4].rotate_right(11) ^ a[4].rotate_right(25);
            let ch = (a[4] & a[5]) ^ ((!a[4]) & a[6]);
            let t1 = a[7]
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a[0].rotate_right(2) ^ a[0].rotate_right(13) ^ a[0].rotate_right(22);
            let maj = (a[0] & a[1]) ^ (a[0] & a[2]) ^ (a[1] & a[2]);
            let t2 = s0.wrapping_add(maj);
            a[7] = a[6];
            a[6] = a[5];
            a[5] = a[4];
            a[4] = a[3].wrapping_add(t1);
            a[3] = a[2];
            a[2] = a[1];
            a[1] = a[0];
            a[0] = t1.wrapping_add(t2);
        }
        for i in 0..8 {
            h[i] = h[i].wrapping_add(a[i]);
        }
    }
    let mut out = [0u8; 32];
    for i in 0..8 {
        out[i * 4..i * 4 + 4].copy_from_slice(&h[i].to_be_bytes());
    }
    out
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn rfc3339(ts: i64) -> String {
    // Minimal UTC formatter (no extra chrono dep).
    let ts = ts.max(0) as u64;
    let days = ts / 86400;
    let rem = ts % 86400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    let (y, m, d) = civil_from_days(days as i64);
    format!("{y:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

/// Howard Hinnant's civil-from-days, Unix epoch (days since 1970-01-01).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m as u32, d as u32)
}

/// Reload the self-signed cert when it is close to expiry. The WebTransport
/// accept loop notices the identity change and rebinds; the HTTPS acceptor is
/// swapped in place.
pub async fn rotation_loop(
    cfg: Arc<Config>,
    slot: Arc<ArcSwap<EdgeCert>>,
    shutdown: CancellationToken,
) {
    let mut interval = tokio::time::interval(Duration::from_secs(3600));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => return,
            _ = interval.tick() => {
                let current = slot.load();
                if current.remaining() > cfg.rotate_before {
                    continue;
                }
                info!(
                    remaining_secs = current.remaining().as_secs(),
                    "rotating WebTransport certificate"
                );
                match generate(&cfg) {
                    Ok(mut next) => {
                        if let Some(dir) = &cfg.cert_dir {
                            let _ = save_identity(&next, &dir.join("cert.pem"), &dir.join("key.pem"));
                        }
                        if let Err(e) = apply_operator_tcp(&mut next, &cfg) {
                            warn!("operator TLS not applied after rotation: {e:#}");
                        }
                        slot.store(Arc::new(next));
                    }
                    Err(e) => warn!("certificate rotation failed: {e:#}"),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::PortSet;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn issues_14day_ecdsa_p256_and_hash_matches_der() {
        let cfg = Config::test(IpAddr::V4(Ipv4Addr::LOCALHOST), PortSet::new([15346]));
        let cert = generate(&cfg).expect("generate");
        assert!(cert.is_valid_webtransport_cert());
        assert!(cert.validity() <= Duration::from_secs(14 * 24 * 3600));
        assert!(cert.validity() >= Duration::from_secs(12 * 24 * 3600));
        assert_eq!(sha256_soft(&cert.identity().certificate_chain().as_slice()[0].der()[..]), cert.hash_sha256);
        // Standard base64, 32-byte SHA-256 → 44 chars with padding.
        assert_eq!(cert.hash_b64.len(), 44);
        assert!(cert.hash_b64.chars().all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '='));
        assert!(cert.sans.iter().any(|s| s == "localhost" || s == "127.0.0.1"));
        // PEM starts like a certificate.
        assert!(cert.cert_pem.contains("BEGIN CERTIFICATE"));
        assert!(cert.key_pem.contains("BEGIN"));
    }

    #[test]
    fn sha256_known_vector() {
        let h = sha256_soft(b"abc");
        let expect = hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(h, expect);
    }

    fn hex(s: &str) -> [u8; 32] {
        let mut o = [0u8; 32];
        for i in 0..32 {
            o[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap();
        }
        o
    }

    #[test]
    fn rfc3339_epoch() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(1_700_000_000), "2023-11-14T22:13:20Z");
    }
}
