//! Binary framing shared with `xpilot-web`: `[u16be port][udp payload]`.
//!
//! Client → edge: `port` is the destination UDP port on the game host.
//! Edge → client: `port` is the source UDP port of the datagram from the game.
//! The same layout is used for WebTransport datagrams and binary WebSocket
//! frames. Text / JSON messages (`hello`, `rebind`, `ping`) are unframed.

use std::time::Instant;

/// Split a client datagram. Returns `None` for short, empty, or oversized input
/// (never panics).
pub fn split(buf: &[u8], max_payload: usize) -> Option<(u16, &[u8])> {
    if buf.len() < 3 || buf.len() > max_payload.saturating_add(2) {
        return None;
    }
    let port = u16::from_be_bytes([buf[0], buf[1]]);
    if port == 0 {
        return None;
    }
    Some((port, &buf[2..]))
}

/// Prefix a game datagram with its source port for the client.
pub fn prepend(port: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + payload.len());
    out.extend_from_slice(&port.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// `true` when a buffer looks like a JSON control object (`{...}`) rather
/// than a port-prefixed datagram. Used on the WebTransport path, where
/// there is no text/binary opcode distinction.
pub fn is_json_control(buf: &[u8]) -> bool {
    let mut i = 0;
    while i < buf.len() && buf[i].is_ascii_whitespace() {
        i += 1;
    }
    i < buf.len() && buf[i] == b'{'
}

/// Classic / NG / TNG packets put the protocol magic as `u16 version` then
/// `0xf4ed` at bytes 0..4. An `ENTER_GAME_pack` (0x00) reply with status
/// success (0x00) then a `u16` login port lives on the contact port.
pub fn enter_game_login_port(payload: &[u8]) -> Option<u16> {
    if payload.len() < 8 {
        return None;
    }
    let magic_lo = u16::from_be_bytes([payload[2], payload[3]]);
    if magic_lo != 0xf4ed {
        return None;
    }
    if payload[4] != 0x00 || payload[5] != 0x00 {
        return None;
    }
    let port = u16::from_be_bytes([payload[6], payload[7]]);
    if port < 1024 {
        return None;
    }
    Some(port)
}

/// Token bucket used for packets-per-second and bytes-per-second caps.
pub struct Bucket {
    tokens: f64,
    rate: f64,
    cap: f64,
    last: Instant,
}

impl Bucket {
    pub fn new(rate: f64) -> Self {
        let cap = rate * 2.0;
        Self {
            tokens: rate,
            rate,
            cap,
            last: Instant::now(),
        }
    }

    /// Take `n` tokens. Returns false when the bucket is empty (caller should
    /// drop the datagram).
    pub fn take(&mut self, n: f64) -> bool {
        if self.rate <= 0.0 {
            return true;
        }
        let now = Instant::now();
        let dt = now.saturating_duration_since(self.last).as_secs_f64();
        self.tokens = (self.tokens + dt * self.rate).min(self.cap);
        self.last = now;
        if self.tokens < n {
            return false;
        }
        self.tokens -= n;
        true
    }
}

/// Build a classic/TNG `CONTACT_pack` (0x31) for integration tests / the
/// live handshake probe. Layout: `u32 magic` + NUL-terminated `real` +
/// `u16 0` + `u8 CONTACT_pack`.
pub fn contact_pack(version: u16, real: &str) -> Vec<u8> {
    let magic = ((version as u32) << 16) | 0xf4ed;
    let mut out = Vec::with_capacity(4 + real.len() + 1 + 2 + 1);
    out.extend_from_slice(&magic.to_be_bytes());
    for b in real.bytes().take(79) {
        out.push(b);
    }
    out.push(0);
    out.extend_from_slice(&0u16.to_be_bytes());
    out.push(0x31);
    out
}

/// True if `payload` looks like a reply to CONTACT/ENTER on the contact port
/// (magic ends in 0xf4ed).
pub fn looks_like_xpilot_reply(payload: &[u8]) -> bool {
    payload.len() >= 5 && u16::from_be_bytes([payload[2], payload[3]]) == 0xf4ed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_and_prepend_roundtrip() {
        let payload = [0x31, 0x00, 0x01];
        let frame = prepend(15346, &payload);
        let (p, rest) = split(&frame, 2048).unwrap();
        assert_eq!(p, 15346);
        assert_eq!(rest, &payload);
    }

    #[test]
    fn split_rejects_malformed() {
        assert!(split(&[], 2048).is_none());
        assert!(split(&[0x00], 2048).is_none());
        assert!(split(&[0x00, 0x00, 0x01], 2048).is_none()); // port 0
        assert!(split(&[0x3c, 0x0a, 1, 2], 1).is_none()); // payload 2 > max 1
        // never panics on junk
        let junk: Vec<u8> = (0..4096).map(|i| i as u8).collect();
        assert!(split(&junk, 2048).is_none());
    }

    #[test]
    fn json_control_detection() {
        assert!(is_json_control(br#"{"op":"rebind"}"#));
        assert!(is_json_control(b"  {"));
        assert!(!is_json_control(&prepend(15345, b"hi")));
        assert!(!is_json_control(b""));
    }

    #[test]
    fn contact_pack_layout() {
        let p = contact_pack(0x4f15, "web");
        assert_eq!(&p[0..4], &[0x4f, 0x15, 0xf4, 0xed]);
        assert_eq!(&p[4..8], b"web\0");
        assert_eq!(&p[8..10], &[0, 0]);
        assert_eq!(p[10], 0x31);
    }

    #[test]
    fn enter_game_port() {
        // version 0x4f15, magic 0xf4ed, pack 0x00, status 0x00, port 15403
        let mut p = vec![0x4f, 0x15, 0xf4, 0xed, 0x00, 0x00, 0x3c, 0x2b];
        assert_eq!(enter_game_login_port(&p), Some(15403));
        p[5] = 0x01; // not success
        assert_eq!(enter_game_login_port(&p), None);
        assert_eq!(enter_game_login_port(&[1, 2, 3]), None);
    }

    #[test]
    fn bucket_refills() {
        let mut b = Bucket::new(100.0);
        assert!(b.take(50.0));
        assert!(b.take(50.0));
        assert!(!b.take(50.0));
    }
}
